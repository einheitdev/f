/// @file test_ui_tool_runs.cc
/// @brief Runs of a network tool: an argument vector and nothing else,
/// what it prints arriving line by line while it runs, stop, the caps,
/// the rate, reattaching from a line, and the history.

#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/tool_runs.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
using std::chrono::milliseconds;
using std::chrono::seconds;
namespace fs = std::filesystem;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

auto Step(std::vector<std::string> argv, std::string label = "")
    -> ToolStep {
  ToolStep s;
  s.program = FindToolProgram(argv.front());
  s.argv = std::move(argv);
  s.label = std::move(label);
  return s;
}

auto PlanOf(std::vector<ToolStep> steps, int deadline_s = 10) -> ToolPlan {
  ToolPlan p;
  p.tool = "test";
  p.target = "x";
  p.steps = std::move(steps);
  p.deadline_s = deadline_s;
  return p;
}

auto Caller(const std::string& user) -> ToolCaller {
  return {user, "operator", "192.0.2.9"};
}

// Limits with no pause, so that a test runs one run after another.
auto Quick() -> ToolLimits {
  ToolLimits l;
  l.pause = milliseconds(0);
  return l;
}

// What one attached page was sent.
class Page {
 public:
  auto Sink() -> ToolRuns::Sink {
    return [this](const json& m) {
      std::lock_guard<std::mutex> lk(mu_);
      got_.push_back(m);
      cv_.notify_all();
    };
  }

  /// Wait until a message satisfies `pred`, at most `most`.
  auto Wait(const std::function<bool(const json&)>& pred,
            seconds most = seconds(10)) -> bool {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, most, [&] {
      for (const auto& m : got_) {
        if (pred(m)) return true;
      }
      return false;
    });
  }

  auto Done() -> bool {
    return Wait([](const json& m) {
      return m.value("type", "") == "state" && m.value("done", false);
    });
  }

  auto All() -> std::vector<json> {
    std::lock_guard<std::mutex> lk(mu_);
    return got_;
  }

  /// The program's lines, joined with newlines.
  auto Text(const std::string& kind = "out") -> std::string {
    std::string out;
    for (const auto& m : All()) {
      const auto type = m.value("type", std::string());
      if ((type == "line" || type == "note") && m.value("s", "") == kind) {
        out += m.value("t", std::string()) + "\n";
      }
    }
    return out;
  }

  auto LastState() -> json {
    json last;
    for (const auto& m : All()) {
      if (m.value("type", "") == "state") last = m;
    }
    return last;
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  std::vector<json> got_;
};

// Run `plan` for `user` and wait for its end.
auto RunToEnd(ToolRuns* runs, const ToolPlan& plan,
              const std::string& user = "ada") -> std::shared_ptr<Page> {
  auto page = std::make_shared<Page>();
  const auto id = runs->Start(plan, Caller(user));
  EXPECT_TRUE(id.has_value()) << (id ? "" : id.error());
  if (!id) return page;
  const auto h = runs->Attach(*id, user, 1, page->Sink());
  EXPECT_TRUE(h.has_value());
  EXPECT_TRUE(page->Done());
  if (h) runs->Detach(*h);
  return page;
}

class ScratchDir : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           std::format("f-tool-runs-{}-{}", ::getpid(),
                       ::testing::UnitTest::GetInstance()
                           ->current_test_info()
                           ->name());
    fs::remove_all(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  fs::path dir_;
};

TEST(ToolText, IsPlainTextWhateverWasPrinted) {
  EXPECT_EQ(ToolText("a\x1b[31mb"), "a?[31mb");
  EXPECT_EQ(ToolText(std::string("x\0y\tz", 5)), "x?y\tz");
  EXPECT_EQ(ToolText("caf\xc3\xa9"), "caf\xc3\xa9");
  EXPECT_EQ(ToolText("bad \xc3 \xff\xfe end"), "bad ? ?? end");
  EXPECT_EQ(ToolText("\x7f"), "?");
}

TEST(ToolPrograms, AreFoundInAFixedListAndNeverByAPath) {
  EXPECT_EQ(FindToolProgram("../bin/sh"), "");
  EXPECT_EQ(FindToolProgram("/bin/sh"), "");
  EXPECT_EQ(FindToolProgram(""), "");
  EXPECT_EQ(FindToolProgram("no-such-program-anywhere"), "");
  const auto echo = FindToolProgram("echo");
  ASSERT_FALSE(echo.empty());
  EXPECT_EQ(echo.front(), '/');
}

TEST(ToolRuns, AnArgumentVectorIsRunAndEachLineIsSentAsItComes) {
  ToolRuns runs(Quick(), "", {});
  const auto page = RunToEnd(
      &runs, PlanOf({Step({"echo", "one; echo two", "$(id)", "`id`"})}));
  EXPECT_EQ(page->Text(), "one; echo two $(id) `id`\n");
  const auto state = page->LastState();
  EXPECT_EQ(state["state"], "finished");
  // The runner says what it ran, before the program's lines.
  std::vector<json> all;
  for (const auto& m : page->All()) {
    if (m["type"] != "state") all.push_back(m);
  }
  ASSERT_FALSE(all.empty());
  EXPECT_EQ(all.front()["type"], "note");
  EXPECT_EQ(all.front()["t"], "$ echo one; echo two $(id) `id`");
  // Sequence numbers from 1, without gaps.
  std::uint64_t want = 1;
  for (const auto& m : all) {
    if (m["type"] == "state") continue;
    EXPECT_EQ(m["seq"], want++);
  }
}

TEST(ToolRuns, LinesArriveWhileTheProgramIsStillRunning) {
  ToolRuns runs(Quick(), "", {});
  const auto id = runs.Start(
      PlanOf({Step({"sh", "-c", "echo first; sleep 2; echo second"})}),
      Caller("ada"));
  ASSERT_TRUE(id.has_value()) << id.error();
  Page page;
  const auto h = runs.Attach(*id, "ada", 1, page.Sink());
  ASSERT_TRUE(h.has_value());
  const auto t0 = std::chrono::steady_clock::now();
  ASSERT_TRUE(page.Wait([](const json& m) {
    return m.value("t", "") == "first";
  }));
  EXPECT_LT(std::chrono::steady_clock::now() - t0, milliseconds(1500));
  EXPECT_FALSE(page.LastState().value("done", true));
  EXPECT_TRUE(page.Done());
  EXPECT_EQ(page.Text(), "first\nsecond\n");
  runs.Detach(*h);
}

TEST(ToolRuns, ARunHasNoEnvironmentOfTheConsolesAndNothingToRead) {
  setenv("F_TOOL_SECRET", "do-not-leak", 1);
  ToolRuns runs(Quick(), "", {});
  const auto env = RunToEnd(&runs, PlanOf({Step({"env"})}))->Text();
  EXPECT_FALSE(Has(env, "F_TOOL_SECRET"));
  EXPECT_TRUE(Has(env, "PATH=/usr/bin:/usr/sbin:/bin:/sbin\n"));
  EXPECT_TRUE(Has(env, "LC_ALL=C\n"));
  EXPECT_TRUE(Has(env, "HOME=/nonexistent\n"));
  // Standard input is /dev/null: a program that reads ends at once.
  const auto cat = RunToEnd(&runs, PlanOf({Step({"cat"})}));
  EXPECT_EQ(cat->LastState()["state"], "finished");
  unsetenv("F_TOOL_SECRET");
}

TEST(ToolRuns, StandardErrorIsKeptApartAndAFailureIsSaid) {
  ToolRuns runs(Quick(), "", {});
  const auto page = RunToEnd(
      &runs, PlanOf({Step({"sh", "-c", "echo out; echo err >&2; exit 3"})}));
  EXPECT_EQ(page->Text("out"), "out\n");
  EXPECT_EQ(page->Text("err"), "err\n");
  EXPECT_EQ(page->LastState()["state"], "failed");
  EXPECT_EQ(page->LastState()["note"], "exit status 3");
}

TEST(ToolRuns, AStopEndsTheRunAndWhatItStarted) {
  ToolRuns runs(Quick(), "", {});
  // The child of the child is ended too: the run is a process group.
  const auto id = runs.Start(
      PlanOf({Step({"sh", "-c", "sleep 30 & echo started; wait"})}, 60),
      Caller("ada"));
  ASSERT_TRUE(id.has_value());
  Page page;
  const auto h = runs.Attach(*id, "ada", 1, page.Sink());
  ASSERT_TRUE(page.Wait([](const json& m) {
    return m.value("t", "") == "started";
  }));
  // Somebody else may not stop it.
  EXPECT_FALSE(runs.Stop(*id, "bob"));
  const auto t0 = std::chrono::steady_clock::now();
  EXPECT_TRUE(runs.Stop(*id, "ada"));
  ASSERT_TRUE(page.Done());
  EXPECT_LT(std::chrono::steady_clock::now() - t0, seconds(3));
  EXPECT_EQ(page.LastState()["state"], "stopped");
  EXPECT_FALSE(runs.Stop(*id, "ada"));
  runs.Detach(*h);
}

TEST(ToolRuns, ARunThatOverstaysIsEnded) {
  ToolRuns runs(Quick(), "", {});
  const auto t0 = std::chrono::steady_clock::now();
  const auto page = RunToEnd(&runs, PlanOf({Step({"sleep", "30"})}, 1));
  EXPECT_LT(std::chrono::steady_clock::now() - t0, seconds(4));
  EXPECT_EQ(page->LastState()["state"], "timeout");
  EXPECT_TRUE(Has(page->LastState()["note"], "ended after its 1 seconds"));
}

TEST(ToolRuns, OutputIsCappedAndALongLineIsCut) {
  auto limits = Quick();
  limits.most_bytes = 64 * 1024;
  limits.most_line = 100;
  limits.most_lines = 50;
  ToolRuns runs(limits, "", {});
  const auto loud = RunToEnd(&runs, PlanOf({Step({"yes", "noise"})}, 10));
  EXPECT_EQ(loud->LastState()["state"], "cut");
  EXPECT_TRUE(Has(loud->LastState()["note"], "more than 64 KiB"));
  const auto line = RunToEnd(
      &runs, PlanOf({Step({"printf", "%0300d\\n", "1"})}));
  const auto text = line->Text();
  EXPECT_EQ(text, std::string(100, '0') + " [cut]\n");
  // The scrollback holds the last lines; a page that asks for an
  // earlier one is told what it missed.
  const auto many = runs.Start(PlanOf({Step({"seq", "1", "200"})}),
                               Caller("ada"));
  ASSERT_TRUE(many.has_value());
  Page first;
  const auto h = runs.Attach(*many, "ada", 1, first.Sink());
  ASSERT_TRUE(first.Done());
  runs.Detach(*h);
  Page late;
  ASSERT_TRUE(runs.Attach(*many, "ada", 1, late.Sink()).has_value());
  const auto got = late.All();
  ASSERT_FALSE(got.empty());
  EXPECT_EQ(got.front()["type"], "gap");
  int lines = 0;
  for (const auto& m : got) lines += m["type"] == "line" ? 1 : 0;
  EXPECT_LE(lines, 50);
  EXPECT_TRUE(Has(late.Text(), "200\n"));
}

TEST(ToolRuns, APageThatAttachesAgainIsGivenWhatItMissedOnly) {
  ToolRuns runs(Quick(), "", {});
  const auto id = runs.Start(
      PlanOf({Step({"sh", "-c", "echo a; echo b; sleep 1; echo c"})}),
      Caller("ada"));
  ASSERT_TRUE(id.has_value());
  Page first;
  const auto h = runs.Attach(*id, "ada", 1, first.Sink());
  ASSERT_TRUE(
      first.Wait([](const json& m) { return m.value("t", "") == "b"; }));
  // The socket drops: the page saw up to b.
  runs.Detach(*h);
  std::uint64_t seen = 0;
  for (const auto& m : first.All()) {
    if (m.value("t", "") == "b") seen = m["seq"];
  }
  Page again;
  const auto h2 = runs.Attach(*id, "ada", seen + 1, again.Sink());
  ASSERT_TRUE(h2.has_value());
  ASSERT_TRUE(again.Done());
  EXPECT_EQ(again.Text(), "c\n");
  runs.Detach(*h2);
  // A detached page is sent nothing more, and detaching twice is safe.
  runs.Detach(*h2);
  runs.Detach(0);
}

TEST(ToolRuns, ARunIsItsOwnersAlone) {
  ToolRuns runs(Quick(), "", {});
  const auto id = runs.Start(PlanOf({Step({"echo", "mine"})}),
                             Caller("ada"));
  ASSERT_TRUE(id.has_value());
  Page other;
  EXPECT_FALSE(runs.Attach(*id, "bob", 1, other.Sink()).has_value());
  EXPECT_FALSE(runs.Snapshot(*id, "bob", 1)["ok"].get<bool>());
  EXPECT_FALSE(runs.Attach("../../etc/passwd", "ada", 1, other.Sink())
                   .has_value());
  EXPECT_FALSE(runs.Attach("0000000000000000", "ada", 1, other.Sink())
                   .has_value());
  EXPECT_TRUE(other.All().empty());
  EXPECT_TRUE(runs.History("bob").empty());
}

TEST(ToolRuns, AFewRunsForTheBoxOneForAUserAndAPauseBetween) {
  ToolLimits limits;
  limits.pause = milliseconds(1500);
  limits.most_running = 2;
  limits.most_running_user = 1;
  ToolRuns runs(limits, "", {});
  const auto slow = PlanOf({Step({"sleep", "30"})}, 60);
  const auto a = runs.Start(slow, Caller("ada"));
  ASSERT_TRUE(a.has_value());
  const auto a2 = runs.Start(slow, Caller("ada"));
  ASSERT_FALSE(a2.has_value());
  EXPECT_TRUE(Has(a2.error(), "your last run is still going"));
  const auto b = runs.Start(slow, Caller("bob"));
  ASSERT_TRUE(b.has_value());
  const auto c = runs.Start(slow, Caller("cy"));
  ASSERT_FALSE(c.has_value());
  EXPECT_TRUE(Has(c.error(), "2 runs are going on this box already"));
  EXPECT_EQ(runs.Running(), 2);
  EXPECT_TRUE(runs.Stop(*a, "ada"));
  Page page;
  ASSERT_TRUE(runs.Attach(*a, "ada", 1, page.Sink()).has_value());
  ASSERT_TRUE(page.Done());
  // Ada's run is over, but she started one a moment ago.
  const auto soon = runs.Start(slow, Caller("ada"));
  ASSERT_FALSE(soon.has_value());
  EXPECT_TRUE(Has(soon.error(), "one run every 1 seconds")) << soon.error();
  EXPECT_TRUE(Has(runs.Refusal("ada"), "one run every 1 seconds"));
  std::this_thread::sleep_for(milliseconds(1600));
  EXPECT_EQ(runs.Refusal("ada"), "");
  EXPECT_TRUE(runs.Stop(*b, "bob"));
}

TEST(ToolRuns, NothingToRunIsRefusedAndAProgramThatIsNotThereIsSaid) {
  ToolRuns runs(Quick(), "", {});
  EXPECT_FALSE(runs.Start(PlanOf({}), Caller("ada")).has_value());
  ToolStep relative{{"x"}, "relative/x", ""};
  EXPECT_FALSE(runs.Start(PlanOf({relative}), Caller("ada")).has_value());
  ToolStep empty{{"x"}, "", ""};
  EXPECT_FALSE(runs.Start(PlanOf({empty}), Caller("ada")).has_value());
  ToolStep missing{{"nothing"}, "/no/such/program", ""};
  const auto page = RunToEnd(&runs, PlanOf({missing}));
  EXPECT_EQ(page->LastState()["state"], "failed");
  EXPECT_TRUE(Has(page->Text("note"), "nothing could not be started"));
  EXPECT_EQ(runs.Running(), 0);
}

TEST(ToolRuns, StepsRunOneAfterTheOtherEachSaid) {
  ToolRuns runs(Quick(), "", {});
  const auto page = RunToEnd(
      &runs, PlanOf({Step({"echo", "one"}, "first"),
                     Step({"sh", "-c", "echo two; exit 2"}, "second"),
                     Step({"echo", "three"}, "third")}));
  EXPECT_EQ(page->Text(), "one\ntwo\nthree\n");
  const auto state = page->LastState();
  EXPECT_EQ(state["state"], "failed");
  EXPECT_TRUE(Has(state["note"], "sh (second): exit status 2"));
  int steps_seen = 0;
  for (const auto& m : page->All()) {
    if (m.value("type", "") == "line" && m.value("t", "") == "three") {
      EXPECT_EQ(m["step"], 2);
      ++steps_seen;
    }
  }
  EXPECT_EQ(steps_seen, 1);
}

// A parser that makes an event of every line that is a number.
class Numbers : public ToolParser {
 public:
  auto Line(int step, bool err, std::string_view line)
      -> std::vector<json> override {
    if (err || line.empty() ||
        line.find_first_not_of("0123456789") != std::string_view::npos) {
      return {};
    }
    return {{{"type", "n"}, {"n", std::stoi(std::string(line))},
             {"step", step}}};
  }
  auto End(int step, int status) -> std::vector<json> override {
    return {{{"type", "summary"},
             {"text", std::format("step {} ended {}", step, status)}}};
  }
};

TEST(ToolRuns, AParserTurnsLinesIntoEventsThatFollowTheirLine) {
  ToolRuns runs(Quick(), "", [](const ToolPlan&) {
    return std::make_unique<Numbers>();
  });
  const auto page = RunToEnd(&runs, PlanOf({Step({"seq", "1", "3"})}));
  std::vector<std::string> order;
  for (const auto& m : page->All()) {
    if (m["type"] == "line") order.push_back("l" + m["t"].get<std::string>());
    if (m["type"] == "event" && m["e"]["type"] == "n") {
      order.push_back("e" + std::to_string(m["e"]["n"].get<int>()));
    }
  }
  EXPECT_EQ(order, (std::vector<std::string>{"l1", "e1", "l2", "e2", "l3",
                                             "e3"}));
  EXPECT_EQ(page->LastState()["summary"], "step 0 ended 0");
}

TEST_F(ScratchDir, AFinishedRunIsKeptAndReadBackAfterARestart) {
  std::int64_t now = 1'000'000;
  {
    ToolRuns runs(Quick(), dir_.string(), {}, [&now] { return now; });
    auto plan = PlanOf({Step({"echo", "kept"})});
    plan.tool = "ping";
    plan.target = "192.0.2.1";
    RunToEnd(&runs, plan);
    const auto history = runs.History("ada");
    ASSERT_EQ(history.size(), 1U);
    EXPECT_EQ(history[0]["tool"], "ping");
    EXPECT_EQ(history[0]["state"], "finished");
  }
  ToolRuns again(Quick(), dir_.string(), {}, [&now] { return now; });
  again.Load();
  const auto history = again.History("ada");
  ASSERT_EQ(history.size(), 1U);
  EXPECT_EQ(history[0]["target"], "192.0.2.1");
  EXPECT_EQ(history[0]["user"], "ada");
  EXPECT_EQ(history[0]["from"], "192.0.2.9");
  const auto id = history[0]["id"].get<std::string>();
  const auto snap = again.Snapshot(id, "ada", 1);
  ASSERT_TRUE(snap["ok"].get<bool>()) << snap.dump();
  bool kept = false;
  for (const auto& m : snap["entries"]) kept |= m.value("t", "") == "kept";
  EXPECT_TRUE(kept);
  EXPECT_FALSE(again.Snapshot(id, "bob", 1)["ok"].get<bool>());
  // The file is the console's own: not for others to read.
  const auto perms = fs::status(dir_ / (id + ".json")).permissions();
  EXPECT_EQ(perms & fs::perms::others_all, fs::perms::none);
}

TEST_F(ScratchDir, TheHistoryKeepsAFewRunsPerUserForABoundedTime) {
  std::int64_t now = 1'000'000;
  auto limits = Quick();
  limits.history_runs = 3;
  limits.history_age = seconds(3600);
  ToolRuns runs(limits, dir_.string(), {}, [&now] { return now; });
  for (int i = 0; i < 5; ++i) {
    now += 10;
    RunToEnd(&runs, PlanOf({Step({"echo", std::to_string(i)})}));
  }
  RunToEnd(&runs, PlanOf({Step({"echo", "bob's"})}), "bob");
  EXPECT_EQ(runs.History("ada").size(), 3U);
  EXPECT_EQ(runs.History("bob").size(), 1U);
  std::size_t files = 0;
  for (const auto& e : fs::directory_iterator(dir_)) {
    (void)e;
    ++files;
  }
  EXPECT_EQ(files, 4U);
  // An hour later, a restart forgets them.
  now += 7200;
  ToolRuns later(limits, dir_.string(), {}, [&now] { return now; });
  later.Load();
  EXPECT_TRUE(later.History("ada").empty());
  EXPECT_TRUE(fs::is_empty(dir_));
  // What is not a run's file is left alone and not read.
  std::ofstream(dir_ / "notes.txt") << "x";
  std::ofstream(dir_ / "zzzzzzzzzzzzzzzz.json") << "{\"id\":\"zz\"}";
  ToolRuns odd(limits, dir_.string(), {}, [&now] { return now; });
  odd.Load();
  EXPECT_TRUE(odd.History("").empty());
  EXPECT_TRUE(fs::exists(dir_ / "notes.txt"));
}

}  // namespace
}  // namespace einheit::adapters::fw
