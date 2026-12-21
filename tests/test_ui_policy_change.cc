/// @file test_ui_policy_change.cc
/// @brief The change pipeline as a state machine: candidate, check,
/// test, apply confirmed, confirm or revert, with fd, the compiler,
/// the lock and the clock all stand-ins.
///
/// What must hold whatever a page shows: a viewer changes nothing, a
/// candidate that does not compile or fails its tests is never
/// applied, one user's candidate is not another's, the live file is
/// touched only by an apply and put back by every way an apply can
/// end without a confirm, and every step is on the record with who
/// did it.

#include <unistd.h>

#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/policy_change.h"
#include "adapters/fw/policy_check.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;

constexpr const char* kLive =
    "zone wan = [eth0]\n@xdp(wan)\nallow if pkt.proto == icmp\n"
    "default drop\n";
constexpr const char* kEdited =
    "zone wan = [eth0]\n@xdp(wan)\nallow if pkt.proto == icmp\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 8080\ndefault drop\n";

auto Read(const fs::path& p) -> std::string {
  std::ifstream f(p);
  std::ostringstream o;
  o << f.rdbuf();
  return o.str();
}

auto Write(const fs::path& p, const std::string& text) -> void {
  fs::create_directories(p.parent_path());
  std::ofstream(p) << text;
}

// A box in a temporary directory: a policy file, a state directory,
// and stand-ins that record what was asked of them.
class Box : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            std::format("f-ui-change-{}-{}", ::getpid(), counter_++);
    fs::remove_all(root_);
    Write(Source(), kLive);
    now_ = 1'000'000;
  }
  void TearDown() override { fs::remove_all(root_); }

  auto Source() const -> fs::path { return root_ / "etc" / "rules.fw"; }
  auto State() const -> fs::path { return root_ / "state"; }
  /// The box's change rules, as its admin would have set them.
  auto RulesPath() const -> fs::path {
    return root_ / "etc" / "change-rules.yaml";
  }
  auto SetRules(const std::string& text) -> void { Write(RulesPath(), text); }

  auto Make() -> std::unique_ptr<PolicyChanges> {
    ChangeDeps d;
    d.run = [this](const std::vector<std::string>& argv) {
      ran_.push_back(argv);
      // `fwl split --json`: f::policy's split, which fwl's is held to.
      if (argv[1] == "split") {
        auto files = ::f::policy::SplitPolicy(Read(argv[2]));
        if (!files) return ToolResult{1, "error: " + files.error() + "\n"};
        json out = json::object();
        for (const auto& f : *files) out[f.name] = f.text;
        return ToolResult{0, out.dump()};
      }
      // The stand-in compiler: text containing BROKEN does not
      // compile; a test file containing FAIL fails. A policy
      // directory is read as the compiler reads it, assembled.
      const auto path = argv[1] == "check" ? argv[2] : argv[3];
      const auto text =
          fs::is_directory(path)
              ? ::f::policy::PolicyText(*::f::policy::ReadPolicyDir(path))
              : Read(path);
      if (argv[1] == "check") {
        checked_.push_back(text);
        if (text.find("BROKEN") != std::string::npos) {
          return ToolResult{1, "error: 3:1: unexpected `BROKEN`; expected "
                               "a rule\n"};
        }
        return ToolResult{0, "ok\n"};
      }
      std::string out;
      int failed = 0, total = 0;
      for (const auto& e : fs::directory_iterator(argv[4])) {
        ++total;
        const bool bad =
            Read(e.path()).find("FAIL") != std::string::npos;
        failed += bad ? 1 : 0;
        out += std::format("{}  {}  (case)\n      interpreter  {}{}\n",
                           bad ? "FAIL" : "PASS",
                           e.path().filename().string(),
                           bad ? "fail" : "pass",
                           bad ? "  -- expected allow, got drop" : "");
      }
      out += std::format("\n{}/{} cases passed\n", total - failed, total);
      return ToolResult{failed == 0 ? 0 : 1, out};
    };
    d.fd = [this](uint8_t op, const std::string& payload) {
      asked_.emplace_back(op, payload);
      FdAnswer a;
      a.ok = true;
      if (op == 17) {
        if (fd_refuses_) {
          // Refused: fd leaves the files as they were.
          a.ok = false;
          a.error = "rules.fw:3: the kernel verifier refused it";
          return a;
        }
        // fd writes the text it is handed, having kept what the
        // files held, and compiles what is then in the file.
        auto ask = json::parse(payload);
        json was = json::object();
        for (const auto& [path, text] :
             ask.value("files", json::object()).items()) {
          was[path] = fs::exists(path) ? json(Read(path)) : json(nullptr);
          Write(path, text.get<std::string>());
        }
        for (const auto& path : ask.value("remove", json::array())) {
          const auto file = path.get<std::string>();
          was[file] = fs::exists(file) ? json(Read(file)) : json(nullptr);
          fs::remove(file);
        }
        ask["before"] = was;
        applied_ = ask;
        loaded_ = Read(Source());
        armed_ = true;
        a.body = {{"status", "reloaded"},
                  {"version", watcher_raced_ ? "v1" : "v2"},
                  {"revert_to", "v1"},
                  {"window_s", ask["minutes"].get<int>() * 60}};
      } else if (op == 18) {
        armed_ = false;
        last_ = {{"state", "confirmed"},
                 {"id", applied_.value("id", "")},
                 {"ended_by", json::parse(payload).value("who", "")}};
        a.body = {{"ok", true}};
      } else if (op == 32) {
        if (bundle_gone_) {
          a.ok = false;
          a.error = "REVERT FAILED (bundle v1 is no longer on disk)";
          return a;
        }
        // fd's revert: the bundle, and the files it was told about.
        json restored = json::array();
        for (const auto& [path, text] :
             applied_.value("before", json::object()).items()) {
          if (text.is_null()) {
            fs::remove(path);
          } else {
            Write(path, text.get<std::string>());
          }
          restored.push_back(path);
        }
        loaded_ = kLive;
        armed_ = false;
        last_ = {{"state", "reverted"},
                 {"id", applied_.value("id", "")},
                 {"ended_by", json::parse(payload).value("who", "")}};
        a.body = {{"ok", true},
                  {"reverted_to", "v1"},
                  {"source_restored", restored},
                  {"source_errors", json::array()}};
      } else if (op == 33) {
        const auto ask = json::parse(payload);
        a.body = {{"ok", true},
                  {"window_s", ask["minutes"].get<int>() * 60}};
      } else if (op == 4) {
        loaded_ = Read(Source());
        a.body = {{"status", "reloaded"}};
      } else if (op == 13) {
        a.body = {{"source", {{"sha256", Sha256Hex(loaded_)}}}};
      }
      return a;
    };
    d.now_s = [this] { return now_; };
    d.lock = [this](const std::string& holder, const std::string& session,
                    const auto& before) {
      if (!lock_held_by_.empty() && lock_session_ != session) {
        return "configure is held by " + lock_held_by_;
      }
      lock_held_by_ = holder;
      lock_session_ = session;
      locked_files_ = before.size();
      return std::string();
    };
    d.unlock = [this](const std::string& session) {
      if (session == lock_session_) {
        lock_held_by_.clear();
        lock_session_.clear();
      }
    };
    d.log = [this](const std::string& line) { journal_.push_back(line); };
    auto p = std::make_unique<PolicyChanges>(
        ChangeConfig{.state_dir = State().string(),
                     .fwl = "fwl",
                     .change_rules = RulesPath().string()},
        d);
    p->SetSource(Source().string());
    return p;
  }

  // The status fd would give now.
  auto Status() const -> json {
    json j = {{"connected", true}, {"policy_unconfirmed", armed_}};
    if (!last_.is_null()) j["policy_last_change"] = last_;
    return j;
  }

  // fd's own deadline: the bundle and the files go back, and fd says
  // so in its status.
  auto FdDeadline() -> void {
    for (const auto& [path, text] :
         applied_.value("before", json::object()).items()) {
      if (text.is_null()) {
        fs::remove(path);
      } else {
        Write(path, text.get<std::string>());
      }
    }
    armed_ = false;
    loaded_ = kLive;
    last_ = {{"state", "expired"},
             {"id", applied_.value("id", "")},
             {"ended_by", "fd"}};
  }

  static auto Asked(const std::vector<std::pair<uint8_t, std::string>>& v,
                    uint8_t op) -> int {
    int n = 0;
    for (const auto& a : v) n += a.first == op ? 1 : 0;
    return n;
  }

  static inline int counter_ = 0;
  fs::path root_;
  int64_t now_ = 0;
  std::vector<std::vector<std::string>> ran_;
  std::vector<std::string> checked_;
  std::vector<std::pair<uint8_t, std::string>> asked_;
  std::vector<std::string> journal_;
  std::string loaded_ = kLive;
  /// The last confirmed apply fd was asked for, and how its last
  /// window ended.
  json applied_ = json::object();
  json last_;
  bool armed_ = false;
  bool fd_refuses_ = false;
  bool watcher_raced_ = false;
  bool bundle_gone_ = false;
  std::string lock_held_by_;
  std::string lock_session_;
  size_t locked_files_ = 0;
};

const Who kAda{"ada", "admin", "192.0.2.7"};
const Who kOle{"ole", "operator", "192.0.2.8"};
const Who kVic{"vic", "viewer", "192.0.2.9"};

TEST(Roles, OperatorsAndAdminsChangeAndNobodyElse) {
  EXPECT_TRUE(MayChange("admin"));
  EXPECT_TRUE(MayChange("operator"));
  EXPECT_FALSE(MayChange("viewer"));
  EXPECT_FALSE(MayChange(""));
  EXPECT_FALSE(MayChange("Admin"));
  EXPECT_FALSE(MayChange("root"));
}

TEST(DiffTest, AddsRemovalsAndTheLinesAroundThem) {
  const auto d = DiffLines("a\nb\nc\nd\ne\nf\ng\nh\n",
                           "a\nb\nc\nd\nX\nf\ng\nh\ni\n", 1);
  std::string shape;
  for (const auto& r : d) shape += r.kind + " ";
  EXPECT_EQ(shape, "ctx del add ctx gap ctx add ");
  EXPECT_EQ(d[1].text, "e");
  EXPECT_EQ(d[1].a, 5);
  EXPECT_EQ(d[2].text, "X");
  EXPECT_EQ(d[2].b, 5);
  EXPECT_EQ(d[6].text, "i");
  EXPECT_TRUE(DiffLines("same\n", "same\n").empty());
  // Everything, with no context limit.
  EXPECT_EQ(DiffLines("a\nb\n", "a\nc\n", -1).size(), 3U);
  // From nothing and to nothing.
  EXPECT_EQ(DiffLines("", "a\nb\n")[1].kind, "add");
  EXPECT_EQ(DiffLines("a\nb\n", "")[0].kind, "del");
}

TEST(Diagnostics, TheCompilersLineColumnMessageAndItsSuggestions) {
  const auto d = ParseDiagnostics(
      "error: 3:10: `pkt.dst_prt` is not a field (did you mean "
      "`pkt.dst_port` or `pkt.dst_ip`?). The fields are listed in "
      "FWL_V04_SPEC.md\n");
  ASSERT_EQ(d.size(), 1U);
  EXPECT_EQ(d[0]["line"], 3);
  EXPECT_EQ(d[0]["col"], 10);
  EXPECT_EQ(d[0]["severity"], "error");
  EXPECT_EQ(d[0]["found"], "pkt.dst_prt");
  EXPECT_EQ(d[0]["suggestions"],
            json::array({"pkt.dst_port", "pkt.dst_ip"}));
  EXPECT_NE(d[0]["message"].get<std::string>().find("is not a field"),
            std::string::npos);
  const auto plain = ParseDiagnostics(
      "error: 3:1: unexpected `alow`; expected a rule\n"
      "warning: 9:1: this rule can never match\n"
      "Traceback (most recent call last)\n");
  ASSERT_EQ(plain.size(), 3U);
  EXPECT_TRUE(plain[0]["suggestions"].empty());
  EXPECT_EQ(plain[1]["severity"], "warning");
  EXPECT_EQ(plain[1]["line"], 9);
  // What is not a diagnostic line is still said, on no line.
  EXPECT_EQ(plain[2]["line"], 0);
  EXPECT_TRUE(ParseDiagnostics("").empty());
}

TEST(Diagnostics, ACheckThatPassesKeepsItsWarningsAlone) {
  const std::string out =
      "warning: 77:1: this `allow` stands above the `masquerade` at "
      "line 88\n"
      "ok\n";
  const auto passed = CheckDiagnostics(0, out);
  ASSERT_EQ(passed.size(), 1U);
  EXPECT_EQ(passed[0]["severity"], "warning");
  EXPECT_EQ(passed[0]["line"], 77);
  // A failed check keeps everything it said.
  EXPECT_EQ(CheckDiagnostics(1, "error: 3:1: x\nwarning: 4:1: y\n").size(),
            2U);
  EXPECT_TRUE(CheckDiagnostics(0, "ok\n").empty());
}

TEST(Diagnostics, CheckPolicyTextSaysTheWarningsOfAPolicyThatCompiles) {
  const auto scratch = fs::path(::testing::TempDir()) / "check_warns";
  PolicyTools tools{
      .run = [](const std::vector<std::string>&) {
        return ToolResult{.rc = 0,
                          .out = "warning: 5:1: names no destination\n"
                                 "ok\n"};
      },
      .fwl = "fwl",
      .scratch_dir = scratch.string()};
  const auto r = CheckPolicyText(tools, "@xdp(lan)\nallow\n");
  EXPECT_TRUE(r.value("ok", false));
  ASSERT_EQ(r["diagnostics"].size(), 1U);
  EXPECT_EQ(r["diagnostics"][0]["severity"], "warning");
  EXPECT_EQ(r["diagnostics"][0]["line"], 5);
}

TEST(TestOutput, CasesOraclesAndTheFailingCasesOwnMessage) {
  const auto t = ParseTestOutput(
      1,
      "PASS  ssh.pkt  (SSH reaches the box)\n"
      "      spec         pass  [case well formed]\n"
      "      interpreter  pass\n"
      "      bpf          skip  [skip: not root]\n"
      "FAIL  telnet.pkt  (telnet does not)\n"
      "      spec         pass  [case well formed]\n"
      "      interpreter  fail  -- expected allow, got drop\n"
      "      bpf          fail  -- expected allow, got drop\n"
      "\n1/2 cases passed\n");
  EXPECT_EQ(t["state"], "fail");
  EXPECT_EQ(t["passed"], 1);
  EXPECT_EQ(t["total"], 2);
  EXPECT_EQ(t["cases"][0]["name"], "SSH reaches the box");
  EXPECT_TRUE(t["cases"][0]["pass"].get<bool>());
  EXPECT_EQ(t["cases"][0]["oracles"][2]["result"], "skip");
  EXPECT_EQ(t["cases"][1]["file"], "telnet.pkt");
  EXPECT_EQ(t["cases"][1]["detail"],
            "interpreter: expected allow, got drop");
  EXPECT_EQ(ParseTestOutput(0, "PASS  a.pkt  (a)\n\n1/1 cases passed\n")
                ["state"],
            "pass");
  EXPECT_EQ(ParseTestOutput(1, "error: no .pkt cases under t2\n")["state"],
            "none");
  EXPECT_EQ(ParseTestOutput(2, "Traceback ...\n")["state"], "error");
}

TEST_F(Box, WithoutACandidateTheTextIsTheLivePolicy) {
  auto owned = Make();
  auto& p = *owned;
  EXPECT_EQ(p.Text("ada"), kLive);
  const auto c = p.Candidate("ada");
  EXPECT_FALSE(c["exists"].get<bool>());
  EXPECT_FALSE(c["dirty"].get<bool>());
  EXPECT_TRUE(p.Diff("ada")["same"].get<bool>());
  EXPECT_EQ(p.Unwritable(), "");
  EXPECT_TRUE(p.Pending().is_null());
}

TEST_F(Box, SavingMakesACandidateAndNeverTouchesTheLiveFile) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "add to wan: allow tcp 8080"));
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_EQ(p.Text("ada"), kEdited);
  const auto c = p.Candidate("ada");
  EXPECT_TRUE(c["exists"].get<bool>());
  EXPECT_TRUE(c["dirty"].get<bool>());
  EXPECT_FALSE(c["stale"].get<bool>());
  EXPECT_EQ(c["edits"], json::array({"add to wan: allow tcp 8080"}));
  const auto d = p.Diff("ada");
  EXPECT_EQ(d["added"], 1);
  EXPECT_EQ(d["removed"], 0);
  // fd was asked nothing and nothing was locked.
  EXPECT_TRUE(asked_.empty());
  EXPECT_TRUE(lock_held_by_.empty());
}

TEST_F(Box, OneUsersCandidateIsNotAnothers) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "ada's"));
  EXPECT_EQ(p.Text("ole"), kLive);
  EXPECT_FALSE(p.Candidate("ole")["exists"].get<bool>());
  ASSERT_TRUE(p.Save(kOle, std::string(kLive) + "# ole\n", "ole's"));
  EXPECT_EQ(p.Text("ada"), kEdited);
  EXPECT_EQ(p.Candidate("ole")["edits"], json::array({"ole's"}));
  ASSERT_TRUE(p.Discard(kOle));
  EXPECT_EQ(p.Text("ole"), kLive);
  EXPECT_EQ(p.Text("ada"), kEdited);
  // A name is a directory here, whatever it is.
  ASSERT_TRUE(p.Save(Who{"../../etc", "admin", ""}, "x\n", ""));
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_FALSE(fs::exists(root_ / "etc" / "policy.fw"));
  EXPECT_EQ(p.Text("../../etc"), "x\n");
}

TEST_F(Box, AViewerChangesNothingWhateverItAsks) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  for (const auto& refused :
       {p.Save(kVic, "anything\n", "").error(),
        p.SaveTest(kVic, "a.pkt", "x").error(), p.Discard(kVic).error(),
        p.Rebase(kVic).error(), p.Apply(kVic, 5, {}).error(),
        p.Confirm(kVic).error(), p.Revert(kVic).error(),
        p.Extend(kVic, 5).error()}) {
    EXPECT_NE(refused.find("may not change anything"), std::string::npos)
        << refused;
  }
  EXPECT_FALSE(p.Candidate("vic")["exists"].get<bool>());
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_TRUE(asked_.empty());
  const auto r = p.Review(kVic);
  EXPECT_FALSE(r["can_apply"].get<bool>());
  EXPECT_FALSE(r["may_change"].get<bool>());
  // And a role nobody defined is not an operator.
  EXPECT_FALSE(p.Save(Who{"x", "superuser", ""}, "y\n", "").has_value());
}

TEST_F(Box, TheHappyPath) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kOle, kEdited, "add to wan: allow tcp 8080"));
  const auto review = p.Review(kOle);
  EXPECT_TRUE(review["can_apply"].get<bool>()) << review["why_not"];
  EXPECT_TRUE(review["check"]["ok"].get<bool>());
  EXPECT_EQ(review["test"]["state"], "none");
  // The compiler read the candidate, never the live file.
  ASSERT_FALSE(checked_.empty());
  EXPECT_EQ(checked_.back(), kEdited);
  for (const auto& argv : ran_) {
    EXPECT_NE(argv[2], Source().string());
  }

  const auto applied = p.Apply(kOle, 5, json{{"conns", 12}});
  ASSERT_TRUE(applied.has_value()) << applied.error();
  EXPECT_EQ((*applied)["state"], "unconfirmed");
  EXPECT_EQ((*applied)["window_s"], 300);
  EXPECT_EQ((*applied)["revert_to"], "v1");
  EXPECT_EQ((*applied)["user"], "ole");
  EXPECT_EQ((*applied)["summary"], "add to wan: allow tcp 8080");
  // Now, and only now, the live file is the candidate, fd was asked
  // for a confirmed reload with the window, and the CLI's lock is
  // held in the user's name with the way back recorded.
  EXPECT_EQ(Read(Source()), kEdited);
  EXPECT_EQ(Asked(asked_, 17), 1);
  EXPECT_EQ(json::parse(asked_.back().second)["minutes"], 5);
  EXPECT_EQ(lock_held_by_, "ui:ole");
  EXPECT_EQ(p.Pending()["id"], (*applied)["id"]);
  // A second change waits for the first.
  ASSERT_TRUE(p.Save(kAda, std::string(kEdited) + "# more\n", "more"));
  EXPECT_NE(p.Apply(kAda, 5, {}).error().find("unconfirmed"),
            std::string::npos);

  now_ += 30;
  p.Tick(Status());
  EXPECT_TRUE(p.Pending().is_object());

  const auto confirmed = p.Confirm(kAda);
  ASSERT_TRUE(confirmed.has_value()) << confirmed.error();
  EXPECT_EQ((*confirmed)["state"], "confirmed");
  EXPECT_EQ((*confirmed)["ended_by"], "ada");
  EXPECT_EQ(Asked(asked_, 18), 1);
  EXPECT_TRUE(p.Pending().is_null());
  EXPECT_TRUE(lock_held_by_.empty());
  EXPECT_EQ(Read(Source()), kEdited);
  // It is the policy now: its author's candidate is gone.
  EXPECT_FALSE(p.Candidate("ole")["exists"].get<bool>());

  // The record says who did what, from where, newest first.
  const auto log = p.Log(10);
  ASSERT_EQ(log.size(), 2U);
  EXPECT_EQ(log[0]["action"], "confirmed");
  EXPECT_EQ(log[0]["who"], "ada");
  EXPECT_EQ(log[1]["action"], "applied");
  EXPECT_EQ(log[1]["who"], "ole");
  EXPECT_EQ(log[1]["from"], "192.0.2.8");
  ASSERT_EQ(journal_.size(), 2U);
  EXPECT_NE(journal_[0].find("applied by 'ole' (operator) from 192.0.2.8"),
            std::string::npos);
  // And the change itself can be read back, with its diff.
  const auto change = p.Change((*applied)["id"]);
  EXPECT_EQ(change["state"], "confirmed");
  EXPECT_EQ(change["diff"]["added"], 1);
  EXPECT_EQ(change["baseline"]["conns"], 12);
  EXPECT_TRUE(p.Change("nope").is_null());
}

TEST_F(Box, ACandidateThatDoesNotCompileIsNeverApplied) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, std::string(kLive) + "BROKEN\n", "typo"));
  const auto r = p.Review(kAda);
  EXPECT_FALSE(r["can_apply"].get<bool>());
  EXPECT_EQ(r["why_not"], "the candidate does not compile");
  // The compiler's own words, with its line.
  EXPECT_EQ(r["check"]["diagnostics"][0]["line"], 3);
  EXPECT_NE(r["check"]["diagnostics"][0]["message"]
                .get<std::string>()
                .find("unexpected `BROKEN`"),
            std::string::npos);
  // Tests are not run against something that is not a policy.
  EXPECT_EQ(r["test"]["state"], "skipped");
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_FALSE(applied.has_value());
  EXPECT_EQ(applied.error(), "the candidate does not compile");
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_TRUE(asked_.empty());
  EXPECT_TRUE(lock_held_by_.empty());
  EXPECT_TRUE(p.Log(10).empty());
}

TEST_F(Box, ACandidateThatFailsItsTestsIsNeverApplied) {
  Write(Source().parent_path() / "tests" / "ssh.pkt", "name: ssh\n");
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  EXPECT_EQ(p.Test("ada")["state"], "pass");
  // A new test in the candidate that the candidate fails.
  ASSERT_TRUE(p.SaveTest(kAda, "telnet.pkt", "name: telnet\nFAIL\n"));
  const auto r = p.Review(kAda);
  EXPECT_EQ(r["test"]["state"], "fail");
  EXPECT_EQ(r["test"]["total"], 2);
  EXPECT_FALSE(r["can_apply"].get<bool>());
  EXPECT_EQ(p.Apply(kAda, 5, {}).error(), "the candidate fails its tests");
  EXPECT_EQ(Read(Source()), kLive);
  // The live tests were not touched by a candidate's.
  EXPECT_FALSE(fs::exists(Source().parent_path() / "tests" / "telnet.pkt"));
  // Fixed, it applies, and its tests go live with it.
  ASSERT_TRUE(p.SaveTest(kAda, "telnet.pkt", "name: telnet\n"));
  ASSERT_TRUE(p.Apply(kAda, 5, {}).has_value());
  EXPECT_TRUE(fs::exists(Source().parent_path() / "tests" / "telnet.pkt"));
  // And a revert takes the new test away again.
  ASSERT_TRUE(p.Revert(kAda).has_value());
  EXPECT_FALSE(fs::exists(Source().parent_path() / "tests" / "telnet.pkt"));
  EXPECT_TRUE(fs::exists(Source().parent_path() / "tests" / "ssh.pkt"));
  EXPECT_FALSE(p.SaveTest(kAda, "../evil.pkt", "x").has_value());
  EXPECT_FALSE(p.SaveTest(kAda, "noext", "x").has_value());
}

TEST_F(Box, NothingToApplyAndWindowsOutOfRangeAreRefused) {
  auto owned = Make();
  auto& p = *owned;
  EXPECT_NE(p.Apply(kAda, 5, {}).error().find("nothing to apply"),
            std::string::npos);
  ASSERT_TRUE(p.Save(kAda, kLive, ""));
  EXPECT_NE(p.Apply(kAda, 5, {}).error().find("nothing to apply"),
            std::string::npos);
  ASSERT_TRUE(p.Save(kAda, kEdited, ""));
  EXPECT_NE(p.Apply(kAda, 0, {}).error().find("1 to 1440"),
            std::string::npos);
  EXPECT_FALSE(p.Apply(kAda, 1441, {}).has_value());
  EXPECT_TRUE(asked_.empty());
  EXPECT_NE(p.Confirm(kAda).error().find("no change is waiting"),
            std::string::npos);
  EXPECT_FALSE(p.Revert(kAda).has_value());
  EXPECT_FALSE(p.Extend(kAda, 5).has_value());
}

TEST_F(Box, APolicyChangedElsewhereMakesTheCandidateStale) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  // Somebody used the CLI.
  Write(Source(), std::string(kLive) + "# from the CLI\n");
  EXPECT_TRUE(p.Candidate("ada")["stale"].get<bool>());
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_FALSE(applied.has_value());
  EXPECT_NE(applied.error().find("changed since this candidate"),
            std::string::npos);
  EXPECT_NE(Read(Source()).find("from the CLI"), std::string::npos);
  // Rebased, the diff is against what is there now, and it applies.
  ASSERT_TRUE(p.Rebase(kAda));
  EXPECT_FALSE(p.Candidate("ada")["stale"].get<bool>());
  EXPECT_EQ(p.Diff("ada")["removed"], 1);
  EXPECT_TRUE(p.Apply(kAda, 5, {}).has_value());
}

TEST_F(Box, AHeldConfigureLockRefusesTheApply) {
  auto owned = Make();
  auto& p = *owned;
  lock_held_by_ = "karl";
  lock_session_ = "cli-session";
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_FALSE(applied.has_value());
  EXPECT_EQ(applied.error(), "configure is held by karl");
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_TRUE(asked_.empty());
  EXPECT_EQ(lock_held_by_, "karl");
}

TEST_F(Box, WhatFdRefusesIsPutBack) {
  auto owned = Make();
  auto& p = *owned;
  fd_refuses_ = true;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_FALSE(applied.has_value());
  EXPECT_NE(applied.error().find("the kernel verifier refused it"),
            std::string::npos);
  EXPECT_NE(applied.error().find("previous policy is still running"),
            std::string::npos);
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_TRUE(lock_held_by_.empty());
  EXPECT_TRUE(p.Pending().is_null());
  // The candidate is still there to be fixed.
  EXPECT_EQ(p.Text("ada"), kEdited);
}

TEST_F(Box, AWindowWithNoWayBackIsTakenDownAtOnce) {
  // fd's own file watcher loaded the candidate first: the way back fd
  // recorded is the candidate itself.
  auto owned = Make();
  auto& p = *owned;
  watcher_raced_ = true;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_FALSE(applied.has_value());
  EXPECT_NE(applied.error().find("nothing to revert to"),
            std::string::npos);
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_EQ(loaded_, kLive);
  EXPECT_FALSE(armed_);
  EXPECT_TRUE(p.Pending().is_null());
  EXPECT_TRUE(lock_held_by_.empty());
}

TEST_F(Box, RevertNowPutsThePreviousPolicyBackAndKeepsTheCandidate) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  ASSERT_TRUE(p.Apply(kAda, 5, {}).has_value());
  const auto reverted = p.Revert(kOle);
  ASSERT_TRUE(reverted.has_value()) << reverted.error();
  EXPECT_EQ((*reverted)["state"], "reverted");
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_EQ(loaded_, kLive);
  EXPECT_FALSE(armed_);
  // One request, fd's own revert, in the name of who asked: no
  // disarm-then-load for a client to get wrong.
  EXPECT_EQ(Asked(asked_, 32), 1);
  EXPECT_EQ(Asked(asked_, 18), 0);
  EXPECT_EQ(Asked(asked_, 28), 0);
  EXPECT_EQ(json::parse(asked_.back().second)["who"], "ole");
  EXPECT_TRUE(lock_held_by_.empty());
  EXPECT_TRUE(p.Pending().is_null());
  EXPECT_EQ(p.Text("ada"), kEdited);
  EXPECT_TRUE(p.Candidate("ada")["dirty"].get<bool>());
  EXPECT_EQ(p.Log(1)[0]["action"], "reverted");
  EXPECT_EQ(p.Log(1)[0]["who"], "ole");
}

TEST_F(Box, ARevertFdCannotDoSaysTheChangeIsStillRunning) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  ASSERT_TRUE(p.Apply(kAda, 5, {}).has_value());
  bundle_gone_ = true;
  const auto reverted = p.Revert(kAda);
  ASSERT_FALSE(reverted.has_value());
  EXPECT_NE(reverted.error().find("THE CHANGE IS STILL RUNNING"),
            std::string::npos);
  EXPECT_NE(reverted.error().find("no longer on disk"), std::string::npos);
  EXPECT_NE(reverted.error().find("einheit-f rollback now"),
            std::string::npos);
  // Nothing was pretended: the change is still pending, still loaded,
  // and the file still holds its text.
  EXPECT_TRUE(p.Pending().is_object());
  EXPECT_EQ(loaded_, kEdited);
  EXPECT_EQ(Read(Source()), kEdited);
}

TEST_F(Box, FdIsToldWhoseChangeItIsAndWhatTheFilesWere) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "open 8080"));
  ASSERT_TRUE(p.SaveTest(kAda, "new.pkt", "case\n"));
  const auto applied = p.Apply(kAda, 7, {});
  ASSERT_TRUE(applied.has_value()) << applied.error();
  EXPECT_EQ(applied_["minutes"], 7);
  EXPECT_EQ(applied_["who"], "ada");
  EXPECT_EQ(applied_["from"], "console 192.0.2.7");
  EXPECT_EQ(applied_["summary"], "open 8080");
  EXPECT_EQ(applied_["id"], (*applied)["id"]);
  // The text itself goes to fd, which is the one to write it: the
  // policy, and the test the change adds.
  const auto asked = json::parse(asked_.back().second);
  EXPECT_EQ(asked["files"][Source().string()], kEdited);
  const auto added =
      (Source().parent_path() / "tests" / "new.pkt").string();
  EXPECT_EQ(asked["files"][added], "case\n");
  // What the files held is fd's own knowledge, not this client's word.
  EXPECT_FALSE(asked.contains("before"));
}

TEST_F(Box, AChangeMadeOnTheCliIsTakenUpAndConfirmedHere) {
  auto owned = Make();
  auto& p = *owned;
  // `einheit-f commit confirmed` on the box: fd holds a window this
  // console did not open.
  armed_ = true;
  applied_ = {{"id", "cli-77"}};
  json status = Status();
  status["policy_pending"] = "v9";
  status["policy_revert_to"] = "v8";
  status["policy_revert_in_s"] = 240;
  status["policy_window_s"] = 300;
  status["policy_pending_by"] = "kim";
  status["policy_pending_from"] = "cli";
  status["policy_pending_summary"] = "add to wan: allow tcp 443";
  status["policy_pending_id"] = "cli-77";
  p.Tick(status);
  const auto pending = p.Pending();
  ASSERT_TRUE(pending.is_object());
  EXPECT_EQ(pending["foreign"], true);
  EXPECT_EQ(pending["user"], "kim");
  EXPECT_EQ(pending["from"], "cli");
  EXPECT_EQ(pending["summary"], "add to wan: allow tcp 443");
  EXPECT_EQ(pending["deadline_s"], now_ + 240);
  // It is the one pending change of the box: nothing else is applied
  // over it.
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto blocked = p.Apply(kAda, 5, {});
  ASSERT_FALSE(blocked.has_value());
  EXPECT_NE(blocked.error().find("another change is live"),
            std::string::npos);
  // A second tick does not take it up twice.
  p.Tick(status);
  EXPECT_EQ(p.Log(10).size(), 1U);
  // Extended and confirmed from the page, like any other.
  ASSERT_TRUE(p.Extend(kOle, 20).has_value());
  EXPECT_EQ(Asked(asked_, 33), 1);
  const auto confirmed = p.Confirm(kOle);
  ASSERT_TRUE(confirmed.has_value()) << confirmed.error();
  EXPECT_EQ(Asked(asked_, 18), 1);
  EXPECT_TRUE(p.Pending().is_null());
  // Ada's candidate is hers and was not the CLI's change.
  EXPECT_EQ(p.Text("ada"), kEdited);
  EXPECT_EQ(p.Log(1)[0]["action"], "confirmed");
  EXPECT_EQ(p.Log(1)[0]["who"], "ole");
}

TEST_F(Box, AChangeMadeOnTheCliCanBeRevertedHere) {
  auto owned = Make();
  auto& p = *owned;
  armed_ = true;
  applied_ = {{"id", "cli-78"}};
  json status = Status();
  status["policy_revert_in_s"] = 100;
  status["policy_pending_by"] = "kim";
  status["policy_pending_id"] = "cli-78";
  p.Tick(status);
  ASSERT_TRUE(p.Pending().is_object());
  const auto reverted = p.Revert(kAda);
  ASSERT_TRUE(reverted.has_value()) << reverted.error();
  EXPECT_EQ(Asked(asked_, 32), 1);
  EXPECT_TRUE(p.Pending().is_null());
  // The console held no text of it and wrote none.
  EXPECT_EQ(Read(Source()), kLive);
}

TEST_F(Box, ARevertOnTheCliIsRecordedAsOneWithWhoDidIt) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto applied = *p.Apply(kAda, 5, {});
  now_ += 10;
  // `einheit-f rollback now` by kim: fd reverted and put the file back.
  Write(Source(), kLive);
  loaded_ = kLive;
  armed_ = false;
  last_ = {{"state", "reverted"}, {"id", applied["id"]},
           {"ended_by", "kim"}};
  p.Tick(Status());
  EXPECT_TRUE(p.Pending().is_null());
  EXPECT_EQ(p.Log(1)[0]["action"], "reverted");
  EXPECT_EQ(p.Log(1)[0]["who"], "kim");
  // What was tried is still its author's to look at.
  EXPECT_EQ(p.Text("ada"), kEdited);
  EXPECT_TRUE(lock_held_by_.empty());
}

TEST_F(Box, AWindowThatRunsOutPutsTheFileBackToo) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  ASSERT_TRUE(p.Apply(kAda, 1, {}).has_value());
  // A status read just before the apply is about the box as it was.
  p.Tick(json{{"connected", true}, {"policy_unconfirmed", false}});
  EXPECT_TRUE(p.Pending().is_object());
  // fd not answering says nothing either way.
  now_ += 30;
  p.Tick(json{{"connected", false}});
  EXPECT_TRUE(p.Pending().is_object());
  // The minute passes; fd reverts by itself, files and all.
  now_ += 40;
  FdDeadline();
  p.Tick(Status());
  EXPECT_TRUE(p.Pending().is_null());
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_TRUE(lock_held_by_.empty());
  const auto log = p.Log(1);
  EXPECT_EQ(log[0]["action"], "expired");
  EXPECT_EQ(log[0]["who"], "fd");
  EXPECT_NE(log[0]["summary"].get<std::string>().find(
                "not confirmed in time"),
            std::string::npos);
  // What was tried is still its author's to look at and fix.
  EXPECT_EQ(p.Text("ada"), kEdited);
  // And nothing more happens on the next tick.
  p.Tick(Status());
  EXPECT_EQ(p.Log(10).size(), 2U);
}

TEST_F(Box, AStatusAskedBeforeTheApplyEndsNothingHoweverLateItIsRead) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto asked = now_ - 1;
  ASSERT_TRUE(p.Apply(kAda, 5, {}).has_value());
  // fd was busy loading a large policy: the sampler's status, asked
  // before the apply, is only looked at seconds after it.
  now_ += 6;
  p.Tick(json{{"connected", true}, {"policy_unconfirmed", false}}, asked);
  ASSERT_TRUE(p.Pending().is_object());
  EXPECT_EQ(p.Log(1)[0]["action"], "applied");
  EXPECT_EQ(Read(Source()), kEdited);
  // One asked after it does.
  armed_ = false;
  p.Tick(Status(), now_);
  EXPECT_TRUE(p.Pending().is_null());
  EXPECT_EQ(p.Log(1)[0]["action"], "confirmed");
}

TEST_F(Box, AConfirmOnTheCliIsSeenAndRecordedAsOne) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  ASSERT_TRUE(p.Apply(kAda, 5, {}).has_value());
  now_ += 10;
  // `einheit-f confirm firewall`: disarmed, the change still loaded.
  armed_ = false;
  p.Tick(Status());
  EXPECT_TRUE(p.Pending().is_null());
  EXPECT_EQ(Read(Source()), kEdited);
  EXPECT_EQ(p.Log(1)[0]["action"], "confirmed");
  EXPECT_EQ(p.Log(1)[0]["who"], "einheit-f");
  EXPECT_FALSE(p.Candidate("ada")["exists"].get<bool>());
}

TEST_F(Box, ExtendStartsTheClockAgainWithTheSameWayBack) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto applied = *p.Apply(kAda, 1, {});
  now_ += 50;
  const auto extended = p.Extend(kOle, 10);
  ASSERT_TRUE(extended.has_value()) << extended.error();
  EXPECT_EQ((*extended)["window_s"], 600);
  EXPECT_EQ((*extended)["deadline_s"], now_ + 600);
  EXPECT_EQ((*extended)["revert_to"], "v1");
  EXPECT_EQ((*extended)["id"], applied["id"]);
  // The deadline moved and nothing was compiled again.
  EXPECT_EQ(Asked(asked_, 17), 1);
  EXPECT_EQ(Asked(asked_, 33), 1);
  EXPECT_EQ(json::parse(asked_.back().second)["minutes"], 10);
  EXPECT_EQ(p.Change(applied["id"])["events"].size(), 2U);
  EXPECT_EQ(p.Log(1)[0]["action"], "extended");
}

TEST_F(Box, APendingChangeSurvivesTheDashboardRestarting) {
  std::string id;
  {
    auto owned = Make();
    auto& p = *owned;
    ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
    id = (*p.Apply(kAda, 5, {}))["id"];
  }
  // The process is gone and with it the lock's holder.
  lock_held_by_.clear();
  lock_session_.clear();
  auto again_owned = Make();
  auto& again = *again_owned;
  EXPECT_EQ(again.Pending()["id"], id);
  EXPECT_EQ(lock_held_by_, "ui:ada");
  ASSERT_TRUE(again.Revert(kAda).has_value());
  EXPECT_EQ(Read(Source()), kLive);
}

TEST_F(Box, ASecondDashboardOnTheSameStateLooksAndDoesNotTouch) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  ASSERT_TRUE(p.Apply(kAda, 1, {}).has_value());
  auto second_owned = Make();
  auto& second = *second_owned;
  EXPECT_NE(second.Unwritable().find("another dashboard process"),
            std::string::npos);
  // It sees the pending change and what the first one did.
  EXPECT_TRUE(second.Pending().is_object());
  EXPECT_EQ(second.Log(5).size(), 1U);
  // The window runs out. Both are told; one acts, once.
  now_ += 70;
  armed_ = false;
  loaded_ = kLive;
  second.Tick(Status());
  EXPECT_TRUE(p.Pending().is_object());
  p.Tick(Status());
  second.Tick(Status());
  EXPECT_EQ(p.Log(10).size(), 2U);
  EXPECT_EQ(p.Log(1)[0]["action"], "expired");
  // The first one goes away: the second takes over at its next tick,
  // as a dashboard restarted while the old process was still exiting.
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  auto third_owned = Make();
  EXPECT_NE(third_owned->Unwritable().find("another dashboard process"),
            std::string::npos);
  owned.reset();
  second_owned.reset();
  third_owned->Tick(Status());
  EXPECT_EQ(third_owned->Unwritable(), "");
  EXPECT_TRUE(third_owned->Save(kAda, kEdited, "y").has_value());
  owned = Make();
  second_owned = Make();
  auto& not_owner = *owned;
  for (const auto& refused :
       {not_owner.Save(kAda, "y\n", "").error(),
        not_owner.Discard(kAda).error(), not_owner.Confirm(kAda).error(),
        not_owner.Apply(kAda, 5, {}).error()}) {
    EXPECT_NE(refused.find("another dashboard process"), std::string::npos);
  }
}

TEST_F(Box, ThingsThatAreNotPolicyChangesAreOnTheRecordToo) {
  auto owned = Make();
  auto& p = *owned;
  p.Record(kOle, "table forget", "banned 203.0.113.9");
  const auto log = p.Log(5);
  ASSERT_EQ(log.size(), 1U);
  EXPECT_EQ(log[0]["action"], "table forget");
  EXPECT_EQ(log[0]["who"], "ole");
  EXPECT_EQ(log[0]["summary"], "banned 203.0.113.9");
  EXPECT_EQ(log[0]["when_s"], now_);
}

TEST_F(Box, APolicyFileThisProcessMayNotWriteIsStillChangedThroughFd) {
  auto owned = Make();
  auto& p = *owned;
  // As on a packaged box: the file and its directory are root's, and
  // the console is not root. (Skipped where the test itself is root,
  // which no mode stops.)
  fs::permissions(Source(), fs::perms::owner_read);
  fs::permissions(Source().parent_path(),
                  fs::perms::owner_read | fs::perms::owner_exec);
  EXPECT_EQ(p.Unwritable(), "");
  ASSERT_TRUE(p.Save(kAda, kEdited, "open 8080"));
  const bool root = ::geteuid() == 0;
  if (!root) {
    // The console's own write would fail here, so an apply that
    // reaches fd proves the text went over the socket.
    std::ofstream probe(Source(), std::ios::app);
    EXPECT_FALSE(probe.good());
  }
  fs::permissions(Source().parent_path(), fs::perms::owner_all);
  fs::permissions(Source(), fs::perms::owner_read | fs::perms::owner_write);
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_TRUE(applied.has_value()) << applied.error();
  EXPECT_EQ(json::parse(asked_.back().second)["files"][Source().string()],
            kEdited);
}

TEST_F(Box, AnApplyWritesNothingOutsideTheStateDirectory) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "open 8080"));
  ASSERT_TRUE(p.SaveTest(kAda, "new.pkt", "case\n"));
  // An fd that takes the request and writes nothing: whatever is on
  // disk outside the state directory afterwards, this process wrote.
  fd_refuses_ = true;
  EXPECT_FALSE(p.Apply(kAda, 5, {}).has_value());
  EXPECT_EQ(Read(Source()), kLive);
  EXPECT_FALSE(fs::exists(Source().parent_path() / "tests" / "new.pkt"));
  for (const auto& e : fs::recursive_directory_iterator(root_)) {
    if (!e.is_regular_file()) continue;
    const auto rel = fs::relative(e.path(), root_).string();
    EXPECT_TRUE(rel.starts_with("state/") || rel == "etc/rules.fw")
        << rel << " was written outside the state directory";
  }
}

TEST_F(Box, ABoxWithNoPolicySourceSaysSo) {
  auto owned = Make();
  PolicyChanges none(
      ChangeConfig{.state_dir = (root_ / "other-state").string()}, {});
  EXPECT_NE(none.Unwritable().find("has not said which file"),
            std::string::npos);
  EXPECT_FALSE(none.Save(kAda, "x\n", "").has_value());
}

TEST(Diff, ALineThatMovedIsMarkedAsAMoveOnBothSides) {
  json rows = json::array(
      {{{"kind", "del"}, {"a", 3}, {"b", 0}, {"text", "allow if x"}},
       {{"kind", "ctx"}, {"a", 4}, {"b", 3}, {"text", "allow if y"}},
       {{"kind", "add"}, {"a", 0}, {"b", 4}, {"text", "allow if x"}},
       {{"kind", "add"}, {"a", 0}, {"b", 5}, {"text", "allow if z"}},
       {{"kind", "del"}, {"a", 7}, {"b", 0}, {"text", ""}},
       {{"kind", "add"}, {"a", 0}, {"b", 8}, {"text", ""}}});
  MarkMoves(&rows);
  EXPECT_TRUE(rows[0]["moved"].get<bool>());
  EXPECT_FALSE(rows[1]["moved"].get<bool>());
  EXPECT_TRUE(rows[2]["moved"].get<bool>());
  // New text is an addition, and an empty line is nobody's move.
  EXPECT_FALSE(rows[3]["moved"].get<bool>());
  EXPECT_FALSE(rows[4]["moved"].get<bool>());
  EXPECT_FALSE(rows[5]["moved"].get<bool>());
}

}  // namespace
// -- the box's change rules ---------------------------------------------

TEST_F(Box, WithNoRulesTheReviewAsksForNothingAndOffersTheUsualWindows) {
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto r = p.Review(kAda);
  EXPECT_TRUE(r["can_apply"].get<bool>());
  EXPECT_EQ(r["needs"], (json{{"ack", false},
                              {"comment", false},
                              {"reason", false}}));
  EXPECT_EQ(r["rules"]["tests"], "override");
  EXPECT_FALSE(r["tests_off"].get<bool>());
  ASSERT_FALSE(r["windows"].empty());
  bool five = false;
  for (const auto& w : r["windows"]) {
    five = five || (w["minutes"] == 5 && w["selected"].get<bool>());
  }
  EXPECT_TRUE(five);
  // And an apply that says nothing is applied, as it always was. fd is
  // told what the change went through.
  ApplyAsk ask;
  const auto applied = p.Apply(kAda, ask, {});
  ASSERT_TRUE(applied.has_value()) << applied.error();
  EXPECT_EQ(applied_["minutes"], 5);
  EXPECT_EQ(applied_["evidence"]["tests"], "none");
  EXPECT_FALSE(applied_["evidence"]["reviewed"].get<bool>());
  EXPECT_FALSE(applied_.contains("comment"));
}

TEST_F(Box, ReviewOnWantsThePageServedAndTheBoxTicked) {
  SetRules("review: on\n");
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  EXPECT_TRUE(p.Review(kAda)["needs"]["ack"].get<bool>());
  ApplyAsk ask;
  // Nothing said.
  auto no = p.Apply(kAda, ask, {});
  ASSERT_FALSE(no.has_value());
  EXPECT_NE(no.error().find("change rule `review: on`"), std::string::npos)
      << no.error();
  EXPECT_NE(no.error().find("set change-rule review"), std::string::npos);
  // The tick alone, from a request that was never served the page.
  ask.ack = true;
  EXPECT_FALSE(p.Apply(kAda, ask, {}).has_value());
  // The page alone, and no tick.
  p.MarkReviewed(kAda);
  EXPECT_TRUE(p.WasReviewed("ada"));
  ask.ack = false;
  EXPECT_FALSE(p.Apply(kAda, ask, {}).has_value());
  // An edit after the page was served: the diff is another diff.
  ASSERT_TRUE(p.Save(kAda, std::string(kEdited) + "# more\n", "y"));
  EXPECT_FALSE(p.WasReviewed("ada"));
  ask.ack = true;
  EXPECT_FALSE(p.Apply(kAda, ask, {}).has_value());
  // Somebody else's look is not this user's.
  p.MarkReviewed(kOle);
  EXPECT_FALSE(p.Apply(kAda, ask, {}).has_value());
  EXPECT_TRUE(asked_.empty());
  EXPECT_EQ(Read(Source()), kLive);
  // Served and ticked.
  p.MarkReviewed(kAda);
  const auto ok = p.Apply(kAda, ask, {});
  ASSERT_TRUE(ok.has_value()) << ok.error();
  EXPECT_TRUE(applied_["evidence"]["reviewed"].get<bool>());
}

TEST_F(Box, ACommentIsRequiredKeptAndSentToFd) {
  SetRules("comment: on\n");
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  EXPECT_TRUE(p.Review(kAda)["needs"]["comment"].get<bool>());
  ApplyAsk ask;
  ask.comment = "   ";
  const auto no = p.Apply(kAda, ask, {});
  ASSERT_FALSE(no.has_value());
  EXPECT_NE(no.error().find("change rule `comment: on`"), std::string::npos);
  EXPECT_TRUE(asked_.empty());
  ask.comment = "open 8443 for the new proxy";
  const auto applied = p.Apply(kAda, ask, {});
  ASSERT_TRUE(applied.has_value()) << applied.error();
  EXPECT_EQ(applied_["comment"], "open 8443 for the new proxy");
  EXPECT_EQ((*applied)["comment"], "open 8443 for the new proxy");
  const auto change = p.Change((*applied)["id"]);
  EXPECT_EQ(change["comment"], "open 8443 for the new proxy");
  // And the record says it.
  EXPECT_NE(p.Log(1)[0]["summary"].get<std::string>().find(
                "(open 8443 for the new proxy)"),
            std::string::npos);
}

TEST_F(Box, TheWindowIsHeldToTheBoxsRangeAndDefaultsToItsDefault) {
  SetRules("confirm-min: 3\nconfirm-default: 12\nconfirm-max: 20\n");
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  std::vector<int> offered;
  for (const auto& w : p.Review(kAda)["windows"]) {
    offered.push_back(w["minutes"]);
  }
  EXPECT_EQ(offered, (std::vector<int>{3, 5, 10, 12, 20}));
  ApplyAsk ask;
  ask.minutes = 2;
  auto no = p.Apply(kAda, ask, {});
  ASSERT_FALSE(no.has_value());
  EXPECT_NE(no.error().find("change rule `confirm-min: 3`"),
            std::string::npos)
      << no.error();
  ask.minutes = 30;
  no = p.Apply(kAda, ask, {});
  ASSERT_FALSE(no.has_value());
  EXPECT_NE(no.error().find("change rule `confirm-max: 20`"),
            std::string::npos);
  EXPECT_TRUE(asked_.empty());
  // No window named: the box's.
  ask.minutes = 0;
  ASSERT_TRUE(p.Apply(kAda, ask, {}).has_value());
  EXPECT_EQ(applied_["minutes"], 12);
}

TEST_F(Box, FailingTestsAreOverriddenOnlyWithAReasonAndOnlyWhereTheRuleSays) {
  Write(Source().parent_path() / "tests" / "ssh.pkt", "name: ssh\nFAIL\n");
  ApplyAsk with_reason;
  with_reason.override_tests = true;
  with_reason.reason = "ssh.pkt pins the old management address";
  {
    // No rule set: the console applies no failing policy, whatever a
    // request says. As before the rules existed.
    auto owned = Make();
    auto& p = *owned;
    ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
    const auto r = p.Review(kAda);
    EXPECT_FALSE(r["can_apply"].get<bool>());
    EXPECT_FALSE(r["needs"]["reason"].get<bool>());
    EXPECT_EQ(p.Apply(kAda, with_reason, {}).error(),
              "the candidate fails its tests");
  }
  fs::remove_all(State());
  SetRules("tests: must-pass\n");
  {
    auto owned = Make();
    auto& p = *owned;
    ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
    const auto r = p.Review(kAda);
    EXPECT_FALSE(r["can_apply"].get<bool>());
    // The refusal names the rule, and ends where the page's sentence
    // goes on.
    const auto why = r["why_not"].get<std::string>();
    EXPECT_NE(why.find("change rule `tests: must-pass`"), std::string::npos)
        << why;
    EXPECT_NE(why.back(), '.');
    EXPECT_FALSE(p.Apply(kAda, with_reason, {}).has_value());
  }
  fs::remove_all(State());
  SetRules("tests: override-reason\n");
  {
    auto owned = Make();
    auto& p = *owned;
    ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
    const auto r = p.Review(kAda);
    EXPECT_TRUE(r["can_apply"].get<bool>());
    EXPECT_TRUE(r["needs"]["reason"].get<bool>());
    // Not asked to override: refused.
    auto no = p.Apply(kAda, ApplyAsk{}, {});
    ASSERT_FALSE(no.has_value());
    EXPECT_NE(no.error().find("change rule `tests: override-reason`"),
              std::string::npos);
    // Asked to, and no reason.
    ApplyAsk bare;
    bare.override_tests = true;
    no = p.Apply(kAda, bare, {});
    ASSERT_FALSE(no.has_value());
    EXPECT_NE(no.error().find("without a reason"), std::string::npos);
    EXPECT_TRUE(asked_.empty());
    const auto applied = p.Apply(kAda, with_reason, {});
    ASSERT_TRUE(applied.has_value()) << applied.error();
    EXPECT_EQ(applied_["evidence"]["tests"], "fail");
    EXPECT_TRUE(applied_["evidence"]["override_tests"].get<bool>());
    EXPECT_EQ(applied_["evidence"]["reason"],
              "ssh.pkt pins the old management address");
    EXPECT_EQ(p.Change((*applied)["id"])["override_reason"],
              "ssh.pkt pins the old management address");
    EXPECT_NE(p.Log(1)[0]["summary"].get<std::string>().find(
                  "tests overridden"),
              std::string::npos);
  }
}

TEST_F(Box, WithTestsOffTheyAreNotRunAndFdIsToldSo) {
  Write(Source().parent_path() / "tests" / "ssh.pkt", "name: ssh\nFAIL\n");
  SetRules("tests: off\n");
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  ran_.clear();
  const auto r = p.Review(kAda);
  EXPECT_TRUE(r["tests_off"].get<bool>());
  EXPECT_EQ(r["test"]["state"], "skipped");
  EXPECT_TRUE(r["can_apply"].get<bool>());
  for (const auto& argv : ran_) EXPECT_NE(argv[1], "test");
  ASSERT_TRUE(p.Apply(kAda, ApplyAsk{}, {}).has_value());
  EXPECT_EQ(applied_["evidence"]["tests"], "skipped");
}

TEST_F(Box, PuttingThePolicyBackAfterAWatcherRaceIsSaidToBeARestore) {
  // fd's watcher loaded the candidate before the window could open:
  // the console confirms, writes the previous text back and reloads.
  // That reload has no window, and must not be refused for it.
  SetRules("confirm-required: on\n");
  watcher_raced_ = true;
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto applied = p.Apply(kAda, ApplyAsk{}, {});
  ASSERT_FALSE(applied.has_value());
  EXPECT_NE(applied.error().find("nothing to revert to"),
            std::string::npos);
  EXPECT_EQ(Read(Source()), kLive);
  bool restored = false;
  for (const auto& [op, payload] : asked_) {
    if (op != 4) continue;
    const auto said = json::parse(payload, nullptr, false);
    ASSERT_TRUE(said.is_object()) << payload;
    restored = said.value("restore", false);
    EXPECT_EQ(said.value("who", ""), "ada");
  }
  EXPECT_TRUE(restored);
}

TEST_F(Box, ARulesFileInErrorLetsNothingBeAppliedAndSaysWhy) {
  SetRules("review: maybe\n");
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Save(kAda, kEdited, "x"));
  const auto r = p.Review(kAda);
  EXPECT_FALSE(r["can_apply"].get<bool>());
  EXPECT_NE(r["why_not"].get<std::string>().find("cannot be read"),
            std::string::npos);
  EXPECT_FALSE(p.Apply(kAda, ApplyAsk{}, {}).has_value());
  EXPECT_TRUE(asked_.empty());
}

// ---- a policy in several files ---------------------------------------------

constexpr const char* kMain =
    "zone wan = [eth0]\n"
    "zone lan = [eth1]\n";
constexpr const char* kWan =
    "@xdp(wan)\n"
    "allow if pkt.proto == icmp\n"
    "default drop\n";
constexpr const char* kLan =
    "# the inside\n"
    "@xdp(lan)\n"
    "allow if pkt.proto == udp and pkt.dst_port == 53\n"
    "default drop\n";

// A box whose policy is the directory /etc/policy.
class DirBox : public Box {
 protected:
  void SetUp() override {
    Box::SetUp();
    fs::remove(Box::Source());
    Write(Dir() / "main.fw", kMain);
    Write(Dir() / "zones" / "wan.fw", kWan);
    Write(Dir() / "zones" / "lan.fw", kLan);
  }
  auto Dir() const -> fs::path { return root_ / "etc" / "policy"; }
  auto MakeDir() -> std::unique_ptr<PolicyChanges> {
    auto p = Make();
    p->SetSource(Dir().string());
    return p;
  }
  auto Whole() const -> std::string {
    return std::string(kMain) + kWan + kLan;
  }
};

// A rule the builder adds to lan is an edit of the whole text; it goes
// into zones/lan.fw, and the apply hands fd that file and no other.
TEST_F(DirBox, ABuilderEditLandsInItsZonesFileAndOnlyThatIsApplied) {
  auto owned = MakeDir();
  auto& p = *owned;
  EXPECT_TRUE(p.IsDirectory("ada"));
  EXPECT_EQ(p.Text("ada"), Whole());
  auto text = Whole();
  const std::string at = "default drop\n";
  text.insert(text.rfind(at), "allow if pkt.proto == tcp and "
                              "pkt.dst_port == 22\n");
  ASSERT_TRUE(p.Save(kAda, text, "add to lan: ssh"));
  const auto cand = p.Candidate("ada");
  EXPECT_EQ(cand["form"], "directory");
  json changed = json::array();
  for (const auto& f : cand["files"]) {
    if (f["changed"].get<bool>()) changed.push_back(f["name"]);
  }
  EXPECT_EQ(changed, json::array({"zones/lan.fw"}));
  const auto diff = p.Diff("ada");
  ASSERT_EQ(diff["files"].size(), 3u);
  EXPECT_EQ(diff["files"][2]["name"], "zones/lan.fw");
  EXPECT_EQ(diff["files"][2]["state"], "changed");
  EXPECT_EQ(diff["files"][2]["added"], 1);
  EXPECT_EQ(diff["files"][0]["state"], "same");
  EXPECT_FALSE(diff["reshaped"].get<bool>());
  // The check is fwl's on a copy of the directory.
  const auto check = p.Check("ada");
  EXPECT_TRUE(check["ok"].get<bool>());
  EXPECT_EQ(fs::path(ran_.back()[2]).filename(), "policy");
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_TRUE(applied) << applied.error();
  const auto ask = json::parse(asked_.back().second);
  json want_files = json::object();
  want_files[(Dir() / "zones" / "lan.fw").string()] =
      Read(Dir() / "zones" / "lan.fw");
  EXPECT_EQ(ask["files"], want_files);
  EXPECT_TRUE(ask["remove"].empty());
  EXPECT_FALSE(ask.contains("source"));
  EXPECT_EQ(Read(Dir() / "zones" / "wan.fw"), kWan);
  EXPECT_NE(Read(Dir() / "zones" / "lan.fw").find("dst_port == 22"),
            std::string::npos);
  // The record keeps the files, for a diff per file later.
  const auto record = p.Change(applied->value("id", ""));
  EXPECT_EQ(record["diff"]["files"].size(), 3u);
}

// The editor's tabs: one file at a time, a new zone file, a zone file
// taken away; main.fw is not.
TEST_F(DirBox, TheEditorSavesOneFileAndAZonesFileComesAndGoes) {
  auto owned = MakeDir();
  auto& p = *owned;
  ASSERT_TRUE(p.SaveFile(kOle, "main.fw",
                         std::string(kMain) + "zone dmz = [eth2]\n",
                         "edited main.fw"));
  ASSERT_TRUE(p.SaveFile(kOle, "zones/dmz.fw", "@xdp(dmz)\ndefault drop\n",
                         "edited zones/dmz.fw"));
  auto files = p.Files("ole");
  ASSERT_EQ(files.size(), 4u);
  EXPECT_EQ(files[3].name, "zones/dmz.fw");
  EXPECT_FALSE(p.SaveFile(kOle, "zones/../x.fw", "x", ""));
  EXPECT_FALSE(p.SaveFile(kOle, "main.fw", "", ""));
  EXPECT_FALSE(p.SaveFile(kVic, "zones/wan.fw", "x", ""));
  ASSERT_TRUE(p.SaveFile(kOle, "zones/dmz.fw", "", "removed zones/dmz.fw"));
  EXPECT_EQ(p.Files("ole").size(), 3u);
  const auto applied = p.Apply(kOle, 5, {});
  ASSERT_TRUE(applied) << applied.error();
  const auto ask = json::parse(asked_.back().second);
  EXPECT_EQ(ask["files"].size(), 1u);
  EXPECT_TRUE(ask["files"].contains((Dir() / "main.fw").string()));
}

// An edit of the whole text that the files cannot hold is refused, and
// the candidate is what it was.
TEST_F(DirBox, AnEditTheFilesCannotHoldIsRefused) {
  auto owned = MakeDir();
  auto& p = *owned;
  const auto swapped = std::string(kMain) + kLan + kWan;
  const auto saved = p.Save(kAda, swapped, "swap");
  ASSERT_FALSE(saved);
  EXPECT_NE(saved.error().find("order"), std::string::npos) << saved.error();
  EXPECT_EQ(p.Text("ada"), Whole());
}

// Split: the same text as main.fw and one file per zone, through review
// and an apply that hands fd every file, takes the one file away and
// switches the source; a revert puts the file back.
TEST_F(Box, ASplitIsAChangeThatSwitchesTheSource) {
  Write(Source(), std::string(kMain) + kWan + kLan);
  auto owned = Make();
  auto& p = *owned;
  ASSERT_TRUE(p.Split(kAda));
  EXPECT_FALSE(p.Split(kAda));
  const auto cand = p.Candidate("ada");
  EXPECT_EQ(cand["form"], "directory");
  EXPECT_TRUE(cand["dirty"].get<bool>());
  EXPECT_EQ(cand["switch_to"], (root_ / "etc" / "policy").string());
  EXPECT_EQ(cand["text"], std::string(kMain) + kWan + kLan);
  EXPECT_EQ(cand["edits"].back(),
            "split into 3 files: main.fw and one per zone");
  const auto diff = p.Diff("ada");
  EXPECT_TRUE(diff["reshaped"].get<bool>());
  EXPECT_TRUE(diff["same"].get<bool>());
  const auto review = p.Review(kAda);
  EXPECT_TRUE(review["can_apply"].get<bool>()) << review["why_not"];
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_TRUE(applied) << applied.error();
  const auto ask = json::parse(asked_.back().second);
  EXPECT_EQ(ask["source"], (root_ / "etc" / "policy").string());
  EXPECT_EQ(ask["remove"], json::array({Source().string()}));
  EXPECT_EQ(ask["files"].size(), 3u);
  EXPECT_EQ(Read(root_ / "etc" / "policy" / "zones" / "lan.fw"), kLan);
  EXPECT_FALSE(fs::exists(Source()));
  ASSERT_TRUE(p.Revert(kAda));
  EXPECT_EQ(Read(Source()), std::string(kMain) + kWan + kLan);
  EXPECT_FALSE(fs::exists(root_ / "etc" / "policy" / "main.fw"));
}

// ---- a policy directory whose main.fw imports files of any name --------

constexpr const char* kImportMain =
    "zone wan = [eth0]\n"
    "zone lan = [eth1]\n"
    "import \"office.fw\"\n"
    "import \"servers/web.fw\"  # the inside\n";

class ImportBox : public DirBox {
 protected:
  void SetUp() override {
    Box::SetUp();
    fs::remove(Box::Source());
    Write(Dir() / "main.fw", kImportMain);
    Write(Dir() / "office.fw", kWan);
    Write(Dir() / "servers" / "web.fw", kLan);
  }
  auto Names(PolicyChanges& p) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& f : p.Files("ole")) out.push_back(f.name);
    return out;
  }
};

// The files are in the order main.fw imports them, and a builder edit
// goes into the file its zone's block is in.
TEST_F(ImportBox, TheFilesAreInImportOrderAndAnEditLandsInItsFile) {
  auto owned = MakeDir();
  auto& p = *owned;
  EXPECT_EQ(Names(p), (std::vector<std::string>{"main.fw", "office.fw",
                                                "servers/web.fw"}));
  EXPECT_EQ(p.Text("ole"), std::string("zone wan = [eth0]\n"
                                       "zone lan = [eth1]\n") +
                               kWan + kLan);
  auto text = p.Text("ole");
  text.insert(text.rfind("default drop\n"),
              "allow if pkt.proto == tcp and pkt.dst_port == 22\n");
  ASSERT_TRUE(p.Save(kOle, text, "add to lan: ssh"));
  const auto cand = p.Candidate("ole");
  json changed = json::array();
  for (const auto& f : cand["files"]) {
    if (f["changed"].get<bool>()) changed.push_back(f["name"]);
  }
  EXPECT_EQ(changed, json::array({"servers/web.fw"}));
}

// New, rename and delete: each one edit, main.fw's imports in step, and
// fd handed the files and the removals at the apply.
TEST_F(ImportBox, FileActionsKeepMainsImportsInStep) {
  auto owned = MakeDir();
  auto& p = *owned;
  ASSERT_TRUE(p.FileOp(kOle, "add", "zones/dmz.fw", "",
                       "@xdp(dmz)\ndefault drop\n"));
  EXPECT_EQ(Names(p).back(), "zones/dmz.fw");
  auto main = *::f::policy::FileText(p.Files("ole"), "main.fw");
  EXPECT_TRUE(main.ends_with("import \"zones/dmz.fw\"\n")) << main;
  ASSERT_TRUE(p.FileOp(kOle, "rename", "office.fw", "zones/wan.fw", ""));
  main = *::f::policy::FileText(p.Files("ole"), "main.fw");
  EXPECT_NE(main.find("import \"zones/wan.fw\"\n"), std::string::npos);
  EXPECT_EQ(main.find("office.fw"), std::string::npos);
  EXPECT_EQ(Names(p)[1], "zones/wan.fw");
  ASSERT_TRUE(p.FileOp(kOle, "remove", "zones/dmz.fw", "", ""));
  EXPECT_EQ(Names(p), (std::vector<std::string>{"main.fw", "zones/wan.fw",
                                                "servers/web.fw"}));
  // What a file cannot be called, a file that is there, main.fw, a
  // viewer: refused, the candidate as it was.
  EXPECT_FALSE(p.FileOp(kOle, "add", "../x.fw", "", ""));
  EXPECT_FALSE(p.FileOp(kOle, "add", "servers/web.fw", "", ""));
  EXPECT_FALSE(p.FileOp(kOle, "rename", "main.fw", "x.fw", ""));
  EXPECT_FALSE(p.FileOp(kOle, "remove", "main.fw", "", ""));
  EXPECT_FALSE(p.FileOp(kOle, "move", "zones/wan.fw", "", ""));
  EXPECT_FALSE(p.FileOp(kVic, "add", "y.fw", "", ""));
  const auto edits = p.Candidate("ole")["edits"];
  ASSERT_EQ(edits.size(), 3u);
  EXPECT_EQ(edits[1], "renamed office.fw to zones/wan.fw");
  // The same text all along: the apply is files, not a new program.
  EXPECT_EQ(p.Text("ole"), std::string("zone wan = [eth0]\n"
                                       "zone lan = [eth1]\n") +
                               kWan + kLan);
  const auto applied = p.Apply(kOle, 5, {});
  ASSERT_TRUE(applied) << applied.error();
  const auto ask = json::parse(asked_.back().second);
  EXPECT_TRUE(ask["files"].contains((Dir() / "zones" / "wan.fw").string()));
  EXPECT_TRUE(ask["files"].contains((Dir() / "main.fw").string()));
  EXPECT_EQ(ask["remove"],
            json::array({(Dir() / "office.fw").string()}));
  EXPECT_EQ(Read(Dir() / "zones" / "wan.fw"), kWan);
}

// The editor's save of a new file imports it; saved empty, it goes with
// its import line.
TEST_F(ImportBox, ASavedNewFileIsImportedAndAnEmptyOneGoes) {
  auto owned = MakeDir();
  auto& p = *owned;
  ASSERT_TRUE(p.SaveFile(kOle, "extra/notes.fw", "# later\n", "edited"));
  EXPECT_EQ(Names(p).back(), "extra/notes.fw");
  EXPECT_TRUE(::f::policy::FileText(p.Files("ole"), "main.fw")
                  ->ends_with("import \"extra/notes.fw\"\n"));
  ASSERT_TRUE(p.SaveFile(kOle, "extra/notes.fw", "", "removed"));
  EXPECT_EQ(*::f::policy::FileText(p.Files("ole"), "main.fw"), kImportMain);
  EXPECT_EQ(Names(p).size(), 3u);
}

// A main.fw saved without one of its import lines leaves a file it does
// not import: the candidate still has the file, shown last, for the
// owner to import or delete (the check says which).
TEST_F(ImportBox, AFileMainNoLongerImportsIsStillInTheCandidate) {
  auto owned = MakeDir();
  auto& p = *owned;
  ASSERT_TRUE(p.SaveFile(kOle, "main.fw",
                         "zone wan = [eth0]\nzone lan = [eth1]\n"
                         "import \"servers/web.fw\"\n",
                         "edited main.fw"));
  EXPECT_EQ(Names(p), (std::vector<std::string>{"main.fw", "servers/web.fw",
                                                "office.fw"}));
}

// File actions are a policy directory's: a one-file policy is split
// first.
TEST_F(Box, FileActionsWantAPolicyDirectory) {
  auto owned = Make();
  auto& p = *owned;
  const auto r = p.FileOp(kAda, "add", "x.fw", "", "");
  ASSERT_FALSE(r);
  EXPECT_NE(r.error().find("split"), std::string::npos) << r.error();
}

// Join: the files as one, and the directory's files taken away.
TEST_F(DirBox, AJoinIsTheFilesAsOne) {
  auto owned = MakeDir();
  auto& p = *owned;
  ASSERT_TRUE(p.Join(kAda));
  const auto cand = p.Candidate("ada");
  EXPECT_EQ(cand["form"], "file");
  EXPECT_EQ(cand["switch_to"], (root_ / "etc" / "rules.fw").string());
  const auto applied = p.Apply(kAda, 5, {});
  ASSERT_TRUE(applied) << applied.error();
  const auto ask = json::parse(asked_.back().second);
  EXPECT_EQ(ask["source"], (root_ / "etc" / "rules.fw").string());
  EXPECT_EQ(ask["files"][(root_ / "etc" / "rules.fw").string()], Whole());
  EXPECT_EQ(ask["remove"].size(), 3u);
}

}  // namespace einheit::adapters::fw
