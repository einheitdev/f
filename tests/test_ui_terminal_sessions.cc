/// @file test_ui_terminal_sessions.cc
/// @brief The console's terminals: a user's own, kept between pages
/// with their scrollback, limited, and ended when idle, closed or done.

#include <pty.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/terminal_sessions.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
using std::chrono::milliseconds;
using std::chrono::seconds;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

// What f-terminal does, without root: a program on a terminal, and a
// connection whose closing ends it. `script` runs under /bin/sh.
class FakeTerminal {
 public:
  explicit FakeTerminal(std::string script) : script_(std::move(script)) {}
  ~FakeTerminal() {
    for (auto& t : waiters_) t.join();
  }

  auto Opener() -> TerminalOpener {
    return [this](const ::f::terminal::TerminalAsk& ask)
               -> std::expected<::f::terminal::Opened, std::string> {
      {
        std::lock_guard<std::mutex> lk(mu_);
        asks_.push_back(ask);
        if (refuse_) return std::unexpected(std::string("refused here"));
      }
      int master = -1;
      winsize ws{};
      ws.ws_col = static_cast<unsigned short>(ask.cols);
      ws.ws_row = static_cast<unsigned short>(ask.rows);
      const pid_t pid = forkpty(&master, nullptr, nullptr, &ws);
      if (pid == 0) {
        execl("/bin/sh", "sh", "-c", script_.c_str(), nullptr);
        _exit(127);
      }
      int sv[2];
      socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv);
      // The f-terminal end: when the console closes its end, the
      // program is hung up, as f-terminal does.
      waiters_.emplace_back([pid, fd = sv[1]] {
        char buf[64];
        while (read(fd, buf, sizeof(buf)) > 0) {
        }
        kill(pid, SIGHUP);
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
        close(fd);
      });
      return ::f::terminal::Opened{sv[0], master, pid};
    };
  }

  auto Asks() -> std::vector<::f::terminal::TerminalAsk> {
    std::lock_guard<std::mutex> lk(mu_);
    return asks_;
  }

  bool refuse_ = false;

 private:
  std::string script_;
  std::mutex mu_;
  std::vector<::f::terminal::TerminalAsk> asks_;
  std::vector<std::thread> waiters_;
};

// What one attached page saw.
class Screen {
 public:
  auto Sink() -> TerminalSessions::Sink {
    return [this](const TerminalOut& o) {
      std::lock_guard<std::mutex> lk(mu_);
      if (o.ended) {
        ended_ = true;
        why_ = o.why;
      } else {
        if (text_.empty()) first_ = o.offset;
        text_ += o.bytes;
      }
      cv_.notify_all();
    };
  }
  auto Wait(const std::string& what, seconds most = seconds(5)) -> bool {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, most, [&] { return Has(text_, what); });
  }
  auto WaitEnd(seconds most = seconds(10)) -> bool {
    std::unique_lock<std::mutex> lk(mu_);
    return cv_.wait_for(lk, most, [&] { return ended_; });
  }
  auto Text() -> std::string {
    std::lock_guard<std::mutex> lk(mu_);
    return text_;
  }
  auto Why() -> std::string {
    std::lock_guard<std::mutex> lk(mu_);
    return why_;
  }
  auto First() -> std::uint64_t {
    std::lock_guard<std::mutex> lk(mu_);
    return first_;
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  std::string text_;
  std::uint64_t first_ = 0;
  bool ended_ = false;
  std::string why_;
};

auto Ada() -> TerminalCaller { return {"ada", "operator", "10.9.0.5"}; }

TEST(TerminalSessions, AUsersTerminalTakesWhatIsTypedAndPrintsBack) {
  FakeTerminal fake("echo ready; cat");
  std::vector<json> log;
  std::mutex log_mu;
  TerminalSessions t({}, fake.Opener(), [&](const json& e) {
    std::lock_guard<std::mutex> lk(log_mu);
    log.push_back(e);
  });
  const auto id = t.Open(Ada(), 100, 30);
  ASSERT_TRUE(id.has_value()) << id.error();
  // The console's word, not the page's, is what f-terminal is asked.
  ASSERT_EQ(fake.Asks().size(), 1U);
  EXPECT_EQ(fake.Asks()[0].user, "ada");
  EXPECT_EQ(fake.Asks()[0].role, "operator");
  EXPECT_EQ(fake.Asks()[0].from, "10.9.0.5");
  EXPECT_EQ(fake.Asks()[0].cols, 100);
  Screen screen;
  const auto h = t.Attach(*id, "ada", 0, screen.Sink());
  ASSERT_TRUE(h.has_value());
  ASSERT_TRUE(screen.Wait("ready"));
  EXPECT_TRUE(t.Input(*id, "ada", "show status\r"));
  EXPECT_TRUE(screen.Wait("show status"));
  EXPECT_TRUE(t.Resize(*id, "ada", 132, 40));
  EXPECT_EQ(t.Count(), 1);
  ASSERT_TRUE(t.Close(*id, "ada"));
  ASSERT_TRUE(screen.WaitEnd());
  EXPECT_EQ(screen.Why(), "closed by its user");
  EXPECT_EQ(t.Count(), 0);
  t.Detach(*h);
  std::this_thread::sleep_for(milliseconds(100));
  std::lock_guard<std::mutex> lk(log_mu);
  ASSERT_GE(log.size(), 2U);
  EXPECT_EQ(log[0]["event"], "opened");
  EXPECT_EQ(log[0]["user"], "ada");
  EXPECT_EQ(log.back()["event"], "ended");
  EXPECT_TRUE(log.back().contains("seconds"));
}

TEST(TerminalSessions, ANewPageIsGivenTheScrollbackFirst) {
  FakeTerminal fake("echo first; cat");
  TerminalSessions t({}, fake.Opener(), {});
  const auto id = t.Open(Ada(), 80, 24);
  ASSERT_TRUE(id.has_value());
  {
    Screen page1;
    const auto h = t.Attach(*id, "ada", 0, page1.Sink());
    ASSERT_TRUE(page1.Wait("first"));
    t.Input(*id, "ada", "second\r");
    ASSERT_TRUE(page1.Wait("second"));
    // The page goes; the terminal stays.
    t.Detach(*h);
  }
  t.Input(*id, "ada", "third\r");
  std::this_thread::sleep_for(milliseconds(200));
  Screen page2;
  ASSERT_TRUE(t.Attach(*id, "ada", 0, page2.Sink()).has_value());
  ASSERT_TRUE(page2.Wait("third"));
  const auto text = page2.Text();
  EXPECT_LT(text.find("first"), text.find("second"));
  EXPECT_LT(text.find("second"), text.find("third"));
  EXPECT_EQ(page2.First(), 0U);
  t.Close(*id, "ada");
}

TEST(TerminalSessions, TheScrollbackIsBounded) {
  FakeTerminal fake("i=0; while [ $i -lt 400 ]; do echo line-$i; "
                    "i=$((i+1)); done; cat");
  TerminalLimits limits;
  limits.scrollback = 1024;
  TerminalSessions t(limits, fake.Opener(), {});
  const auto id = t.Open(Ada(), 80, 24);
  ASSERT_TRUE(id.has_value());
  Screen first;
  const auto h = t.Attach(*id, "ada", 0, first.Sink());
  ASSERT_TRUE(first.Wait("line-399"));
  t.Detach(*h);
  Screen late;
  ASSERT_TRUE(t.Attach(*id, "ada", 0, late.Sink()).has_value());
  ASSERT_TRUE(late.Wait("line-399"));
  EXPECT_LE(late.Text().size(), 1024U);
  EXPECT_GT(late.First(), 0U);
  EXPECT_FALSE(Has(late.Text(), "line-0\r"));
  t.Close(*id, "ada");
}

TEST(TerminalSessions, ATerminalIsItsUsersAlone) {
  FakeTerminal fake("cat");
  TerminalSessions t({}, fake.Opener(), {});
  const auto id = t.Open(Ada(), 80, 24);
  ASSERT_TRUE(id.has_value());
  Screen bob;
  EXPECT_FALSE(t.Attach(*id, "bob", 0, bob.Sink()).has_value());
  EXPECT_FALSE(t.Input(*id, "bob", "id\r"));
  EXPECT_FALSE(t.Resize(*id, "bob", 80, 24));
  EXPECT_FALSE(t.Close(*id, "bob"));
  EXPECT_TRUE(t.List("bob").empty());
  EXPECT_EQ(t.List("ada").size(), 1U);
  EXPECT_FALSE(t.Attach("../x", "ada", 0, bob.Sink()).has_value());
  // A viewer, or a role that is not one, is not given a terminal.
  EXPECT_FALSE(t.Open({"vi", "viewer", ""}, 80, 24).has_value());
  EXPECT_FALSE(t.Open({"vi", "root", ""}, 80, 24).has_value());
  // Too much typed at once is refused.
  EXPECT_FALSE(t.Input(*id, "ada", std::string(70 * 1024, 'x')));
  t.Close(*id, "ada");
}

TEST(TerminalSessions, AFewPerUserAndForTheBox) {
  FakeTerminal fake("cat");
  TerminalLimits limits;
  limits.most_user = 2;
  limits.most_box = 3;
  TerminalSessions t(limits, fake.Opener(), {});
  const auto a1 = t.Open(Ada(), 80, 24);
  const auto a2 = t.Open(Ada(), 80, 24);
  ASSERT_TRUE(a1 && a2);
  const auto a3 = t.Open(Ada(), 80, 24);
  ASSERT_FALSE(a3.has_value());
  EXPECT_TRUE(Has(a3.error(), "2 terminals of yours are open"));
  const auto b1 = t.Open({"bob", "admin", ""}, 80, 24);
  ASSERT_TRUE(b1.has_value());
  const auto c1 = t.Open({"cy", "admin", ""}, 80, 24);
  ASSERT_FALSE(c1.has_value());
  EXPECT_TRUE(Has(c1.error(), "3 terminals are open on this box"));
  // f-terminal's refusal is the console's answer.
  fake.refuse_ = true;
  t.Close(*b1, "bob");
  std::this_thread::sleep_for(milliseconds(800));
  const auto d1 = t.Open({"dee", "admin", ""}, 80, 24);
  ASSERT_FALSE(d1.has_value());
  EXPECT_EQ(d1.error(), "refused here");
  t.Close(*a1, "ada");
  t.Close(*a2, "ada");
}

TEST(TerminalSessions, AnIdleTerminalIsEndedAndSaysWhy) {
  FakeTerminal fake("cat");
  TerminalLimits limits;
  limits.idle = seconds(1);
  TerminalSessions t(limits, fake.Opener(), {});
  const auto id = t.Open(Ada(), 80, 24);
  ASSERT_TRUE(id.has_value());
  Screen screen;
  ASSERT_TRUE(t.Attach(*id, "ada", 0, screen.Sink()).has_value());
  ASSERT_TRUE(screen.WaitEnd(seconds(5)));
  EXPECT_TRUE(Has(screen.Why(), "nobody typed in it")) << screen.Why();
  // A page that comes later is told it ended.
  Screen later;
  ASSERT_TRUE(t.Attach(*id, "ada", 0, later.Sink()).has_value());
  EXPECT_TRUE(later.WaitEnd(seconds(1)));
  EXPECT_FALSE(t.Input(*id, "ada", "x"));
}

TEST(TerminalSessions, TheCLIEndingEndsTheSession) {
  FakeTerminal fake("echo bye");
  TerminalSessions t({}, fake.Opener(), {});
  const auto id = t.Open(Ada(), 80, 24);
  ASSERT_TRUE(id.has_value());
  Screen screen;
  ASSERT_TRUE(t.Attach(*id, "ada", 0, screen.Sink()).has_value());
  ASSERT_TRUE(screen.WaitEnd());
  EXPECT_TRUE(Has(screen.Text(), "bye"));
  EXPECT_EQ(t.Count(), 0);
}

}  // namespace
}  // namespace einheit::adapters::fw
