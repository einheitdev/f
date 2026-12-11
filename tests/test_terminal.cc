/// @file test_terminal.cc
/// @brief f-terminal: who may ask for a terminal and for whom, what the
/// CLI is started with, and a whole session over a socket pair with a
/// stand-in for the CLI.

#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "f/terminal.h"

namespace f::terminal {
namespace {

namespace fs = std::filesystem;

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

TEST(TerminalAsk, IsReadStrictly) {
  const auto a = ParseAsk(
      R"({"user":"ada","role":"operator","cols":120,"rows":40,"from":"10.9.0.5"})");
  ASSERT_TRUE(a.has_value()) << a.error();
  EXPECT_EQ(a->user, "ada");
  EXPECT_EQ(a->role, "operator");
  EXPECT_EQ(a->cols, 120);
  EXPECT_EQ(a->rows, 40);
  EXPECT_EQ(a->from, "10.9.0.5");
  const auto d = ParseAsk(R"({"user":"ada","role":"admin"})");
  ASSERT_TRUE(d.has_value());
  EXPECT_EQ(d->cols, 80);
  EXPECT_EQ(d->rows, 24);
  for (const char* bad :
       {"", "x", "[]", R"({"user":"ada"})",
        R"({"user":"ada","role":"viewer"})",
        R"({"user":"ada","role":"root"})",
        R"({"user":"Ada","role":"admin"})",
        R"({"user":"-ada","role":"admin"})",
        R"({"user":"ada;id","role":"admin"})",
        R"({"user":"ada\nroot","role":"admin"})",
        R"({"user":"../root","role":"admin"})",
        R"({"user":"ada","role":"admin","cols":5})",
        R"({"user":"ada","role":"admin","rows":9999})",
        R"({"user":"ada","role":"admin","cols":"80"})",
        R"({"user":"ada","role":"admin","from":"a\u0007b"})",
        R"({"user":1,"role":"admin"})"}) {
    EXPECT_FALSE(ParseAsk(bad).has_value()) << bad;
  }
  EXPECT_FALSE(ParseAsk(std::string(5000, ' ')).has_value());
  EXPECT_FALSE(ParseAsk(std::format(R"({{"user":"{}","role":"admin"}})",
                                    std::string(33, 'a')))
                   .has_value());
}

TEST(TerminalPeer, OnlyRootOrTheConsolesAccountMayAsk) {
  EXPECT_TRUE(PeerMayAsk(0, 33));
  EXPECT_TRUE(PeerMayAsk(33, 33));
  EXPECT_FALSE(PeerMayAsk(1000, 33));
  // A box with no such account: only root.
  EXPECT_FALSE(PeerMayAsk(33, -1));
  EXPECT_TRUE(PeerMayAsk(0, -1));
}

TEST(TerminalRole, IsNoMoreThanTheAccountsAndNeverAViewers) {
  const std::string users =
      "# Web UI accounts: name\n"
      "ada:admin:$argon2id$x\n"
      "oz:operator:$argon2id$y\n"
      "vi:viewer:$argon2id$z\n"
      "odd:superuser:$argon2id$w\n";
  EXPECT_EQ(AccountRole(users, "ada"), "admin");
  EXPECT_EQ(AccountRole(users, "oz"), "operator");
  EXPECT_EQ(AccountRole(users, "vi"), "viewer");
  EXPECT_EQ(AccountRole(users, "odd"), "");
  EXPECT_EQ(AccountRole(users, "nobody"), "");
  EXPECT_EQ(AccountRole(users, "ad"), "");
  EXPECT_FALSE(RoleRefusal("admin", "admin").has_value());
  EXPECT_FALSE(RoleRefusal("operator", "admin").has_value());
  EXPECT_FALSE(RoleRefusal("operator", "operator").has_value());
  EXPECT_TRUE(RoleRefusal("admin", "operator").has_value());
  EXPECT_TRUE(RoleRefusal("operator", "viewer").has_value());
  EXPECT_TRUE(RoleRefusal("viewer", "admin").has_value());
  EXPECT_TRUE(RoleRefusal("admin", "").has_value());
}

TEST(TerminalChild, ItsEnvironmentAndArgumentsAreWrittenHere) {
  setenv("F_TERMINAL_SECRET", "do-not-pass", 1);
  TerminalAsk a;
  a.user = "ada";
  a.role = "operator";
  a.cols = 100;
  a.rows = 30;
  const auto env = ChildEnvironment(a);
  for (const char* want :
       {"EINHEIT_USER=ada", "EINHEIT_ROLE=operator", "HOME=/nonexistent",
        "TERM=xterm-256color", "COLUMNS=100", "LINES=30"}) {
    EXPECT_NE(std::find(env.begin(), env.end(), want), env.end()) << want;
  }
  // No program the CLI starts is named by its environment: not a
  // pager, not a shell, and not an editor. `edit` in the terminal runs
  // the editor `set editor` put in system.yaml, in a sandbox
  // (adapters/fw/policy_editor.h), and einheit-f --locked unsets these
  // again in case something else set them.
  for (const auto& e : env) {
    EXPECT_FALSE(e.starts_with("F_TERMINAL_SECRET")) << e;
    EXPECT_FALSE(e.starts_with("EDITOR") || e.starts_with("PAGER") ||
                 e.starts_with("SHELL") || e.starts_with("VISUAL"))
        << e;
  }
  // HOME names nothing an editor could read a configuration from.
  EXPECT_NE(std::find(env.begin(), env.end(), "HOME=/nonexistent"),
            env.end());
  TerminalConfig cfg;
  EXPECT_EQ(ChildArgv(cfg),
            (std::vector<std::string>{"/usr/bin/einheit-f", "--locked"}));
  unsetenv("F_TERMINAL_SECRET");
}

// A box for a session: an accounts file, a features file, and this
// test's own user as the console's account.
class Session : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           std::format("f-terminal-{}-{}", ::getpid(),
                       ::testing::UnitTest::GetInstance()
                           ->current_test_info()
                           ->name());
    fs::remove_all(dir_);
    fs::create_directories(dir_);
    std::ofstream(dir_ / "ui-users") << "ada:admin:$h\nvi:viewer:$h\n";
    std::ofstream(dir_ / "features.yaml") << "profile: appliance\n";
    std::vector<char> buf(4096);
    passwd entry{};
    passwd* pw = nullptr;
    ASSERT_EQ(getpwuid_r(getuid(), &entry, buf.data(), buf.size(), &pw), 0);
    ASSERT_NE(pw, nullptr);
    cfg_.console_user = pw->pw_name;
    cfg_.users_file = (dir_ / "ui-users").string();
    cfg_.features.etc = (dir_ / "features.yaml").string();
    cfg_.features.packaged = (dir_ / "none.yaml").string();
    // The stand-in for the CLI: who it was told it is, and whether it
    // may be stopped with Ctrl-Z; then it echoes what it is sent.
    cfg_.cli = "/bin/sh";
    cfg_.cli_args = {
        "-c",
        "echo who=$EINHEIT_USER role=$EINHEIT_ROLE home=$HOME; "
        "stty -a | tr ';' '\\n' | grep -E 'susp|quit' | tr -d ' '; "
        "echo ready; cat"};
  }
  void TearDown() override { fs::remove_all(dir_); }

  // Serve one request on a socket pair in a thread; the console's end.
  auto Ask(const std::string& line) -> int {
    int sv[2];
    EXPECT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    server_ = std::thread([this, fd = sv[1]] {
      result_ = Serve(fd, cfg_, [this](const std::string& l) {
        log_ += l + "\n";
      });
      close(fd);
    });
    const auto text = line + "\n";
    EXPECT_EQ(write(sv[0], text.data(), text.size()),
              static_cast<ssize_t>(text.size()));
    return sv[0];
  }

  // The reply line and the terminal handed with it, if any.
  static auto Receive(int conn, int* master) -> std::string {
    char buf[1024] = {};
    iovec iov{buf, sizeof(buf) - 1};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    const auto n = recvmsg(conn, &msg, 0);
    *master = -1;
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr;
         c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_type == SCM_RIGHTS) {
        std::memcpy(master, CMSG_DATA(c), sizeof(int));
      }
    }
    return n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : "";
  }

  // What the terminal says until `until` appears, at most a few
  // seconds.
  static auto ReadUntil(int fd, const std::string& until) -> std::string {
    std::string out;
    const auto end =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < end && !Has(out, until)) {
      pollfd p{fd, POLLIN, 0};
      if (poll(&p, 1, 100) <= 0) continue;
      char buf[512];
      const auto n = read(fd, buf, sizeof(buf));
      if (n <= 0) break;
      out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
  }

  void Join() {
    if (server_.joinable()) server_.join();
  }

  fs::path dir_;
  TerminalConfig cfg_;
  std::thread server_;
  int result_ = -1;
  std::string log_;
};

TEST_F(Session, TheCLIIsToldWhoAndRunsOnAQuietTerminal) {
  const int conn = Ask(
      R"({"user":"ada","role":"operator","cols":100,"rows":30,"from":"10.9.0.5"})");
  int master = -1;
  const auto reply = Receive(conn, &master);
  ASSERT_TRUE(Has(reply, "\"ok\":true")) << reply;
  ASSERT_GE(master, 0);
  const auto said = ReadUntil(master, "ready");
  EXPECT_TRUE(Has(said, "who=ada role=operator home=/nonexistent")) << said;
  EXPECT_TRUE(Has(said, "susp=<undef>")) << said;
  EXPECT_TRUE(Has(said, "quit=<undef>")) << said;
  // What is typed reaches it.
  ASSERT_EQ(write(master, "hello\n", 6), 6);
  EXPECT_TRUE(Has(ReadUntil(master, "hello"), "hello"));
  // The console closing the connection ends the CLI.
  close(conn);
  Join();
  EXPECT_EQ(result_, 0);
  EXPECT_TRUE(Has(log_, "session for ada (operator) from 10.9.0.5 started"))
      << log_;
  EXPECT_TRUE(Has(log_, "ended after")) << log_;
  EXPECT_TRUE(Has(log_, "the console closed it")) << log_;
  close(master);
}

TEST_F(Session, ACLIThatStopsItselfIsContinued) {
  // As replxx does on Ctrl-Z: raise(SIGSTOP), which cannot be ignored.
  cfg_.cli_args = {"-c", "echo before; kill -STOP $$; echo after; cat"};
  const int conn = Ask(R"({"user":"ada","role":"admin"})");
  int master = -1;
  ASSERT_TRUE(Has(Receive(conn, &master), "\"ok\":true"));
  EXPECT_TRUE(Has(ReadUntil(master, "after"), "after"));
  close(conn);
  Join();
  EXPECT_TRUE(Has(log_, "stopped itself (Ctrl-Z) and was continued"))
      << log_;
  close(master);
}

TEST_F(Session, TheCLIEndingIsSaidToTheConsole) {
  cfg_.cli_args = {"-c", "echo bye"};
  const int conn = Ask(R"({"user":"ada","role":"admin"})");
  int master = -1;
  ASSERT_TRUE(Has(Receive(conn, &master), "\"ok\":true"));
  Join();
  char buf[256] = {};
  const auto n = read(conn, buf, sizeof(buf) - 1);
  EXPECT_TRUE(n > 0 && Has(buf, "\"ended\":0")) << buf;
  EXPECT_TRUE(Has(log_, "the CLI ended"));
  close(conn);
  close(master);
}

TEST_F(Session, NobodyElseClaimsARole) {
  struct Case {
    const char* line;
    const char* why;
  };
  for (const auto& c :
       {Case{R"({"user":"vi","role":"operator"})", "an operator's"},
        Case{R"({"user":"vi","role":"viewer"})", "operator's or an admin's"},
        Case{R"({"user":"mallory","role":"admin"})", "no such account"},
        Case{R"({"user":"ada","role":"admin","cols":"x"})",
             "not a whole number"},
        Case{"not json", "not a JSON object"}}) {
    const int conn = Ask(c.line);
    int master = -1;
    const auto reply = Receive(conn, &master);
    Join();
    EXPECT_TRUE(Has(reply, "\"ok\":false")) << c.line;
    EXPECT_TRUE(Has(reply, c.why)) << c.line << ": " << reply;
    EXPECT_EQ(master, -1) << c.line;
    EXPECT_EQ(result_, 1);
    close(conn);
  }
  // A process that is not the console's account is not believed,
  // whatever it says.
  cfg_.console_user = "no-such-account-here";
  if (getuid() != 0) {
    const int conn = Ask(R"({"user":"ada","role":"admin"})");
    int master = -1;
    const auto reply = Receive(conn, &master);
    Join();
    EXPECT_TRUE(Has(reply, "is not the console's account")) << reply;
    EXPECT_EQ(master, -1);
    close(conn);
  }
}

TEST_F(Session, WithTheFeatureOffThereIsNoTerminal) {
  std::ofstream(dir_ / "features.yaml", std::ios::trunc)
      << "profile: appliance\nweb-terminal: off\n";
  const int conn = Ask(R"({"user":"ada","role":"admin"})");
  int master = -1;
  const auto reply = Receive(conn, &master);
  Join();
  EXPECT_TRUE(Has(reply, "\"ok\":false")) << reply;
  EXPECT_TRUE(Has(reply, "terminal")) << reply;
  EXPECT_EQ(master, -1);
  close(conn);
}

TEST_F(Session, TheConsoleSideOpensOne) {
  // Open() against a listener of this test's own.
  const auto path = (dir_ / "t.sock").string();
  const int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size());
  ASSERT_EQ(bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
  ASSERT_EQ(listen(lfd, 1), 0);
  std::thread srv([&] {
    const int c = accept(lfd, nullptr, nullptr);
    Serve(c, cfg_, [](const std::string&) {});
    close(c);
  });
  TerminalAsk ask;
  ask.user = "ada";
  ask.role = "admin";
  const auto got = Open(path, ask);
  ASSERT_TRUE(got.has_value()) << got.error();
  EXPECT_GT(got->pid, 0);
  EXPECT_TRUE(Has(ReadUntil(got->master, "ready"), "who=ada role=admin"));
  close(got->conn);
  srv.join();
  close(got->master);
  close(lfd);
  // Nobody listening: said.
  EXPECT_FALSE(Open((dir_ / "nothing.sock").string(), ask).has_value());
}

}  // namespace
}  // namespace f::terminal
