/// @file test_fw_ui_users.cc
/// @brief `set ui user`, `no ui user`, `show ui users`: the CLI half
/// of the web UI's login.
///
/// The dashboard has no default account and serves nothing until one
/// exists, so these verbs are the only way into it. The assertions are
/// about the file they leave behind, which is what einheit-f-ui reads:
/// a hash and never a password, mode 0640, and an account the UI's own
/// Authenticator accepts.

#include <gtest/gtest.h>
#include <pty.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <format>
#include <future>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/adapter.h"
#include "adapters/fw/password_prompt.h"
#include "adapters/fw/transport.h"
#include "einheit/cli/protocol/envelope.h"
#include "einheit/ui/auth/authenticator.h"
#include "einheit/ui/auth/password.h"
#include "einheit/ui/auth/user_store.h"

namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;
namespace auth = einheit::ui::auth;

constexpr const char* kPassword = "a decent password";

auto ReadText(const std::filesystem::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

class UiUsers : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           std::format("f-uiusers-{}", ::getpid());
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    cfg_.ui_users_path = Users().string();
    cfg_.ui_users_group.clear();
    cfg_.ui_hash_cost = auth::MinimumCost();
    cfg_.fd_socket = "ipc://" + (dir_ / "no-fd.sock").string();
    cfg_.confd_socket = "ipc://" + (dir_ / "no-confd.sock").string();
    cfg_.read_password = [this](const std::string& who)
        -> std::expected<std::string, std::string> {
      asked_for_.push_back(who);
      if (next_password_.empty()) {
        return std::unexpected(std::string("no password on stdin"));
      }
      return next_password_;
    };
  }

  void TearDown() override { std::filesystem::remove_all(dir_); }

  auto Users() const -> std::filesystem::path { return dir_ / "ui-users"; }

  auto Send(const std::string& command, std::vector<std::string> args = {})
      -> proto::Response {
    auto tx = fw::NewFLocalTransport(cfg_);
    EXPECT_TRUE(tx.has_value());
    proto::Request req;
    req.id = "t";
    req.command = command;
    req.args = std::move(args);
    auto resp = (*tx)->SendRequest(req, std::chrono::seconds(5));
    EXPECT_TRUE(resp.has_value());
    return *resp;
  }

  static auto Body(const proto::Response& r) -> json {
    if (r.data.empty()) return json::object();
    return json::parse(std::string(r.data.begin(), r.data.end()), nullptr,
                       false);
  }

  static auto Code(const proto::Response& r) -> std::string {
    return r.error ? r.error->code : std::string("ok");
  }

  // Log in through the UI's own Authenticator, against the file these
  // verbs wrote: the only check that matters to the dashboard.
  auto UiAccepts(const std::string& user, const std::string& pw)
      -> std::optional<auth::Principal> {
    auth::AuthenticatorConfig acfg;
    acfg.users_path = Users().string();
    acfg.dummy_cost = auth::MinimumCost();
    auth::Authenticator a(acfg);
    auto r = a.Login(user, pw, "127.0.0.1");
    if (r.status != auth::LoginStatus::Ok) return std::nullopt;
    return a.Authenticate(r.token);
  }

  std::filesystem::path dir_;
  fw::FLocalConfig cfg_;
  std::string next_password_ = kPassword;
  std::vector<std::string> asked_for_;
};

TEST_F(UiUsers, CreatesAnAccountTheUiAccepts) {
  auto r = Send("ui_user_set", {"alice", "role", "admin"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok) << Code(r);
  EXPECT_EQ(Body(r)["action"], "created");
  EXPECT_EQ(Body(r)["role"], "admin");
  ASSERT_EQ(asked_for_.size(), 1u);
  EXPECT_EQ(asked_for_[0], "alice");

  auto who = UiAccepts("alice", kPassword);
  ASSERT_TRUE(who.has_value());
  EXPECT_EQ(who->role, auth::Role::Admin);
  EXPECT_FALSE(UiAccepts("alice", "not the password").has_value());
}

TEST_F(UiUsers, TheFileHoldsAHashNeverThePassword) {
  ASSERT_EQ(Send("ui_user_set", {"alice", "role", "viewer"}).status,
            proto::ResponseStatus::Ok);
  const auto text = ReadText(Users());
  EXPECT_EQ(text.find(kPassword), std::string::npos);
  EXPECT_NE(text.find("alice:viewer:$argon2id$"), std::string::npos);
  struct stat st{};
  ASSERT_EQ(::stat(Users().c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 07777, 0640u);
}

TEST_F(UiUsers, TheWordRoleIsOptional) {
  ASSERT_EQ(Send("ui_user_set", {"bob", "operator"}).status,
            proto::ResponseStatus::Ok);
  auto who = UiAccepts("bob", kPassword);
  ASSERT_TRUE(who.has_value());
  EXPECT_EQ(who->role, auth::Role::Operator);
}

TEST_F(UiUsers, ResettingChangesPasswordAndRole) {
  ASSERT_EQ(Send("ui_user_set", {"alice", "role", "admin"}).status,
            proto::ResponseStatus::Ok);
  next_password_ = "a different password";
  auto r = Send("ui_user_set", {"alice", "role", "viewer"});
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok);
  EXPECT_EQ(Body(r)["action"], "reset");
  EXPECT_TRUE(Body(r).contains("note"));
  EXPECT_FALSE(UiAccepts("alice", kPassword).has_value());
  auto who = UiAccepts("alice", "a different password");
  ASSERT_TRUE(who.has_value());
  EXPECT_EQ(who->role, auth::Role::Viewer);
}

TEST_F(UiUsers, OnlyTheCliRolesExist) {
  for (const auto* bad : {"root", "Admin", "superuser", ""}) {
    auto r = Send("ui_user_set", {"alice", "role", bad});
    EXPECT_EQ(Code(r), "bad_argument") << bad;
  }
  EXPECT_TRUE(asked_for_.empty());
  EXPECT_FALSE(std::filesystem::exists(Users()));
}

TEST_F(UiUsers, BadNamesAndUsageAreRefusedBeforeAPrompt) {
  EXPECT_EQ(Code(Send("ui_user_set", {"Alice", "admin"})), "bad_argument");
  EXPECT_EQ(Code(Send("ui_user_set", {"a:b", "admin"})), "bad_argument");
  EXPECT_EQ(Code(Send("ui_user_set", {"alice"})), "missing_args");
  EXPECT_EQ(Code(Send("ui_user_set", {"alice", "x", "admin"})),
            "missing_args");
  EXPECT_TRUE(asked_for_.empty());
}

TEST_F(UiUsers, NoPasswordNoAccount) {
  next_password_.clear();
  auto r = Send("ui_user_set", {"alice", "role", "admin"});
  EXPECT_EQ(Code(r), "no_password");
  EXPECT_FALSE(std::filesystem::exists(Users()));
}

TEST_F(UiUsers, AShortPasswordIsRefused) {
  next_password_ = "short";
  EXPECT_EQ(Code(Send("ui_user_set", {"alice", "role", "admin"})),
            "bad_password");
  EXPECT_FALSE(std::filesystem::exists(Users()));
}

TEST_F(UiUsers, AMalformedFileIsReportedBeforeAnyoneTypesAPassword) {
  std::ofstream(Users()) << "garbage\n";
  auto r = Send("ui_user_set", {"alice", "role", "admin"});
  EXPECT_EQ(Code(r), "ui_users_malformed");
  EXPECT_TRUE(asked_for_.empty());
  EXPECT_EQ(ReadText(Users()), "garbage\n");
}

TEST_F(UiUsers, RemoveAndShow) {
  ASSERT_EQ(Send("ui_user_set", {"alice", "admin"}).status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Send("ui_user_set", {"bob", "viewer"}).status,
            proto::ResponseStatus::Ok);
  auto shown = Body(Send("show_ui_users"));
  ASSERT_EQ(shown["users"].size(), 2u);
  EXPECT_EQ(shown["users"][1]["user"], "bob");
  EXPECT_EQ(shown["users"][1]["role"], "viewer");
  // Listing accounts never lists their hashes.
  EXPECT_EQ(shown.dump().find("argon2id"), std::string::npos);

  EXPECT_EQ(Send("ui_user_delete", {"bob"}).status,
            proto::ResponseStatus::Ok);
  EXPECT_EQ(Code(Send("ui_user_delete", {"bob"})), "not_found");
  EXPECT_FALSE(UiAccepts("bob", kPassword).has_value());
  auto last = Send("ui_user_delete", {"alice"});
  ASSERT_EQ(last.status, proto::ResponseStatus::Ok);
  EXPECT_NE(Body(last)["note"].get<std::string>().find("last account"),
            std::string::npos);
  EXPECT_TRUE(Body(Send("show_ui_users"))["users"].empty());
}

TEST_F(UiUsers, NoFileMeansNoAccounts) {
  auto r = Send("show_ui_users");
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok);
  EXPECT_TRUE(Body(r)["users"].empty());
}

TEST_F(UiUsers, AnUnwritableLocationSaysSo) {
  cfg_.ui_users_path = (dir_ / "no" / "such" / "dir" / "ui-users").string();
  auto r = Send("ui_user_set", {"alice", "admin"});
  EXPECT_EQ(Code(r), "write_failed");
}

TEST(UiUserSpecs, EveryUiAccountVerbIsAdminOnly) {
  auto adapter = fw::NewFwAdapter();
  int found = 0;
  for (const auto& c : adapter->Commands()) {
    if (c.path == "set ui user" || c.path == "no ui user" ||
        c.path == "show ui users") {
      ++found;
      EXPECT_EQ(c.role, cli::RoleGate::AdminOnly) << c.path;
      // No argument carries the password: it is asked for.
      for (const auto& a : c.args) EXPECT_NE(a.name, "password") << c.path;
    }
  }
  EXPECT_EQ(found, 3);
}

TEST(PasswordLine, StripsTheLineEnding) {
  for (const auto& [input, want] :
       std::vector<std::pair<std::string, std::string>>{
           {"secret one\n", "secret one"},
           {"secret two\r\n", "secret two"},
           {"no newline", "no newline"},
           {"first\nsecond\n", "first"},
       }) {
    std::FILE* f = ::fmemopen(const_cast<char*>(input.data()), input.size(),
                              "r");
    ASSERT_NE(f, nullptr);
    auto got = fw::ReadPasswordLine(f);
    std::fclose(f);
    ASSERT_TRUE(got.has_value()) << input;
    EXPECT_EQ(*got, want);
  }
}

TEST(PasswordLine, EmptyInputIsNoPassword) {
  std::string empty = " ";
  std::FILE* f = ::fmemopen(empty.data(), 0, "r");
  ASSERT_NE(f, nullptr);
  EXPECT_FALSE(fw::ReadPasswordLine(f).has_value());
  std::fclose(f);
}

// A real pseudo-terminal: the prompt turns echo off, asks twice, and
// puts the terminal back the way it found it.
class TtyPrompt : public ::testing::Test {
 protected:
  void SetUp() override {
    ASSERT_EQ(::openpty(&master_, &slave_, nullptr, nullptr, nullptr), 0);
    termios t{};
    ASSERT_EQ(::tcgetattr(slave_, &t), 0);
    t.c_lflag |= ECHO | ICANON;
    ASSERT_EQ(::tcsetattr(slave_, TCSANOW, &t), 0);
  }
  void TearDown() override {
    ::close(master_);
    ::close(slave_);
  }
  auto Type(const std::string& s) -> void {
    ASSERT_EQ(::write(master_, s.data(), s.size()),
              static_cast<ssize_t>(s.size()));
  }
  // Read what the terminal shows until `want` appears or 3s pass.
  auto WaitFor(const std::string& want) -> std::string {
    char buf[512];
    for (int i = 0; i < 30 && screen_.find(want) == std::string::npos;
         ++i) {
      fd_set fds;
      FD_ZERO(&fds);
      FD_SET(master_, &fds);
      timeval tv{.tv_sec = 0, .tv_usec = 100000};
      if (::select(master_ + 1, &fds, nullptr, nullptr, &tv) <= 0) continue;
      const auto n = ::read(master_, buf, sizeof(buf));
      if (n <= 0) break;
      screen_.append(buf, static_cast<std::size_t>(n));
    }
    return screen_;
  }
  // Collect whatever else the terminal shows, until it goes quiet.
  auto Drain() -> void {
    char buf[512];
    for (;;) {
      fd_set fds;
      FD_ZERO(&fds);
      FD_SET(master_, &fds);
      timeval tv{.tv_sec = 0, .tv_usec = 200000};
      if (::select(master_ + 1, &fds, nullptr, nullptr, &tv) <= 0) return;
      const auto n = ::read(master_, buf, sizeof(buf));
      if (n <= 0) return;
      screen_.append(buf, static_cast<std::size_t>(n));
    }
  }
  // Run the prompt on the slave while this thread plays the person at
  // the keyboard. The prompt flushes typed-ahead input, as getpass
  // does, so each line is typed only once its prompt is showing.
  auto Answer(const std::string& first, const std::string& second)
      -> std::expected<std::string, std::string> {
    auto fut = std::async(std::launch::async, [this] {
      return fw::PromptPasswordOnTty(slave_, "alice");
    });
    WaitFor("password for alice: ");
    Type(first + "\n");
    WaitFor("again: ");
    Type(second + "\n");
    auto out = fut.get();
    Drain();
    return out;
  }
  std::string screen_;
  int master_ = -1;
  int slave_ = -1;
};

TEST_F(TtyPrompt, AsksTwiceWithoutEcho) {
  auto pw = Answer("tty password 1", "tty password 1");
  ASSERT_TRUE(pw.has_value()) << pw.error();
  EXPECT_EQ(*pw, "tty password 1");
  EXPECT_NE(screen_.find("New web UI password for alice"), std::string::npos)
      << screen_;
  EXPECT_NE(screen_.find("Type it again"), std::string::npos) << screen_;
  EXPECT_EQ(screen_.find("tty password"), std::string::npos) << screen_;
  termios after{};
  ASSERT_EQ(::tcgetattr(slave_, &after), 0);
  EXPECT_TRUE(after.c_lflag & ECHO);
}

TEST_F(TtyPrompt, AMismatchIsRefused) {
  auto pw = Answer("tty password 1", "tty password 2");
  ASSERT_FALSE(pw.has_value());
  EXPECT_NE(pw.error().find("differ"), std::string::npos);
  EXPECT_EQ(screen_.find("tty password"), std::string::npos) << screen_;
}

// ---- show setup-code, set ui certificate --------------------------------

TEST_F(UiUsers, ShowSetupCodeReadsTheCodeAndTheFingerprint) {
  cfg_.ui_setup_code_path = (dir_ / "ui-setup-code").string();
  cfg_.ui_tls_dir = (dir_ / "tls").string();
  std::filesystem::create_directories(dir_ / "tls");
  std::ofstream(dir_ / "ui-setup-code") << "ABCDE-FGHJK-MNPQR-STVWX\n";
  std::ofstream(dir_ / "tls" / "console.fingerprint") << "AB:CD:EF\n";
  std::ofstream(dir_ / "tls" / "console.origin") << "self-signed\n";
  const auto shown = Body(Send("show_setup_code"));
  EXPECT_EQ(shown.value("pending", false), true);
  EXPECT_EQ(shown.value("code", ""), "ABCDE-FGHJK-MNPQR-STVWX");
  EXPECT_EQ(shown.value("fingerprint", ""), "AB:CD:EF");
  EXPECT_EQ(shown.value("certificate", ""), "self-signed");
}

TEST_F(UiUsers, OnceAnAccountExistsThereIsNoCodeToShow) {
  cfg_.ui_setup_code_path = (dir_ / "ui-setup-code").string();
  cfg_.ui_tls_dir = (dir_ / "tls").string();
  next_password_ = kPassword;
  ASSERT_EQ(Code(Send("ui_user_set", {"alice", "role", "admin"})), "ok");
  const auto shown = Body(Send("show_setup_code"));
  EXPECT_EQ(shown.value("pending", true), false);
  EXPECT_FALSE(shown.contains("code"));
  EXPECT_EQ(shown.value("accounts", 0), 1);
}

TEST_F(UiUsers, ACertificateIsReadHereAndRefusedBeforeFConfdIsAsked) {
  EXPECT_EQ(Code(Send("ui_certificate_set", {"only-one"})), "missing_args");
  EXPECT_EQ(Code(Send("ui_certificate_set",
                      {(dir_ / "nope.crt").string(),
                       (dir_ / "nope.key").string()})),
            "not_found");
  std::ofstream(dir_ / "big.crt") << std::string(70000, 'x');
  std::ofstream(dir_ / "a.key") << "key\n";
  EXPECT_EQ(Code(Send("ui_certificate_set",
                      {(dir_ / "big.crt").string(),
                       (dir_ / "a.key").string()})),
            "too_large");
  // With no f-confd there is nobody to keep it: said, not pretended.
  std::ofstream(dir_ / "a.crt") << "cert\n";
  const auto r = Send("ui_certificate_set", {(dir_ / "a.crt").string(),
                                             (dir_ / "a.key").string()});
  EXPECT_EQ(Code(r), "confd_error");
}

}  // namespace
