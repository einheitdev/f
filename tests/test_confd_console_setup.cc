/// @file test_confd_console_setup.cc
/// @brief The console's setup code and certificate, as f-confd holds
/// them: the first account is made for whoever names the code and
/// for nobody else, once; a certificate is replaced only by a pair
/// that can serve.

#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <optional>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "einheit/ui/auth/password.h"
#include "einheit/ui/auth/user_store.h"
#include "f/confd/console_setup.h"

namespace {

namespace fs = std::filesystem;
namespace proto = einheit::cli::protocol;
namespace auth = einheit::ui::auth;
using f::confd::ConsoleSetup;

auto Read(const fs::path& p) -> std::string {
  std::ifstream in(p, std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto Mode(const fs::path& p) -> mode_t {
  struct stat st {};
  return ::stat(p.c_str(), &st) == 0 ? (st.st_mode & 07777) : 0;
}

auto Data(const proto::Response& r) -> std::string {
  return std::string(r.data.begin(), r.data.end());
}

// A hash of the shape HashPassword makes, without its cost.
const char* const kHash =
    "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$"
    "RdescudvJCsgt3ub+b+dWRWJTmaaJObG";

class Setup : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            ("f_console_setup_" + std::to_string(::getpid()) + "_" +
             std::to_string(++counter_));
    fs::remove_all(root_);
    fs::create_directories(root_ / "etc");
  }
  void TearDown() override { fs::remove_all(root_); }

  auto Paths() const -> f::confd::ConsolePaths {
    return {.users_file = (root_ / "etc/ui-users").string(),
            .code_file = (root_ / "state/ui-setup-code").string(),
            .tls_dir = (root_ / "etc/tls").string()};
  }

  auto Make() -> std::unique_ptr<ConsoleSetup> {
    f::confd::ConsoleDeps d;
    d.now_s = [this] { return now_; };
    d.hostname = "fw-test";
    return std::make_unique<ConsoleSetup>(Paths(), d);
  }

  auto Code() const -> std::string {
    auto text = Read(Paths().code_file);
    while (!text.empty() && text.back() == '\n') text.pop_back();
    return text;
  }

  static auto Ask(ConsoleSetup& s, std::vector<std::string> args)
      -> proto::Response {
    proto::Request r;
    r.command = f::confd::kUiSetupVerb;
    r.args = std::move(args);
    return s.SetupVerb()(r);
  }

  static inline int counter_ = 0;
  fs::path root_;
  std::int64_t now_ = 1'800'000'000;
};

TEST_F(Setup, ABoxWithNoAccountGetsACodeOnlyRootReads) {
  auto s = Make();
  const auto said = s->Prepare();
  EXPECT_TRUE(s->SetupPending());
  const auto code = Code();
  ASSERT_EQ(code.size(), 23U) << code;
  EXPECT_EQ(Mode(Paths().code_file), 0600);
  // The log says a code exists and never what it is.
  for (const auto& line : said) {
    EXPECT_EQ(line.find(code), std::string::npos) << line;
  }
  // A second start keeps the code: the one on the console still works.
  Make()->Prepare();
  EXPECT_EQ(Code(), code);
}

TEST_F(Setup, TwoBoxesDoNotShareACode) {
  auto a = Make();
  a->Prepare();
  const auto first = Code();
  fs::remove(Paths().code_file);
  Make()->Prepare();
  EXPECT_NE(Code(), first);
  EXPECT_EQ(f::confd::NormalizeSetupCode(" abcde-fghjk\n"), "ABCDEFGHJK");
  // No look-alikes in the alphabet.
  const auto every = f::confd::FormatSetupCode(std::string(
      "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
      "\x10\x11\x12\x13", 20));
  for (const char c : std::string("01OILU")) {
    EXPECT_EQ(every.find(c), std::string::npos) << c;
  }
}

TEST_F(Setup, TheCodeMakesTheFirstAdminOnceAndIsGone) {
  auto s = Make();
  s->Prepare();
  const auto code = Code();
  // Typed in lower case with spaces: the same code.
  std::string typed;
  for (const char c : code) {
    typed.push_back(c == '-' ? ' ' : static_cast<char>(std::tolower(c)));
  }
  const auto made = Ask(*s, {typed, "ada", kHash});
  ASSERT_EQ(made.status, proto::ResponseStatus::Ok)
      << (made.error ? made.error->message : "");
  EXPECT_NE(Data(made).find("created=ada"), std::string::npos);
  const auto users = auth::LoadUsersFile(Paths().users_file);
  ASSERT_TRUE(users.has_value());
  ASSERT_EQ(users->size(), 1U);
  EXPECT_EQ((*users)[0].name, "ada");
  EXPECT_EQ((*users)[0].role, auth::Role::Admin);
  EXPECT_EQ((*users)[0].hash, kHash);
  EXPECT_EQ(Mode(Paths().users_file), 0640);
  // Expired on use, and the verb is shut for good.
  EXPECT_FALSE(fs::exists(Paths().code_file));
  EXPECT_FALSE(s->SetupPending());
  const auto again = Ask(*s, {code, "eve", kHash});
  ASSERT_EQ(again.status, proto::ResponseStatus::Error);
  EXPECT_EQ(again.error->code, "already_set_up");
  // A restart makes no new code on a box that has an account.
  Make()->Prepare();
  EXPECT_FALSE(fs::exists(Paths().code_file));
  EXPECT_EQ(auth::LoadUsersFile(Paths().users_file)->size(), 1U);
}

TEST_F(Setup, AWrongCodeMakesNothingAndAFewOfThemLockTheDoor) {
  auto s = Make();
  s->Prepare();
  const auto code = Code();
  auto wrong = code;
  wrong.back() = wrong.back() == 'A' ? 'B' : 'A';
  for (const auto& guess :
       {wrong, std::string(), std::string("AAAAA"), code + "A",
        code.substr(0, 22)}) {
    const auto r = Ask(*s, {guess, "eve", kHash});
    ASSERT_EQ(r.status, proto::ResponseStatus::Error);
    EXPECT_EQ(r.error->code, "wrong_code") << guess;
  }
  EXPECT_FALSE(fs::exists(Paths().users_file));
  // Five wrong: now even the right code waits.
  const auto locked = Ask(*s, {code, "ada", kHash});
  ASSERT_EQ(locked.status, proto::ResponseStatus::Error);
  EXPECT_EQ(locked.error->code, "locked");
  EXPECT_FALSE(fs::exists(Paths().users_file));
  now_ += f::confd::kSetupLockoutS - 1;
  EXPECT_EQ(Ask(*s, {code, "ada", kHash}).error->code, "locked");
  now_ += 2;
  EXPECT_EQ(Ask(*s, {code, "ada", kHash}).status, proto::ResponseStatus::Ok);
}

TEST_F(Setup, WhatIsNotANameOrAHashIsRefusedAndTheCodeStaysGood) {
  auto s = Make();
  s->Prepare();
  const auto code = Code();
  EXPECT_EQ(Ask(*s, {code, "../etc", kHash}).error->code, "bad_name");
  EXPECT_EQ(Ask(*s, {code, "a:admin", kHash}).error->code, "bad_name");
  EXPECT_EQ(Ask(*s, {code, "ada", "hunter2hunter2"}).error->code, "bad_hash");
  // A hash that would smuggle a second account into the file.
  EXPECT_EQ(Ask(*s, {code, "ada", std::string(kHash) + "\neve:admin:x"})
                .error->code,
            "bad_hash");
  EXPECT_EQ(Ask(*s, {code, "ada"}).error->code, "bad_args");
  EXPECT_FALSE(fs::exists(Paths().users_file));
  EXPECT_EQ(Ask(*s, {code, "ada", kHash}).status, proto::ResponseStatus::Ok);
}

TEST_F(Setup, AnAccountsFileThatCannotBeReadIsNotAnEmptyOne) {
  std::ofstream(Paths().users_file) << "this is not an accounts file\n";
  auto s = Make();
  s->Prepare();
  EXPECT_FALSE(fs::exists(Paths().code_file));
  EXPECT_FALSE(s->SetupPending());
  EXPECT_EQ(Ask(*s, {"ANY", "ada", kHash}).error->code, "already_set_up");
}

TEST_F(Setup, ARealHashOfThisFrameworkIsTaken) {
  auto s = Make();
  s->Prepare();
  const auto hash = auth::HashPassword("correct horse battery",
                                       auth::MinimumCost());
  ASSERT_TRUE(hash.has_value());
  ASSERT_EQ(Ask(*s, {Code(), "ada", *hash}).status,
            proto::ResponseStatus::Ok);
  const auto users = auth::LoadUsersFile(Paths().users_file);
  ASSERT_TRUE(users.has_value());
  EXPECT_TRUE(auth::VerifyPassword((*users)[0].hash,
                                   "correct horse battery"));
}

TEST_F(Setup, TheFirstStartMakesACertificateAndLaterOnesKeepIt) {
  auto s = Make();
  const auto said = s->Prepare();
  const auto dir = fs::path(Paths().tls_dir);
  const auto cert = Read(dir / "console.crt");
  const auto key = Read(dir / "console.key");
  EXPECT_NE(cert.find("BEGIN CERTIFICATE"), std::string::npos);
  EXPECT_NE(key.find("PRIVATE KEY"), std::string::npos);
  EXPECT_EQ(Mode(dir / "console.key"), 0640);
  EXPECT_EQ(Mode(dir / "console.crt"), 0644);
  EXPECT_EQ(Read(dir / "console.origin"), "self-signed\n");
  EXPECT_FALSE(f::confd::CheckCertAndKey(cert, key, now_).has_value());
  const auto info = f::confd::DescribeCert(cert);
  ASSERT_TRUE(info.has_value());
  EXPECT_EQ(info->fingerprint.size(), 95U);
  EXPECT_EQ(Read(dir / "console.fingerprint"), info->fingerprint + "\n");
  EXPECT_NE(info->subject.find("fw-test"), std::string::npos);
  EXPECT_GT(info->not_after, now_ + 9 * 365 * 86400LL);
  // The key is in no log line.
  for (const auto& line : said) {
    EXPECT_EQ(line.find("PRIVATE"), std::string::npos);
  }
  Make()->Prepare();
  EXPECT_EQ(Read(dir / "console.crt"), cert);
  EXPECT_EQ(Read(dir / "console.key"), key);
}

TEST_F(Setup, OnlyAPairThatCanServeReplacesTheCertificate) {
  auto s = Make();
  s->Prepare();
  const auto dir = fs::path(Paths().tls_dir);
  const auto old_cert = Read(dir / "console.crt");
  const auto mine = f::confd::MakeSelfSigned("mine.example", now_);
  const auto other = f::confd::MakeSelfSigned("other.example", now_);
  ASSERT_TRUE(mine.has_value() && other.has_value());
  auto install = [&](std::vector<std::string> args) {
    proto::Request r;
    r.args = std::move(args);
    return s->TlsInstallVerb()(r);
  };
  auto refused = [&](std::vector<std::string> args, const char* word) {
    const auto r = install(std::move(args));
    EXPECT_EQ(r.status, proto::ResponseStatus::Error);
    if (r.error) {
      EXPECT_NE(r.error->message.find(word), std::string::npos)
          << r.error->message;
    }
    EXPECT_EQ(Read(dir / "console.crt"), old_cert);
  };
  refused({mine->first}, "takes a certificate and a key");
  refused({"not pem", mine->second}, "not PEM");
  refused({mine->first, "not a key"}, "not an unencrypted PEM");
  refused({mine->first, other->second}, "not the key of this certificate");
  refused({std::string(f::confd::kMaxPemBytes + 1, 'x'), mine->second},
          "is not taken");
  // One that has run out: made eleven years ago.
  const auto old = f::confd::MakeSelfSigned("old.example",
                                            now_ - 11 * 365 * 86400LL);
  ASSERT_TRUE(old.has_value());
  refused({old->first, old->second}, "expired");

  const auto ok = install({mine->first, mine->second});
  ASSERT_EQ(ok.status, proto::ResponseStatus::Ok)
      << (ok.error ? ok.error->message : "");
  EXPECT_EQ(Read(dir / "console.crt"), mine->first);
  EXPECT_EQ(Read(dir / "console.key"), mine->second);
  EXPECT_EQ(Mode(dir / "console.key"), 0640);
  EXPECT_EQ(Read(dir / "console.origin"), "installed\n");
  const auto info = f::confd::DescribeCert(mine->first);
  EXPECT_NE(Data(ok).find("fingerprint=" + info->fingerprint),
            std::string::npos);
  // A restart does not put the self-signed one back.
  Make()->Prepare();
  EXPECT_EQ(Read(dir / "console.crt"), mine->first);
  const auto status = Data(s->StatusVerb()(proto::Request{}));
  EXPECT_NE(status.find("tls_origin=installed"), std::string::npos);
  EXPECT_NE(status.find("setup_pending=yes"), std::string::npos);
  EXPECT_EQ(status.find(Read(Paths().code_file)), std::string::npos);
}

// -- the accounts, from Settings, Access and My account ------------------

class Accounts : public Setup {
 protected:
  void SetUp() override {
    Setup::SetUp();
    const char* const other =
        "$argon2id$v=19$m=65536,t=2,p=1$b3RoZXJzYWx0b3RoZXJz$"
        "QWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo";
    auth::WriteUsersFile(Paths().users_file,
                         {{"ada", auth::Role::Admin, kHash},
                          {"olga", auth::Role::Operator, other}});
    s_ = Make();
  }

  // One verb, asked by `user` in `role`, the way the console asks.
  auto Call(const char* verb, const std::string& user,
            const std::string& role, std::vector<std::string> args)
      -> proto::Response {
    proto::Request r;
    r.command = verb;
    r.user = user;
    r.role = role;
    r.args = std::move(args);
    const std::string v = verb;
    if (v == f::confd::kUiUsersVerb) return s_->UsersVerb()(r);
    if (v == f::confd::kUiUserSetVerb) return s_->UserSetVerb()(r);
    if (v == f::confd::kUiUserDeleteVerb) return s_->UserDeleteVerb()(r);
    return s_->PasswordVerb()(r);
  }

  auto Users() const -> std::vector<auth::UserRecord> {
    auto u = auth::LoadUsersFile(Paths().users_file);
    return u ? *u : std::vector<auth::UserRecord>{};
  }

  auto Find(const std::string& name) const -> std::optional<auth::UserRecord> {
    for (const auto& u : Users()) {
      if (u.name == name) return u;
    }
    return std::nullopt;
  }

  std::unique_ptr<ConsoleSetup> s_;
};

TEST_F(Accounts, AnAdminListsThemAndNobodyElseDoes) {
  const auto got = Call(f::confd::kUiUsersVerb, "ada", "admin", {});
  ASSERT_EQ(got.status, proto::ResponseStatus::Ok);
  const auto j = nlohmann::json::parse(Data(got));
  ASSERT_EQ(j["users"].size(), 2U);
  EXPECT_EQ(j["users"][1]["user"], "olga");
  EXPECT_EQ(j["users"][1]["role"], "operator");
  // Names and roles only: no hash ever leaves.
  EXPECT_EQ(Data(got).find("argon2id"), std::string::npos);
  for (const char* role : {"operator", "viewer"}) {
    EXPECT_EQ(Call(f::confd::kUiUsersVerb, "olga", role, {}).error->code,
              "forbidden")
        << role;
  }
}

TEST_F(Accounts, AnAdminMakesOneAndChangesItsRoleKeepingItsPassword) {
  auto got = Call(f::confd::kUiUserSetVerb, "ada", "admin",
                  {"vic", "viewer", kHash});
  ASSERT_EQ(got.status, proto::ResponseStatus::Ok) << got.error->message;
  EXPECT_EQ(nlohmann::json::parse(Data(got))["action"], "created");
  ASSERT_TRUE(Find("vic").has_value());
  EXPECT_EQ(Find("vic")->role, auth::Role::Viewer);
  EXPECT_EQ(Mode(Paths().users_file), 0640);
  const auto olga = Find("olga")->hash;
  got = Call(f::confd::kUiUserSetVerb, "ada", "admin",
             {"olga", "admin", "-"});
  ASSERT_EQ(got.status, proto::ResponseStatus::Ok);
  EXPECT_EQ(nlohmann::json::parse(Data(got))["action"], "changed");
  EXPECT_EQ(Find("olga")->role, auth::Role::Admin);
  EXPECT_EQ(Find("olga")->hash, olga);
  // A new account needs a password; `-` keeps one that is there.
  EXPECT_EQ(Call(f::confd::kUiUserSetVerb, "ada", "admin",
                 {"nobody", "viewer", "-"})
                .error->code,
            "not_found");
}

TEST_F(Accounts, WhatIsNotANameARoleOrAHashIsRefused) {
  for (const auto& args : std::vector<std::vector<std::string>>{
           {"Bad Name", "viewer", kHash},
           {"vic", "root", kHash},
           {"vic", "viewer", "hunter2"},
           {"vic", "viewer", std::string(kHash) + "\nmallory:admin:x"},
           {"vic", "viewer"}}) {
    const auto got = Call(f::confd::kUiUserSetVerb, "ada", "admin", args);
    EXPECT_EQ(got.status, proto::ResponseStatus::Error) << args[0];
  }
  EXPECT_EQ(Users().size(), 2U);
}

TEST_F(Accounts, OnlyAnAdminChangesThem) {
  EXPECT_EQ(Call(f::confd::kUiUserSetVerb, "olga", "operator",
                 {"olga", "admin", "-"})
                .error->code,
            "forbidden");
  EXPECT_EQ(Call(f::confd::kUiUserDeleteVerb, "olga", "operator", {"ada"})
                .error->code,
            "forbidden");
  EXPECT_EQ(Find("olga")->role, auth::Role::Operator);
  EXPECT_TRUE(Find("ada").has_value());
}

TEST_F(Accounts, TheBoxIsNeverLeftWithoutAnAdmin) {
  EXPECT_EQ(Call(f::confd::kUiUserDeleteVerb, "ada", "admin", {"ada"})
                .error->code,
            "last_admin");
  EXPECT_EQ(Call(f::confd::kUiUserSetVerb, "ada", "admin",
                 {"ada", "operator", "-"})
                .error->code,
            "last_admin");
  EXPECT_EQ(Find("ada")->role, auth::Role::Admin);
  // With a second admin, the first may go.
  ASSERT_EQ(Call(f::confd::kUiUserSetVerb, "ada", "admin",
                 {"olga", "admin", "-"})
                .status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(Call(f::confd::kUiUserDeleteVerb, "olga", "admin", {"ada"})
                .status,
            proto::ResponseStatus::Ok);
  EXPECT_FALSE(Find("ada").has_value());
  EXPECT_EQ(Call(f::confd::kUiUserDeleteVerb, "olga", "admin", {"ada"})
                .error->code,
            "not_found");
}

TEST_F(Accounts, APasswordIsItsOwnAccountsOrAnAdminsToChange) {
  const auto hash = auth::HashPassword("a new one, long enough",
                                       auth::MinimumCost());
  ASSERT_TRUE(hash.has_value());
  // Olga her own, keeping her role.
  ASSERT_EQ(Call(f::confd::kUiPasswordVerb, "olga", "operator",
                 {"olga", *hash})
                .status,
            proto::ResponseStatus::Ok);
  EXPECT_TRUE(auth::VerifyPassword(Find("olga")->hash,
                                   "a new one, long enough"));
  EXPECT_EQ(Find("olga")->role, auth::Role::Operator);
  // Not somebody else's.
  EXPECT_EQ(Call(f::confd::kUiPasswordVerb, "olga", "operator",
                 {"ada", *hash})
                .error->code,
            "forbidden");
  EXPECT_EQ(Find("ada")->hash, kHash);
  // An admin anybody's; a hash it is not, never.
  EXPECT_EQ(Call(f::confd::kUiPasswordVerb, "ada", "admin",
                 {"olga", kHash})
                .status,
            proto::ResponseStatus::Ok);
  EXPECT_EQ(Call(f::confd::kUiPasswordVerb, "ada", "admin",
                 {"ada", "plain text"})
                .error->code,
            "bad_hash");
}

TEST_F(Accounts, WithTheFeatureOffNothingIsListedOrChanged) {
  f::confd::ConsoleDeps d;
  d.now_s = [] { return std::int64_t{0}; };
  d.users_off = [] {
    return std::optional<std::string>("console accounts are turned off");
  };
  s_ = std::make_unique<ConsoleSetup>(Paths(), d);
  for (const char* verb :
       {f::confd::kUiUsersVerb, f::confd::kUiUserDeleteVerb,
        f::confd::kUiPasswordVerb}) {
    const auto got = Call(verb, "ada", "admin", {"olga", kHash});
    ASSERT_EQ(got.status, proto::ResponseStatus::Error) << verb;
    EXPECT_EQ(got.error->code, "feature_off") << verb;
  }
  EXPECT_EQ(Users().size(), 2U);
}

}  // namespace
