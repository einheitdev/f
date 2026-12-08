/// @file test_sysconfig_ssh.cc
/// @brief `ssh:` in system.yaml: parsed, validated, edited, the sshd
/// drop-in it becomes, `sshd -t` on it, and who could still sign in.

#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/ssh.h"
#include "f/sysconfig/validate.h"

namespace {

namespace fs = std::filesystem;
namespace sc = f::sysconfig;

constexpr const char* kBase =
    "hostname: fw\n"
    "zones:\n"
    "  lan: {}\n"
    "interfaces:\n"
    "  lan0:\n"
    "    mac: 52:54:00:00:00:01\n"
    "    address: 10.9.0.1/24\n"
    "    zone: lan\n";

auto Parse(const std::string& text) -> sc::SystemConfig {
  auto parsed = sc::ParseSystemConfigString(text);
  EXPECT_TRUE(parsed.has_value());
  return parsed ? *parsed : sc::SystemConfig{};
}

auto ErrorCodes(const std::string& text) -> std::vector<std::string> {
  std::vector<std::string> out;
  auto parsed = sc::ParseSystemConfigString(text);
  if (!parsed) {
    for (const auto& d : parsed.error().diagnostics) out.push_back(d.code);
    return out;
  }
  for (const auto& d : sc::Validate(*parsed).Errors()) out.push_back(d.code);
  return out;
}

auto ReadFile(const fs::path& p) -> std::string {
  std::ifstream in(p);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

TEST(SshModel, WithoutTheSectionFLeavesSshdAlone) {
  const auto cfg = Parse(kBase);
  EXPECT_FALSE(cfg.ssh.stated);
  const auto plan = sc::PlanSshd(cfg, true);
  EXPECT_FALSE(plan.managed);
  EXPECT_TRUE(plan.content.empty());
}

TEST(SshModel, AnEmptySectionHandsSshdToFWithTheDefaults) {
  const auto cfg = Parse(std::string(kBase) + "ssh:\n");
  EXPECT_TRUE(cfg.ssh.stated);
  EXPECT_TRUE(cfg.ssh.enabled);
  EXPECT_EQ(cfg.ssh.port, 22);
  EXPECT_FALSE(cfg.ssh.password.has_value());
  EXPECT_EQ(cfg.ssh.root_login, "keys");
}

TEST(SshModel, ReadsEverySetting) {
  const auto cfg = Parse(std::string(kBase) +
                         "ssh:\n  enabled: off\n  port: 2222\n"
                         "  password: on\n  root_login: off\n");
  EXPECT_FALSE(cfg.ssh.enabled);
  EXPECT_EQ(cfg.ssh.port, 2222);
  ASSERT_TRUE(cfg.ssh.password.has_value());
  EXPECT_TRUE(*cfg.ssh.password);
  EXPECT_EQ(cfg.ssh.root_login, "off");
}

TEST(SshModel, RefusesWhatIsNotASetting) {
  EXPECT_EQ(ErrorCodes(std::string(kBase) + "ssh:\n  colour: blue\n"),
            std::vector<std::string>{"SC101"});
  EXPECT_EQ(ErrorCodes(std::string(kBase) + "ssh:\n  password: maybe\n"),
            std::vector<std::string>{"SC130"});
  EXPECT_EQ(ErrorCodes(std::string(kBase) + "ssh:\n  port: twenty\n"),
            std::vector<std::string>{"SC131"});
  EXPECT_EQ(ErrorCodes(std::string(kBase) + "ssh:\n  port: 70000\n"),
            std::vector<std::string>{"SC132"});
  // sshd binds every address: the console's port and DNS's are theirs.
  EXPECT_EQ(ErrorCodes(std::string(kBase) + "ssh:\n  port: 443\n"),
            std::vector<std::string>{"SC132"});
  EXPECT_EQ(ErrorCodes(std::string(kBase) + "ssh:\n  root_login: yes\n"),
            std::vector<std::string>{"SC133"});
  EXPECT_TRUE(ErrorCodes(std::string(kBase) + "ssh:\n  port: 2222\n").empty());
}

TEST(SshModel, ASwitchedOffFeatureRefusesTheSection) {
  const auto features = sc::ParseFeatures("profile: host\n", "features.yaml");
  EXPECT_FALSE(features.Enabled(sc::Feature::kSsh));
  auto about_sshd = [&](const std::string& text) {
    int n = 0;
    for (const auto& d : sc::CheckFeatures(Parse(text), features)) {
      if (d.message.find("runs sshd") != std::string::npos) ++n;
    }
    return n;
  };
  EXPECT_EQ(about_sshd(std::string(kBase) + "ssh:\n"), 1);
  EXPECT_EQ(about_sshd(kBase), 0);
}

TEST(SshFeature, IsOnForTheApplianceAndOffWhereTheHostOwnsSshd) {
  EXPECT_TRUE(sc::ProfileDefault(sc::Profile::kAppliance, sc::Feature::kSsh));
  EXPECT_FALSE(sc::ProfileDefault(sc::Profile::kHost, sc::Feature::kSsh));
  EXPECT_FALSE(
      sc::ProfileDefault(sc::Profile::kKubernetes, sc::Feature::kSsh));
  EXPECT_EQ(sc::FeatureByKey("ssh"), sc::Feature::kSsh);
}

// -- edits ---------------------------------------------------------------

TEST(SshEdit, TheFirstSettingAddsTheSectionAndKeepsTheRest) {
  const std::string doc = std::string("# my box\n") + kBase;
  const auto out = sc::SetSshSetting(doc, "port", "2222");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_TRUE(out->starts_with("# my box\n"));
  EXPECT_NE(out->find("\nssh:\n  port: 2222"), std::string::npos) << *out;
  const auto again = sc::SetSshSetting(*out, "port", "2200");
  ASSERT_TRUE(again.has_value());
  EXPECT_EQ(Parse(*again).ssh.port, 2200);
  EXPECT_EQ(again->find("2222"), std::string::npos);
  const auto pw = sc::SetSshSetting(*again, "password", "off");
  ASSERT_TRUE(pw.has_value());
  EXPECT_FALSE(*Parse(*pw).ssh.password);
  // Empty: back to the default.
  const auto back = sc::SetSshSetting(*pw, "password", "");
  ASSERT_TRUE(back.has_value());
  EXPECT_FALSE(Parse(*back).ssh.password.has_value());
  EXPECT_EQ(Parse(*back).ssh.port, 2200);
}

TEST(SshEdit, AnEmptyInlineSectionBecomesABlock) {
  const auto out =
      sc::SetSshSetting(std::string(kBase) + "ssh: {}\n", "enabled", "on");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_NE(out->find("ssh:\n  enabled: on"), std::string::npos) << *out;
}

TEST(SshEdit, RefusesWhatDoesNotParseAndWhatIsNotASetting) {
  EXPECT_FALSE(sc::SetSshSetting(kBase, "colour", "blue").has_value());
  EXPECT_FALSE(sc::SetSshSetting(kBase, "password", "maybe").has_value());
  EXPECT_FALSE(sc::SetSshSetting(kBase, "port", "").has_value());
}

TEST(SshEdit, ClearingGivesSshdBack) {
  const auto with = sc::SetSshSetting(kBase, "port", "2222");
  ASSERT_TRUE(with.has_value());
  const auto out = sc::ClearSsh(*with);
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_FALSE(Parse(*out).ssh.stated);
  EXPECT_EQ(out->find("ssh"), std::string::npos);
  EXPECT_FALSE(sc::ClearSsh(kBase).has_value());
}

// -- the drop-in ---------------------------------------------------------

TEST(SshdPlan, SaysWhoMaySignInAndHow) {
  const auto plan =
      sc::PlanSshd(Parse(std::string(kBase) + "ssh:\n  port: 2222\n"), true,
                   "/etc/f/ssh/authorized_keys");
  ASSERT_TRUE(plan.managed);
  const auto& c = plan.content;
  EXPECT_NE(c.find("\nPort 2222\n"), std::string::npos) << c;
  EXPECT_NE(c.find("\nAllowGroups root f-admin f-operator\n"),
            std::string::npos);
  EXPECT_NE(c.find("\nPermitRootLogin prohibit-password\n"),
            std::string::npos);
  EXPECT_NE(c.find("\nPasswordAuthentication no\n"), std::string::npos);
  EXPECT_NE(c.find("\nKbdInteractiveAuthentication no\n"),
            std::string::npos);
  EXPECT_NE(c.find("AuthorizedKeysFile /etc/f/ssh/authorized_keys/%u "
                   ".ssh/authorized_keys\n"),
            std::string::npos);
  EXPECT_NE(c.find("Match Group f-operator\n  AuthorizedKeysFile "
                   "/etc/f/ssh/authorized_keys/%u\n  DisableForwarding yes\n"),
            std::string::npos)
      << c;
  EXPECT_NE(c.find("\nAllowStreamLocalForwarding no\n"), std::string::npos);
}

TEST(SshdPlan, PasswordsAreOffOnceAnybodyHasAKeyUnlessTheDocumentSays) {
  const auto cfg = Parse(std::string(kBase) + "ssh:\n");
  EXPECT_TRUE(sc::PlanSshd(cfg, false).password);
  EXPECT_FALSE(sc::PlanSshd(cfg, true).password);
  const auto on = Parse(std::string(kBase) + "ssh:\n  password: on\n");
  EXPECT_TRUE(sc::PlanSshd(on, true).password);
  const auto root_off =
      Parse(std::string(kBase) + "ssh:\n  root_login: off\n");
  EXPECT_NE(sc::PlanSshd(root_off, true).content.find("PermitRootLogin no\n"),
            std::string::npos);
}

class SshdApply : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f-sshd-" + std::to_string(::getpid()) + "-" +
            ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::create_directories(dir_);
    opts_.conf_path = (dir_ / "sshd_config.d" / "10-f.conf").string();
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(dir_, ec);
  }
  fs::path dir_;
  sc::SshdOptions opts_;
};

TEST_F(SshdApply, WritesTheDropInWhereSshdReadsItAndChecksIt) {
  int checks = 0;
  opts_.check = [&]() -> std::pair<int, std::string> {
    ++checks;
    // `sshd -t` reads the file where it lies.
    EXPECT_NE(ReadFile(opts_.conf_path).find("Port 2222"), std::string::npos);
    return {0, ""};
  };
  const auto r = sc::ApplySshd(
      Parse(std::string(kBase) + "ssh:\n  port: 2222\n"), true, opts_);
  ASSERT_TRUE(r.has_value()) << r.error().message;
  EXPECT_TRUE(r->changed);
  EXPECT_EQ(checks, 1);
  struct stat st {};
  ASSERT_EQ(::stat(opts_.conf_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 07777, 0644u);
  // The same again changes nothing, and asks sshd nothing.
  const auto again = sc::ApplySshd(
      Parse(std::string(kBase) + "ssh:\n  port: 2222\n"), true, opts_);
  ASSERT_TRUE(again.has_value());
  EXPECT_FALSE(again->changed);
  EXPECT_EQ(checks, 1);
}

TEST_F(SshdApply, ADropInSshdRefusesIsTakenBackAndTheApplyFails) {
  opts_.check = [] { return std::pair<int, std::string>{0, ""}; };
  ASSERT_TRUE(sc::ApplySshd(Parse(std::string(kBase) + "ssh:\n"), true, opts_)
                  .has_value());
  const auto before = ReadFile(opts_.conf_path);
  opts_.check = [] {
    return std::pair<int, std::string>{
        255, "/etc/ssh/sshd_config.d/10-f.conf line 9: Bad configuration"};
  };
  const auto r = sc::ApplySshd(
      Parse(std::string(kBase) + "ssh:\n  port: 2222\n"), true, opts_);
  ASSERT_FALSE(r.has_value());
  EXPECT_EQ(r.error().code, sc::BackendError::kToolRejected);
  EXPECT_NE(r.error().message.find("Bad configuration"), std::string::npos);
  EXPECT_EQ(ReadFile(opts_.conf_path), before);
}

TEST_F(SshdApply, AFirstDropInSshdRefusesLeavesNoFile) {
  opts_.check = [] { return std::pair<int, std::string>{127, "no sshd"}; };
  EXPECT_FALSE(sc::ApplySshd(Parse(std::string(kBase) + "ssh:\n"), true, opts_)
                   .has_value());
  EXPECT_FALSE(fs::exists(opts_.conf_path));
}

TEST_F(SshdApply, WithoutTheSectionFsFileGoesAndAnEditIsNotOverwritten) {
  ASSERT_TRUE(sc::ApplySshd(Parse(std::string(kBase) + "ssh:\n"), true, opts_)
                  .has_value());
  {
    std::ofstream(opts_.conf_path, std::ios::app) << "PermitRootLogin yes\n";
  }
  const auto drifted = sc::ApplySshd(
      Parse(std::string(kBase) + "ssh:\n  port: 2222\n"), true, opts_);
  ASSERT_FALSE(drifted.has_value());
  EXPECT_EQ(drifted.error().code, sc::BackendError::kDrift);
  opts_.refuse_on_drift = false;
  ASSERT_TRUE(sc::ApplySshd(Parse(std::string(kBase) + "ssh:\n"), true, opts_)
                  .has_value());
  const auto gone = sc::ApplySshd(Parse(kBase), true, opts_);
  ASSERT_TRUE(gone.has_value());
  EXPECT_TRUE(gone->removed);
  EXPECT_FALSE(fs::exists(opts_.conf_path));
  // A file f did not write is never removed.
  std::ofstream(opts_.conf_path) << "Port 2200\n";
  EXPECT_FALSE(sc::ApplySshd(Parse(kBase), true, opts_).has_value());
  EXPECT_TRUE(fs::exists(opts_.conf_path));
}

// -- who could still sign in ---------------------------------------------

TEST(SshLockout, PasswordsCannotBeTurnedOffWhileNobodyHasAKey) {
  const auto cfg = Parse(std::string(kBase) + "ssh:\n  password: off\n");
  const auto no = sc::SshLockout(cfg.ssh, {});
  ASSERT_TRUE(no.has_value());
  EXPECT_NE(no->find("no account has an SSH key"), std::string::npos);
  EXPECT_FALSE(sc::SshLockout(cfg.ssh, {.account_keys = 1}).has_value());
  EXPECT_FALSE(sc::SshLockout(cfg.ssh, {.root_keys = 1}).has_value());
}

TEST(SshLockout, NobodyAbleToSignInIsRefusedAndOffIsNot) {
  const auto on = Parse(std::string(kBase) + "ssh:\n");
  EXPECT_TRUE(sc::SshLockout(on.ssh, {}).has_value());
  // A password of their own, on an account in a role group, is a way
  // in while passwords are on.
  EXPECT_FALSE(
      sc::SshLockout(on.ssh, {.password_accounts = 1}).has_value());
  // root's keys do not count when root may not sign in.
  const auto root_off =
      Parse(std::string(kBase) + "ssh:\n  root_login: off\n");
  EXPECT_TRUE(sc::SshLockout(root_off.ssh, {.root_keys = 2}).has_value());
  // SSH off, or left to the system, is never refused: the console is
  // the way in then.
  const auto off = Parse(std::string(kBase) + "ssh:\n  enabled: off\n");
  EXPECT_FALSE(sc::SshLockout(off.ssh, {}).has_value());
  EXPECT_FALSE(sc::SshLockout(Parse(kBase).ssh, {}).has_value());
}

}  // namespace
