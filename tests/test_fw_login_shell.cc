/// @file test_fw_login_shell.cc
/// @brief einheit-f as the login shell of an SSH account: what sshd
/// hands it becomes a command line (adapters/fw/login_shell.h).

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "adapters/fw/feature_gate.h"
#include "adapters/fw/login_shell.h"
#include "f/sysconfig/features.h"

namespace {

using einheit::adapters::fw::ReadLoginShellArgs;
using einheit::adapters::fw::SplitCommandLine;
using Words = std::vector<std::string>;

TEST(LoginShell, SplitsAsAShellWould) {
  std::string error;
  EXPECT_EQ(SplitCommandLine("show status", &error),
            (Words{"show", "status"}));
  EXPECT_EQ(SplitCommandLine("  set rule lan allow tcp 22  ", &error),
            (Words{"set", "rule", "lan", "allow", "tcp", "22"}));
  EXPECT_EQ(SplitCommandLine("add ssh key ana 'ssh-ed25519 AAAA x@y'", &error),
            (Words{"add", "ssh", "key", "ana", "ssh-ed25519 AAAA x@y"}));
  EXPECT_EQ(SplitCommandLine(R"(a "b \"c\" d" e\ f)", &error),
            (Words{"a", R"(b "c" d)", "e f"}));
  EXPECT_TRUE(error.empty());
  EXPECT_TRUE(SplitCommandLine("say 'unclosed", &error).empty());
  EXPECT_FALSE(error.empty());
}

TEST(LoginShell, ACommandFromSshIsACommandLine) {
  auto a = ReadLoginShellArgs({"einheit-f", "-c", "show status"});
  EXPECT_TRUE(a.login);
  EXPECT_EQ(a.args, (Words{"einheit-f", "show", "status"}));
  // `ssh ana@box einheit-f show status` names the CLI first.
  a = ReadLoginShellArgs(
      {"einheit-f", "-c", "/usr/bin/einheit-f --format json show status"});
  EXPECT_EQ(a.args,
            (Words{"einheit-f", "--format", "json", "show", "status"}));
  a = ReadLoginShellArgs({"einheit-f", "-c", "einheit-f"});
  EXPECT_EQ(a.args, (Words{"einheit-f"}));
}

TEST(LoginShell, ALoginIsSeenAndAnOrdinaryRunIsLeftAlone) {
  auto a = ReadLoginShellArgs({"-einheit-f"});
  EXPECT_TRUE(a.login);
  EXPECT_EQ(a.args, (Words{"-einheit-f"}));
  a = ReadLoginShellArgs({"einheit-f", "show", "ssh"});
  EXPECT_FALSE(a.login);
  EXPECT_EQ(a.args, (Words{"einheit-f", "show", "ssh"}));
  a = ReadLoginShellArgs({"einheit-f", "-c"});
  EXPECT_FALSE(a.error.empty());
  a = ReadLoginShellArgs({"einheit-f", "-c", "show 'x"});
  EXPECT_FALSE(a.error.empty());
}

TEST(SshCommands, HangOnTheSshFeature) {
  const auto host =
      f::sysconfig::ParseFeatures("profile: host\n", "features.yaml");
  const f::sysconfig::FeatureSet appliance;
  for (const auto* wire : {"show_ssh", "ssh_set", "ssh_delete",
                           "show_ssh_keys", "ssh_key_add",
                           "ssh_key_delete"}) {
    EXPECT_TRUE(einheit::adapters::fw::RefusalFor(wire, host).has_value())
        << wire;
    EXPECT_FALSE(
        einheit::adapters::fw::RefusalFor(wire, appliance).has_value())
        << wire;
  }
}

}  // namespace
