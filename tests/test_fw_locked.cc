/// @file test_fw_locked.cc
/// @brief `einheit-f --locked`, as the web console's terminal runs it:
/// no file named on the command line, and `edit` only on a policy
/// file (the editor itself runs in a sandbox: test_fw_policy_editor.cc).

#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/locked.h"

namespace einheit::adapters::fw {
namespace {

// `edit` and `set editor` run: the editor is the configuration's and
// runs sandboxed. What `edit` may open is a file of the policy.
TEST(Locked, EditOpensAPolicyFileAndNothingElse) {
  EXPECT_FALSE(LockedRefusal("edit", {}).has_value());
  EXPECT_FALSE(LockedRefusal("set_editor", {"vim"}).has_value());
  EXPECT_FALSE(LockedRefusal("editor_clear", {}).has_value());
  for (const char* ok : {"main", "main.fw", "lan", "rules.fw",
                         "zones/lan.fw", "servers/web.fw"}) {
    EXPECT_FALSE(LockedRefusal("edit", {ok}).has_value()) << ok;
  }
  for (const char* bad :
       {"/etc/shadow", "ui-users", "system.yaml", "../shadow.fw",
        "/etc/f/rules.fw", "a/../../b.fw", ".hidden.fw", "x.txt",
        "fd.yaml", ""}) {
    const auto why = LockedRefusal("edit", {bad});
    ASSERT_TRUE(why.has_value()) << bad;
    EXPECT_NE(why->find("not a policy file"), std::string::npos) << *why;
  }
}

TEST(Locked, NoFileNamedOnTheCommandLineIsRead) {
  EXPECT_TRUE(LockedRefusal("load_config", {"/etc/shadow"}).has_value());
  EXPECT_TRUE(LockedRefusal("load_config", {"backup.yaml"}).has_value());
  EXPECT_TRUE(LockedRefusal("ui_certificate_set",
                            {"/root/.ssh/id_ed25519", "/etc/shadow"})
                  .has_value());
}

TEST(Locked, APolicyFileIsNamedNeverGivenAsAPath) {
  EXPECT_FALSE(LockedRefusal("new_file", {"guests.fw"}).has_value());
  EXPECT_FALSE(
      LockedRefusal("rename_file", {"guests.fw", "visitors.fw"})
          .has_value());
  EXPECT_FALSE(LockedRefusal("delete_file", {"old-rules.fw"}).has_value());
  for (const std::vector<std::string>& bad :
       {std::vector<std::string>{"/etc/passwd"},
        std::vector<std::string>{"../../etc/x"},
        std::vector<std::string>{".hidden"},
        std::vector<std::string>{"a/b.fw"},
        std::vector<std::string>{"a b.fw"},
        std::vector<std::string>{"guests.fw", "/tmp/x"},
        std::vector<std::string>{std::string(65, 'a')},
        std::vector<std::string>{""}}) {
    EXPECT_TRUE(LockedRefusal("new_file", bad).has_value()) << bad[0];
    EXPECT_TRUE(LockedRefusal("delete_file", bad).has_value()) << bad[0];
  }
}

// `policy file` names a file by its path in the policy directory, and
// only a path a policy file may have.
TEST(Locked, APolicyDirectorysFileIsAPathInIt) {
  EXPECT_FALSE(LockedRefusal("policy_file_add", {"servers/web.fw"})
                   .has_value());
  EXPECT_FALSE(LockedRefusal("policy_file_rename",
                             {"zones/lan.fw", "servers/web.fw"})
                   .has_value());
  EXPECT_FALSE(LockedRefusal("policy_file_remove", {"office.fw"})
                   .has_value());
  for (const char* bad : {"/etc/passwd", "../x.fw", "a/../b.fw", ".x.fw",
                          "a b.fw", "x.txt", ""}) {
    EXPECT_TRUE(LockedRefusal("policy_file_add", {bad}).has_value()) << bad;
    EXPECT_TRUE(LockedRefusal("policy_file_rename", {"a.fw", bad})
                    .has_value())
        << bad;
  }
}

TEST(Locked, EverythingElseIsTheCLIsOwnToJudge) {
  for (const char* cmd :
       {"show_status", "commit", "configure", "set_rule", "confirm",
        "ui_user_set", "show_log", "show_install", "apply_system"}) {
    EXPECT_FALSE(LockedRefusal(cmd, {"/etc/passwd"}).has_value()) << cmd;
  }
}

}  // namespace
}  // namespace einheit::adapters::fw
