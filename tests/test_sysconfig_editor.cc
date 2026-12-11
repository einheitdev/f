/// @file test_sysconfig_editor.cc
/// @brief `editor:` in system.yaml: a name from a fixed list, mapped to
/// one absolute path, set and cleared like the box's other scalars.

#include <gtest/gtest.h>

#include <string>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/editors.h"
#include "f/sysconfig/parse.h"

namespace f::sysconfig {
namespace {

TEST(Editors, EachNameIsOneAbsolutePathAndAPackage) {
  for (const auto& e : Editors()) {
    EXPECT_TRUE(e.path.starts_with("/usr/bin/")) << e.name;
    EXPECT_FALSE(e.package.empty()) << e.name;
    EXPECT_EQ(FindEditor(e.name), &e);
  }
  EXPECT_EQ(FindEditor("vim")->package, "vim");
  EXPECT_EQ(FindEditor("nvim")->package, "neovim");
  EXPECT_EQ(FindEditor("emacs")->package, "emacs-nox");
  EXPECT_EQ(FindEditor("nano")->path, "/usr/bin/nano");
  for (const char* bad : {"", "sh", "/usr/bin/vim", "vim -Z", "VIM", "ed"}) {
    EXPECT_EQ(FindEditor(bad), nullptr) << bad;
  }
  EXPECT_EQ(EditorNames(), "nano, vim, vi, nvim, emacs, mg, zile");
}

TEST(Editors, TheKeyParsesAndANameOffTheListIsRefused) {
  auto ok = ParseSystemConfigString("editor: vim\n");
  ASSERT_TRUE(ok);
  EXPECT_EQ(ok->editor, "vim");
  auto none = ParseSystemConfigString("hostname: f1\n");
  ASSERT_TRUE(none);
  EXPECT_EQ(none->editor, "");
  for (const char* bad : {"editor: /bin/sh\n", "editor: [vim]\n",
                          "editor: vim -c x\n"}) {
    auto refused = ParseSystemConfigString(bad);
    EXPECT_FALSE(refused) << bad;
  }
}

TEST(Editors, SetAndClearRewriteTheDocument) {
  auto set = SetEditor("hostname: f1\ntimezone: UTC\n", "nano");
  ASSERT_TRUE(set) << set.error();
  EXPECT_NE(set->find("timezone: UTC\neditor: nano\n"), std::string::npos)
      << *set;
  auto changed = SetEditor(*set, "emacs");
  ASSERT_TRUE(changed) << changed.error();
  EXPECT_NE(changed->find("editor: emacs"), std::string::npos);
  EXPECT_EQ(changed->find("editor: nano"), std::string::npos);
  auto empty = SetEditor("", "vim");
  ASSERT_TRUE(empty) << empty.error();
  EXPECT_EQ(ParseSystemConfigString(*empty)->editor, "vim");
  EXPECT_FALSE(SetEditor("hostname: f1\n", "/bin/sh"));
  auto cleared = ClearEditor(*changed);
  ASSERT_TRUE(cleared) << cleared.error();
  EXPECT_EQ(ParseSystemConfigString(*cleared)->editor, "");
  EXPECT_EQ(ParseSystemConfigString(*cleared)->hostname, "f1");
  EXPECT_FALSE(ClearEditor("hostname: f1\n"));
}

}  // namespace
}  // namespace f::sysconfig
