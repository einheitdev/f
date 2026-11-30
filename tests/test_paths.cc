/// @file test_paths.cc
/// @brief The bundle root moved; a box that has not moved with it
///        still boots, and is told.

#include <gtest/gtest.h>

#include <set>
#include <string>

#include "f/paths.h"

namespace f {
namespace {

auto Having(std::set<std::string> dirs) {
  return [dirs](const std::string& d) { return dirs.contains(d); };
}

TEST(BundleDirTest, TheDefaultIsUnderVarLib) {
  EXPECT_STREQ(kBundleDir, "/var/lib/f/compiled");
  auto c = ChooseBundleDir("", Having({}));
  EXPECT_EQ(c.dir, kBundleDir);
  EXPECT_TRUE(c.warning.empty());
}

TEST(BundleDirTest, ANamedDirectoryWinsEvenWhenEmpty) {
  // Whoever named a directory meant it. Reading the legacy one
  // instead would be a box running a policy nobody pointed it at.
  auto c = ChooseBundleDir("/srv/bundles", Having({kLegacyBundleDir}));
  EXPECT_EQ(c.dir, "/srv/bundles");
  EXPECT_TRUE(c.warning.empty());
}

TEST(BundleDirTest, TheOldPathIsNeverReadButIsExplained) {
  // 0.6.0 was the last release that booted from the old path. A box
  // still carrying its bundles there gets the new location -- where fd
  // will refuse for want of a `current` -- and the exact move to make.
  auto c = ChooseBundleDir("", Having({kLegacyBundleDir}));
  EXPECT_EQ(c.dir, kBundleDir);
  EXPECT_NE(c.warning.find(kLegacyBundleDir), std::string::npos);
  EXPECT_NE(c.warning.find(std::string("mv ") + kLegacyBundleDir),
            std::string::npos);
  EXPECT_NE(c.warning.find("no longer reads"), std::string::npos);
}

TEST(BundleDirTest, TheNewLocationWinsOnceItHasACurrent) {
  // Both present is a box half-way through the move. The new one is
  // where reloads go, so it is the one that is up to date.
  auto c = ChooseBundleDir("", Having({kBundleDir, kLegacyBundleDir}));
  EXPECT_EQ(c.dir, kBundleDir);
  EXPECT_TRUE(c.warning.empty());
}

}  // namespace
}  // namespace f
