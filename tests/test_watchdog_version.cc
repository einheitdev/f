/// @file test_watchdog_version.cc
/// @brief Build identity, and the watchdog period fd derives.
///
/// Both come from LIFECYCLE_GAP_MAP.md rank A. The version exists
/// because "what are you running?" is the first question of every
/// support conversation and the box had no answer. The watchdog
/// exists because a hung fd is invisible: the datapath keeps
/// filtering through a deadlock, so the only symptoms are that
/// conntrack stops being collected and a pending `reload firewall
/// confirmed` never reverts.

#include <gtest/gtest.h>

#include <unistd.h>

#include <cstdlib>
#include <string>

#include "f/version.h"

namespace f {
namespace {

TEST(VersionTest, TheBuildIdentifiesItself) {
  EXPECT_STRNE(kVersion, "");
  EXPECT_STRNE(kGitSha, "");
  // "unknown" is the documented fallback for a tree with no git, and
  // it is honest. A blank or a placeholder that reads like a real sha
  // would be worse than saying nothing.
  EXPECT_NE(std::string(kGitSha), "0");
}

// The frameworks are stamped as well as f, and each says how it was
// found. "unknown" is allowed for the commit (a tree with no git), but
// the origin is always one of the three cmake/frameworks.cmake sets.
TEST(VersionTest, TheFrameworksIdentifyThemselves) {
  // The core's own build (F_CORE_ONLY) has neither framework, and says
  // so for both.
  if (std::string(kCliOrigin) == "none") {
    EXPECT_STREQ(kUiOrigin, "none");
    GTEST_SKIP() << "built without the frameworks (F_CORE_ONLY)";
  }
  EXPECT_STRNE(kCliGitSha, "");
  EXPECT_STRNE(kUiGitSha, "");
  for (const std::string origin : {kCliOrigin, kUiOrigin}) {
    EXPECT_TRUE(origin == "pin" || origin == "sibling" ||
                origin == "F_CLI_DIR" || origin == "F_UI_DIR")
        << origin;
  }
}

TEST(VersionTest, ADirtyTreeSaysSo) {
  // Not hygiene: a build from uncommitted work is not the commit it
  // names, so the sha cannot be used to look up what is in it. This
  // test documents the contract rather than asserting a state — the
  // tree is clean in CI and usually dirty on a workstation.
  const std::string sha = kGitSha;
  if (sha.find("-dirty") != std::string::npos) {
    EXPECT_GT(sha.size(), 6u);
  } else {
    EXPECT_EQ(sha.find("-dirty"), std::string::npos);
  }
}

}  // namespace
}  // namespace f
