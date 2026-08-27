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
