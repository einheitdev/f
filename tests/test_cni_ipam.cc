/// @file test_cni_ipam.cc
/// @brief f-cni's host-local allocation: idempotence, exhaustion,
/// release, reuse order, GC, and the on-disk form the reference plugin
/// shares.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>

#include "f/cni/ipam.h"

namespace f::cni {
namespace {

namespace fs = std::filesystem;

class HostLocalTest : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() /
           ("f_cni_ipam_" + std::to_string(::getpid()) + "_" +
            ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::remove_all(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }

  /// A /29: .1 to .6 handed out.
  auto Small() -> HostLocalStore {
    Range r;
    r.subnet = *ParseCidr4("10.0.0.0/29");
    r.start = r.subnet.First() + 1;
    r.end = r.subnet.Last() - 1;
    return HostLocalStore(dir_, r);
  }

  fs::path dir_;
};

TEST_F(HostLocalTest, AllocatesInOrderAndIsIdempotent) {
  auto s = Small();
  auto a = s.Allocate("c1", "eth0");
  ASSERT_TRUE(a.has_value());
  EXPECT_EQ(FormatIpv4(*a), "10.0.0.1");
  auto again = s.Allocate("c1", "eth0");
  ASSERT_TRUE(again.has_value());
  EXPECT_EQ(*again, *a);
  auto b = s.Allocate("c2", "eth0");
  EXPECT_EQ(FormatIpv4(*b), "10.0.0.2");
  // A second interface of the same container is a second allocation.
  auto c = s.Allocate("c1", "net1");
  EXPECT_EQ(FormatIpv4(*c), "10.0.0.3");
  EXPECT_EQ(s.Count(), 3u);
}

TEST_F(HostLocalTest, TheOnDiskFormIsHostLocals) {
  auto s = Small();
  ASSERT_TRUE(s.Allocate("abc", "eth0").has_value());
  std::ifstream in(dir_ / "10.0.0.1");
  std::stringstream ss;
  ss << in.rdbuf();
  EXPECT_EQ(ss.str(), "abc\r\neth0");
  std::ifstream last(dir_ / "last_reserved_ip.0");
  std::string text;
  last >> text;
  EXPECT_EQ(text, "10.0.0.1");
  EXPECT_TRUE(fs::exists(dir_ / "lock"));
}

TEST_F(HostLocalTest, ExhaustionIsRefusedWithItsOwnCode) {
  auto s = Small();
  for (int i = 0; i < 6; ++i) {
    ASSERT_TRUE(s.Allocate("c" + std::to_string(i), "eth0").has_value()) << i;
  }
  auto full = s.Allocate("c6", "eth0");
  ASSERT_FALSE(full.has_value());
  EXPECT_EQ(full.error().code, ErrorCode::kIpamExhausted);
  EXPECT_NE(full.error().msg.find("10.0.0.0/29"), std::string::npos);
  // Exhaustion changes nothing on disk.
  EXPECT_EQ(s.Count(), 6u);
  // An existing holder still gets its address back when full.
  EXPECT_TRUE(s.Allocate("c3", "eth0").has_value());
}

TEST_F(HostLocalTest, ReleaseFreesAndIsIdempotent) {
  auto s = Small();
  auto a = s.Allocate("c1", "eth0");
  auto freed = s.Release("c1", "eth0");
  ASSERT_TRUE(freed.has_value());
  ASSERT_TRUE(freed->has_value());
  EXPECT_EQ(**freed, *a);
  EXPECT_FALSE(s.Find("c1", "eth0").has_value());
  auto again = s.Release("c1", "eth0");
  ASSERT_TRUE(again.has_value());
  EXPECT_FALSE(again->has_value());
  // Releasing from a store that never existed is not an error either.
  Range r;
  r.subnet = *ParseCidr4("10.1.0.0/24");
  r.start = r.subnet.First() + 1;
  r.end = r.subnet.Last() - 1;
  HostLocalStore never(dir_ / "never", r);
  EXPECT_TRUE(never.Release("x", "eth0").has_value());
  EXPECT_FALSE(fs::exists(dir_ / "never"));
}

TEST_F(HostLocalTest, AFreedAddressIsReusedLast) {
  auto s = Small();
  ASSERT_TRUE(s.Allocate("c1", "eth0").has_value());
  ASSERT_TRUE(s.Allocate("c2", "eth0").has_value());
  ASSERT_TRUE(s.Release("c1", "eth0").has_value());
  // .1 is free, but the search goes on from .2: .3 first.
  EXPECT_EQ(FormatIpv4(*s.Allocate("c3", "eth0")), "10.0.0.3");
  for (int i = 4; i <= 6; ++i) {
    ASSERT_TRUE(s.Allocate("c" + std::to_string(i), "eth0").has_value());
  }
  // Everything else taken: it wraps round to the freed one.
  EXPECT_EQ(FormatIpv4(*s.Allocate("c7", "eth0")), "10.0.0.1");
}

TEST_F(HostLocalTest, TheGatewayIsNeverHandedOut) {
  Range r;
  r.subnet = *ParseCidr4("10.0.0.0/30");
  r.start = r.subnet.First() + 1;
  r.end = r.subnet.Last() - 1;
  r.reserved = *ParseIpv4("10.0.0.1");
  HostLocalStore s(dir_, r);
  EXPECT_EQ(FormatIpv4(*s.Allocate("a", "eth0")), "10.0.0.2");
  EXPECT_EQ(s.Allocate("b", "eth0").error().code, ErrorCode::kIpamExhausted);
}

TEST_F(HostLocalTest, GcKeepsOnlyTheValidAttachments) {
  auto s = Small();
  ASSERT_TRUE(s.Allocate("keep", "eth0").has_value());
  ASSERT_TRUE(s.Allocate("gone", "eth0").has_value());
  ASSERT_TRUE(s.Allocate("keep", "net1").has_value());
  auto freed = s.ReleaseAllExcept({Attachment{"keep", "eth0"}});
  ASSERT_TRUE(freed.has_value());
  EXPECT_EQ(freed->size(), 2u);
  EXPECT_TRUE(s.Find("keep", "eth0").has_value());
  EXPECT_FALSE(s.Find("gone", "eth0").has_value());
  EXPECT_FALSE(s.Find("keep", "net1").has_value());
}

TEST_F(HostLocalTest, ReadsAnEntryTheReferencePluginWrote) {
  fs::create_directories(dir_);
  // Older host-local wrote the container ID alone.
  std::ofstream(dir_ / "10.0.0.4") << "legacy";
  auto s = Small();
  EXPECT_EQ(FormatIpv4(*s.Find("legacy", "eth0")), "10.0.0.4");
  // And it is in use: nobody else gets .4.
  for (int i = 0; i < 5; ++i) {
    auto a = s.Allocate("n" + std::to_string(i), "eth0");
    ASSERT_TRUE(a.has_value());
    EXPECT_NE(FormatIpv4(*a), "10.0.0.4");
  }
}

}  // namespace
}  // namespace f::cni
