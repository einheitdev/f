/// @file test_cni_dataplane.cc
/// @brief f-cni's `disable_ipv6` write against a /proc/sys-shaped tree:
/// it writes the one interface's file and nothing else, says when the
/// kernel has no IPv6, and refuses a name that would leave `conf/`.
/// The write in a real pod's namespace is `tests/system/test_cni.py`'s.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>

#include "f/cni/dataplane.h"

namespace f::cni {
namespace {

namespace fs = std::filesystem;

class DisableIpv6Test : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            ("f_cni_dataplane_" + std::to_string(::getpid()) + "_" +
             ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::remove_all(root_);
  }
  void TearDown() override { fs::remove_all(root_); }

  /// net/ipv6/conf/<name>/disable_ipv6 = 0 for each name.
  auto Interfaces(std::initializer_list<std::string> names) -> void {
    for (const auto& n : names) {
      const auto dir = root_ / "net" / "ipv6" / "conf" / n;
      fs::create_directories(dir);
      std::ofstream(dir / "disable_ipv6") << "0\n";
    }
  }

  auto Value(const std::string& name) -> std::string {
    std::ifstream in(root_ / "net" / "ipv6" / "conf" / name / "disable_ipv6");
    std::string v;
    std::getline(in, v);
    return v;
  }

  fs::path root_;
};

TEST_F(DisableIpv6Test, WritesTheOneInterfaceAndNothingElse) {
  Interfaces({"eth0", "fabc123", "all", "default"});
  auto r = WriteDisableIpv6(root_.string(), "fabc123");
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_TRUE(*r);
  EXPECT_EQ(Value("fabc123"), "1");
  EXPECT_EQ(Value("eth0"), "0");
  EXPECT_EQ(Value("all"), "0");
  EXPECT_EQ(Value("default"), "0");
}

TEST_F(DisableIpv6Test, AKernelWithoutIpv6HasNothingToTurnOff) {
  fs::create_directories(root_ / "net" / "ipv4");
  auto r = WriteDisableIpv6(root_.string(), "eth0");
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_FALSE(*r);
  EXPECT_FALSE(fs::exists(root_ / "net" / "ipv6"));
}

TEST_F(DisableIpv6Test, AMissingInterfaceIsAnErrorAndCreatesNothing) {
  Interfaces({"eth0"});
  auto r = WriteDisableIpv6(root_.string(), "fgone");
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("does not exist"), std::string::npos) << r.error();
  EXPECT_FALSE(fs::exists(root_ / "net" / "ipv6" / "conf" / "fgone"));
}

TEST_F(DisableIpv6Test, ANameThatLeavesConfIsRefused) {
  Interfaces({"all", "eth0"});
  fs::create_directories(root_ / "net" / "ipv6" / "conf" / "x");
  for (const char* bad :
       {"", ".", "..", "../all", "x/../all", "a-name-longer-than-15"}) {
    auto r = WriteDisableIpv6(root_.string(), bad);
    EXPECT_FALSE(r.has_value()) << bad;
  }
  EXPECT_EQ(Value("all"), "0");
}

}  // namespace
}  // namespace f::cni
