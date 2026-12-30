/// @file test_ipv6_forwarding.cc
/// @brief IPv6 forwarding lowered with ip_forward and given back as it
/// was, every port's own value untouched.
///
/// The fake stands in for net.ipv6.conf as the kernel behaves: a write
/// of `all` is copied into `default` and into every interface. That
/// copy is the reason the code exists, so a fake without it would
/// prove nothing.

#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "f/ipv6_forwarding.h"
#include "f/route_mgr.h"

namespace f {
namespace {

class FakeIpv6Conf : public Ipv6ConfAccess {
 public:
  auto Entries() const -> std::vector<std::string> override {
    std::vector<std::string> out;
    for (const auto& [k, v] : values) out.push_back(k);
    return out;
  }
  auto Get(const std::string& entry) const
      -> std::optional<std::string> override {
    auto it = values.find(entry);
    if (it == values.end()) return std::nullopt;
    return it->second;
  }
  auto Set(const std::string& entry, const std::string& value)
      -> std::expected<void, std::string> override {
    writes.push_back(entry + "=" + value);
    if (refuse.contains(entry)) {
      return std::unexpected("refused: " + entry);
    }
    if (!values.contains(entry)) return std::unexpected("no " + entry);
    if (entry == "all") {
      // The kernel's addrconf_fixup_forwarding: `all` is copied into
      // `default` and every interface.
      for (auto& [k, v] : values) v = value;
    } else {
      values[entry] = value;
    }
    return {};
  }

  std::map<std::string, std::string> values;
  std::set<std::string> refuse;
  std::vector<std::string> writes;
};

class Ipv6ForwardingTest : public ::testing::Test {
 protected:
  void SetUp() override {
    std::random_device rd;
    root_ = std::filesystem::temp_directory_path() /
            ("f-ipv6fwd-" + std::to_string(rd()));
    std::filesystem::create_directories(root_);
    conf_ = std::make_shared<FakeIpv6Conf>();
    // An appliance: the configuration made it a router, its WAN keeps
    // forwarding at 0 (a host there), a port nobody declared too.
    conf_->values = {{"all", "1"},  {"default", "1"}, {"lo", "1"},
                     {"lan0", "1"}, {"wan0", "0"},    {"eth9", "0"}};
    fwd_.conf = conf_;
    fwd_.saved_path = (root_ / "ipv6-forwarding").string();
  }
  void TearDown() override {
    std::error_code ec;
    std::filesystem::remove_all(root_, ec);
  }

  auto Each() const -> std::map<std::string, std::string> {
    auto m = conf_->values;
    m.erase("all");
    return m;
  }

  std::filesystem::path root_;
  std::shared_ptr<FakeIpv6Conf> conf_;
  Ipv6Forwarding fwd_;
};

TEST_F(Ipv6ForwardingTest, TheFakeCopiesAllIntoEveryEntryAsTheKernelDoes) {
  ASSERT_TRUE(conf_->Set("all", "0"));
  for (const auto& [k, v] : conf_->values) EXPECT_EQ(v, "0") << k;
}

TEST_F(Ipv6ForwardingTest, SettingAllPutsEveryOtherEntryBack) {
  auto each = Each();
  EXPECT_TRUE(SetAllForwardingKeepingEach(*conf_, "0").empty());
  EXPECT_EQ(conf_->values["all"], "0");
  EXPECT_EQ(Each(), each);
  EXPECT_TRUE(SetAllForwardingKeepingEach(*conf_, "1").empty());
  EXPECT_EQ(conf_->values["all"], "1");
  EXPECT_EQ(Each(), each);
}

TEST_F(Ipv6ForwardingTest, OnlyTheEntriesTheWriteMovedAreWrittenBack) {
  conf_->writes.clear();
  SetAllForwardingKeepingEach(*conf_, "0");
  // `all`, then the four that were 1: wan0 and eth9 were 0 already.
  EXPECT_EQ(conf_->writes,
            (std::vector<std::string>{"all=0", "default=1", "lan0=1",
                                      "lo=1"}));
}

TEST_F(Ipv6ForwardingTest, AFailedWriteOfAllIsSaidAndNothingElseWritten) {
  conf_->refuse = {"all"};
  conf_->writes.clear();
  auto failed = SetAllForwardingKeepingEach(*conf_, "0");
  ASSERT_EQ(failed.size(), 1U);
  EXPECT_EQ(conf_->writes, std::vector<std::string>{"all=0"});
}

TEST_F(Ipv6ForwardingTest, AFailedPutBackIsSaidAndTheRestStillPutBack) {
  conf_->refuse = {"lan0"};
  auto failed = SetAllForwardingKeepingEach(*conf_, "0");
  ASSERT_EQ(failed.size(), 1U);
  EXPECT_EQ(conf_->values["lan0"], "0");
  EXPECT_EQ(conf_->values["lo"], "1");
  EXPECT_EQ(conf_->values["default"], "1");
}

TEST_F(Ipv6ForwardingTest, LoweringKeepsTheValueAndEveryPortsOwn) {
  auto each = Each();
  fwd_.Lower("fd is stopping");
  EXPECT_EQ(conf_->values["all"], "0");
  EXPECT_EQ(Each(), each);
  EXPECT_EQ(fwd_.Saved(), "1");
}

TEST_F(Ipv6ForwardingTest, RestoringGivesItBackAndForgetsIt) {
  auto before = conf_->values;
  fwd_.Lower("fd is stopping");
  fwd_.Restore("cold boot");
  EXPECT_EQ(conf_->values, before);
  EXPECT_FALSE(fwd_.Saved().has_value());
  EXPECT_FALSE(std::filesystem::exists(fwd_.saved_path));
}

/// A stop and the next start are two processes: the value crosses in
/// the file, not in memory.
TEST_F(Ipv6ForwardingTest, ANewProcessGivesBackWhatTheOldOneLowered) {
  auto before = conf_->values;
  fwd_.Lower("fd is stopping");
  Ipv6Forwarding next;
  next.conf = conf_;
  next.saved_path = fwd_.saved_path;
  // The next start lowers first (nothing to keep: it is 0), then arms.
  next.Lower("fd is starting");
  EXPECT_EQ(next.Saved(), "1");
  next.Restore("cold boot");
  EXPECT_EQ(conf_->values, before);
}

TEST_F(Ipv6ForwardingTest, ABoxThatForwardsNoIpv6IsLeftAlone) {
  conf_->values["all"] = "0";
  conf_->writes.clear();
  fwd_.Lower("fd is stopping");
  fwd_.Restore("cold boot");
  EXPECT_TRUE(conf_->writes.empty());
  EXPECT_EQ(conf_->values["all"], "0");
  EXPECT_FALSE(std::filesystem::exists(fwd_.saved_path));
}

TEST_F(Ipv6ForwardingTest, ABoxWithoutIpv6IsLeftAlone) {
  conf_->values.clear();
  fwd_.Lower("fd is stopping");
  fwd_.Restore("cold boot");
  EXPECT_TRUE(conf_->writes.empty());
  EXPECT_FALSE(std::filesystem::exists(fwd_.saved_path));
}

TEST_F(Ipv6ForwardingTest, ASecondLoweringKeepsTheFirstValue) {
  fwd_.Lower("fd is stopping");
  fwd_.Lower("fd is starting");
  EXPECT_EQ(fwd_.Saved(), "1");
}

TEST_F(Ipv6ForwardingTest, AValueRaisedSinceIsLeftAndForgotten) {
  fwd_.Lower("fd is stopping");
  // The administrator (or f-sysconf apply) set it while fd was away.
  conf_->values["all"] = "1";
  conf_->writes.clear();
  fwd_.Restore("cold boot");
  EXPECT_TRUE(conf_->writes.empty());
  EXPECT_FALSE(fwd_.Saved().has_value());
}

TEST_F(Ipv6ForwardingTest, ARestoreThatFailsKeepsTheValueForTheNextOne) {
  fwd_.Lower("fd is stopping");
  conf_->refuse = {"all"};
  fwd_.Restore("cold boot");
  EXPECT_EQ(conf_->values["all"], "0");
  EXPECT_EQ(fwd_.Saved(), "1");
  conf_->refuse.clear();
  fwd_.Restore("reload");
  EXPECT_EQ(conf_->values["all"], "1");
}

TEST_F(Ipv6ForwardingTest, AValueThatCannotBeKeptIsStillLowered) {
  fwd_.saved_path = (root_ / "no-such-dir" / "ipv6-forwarding").string();
  fwd_.Lower("fd is stopping");
  EXPECT_EQ(conf_->values["all"], "0");
  EXPECT_FALSE(fwd_.Saved().has_value());
}

TEST_F(Ipv6ForwardingTest, WithoutItsSysctlsOrFileItDoesNothing) {
  Ipv6Forwarding none;
  none.Lower("fd is stopping");
  none.Restore("cold boot");
  Ipv6Forwarding no_file;
  no_file.conf = conf_;
  no_file.Lower("fd is stopping");
  EXPECT_EQ(conf_->values["all"], "1");
  EXPECT_TRUE(conf_->writes.empty());
}

TEST_F(Ipv6ForwardingTest, TheStateSaysTheValueNowAndTheOneKept) {
  fwd_.Lower("fd is stopping");
  auto j = fwd_.GetState();
  EXPECT_EQ(j["all"], "0");
  EXPECT_EQ(j["saved"], "1");
  fwd_.Restore("cold boot");
  j = fwd_.GetState();
  EXPECT_EQ(j["all"], "1");
  EXPECT_TRUE(j["saved"].is_null());
}

/// The real accessor against a tree laid out as /proc/sys is.
TEST_F(Ipv6ForwardingTest, TheProcAccessorReadsAndWritesTheTree) {
  auto conf_dir = root_ / "net" / "ipv6" / "conf";
  for (const char* e : {"all", "default", "lan0"}) {
    std::filesystem::create_directories(conf_dir / e);
    std::ofstream(conf_dir / e / "forwarding") << "1\n";
  }
  auto proc = MakeProcIpv6Conf(root_.string());
  auto entries = proc->Entries();
  EXPECT_EQ(std::set<std::string>(entries.begin(), entries.end()),
            (std::set<std::string>{"all", "default", "lan0"}));
  EXPECT_EQ(proc->Get("lan0"), "1");
  EXPECT_FALSE(proc->Get("gone0").has_value());
  ASSERT_TRUE(proc->Set("lan0", "0"));
  EXPECT_EQ(proc->Get("lan0"), "0");
  EXPECT_FALSE(proc->Set("gone0", "0"));
}

/// RouteMgr lowers IPv6 with ip_forward and gives it back when it
/// raises it: the stop and the arming are the same two calls.
TEST_F(Ipv6ForwardingTest, RouteMgrMovesIpv6WithIpForward) {
  RouteMgr route;
  route.proc_dir = root_.string();
  std::filesystem::create_directories(root_ / "net" / "ipv4");
  route.ipv6 = fwd_;
  auto before = conf_->values;
  route.SetForwarding(false, "fd is stopping");
  EXPECT_EQ(conf_->values["all"], "0");
  EXPECT_EQ(route.GetState()["ipv6_forwarding"]["saved"], "1");
  route.SetForwarding(true, "cold boot");
  EXPECT_EQ(conf_->values, before);
  EXPECT_TRUE(route.GetState()["ipv6_forwarding"]["saved"].is_null());
}

}  // namespace
}  // namespace f
