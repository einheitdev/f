/// @file test_engine_lifecycle.cc
/// @brief Arming, stopping and link deletions, without root.
///
/// Three robustness rules of fd as a CNI's datapath:
///
/// - what "armed" means once a bundle may have no XDP interface at all
///   (an endpoints-only Kubernetes node), and that the appliance's
///   fail-closed rule is unchanged;
/// - `on_stop: keep`, which leaves the datapath for the next start to
///   adopt, against the default detach, which closes the box;
/// - RTNETLINK link deletions, which drop the endpoint whose veth went.
///
/// The forwarding knob is a file in a scratch tree, as in
/// test_engine_no_fallback.cc, and for the same reason: EngineInit and
/// EngineStop write it.

#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/engine.h"
#include "f/link_watch.h"

namespace f {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

// --- the arming rule -------------------------------------------------

TEST(ArmingTest, TheAppliancesRuleIsUnchanged) {
  // XDP programs and no interface they attached to: not armed, whatever
  // else is loaded.
  EXPECT_FALSE(JudgeArming(1, 0, 0, 0).armed);
  EXPECT_FALSE(JudgeArming(2, 0, 2, 5).armed);
  const auto a = JudgeArming(1, 2, 0, 0);
  EXPECT_TRUE(a.armed);
  // The sentence readiness and the journal have always carried.
  EXPECT_EQ(a.summary, "datapath armed on 2 interface(s)");
}

TEST(ArmingTest, AnEndpointsOnlyBundleIsArmedByItsPrograms) {
  // No @xdp block: the pods' veths are the hooks. Armed with no pod yet,
  // because each attach is all-or-nothing; counting pods would raise and
  // lower ip_forward with the first and the last.
  for (size_t pods : {0u, 1u, 110u}) {
    const auto a = JudgeArming(0, 0, 2, pods);
    EXPECT_TRUE(a.armed) << pods;
    EXPECT_NE(a.summary.find(std::format("{} endpoint(s)", pods)),
              std::string::npos) << a.summary;
  }
}

TEST(ArmingTest, NothingLoadedIsNotArmed) {
  EXPECT_FALSE(JudgeArming(0, 0, 0, 0).armed);
  // Endpoints recorded with no program to police them: not armed.
  EXPECT_FALSE(JudgeArming(0, 0, 0, 3).armed);
}

TEST(ArmingTest, AMixedBundleNamesBoth) {
  const auto a = JudgeArming(1, 1, 2, 4);
  EXPECT_TRUE(a.armed);
  EXPECT_EQ(a.summary, "datapath armed on 1 interface(s) and 4 endpoint(s)");
}

// --- start and stop --------------------------------------------------

class LifecycleTest : public ::testing::Test {
 protected:
  void SetUp() override {
    scratch_ = fs::temp_directory_path() /
               std::format("f-lifecycle-{}-{}", ::getpid(),
                           ::testing::UnitTest::GetInstance()
                               ->current_test_info()
                               ->name());
    fs::create_directories(scratch_ / "proc-sys" / "net" / "ipv4");
    SetForwardingFile("1");
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(scratch_, ec);
  }
  void SetForwardingFile(const std::string& v) {
    std::ofstream(scratch_ / "proc-sys" / "net" / "ipv4" / "ip_forward")
        << v << "\n";
  }
  auto Forwarding() const -> std::string {
    std::ifstream in(scratch_ / "proc-sys" / "net" / "ipv4" / "ip_forward");
    std::string v;
    std::getline(in, v);
    return v;
  }
  /// An engine whose knob, record and markers all live in the scratch.
  auto Make(Engine* e, bool keep) -> void {
    e->route.proc_dir = (scratch_ / "proc-sys").string();
    e->endpoints.record_path = (scratch_ / "endpoints.json").string();
    e->kept_marker_path = (scratch_ / "datapath-kept").string();
    e->uninstall_marker_path = (scratch_ / "uninstalling").string();
    e->keep_datapath_on_stop = keep;
    // Every interface reads as gone, so nothing reaches a kernel.
    e->endpoints.ifindex_of = [](const std::string&) { return 0; };
  }
  /// One endpoint in the engine's record, on disk too.
  auto Record(Engine* e) -> void {
    Endpoint ep;
    ep.ifname = "f0123456789ab";
    ep.ifindex = 42;
    ep.ident = 3;
    ep.zone = "pods";
    e->endpoints.endpoints[ep.ifname] = ep;
    ASSERT_TRUE(WriteEndpointRecord(e->endpoints));
  }
  auto Exists(const char* name) const -> bool {
    return fs::exists(scratch_ / name);
  }

  static constexpr const char* kSock = "ipc:///tmp/f-lifecycle.sock";
  fs::path scratch_;
};

TEST_F(LifecycleTest, ADetachStopClosesTheBoxAndForgetsEndpoints) {
  // The appliance's stop, and the default: fail-closed.
  Engine e;
  Make(&e, false);
  Record(&e);
  EngineStop(e);
  EXPECT_EQ(Forwarding(), "0");
  EXPECT_FALSE(Exists("endpoints.json"));
  EXPECT_FALSE(Exists("datapath-kept"));
  EXPECT_TRUE(e.endpoints.endpoints.empty());
}

TEST_F(LifecycleTest, AKeepStopLeavesForwardingAndTheRecord) {
  Engine e;
  Make(&e, true);
  Record(&e);
  EngineStop(e);
  EXPECT_EQ(Forwarding(), "1");
  EXPECT_TRUE(Exists("endpoints.json"));
  EXPECT_TRUE(Exists("datapath-kept"));
  // What the next start adopts.
  EndpointMgr next;
  next.record_path = e.endpoints.record_path;
  ASSERT_TRUE(ReadEndpointRecord(next));
  EXPECT_EQ(next.endpoints.size(), 1u);
}

TEST_F(LifecycleTest, AnUninstallDetachesWhateverOnStopSays) {
  Engine e;
  Make(&e, true);
  Record(&e);
  std::ofstream(scratch_ / "uninstalling") << "f-agent\n";
  EngineStop(e);
  EXPECT_EQ(Forwarding(), "0");
  EXPECT_FALSE(Exists("endpoints.json"));
  EXPECT_FALSE(Exists("datapath-kept"));
  // Consumed: the next install's stop is its own decision.
  EXPECT_FALSE(Exists("uninstalling"));
}

TEST_F(LifecycleTest, AStartAfterAKeepStopLeavesForwardingUp) {
  // The previous fd's programs are still filtering. Even a start that
  // then refuses its bundle must not close the box under them: the
  // refusal leaves the old datapath in place, as a SIGKILL would.
  std::ofstream(scratch_ / "datapath-kept") << "kept\n";
  Engine e;
  Make(&e, true);
  auto res = EngineInit(e, kSock, "/sys/fs/bpf/f-test", scratch_.string());
  ASSERT_FALSE(res);
  EXPECT_EQ(Forwarding(), "1");
}

TEST_F(LifecycleTest, AStartAfterAKillInKeepModeLeavesForwardingUp) {
  // No marker -- the previous fd never reached its stop -- but its
  // endpoint record says pods are attached and policed.
  Engine first;
  Make(&first, true);
  Record(&first);
  Engine e;
  Make(&e, true);
  auto res = EngineInit(e, kSock, "/sys/fs/bpf/f-test", scratch_.string());
  ASSERT_FALSE(res);
  EXPECT_EQ(Forwarding(), "1");
}

TEST_F(LifecycleTest, KeepWithNothingKeptStillClosesAtStart) {
  Engine e;
  Make(&e, true);
  auto res = EngineInit(e, kSock, "/sys/fs/bpf/f-test", scratch_.string());
  ASSERT_FALSE(res);
  EXPECT_EQ(Forwarding(), "0");
}

TEST_F(LifecycleTest, DetachModeIgnoresAKeptMarker) {
  // The appliance's start is fail-closed whatever a marker says.
  std::ofstream(scratch_ / "datapath-kept") << "kept\n";
  Engine e;
  Make(&e, false);
  auto res = EngineInit(e, kSock, "/sys/fs/bpf/f-test", scratch_.string());
  ASSERT_FALSE(res);
  EXPECT_EQ(Forwarding(), "0");
}

// --- RTNETLINK -------------------------------------------------------

/// One RTM_NEWLINK / RTM_DELLINK message, as the kernel frames it.
auto LinkMessage(uint16_t type, int ifindex, const std::string& name)
    -> std::vector<uint8_t> {
  const size_t attr_len = RTA_LENGTH(name.size() + 1);
  const size_t len =
      NLMSG_LENGTH(sizeof(struct ifinfomsg)) + RTA_ALIGN(attr_len);
  std::vector<uint8_t> buf(NLMSG_ALIGN(len), 0);
  struct nlmsghdr nh = {};
  nh.nlmsg_len = static_cast<uint32_t>(len);
  nh.nlmsg_type = type;
  std::memcpy(buf.data(), &nh, sizeof(nh));
  struct ifinfomsg ifi = {};
  ifi.ifi_index = ifindex;
  std::memcpy(buf.data() + NLMSG_HDRLEN, &ifi, sizeof(ifi));
  struct rtattr ra = {};
  ra.rta_len = static_cast<uint16_t>(attr_len);
  ra.rta_type = IFLA_IFNAME;
  const size_t at = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(ifi));
  std::memcpy(buf.data() + at, &ra, sizeof(ra));
  std::memcpy(buf.data() + at + RTA_LENGTH(0), name.c_str(), name.size());
  return buf;
}

TEST(LinkWatchTest, ParsesNewAndDeletedLinks) {
  auto buf = LinkMessage(RTM_NEWLINK, 7, "f0123456789ab");
  auto del = LinkMessage(RTM_DELLINK, 9, "fdeadbeef0000");
  buf.insert(buf.end(), del.begin(), del.end());
  const auto evs = ParseLinkMessages(buf.data(), buf.size());
  ASSERT_EQ(evs.size(), 2u);
  EXPECT_EQ(evs[0].ifindex, 7);
  EXPECT_EQ(evs[0].name, "f0123456789ab");
  EXPECT_FALSE(evs[0].deleted);
  EXPECT_EQ(evs[1].ifindex, 9);
  EXPECT_EQ(evs[1].name, "fdeadbeef0000");
  EXPECT_TRUE(evs[1].deleted);
}

TEST(LinkWatchTest, SkipsOtherMessagesAndTruncation) {
  auto route = LinkMessage(RTM_NEWROUTE, 3, "x");
  auto del = LinkMessage(RTM_DELLINK, 4, "veth4");
  route.insert(route.end(), del.begin(), del.end());
  auto evs = ParseLinkMessages(route.data(), route.size());
  ASSERT_EQ(evs.size(), 1u);
  EXPECT_EQ(evs[0].ifindex, 4);
  // A message cut short is not read past its end.
  EXPECT_TRUE(ParseLinkMessages(del.data(), del.size() - 4).empty());
  EXPECT_TRUE(ParseLinkMessages(del.data(), 3).empty());
}

TEST(LinkWatchTest, OpensWithoutPrivilege) {
  // Joining RTMGRP_LINK needs no capability, so a test can open it.
  LinkWatch w;
  std::string why;
  ASSERT_TRUE(w.Open(&why)) << why;
  EXPECT_GE(w.Fd(), 0);
  const auto d = w.Drain();
  EXPECT_FALSE(d.overflowed);
  w.Close();
  EXPECT_EQ(w.Fd(), -1);
}

class LinkEventsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    e_.endpoints.ifindex_of = [this](const std::string& n) {
      auto it = present_.find(n);
      return it == present_.end() ? 0 : it->second;
    };
    for (const auto& [name, idx] : present_) {
      Endpoint ep;
      ep.ifname = name;
      ep.ifindex = idx;
      ep.ident = 3;
      ep.zone = "pods";
      e_.endpoints.endpoints[name] = ep;
    }
    e_.last_endpoint_sweep_s = 1000;
  }
  Engine e_;
  std::map<std::string, int> present_{{"fa", 11}, {"fb", 12}, {"fc", 13}};
};

TEST_F(LinkEventsTest, ADeletedVethDropsItsEndpoint) {
  present_.erase("fb");
  LinkDrain d;
  d.events.push_back(LinkEvent{12, "fb", true});
  const auto dropped = ServiceLinkEvents(e_, d, 1001);
  EXPECT_EQ(dropped, std::vector<std::string>{"fb"});
  EXPECT_FALSE(e_.endpoints.endpoints.contains("fb"));
  EXPECT_EQ(e_.endpoints.endpoints.size(), 2u);
}

TEST_F(LinkEventsTest, ADeletionOfAnotherIfindexKeepsANameMadeAgain) {
  // fb was deleted and made again (ifindex 22) before the event was
  // read: the event names the OLD ifindex, the record is the new veth's.
  present_["fb"] = 22;
  e_.endpoints.endpoints["fb"].ifindex = 22;
  LinkDrain d;
  d.events.push_back(LinkEvent{12, "fb", true});
  EXPECT_TRUE(ServiceLinkEvents(e_, d, 1001).empty());
  EXPECT_TRUE(e_.endpoints.endpoints.contains("fb"));
}

TEST_F(LinkEventsTest, NewLinksDropNothing) {
  LinkDrain d;
  d.events.push_back(LinkEvent{12, "fb", false});
  EXPECT_TRUE(ServiceLinkEvents(e_, d, 1001).empty());
  EXPECT_EQ(e_.endpoints.endpoints.size(), 3u);
}

TEST_F(LinkEventsTest, AnOverflowRescansEverything) {
  // The events were lost; the kernel still says which veths are gone.
  present_.erase("fa");
  present_.erase("fc");
  LinkDrain d;
  d.overflowed = true;
  auto dropped = ServiceLinkEvents(e_, d, 1001);
  std::sort(dropped.begin(), dropped.end());
  EXPECT_EQ(dropped, (std::vector<std::string>{"fa", "fc"}));
  EXPECT_EQ(e_.endpoints.endpoints.size(), 1u);
}

TEST_F(LinkEventsTest, ThePeriodicSweepIsTheBackstop) {
  present_.erase("fc");
  // Before the period is up, nothing is asked.
  EXPECT_TRUE(ServiceLinkEvents(e_, LinkDrain{}, 1010, 30).empty());
  EXPECT_EQ(e_.endpoints.endpoints.size(), 3u);
  EXPECT_EQ(ServiceLinkEvents(e_, LinkDrain{}, 1030, 30),
            std::vector<std::string>{"fc"});
  EXPECT_EQ(e_.last_endpoint_sweep_s, 1030);
}

}  // namespace
}  // namespace f
