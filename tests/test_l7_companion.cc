/// @file test_l7_companion.cc
/// @brief The Layer 7 park's tc companion: what the manifest names, and
///        the lifecycle of the attach beside the zone's XDP program.
///
/// LAYER7_PHASE1.md milestone 7. The companion's BPF is held to the
/// bytes on real interfaces by fwl/tests/unit/test_l7_companion.py, and
/// fwd attaching it by tests/system/test_l7_gateway.py. What is here
/// needs no root: the manifest's section, and the cold boot, reload,
/// rollback and stop against a fake clsact.

#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/l7_companion.h"

namespace f {
namespace {

// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

/// A clsact ingress per port: the qdiscs there are, the program in the
/// companion's slot, and what was asked, in order.
class FakeTc final : public TcIngress {
 public:
  auto EnsureQdisc(int ifindex) -> int override {
    log.push_back("qdisc " + std::to_string(ifindex));
    if (fail_qdisc == ifindex) {
      return -1;
    }
    return qdiscs.insert(ifindex).second ? 1 : 0;
  }
  auto Attach(const TcSlot& s) -> int override {
    log.push_back("attach " + std::to_string(s.ifindex) + " " +
                  std::to_string(s.prog_fd));
    if (fail_attach == s.ifindex) {
      return -19;
    }
    slot[s.ifindex] = s.prog_fd;
    return 0;
  }
  auto Detach(int ifindex) -> void override {
    log.push_back("detach " + std::to_string(ifindex));
    slot.erase(ifindex);
  }
  auto DestroyQdisc(int ifindex) -> void override {
    log.push_back("destroy " + std::to_string(ifindex));
    qdiscs.erase(ifindex);
    slot.erase(ifindex);
  }

  std::set<int> qdiscs;
  std::map<int, int> slot;
  std::vector<std::string> log;
  int fail_qdisc = 0;
  int fail_attach = 0;
};

auto Manifest(const char* text) -> nlohmann::json {
  return nlohmann::json::parse(text);
}

// --- what the manifest says ----------------------------------------------

TEST(L7CompanionSpecTest, NoL7SectionNoCompanions) {
  auto c = ParseL7Companions(Manifest(R"({"version":"0.4"})"));
  ASSERT_TRUE(c.has_value());
  EXPECT_TRUE(c->empty());
}

TEST(L7CompanionSpecTest, ABundleFromBeforeTheCompanionHasNone) {
  // Milestones 1 to 6's fwl: the park drops a Fast Open SYN and a
  // fail-closed segment itself and tags nothing, so nothing is needed.
  auto c = ParseL7Companions(Manifest(
      R"({"l7":{"zones":{"lan":{"zone_id":1,"fail":"closed"}}}})"));
  ASSERT_TRUE(c.has_value());
  EXPECT_TRUE(c->empty());
}

TEST(L7CompanionSpecTest, EachHoldingZonesCompanion) {
  auto c = ParseL7Companions(Manifest(R"({"l7":{
      "zones":{"lan":{"zone_id":1},"dmz":{"zone_id":2}},
      "companions":{
        "lan":{"object":"lan.l7tc.bpf.o","program":"fwl_l7_tc"},
        "dmz":{"object":"dmz.l7tc.bpf.o","program":"fwl_l7_tc"}}}})"));
  ASSERT_TRUE(c.has_value()) << c.error();
  ASSERT_EQ(c->size(), 2U);
  EXPECT_EQ(c->at("dmz").object, "dmz.l7tc.bpf.o");
  EXPECT_EQ(c->at("lan").program, "fwl_l7_tc");
}

TEST(L7CompanionSpecTest, ABundleThatTerminatesHasOneOnEveryZone) {
  // `proxy to`: the far side of a terminated flow arrives at the WAN,
  // which holds nothing.
  auto text = R"({"l7":{
      "zones":{"lan":{"zone_id":1}},
      "terminate":{"zones":{"lan":[80]}},
      "companions":{"lan":{"object":"lan.l7tc.bpf.o"},
                    "wan":{"object":"wan.l7tc.bpf.o"}}}})";
  auto c = ParseL7Companions(Manifest(text));
  ASSERT_TRUE(c.has_value()) << c.error();
  EXPECT_EQ(c->size(), 2U);
  EXPECT_EQ(c->at("wan").object, "wan.l7tc.bpf.o");
  // Without the terminate section, a companion for a zone that holds
  // nothing is not this fwd's to attach (an older bundle's own).
  auto old = Manifest(text);
  old["l7"].erase("terminate");
  c = ParseL7Companions(old);
  ASSERT_TRUE(c.has_value());
  EXPECT_EQ(c->size(), 1U);
  // One that did not compile is refused.
  auto bad = Manifest(text);
  bad["l7"]["companions"]["wan"]["object"] = nullptr;
  c = ParseL7Companions(bad);
  ASSERT_FALSE(c.has_value());
  EXPECT_NE(c.error().find("'wan'"), std::string::npos) << c.error();
}

TEST(L7CompanionSpecTest, AHoldingZoneWithoutOneIsRefused) {
  auto c = ParseL7Companions(Manifest(R"({"l7":{
      "zones":{"lan":{"zone_id":1},"dmz":{"zone_id":2}},
      "companions":{"lan":{"object":"lan.l7tc.bpf.o"}}}})"));
  ASSERT_FALSE(c.has_value());
  EXPECT_NE(c.error().find("'dmz'"), std::string::npos) << c.error();
}

TEST(L7CompanionSpecTest, OneThatDidNotCompileIsRefused) {
  auto c = ParseL7Companions(Manifest(R"({"l7":{
      "zones":{"lan":{"zone_id":1}},
      "companions":{"lan":{"object":null}}}})"));
  ASSERT_FALSE(c.has_value());
  EXPECT_NE(c.error().find("did not compile"), std::string::npos);
}

TEST(L7CompanionSpecTest, AParkAtTcIngressHasNone) {
  // An endpoints zone's park strips and resets itself: no companion is
  // asked of it, and one beside an XDP park still is.
  auto c = ParseL7Companions(Manifest(R"({"l7":{
      "zones":{"pods":{"zone_id":1,"hook":"tc_ingress"},
               "lan":{"zone_id":2}},
      "companions":{"lan":{"object":"lan.l7tc.bpf.o"}}}})"));
  ASSERT_TRUE(c.has_value()) << c.error();
  EXPECT_EQ(c->size(), 1U);
  EXPECT_TRUE(c->contains("lan"));
  EXPECT_FALSE(c->contains("pods"));
}

TEST(L7CompanionSpecTest, AParkAtTcEgressHasNone) {
  // An uplink's park for the box's own connections: the same.
  auto c = ParseL7Companions(Manifest(R"({"l7":{
      "zones":{"uplink":{"zone_id":1,"hook":"tc_egress"}},
      "companions":{}}})"));
  ASSERT_TRUE(c.has_value()) << c.error();
  EXPECT_TRUE(c->empty());
}

TEST(L7ParkHookTest, TheManifestSaysWhichBlockHolds) {
  ZoneBundleHandles b;
  EXPECT_EQ(L7ParkHook(b, "pods"), TcHook::kIngress);
  b.l7_manifest = nlohmann::json::parse(R"({
      "zones":{"pods":{"zone_id":1,"hook":"tc_ingress"},
               "uplink":{"zone_id":2,"hook":"tc_egress"},
               "lan":{"zone_id":3}}})");
  EXPECT_EQ(L7ParkHook(b, "pods"), TcHook::kIngress);
  EXPECT_EQ(L7ParkHook(b, "uplink"), TcHook::kEgress);
  EXPECT_EQ(L7ParkHook(b, "lan"), TcHook::kIngress);
  EXPECT_EQ(L7ParkHook(b, "nowhere"), TcHook::kIngress);
}

TEST(L7CompanionSpecTest, AnXdpParkStillNeedsOne) {
  auto c = ParseL7Companions(Manifest(R"({"l7":{
      "zones":{"pods":{"zone_id":1,"hook":"tc_ingress"},
               "lan":{"zone_id":2,"hook":"xdp"}},
      "companions":{}}})"));
  ASSERT_FALSE(c.has_value());
  EXPECT_NE(c.error().find("'lan'"), std::string::npos) << c.error();
}

TEST(L7CompanionSpecTest, ASectionOfAnotherShapeIsRefused) {
  EXPECT_FALSE(ParseL7Companions(Manifest(
      R"({"l7":{"zones":{},"companions":[]}})")).has_value());
}

// --- attaching -----------------------------------------------------------

TEST(L7CompanionAttachTest, ColdBootMakesTheQdiscsAndOwnsThem) {
  FakeTc tc;
  L7Companions now;
  EXPECT_FALSE(AttachL7Companion(tc, {3, 4}, 70, nullptr, now));
  EXPECT_EQ(now.attached, (std::map<int, int>{{3, 70}, {4, 70}}));
  EXPECT_EQ(now.created_qdisc, (std::set<int>{3, 4}));
  EXPECT_EQ(tc.slot, (std::map<int, int>{{3, 70}, {4, 70}}));
}

TEST(L7CompanionAttachTest, AQdiscThatWasThereIsNotOwned) {
  // The egress tracker's, or the operator's: another's filters are on
  // it, and removing it would remove them.
  FakeTc tc;
  tc.qdiscs = {3};
  L7Companions now;
  EXPECT_FALSE(AttachL7Companion(tc, {3, 4}, 70, nullptr, now));
  EXPECT_EQ(now.created_qdisc, (std::set<int>{4}));
}

TEST(L7CompanionAttachTest, AReloadReplacesInPlaceAndKeepsOwnership) {
  FakeTc tc;
  L7Companions old;
  ASSERT_FALSE(AttachL7Companion(tc, {3}, 70, nullptr, old));
  tc.log.clear();
  L7Companions now;
  EXPECT_FALSE(AttachL7Companion(tc, {3}, 80, &old, now));
  // Replaced, never detached: no moment without a companion.
  EXPECT_EQ(tc.log, (std::vector<std::string>{"qdisc 3", "attach 3 80"}));
  EXPECT_EQ(now.created_qdisc, (std::set<int>{3}));
  EXPECT_EQ(tc.slot.at(3), 80);
}

TEST(L7CompanionAttachTest, AFailureSaysWhereAndHowFarItGot) {
  FakeTc tc;
  tc.fail_attach = 4;
  L7Companions now;
  auto err = AttachL7Companion(tc, {3, 4, 5}, 70, nullptr, now);
  ASSERT_TRUE(err.has_value());
  EXPECT_NE(err.value_or("").find("ifindex 4"), std::string::npos)
      << err.value_or("");
  EXPECT_EQ(now.attached, (std::map<int, int>{{3, 70}}));
  EXPECT_EQ(now.created_qdisc, (std::set<int>{3, 4}));
  tc.fail_attach = 0;
  tc.fail_qdisc = 9;
  L7Companions other;
  err = AttachL7Companion(tc, {9}, 70, nullptr, other);
  ASSERT_TRUE(err.has_value());
  EXPECT_NE(err.value_or("").find("clsact qdisc on ifindex 9"),
            std::string::npos);
}

// --- undoing a failed load -------------------------------------------------

TEST(L7CompanionRollbackTest, AColdBootLeavesNothing) {
  FakeTc tc;
  tc.fail_attach = 4;
  L7Companions now;
  ASSERT_TRUE(AttachL7Companion(tc, {3, 4}, 70, nullptr, now));
  RollbackL7Companions(tc, now, nullptr);
  EXPECT_TRUE(tc.slot.empty());
  EXPECT_TRUE(tc.qdiscs.empty());
}

TEST(L7CompanionRollbackTest, AReloadPutsThePreviousBack) {
  // The running bundle stays as it was: its companion on its ports,
  // its qdiscs; only what the failed load added is gone.
  FakeTc tc;
  L7Companions old;
  ASSERT_FALSE(AttachL7Companion(tc, {3}, 70, nullptr, old));
  L7Companions now;
  ASSERT_FALSE(AttachL7Companion(tc, {3, 5}, 80, &old, now));
  RollbackL7Companions(tc, now, &old);
  EXPECT_EQ(tc.slot, (std::map<int, int>{{3, 70}}));
  EXPECT_EQ(tc.qdiscs, (std::set<int>{3}));
}

TEST(L7CompanionRollbackTest, AQdiscFoundThereIsNeverRemoved) {
  FakeTc tc;
  tc.qdiscs = {3};
  L7Companions now;
  ASSERT_FALSE(AttachL7Companion(tc, {3}, 70, nullptr, now));
  RollbackL7Companions(tc, now, nullptr);
  EXPECT_EQ(tc.qdiscs, (std::set<int>{3}));
  EXPECT_TRUE(tc.slot.empty());
}

// --- after a reload that succeeded -----------------------------------------

TEST(L7CompanionRetireTest, APortThatHoldsNoFlowsAnyMore) {
  // The new bundle's zone on port 4 holds no flows: its XDP program
  // tags nothing, so the companion comes off; the qdisc stays, still
  // owned, since the port is still this daemon's (the egress tracker
  // may share it).
  FakeTc tc;
  L7Companions old;
  ASSERT_FALSE(AttachL7Companion(tc, {3, 4}, 70, nullptr, old));
  L7Companions now;
  ASSERT_FALSE(AttachL7Companion(tc, {3}, 80, &old, now));
  RetireL7Companions(tc, old, {3, 4}, now);
  EXPECT_EQ(tc.slot, (std::map<int, int>{{3, 80}}));
  EXPECT_EQ(tc.qdiscs, (std::set<int>{3, 4}));
  EXPECT_EQ(now.created_qdisc, (std::set<int>{3, 4}));
}

TEST(L7CompanionRetireTest, APortTheNewBundleDoesNotCover) {
  FakeTc tc;
  L7Companions old;
  ASSERT_FALSE(AttachL7Companion(tc, {3, 4}, 70, nullptr, old));
  L7Companions now;
  ASSERT_FALSE(AttachL7Companion(tc, {3}, 80, &old, now));
  RetireL7Companions(tc, old, {3}, now);
  EXPECT_EQ(tc.qdiscs, (std::set<int>{3}));
  EXPECT_EQ(now.created_qdisc, (std::set<int>{3}));
}

TEST(L7CompanionRetireTest, OwnershipCarriedOnceIsCarriedAgain) {
  // Reload 1 left port 4 without a companion but kept its qdisc; reload
  // 2 drops port 4 altogether: the qdisc goes then.
  FakeTc tc;
  L7Companions first;
  ASSERT_FALSE(AttachL7Companion(tc, {3, 4}, 70, nullptr, first));
  L7Companions second;
  ASSERT_FALSE(AttachL7Companion(tc, {3}, 80, &first, second));
  RetireL7Companions(tc, first, {3, 4}, second);
  L7Companions third;
  ASSERT_FALSE(AttachL7Companion(tc, {3}, 90, &second, third));
  RetireL7Companions(tc, second, {3}, third);
  EXPECT_EQ(tc.qdiscs, (std::set<int>{3}));
}

// --- a stop ----------------------------------------------------------------

TEST(L7CompanionDetachTest, EveryCompanionAndOnlyTheQdiscsMadeForThem) {
  FakeTc tc;
  tc.qdiscs = {4};
  L7Companions now;
  ASSERT_FALSE(AttachL7Companion(tc, {3, 4}, 70, nullptr, now));
  DetachL7Companions(tc, now);
  EXPECT_TRUE(tc.slot.empty());
  EXPECT_EQ(tc.qdiscs, (std::set<int>{4}));
}

TEST(L7CompanionLoadTest, AMissingObjectSaysWhich) {
  auto c = LoadL7Companion("/nonexistent/lan.l7tc.bpf.o", "/nonexistent",
                           "fwl_l7_tc");
  ASSERT_FALSE(c.has_value());
  EXPECT_NE(c.error().find("lan.l7tc.bpf.o"), std::string::npos);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
