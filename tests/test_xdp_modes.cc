/// @file test_xdp_modes.cc
/// @brief Which zone ports must run generic XDP for their redirects to
///        arrive (f/xdp_modes.h).

#include <gtest/gtest.h>

#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/xdp_modes.h"

namespace f {
namespace {

constexpr uint64_t kCapable = kXdpActBasic | kXdpActNdoXmit;

auto Port(int ifindex, const std::string& name, const std::string& driver,
          bool native, bool known, uint64_t features) -> XdpPortCaps {
  XdpPortCaps c;
  c.ifindex = ifindex;
  c.ifname = name;
  c.driver = driver;
  c.native = native;
  // A native port's features were read with its program on it.
  c.runs_native = native;
  c.features_known = known;
  c.features = features;
  return c;
}

// A virtio_net port: native XDP, and ndo_xdp_xmit advertised only while
// a native program runs on it (`attached`).
auto Virtio(int ifindex, const std::string& name, bool attached)
    -> XdpPortCaps {
  XdpPortCaps c = Port(ifindex, name, "virtio_net", true, true,
                       attached ? kCapable : kXdpActBasic);
  c.runs_native = attached;
  return c;
}

auto Zone(const std::string& name, std::vector<int> ports,
          std::vector<std::string> dests) -> XdpZoneEdges {
  XdpZoneEdges z;
  z.zone = name;
  z.ifindexes = std::move(ports);
  z.redirects_to = std::move(dests);
  return z;
}

// The home box: an Intel LAN port masquerading out of a Realtek WAN
// port, and the WAN zone answering back into the LAN.
auto HomeBox() -> std::vector<XdpZoneEdges> {
  return {Zone("lan", {2}, {"wan"}), Zone("wan", {3}, {"lan"})};
}

TEST(XdpModesTest, CapableTargetAcceptsNativeRedirect) {
  EXPECT_TRUE(AcceptsNativeRedirect(
      Port(2, "enp1s0", "igc", true, true, kCapable)));
}

TEST(XdpModesTest, TargetWithoutNdoXmitRefuses) {
  // Native XDP, no ndo_xdp_xmit: ixgbevf, nicvf, nfp.
  EXPECT_FALSE(AcceptsNativeRedirect(
      Port(2, "enp1s0", "ixgbevf", true, true, kXdpActBasic)));
}

TEST(XdpModesTest, GenericTargetRefuses) {
  // Even with the feature: the drivers that allocate XDP transmit rings
  // only for a native program of their own (ixgbe, i40e, mlx5).
  EXPECT_FALSE(AcceptsNativeRedirect(
      Port(2, "enp1s0", "i40e", false, true, kCapable)));
}

TEST(XdpModesTest, UnknownFeaturesTrustTheNativeAttach) {
  // Before 6.3: a port whose native attach succeeded is taken to accept.
  EXPECT_TRUE(AcceptsNativeRedirect(Port(2, "eth0", "igb", true, false, 0)));
  EXPECT_FALSE(
      AcceptsNativeRedirect(Port(2, "eth0", "r8169", false, false, 0)));
}

TEST(XdpModesTest, NativeLanToRealtekWanGoesGeneric) {
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "enp1s0", "igc", true, true, kCapable)},
      {3, Port(3, "enp2s0", "r8169", false, true, 0)},
  };
  auto plan = PlanGenericPorts(HomeBox(), caps);
  ASSERT_EQ(plan.size(), 1u);
  ASSERT_TRUE(plan.contains(2));
  const auto& why = plan.at(2);
  EXPECT_EQ(why.zone, "lan");
  EXPECT_EQ(why.dest_zone, "wan");
  EXPECT_EQ(why.target_ifindex, 3);
  EXPECT_EQ(why.target_ifname, "enp2s0");
  EXPECT_EQ(why.target_driver, "r8169");
  EXPECT_EQ(why.cause, XdpTargetCause::kNoNativeXdp);
}

TEST(XdpModesTest, GenericIngressToNativeTargetNeedsNothing) {
  // The reverse direction alone: a generic port redirecting into a
  // native one goes through the stack's transmit path, which any
  // device takes.
  std::vector<XdpZoneEdges> zones = {Zone("wan", {3}, {"lan"}),
                                     Zone("lan", {2}, {})};
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "enp1s0", "igc", true, true, kCapable)},
      {3, Port(3, "enp2s0", "r8169", false, true, 0)},
  };
  EXPECT_TRUE(PlanGenericPorts(zones, caps).empty());
}

TEST(XdpModesTest, AllCapableStaysNative) {
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "enp1s0", "igc", true, true, kCapable)},
      {3, Port(3, "enp2s0", "ixgbe", true, true, kCapable)},
  };
  EXPECT_TRUE(PlanGenericPorts(HomeBox(), caps).empty());
}

TEST(XdpModesTest, NativeWithoutXmitTargetDemotesTheSender) {
  // Both native, the WAN driver without ndo_xdp_xmit: the LAN port goes
  // generic, and so does the WAN port, whose own redirects now target
  // a generic port.
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "enp1s0", "igc", true, true, kCapable)},
      {3, Port(3, "enp2s0", "nicvf", true, true, kXdpActBasic)},
  };
  auto plan = PlanGenericPorts(HomeBox(), caps);
  ASSERT_EQ(plan.size(), 2u);
  EXPECT_EQ(plan.at(2).cause, XdpTargetCause::kNoNdoXmit);
  EXPECT_EQ(plan.at(3).target_ifindex, 2);
  EXPECT_EQ(plan.at(3).cause, XdpTargetCause::kMadeGeneric);
}

TEST(XdpModesTest, DemotionPropagatesAlongTheRedirects) {
  // a -> b -> c, c without native XDP: b goes generic for c, then a
  // goes generic for b.
  std::vector<XdpZoneEdges> zones = {Zone("a", {1}, {"b"}),
                                     Zone("b", {2}, {"c"}),
                                     Zone("c", {3}, {})};
  std::map<int, XdpPortCaps> caps = {
      {1, Port(1, "a0", "igc", true, true, kCapable)},
      {2, Port(2, "b0", "igc", true, true, kCapable)},
      {3, Port(3, "c0", "r8169", false, true, 0)},
  };
  auto plan = PlanGenericPorts(zones, caps);
  ASSERT_EQ(plan.size(), 2u);
  EXPECT_EQ(plan.at(2).target_ifindex, 3);
  EXPECT_EQ(plan.at(1).target_ifindex, 2);
}

TEST(XdpModesTest, OneIncapablePortInAZoneDemotesEverySender) {
  // A zone of two ports, one of them incapable: a bridged frame may be
  // flooded to both, and a routed one may leave through either.
  std::vector<XdpZoneEdges> zones = {Zone("lan", {1, 2}, {"wan"}),
                                     Zone("wan", {3, 4}, {})};
  std::map<int, XdpPortCaps> caps = {
      {1, Port(1, "l0", "igc", true, true, kCapable)},
      {2, Port(2, "l1", "igc", true, true, kCapable)},
      {3, Port(3, "w0", "igc", true, true, kCapable)},
      {4, Port(4, "w1", "r8169", false, true, 0)},
  };
  auto plan = PlanGenericPorts(zones, caps);
  EXPECT_EQ(plan.size(), 2u);
  EXPECT_TRUE(plan.contains(1));
  EXPECT_TRUE(plan.contains(2));
}

TEST(XdpModesTest, HairpinIntoItsOwnIncapablePort) {
  std::vector<XdpZoneEdges> zones = {Zone("lan", {1}, {"lan"})};
  std::map<int, XdpPortCaps> caps = {
      {1, Port(1, "l0", "ixgbevf", true, true, kXdpActBasic)},
  };
  auto plan = PlanGenericPorts(zones, caps);
  ASSERT_TRUE(plan.contains(1));
  EXPECT_EQ(plan.at(1).target_ifindex, 1);
}

TEST(XdpModesTest, UnknownFeaturesPlanFromTheAttach) {
  // Before 6.3 on the home box: the Realtek's native attach was refused,
  // which is all there is to go on, and enough.
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "eth0", "igb", true, false, 0)},
      {3, Port(3, "eth1", "r8169", false, false, 0)},
  };
  auto plan = PlanGenericPorts(HomeBox(), caps);
  ASSERT_EQ(plan.size(), 1u);
  EXPECT_TRUE(plan.contains(2));
}

TEST(XdpModesTest, UnknownPortIsLeftAlone) {
  // A destination port nothing is known about is not acted on.
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "enp1s0", "igc", true, true, kCapable)},
  };
  EXPECT_TRUE(PlanGenericPorts(HomeBox(), caps).empty());
}

TEST(XdpModesTest, RedirectToUndeclaredZoneIsIgnored) {
  std::vector<XdpZoneEdges> zones = {Zone("lan", {2}, {"nowhere"})};
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "enp1s0", "igc", true, true, kCapable)},
  };
  EXPECT_TRUE(PlanGenericPorts(zones, caps).empty());
}

TEST(XdpModesTest, ReasonNamesBothPortsAndDrivers) {
  std::map<int, XdpPortCaps> caps = {
      {2, Port(2, "enp1s0", "igc", true, true, kCapable)},
      {3, Port(3, "enp2s0", "r8169", false, true, 0)},
  };
  auto plan = PlanGenericPorts(HomeBox(), caps);
  const auto text = DescribeGenericReason(caps.at(2), plan.at(2));
  EXPECT_NE(text.find("enp1s0 (igc)"), std::string::npos) << text;
  EXPECT_NE(text.find("enp2s0 (r8169)"), std::string::npos) << text;
  EXPECT_NE(text.find("zone 'lan'"), std::string::npos) << text;
  EXPECT_NE(text.find("zone 'wan'"), std::string::npos) << text;
  EXPECT_NE(text.find("ndo_xdp_xmit"), std::string::npos) << text;
  EXPECT_NE(text.find("generic"), std::string::npos) << text;
}

TEST(XdpModesTest, ReasonForAPortMadeGenericByThePlan) {
  XdpGenericReason why;
  why.zone = "wan";
  why.dest_zone = "lan";
  why.target_ifindex = 2;
  why.target_ifname = "enp1s0";
  why.cause = XdpTargetCause::kMadeGeneric;
  const auto text = DescribeGenericReason(
      Port(3, "enp2s0", "nicvf", true, true, kXdpActBasic), why);
  EXPECT_NE(text.find("runs generic XDP itself"), std::string::npos)
      << text;
}

TEST(XdpModesTest, VirtioTargetWithoutItsProgramLooksIncapable) {
  // Cold start on the owner's box: two virtio_net ports, LAN to WAN,
  // nothing attached yet. Read now, the WAN port has no ndo_xdp_xmit,
  // so a plan made before its attach sends the LAN port generic, and
  // says why in those words.
  std::vector<XdpZoneEdges> zones = {Zone("lan", {2}, {"wan"}),
                                     Zone("wan", {3}, {})};
  std::map<int, XdpPortCaps> caps = {{2, Virtio(2, "enp2s0", false)},
                                     {3, Virtio(3, "enp1s0", false)}};
  auto plan = PlanGenericPorts(zones, caps);
  ASSERT_TRUE(plan.contains(2));
  EXPECT_EQ(plan.at(2).cause, XdpTargetCause::kNoXmitWithoutNativeProgram);
  const auto text = DescribeGenericReason(caps.at(2), plan.at(2));
  EXPECT_NE(text.find("while no native XDP program runs on it"),
            std::string::npos)
      << text;
  EXPECT_EQ(text.find("has no native XDP"), std::string::npos) << text;
}

TEST(XdpModesTest, VirtioTargetAttachedFirstKeepsTheSenderNative) {
  // The same box with the WAN zone attached first: its features, read
  // with its program on it, take redirects, and the LAN port stays
  // native.
  std::vector<XdpZoneEdges> zones = {Zone("lan", {2}, {"wan"}),
                                     Zone("wan", {3}, {})};
  ASSERT_EQ(XdpAttachOrder(zones),
            (std::vector<std::string>{"wan", "lan"}));
  std::map<int, XdpPortCaps> caps = {{2, Virtio(2, "enp2s0", false)},
                                     {3, Virtio(3, "enp1s0", true)}};
  EXPECT_TRUE(PlanGenericPorts(zones, caps).empty());
}

TEST(XdpModesTest, VirtioCycleStaysGeneric) {
  // a to b and b to a, both virtio_net: whichever went native first
  // would redirect into a port with no native program.
  std::vector<XdpZoneEdges> zones = {Zone("a", {1}, {"b"}),
                                     Zone("b", {2}, {"a"})};
  std::map<int, XdpPortCaps> caps = {{1, Virtio(1, "a0", false)},
                                     {2, Virtio(2, "b0", false)}};
  auto plan = PlanGenericPorts(zones, caps);
  EXPECT_EQ(plan.size(), 2u);
  EXPECT_TRUE(XdpPortsToPromote({1, 2}, plan, caps).empty());
}

TEST(XdpModesTest, AttachOrderPutsTargetsFirst) {
  std::vector<XdpZoneEdges> zones = {Zone("a", {1}, {"b"}),
                                     Zone("b", {2}, {"c"}),
                                     Zone("c", {3}, {}),
                                     Zone("d", {4}, {})};
  EXPECT_EQ(XdpAttachOrder(zones),
            (std::vector<std::string>{"c", "b", "a", "d"}));
}

TEST(XdpModesTest, AttachOrderKeepsManifestOrderWhenFree) {
  std::vector<XdpZoneEdges> zones = {Zone("wan", {3}, {}),
                                     Zone("lan", {2}, {"wan"}),
                                     Zone("dmz", {4}, {"wan"})};
  EXPECT_EQ(XdpAttachOrder(zones),
            (std::vector<std::string>{"wan", "lan", "dmz"}));
}

TEST(XdpModesTest, AttachOrderBreaksACycleAndListsEachZoneOnce) {
  std::vector<XdpZoneEdges> zones = {Zone("lan", {2}, {"wan", "lan"}),
                                     Zone("wan", {3}, {"lan"}),
                                     Zone("x", {4}, {"nowhere"})};
  EXPECT_EQ(XdpAttachOrder(zones),
            (std::vector<std::string>{"wan", "lan", "x"}));
}

TEST(XdpModesTest, PromotesAPlannedPortWhoseTargetsNowTake) {
  // Planned generic before the WAN port's attach; after it, the plan
  // from the features read then lists nothing, and the LAN port, which
  // runs generic and may run native, is the one to move.
  std::vector<XdpZoneEdges> zones = {Zone("lan", {2}, {"wan"}),
                                     Zone("wan", {3}, {})};
  XdpPortCaps lan = Virtio(2, "enp2s0", false);
  std::map<int, XdpPortCaps> caps = {{2, lan},
                                     {3, Virtio(3, "enp1s0", true)}};
  auto plan = PlanGenericPorts(zones, caps);
  EXPECT_EQ(XdpPortsToPromote({2}, plan, caps), (std::vector<int>{2}));
  // Not a port the plan did not send generic, nor one already native,
  // nor one whose native attach was refused.
  EXPECT_TRUE(XdpPortsToPromote({}, plan, caps).empty());
  caps[2].runs_native = true;
  EXPECT_TRUE(XdpPortsToPromote({2}, plan, caps).empty());
  caps[2].runs_native = false;
  caps[2].native = false;
  EXPECT_TRUE(XdpPortsToPromote({2}, plan, caps).empty());
}

TEST(XdpModesTest, NoPromotionWhileATargetStillRefuses) {
  // The e1000 box: the uplink has no native XDP at all, so the LAN
  // port planned generic stays so.
  std::vector<XdpZoneEdges> zones = {Zone("lan", {2}, {"wan"}),
                                     Zone("wan", {3}, {})};
  std::map<int, XdpPortCaps> caps = {
      {2, Virtio(2, "enp2s0", false)},
      {3, Port(3, "enp1s0", "e1000", false, true, 0)}};
  auto plan = PlanGenericPorts(zones, caps);
  ASSERT_TRUE(plan.contains(2));
  EXPECT_EQ(plan.at(2).cause, XdpTargetCause::kNoNativeXdp);
  EXPECT_TRUE(XdpPortsToPromote({2}, plan, caps).empty());
}

TEST(XdpModesTest, NoNativeXdpSentenceSaysWhich) {
  const auto caps = Port(3, "enp1s0", "e1000", false, true, 0);
  EXPECT_NE(DescribeNoNativeXdp(caps, false).find("enp1s0 (e1000) has no "
                                                  "native XDP"),
            std::string::npos);
  EXPECT_NE(DescribeNoNativeXdp(caps, true).find("refused a native XDP "
                                                 "attach"),
            std::string::npos);
}

TEST(XdpModesTest, ReasonWithoutNamesFallsBackToIfindex) {
  XdpGenericReason why;
  why.zone = "lan";
  why.dest_zone = "wan";
  why.target_ifindex = 7;
  const auto text = DescribeGenericReason(XdpPortCaps{}, why);
  EXPECT_NE(text.find("ifindex 7"), std::string::npos) << text;
}

TEST(XdpModesTest, StatusJsonListsEveryPort) {
  std::vector<XdpPortReport> ports(2);
  ports[0].ifname = "enp1s0";
  ports[0].zone = "lan";
  ports[0].driver = "igc";
  ports[0].generic = true;
  ports[0].reason = "because";
  ports[1].ifname = "enp2s0";
  ports[1].zone = "wan";
  ports[1].driver = "r8169";
  const auto j = XdpPortsJson(ports, true);
  EXPECT_TRUE(j["features_known"].get<bool>());
  ASSERT_EQ(j["ports"].size(), 2u);
  EXPECT_EQ(j["ports"][0]["mode"], "generic");
  EXPECT_EQ(j["ports"][0]["reason"], "because");
  EXPECT_EQ(j["ports"][0]["driver"], "igc");
  EXPECT_EQ(j["ports"][1]["mode"], "native");
  EXPECT_EQ(j["ports"][1]["interface"], "enp2s0");
}

TEST(XdpModesTest, ZoneReasonsAreTheZonesGenericPortsOnly) {
  std::vector<XdpPortReport> ports(3);
  ports[0].zone = "lan";
  ports[0].generic = true;
  ports[0].reason = "lan port";
  ports[1].zone = "wan";
  ports[1].generic = true;
  ports[1].reason = "wan port";
  ports[2].zone = "lan";
  ports[2].reason = "";
  const auto lan = XdpGenericReasons(ports, "lan");
  ASSERT_EQ(lan.size(), 1u);
  EXPECT_EQ(lan[0], "lan port");
  EXPECT_TRUE(XdpGenericReasons(ports, "dmz").empty());
}

}  // namespace
}  // namespace f
