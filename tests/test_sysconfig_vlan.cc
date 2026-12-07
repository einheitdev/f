/// @file test_sysconfig_vlan.cc
/// @brief 802.1Q subinterfaces, and where they must NOT be used.
///
/// FWL could match `pkt.vlan_id` while the system config could not
/// create a VLAN interface: the policy language could see a tag the
/// box was unable to terminate. On any site with a trunk to a switch
/// — most industrial ones, and the bench here — that is the first
/// thing asked for.
///
/// The half worth more than the feature is SC062. A subinterface is
/// the right place for an address and for services, and the WRONG
/// place for a firewall policy: native XDP runs on the physical
/// device, before the kernel demuxes the tag, so a program attached
/// to a VLAN device never sees a packet. Nothing else in the system
/// would have said so, and the symptom is a zone that filters
/// nothing.

#include <gtest/gtest.h>

#include <algorithm>
#include <string>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/networkd.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

constexpr const char* kTrunk = R"(hostname: box
zones:
  trunk: {}
  plant: {}
interfaces:
  eth1:
    mac: 00:11:22:33:44:10
    address: none
    zone: trunk
)";

auto ParseOk(const std::string& text) -> SystemConfig {
  auto r = ParseSystemConfigString(text);
  EXPECT_TRUE(r.has_value());
  return r ? *r : SystemConfig{};
}

auto Diags(const SystemConfig& cfg) -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& d : Validate(cfg).diagnostics) out.push_back(d.code);
  return out;
}

auto Has(const std::vector<std::string>& v, const std::string& c)
    -> bool {
  return std::find(v.begin(), v.end(), c) != v.end();
}

auto WithChild(const std::string& extra) -> std::string {
  return std::string(kTrunk) + "  plant100:\n    vlan: 100\n"
         "    parent: eth1\n" + extra;
}

TEST(VlanParseTest, TheKeysAreRead) {
  auto cfg = ParseOk(WithChild("    address: 10.100.0.1/24\n"));
  const Interface* child = nullptr;
  for (const auto& i : cfg.interfaces) {
    if (i.name == "plant100") child = &i;
  }
  ASSERT_NE(child, nullptr);
  EXPECT_EQ(child->vlan, 100);
  EXPECT_EQ(child->parent, "eth1");
  EXPECT_EQ(child->address, "10.100.0.1/24");
}

TEST(VlanValidateTest, ASubinterfaceNeedsNoHardwareIdentity) {
  // It inherits its parent's. Requiring mac/path here would make
  // every VLAN unconfigurable.
  EXPECT_FALSE(Has(Diags(ParseOk(WithChild(""))), "SC004"));
}

TEST(VlanValidateTest, ASubinterfaceMayNotCarryItsOwnHardware) {
  auto cfg = ParseOk(WithChild("    mac: 00:11:22:33:44:11\n"));
  EXPECT_TRUE(Has(Diags(cfg), "SC061"));
}

TEST(VlanValidateTest, AnOutOfRangeIdIsRefused) {
  for (const char* id : {"0", "4095", "9999"}) {
    auto cfg = ParseOk(std::string(kTrunk) + "  bad:\n    vlan: " +
                       id + "\n    parent: eth1\n");
    EXPECT_TRUE(Has(Diags(cfg), "SC060")) << id;
  }
}

TEST(VlanValidateTest, AnUnknownParentIsRefused) {
  auto cfg = ParseOk(std::string(kTrunk) +
                     "  x:\n    vlan: 10\n    parent: nope0\n");
  EXPECT_TRUE(Has(Diags(cfg), "SC061"));
}

TEST(VlanValidateTest, StackedTagsAreRefused) {
  // systemd would happily create the device; a stacked tag nobody
  // meant is found by wondering why a subnet is unreachable.
  auto cfg = ParseOk(WithChild("") +
                     "  inner:\n    vlan: 200\n"
                     "    parent: plant100\n");
  EXPECT_TRUE(Has(Diags(cfg), "SC061"));
}

TEST(VlanValidateTest, TheSameIdTwiceOnOneParentIsRefused) {
  auto cfg = ParseOk(WithChild("") +
                     "  dup:\n    vlan: 100\n    parent: eth1\n");
  EXPECT_TRUE(Has(Diags(cfg), "SC061"));
}

TEST(VlanValidateTest, AParentWithoutAVlanIdIsRefused) {
  auto cfg = ParseOk(std::string(kTrunk) +
                     "  x:\n    mac: 00:11:22:33:44:12\n"
                     "    parent: eth1\n");
  EXPECT_TRUE(Has(Diags(cfg), "SC060"));
}

TEST(VlanValidateTest, ASubinterfaceInAZoneIsWarnedAbout) {
  // The finding this file exists for. Legal, and useful for
  // services -- but the firewall cannot filter there.
  auto cfg = ParseOk(WithChild("    zone: plant\n"));
  auto result = Validate(cfg);
  auto it = std::find_if(
      result.diagnostics.begin(), result.diagnostics.end(),
      [](const Diagnostic& d) { return d.code == "SC062"; });
  ASSERT_NE(it, result.diagnostics.end());
  // A warning, not an error: the configuration is legal and the
  // services half of it works.
  EXPECT_EQ(it->severity, Severity::kWarning);
  EXPECT_NE(it->hint.find("pkt.vlan_id"), std::string::npos)
      << it->hint;
}

TEST(VlanValidateTest, ASubinterfaceOutsideAZoneIsSilent) {
  auto cfg = ParseOk(WithChild("    address: 10.100.0.1/24\n"));
  EXPECT_FALSE(Has(Diags(cfg), "SC062"));
}

// -- edit -----------------------------------------------------------

TEST(VlanEditTest, TheSubinterfaceIsAddedToTheDocument) {
  auto r = SetVlan(kTrunk, "plant100", "eth1", 100);
  ASSERT_TRUE(r.has_value()) << r.error();
  auto cfg = ParseOk(*r);
  ASSERT_EQ(cfg.interfaces.size(), 2u);
  EXPECT_EQ(cfg.interfaces[1].vlan, 100);
  EXPECT_EQ(cfg.interfaces[1].parent, "eth1");
}

TEST(VlanEditTest, AnUndeclaredParentIsRefusedNotInvented) {
  // Creating it here would mean a port with no hardware identity,
  // which is the one thing the interface model refuses to do.
  auto r = SetVlan(kTrunk, "x", "nope0", 10);
  EXPECT_FALSE(r.has_value());
}

TEST(VlanEditTest, StackingAndDuplicatesAreRefusedAtTheEdit) {
  auto once = SetVlan(kTrunk, "plant100", "eth1", 100);
  ASSERT_TRUE(once.has_value());
  EXPECT_FALSE(SetVlan(*once, "inner", "plant100", 200).has_value());
  EXPECT_FALSE(SetVlan(*once, "other", "eth1", 100).has_value());
  // Re-stating the same subinterface is not a duplicate.
  EXPECT_TRUE(SetVlan(*once, "plant100", "eth1", 100).has_value());
}

TEST(VlanEditTest, AnOutOfRangeIdIsRefusedAtTheEdit) {
  EXPECT_FALSE(SetVlan(kTrunk, "x", "eth1", 0).has_value());
  EXPECT_FALSE(SetVlan(kTrunk, "x", "eth1", 4095).has_value());
}

// -- render ---------------------------------------------------------

auto UnitFor(const std::vector<NetworkdUnit>& units,
             const std::string& suffix) -> std::string {
  for (const auto& u : units) {
    if (u.path.size() >= suffix.size() &&
        u.path.compare(u.path.size() - suffix.size(), suffix.size(),
                       suffix) == 0) {
      return u.content;
    }
  }
  return "";
}

auto Plan(const SystemConfig& cfg) -> std::vector<NetworkdUnit> {
  NetworkdOptions opts;
  opts.dir = "/tmp/f-vlan-test";
  return PlanNetworkd(cfg, opts);
}

TEST(VlanRenderTest, AllThreePiecesAreWritten) {
  auto units = Plan(ParseOk(WithChild("    address: 10.100.0.1/24\n")));

  const auto netdev = UnitFor(units, "10-f-plant100.netdev");
  EXPECT_NE(netdev.find("Kind=vlan"), std::string::npos) << netdev;
  EXPECT_NE(netdev.find("Id=100"), std::string::npos) << netdev;

  // The piece that is easy to miss. Without VLAN= on the parent the
  // device is created and never enslaved, which presents as an
  // interface that exists, holds its address, and carries nothing.
  const auto parent = UnitFor(units, "10-f-eth1.network");
  EXPECT_NE(parent.find("VLAN=plant100"), std::string::npos)
      << parent;

  const auto child = UnitFor(units, "10-f-plant100.network");
  EXPECT_NE(child.find("Address=10.100.0.1/24"), std::string::npos)
      << child;
}

TEST(VlanRenderTest, TheVlanKeyLandsInTheNetworkSection) {
  // Appended after the whole unit it would fall under [Link] and be
  // ignored, and the symptom is identical to not writing it at all.
  const auto parent =
      UnitFor(Plan(ParseOk(WithChild(""))), "10-f-eth1.network");
  const auto net = parent.find("[Network]");
  const auto link = parent.find("[Link]");
  const auto vlan = parent.find("VLAN=plant100");
  ASSERT_NE(net, std::string::npos);
  ASSERT_NE(link, std::string::npos);
  ASSERT_NE(vlan, std::string::npos);
  EXPECT_GT(vlan, net) << parent;
  EXPECT_LT(vlan, link) << parent;
}

TEST(VlanRenderTest, ASubinterfaceGetsNoLinkUnit) {
  // A .link naming a device udev will never see is the stale-unit
  // failure this directory has produced before.
  auto units = Plan(ParseOk(WithChild("")));
  EXPECT_TRUE(UnitFor(units, "10-f-plant100.link").empty());
  EXPECT_FALSE(UnitFor(units, "10-f-eth1.link").empty());
}

TEST(VlanRenderTest, APortWithNoChildrenClaimsNone) {
  const auto parent =
      UnitFor(Plan(ParseOk(kTrunk)), "10-f-eth1.network");
  EXPECT_EQ(parent.find("VLAN="), std::string::npos) << parent;
}

// -- no vlan -----------------------------------------------------------

/// kTrunk with one VLAN on its first declared port, commented.
auto WithVlan(const std::string& parent) -> std::string {
  auto doc = SetVlan(kTrunk, "v30", parent, 30);
  EXPECT_TRUE(doc.has_value()) << doc.error();
  auto text = doc.value_or(std::string());
  const auto at = text.find("  v30:");
  EXPECT_NE(at, std::string::npos);
  text.insert(at, "  # the lab's vlan\n");
  return text;
}

TEST(VlanEditTest, RemovingAVlanTakesItsEntryAndItsComment) {
  auto parsed = ParseSystemConfigString(kTrunk);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_FALSE(parsed->interfaces.empty());
  const auto parent = parsed->interfaces.front().name;
  const auto doc = WithVlan(parent);
  const auto out = ClearVlan(doc, "v30");
  ASSERT_TRUE(out.has_value()) << out.error();
  EXPECT_EQ(out->find("v30"), std::string::npos) << *out;
  EXPECT_EQ(out->find("the lab's vlan"), std::string::npos) << *out;
  // Everything else is the document it was before the VLAN.
  EXPECT_EQ(*out, std::string(kTrunk));
}

TEST(VlanEditTest, APortIsNotAVlanAndIsNotRemoved) {
  auto parsed = ParseSystemConfigString(kTrunk);
  ASSERT_TRUE(parsed.has_value());
  const auto port = parsed->interfaces.front().name;
  const auto out = ClearVlan(WithVlan(port), port);
  ASSERT_FALSE(out.has_value());
  EXPECT_NE(out.error().find("is a port, not a VLAN"), std::string::npos)
      << out.error();
  EXPECT_NE(out.error().find("no interface zone " + port),
            std::string::npos);
}

TEST(VlanEditTest, AVlanThatIsNotThereNamesTheOnesThatAre) {
  auto parsed = ParseSystemConfigString(kTrunk);
  ASSERT_TRUE(parsed.has_value());
  const auto doc = WithVlan(parsed->interfaces.front().name);
  const auto out = ClearVlan(doc, "v31");
  ASSERT_FALSE(out.has_value());
  EXPECT_NE(out.error().find("its VLANs are"), std::string::npos)
      << out.error();
  EXPECT_NE(out.error().find("v30"), std::string::npos);
}

}  // namespace
}  // namespace f::sysconfig
