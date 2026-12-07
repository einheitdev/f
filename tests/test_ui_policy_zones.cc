/// @file test_ui_policy_zones.cc
/// @brief Which port the policy filters in which zone, as candidate
/// edits: many ports at once, never an empty zone, never a name FWL
/// cannot read.

#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/policy_zones.h"

namespace einheit::adapters::fw {
namespace {

constexpr const char* kPolicy =
    "# A gateway.\n"
    "zone wan = [eth0] { drop_events = on  stats = on }\n"
    "zone lan = [eth1, eth2, eth3]  # the office\n"
    "zone dmz = [eth4]\n"
    "endpoints guests { drop_events = on }\n"
    "\n"
    "@xdp(wan)\n"
    "default drop\n"
    "\n"
    "@xdp(lan)\n"
    "default drop\n"
    "\n"
    "@xdp(dmz)\n"
    "default drop\n";

auto Has(const std::string& text, const std::string& what) -> bool {
  return text.find(what) != std::string::npos;
}

TEST(PolicyZones, ReadsEveryZoneItsPortsAndWhatKindItIs) {
  const auto zones = ReadPolicyZones(kPolicy);
  ASSERT_EQ(zones.size(), 4u);
  EXPECT_EQ(zones[0].name, "wan");
  EXPECT_EQ(zones[0].interfaces, std::vector<std::string>{"eth0"});
  EXPECT_TRUE(zones[0].editable);
  EXPECT_EQ(zones[0].line, 2);
  EXPECT_EQ(zones[1].interfaces,
            (std::vector<std::string>{"eth1", "eth2", "eth3"}));
  EXPECT_TRUE(zones[3].endpoints);
  EXPECT_TRUE(zones[3].interfaces.empty());
  EXPECT_EQ(PolicyZoneOf(kPolicy, "eth2"), "lan");
  EXPECT_EQ(PolicyZoneOf(kPolicy, "eth9"), "");
}

TEST(PolicyZones, ManyPortsMoveInOneEditAndNothingElseChanges) {
  const auto edit = AssignInterfaces(kPolicy, "dmz", {"eth2", "eth3", "eth7"});
  ASSERT_TRUE(edit.has_value()) << edit.error();
  // Taken out of where they were, added where they go, in that order.
  EXPECT_TRUE(Has(edit->document, "zone lan = [eth1]  # the office\n"));
  EXPECT_TRUE(Has(edit->document, "zone dmz = [eth4, eth2, eth3, eth7]\n"));
  // The attribute block and every other line are as they were.
  EXPECT_TRUE(Has(edit->document,
                  "zone wan = [eth0] { drop_events = on  stats = on }\n"));
  EXPECT_TRUE(Has(edit->document, "@xdp(lan)\ndefault drop\n"));
  EXPECT_TRUE(Has(edit->summary, "zone dmz: add eth2, eth3, eth7"));
  EXPECT_TRUE(Has(edit->summary, "out of lan"));
  EXPECT_EQ(PolicyZoneOf(edit->document, "eth7"), "dmz");
}

TEST(PolicyZones, APortAlreadyThereIsNoEdit) {
  const auto edit = AssignInterfaces(kPolicy, "lan", {"eth1", "eth2"});
  ASSERT_TRUE(edit.has_value());
  EXPECT_TRUE(edit->summary.empty());
  EXPECT_EQ(edit->document, kPolicy);
}

TEST(PolicyZones, AZoneIsNeverLeftEmptyAndTheRefusalSaysWhatToDo) {
  const auto all = AssignInterfaces(kPolicy, "dmz",
                                    {"eth1", "eth2", "eth3"});
  ASSERT_FALSE(all.has_value());
  EXPECT_TRUE(Has(all.error(), "leave zone lan with no interface"));
  EXPECT_TRUE(Has(all.error(), "Leave one port in it"));
  const auto out = UnassignInterfaces(kPolicy, {"eth4"});
  ASSERT_FALSE(out.has_value());
  EXPECT_TRUE(Has(out.error(), "zone dmz"));
}

TEST(PolicyZones, WhatThePolicyCannotNameIsRefusedInWords) {
  const auto none = AssignInterfaces(kPolicy, "nowhere", {"eth1"});
  ASSERT_FALSE(none.has_value());
  EXPECT_TRUE(Has(none.error(), "declares no zone nowhere"));
  const auto guests = AssignInterfaces(kPolicy, "guests", {"eth1"});
  ASSERT_FALSE(guests.has_value());
  EXPECT_TRUE(Has(guests.error(), "endpoints zone"));
  // A VLAN sub-interface's name is not an FWL identifier, and it is
  // not where the firewall filters either.
  const auto vlan = AssignInterfaces(kPolicy, "lan", {"eth1.100"});
  ASSERT_FALSE(vlan.has_value());
  EXPECT_TRUE(Has(vlan.error(), "pkt.vlan_id"));
  EXPECT_FALSE(AssignInterfaces(kPolicy, "lan", {}).has_value());
  EXPECT_TRUE(IsInterfaceName("eth0"));
  EXPECT_TRUE(IsInterfaceName("wan_0"));
  EXPECT_FALSE(IsInterfaceName("Eth0"));
  EXPECT_FALSE(IsInterfaceName("eth0.5"));
  EXPECT_FALSE(IsInterfaceName("0eth"));
  EXPECT_FALSE(IsInterfaceName("averyveryverylongname"));
}

TEST(PolicyZones, TakingPortsOutLeavesThemUnfiltered) {
  const auto edit = UnassignInterfaces(kPolicy, {"eth2", "eth9"});
  ASSERT_TRUE(edit.has_value()) << edit.error();
  EXPECT_TRUE(Has(edit->document, "zone lan = [eth1, eth3]  # the office"));
  EXPECT_EQ(PolicyZoneOf(edit->document, "eth2"), "");
  EXPECT_TRUE(Has(edit->summary, "eth2"));
  // A port in no zone is no edit.
  const auto nothing = UnassignInterfaces(kPolicy, {"eth9"});
  ASSERT_TRUE(nothing.has_value());
  EXPECT_TRUE(nothing->summary.empty());
}

TEST(PolicyZones, ANewZoneComesWithABlockThatDropsEverything) {
  const auto edit = AddPolicyZone(kPolicy, "cams", {"eth3", "eth8"});
  ASSERT_TRUE(edit.has_value()) << edit.error();
  // Declared after the last zone, its ports taken from where they were.
  EXPECT_TRUE(Has(edit->document,
                  "zone dmz = [eth4]\nzone cams = [eth3, eth8]\n"));
  EXPECT_TRUE(Has(edit->document, "zone lan = [eth1, eth2]  # the office"));
  EXPECT_TRUE(edit->document.ends_with("\n@xdp(cams)\ndefault drop\n"));
  const auto zones = ReadPolicyZones(edit->document);
  EXPECT_EQ(zones.size(), 5u);
  EXPECT_FALSE(AddPolicyZone(kPolicy, "lan", {"eth8"}).has_value());
  EXPECT_FALSE(AddPolicyZone(kPolicy, "Bad Name", {"eth8"}).has_value());
  const auto empty = AddPolicyZone(kPolicy, "cams", {});
  ASSERT_FALSE(empty.has_value());
  EXPECT_TRUE(Has(empty.error(), "at least one interface"));
}

TEST(PolicyZones, AZoneWrittenOverSeveralLinesIsTheEditors) {
  const std::string split =
      "zone wan = [eth0]\nzone lan = [\n  eth1,\n  eth2\n]\n@xdp(wan)\n"
      "default drop\n@xdp(lan)\ndefault drop\n";
  const auto zones = ReadPolicyZones(split);
  ASSERT_EQ(zones.size(), 2u);
  EXPECT_FALSE(zones[1].editable);
  const auto edit = AssignInterfaces(split, "lan", {"eth5"});
  ASSERT_FALSE(edit.has_value());
  EXPECT_TRUE(Has(edit.error(), "several lines"));
}

}  // namespace
}  // namespace einheit::adapters::fw
