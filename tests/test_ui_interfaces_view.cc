/// @file test_ui_interfaces_view.cc
/// @brief Network, Interfaces: the kernel read from a directory, the
/// session's port found from an address, and one row per port from
/// the kernel, the system configuration and the policy together.

#include <unistd.h>

#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/interfaces_view.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace fs = std::filesystem;

auto Write(const fs::path& p, const std::string& text) -> void {
  fs::create_directories(p.parent_path());
  std::ofstream(p) << text;
}

// A kernel in a temporary directory: sysfs and /proc/net.
class Kernel : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            std::format("f-ui-ifaces-{}-{}", ::getpid(), counter_++);
    fs::remove_all(root_);
  }
  void TearDown() override { fs::remove_all(root_); }

  auto Add(const std::string& name, const std::string& state, int flags,
           const std::string& speed, bool hardware,
           const std::string& devtype = "") -> fs::path {
    const auto dir = root_ / "sys" / name;
    Write(dir / "ifindex", "3\n");
    Write(dir / "type", "1\n");
    Write(dir / "address", "02:00:00:00:00:01\n");
    Write(dir / "operstate", state + "\n");
    Write(dir / "flags", std::format("0x{:x}\n", flags));
    Write(dir / "speed", speed + "\n");
    Write(dir / "mtu", "1500\n");
    Write(dir / "uevent",
          devtype.empty() ? std::string("INTERFACE=x\n")
                          : "DEVTYPE=" + devtype + "\n");
    if (hardware) fs::create_directories(dir / "device");
    return dir;
  }

  fs::path root_;
  static inline int counter_ = 0;
};

TEST_F(Kernel, EveryDeviceIsReadWithWhatItIsAndLoopbackIsLeftOut) {
  Add("eth10", "up", 0x1003, "10000", true);
  Add("eth2", "down", 0x1003, "-1", true);
  Add("eth3", "down", 0x1002, "1000", true);
  const auto vlan = Add("eth2.120", "up", 0x1003, "10000", false, "vlan");
  fs::create_directories(vlan / "lower_eth2");
  Write(root_ / "proc" / "vlan" / "eth2.120",
        "eth2.120  VID: 120\t REORDER_HDR: 1  dev->priv_flags: 1021\n");
  const auto lo = Add("lo", "unknown", 0x9, "", false);
  Write(lo / "type", "772\n");

  const auto got = ReadKernelInterfaces((root_ / "sys").string(),
                                        (root_ / "proc").string());
  ASSERT_EQ(got.size(), 4u);
  // In the order a person counts: eth2 before eth10.
  EXPECT_EQ(got[0].name, "eth2");
  EXPECT_EQ(got[1].name, "eth2.120");
  EXPECT_EQ(got[2].name, "eth3");
  EXPECT_EQ(got[3].name, "eth10");
  EXPECT_EQ(got[0].kind, "port");
  EXPECT_EQ(got[0].speed_mbps, 0);
  EXPECT_TRUE(got[0].admin_up);
  EXPECT_FALSE(got[2].admin_up);
  EXPECT_EQ(got[1].kind, "vlan");
  EXPECT_EQ(got[1].parent, "eth2");
  EXPECT_EQ(got[1].vlan, 120);
  EXPECT_EQ(got[3].speed_mbps, 10000);
  EXPECT_EQ(got[3].mtu, 1500);
}

TEST_F(Kernel, AVlanWithoutItsProcFileStillSaysItsIdFromItsName) {
  Add("eth1", "up", 0x1003, "1000", true);
  const auto vlan = Add("eth1.7", "up", 0x1003, "1000", false, "vlan");
  fs::create_directories(vlan / "lower_eth1");
  const auto got = ReadKernelInterfaces((root_ / "sys").string(),
                                        (root_ / "proc").string());
  ASSERT_EQ(got.size(), 2u);
  EXPECT_EQ(got[1].vlan, 7);
}

TEST(DefaultRoute, IsReadFromTheKernelsRouteTable) {
  const std::string table =
      "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\t"
      "MTU\tWindow\tIRTT\n"
      "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
      "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
      "lan0\t0000090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
  EXPECT_EQ(DefaultRouteInterfaces(table),
            std::vector<std::string>{"eth0"});
  EXPECT_TRUE(DefaultRouteInterfaces("").empty());
}

auto Box() -> std::vector<KernelIface> {
  KernelIface wan{.name = "eth0", .mac = "02:00:00:00:00:10",
                  .operstate = "up", .speed_mbps = 10000, .mtu = 1500,
                  .admin_up = true, .kind = "port", .parent = "",
                  .vlan = 0, .addresses = {"203.0.113.2/24"}};
  KernelIface lan{.name = "eth1", .mac = "02:00:00:00:00:11",
                  .operstate = "up", .speed_mbps = 1000, .mtu = 1500,
                  .admin_up = true, .kind = "port", .parent = "",
                  .vlan = 0,
                  .addresses = {"10.0.0.1/24", "10.0.0.0/8",
                                "fe80::1/64", "2001:db8:1::1/64"}};
  KernelIface off{.name = "eth2", .mac = "02:00:00:00:00:12",
                  .operstate = "down", .speed_mbps = 0, .mtu = 1500,
                  .admin_up = false, .kind = "port", .parent = "",
                  .vlan = 0, .addresses = {}};
  KernelIface vlan{.name = "eth1.120", .mac = "02:00:00:00:00:11",
                   .operstate = "up", .speed_mbps = 1000, .mtu = 1500,
                   .admin_up = true, .kind = "vlan", .parent = "eth1",
                   .vlan = 120, .addresses = {"10.120.0.1/24"}};
  return {wan, lan, vlan, off};
}

TEST(SessionPath, TheLongestNetworkThatHoldsTheBrowserNamesThePort) {
  const auto box = Box();
  const auto lan = SessionInterface("10.0.0.77", box);
  EXPECT_TRUE(lan.known);
  // 10.0.0.0/8 holds it too; the /24 is the one it is on.
  EXPECT_EQ(lan.iface, "eth1");
  EXPECT_NE(lan.words.find("arrives on eth1"), std::string::npos);
  EXPECT_EQ(SessionInterface("10.120.0.9", box).iface, "eth1.120");
  EXPECT_EQ(SessionInterface("2001:db8:1::9", box).iface, "eth1");
}

TEST(SessionPath, WhatCannotBeToldIsSaidNotGuessed) {
  const auto box = Box();
  for (const char* local : {"127.0.0.1", "::1", "::ffff:127.0.0.1"}) {
    const auto p = SessionInterface(local, box);
    EXPECT_FALSE(p.known) << local;
    EXPECT_TRUE(p.iface.empty());
    EXPECT_NE(p.words.find("tunnel or a proxy"), std::string::npos);
  }
  const auto routed = SessionInterface("198.51.100.9", box);
  EXPECT_FALSE(routed.known);
  EXPECT_NE(routed.words.find("none of this box's own networks"),
            std::string::npos);
  EXPECT_FALSE(SessionInterface("", box).known);
  EXPECT_FALSE(SessionInterface("not an address", box).known);
}

constexpr const char* kSystem =
    "addressing: f\n"
    "zones:\n  wan:\n    ipv6: off\n  office:\n    ipv6: off\n"
    "interfaces:\n"
    "  eth0:\n    mac: \"02:00:00:00:00:10\"\n    addressing: external\n"
    "    zone: wan\n"
    "  eth1:\n    mac: \"02:00:00:00:00:11\"\n    address: 10.0.0.1/24\n"
    "    zone: office\n"
    "  eth2:\n    mac: \"02:00:00:00:00:12\"\n    address: 10.2.0.1/24\n"
    "  eth1.120:\n    vlan: 120\n    parent: eth1\n"
    "  eth9:\n    mac: \"02:00:00:00:00:19\"\n    address: dhcp\n";

auto Row(const json& view, const std::string& name) -> json {
  for (const auto& r : view["rows"]) {
    if (r.value("name", "") == name) return r;
  }
  return nullptr;
}

auto View() -> json {
  InterfacesInput in;
  in.kernel = Box();
  in.system_text = kSystem;
  in.system_live = kSystem;
  in.policy_zones = ReadPolicyZones(
      "zone wan = [eth0]\nzone lan = [eth1]\nendpoints pods\n");
  in.policy_live = in.policy_zones;
  in.fd_zones = json::array(
      {{{"zone", "wan"}, {"interfaces", {"eth0"}}, {"attached", {"eth0"}},
        {"xdp_mode", "native"}},
       {{"zone", "lan"}, {"interfaces", {"eth1"}},
        {"attached", json::array()}, {"xdp_mode", "native"}}});
  in.default_route = {"eth0"};
  in.session = SessionInterface("10.0.0.77", in.kernel);
  in.rule_counts = {{"wan", 12}, {"lan", 1}};
  return InterfacesView(in);
}

TEST(InterfacesView, ARowSaysWhatEachOfTheThreeSourcesSays) {
  const auto view = View();
  const auto wan = Row(view, "eth0");
  EXPECT_EQ(wan["link"], "up");
  EXPECT_EQ(wan["speed"], "10G");
  EXPECT_EQ(wan["cfg_text"], "the host's");
  EXPECT_TRUE(wan["external"].get<bool>());
  EXPECT_EQ(wan["policy_zone"], "wan");
  EXPECT_EQ(wan["sys_zone"], "wan");
  EXPECT_EQ(wan["attach"], "native");
  EXPECT_EQ(wan["role"], "uplink");
  EXPECT_FALSE(wan["session"].get<bool>());

  const auto lan = Row(view, "eth1");
  EXPECT_EQ(lan["speed"], "1G");
  EXPECT_EQ(lan["mode"], "static");
  EXPECT_EQ(lan["cfg_text"], "10.0.0.1/24");
  EXPECT_EQ(lan["drift"], "");
  EXPECT_EQ(lan["attach"], "not attached");
  EXPECT_TRUE(lan["session"].get<bool>());
  EXPECT_EQ(lan["children"], 1);
  EXPECT_EQ(lan["role"], "trunk (1 VLAN)");
  // The short column leaves the link-local address out; the full one
  // has it.
  EXPECT_EQ(lan["addrs"].get<std::string>().find("fe80"),
            std::string::npos);
  EXPECT_NE(lan["addrs_all"].get<std::string>().find("fe80::1/64"),
            std::string::npos);
}

TEST(InterfacesView, AStaticPortsGatewayIsSaidWithItsAddress) {
  InterfacesInput in;
  in.kernel = Box();
  in.system_live = kSystem;
  in.system_text = kSystem;
  const std::string line = "    address: 10.2.0.1/24\n";
  in.system_text.replace(in.system_text.find(line), line.size(),
                         line + "    gateway: 10.2.0.254\n");
  const auto view = InterfacesView(in);
  const auto up = Row(view, "eth2");
  EXPECT_EQ(up["gateway"], "10.2.0.254");
  EXPECT_EQ(up["cfg_text"], "10.2.0.1/24, gateway 10.2.0.254");
  // A gateway the candidate adds is a change of that port.
  EXPECT_TRUE(up["changed"].get<bool>());
  // A port with none, and one that is not static, say none.
  EXPECT_EQ(Row(view, "eth1")["gateway"], "");
  EXPECT_EQ(Row(view, "eth9")["gateway"], "");
  EXPECT_EQ(Row(view, "eth9")["cfg_text"], "dhcp");
}

TEST(InterfacesView, AnFdThatDidNotAnswerIsSaidNotDrawnAsNothingAttached) {
  InterfacesInput in;
  in.kernel = Box();
  in.system_text = kSystem;
  in.system_live = kSystem;
  in.fd_why = "fd is not answering: it is loading a policy";
  const auto view = InterfacesView(in);
  EXPECT_EQ(Row(view, "eth1")["attach"], "");
  EXPECT_EQ(Row(view, "eth1")["attach_unknown"],
            "fd is not answering: it is loading a policy");
  // When fd answered there is no such word.
  EXPECT_EQ(Row(View(), "eth1")["attach_unknown"], "");
}

TEST(InterfacesView, AVlanFollowsItsPortAndIsNotWhereThePolicyFilters) {
  const auto view = View();
  std::vector<std::string> order;
  for (const auto& r : view["rows"]) order.push_back(r["name"]);
  EXPECT_EQ(order, (std::vector<std::string>{"eth0", "eth1", "eth1.120",
                                             "eth2", "eth9"}));
  const auto vlan = Row(view, "eth1.120");
  EXPECT_EQ(vlan["parent"], "eth1");
  EXPECT_EQ(vlan["vlan"], 120);
  EXPECT_EQ(vlan["kind"], "VLAN 120");
  EXPECT_FALSE(vlan["can_policy"].get<bool>());
  EXPECT_NE(vlan["policy_why"].get<std::string>().find(
                "pkt.vlan_id == 120"),
            std::string::npos);
  // Found by its VLAN id as well as by its name.
  EXPECT_NE(vlan["keys"].get<std::string>().find("vlan 120"),
            std::string::npos);
}

TEST(InterfacesView, WhereTheSourcesDisagreeTheRowSaysSo) {
  const auto view = View();
  // Administratively down, and its configured address is not on it.
  const auto off = Row(view, "eth2");
  EXPECT_EQ(off["link"], "off");
  EXPECT_EQ(off["link_state"], "warn");
  EXPECT_EQ(off["drift"], "10.2.0.1/24 is configured and not on the link");
  EXPECT_EQ(off["policy_zone"], "");
  // Declared, and the kernel has no such device.
  const auto gone = Row(view, "eth9");
  EXPECT_FALSE(gone["present"].get<bool>());
  EXPECT_EQ(gone["link"], "absent");
  EXPECT_EQ(gone["cfg_text"], "dhcp");
  EXPECT_EQ(view["counts"]["total"], 5);
  EXPECT_EQ(view["counts"]["vlans"], 1);
  EXPECT_EQ(view["counts"]["unfiltered"], 1);
}

TEST(InterfacesView, TheZonesToChooseFromSayWhatTheyHold) {
  const auto view = View();
  // An endpoints zone lists no port, so no port can be put in it.
  ASSERT_EQ(view["zones"].size(), 2u);
  EXPECT_EQ(view["zones"][0]["value"], "wan");
  EXPECT_EQ(view["zones"][0]["sub"], "eth0");
  EXPECT_EQ(view["zones"][0]["count"], "1 port · 12 rules");
  EXPECT_EQ(view["zones"][1]["count"], "1 port · 1 rule");
  ASSERT_EQ(view["sys_zones"].size(), 2u);
  EXPECT_EQ(view["sys_zones"][1]["value"], "office");
  EXPECT_EQ(view["sys_zones"][1]["sub"], "eth1");
  EXPECT_FALSE(view["system"]["external"].get<bool>());
}

TEST(InterfacesView, WhatACandidateChangesIsMarked) {
  InterfacesInput in;
  in.kernel = Box();
  in.system_live = kSystem;
  in.system_text = std::string(kSystem);
  const auto at = in.system_text.find("10.2.0.1/24");
  in.system_text.replace(at, 11, "10.2.0.9/24");
  in.policy_live = ReadPolicyZones("zone wan = [eth0]\nzone lan = [eth1]\n");
  in.policy_zones =
      ReadPolicyZones("zone wan = [eth0, eth1]\nzone lan = [eth7]\n");
  const auto view = InterfacesView(in);
  EXPECT_TRUE(Row(view, "eth2")["changed"].get<bool>());
  EXPECT_TRUE(Row(view, "eth1")["changed"].get<bool>());
  EXPECT_EQ(Row(view, "eth1")["policy_zone"], "wan");
  EXPECT_EQ(Row(view, "eth1")["policy_zone_live"], "lan");
  EXPECT_FALSE(Row(view, "eth0")["changed"].get<bool>());
  EXPECT_EQ(view["counts"]["changed"], 2);
}

TEST(InterfacesView, AConfigurationThatDoesNotParseStillShowsTheKernel) {
  InterfacesInput in;
  in.kernel = Box();
  in.system_text = "interfaces: [this is not\n";
  in.system_live = in.system_text;
  const auto view = InterfacesView(in);
  EXPECT_FALSE(view["system"]["parses"].get<bool>());
  EXPECT_EQ(view["rows"].size(), 4u);
  EXPECT_EQ(Row(view, "eth0")["cfg_text"], "not declared");
}

}  // namespace
}  // namespace einheit::adapters::fw
