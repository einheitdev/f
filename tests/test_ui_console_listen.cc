/// @file test_ui_console_listen.cc
/// @brief Where `--bind management` listens: where the policy admits
/// the console's port, and never on the uplink.

#include <map>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "adapters/fw/console_listen.h"

namespace {

using einheit::adapters::fw::ChooseListen;
using einheit::adapters::fw::ListenZones;

// The shape firstboot generates for an uplink and a LAN.
const char* const kGenerated = R"(# generated
zone wan = [eth0] { drop_events = on }
zone lan = [lan0, lan1]

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == tcp and pkt.dst_port == 22
default drop

@xdp(lan)
allow if pkt.proto == tcp and pkt.dst_port == 22
allow if pkt.proto == tcp and pkt.dst_port == 443
masquerade
redirect to wan
default drop
)";

auto Addresses(std::map<std::string, std::vector<std::string>> have) {
  return [have = std::move(have)](const std::string& ifname) {
    const auto it = have.find(ifname);
    return it == have.end() ? std::vector<std::string>{} : it->second;
  };
}

TEST(ConsoleListen, TheGeneratedPolicysLanIsTheManagementZone) {
  const auto zones = ListenZones(kGenerated, 443);
  ASSERT_EQ(zones.size(), 2U);
  EXPECT_EQ(zones[0].name, "wan");
  EXPECT_FALSE(zones[0].admits);
  EXPECT_TRUE(zones[0].uplink);
  EXPECT_EQ(zones[1].name, "lan");
  EXPECT_EQ(zones[1].interfaces,
            (std::vector<std::string>{"lan0", "lan1"}));
  EXPECT_TRUE(zones[1].admits);
  EXPECT_FALSE(zones[1].uplink);
  const auto c = ChooseListen(
      kGenerated, 443, true,
      Addresses({{"eth0", {"203.0.113.7"}}, {"lan0", {"10.9.0.1"}}}));
  EXPECT_EQ(c.address, "10.9.0.1");
  EXPECT_EQ(c.zone, "lan");
  EXPECT_EQ(c.interface, "lan0");
}

// Since 0.18 firstboot names the box's address in a LAN's management
// rules, so that they take no other connection to those ports.
TEST(ConsoleListen, ARuleForTheBoxsAddressAdmitsThePortToo) {
  const std::string policy =
      "zone wan = [eth0]\nzone lan = [lan0]\n"
      "@xdp(wan)\ndefault drop\n"
      "@xdp(lan)\nallow if pkt.dst_ip == 10.9.0.1\n"
      "allow if pkt.dst_ip == 10.9.0.1 and pkt.proto == tcp and "
      "pkt.dst_port == 443\n"
      "masquerade\nredirect to wan\ndefault drop\n";
  const auto c = ChooseListen(
      policy, 443, true,
      Addresses({{"eth0", {"203.0.113.7"}}, {"lan0", {"10.9.0.1"}}}));
  EXPECT_EQ(c.address, "10.9.0.1");
  EXPECT_EQ(c.zone, "lan");
}

// What firstboot writes since 0.18 for any inside zone, and what the
// upgrade rewrites 0.17.0's port-only lines to: the box's own addresses,
// whichever they are, so a LAN addressed by DHCP is found too.
TEST(ConsoleListen, ARuleForTheBoxsOwnAddressesAdmitsThePort) {
  const std::string policy =
      "zone wan = [eth0]\nzone lan = [lan0]\n"
      "@xdp(wan)\ndefault drop\n"
      "@xdp(lan)\nallow if pkt.to_box\n"
      "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22\n"
      "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443\n"
      "masquerade\nredirect to wan\ndefault drop\n";
  const auto zones = ListenZones(policy, 443);
  ASSERT_EQ(zones.size(), 2U);
  EXPECT_TRUE(zones[1].admits);
  EXPECT_FALSE(zones[1].uplink);
  const auto c = ChooseListen(
      policy, 443, true,
      Addresses({{"eth0", {"203.0.113.7"}}, {"lan0", {"10.9.0.77"}}}));
  EXPECT_EQ(c.address, "10.9.0.77");
  EXPECT_EQ(c.zone, "lan");
}

TEST(ConsoleListen, AnUplinkThatAdmitsThePortIsStillNotChosen) {
  std::string policy = kGenerated;
  const std::string ssh = "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
                          "default drop\n\n@xdp(lan)";
  ASSERT_NE(policy.find(ssh), std::string::npos);
  policy.replace(policy.find(ssh), 0,
                 "allow if pkt.proto == tcp and pkt.dst_port == 443\n");
  const auto zones = ListenZones(policy, 443);
  EXPECT_TRUE(zones[0].admits);
  EXPECT_TRUE(zones[0].uplink);
  // The LAN has no address: loopback, not the uplink.
  const auto c = ChooseListen(policy, 443, true,
                              Addresses({{"eth0", {"203.0.113.7"}}}));
  EXPECT_EQ(c.address, "127.0.0.1");
  EXPECT_TRUE(c.zone.empty());
  EXPECT_NE(c.why.find("loopback"), std::string::npos);
}

TEST(ConsoleListen, TheFeatureOffIsLoopbackWhateverThePolicySays) {
  const auto c = ChooseListen(kGenerated, 443, false,
                              Addresses({{"lan0", {"10.9.0.1"}}}));
  EXPECT_EQ(c.address, "127.0.0.1");
  EXPECT_NE(c.why.find("console-lan"), std::string::npos);
}

TEST(ConsoleListen, TheFirstInterfaceWithAnAddressOfTheFirstSuchZone) {
  const auto c = ChooseListen(kGenerated, 443, true,
                              Addresses({{"lan1", {"10.9.1.1", "10.9.1.2"}}}));
  EXPECT_EQ(c.address, "10.9.1.1");
  EXPECT_EQ(c.interface, "lan1");
}

TEST(ConsoleListen, AListOfPortsAndAnotherPortAreReadRight) {
  const char* policy =
      "zone a = [a0]\nzone b = [b0]\nzone c = [c0]\n"
      "@xdp(a)\nallow if pkt.proto == tcp and pkt.dst_port in [22, 443]\n"
      "@xdp(b)\nallow if pkt.proto == tcp and pkt.dst_port == 4430\n"
      "allow if pkt.proto == udp and pkt.dst_port == 443\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 443\n"
      "# allow if pkt.proto == tcp and pkt.dst_port == 443\n"
      "@xdp(c)\nallow if pkt.proto == tcp and pkt.dst_port in [8443]\n";
  auto zones = ListenZones(policy, 443);
  ASSERT_EQ(zones.size(), 3U);
  EXPECT_TRUE(zones[0].admits);
  EXPECT_FALSE(zones[1].admits);
  EXPECT_FALSE(zones[2].admits);
  zones = ListenZones(policy, 8443);
  EXPECT_FALSE(zones[0].admits);
  EXPECT_TRUE(zones[2].admits);
}

TEST(ConsoleListen, ABlockOfAnotherHookAdmitsNothingForAZone) {
  const char* policy =
      "zone lan = [lan0]\nendpoints pods { }\n"
      "@tc_ingress(pods)\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 443\n";
  EXPECT_FALSE(ListenZones(policy, 443)[0].admits);
  EXPECT_EQ(ChooseListen(policy, 443, true,
                         Addresses({{"lan0", {"10.9.0.1"}}}))
                .address,
            "127.0.0.1");
}

TEST(ConsoleListen, ABoxThatNamesNoUplinkIsNotGuessedAt) {
  // The host firewall's policy: one zone, every port, 443 admitted.
  const char* policy =
      "zone mgmt = [eth0]\n@xdp(mgmt)\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "allow if pkt.proto == tcp and pkt.dst_port == 443\ndefault drop\n";
  EXPECT_TRUE(ListenZones(policy, 443)[0].admits);
  const auto c = ChooseListen(policy, 443, true,
                              Addresses({{"eth0", {"203.0.113.7"}}}));
  EXPECT_EQ(c.address, "127.0.0.1");
  EXPECT_NE(c.why.find("no uplink"), std::string::npos);
}

TEST(LanClash, AnUplinkLeaseInTheLansNetworkIsFound) {
  using einheit::adapters::fw::FindLanClash;
  auto nets = [](std::map<std::string, std::vector<std::string>> have) {
    return [have = std::move(have)](const std::string& ifname) {
      const auto it = have.find(ifname);
      return it == have.end() ? std::vector<std::string>{} : it->second;
    };
  };
  // The factory LAN, and a home router upstream that uses the same.
  const auto clash = FindLanClash(
      kGenerated, nets({{"eth0", {"192.168.0.57/24"}},
                        {"lan0", {"192.168.0.1/24"}}}));
  ASSERT_TRUE(clash.has_value());
  EXPECT_EQ(clash->uplink_interface, "eth0");
  EXPECT_EQ(clash->lan_interface, "lan0");
  const auto said = clash->Sentence();
  EXPECT_NE(said.find("192.168.0.57/24"), std::string::npos);
  EXPECT_NE(said.find("set address lan0 192.168.1.1/24"), std::string::npos);
  // A wider uplink network that holds the LAN is the same trouble.
  EXPECT_TRUE(FindLanClash(kGenerated,
                           nets({{"eth0", {"192.168.3.9/16"}},
                                 {"lan0", {"192.168.0.1/24"}}}))
                  .has_value());
  // Two networks are two networks; no lease yet is no clash; a policy
  // with no uplink has no two sides.
  EXPECT_FALSE(FindLanClash(kGenerated,
                            nets({{"eth0", {"192.168.1.57/24"}},
                                  {"lan0", {"192.168.0.1/24"}}}))
                   .has_value());
  EXPECT_FALSE(FindLanClash(kGenerated, nets({{"lan0", {"192.168.0.1/24"}}}))
                   .has_value());
  EXPECT_FALSE(FindLanClash("zone mgmt = [a, b]\n@xdp(mgmt)\n",
                            nets({{"a", {"192.168.0.2/24"}},
                                  {"b", {"192.168.0.3/24"}}}))
                   .has_value());
}

TEST(ConsoleListen, NoPolicyIsLoopback) {
  EXPECT_EQ(ChooseListen("", 443, true, Addresses({})).address, "127.0.0.1");
  EXPECT_TRUE(ListenZones("garbage [ ] zone", 443).empty());
}

}  // namespace
