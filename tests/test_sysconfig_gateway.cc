/// @file test_sysconfig_gateway.cc
/// @brief A static port's default gateway: the check, the edit, the
/// validator and the networkd unit.
///
/// `gateway:` was in the model and in the unit from the start and had
/// no verb, so a static uplink's default route was a line typed in an
/// editor. These hold the edit behind `set gateway` / `no gateway` to
/// what a gateway is: a neighbour on the port's own subnet, one per
/// box, and only where this box chooses its router.

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <vector>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/net.h"
#include "f/sysconfig/networkd.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

constexpr const char* kStaticUplink = R"(# the box
zones:
  wan: {}
  lan: {}
interfaces:
  wan0:
    mac: 00:11:22:33:44:01
    # the address the provider gave us
    address: 198.51.100.10/29
    zone: wan
  lan0:
    mac: 00:11:22:33:44:02
    address: 10.0.0.1/24
    zone: lan
  opt0:
    mac: 00:11:22:33:44:03
    address: dhcp
  spare0:
    mac: 00:11:22:33:44:04
)";

auto ParseOk(const std::string& text) -> SystemConfig {
  auto r = ParseSystemConfigString(text);
  EXPECT_TRUE(r.has_value());
  return r ? *r : SystemConfig{};
}

auto GatewayOf(const std::string& text, const std::string& iface)
    -> std::string {
  for (const auto& i : ParseOk(text).interfaces) {
    if (i.name == iface) return i.gateway;
  }
  return "(no such interface)";
}

auto Diags(const std::string& text, const std::string& code)
    -> std::vector<Diagnostic> {
  std::vector<Diagnostic> out;
  for (const auto& d : Validate(ParseOk(text)).diagnostics) {
    if (d.code == code) out.push_back(d);
  }
  return out;
}

auto Contains(const std::string& text, const std::string& needle)
    -> bool {
  return text.find(needle) != std::string::npos;
}

TEST(CheckGateway, ANeighbourIsAccepted) {
  EXPECT_FALSE(CheckGateway("wan0", "198.51.100.10/29", "198.51.100.9"));
  EXPECT_FALSE(CheckGateway("wan0", "10.0.0.2/24", "10.0.0.254"));
}

TEST(CheckGateway, OutsideTheSubnetIsRefusedNamingBoth) {
  auto no = CheckGateway("wan0", "198.51.100.10/29", "198.51.100.17");
  ASSERT_TRUE(no);
  EXPECT_TRUE(Contains(no->message, "198.51.100.17"));
  EXPECT_TRUE(Contains(no->message, "outside its own subnet"));
  EXPECT_TRUE(Contains(no->message, "198.51.100.10/29"));
}

TEST(CheckGateway, ThePortsOwnAddressIsRefused) {
  auto no = CheckGateway("wan0", "198.51.100.10/29", "198.51.100.10");
  ASSERT_TRUE(no);
  EXPECT_TRUE(Contains(no->message, "own address"));
}

TEST(CheckGateway, NetworkAndBroadcastAreRefused) {
  auto net = CheckGateway("wan0", "198.51.100.10/29", "198.51.100.8");
  ASSERT_TRUE(net);
  EXPECT_TRUE(Contains(net->message, "network address"));
  auto bc = CheckGateway("wan0", "198.51.100.10/29", "198.51.100.15");
  ASSERT_TRUE(bc);
  EXPECT_TRUE(Contains(bc->message, "broadcast address"));
}

TEST(CheckGateway, APointToPointSubnetHasNoNetworkAddress) {
  // RFC 3021: both addresses of a /31 are hosts.
  EXPECT_FALSE(CheckGateway("wan0", "192.0.2.1/31", "192.0.2.0"));
  EXPECT_FALSE(CheckGateway("wan0", "192.0.2.0/31", "192.0.2.1"));
}

TEST(CheckGateway, NotAnAddressAndIpv6AreToldApart) {
  auto junk = CheckGateway("wan0", "10.0.0.2/24", "10.0.0");
  ASSERT_TRUE(junk);
  EXPECT_TRUE(Contains(junk->message, "not an IPv4 address"));
  auto v6 = CheckGateway("wan0", "10.0.0.2/24", "fe80::1");
  ASSERT_TRUE(v6);
  EXPECT_TRUE(Contains(v6->message, "IPv6"));
  EXPECT_TRUE(Contains(v6->hint, "set route ::/0 via fe80::1"));
}

TEST(SetGateway, WritesTheLineAndKeepsTheRest) {
  auto r = SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.9");
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(GatewayOf(*r, "wan0"), "198.51.100.9");
  EXPECT_TRUE(Contains(*r, "    gateway: 198.51.100.9\n"));
  // Every line of the original is still there, in order.
  EXPECT_TRUE(Contains(*r, "# the address the provider gave us"));
  EXPECT_EQ(r->size(), std::string(kStaticUplink).size() +
                           std::string("    gateway: 198.51.100.9\n")
                               .size());
  EXPECT_FALSE(Validate(ParseOk(*r)).HasErrors());
}

TEST(SetGateway, ReplacesInPlace) {
  auto once = SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.9");
  ASSERT_TRUE(once.has_value());
  auto twice = SetInterfaceGateway(*once, "wan0", "198.51.100.14");
  ASSERT_TRUE(twice.has_value()) << twice.error();
  EXPECT_EQ(GatewayOf(*twice, "wan0"), "198.51.100.14");
  EXPECT_FALSE(Contains(*twice, "198.51.100.9"));
  EXPECT_EQ(twice->size(), once->size() + 1);
}

TEST(SetGateway, OffLinkIsRefusedAndSaysNothingChanged) {
  auto r = SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.1");
  ASSERT_FALSE(r.has_value());
  EXPECT_TRUE(Contains(r.error(), "outside its own subnet"));
  EXPECT_TRUE(Contains(r.error(), "198.51.100.10/29"));
  EXPECT_TRUE(Contains(r.error(), "Nothing was changed"));
}

TEST(SetGateway, ADhcpPortIsRefused) {
  auto r = SetInterfaceGateway(kStaticUplink, "opt0", "10.1.0.1");
  ASSERT_FALSE(r.has_value());
  EXPECT_TRUE(Contains(r.error(), "DHCP"));
  EXPECT_TRUE(Contains(r.error(), "set address opt0"));
}

TEST(SetGateway, APortWithNoAddressIsRefused) {
  auto r = SetInterfaceGateway(kStaticUplink, "spare0", "10.1.0.1");
  ASSERT_FALSE(r.has_value());
  EXPECT_TRUE(Contains(r.error(), "has no address"));
}

TEST(SetGateway, AnUndeclaredPortIsRefused) {
  auto r = SetInterfaceGateway(kStaticUplink, "wan9", "10.1.0.1");
  ASSERT_FALSE(r.has_value());
  EXPECT_TRUE(Contains(r.error(), "'wan9' is not declared"));
}

TEST(SetGateway, ASecondDefaultRouteIsRefusedNamingTheFirst) {
  auto first =
      SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.9");
  ASSERT_TRUE(first.has_value());
  auto second = SetInterfaceGateway(*first, "lan0", "10.0.0.254");
  ASSERT_FALSE(second.has_value());
  EXPECT_TRUE(Contains(second.error(), "'wan0' already has"));
  EXPECT_TRUE(Contains(second.error(), "no gateway wan0"));

  auto routed =
      SetRoute(kStaticUplink, "0.0.0.0/0", "10.0.0.254", "", 0);
  ASSERT_TRUE(routed.has_value()) << routed.error();
  auto third = SetInterfaceGateway(*routed, "wan0", "198.51.100.9");
  ASSERT_FALSE(third.has_value());
  EXPECT_TRUE(Contains(third.error(), "route to 0.0.0.0/0 via"));
  EXPECT_TRUE(Contains(third.error(), "no route 0.0.0.0/0"));
}

TEST(SetGateway, ASpecificRouteIsNotADefaultRoute) {
  auto routed =
      SetRoute(kStaticUplink, "10.8.0.0/16", "10.0.0.254", "", 0);
  ASSERT_TRUE(routed.has_value());
  auto r = SetInterfaceGateway(*routed, "wan0", "198.51.100.9");
  EXPECT_TRUE(r.has_value()) << r.error();
}

TEST(ClearGateway, RemovesOnlyThatLine) {
  auto set = SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.9");
  ASSERT_TRUE(set.has_value());
  auto gone = ClearInterfaceGateway(*set, "wan0");
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_EQ(*gone, std::string(kStaticUplink));
}

TEST(ClearGateway, NothingToRemoveNamesWhoHasOne) {
  auto set = SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.9");
  ASSERT_TRUE(set.has_value());
  auto wrong = ClearInterfaceGateway(*set, "lan0");
  ASSERT_FALSE(wrong.has_value());
  EXPECT_TRUE(Contains(wrong.error(), "'lan0' has no gateway"));
  EXPECT_TRUE(Contains(wrong.error(),
                       "interface 'wan0' has gateway 198.51.100.9"));
  auto none = ClearInterfaceGateway(kStaticUplink, "wan0");
  ASSERT_FALSE(none.has_value());
  EXPECT_TRUE(Contains(none.error(), "no interface has a gateway"));
  auto undeclared = ClearInterfaceGateway(*set, "wan9");
  ASSERT_FALSE(undeclared.has_value());
  EXPECT_TRUE(Contains(undeclared.error(), "not declared"));
}

TEST(GatewayValidation, OwnAddressAndBroadcastAreErrors) {
  std::string doc = kStaticUplink;
  const std::string at = "    address: 198.51.100.10/29\n";
  auto own = doc;
  own.insert(own.find(at) + at.size(), "    gateway: 198.51.100.10\n");
  ASSERT_EQ(Diags(own, "SC011").size(), 1u);
  EXPECT_EQ(Diags(own, "SC011")[0].severity, Severity::kError);
  auto bc = doc;
  bc.insert(bc.find(at) + at.size(), "    gateway: 198.51.100.15\n");
  ASSERT_EQ(Diags(bc, "SC011").size(), 1u);
  EXPECT_EQ(Diags(bc, "SC011")[0].severity, Severity::kError);
}

TEST(GatewayValidation, OnADhcpPortItIsAWarningThatSaysItIsUnused) {
  std::string doc = kStaticUplink;
  const std::string at = "    address: dhcp\n";
  doc.insert(doc.find(at) + at.size(), "    gateway: 10.1.0.1\n");
  auto d = Diags(doc, "SC011");
  ASSERT_EQ(d.size(), 1u);
  EXPECT_EQ(d[0].severity, Severity::kWarning);
  EXPECT_TRUE(Contains(d[0].message, "is not used"));
}

TEST(GatewayValidation, TwoDefaultRoutesOfOneMetricWarn) {
  auto set = SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.9");
  ASSERT_TRUE(set.has_value());
  EXPECT_TRUE(Diags(*set, "SC055").empty());
  // By hand, past the edit's refusal.
  auto both = *set + "routes:\n  - to: 0.0.0.0/0\n    via: 10.0.0.254\n";
  auto d = Diags(both, "SC055");
  ASSERT_EQ(d.size(), 1u);
  EXPECT_EQ(d[0].severity, Severity::kWarning);
  EXPECT_TRUE(Contains(d[0].message, "gateway 198.51.100.9"));
  // A backup route with a metric of its own is a choice somebody made.
  auto backup = *set + "routes:\n  - to: 0.0.0.0/0\n    via: 10.0.0.254\n"
                       "    metric: 200\n";
  EXPECT_TRUE(Diags(backup, "SC055").empty());
}

TEST(GatewayRender, TheUnitCarriesTheGatewayOnItsOwnPort) {
  auto set = SetInterfaceGateway(kStaticUplink, "wan0", "198.51.100.9");
  ASSERT_TRUE(set.has_value());
  int with = 0;
  for (const auto& u : PlanNetworkd(ParseOk(*set), {})) {
    if (!u.path.ends_with(".network")) continue;
    const bool has = Contains(u.content, "Gateway=198.51.100.9\n");
    EXPECT_EQ(has, u.path.ends_with("10-f-wan0.network")) << u.path;
    if (has) ++with;
  }
  EXPECT_EQ(with, 1);
}

}  // namespace
}  // namespace f::sysconfig
