/// @file test_sysconfig_routes.cc
/// @brief Static routes, through every layer that carries them.
///
/// The box had exactly one routing construct before this: a `gateway`
/// per interface, which says "the default route out of this port" and
/// nothing else. Any site with a second network behind a router — most
/// of them — could not be described at all, while `bpf_fib_lookup`
/// consulted a kernel FIB the config plane could not reach.
///
/// Four layers have to agree for a route to exist: parse, validate,
/// edit and the networkd render. Each is tested here, and the render
/// is tested for the thing that is easy to get wrong — that a route
/// lands on the interface that can actually reach its next hop.

#include <gtest/gtest.h>

#include <algorithm>
#include <string>

#include "f/sysconfig/edit.h"
#include "f/sysconfig/networkd.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {
namespace {

constexpr const char* kTwoPorts = R"(hostname: box
zones:
  wan: {}
  lan: {}
interfaces:
  wan0:
    mac: 00:11:22:33:44:01
    address: 192.168.1.10/24
    gateway: 192.168.1.1
    zone: wan
  lan0:
    mac: 00:11:22:33:44:02
    address: 10.0.0.1/24
    zone: lan
)";

auto ParseOk(const std::string& text) -> SystemConfig {
  auto r = ParseSystemConfigString(text);
  EXPECT_TRUE(r.has_value());
  return r ? *r : SystemConfig{};
}

auto CodesOf(const SystemConfig& cfg) -> std::vector<std::string> {
  std::vector<std::string> out;
  for (const auto& d : Validate(cfg).diagnostics) out.push_back(d.code);
  return out;
}

auto Has(const std::vector<std::string>& v, const std::string& c)
    -> bool {
  return std::find(v.begin(), v.end(), c) != v.end();
}

// -- parse ----------------------------------------------------------

TEST(RoutesParseTest, AListOfRoutesIsRead) {
  auto cfg = ParseOk(std::string(kTwoPorts) + R"(routes:
  - to: 10.8.0.0/16
    via: 10.0.0.254
  - to: 172.16.0.0/12
    via: 192.168.1.99
    interface: wan0
    metric: 200
)");
  ASSERT_EQ(cfg.routes.size(), 2u);
  EXPECT_EQ(cfg.routes[0].to, "10.8.0.0/16");
  EXPECT_EQ(cfg.routes[0].via, "10.0.0.254");
  EXPECT_TRUE(cfg.routes[0].interface.empty());
  EXPECT_EQ(cfg.routes[0].metric, 0);
  EXPECT_EQ(cfg.routes[1].interface, "wan0");
  EXPECT_EQ(cfg.routes[1].metric, 200);
}

TEST(RoutesParseTest, ItIsAListSoOnePrefixMayAppearTwice) {
  // A primary and a backup path to the same prefix, separated by
  // metric, is a real configuration. A map keyed by destination
  // could not hold it, which is why routes: is a sequence.
  auto cfg = ParseOk(std::string(kTwoPorts) + R"(routes:
  - to: 10.8.0.0/16
    via: 10.0.0.254
    metric: 10
  - to: 10.8.0.0/16
    via: 10.0.0.253
    metric: 20
)");
  EXPECT_EQ(cfg.routes.size(), 2u);
}

TEST(RoutesParseTest, AnUnknownKeyIsRefused) {
  auto r = ParseSystemConfigString(
      std::string(kTwoPorts) +
      "routes:\n  - to: 10.8.0.0/16\n    gw: 10.0.0.254\n");
  EXPECT_FALSE(r.has_value());
}

// -- validate -------------------------------------------------------

TEST(RoutesValidateTest, ADerivableRouteIsAccepted) {
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 10.8.0.0/16\n"
                     "    via: 10.0.0.254\n");
  EXPECT_TRUE(Validate(cfg).diagnostics.empty());
}

TEST(RoutesValidateTest, AnUnreachableNextHopIsRefused) {
  // The case that would otherwise produce a route the kernel drops
  // on the floor with nothing said.
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 10.8.0.0/16\n"
                     "    via: 8.8.8.8\n");
  EXPECT_TRUE(Has(CodesOf(cfg), "SC054"));
}

TEST(RoutesValidateTest, ABareAddressIsNotAPrefix) {
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 10.8.0.0\n"
                     "    via: 10.0.0.254\n");
  EXPECT_TRUE(Has(CodesOf(cfg), "SC050"));
}

TEST(RoutesValidateTest, AMissingNextHopIsRefused) {
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 10.8.0.0/16\n");
  EXPECT_TRUE(Has(CodesOf(cfg), "SC051"));
}

TEST(RoutesValidateTest, MixingFamiliesIsItsOwnError) {
  // Named separately because the downstream symptom of a v4 prefix
  // with a v6 next hop is confusing and the cause is a typo.
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 10.8.0.0/16\n"
                     "    via: 2001:db8::1\n");
  EXPECT_TRUE(Has(CodesOf(cfg), "SC052"));
}

TEST(RoutesValidateTest, AnUnknownInterfaceIsRefused) {
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 10.8.0.0/16\n"
                     "    via: 10.0.0.254\n    interface: nope0\n");
  EXPECT_TRUE(Has(CodesOf(cfg), "SC053"));
}

TEST(RoutesValidateTest, AnIpv6RouteMustNameItsInterface) {
  // There is no v6 containment check to derive from, so guessing
  // would mean picking a port and hoping.
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 2001:db8::/32\n"
                     "    via: 2001:db8::1\n");
  EXPECT_TRUE(Has(CodesOf(cfg), "SC053"));
}

TEST(RoutesValidateTest, ADhcpPortNeedsAnExplicitInterface) {
  // A DHCP port has no address at config time, so nothing can be
  // shown to contain the gateway. The error says so rather than
  // leaving the operator to discover it at boot.
  auto cfg = ParseOk(R"(hostname: box
zones:
  wan: {}
interfaces:
  wan0:
    mac: 00:11:22:33:44:01
    address: dhcp
    zone: wan
routes:
  - to: 10.8.0.0/16
    via: 192.168.1.254
)");
  EXPECT_TRUE(Has(CodesOf(cfg), "SC054"));
}

// -- edit -----------------------------------------------------------

TEST(RoutesEditTest, SettingTheSamePrefixTwiceReplacesIt) {
  // `set` is idempotent everywhere else on this box. A second silent
  // entry would leave the operator holding a route they did not know
  // they still had.
  auto once = SetRoute(kTwoPorts, "10.8.0.0/16", "10.0.0.254", "", 0);
  ASSERT_TRUE(once.has_value()) << once.error();
  auto twice = SetRoute(*once, "10.8.0.0/16", "10.0.0.253", "", 0);
  ASSERT_TRUE(twice.has_value()) << twice.error();
  auto cfg = ParseOk(*twice);
  ASSERT_EQ(cfg.routes.size(), 1u);
  EXPECT_EQ(cfg.routes[0].via, "10.0.0.253");
}

TEST(RoutesEditTest, TheBlockIsCreatedAndThenRemovedWithTheLastRoute) {
  auto added = SetRoute(kTwoPorts, "10.8.0.0/16", "10.0.0.254", "", 0);
  ASSERT_TRUE(added.has_value());
  EXPECT_NE(added->find("routes:"), std::string::npos);
  auto gone = ClearRoute(*added, "10.8.0.0/16");
  ASSERT_TRUE(gone.has_value()) << gone.error();
  // An empty `routes:` key parses as a list of nothing; better that
  // the key goes with its last entry.
  EXPECT_EQ(gone->find("routes:"), std::string::npos) << *gone;
  EXPECT_TRUE(ParseOk(*gone).routes.empty());
}

TEST(RoutesEditTest, RemovingOneOfTwoLeavesTheOther) {
  auto a = SetRoute(kTwoPorts, "10.8.0.0/16", "10.0.0.254", "", 0);
  ASSERT_TRUE(a.has_value());
  auto b = SetRoute(*a, "172.16.0.0/12", "192.168.1.99", "wan0", 200);
  ASSERT_TRUE(b.has_value());
  auto c = ClearRoute(*b, "10.8.0.0/16");
  ASSERT_TRUE(c.has_value()) << c.error();
  auto cfg = ParseOk(*c);
  ASSERT_EQ(cfg.routes.size(), 1u);
  EXPECT_EQ(cfg.routes[0].to, "172.16.0.0/12");
  EXPECT_EQ(cfg.routes[0].metric, 200);
}

TEST(RoutesEditTest, RemovingAnAbsentRouteSaysSo) {
  auto r = ClearRoute(kTwoPorts, "10.8.0.0/16");
  EXPECT_FALSE(r.has_value());
}

TEST(RoutesEditTest, TheRestOfTheDocumentSurvives) {
  auto r = SetRoute(kTwoPorts, "10.8.0.0/16", "10.0.0.254", "", 0);
  ASSERT_TRUE(r.has_value());
  auto cfg = ParseOk(*r);
  EXPECT_EQ(cfg.hostname, "box");
  EXPECT_EQ(cfg.interfaces.size(), 2u);
  EXPECT_EQ(cfg.zones.size(), 2u);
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

TEST(RoutesRenderTest, ARouteLandsOnThePortThatReachesItsNextHop) {
  // The half that is easy to get wrong: a route rendered onto the
  // wrong interface is accepted by systemd and then does nothing.
  auto cfg = ParseOk(std::string(kTwoPorts) + R"(routes:
  - to: 10.8.0.0/16
    via: 10.0.0.254
  - to: 172.16.0.0/12
    via: 192.168.1.99
    interface: wan0
    metric: 200
)");
  NetworkdOptions opts;
  opts.dir = "/tmp/f-routes-test";
  auto units = PlanNetworkd(cfg, opts);

  const auto lan = UnitFor(units, "10-f-lan0.network");
  const auto wan = UnitFor(units, "10-f-wan0.network");
  EXPECT_NE(lan.find("Destination=10.8.0.0/16"), std::string::npos)
      << lan;
  EXPECT_EQ(lan.find("172.16.0.0/12"), std::string::npos) << lan;
  EXPECT_NE(wan.find("Destination=172.16.0.0/12"), std::string::npos)
      << wan;
  EXPECT_NE(wan.find("Metric=200"), std::string::npos) << wan;
}

TEST(RoutesRenderTest, NoMetricMeansNoMetricKey) {
  // Emitting Metric=0 would look like a choice and would pin every
  // route to one priority.
  auto cfg = ParseOk(std::string(kTwoPorts) +
                     "routes:\n  - to: 10.8.0.0/16\n"
                     "    via: 10.0.0.254\n");
  NetworkdOptions opts;
  opts.dir = "/tmp/f-routes-test";
  const auto lan =
      UnitFor(PlanNetworkd(cfg, opts), "10-f-lan0.network");
  EXPECT_NE(lan.find("[Route]"), std::string::npos);
  EXPECT_EQ(lan.find("Metric="), std::string::npos) << lan;
}

TEST(RoutesRenderTest, APortWithNoRoutesGetsNoRouteSection) {
  auto cfg = ParseOk(kTwoPorts);
  NetworkdOptions opts;
  opts.dir = "/tmp/f-routes-test";
  auto units = PlanNetworkd(cfg, opts);
  EXPECT_EQ(UnitFor(units, "10-f-lan0.network").find("[Route]"),
            std::string::npos);
  // The per-interface gateway is still its own key, untouched.
  EXPECT_NE(UnitFor(units, "10-f-wan0.network")
                .find("Gateway=192.168.1.1"),
            std::string::npos);
}

}  // namespace
}  // namespace f::sysconfig
