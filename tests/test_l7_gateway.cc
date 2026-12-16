// The Gateway API passthrough routes f-l7 serves (f/l7/gateway.h): the
// document read, refused where it does not read, the names matched,
// the routes tried in order, the backends picked by weight.

#include "f/l7/gateway.h"

#include <gtest/gtest.h>

#include <map>

namespace f::l7 {
namespace {

using Json = nlohmann::json;

auto Doc() -> Json {
  return Json::parse(R"({"v": 1, "listeners": [
    {"port": 29001, "name": "app/gw:443", "routes": [
      {"route": "app/exact", "host": "abc.example.test",
       "backends": [{"weight": 1, "endpoints": [
         {"address": "10.244.1.5", "port": 8443}]}]},
      {"route": "app/wild", "host": "*.example.test",
       "backends": [{"weight": 3, "endpoints": [
         {"address": "10.244.2.7", "port": 8443},
         {"address": "fd00:10:244:2::7", "port": 8443}]},
                    {"weight": 1, "endpoints": []}]},
      {"route": "", "host": "*", "backends": []}]},
    {"port": 29002, "routes": []}]})");
}

TEST(GatewayConfigTest, ReadsTheDocument) {
  auto cfg = ParseGatewayConfig(Doc());
  ASSERT_TRUE(cfg) << cfg.error();
  ASSERT_EQ(cfg->listeners.size(), 2u);
  const auto* l = cfg->Listener(29001);
  ASSERT_NE(l, nullptr);
  EXPECT_EQ(l->name, "app/gw:443");
  ASSERT_EQ(l->routes.size(), 3u);
  EXPECT_EQ(l->routes[0].match, HostMatch::kExact);
  EXPECT_EQ(l->routes[1].match, HostMatch::kSuffix);
  EXPECT_EQ(l->routes[1].host, "example.test");
  EXPECT_EQ(l->routes[2].match, HostMatch::kAny);
  EXPECT_EQ(l->routes[1].backends[0].endpoints[1].family, 6);
  EXPECT_EQ(l->routes[1].backends[0].endpoints[0].family, 4);
  EXPECT_EQ(cfg->Listener(29003), nullptr);
}

TEST(GatewayConfigTest, AnEmptyDocumentServesNothing) {
  auto cfg = ParseGatewayConfig(Json{{"v", 1}});
  ASSERT_TRUE(cfg);
  EXPECT_TRUE(cfg->listeners.empty());
}

TEST(GatewayConfigTest, RefusesWhatItDoesNotUnderstand) {
  auto refused = [](Json doc) { return !ParseGatewayConfig(doc).has_value(); };
  EXPECT_TRUE(refused(Json::array()));
  EXPECT_TRUE(refused(Json{{"v", 2}}));
  EXPECT_TRUE(refused(Json{{"v", 1}, {"extra", 1}}));
  auto d = Doc();
  d["listeners"][1]["port"] = 29001;
  EXPECT_TRUE(refused(d)) << "a port twice";
  d = Doc();
  d["listeners"][0]["port"] = 0;
  EXPECT_TRUE(refused(d));
  d = Doc();
  d["listeners"][0]["port"] = 70000;
  EXPECT_TRUE(refused(d));
  for (const char* bad : {"ABC.example.test", "a..b", "*", "**.x", "*.",
                          "x.*.y", "abc.example.test."}) {
    d = Doc();
    d["listeners"][0]["routes"][0]["host"] = bad;
    // "*" alone is the catch-all, read; the rest are no names.
    EXPECT_EQ(refused(d), std::string(bad) != "*") << bad;
  }
  d = Doc();
  d["listeners"][0]["routes"][0]["backends"][0]["endpoints"][0]["address"] =
      "10.244.1";
  EXPECT_TRUE(refused(d));
  d = Doc();
  d["listeners"][0]["routes"][0]["backends"][0]["endpoints"][0]["port"] = 0;
  EXPECT_TRUE(refused(d));
  d = Doc();
  d["listeners"][0]["routes"][0]["backends"][0]["weight"] = -1;
  EXPECT_TRUE(refused(d));
  d = Doc();
  d["listeners"][0]["routes"][0]["backends"][0]["weight"] = 1000001;
  EXPECT_TRUE(refused(d));
  d = Doc();
  d["listeners"][0]["routes"][0].erase("backends");
  EXPECT_TRUE(refused(d));
  d = Doc();
  for (int i = 0; i < 17; ++i) {
    d["listeners"][0]["routes"][0]["backends"].push_back(
        Json{{"weight", 1}});
  }
  EXPECT_TRUE(refused(d)) << "more backends than a TLSRoute has";
}

TEST(GatewayConfigTest, NamesMatchExactlyOrBySuffixOnALabel) {
  GatewayRoute exact{.match = HostMatch::kExact, .host = "abc.example.test"};
  EXPECT_TRUE(HostMatches(exact, "abc.example.test"));
  EXPECT_FALSE(HostMatches(exact, "x.abc.example.test"));
  EXPECT_FALSE(HostMatches(exact, ""));
  GatewayRoute wild{.match = HostMatch::kSuffix, .host = "example.test"};
  EXPECT_TRUE(HostMatches(wild, "abc.example.test"));
  // The Gateway API's wildcard takes any number of labels.
  EXPECT_TRUE(HostMatches(wild, "a.b.example.test"));
  EXPECT_FALSE(HostMatches(wild, "example.test"));
  EXPECT_FALSE(HostMatches(wild, "badexample.test"));
  EXPECT_FALSE(HostMatches(wild, ".example.test"));
  EXPECT_FALSE(HostMatches(wild, ""));
  GatewayRoute any{.match = HostMatch::kAny};
  EXPECT_TRUE(HostMatches(any, "anything.at.all"));
  EXPECT_TRUE(HostMatches(any, ""));
}

TEST(GatewayConfigTest, TheFirstRouteThatMatchesDecides) {
  auto cfg = ParseGatewayConfig(Doc());
  ASSERT_TRUE(cfg);
  const auto& l = *cfg->Listener(29001);
  EXPECT_EQ(RouteFor(l, "abc.example.test")->route, "app/exact");
  EXPECT_EQ(RouteFor(l, "def.example.test")->route, "app/wild");
  // The reset entry: a name the listener takes and no route does.
  EXPECT_EQ(RouteFor(l, "other.test")->route, "");
  EXPECT_TRUE(RouteFor(l, "other.test")->backends.empty());
  EXPECT_EQ(RouteFor(*cfg->Listener(29002), "abc.example.test"), nullptr);
}

TEST(GatewayConfigTest, BackendsArePickedByWeightAndEndpointsEvenly) {
  auto cfg = ParseGatewayConfig(Doc());
  ASSERT_TRUE(cfg);
  const auto& wild = cfg->Listener(29001)->routes[1];
  // The weights 3 and 1: three draws in four land on the first share,
  // spread over its two endpoints; the fourth on a share with no
  // endpoint, which resets.
  std::map<uint16_t, int> family;
  int none = 0;
  const int n = 4000;
  for (int i = 0; i < n; ++i) {
    uint64_t draw = (static_cast<uint64_t>(i % 4) << 32) |
                    static_cast<uint64_t>(i / 4);
    const auto* ep = PickEndpoint(wild, draw);
    if (ep == nullptr) {
      ++none;
      continue;
    }
    family[ep->family]++;
  }
  EXPECT_EQ(none, n / 4);
  EXPECT_EQ(family[4], 3 * n / 8);
  EXPECT_EQ(family[6], 3 * n / 8);
  GatewayRoute zero{.match = HostMatch::kAny,
                    .backends = {GatewayBackend{.weight = 0,
                                                .endpoints = {{.family = 4,
                                                               .port = 1}}}}};
  EXPECT_EQ(PickEndpoint(zero, 12345), nullptr);
}

TEST(GatewayConfigTest, AListenerReachesOnlyTheEndpointsItsRoutesName) {
  auto cfg = ParseGatewayConfig(Doc());
  ASSERT_TRUE(cfg);
  const auto& ep = cfg->Listener(29001)->routes[0].backends[0].endpoints[0];
  EXPECT_TRUE(ListenerReaches(*cfg, 29001, ep));
  EXPECT_FALSE(ListenerReaches(*cfg, 29002, ep)) << "another listener's";
  GatewayEndpoint other = ep;
  other.port = 8444;
  EXPECT_FALSE(ListenerReaches(*cfg, 29001, other));
  other = ep;
  other.addr[3] = 6;
  EXPECT_FALSE(ListenerReaches(*cfg, 29001, other));
}

TEST(GatewayConfigTest, AShareOfWeightZeroReachesNothing) {
  auto d = Doc();
  d["listeners"][0]["routes"][0]["backends"][0]["weight"] = 0;
  auto cfg = ParseGatewayConfig(d);
  ASSERT_TRUE(cfg);
  const auto& ep = cfg->Listener(29001)->routes[0].backends[0].endpoints[0];
  EXPECT_FALSE(ListenerReaches(*cfg, 29001, ep));
}

}  // namespace
}  // namespace f::l7
