/// @file test_l7_term.cc
/// @brief fwd's half of `proxy to` (f/l7_term.h): the policy routes as
/// netlink messages, the broker's answers, the listeners. What needs
/// CAP_NET_ADMIN (an IP_TRANSPARENT socket, the routes for real) is
/// tests/system/test_l7_proxy.py's, as root in a network namespace.

#include "f/l7_term.h"

#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <expected>
#include <optional>
#include <utility>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "f/l7/broker.h"

namespace f {
namespace {

// Netlink offsets and numbers are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

/// The attributes of a netlink request whose body is `body` bytes.
auto Attrs(const NetlinkBytes& m, size_t body)
    -> std::map<uint16_t, uint32_t> {
  std::map<uint16_t, uint32_t> out;
  size_t at = NLMSG_HDRLEN + NLMSG_ALIGN(body);
  while (at + sizeof(rtattr) <= m.size()) {
    rtattr a{};
    std::memcpy(&a, m.data() + at, sizeof(a));
    if (a.rta_len < sizeof(rtattr)) {
      break;
    }
    uint32_t v = 0;
    std::memcpy(&v, m.data() + at + RTA_LENGTH(0),
                std::min<size_t>(4, a.rta_len - RTA_LENGTH(0)));
    out[a.rta_type] = v;
    at += RTA_ALIGN(a.rta_len);
  }
  return out;
}

auto Header(const NetlinkBytes& m) -> nlmsghdr {
  nlmsghdr h{};
  std::memcpy(&h, m.data(), sizeof(h));
  return h;
}

TEST(L7TermRoutes, TheRuleIsAFwmarkLookupOfItsTable) {
  auto m = RuleMessage(AF_INET6, true, 0x40000000, 247, 2470, 9);
  auto h = Header(m);
  EXPECT_EQ(h.nlmsg_len, m.size());
  EXPECT_EQ(h.nlmsg_type, RTM_NEWRULE);
  EXPECT_EQ(h.nlmsg_seq, 9U);
  EXPECT_TRUE(h.nlmsg_flags & NLM_F_ACK);
  EXPECT_TRUE(h.nlmsg_flags & NLM_F_CREATE);
  fib_rule_hdr r{};
  std::memcpy(&r, m.data() + NLMSG_HDRLEN, sizeof(r));
  EXPECT_EQ(r.family, AF_INET6);
  EXPECT_EQ(r.action, FR_ACT_TO_TBL);
  auto a = Attrs(m, sizeof(r));
  EXPECT_EQ(a[FRA_FWMARK], 0x40000000U);
  EXPECT_EQ(a[FRA_FWMASK], 0x40000000U);
  EXPECT_EQ(a[FRA_TABLE], 247U);
  EXPECT_EQ(a[FRA_PRIORITY], 2470U);
  EXPECT_EQ(Header(RuleMessage(AF_INET, false, 1, 2, 3, 4)).nlmsg_type,
            RTM_DELRULE);
}

TEST(L7TermRoutes, TheRouteIsLocalForEveryDestinationOnLo) {
  auto m = LocalRouteMessage(AF_INET, true, 247, 3);
  auto h = Header(m);
  EXPECT_EQ(h.nlmsg_type, RTM_NEWROUTE);
  EXPECT_TRUE(h.nlmsg_flags & NLM_F_REPLACE);
  rtmsg r{};
  std::memcpy(&r, m.data() + NLMSG_HDRLEN, sizeof(r));
  EXPECT_EQ(r.rtm_family, AF_INET);
  EXPECT_EQ(r.rtm_dst_len, 0);
  EXPECT_EQ(r.rtm_type, RTN_LOCAL);
  EXPECT_EQ(r.rtm_scope, RT_SCOPE_HOST);
  auto a = Attrs(m, sizeof(r));
  EXPECT_EQ(a[RTA_TABLE], 247U);
  EXPECT_EQ(a[RTA_OIF], 1U);
}

TEST(L7TermRoutes, EnsureIsIdempotentAndRemoveTakesOutWhatItPut) {
  std::vector<uint16_t> types;
  L7Routes routes([&](const NetlinkBytes& m) {
    types.push_back(Header(m).nlmsg_type);
    // The rule is there already (a daemon before this one): fine.
    return Header(m).nlmsg_type == RTM_NEWRULE ? -EEXIST : 0;
  });
  L7TermSettings s;
  ASSERT_TRUE(routes.Ensure(s));
  EXPECT_TRUE(routes.Installed());
  ASSERT_FALSE(types.empty());
  EXPECT_EQ(types[0], RTM_NEWROUTE);
  EXPECT_EQ(types[1], RTM_NEWRULE);
  types.clear();
  routes.Remove();
  EXPECT_FALSE(routes.Installed());
  // Both families' rule and route, whether or not IPv6 is here.
  EXPECT_EQ(std::ranges::count(types, RTM_DELRULE), 2);
  EXPECT_EQ(std::ranges::count(types, RTM_DELROUTE), 2);
  types.clear();
  routes.Remove();
  EXPECT_TRUE(types.empty());
}

TEST(L7TermRoutes, LeftTheyStayAndAreNotTakenOutLater) {
  std::vector<uint16_t> types;
  L7Routes routes([&](const NetlinkBytes& m) {
    types.push_back(Header(m).nlmsg_type);
    return 0;
  });
  ASSERT_TRUE(routes.Ensure(L7TermSettings{}));
  types.clear();
  // fwd's stop with on_stop: keep: nothing is sent, now or at a later
  // Remove (its destructor's Stop), and the next fwd's Ensure puts
  // them in again over what is there.
  routes.Leave();
  EXPECT_FALSE(routes.Installed());
  EXPECT_TRUE(routes.Proxies().empty());
  routes.Remove();
  EXPECT_TRUE(types.empty());
  L7Routes next([&](const NetlinkBytes& m) {
    types.push_back(Header(m).nlmsg_type);
    return Header(m).nlmsg_type == RTM_NEWRULE ? -EEXIST : 0;
  });
  ASSERT_TRUE(next.Ensure(L7TermSettings{}));
  EXPECT_TRUE(next.Installed());
  EXPECT_EQ(std::ranges::count(types, RTM_DELROUTE), 0);
}

TEST(L7TermRoutes, AnIpv4FailureIsSaid) {
  L7Routes routes([](const NetlinkBytes& m) {
    return Header(m).nlmsg_type == RTM_NEWROUTE ? -EPERM : 0;
  });
  auto r = routes.Ensure(L7TermSettings{});
  ASSERT_FALSE(r);
  EXPECT_NE(r.error().find("local 0.0.0.0/0"), std::string::npos);
  EXPECT_FALSE(routes.Installed());
}

auto Flow() -> l7::Tuple {
  l7::Tuple t;
  t.family = l7::kFamilyIpv4;
  t.saddr = {192, 168, 1, 20};
  t.daddr = {203, 0, 113, 9};
  t.sport = 51000;
  t.dport = 443;
  return t;
}

/// A TERMINATE entry, with the onward source `src` (network order).
auto Entry(uint32_t src = 0, uint32_t zone = 0x1234) -> ConnValue {
  ConnValue v{};
  v.l7_state = static_cast<uint8_t>(l7::State::kTerminate);
  v.l7_base = zone;
  std::memcpy(&v.l7_guard, &src, 2);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
  std::memcpy(&v.l7_released, reinterpret_cast<uint8_t*>(&src) + 2, 2);
  return v;
}

auto Addr(uint8_t a, uint8_t b, uint8_t c, uint8_t d) -> uint32_t {
  std::array<uint8_t, 4> bytes{a, b, c, d};
  uint32_t out = 0;
  std::memcpy(&out, bytes.data(), 4);
  return out;
}

/// The broker's kernel side as fakes: what was bound and connected.
struct FakeKernel {
  BrokerOps Ops() {
    BrokerOps ops;
    ops.transparent = [this](const l7::Tuple& at, uint32_t mark)
        -> std::expected<int, int> {
      bound.push_back(at);
      marks.push_back(mark);
      return ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    };
    ops.connect = [this](int, const l7::Tuple& to) {
      connected.push_back(to);
      int err = connect_errors.empty() ? 0 : connect_errors.front();
      if (!connect_errors.empty()) {
        connect_errors.erase(connect_errors.begin());
      }
      return err;
    };
    ops.local_port = [this](int) {
      return static_cast<uint16_t>(next_port++);
    };
    ops.destroy = [this](const l7::Tuple&) {
      ++destroyed;
      return 0;
    };
    ops.proxy = [this](const l7::ProxyAddr& up) -> std::expected<int, int> {
      proxied.push_back(up);
      return ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    };
    ops.from_node = [this](const l7::Tuple& flow) -> std::expected<int, int> {
      if (from_node_error != 0) {
        return std::unexpected(from_node_error);
      }
      from_node.push_back(flow);
      return ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    };
    return ops;
  }
  std::vector<l7::Tuple> bound;
  std::vector<uint32_t> marks;
  std::vector<l7::Tuple> connected;
  std::vector<int> connect_errors;
  std::vector<l7::ProxyAddr> proxied;
  std::vector<l7::Tuple> from_node;
  int from_node_error = 0;
  int next_port = 33000;
  int destroyed = 0;
};

auto State(std::optional<ConnValue> entry) -> BrokerState {
  BrokerState st;
  st.terminated = [entry](const l7::Tuple&) { return entry; };
  return st;
}

TEST(L7TermBroker, OnlyATerminatedFlowGetsALeg) {
  FakeKernel k;
  auto ops = k.Ops();
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 4, .flow = Flow()};
  int fd = -1;
  auto no = AnswerBroker(req, State(std::nullopt), ops, 0x10000000, &fd);
  EXPECT_EQ(no.error, EPERM);
  EXPECT_EQ(fd, -1);
  EXPECT_TRUE(k.bound.empty());
  // A proxy leg for a flow that is not terminated: refused too.
  req.op = l7::BrokerOp::kProxy;
  auto np = AnswerBroker(req, State(std::nullopt), ops, 0, &fd);
  EXPECT_EQ(np.error, EPERM);
  EXPECT_TRUE(k.proxied.empty());
}

TEST(L7TermBroker, TheOnwardLegIsConnectedByFwdToTheFlowsOwnDestination) {
  FakeKernel k;
  auto ops = k.Ops();
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 4, .flow = Flow()};
  int fd = -1;
  auto yes = AnswerBroker(req, State(Entry()), ops, 0x10000000, &fd);
  EXPECT_EQ(yes.error, 0);
  EXPECT_EQ(yes.id, 4U);
  EXPECT_EQ(yes.flags, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  // From the client's own address and port, transparently, marked.
  ASSERT_EQ(k.bound.size(), 1U);
  EXPECT_EQ(k.bound[0].saddr, Flow().saddr);
  EXPECT_EQ(k.bound[0].sport, 51000);
  EXPECT_EQ(k.marks[0], 0x10000000U);
  // To the destination the entry is keyed by: f-l7 names none.
  ASSERT_EQ(k.connected.size(), 1U);
  EXPECT_EQ(k.connected[0].daddr, Flow().daddr);
  EXPECT_EQ(k.connected[0].dport, 443);
}

TEST(L7TermBroker, AnEndpointsZonesConnectionGoesOnFromTheNode) {
  FakeKernel k;
  auto ops = k.Ops();
  auto entry = Entry();
  entry.l7_base = 0x8EC19E4D;
  auto st = State(entry);
  st.from_node = [](uint32_t zone) { return zone == 0x8EC19E4D; };
  st.onward_allowed = [](const l7::Tuple&) { return true; };
  st.onward_route = [](const l7::Tuple&) { return true; };
  st.upstream = [](const l7::ProxyAddr&) { return true; };
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 6, .flow = Flow()};
  int fd = -1;
  auto yes = AnswerBroker(req, st, ops, 0x1000, &fd);
  EXPECT_EQ(yes.error, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  // To the flow's own destination, from the node: nothing is bound to
  // the pod's address, nothing is marked, nothing is claimed.
  ASSERT_EQ(k.from_node.size(), 1U);
  EXPECT_EQ(k.from_node[0].daddr, Flow().daddr);
  EXPECT_EQ(k.from_node[0].dport, 443);
  EXPECT_TRUE(k.bound.empty());
  EXPECT_TRUE(k.marks.empty());
  EXPECT_TRUE(k.connected.empty());
  // A connect that fails at once is the reply's errno.
  k.from_node_error = ENETUNREACH;
  auto no = AnswerBroker(req, st, ops, 0x1000, &fd);
  EXPECT_EQ(no.error, ENETUNREACH);
  EXPECT_EQ(fd, -1);
  // Another zone's flow is the gateway's: from the client's address.
  st.from_node = [](uint32_t) { return false; };
  auto gw = AnswerBroker(req, st, ops, 0x1000, &fd);
  EXPECT_EQ(gw.error, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  EXPECT_EQ(k.bound.size(), 1U);
  // Its leg to the proxy stands.
  st.from_node = [](uint32_t zone) { return zone == 0x8EC19E4D; };
  req.op = l7::BrokerOp::kProxy;
  auto up = AnswerBroker(req, st, ops, 0x1000, &fd);
  EXPECT_EQ(up.error, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  EXPECT_EQ(k.proxied.size(), 1U);
}

TEST(L7TermBroker, ALegFromTheNodeGoesOnlyWhereTheNodeWouldMasquerade) {
  // Defence in depth beside the agent's exclusions: fwd itself refuses
  // an onward leg from the node to a destination its masquerade would
  // not have given the node's address (a pod, a node, the cluster's
  // ranges, a link-local service), and counts it.
  FakeKernel k;
  auto ops = k.Ops();
  auto entry = Entry();
  entry.l7_base = 7;
  auto st = State(entry);
  st.from_node = [](uint32_t zone) { return zone == 7; };
  l7::Tuple asked;
  st.onward_allowed = [&asked](const l7::Tuple& flow) {
    asked = flow;
    return false;
  };
  int refused = 0;
  st.refused_onward = [&refused] { ++refused; };
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 9, .flow = Flow()};
  int fd = -1;
  auto no = AnswerBroker(req, st, ops, 0x1000, &fd);
  EXPECT_EQ(no.error, EPERM);
  EXPECT_EQ(fd, -1);
  EXPECT_EQ(refused, 1);
  EXPECT_EQ(asked.daddr, Flow().daddr);
  EXPECT_TRUE(k.from_node.empty());
  EXPECT_TRUE(k.bound.empty());
  // No check given: refused all the same.
  st.onward_allowed = nullptr;
  EXPECT_EQ(AnswerBroker(req, st, ops, 0x1000, &fd).error, EPERM);
  EXPECT_EQ(refused, 2);
  EXPECT_TRUE(k.from_node.empty());
}

TEST(L7TermBroker, ALegFromTheNodeLeavesOnlyByTheMasqueradingZone) {
  // A destination the ranges let by whose route goes elsewhere than the
  // uplink (another node's address the API does not list, through the
  // tunnel or WireGuard; a pod's veth): refused with its own errno,
  // counted with the range's refusals and apart, and asked only after
  // the range allowed it.
  FakeKernel k;
  auto ops = k.Ops();
  auto entry = Entry();
  entry.l7_base = 7;
  auto st = State(entry);
  st.from_node = [](uint32_t zone) { return zone == 7; };
  bool range = true;
  st.onward_allowed = [&range](const l7::Tuple&) { return range; };
  int routes_asked = 0;
  st.onward_route = [&routes_asked](const l7::Tuple&) {
    ++routes_asked;
    return false;
  };
  int refused = 0;
  int by_route = 0;
  st.refused_onward = [&refused] { ++refused; };
  st.refused_onward_route = [&by_route] { ++by_route; };
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 9, .flow = Flow()};
  int fd = -1;
  auto no = AnswerBroker(req, st, ops, 0x1000, &fd);
  EXPECT_EQ(no.error, l7::kOnwardRouteRefused);
  EXPECT_EQ(no.error, EXDEV);
  EXPECT_EQ(fd, -1);
  EXPECT_EQ(refused, 1);
  EXPECT_EQ(by_route, 1);
  EXPECT_TRUE(k.from_node.empty());
  // No check given: refused all the same.
  st.onward_route = nullptr;
  EXPECT_EQ(AnswerBroker(req, st, ops, 0x1000, &fd).error, EXDEV);
  EXPECT_EQ(refused, 2);
  EXPECT_EQ(by_route, 2);
  // The range first: a destination it refuses is not routed at all.
  st.onward_route = [&routes_asked](const l7::Tuple&) {
    ++routes_asked;
    return true;
  };
  range = false;
  EXPECT_EQ(AnswerBroker(req, st, ops, 0x1000, &fd).error, EPERM);
  EXPECT_EQ(routes_asked, 1);
  EXPECT_EQ(by_route, 2);
  // Both allow: the leg is made.
  range = true;
  auto yes = AnswerBroker(req, st, ops, 0x1000, &fd);
  EXPECT_EQ(yes.error, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  EXPECT_EQ(k.from_node.size(), 1U);
}

TEST(L7TermOnward, ARouteOutOfTheMasqueradingZoneOnly) {
  // The uplink is ifindex 2 (both families), a pod's veth 9, the
  // tunnel 5, WireGuard 6.
  OnwardPorts ports{.v4 = {2}, .v6 = {2}};
  std::optional<OnwardRoute> route;
  l7::Tuple asked;
  RouteLookup lk = [&](const l7::Tuple& flow) {
    asked = flow;
    return route;
  };
  route = OnwardRoute{.type = RTN_UNICAST, .oif = 2};
  EXPECT_TRUE(OnwardRouteAllowed(Flow(), ports, lk));
  EXPECT_EQ(asked.daddr, Flow().daddr);
  for (int oif : {9, 5, 6, 0}) {
    route = OnwardRoute{.type = RTN_UNICAST, .oif = oif};
    EXPECT_FALSE(OnwardRouteAllowed(Flow(), ports, lk)) << oif;
  }
  // Out of the uplink, but not a unicast route: the node's own address,
  // a blackhole, an unreachable or prohibited destination.
  for (uint8_t type : {RTN_LOCAL, RTN_BLACKHOLE, RTN_UNREACHABLE,
                       RTN_PROHIBIT, RTN_BROADCAST}) {
    route = OnwardRoute{.type = type, .oif = 2};
    EXPECT_FALSE(OnwardRouteAllowed(Flow(), ports, lk)) << int{type};
  }
  // No route at all.
  route = std::nullopt;
  EXPECT_FALSE(OnwardRouteAllowed(Flow(), ports, lk));
  // A family no zone masquerades, no ports, no lookup.
  route = OnwardRoute{.type = RTN_UNICAST, .oif = 2};
  auto v6 = Flow();
  v6.family = l7::kFamilyIpv6;
  EXPECT_TRUE(OnwardRouteAllowed(v6, ports, lk));
  EXPECT_FALSE(OnwardRouteAllowed(v6, OnwardPorts{.v4 = {2}}, lk));
  EXPECT_FALSE(OnwardRouteAllowed(Flow(), OnwardPorts{}, lk));
  EXPECT_FALSE(OnwardRouteAllowed(Flow(), ports, nullptr));
}

TEST(L7TermOnward, ThePortsAreTheMasqueradingZonesEndpoints) {
  auto m = nlohmann::json::parse(R"({"terminate": {"onward": {
      "masquerade": ["cluster"], "masquerade6": ["cluster6"],
      "zones": ["uplink"], "zones6": ["uplink"]}}})");
  std::vector<std::pair<std::string, int>> eps = {
      {"pods", 9}, {"pods", 10}, {"uplink", 2}, {"tunnel", 5}, {"wg", 6}};
  EXPECT_EQ(OnwardPortsOf(m, eps), (OnwardPorts{.v4 = {2}, .v6 = {2}}));
  // IPv4 alone masqueraded.
  m["terminate"]["onward"]["zones6"] = nlohmann::json::array();
  EXPECT_EQ(OnwardPortsOf(m, eps), (OnwardPorts{.v4 = {2}}));
  // The uplink not attached (yet): no port, every leg refused.
  EXPECT_EQ(OnwardPortsOf(m, {{"pods", 9}}), OnwardPorts{});
  // A bundle that names no zones (compiled before they were named).
  auto old = nlohmann::json::parse(
      R"({"terminate": {"onward": {"masquerade": ["cluster"]}}})");
  EXPECT_EQ(OnwardPortsOf(old, eps), OnwardPorts{});
  EXPECT_EQ(OnwardPortsOf(nlohmann::json::object(), eps), OnwardPorts{});
}

TEST(L7TermOnward, TheKernelsRouteIsAskedAndReadAsIpRouteGetDoes) {
  auto req = RouteRequest(Flow(), 7);
  nlmsghdr h{};
  std::memcpy(&h, req.data(), sizeof(h));
  EXPECT_EQ(h.nlmsg_type, RTM_GETROUTE);
  EXPECT_EQ(h.nlmsg_len, req.size());
  rtmsg rt{};
  std::memcpy(&rt, req.data() + NLMSG_HDRLEN, sizeof(rt));
  EXPECT_EQ(rt.rtm_family, AF_INET);
  EXPECT_EQ(rt.rtm_dst_len, 32);
  rtattr a{};
  size_t at = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(rtmsg));
  std::memcpy(&a, req.data() + at, sizeof(a));
  EXPECT_EQ(a.rta_type, RTA_DST);
  EXPECT_EQ(a.rta_len, RTA_LENGTH(4));
  EXPECT_EQ(std::memcmp(req.data() + at + RTA_LENGTH(0), Flow().daddr.data(),
                        4),
            0);
  // The answer: a unicast route out of ifindex 4, its attributes in any
  // order.
  std::vector<uint8_t> ans(NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(rtmsg)));
  rtmsg out{};
  out.rtm_family = AF_INET;
  out.rtm_type = RTN_UNICAST;
  std::memcpy(ans.data() + NLMSG_HDRLEN, &out, sizeof(out));
  auto attr = [&ans](uint16_t type, uint32_t v) {
    rtattr r{};
    r.rta_type = type;
    r.rta_len = RTA_LENGTH(sizeof(v));
    size_t at = ans.size();
    ans.resize(at + RTA_ALIGN(r.rta_len));
    std::memcpy(ans.data() + at, &r, sizeof(r));
    std::memcpy(ans.data() + at + RTA_LENGTH(0), &v, sizeof(v));
  };
  attr(RTA_TABLE, 254);
  attr(RTA_OIF, 4);
  nlmsghdr ah{};
  ah.nlmsg_type = RTM_NEWROUTE;
  ah.nlmsg_len = static_cast<uint32_t>(ans.size());
  std::memcpy(ans.data(), &ah, sizeof(ah));
  auto got = ParseRouteAnswer(ans);
  ASSERT_TRUE(got.has_value());
  EXPECT_EQ(got->type, RTN_UNICAST);
  EXPECT_EQ(got->oif, 4);
  // An error, or a message cut short: no route.
  ah.nlmsg_type = NLMSG_ERROR;
  std::memcpy(ans.data(), &ah, sizeof(ah));
  EXPECT_FALSE(ParseRouteAnswer(ans).has_value());
  EXPECT_FALSE(ParseRouteAnswer(std::span(ans).first(8)).has_value());
  // IPv6 asks with the whole address.
  auto v6 = Flow();
  v6.family = l7::kFamilyIpv6;
  auto req6 = RouteRequest(v6, 8);
  std::memcpy(&rt, req6.data() + NLMSG_HDRLEN, sizeof(rt));
  EXPECT_EQ(rt.rtm_family, AF_INET6);
  EXPECT_EQ(rt.rtm_dst_len, 128);
}

auto To(std::array<uint8_t, 16> daddr, uint8_t family) -> l7::Tuple {
  l7::Tuple t = Flow();
  t.family = family;
  t.daddr = daddr;
  return t;
}

TEST(L7TermOnward, NeverFromTheNodeToTheNodesOwnServices) {
  using A = std::array<uint8_t, 16>;
  for (A a : {A{169, 254, 169, 254}, A{127, 0, 0, 1}, A{0, 0, 0, 0},
              A{224, 0, 0, 251}, A{255, 255, 255, 255}, A{239, 1, 2, 3}}) {
    EXPECT_TRUE(OnwardNeverFromNode(To(a, l7::kFamilyIpv4)))
        << static_cast<int>(a[0]);
  }
  for (A a : {A{203, 0, 113, 9}, A{10, 244, 1, 2}, A{8, 8, 8, 8},
              A{169, 253, 0, 1}}) {
    EXPECT_FALSE(OnwardNeverFromNode(To(a, l7::kFamilyIpv4)))
        << static_cast<int>(a[0]);
  }
  A loop6{};
  loop6[15] = 1;
  A mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1};
  for (A a : {A{}, loop6, mapped, A{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                    0, 0, 0, 0, 1},
              A{0xFE, 0xBF, 0xFF}, A{0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                     0, 0, 0, 0, 1}}) {
    EXPECT_TRUE(OnwardNeverFromNode(To(a, l7::kFamilyIpv6)));
  }
  for (A a : {A{0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9},
              A{0xFC, 0x00, 0xF8, 0x53}, A{0xFE, 0xC0}}) {
    EXPECT_FALSE(OnwardNeverFromNode(To(a, l7::kFamilyIpv6)));
  }
}

TEST(L7TermOnward, OnlyAMasqueradedDestinationOutsideTheClustersRanges) {
  // Fake maps: fd 11 the cluster's IPv4 ranges (10.244.0.0/16 and the
  // node 172.18.0.2), fd 12 IPv6's, fd 21 the box's own address.
  OnwardLookups lk;
  lk.in_trie = [](int fd, int family, const std::array<uint8_t, 16>& a) {
    if (fd == 11 && family == l7::kFamilyIpv4) {
      return (a[0] == 10 && a[1] == 244) ||
             (a[0] == 172 && a[1] == 18 && a[2] == 0 && a[3] == 2);
    }
    return fd == 12 && a[0] == 0xFD;
  };
  lk.in_local = [](int fd, int, const std::array<uint8_t, 16>& a) {
    return fd == 21 && a[0] == 172 && a[3] == 3;
  };
  OnwardRanges r;
  r.masq4 = true;
  r.keep4 = {11};
  r.local4 = 21;
  using A = std::array<uint8_t, 16>;
  auto v4 = [](A a) { return To(a, l7::kFamilyIpv4); };
  EXPECT_TRUE(OnwardAllowed(v4({203, 0, 113, 9}), r, lk));
  // A pod, a node, the box itself, the metadata service.
  EXPECT_FALSE(OnwardAllowed(v4({10, 244, 1, 7}), r, lk));
  EXPECT_FALSE(OnwardAllowed(v4({172, 18, 0, 2}), r, lk));
  EXPECT_FALSE(OnwardAllowed(v4({172, 18, 0, 3}), r, lk));
  EXPECT_FALSE(OnwardAllowed(v4({169, 254, 169, 254}), r, lk));
  // IPv6 is masqueraded nowhere here: refused, whatever the address.
  A v6addr{0x20, 0x01, 0x0D, 0xB8};
  EXPECT_FALSE(OnwardAllowed(To(v6addr, l7::kFamilyIpv6), r, lk));
  r.masq6 = true;
  r.keep6 = {12};
  EXPECT_TRUE(OnwardAllowed(To(v6addr, l7::kFamilyIpv6), r, lk));
  EXPECT_FALSE(OnwardAllowed(To(A{0xFD, 0}, l7::kFamilyIpv6), r, lk));
  // A masquerade table fwd has no map for refuses its family.
  r.keep4 = {11, -1};
  EXPECT_FALSE(OnwardAllowed(v4({203, 0, 113, 9}), r, lk));
  // No masquerade at all: nothing.
  EXPECT_FALSE(OnwardAllowed(v4({203, 0, 113, 9}), OnwardRanges{}, lk));
}

TEST(L7TermOnward, TheRangesAreTheBundlesOwnMasqueradeTables) {
  auto m = nlohmann::json::parse(R"({"terminate": {"onward": {
      "masquerade": ["cluster"], "masquerade6": []}}})");
  auto r = OnwardRangesOf(
      m, [](const std::string& t) { return t == "cluster" ? 5 : -1; }, 8,
      9);
  EXPECT_TRUE(r.masq4);
  EXPECT_FALSE(r.masq6);
  EXPECT_EQ(r.keep4, std::vector<int>{5});
  EXPECT_TRUE(r.keep6.empty());
  EXPECT_EQ(r.local4, 8);
  EXPECT_EQ(r.local6, 9);
  // A table the bundle does not hold: -1, which refuses.
  auto missing = OnwardRangesOf(
      m, [](const std::string&) { return -1; }, -1, -1);
  EXPECT_EQ(missing.keep4, std::vector<int>{-1});
  // A manifest without the section: nothing masqueraded.
  auto none = OnwardRangesOf(nlohmann::json::object(), nullptr, -1, -1);
  EXPECT_FALSE(none.masq4 || none.masq6);
}

TEST(L7TermBroker, TheZonesWhoseLegsLeaveFromTheNodeAreTheParksAtTc) {
  auto m = nlohmann::json::parse(R"({"zones": {
      "lan": {"zone_id": 1, "fail": "closed"},
      "pods": {"zone_id": 2399247949, "fail": "closed",
               "hook": "tc_ingress"}}})");
  EXPECT_EQ(FromNodeZones(m), (std::vector<uint32_t>{2399247949U}));
  EXPECT_TRUE(FromNodeZones(nlohmann::json()).empty());
  EXPECT_TRUE(FromNodeZones(nlohmann::json::parse(R"({"zones": 3})"))
                  .empty());
}

TEST(L7TermBroker, ATimeWaitInTheWayIsDestroyedAndTriedOnceMore) {
  FakeKernel k;
  k.connect_errors = {EADDRNOTAVAIL};
  auto ops = k.Ops();
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 5, .flow = Flow()};
  int fd = -1;
  auto r = AnswerBroker(req, State(Entry()), ops, 0, &fd);
  EXPECT_EQ(r.error, 0);
  EXPECT_EQ(r.flags, l7::kBrokerTwDestroyed);
  EXPECT_EQ(k.destroyed, 1);
  EXPECT_EQ(k.connected.size(), 2U);
  ::close(fd);
  // A second EADDRNOTAVAIL is the end of it.
  k.connect_errors = {EADDRNOTAVAIL, EADDRNOTAVAIL};
  auto again = AnswerBroker(req, State(Entry()), ops, 0, &fd);
  EXPECT_EQ(again.error, EADDRNOTAVAIL);
  EXPECT_EQ(fd, -1);
}

TEST(L7TermBroker, ARewrittenSourceIsTheLegsWithAClaimOfItsOwn) {
  // The zone masquerades: the entry notes its address, and the onward
  // leg leaves from it, on a port the kernel picks and the claim takes
  // (a TERMINATE entry and a held NAT reply key), skipping a taken one.
  FakeKernel k;
  auto ops = k.Ops();
  auto st = State(Entry(Addr(203, 0, 113, 1), 0x77));
  std::vector<std::pair<l7::Tuple, uint32_t>> claims;
  std::vector<l7::Tuple> unclaims;
  st.claim = [&claims](const l7::Tuple& leg, uint32_t zone) {
    claims.emplace_back(leg, zone);
    // The first port is a translated flow's already.
    return claims.size() > 1;
  };
  st.unclaim = [&unclaims](const l7::Tuple& leg) { unclaims.push_back(leg); };
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 6, .flow = Flow()};
  int fd = -1;
  auto r = AnswerBroker(req, st, ops, 0x10000000, &fd);
  EXPECT_EQ(r.error, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  ASSERT_EQ(k.bound.size(), 2U);
  std::array<uint8_t, 4> wan{203, 0, 113, 1};
  for (const auto& b : k.bound) {
    EXPECT_TRUE(std::equal(wan.begin(), wan.end(), b.saddr.begin()));
    EXPECT_EQ(b.sport, 0);
  }
  ASSERT_EQ(claims.size(), 2U);
  EXPECT_EQ(claims[0].first.sport, 33000);
  EXPECT_EQ(claims[1].first.sport, 33001);
  EXPECT_EQ(claims[1].second, 0x77U);
  EXPECT_EQ(claims[1].first.daddr, Flow().daddr);
  EXPECT_EQ(claims[1].first.dport, 443);
  ASSERT_EQ(k.connected.size(), 1U);
  EXPECT_EQ(k.connected[0].daddr, Flow().daddr);
  EXPECT_TRUE(unclaims.empty());
  // A connect that fails at once gives the claim back.
  k.connect_errors = {ENETUNREACH};
  auto bad = AnswerBroker(req, st, ops, 0, &fd);
  EXPECT_EQ(bad.error, ENETUNREACH);
  EXPECT_EQ(unclaims.size(), 1U);
  // No claim at all: refused rather than sent untranslated.
  st.claim = nullptr;
  auto none = AnswerBroker(req, st, ops, 0, &fd);
  EXPECT_EQ(none.error, EPERM);
}

TEST(L7TermBroker, TheClientsOwnAddressAsTheSourceIsNoRewrite) {
  FakeKernel k;
  auto ops = k.Ops();
  l7::BrokerRequest req{.op = l7::BrokerOp::kOnward, .id = 7, .flow = Flow()};
  int fd = -1;
  auto r = AnswerBroker(req, State(Entry(Addr(192, 168, 1, 20))), ops, 0,
                        &fd);
  EXPECT_EQ(r.error, 0);
  ::close(fd);
  ASSERT_EQ(k.bound.size(), 1U);
  EXPECT_EQ(k.bound[0].sport, 51000);
}

TEST(L7TermBroker, OnlyADeclaredUpstreamIsConnectedTo) {
  FakeKernel k;
  auto ops = k.Ops();
  l7::ProxyAddr squid{.family = l7::kFamilyIpv4, .addr = {10, 0, 2, 5},
                      .port = 3128};
  auto st = State(Entry());
  st.upstream = [squid](const l7::ProxyAddr& up) { return up == squid; };
  l7::BrokerRequest req{.op = l7::BrokerOp::kProxy, .id = 8, .flow = Flow(),
                        .upstream = squid};
  int fd = -1;
  auto r = AnswerBroker(req, st, ops, 0, &fd);
  EXPECT_EQ(r.error, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  ASSERT_EQ(k.proxied.size(), 1U);
  EXPECT_EQ(k.proxied[0], squid);
  req.upstream.port = 22;
  auto other = AnswerBroker(req, st, ops, 0, &fd);
  EXPECT_EQ(other.error, EPERM);
  EXPECT_EQ(fd, -1);
  EXPECT_EQ(k.proxied.size(), 1U);
}

TEST(L7TermBroker, UpstreamsAreReadFromTheRuleset) {
  auto rs = nlohmann::json::parse(R"({"upstreams": {
      "squid": {"address": "10.0.2.5", "family": 4, "port": 3128,
                "mode": "proxy_v2"},
      "envoy": {"address": "2001:db8:2::5", "family": 6, "port": 10000,
                "mode": "proxy_v2"},
      "bad": {"address": "nowhere", "family": 4, "port": 1,
              "mode": "proxy_v2"}}})");
  auto ups = UpstreamsOf(rs);
  ASSERT_EQ(ups.size(), 2U);
  EXPECT_EQ(UpstreamsOf(nlohmann::json::object()).size(), 0U);
  bool v4 = false;
  bool v6 = false;
  for (const auto& u : ups) {
    v4 |= u.family == l7::kFamilyIpv4 && u.port == 3128 && u.addr[3] == 5;
    v6 |= u.family == l7::kFamilyIpv6 && u.port == 10000 && u.addr[0] == 0x20;
  }
  EXPECT_TRUE(v4);
  EXPECT_TRUE(v6);
}

TEST(L7TermBroker, TransparentUpstreamsAreReadFromTheRuleset) {
  auto rs = nlohmann::json::parse(R"({"upstreams": {
      "squid": {"address": "10.0.2.5", "family": 4, "port": 3128,
                "mode": "proxy_v2"},
      "tp": {"address": "10.0.2.5", "family": 4, "port": 3129,
             "mode": "transparent"},
      "tp6": {"address": "fd00:c::5", "family": 6, "port": 3129,
              "mode": "transparent"},
      "bad": {"address": "nowhere", "family": 4, "port": 1,
              "mode": "transparent"}}})");
  EXPECT_EQ(UpstreamsOf(rs).size(), 3U);
  auto tp = TransparentUpstreamsOf(rs);
  ASSERT_EQ(tp.size(), 2U);
  for (const auto& u : tp) {
    EXPECT_EQ(u.port, 3129);
  }
  EXPECT_TRUE(TransparentUpstreamsOf(nlohmann::json::object()).empty());
}

/// A transparent upstream's broker state: everything allowed, the
/// claims recorded.
struct TransparentState {
  l7::ProxyAddr up{.family = l7::kFamilyIpv4, .addr = {10, 0, 2, 5},
                   .port = 3129};
  LegClaim claim_result = LegClaim::kMade;
  bool route = true;
  std::vector<std::pair<l7::Tuple, uint32_t>> claims;
  std::vector<l7::Tuple> unclaims;
  int refused = 0;

  auto Get() -> BrokerState {
    auto st = State(Entry(0, 0x55));
    st.upstream = [this](const l7::ProxyAddr& a) { return a == up; };
    st.transparent = [this](const l7::ProxyAddr& a) { return a == up; };
    st.proxy_route = [this](const l7::Tuple&, const l7::ProxyAddr&) {
      return route;
    };
    st.claim_leg = [this](const l7::Tuple& leg, uint32_t zone) {
      claims.emplace_back(leg, zone);
      return claim_result;
    };
    st.unclaim_leg = [this](const l7::Tuple& leg) {
      unclaims.push_back(leg);
    };
    st.refused_proxy = [this] { ++refused; };
    return st;
  }
};

TEST(L7TermBroker, ATransparentLegLeavesFromTheClientWithItsOwnClaim) {
  FakeKernel k;
  auto ops = k.Ops();
  TransparentState t;
  l7::BrokerRequest req{.op = l7::BrokerOp::kProxy, .id = 9, .flow = Flow(),
                        .upstream = t.up};
  int fd = -1;
  auto r = AnswerBroker(req, t.Get(), ops, 0x10000000, &fd);
  EXPECT_EQ(r.error, 0);
  ASSERT_GE(fd, 0);
  ::close(fd);
  // Not the box's own leg: no proxy socket.
  EXPECT_TRUE(k.proxied.empty());
  // From the client's own address and port, transparently, marked.
  ASSERT_EQ(k.bound.size(), 1U);
  EXPECT_EQ(k.bound[0].saddr, Flow().saddr);
  EXPECT_EQ(k.bound[0].sport, 51000);
  EXPECT_EQ(k.marks[0], 0x10000000U);
  // To the proxy, not the destination the client asked for.
  ASSERT_EQ(k.connected.size(), 1U);
  EXPECT_EQ(k.connected[0].daddr, t.up.addr);
  EXPECT_EQ(k.connected[0].dport, 3129);
  // The leg's own tuple is claimed TERMINATE, in the flow's zone.
  ASSERT_EQ(t.claims.size(), 1U);
  EXPECT_EQ(t.claims[0].first.saddr, Flow().saddr);
  EXPECT_EQ(t.claims[0].first.sport, 51000);
  EXPECT_EQ(t.claims[0].first.daddr, t.up.addr);
  EXPECT_EQ(t.claims[0].first.dport, 3129);
  EXPECT_EQ(t.claims[0].second, 0x55U);
  EXPECT_TRUE(t.unclaims.empty());
  EXPECT_EQ(t.refused, 0);
}

TEST(L7TermBroker, ATransparentLegIsRefusedWhereItsRepliesCannotComeBack) {
  FakeKernel k;
  auto ops = k.Ops();
  TransparentState t;
  l7::BrokerRequest req{.op = l7::BrokerOp::kProxy, .id = 10,
                        .flow = Flow(), .upstream = t.up};
  int fd = -1;
  // The route: the proxy on the client's segment, or behind no
  // companion.
  t.route = false;
  auto r = AnswerBroker(req, t.Get(), ops, 0, &fd);
  EXPECT_EQ(r.error, l7::kProxyRouteRefused);
  EXPECT_EQ(fd, -1);
  // The other family: an IPv6 client to an IPv4 proxy.
  t.route = true;
  auto v6 = Flow();
  v6.family = l7::kFamilyIpv6;
  req.flow = v6;
  auto fam = AnswerBroker(req, t.Get(), ops, 0, &fd);
  EXPECT_EQ(fam.error, l7::kProxyFamilyRefused);
  // The leg's tuple another flow's.
  req.flow = Flow();
  t.claim_result = LegClaim::kTaken;
  auto taken = AnswerBroker(req, t.Get(), ops, 0, &fd);
  EXPECT_EQ(taken.error, l7::kProxyTupleTaken);
  EXPECT_EQ(t.refused, 3);
  EXPECT_TRUE(k.bound.empty());
  // An endpoints zone's connection: never transparent.
  t.claim_result = LegClaim::kMade;
  auto st = t.Get();
  st.from_node = [](uint32_t zone) { return zone == 0x55; };
  auto pod = AnswerBroker(req, st, ops, 0, &fd);
  EXPECT_EQ(pod.error, l7::kProxyRouteRefused);
  EXPECT_TRUE(k.bound.empty());
}

TEST(L7TermBroker, ATransparentLegGivesBackOnlyAClaimItMade) {
  FakeKernel k;
  auto ops = k.Ops();
  TransparentState t;
  l7::BrokerRequest req{.op = l7::BrokerOp::kProxy, .id = 11,
                        .flow = Flow(), .upstream = t.up};
  int fd = -1;
  k.connect_errors = {ECONNREFUSED};
  auto r = AnswerBroker(req, t.Get(), ops, 0, &fd);
  EXPECT_EQ(r.error, ECONNREFUSED);
  ASSERT_EQ(t.unclaims.size(), 1U);
  EXPECT_EQ(t.unclaims[0].dport, 3129);
  // An earlier leg's entry on the tuple stays: a live leg keeps it, and
  // its connect fails EADDRNOTAVAIL with nothing to destroy.
  t.claim_result = LegClaim::kKept;
  k.connect_errors = {EADDRNOTAVAIL, EADDRNOTAVAIL};
  auto kept = AnswerBroker(req, t.Get(), ops, 0, &fd);
  EXPECT_EQ(kept.error, EADDRNOTAVAIL);
  EXPECT_EQ(t.unclaims.size(), 1U);
  // A TIME_WAIT leg on it is destroyed and the connect tried once more.
  k.connect_errors = {EADDRNOTAVAIL};
  int before = k.destroyed;
  auto tw = AnswerBroker(req, t.Get(), ops, 0, &fd);
  EXPECT_EQ(tw.error, 0);
  EXPECT_EQ(tw.flags, l7::kBrokerTwDestroyed);
  EXPECT_EQ(k.destroyed, before + 1);
  ::close(fd);
}

TEST(L7TermBroker, AProxyV2UpstreamIsStillTheBoxsOwnLeg) {
  FakeKernel k;
  auto ops = k.Ops();
  TransparentState t;
  auto st = t.Get();
  st.transparent = [](const l7::ProxyAddr&) { return false; };
  l7::BrokerRequest req{.op = l7::BrokerOp::kProxy, .id = 12,
                        .flow = Flow(), .upstream = t.up};
  int fd = -1;
  auto r = AnswerBroker(req, st, ops, 0, &fd);
  EXPECT_EQ(r.error, 0);
  ::close(fd);
  EXPECT_EQ(k.proxied.size(), 1U);
  EXPECT_TRUE(k.bound.empty());
  EXPECT_TRUE(t.claims.empty());
}

TEST(L7TermProxyRoute, OnTheBoxOrBehindACompanionOffTheClientsSegment) {
  // ifindex 1 lo, 2 the clients' LAN, 3 a DMZ with the companion, 4 a
  // port without one.
  std::map<std::array<uint8_t, 4>, OnwardRoute> routes = {
      {{192, 168, 1, 20}, {.type = RTN_UNICAST, .oif = 2}},
      {{10, 0, 2, 5}, {.type = RTN_UNICAST, .oif = 3}},
      {{192, 168, 1, 1}, {.type = RTN_LOCAL, .oif = 1}},
      {{192, 168, 1, 30}, {.type = RTN_UNICAST, .oif = 2}},
      {{10, 0, 4, 5}, {.type = RTN_UNICAST, .oif = 4}},
      {{10, 0, 9, 9}, {.type = RTN_BLACKHOLE, .oif = 0}},
  };
  RouteLookup lk = [&routes](const l7::Tuple& t)
      -> std::optional<OnwardRoute> {
    std::array<uint8_t, 4> k{t.daddr[0], t.daddr[1], t.daddr[2], t.daddr[3]};
    auto it = routes.find(k);
    if (it == routes.end()) {
      return std::nullopt;
    }
    return it->second;
  };
  std::set<int> ports{2, 3};
  auto up = [](std::array<uint8_t, 4> a) {
    l7::ProxyAddr p{.family = l7::kFamilyIpv4, .port = 3129};
    std::copy(a.begin(), a.end(), p.addr.begin());
    return p;
  };
  auto flow = Flow();
  EXPECT_TRUE(ProxyRouteAllowed(flow, up({10, 0, 2, 5}), ports, lk));
  EXPECT_TRUE(ProxyRouteAllowed(flow, up({192, 168, 1, 1}), ports, lk));
  // On the clients' own segment: it would answer them directly.
  EXPECT_FALSE(ProxyRouteAllowed(flow, up({192, 168, 1, 30}), ports, lk));
  // Behind a port with no companion to send its replies up.
  EXPECT_FALSE(ProxyRouteAllowed(flow, up({10, 0, 4, 5}), ports, lk));
  EXPECT_FALSE(ProxyRouteAllowed(flow, up({10, 0, 9, 9}), ports, lk));
  EXPECT_FALSE(ProxyRouteAllowed(flow, up({10, 0, 7, 7}), ports, lk));
  // Of the other family.
  auto v6 = up({10, 0, 2, 5});
  v6.family = l7::kFamilyIpv6;
  EXPECT_FALSE(ProxyRouteAllowed(flow, v6, ports, lk));
  EXPECT_FALSE(ProxyRouteAllowed(flow, up({10, 0, 2, 5}), ports, nullptr));
}

TEST(L7TermRoutes, AProxyRuleMatchesTheBoxsOwnPacketsFromTheUpstream) {
  l7::ProxyAddr up{.family = l7::kFamilyIpv6, .addr = {0xfd, 0, 0, 0xc},
                   .port = 3129};
  up.addr[15] = 5;
  auto m = ProxyRuleMessage(up, true, 247, 2471, 3);
  auto h = Header(m);
  EXPECT_EQ(h.nlmsg_type, RTM_NEWRULE);
  EXPECT_TRUE(h.nlmsg_flags & NLM_F_CREATE);
  fib_rule_hdr r{};
  std::memcpy(&r, m.data() + NLMSG_HDRLEN, sizeof(r));
  EXPECT_EQ(r.family, AF_INET6);
  EXPECT_EQ(r.src_len, 128);
  EXPECT_EQ(r.dst_len, 0);
  EXPECT_EQ(r.action, FR_ACT_TO_TBL);
  auto a = Attrs(m, sizeof(r));
  EXPECT_EQ(a[FRA_TABLE], 247U);
  EXPECT_EQ(a[FRA_PRIORITY], 2471U);
  // `iif lo`, TCP, the upstream's port as the source port.
  EXPECT_EQ(a[FRA_IIFNAME] & 0xFFFFFFu, 0x6F6CU);
  EXPECT_EQ(a[FRA_IP_PROTO] & 0xFF, static_cast<uint32_t>(IPPROTO_TCP));
  EXPECT_EQ(a[FRA_SPORT_RANGE], 3129U | (3129U << 16));
  // The address: its first four bytes.
  EXPECT_EQ(a[FRA_SRC] & 0xFFFF, 0x00FDU);
  EXPECT_EQ(a.count(FRA_FWMARK), 0U);
  l7::ProxyAddr v4{.family = l7::kFamilyIpv4, .addr = {10, 0, 2, 5},
                   .port = 80};
  auto d = ProxyRuleMessage(v4, false, 247, 2471, 4);
  EXPECT_EQ(Header(d).nlmsg_type, RTM_DELRULE);
  std::memcpy(&r, d.data() + NLMSG_HDRLEN, sizeof(r));
  EXPECT_EQ(r.family, AF_INET);
  EXPECT_EQ(r.src_len, 32);
  auto b = Attrs(d, sizeof(r));
  EXPECT_EQ(b[FRA_SRC], Addr(10, 0, 2, 5));
}

TEST(L7TermRoutes, TheProxyRulesFollowTheRulesetAndLeaveWithTheRoutes) {
  std::vector<std::pair<uint16_t, NetlinkBytes>> sent;
  int stale = 2;
  L7Routes routes([&](const NetlinkBytes& m) {
    sent.emplace_back(Header(m).nlmsg_type, m);
    if (Header(m).nlmsg_type == RTM_DELRULE && m.size() < 64) {
      // Two rules a daemon before this one left, then none.
      return stale-- > 0 ? 0 : -ENOENT;
    }
    return 0;
  });
  l7::ProxyAddr a{.family = l7::kFamilyIpv4, .addr = {10, 0, 2, 5},
                  .port = 3129};
  l7::ProxyAddr b{.family = l7::kFamilyIpv4, .addr = {10, 0, 2, 1},
                  .port = 8080};
  // Before the table is routed: nothing.
  EXPECT_TRUE(routes.SetProxies({a}).empty());
  EXPECT_TRUE(sent.empty());
  ASSERT_TRUE(routes.Ensure(L7TermSettings{}));
  sent.clear();
  EXPECT_TRUE(routes.SetProxies({a, b}).empty());
  // The stale ones cleared first (IPv4's two, then each family's
  // ENOENT), then both added.
  auto adds = std::ranges::count_if(sent, [](const auto& e) {
    return e.first == RTM_NEWRULE;
  });
  EXPECT_EQ(adds, 2);
  EXPECT_EQ(routes.Proxies().size(), 2U);
  // `a` gone: only its rule taken out, nothing added.
  sent.clear();
  EXPECT_TRUE(routes.SetProxies({b}).empty());
  ASSERT_EQ(sent.size(), 1U);
  EXPECT_EQ(sent[0].first, RTM_DELRULE);
  auto attrs = Attrs(sent[0].second, sizeof(fib_rule_hdr));
  EXPECT_EQ(attrs[FRA_SPORT_RANGE], 3129U | (3129U << 16));
  // Removed with the routes.
  sent.clear();
  routes.Remove();
  EXPECT_TRUE(routes.Proxies().empty());
  auto dels = std::ranges::count_if(sent, [](const auto& e) {
    return e.first == RTM_DELRULE;
  });
  // b's reply rule, and each family's mark rule.
  EXPECT_EQ(dels, 3);
}

TEST(L7TermRoutes, AProxyRuleThatFailsIsSaid) {
  L7Routes routes([](const NetlinkBytes& m) {
    if (Header(m).nlmsg_type == RTM_DELRULE) {
      return -ENOENT;
    }
    return m.size() > 64 && Header(m).nlmsg_type == RTM_NEWRULE ? -EINVAL
                                                                 : 0;
  });
  ASSERT_TRUE(routes.Ensure(L7TermSettings{}));
  l7::ProxyAddr a{.family = l7::kFamilyIpv4, .addr = {10, 0, 2, 5},
                  .port = 3129};
  auto failed = routes.SetProxies({a});
  ASSERT_EQ(failed.size(), 1U);
  EXPECT_NE(failed[0].find("from 10.0.2.5 ipproto tcp sport 3129"),
            std::string::npos)
      << failed[0];
  EXPECT_TRUE(routes.Proxies().empty());
}

TEST(L7TermBroker, TheOnwardSourceIsReadAsTheDatapathWritesIt) {
  EXPECT_EQ(OnwardSource(Entry()), 0U);
  EXPECT_EQ(OnwardSource(Entry(Addr(203, 0, 113, 1))), Addr(203, 0, 113, 1));
  // As fwl_l7_term_up writes it: the address's first two bytes in
  // l7_guard, the last two in l7_released (l7_abi.with_onward_source).
  ConnValue v{};
  v.l7_guard = 0x00CB;
  v.l7_released = 0x0171;
  EXPECT_EQ(OnwardSource(v), Addr(203, 0, 113, 1));
}

TEST(L7TermBroker, AnsweredOnItsOwnThreadOverThePair) {
  std::array<int, 2> p{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, p.data()),
            0);
  FakeKernel k;
  L7Broker broker;
  // No conntrack maps: nothing is TERMINATE, every request refused.
  broker.Start(p[0], 0, k.Ops());
  l7::FdBroker client(p[1]);
  auto fd = client.Onward(Flow());
  ASSERT_FALSE(fd);
  EXPECT_EQ(fd.error(), EPERM);
  auto up = client.Proxy(Flow(), l7::ProxyAddr{.family = l7::kFamilyIpv4,
                                               .addr = {10, 0, 2, 5},
                                               .port = 3128});
  ASSERT_FALSE(up);
  EXPECT_EQ(up.error(), EPERM);
  EXPECT_EQ(broker.Refused(), 2U);
  EXPECT_TRUE(k.bound.empty());
  broker.Stop();
  ::close(p[1]);
}

TEST(L7TermListeners, DrainResetsWhatWaits) {
  int l = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
  ASSERT_EQ(::bind(l, reinterpret_cast<sockaddr*>(&a), sizeof(a)), 0);
  ASSERT_EQ(::listen(l, 8), 0);
  socklen_t len = sizeof(a);
  ::getsockname(l, reinterpret_cast<sockaddr*>(&a), &len);
  int c = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_EQ(::connect(c, reinterpret_cast<sockaddr*>(&a), sizeof(a)), 0);
  // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)
  std::array<int, 1> ls{l};
  EXPECT_EQ(DrainListeners(ls), 1U);
  char b = 0;
  EXPECT_EQ(::recv(c, &b, 1, 0), -1);
  EXPECT_EQ(errno, ECONNRESET);
  EXPECT_EQ(DrainListeners(ls), 0U);
  ::close(c);
  ::close(l);
}

TEST(L7TermListeners, AGroupIsTransparentAndSharesOnePort) {
  auto g = MakeListenerGroup(l7::kFamilyIpv4, 0x10000000, 2);
  if (!g) {
    GTEST_SKIP() << "IP_TRANSPARENT and SO_MARK need CAP_NET_ADMIN: "
                 << g.error();
  }
  ASSERT_EQ(g->size(), 2U);
  std::vector<uint16_t> ports;
  for (int fd : *g) {
    sockaddr_in a{};
    socklen_t len = sizeof(a);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    ports.push_back(ntohs(a.sin_port));
    EXPECT_EQ(a.sin_addr.s_addr, htonl(INADDR_LOOPBACK));
    int on = 0;
    len = sizeof(on);
    ::getsockopt(fd, SOL_IP, IP_TRANSPARENT, &on, &len);
    EXPECT_EQ(on, 1);
    ::close(fd);
  }
  EXPECT_EQ(ports[0], ports[1]);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f
