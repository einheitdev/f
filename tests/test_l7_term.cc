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
