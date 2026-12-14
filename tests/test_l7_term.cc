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

TEST(L7TermBroker, OnlyATerminatedFlowGetsASocket) {
  int made = 0;
  BrokerOps ops;
  ops.transparent = [&made](const l7::Tuple&, uint32_t mark)
      -> std::expected<int, int> {
    EXPECT_EQ(mark, 0x10000000U);
    ++made;
    return ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  };
  ops.destroy = [](const l7::Tuple&) { return ENOENT; };
  l7::BrokerRequest req{.op = l7::BrokerOp::kTransparent, .id = 4,
                        .flow = Flow()};
  int fd = -1;
  auto no = AnswerBroker(req, [](const l7::Tuple&) { return false; }, ops,
                         0x10000000, &fd);
  EXPECT_EQ(no.error, EPERM);
  EXPECT_EQ(fd, -1);
  EXPECT_EQ(made, 0);
  auto yes = AnswerBroker(req, [](const l7::Tuple&) { return true; }, ops,
                          0x10000000, &fd);
  EXPECT_EQ(yes.error, 0);
  EXPECT_EQ(yes.id, 4U);
  EXPECT_GE(fd, 0);
  ::close(fd);
  req.op = l7::BrokerOp::kDestroy;
  auto d = AnswerBroker(req, [](const l7::Tuple&) { return true; }, ops, 0,
                        &fd);
  EXPECT_EQ(d.error, ENOENT);
  EXPECT_EQ(fd, -1);
}

TEST(L7TermBroker, AnsweredOnItsOwnThreadOverThePair) {
  std::array<int, 2> p{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, p.data()),
            0);
  BrokerOps ops;
  ops.transparent = [](const l7::Tuple&, uint32_t)
      -> std::expected<int, int> {
    return ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  };
  L7Broker broker;
  // No conntrack maps: nothing is TERMINATE, every request refused.
  broker.Start(p[0], 0, ops);
  l7::FdBroker client(p[1]);
  auto fd = client.Transparent(Flow());
  ASSERT_FALSE(fd);
  EXPECT_EQ(fd.error(), EPERM);
  EXPECT_EQ(broker.Refused(), 1U);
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
