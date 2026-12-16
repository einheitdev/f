// fwd's half of Gateway API passthrough (f/l7_gateway_host.h): the document
// taken or refused, the listeners made only while f-l7 is connected and
// handed to it, closed when it goes, and the broker that connects a
// leg only to an endpoint the listener's routes name.

#include "f/l7_gateway_host.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <format>
#include <set>
#include <vector>

#include "f/l7/handoff.h"

namespace f {
namespace {

using Json = nlohmann::json;

auto Doc(uint16_t port, uint16_t port2 = 0) -> Json {
  Json d = {{"v", 1},
            {"listeners",
             {{{"port", port},
               {"name", "app/gw:443"},
               {"routes",
                {{{"route", "app/one"},
                  {"host", "one.example.test"},
                  {"backends",
                   {{{"weight", 1},
                     {"endpoints",
                      {{{"address", "10.244.1.5"}, {"port", 8443}}}}}}}}}}}}}};
  if (port2 != 0) {
    d["listeners"].push_back({{"port", port2}, {"routes", Json::array()}});
  }
  return d;
}

auto Addr(const char* text, uint16_t port) -> l7::ProxyAddr {
  l7::ProxyAddr a;
  a.port = port;
  if (::inet_pton(AF_INET, text, a.addr.data()) == 1) {
    a.family = l7::kFamilyIpv4;
  } else {
    ::inet_pton(AF_INET6, text, a.addr.data());
    a.family = l7::kFamilyIpv6;
  }
  return a;
}

auto Request(uint16_t dport, l7::ProxyAddr to,
             l7::BrokerOp op = l7::BrokerOp::kBackend) -> l7::BrokerRequest {
  l7::BrokerRequest r;
  r.op = op;
  r.id = 7;
  r.flow.family = l7::kFamilyIpv6;
  r.flow.dport = dport;
  r.upstream = to;
  return r;
}

TEST(GatewayBrokerTest, ConnectsOnlyToTheListenersOwnEndpoints) {
  auto cfg = l7::ParseGatewayConfig(Doc(29001, 29002));
  ASSERT_TRUE(cfg);
  std::vector<uint16_t> opened;
  auto open = [&](const l7::ProxyAddr& to) -> std::expected<int, int> {
    opened.push_back(to.port);
    return ::dup(0);
  };
  int fd = -1;
  auto ok = AnswerGatewayBroker(Request(29001, Addr("10.244.1.5", 8443)),
                                &*cfg, open, &fd);
  EXPECT_EQ(ok.error, 0);
  EXPECT_EQ(ok.id, 7u);
  EXPECT_GE(fd, 0);
  ::close(fd);
  for (auto req :
       {Request(29002, Addr("10.244.1.5", 8443)),
        Request(29001, Addr("10.244.1.6", 8443)),
        Request(29001, Addr("10.244.1.5", 8444)),
        Request(29003, Addr("10.244.1.5", 8443)),
        Request(29001, Addr("10.244.1.5", 8443), l7::BrokerOp::kProxy),
        Request(29001, Addr("10.244.1.5", 8443), l7::BrokerOp::kOnward)}) {
    auto r = AnswerGatewayBroker(req, &*cfg, open, &fd);
    EXPECT_EQ(r.error, l7::kBackendRefused);
    EXPECT_EQ(fd, -1);
  }
  auto none = AnswerGatewayBroker(Request(29001, Addr("10.244.1.5", 8443)),
                                  nullptr, open, &fd);
  EXPECT_EQ(none.error, l7::kBackendRefused);
  EXPECT_EQ(opened, std::vector<uint16_t>{8443});
  // A connect that fails at once is its errno.
  auto failing = [](const l7::ProxyAddr&) -> std::expected<int, int> {
    return std::unexpected(ENETUNREACH);
  };
  auto r = AnswerGatewayBroker(Request(29001, Addr("10.244.1.5", 8443)),
                               &*cfg, failing, &fd);
  EXPECT_EQ(r.error, ENETUNREACH);
}

TEST(GatewayBrokerTest, ServesTheRequestsOfItsPair) {
  std::array<int, 2> pair{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                         pair.data()),
            0);
  GatewayBroker broker;
  auto cfg = l7::ParseGatewayConfig(Doc(29001));
  ASSERT_TRUE(cfg);
  broker.SetConfig(std::make_shared<const l7::GatewayConfig>(*cfg));
  broker.Start(pair[0], [](const l7::ProxyAddr&) -> std::expected<int, int> {
    return ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  });
  l7::FdBroker client(pair[1]);
  l7::Tuple flow;
  flow.family = l7::kFamilyIpv6;
  flow.dport = 29001;
  auto leg = client.Backend(flow, Addr("10.244.1.5", 8443));
  ASSERT_TRUE(leg) << leg.error();
  ::close(*leg);
  auto refused = client.Backend(flow, Addr("10.0.0.1", 443));
  ASSERT_FALSE(refused);
  EXPECT_EQ(refused.error(), l7::kBackendRefused);
  EXPECT_EQ(broker.Served(), 1u);
  EXPECT_EQ(broker.Refused(), 1u);
  broker.Stop();
  ::close(pair[1]);
}

/// Listeners on loopback ports the test picks, sends recorded.
class L7GatewayTest : public ::testing::Test {
 protected:
  void SetUp() override {
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0,
                           peer_.data()),
              0);
  }
  void TearDown() override {
    gw_.reset();
    ::close(peer_[0]);
    ::close(peer_[1]);
  }

  void Make() {
    gw_ = std::make_unique<L7Gateway>(
        [this](uint16_t port) -> std::expected<int, int> {
          if (busy_.contains(port)) {
            return std::unexpected(EADDRINUSE);
          }
          made_.push_back(port);
          return MakeGatewayListener(port);
        },
        l7::SendHandoff,
        [](const l7::ProxyAddr&) -> std::expected<int, int> {
          return std::unexpected(ENETUNREACH);
        });
  }

  /// The next update f-l7 would read, if one came.
  auto Received() -> std::optional<l7::Handoff> {
    pollfd p{.fd = peer_[1], .events = POLLIN, .revents = 0};
    if (::poll(&p, 1, 1000) != 1) {
      return std::nullopt;
    }
    auto h = l7::RecvHandoff(peer_[1]);
    if (!h) {
      return std::nullopt;
    }
    return std::move(*h);
  }

  /// Two free loopback ports, found by binding and letting go.
  static auto FreePort() -> uint16_t {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
    ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)
    ::close(fd);
    return ntohs(a.sin_port);
  }

  static auto Connects(uint16_t port) -> bool {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    bool ok = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
    ::close(fd);
    return ok;
  }

  std::array<int, 2> peer_{-1, -1};
  std::unique_ptr<L7Gateway> gw_;
  std::vector<uint16_t> made_;
  std::set<uint16_t> busy_;
};

TEST_F(L7GatewayTest, RefusesADocumentThatDoesNotRead) {
  Make();
  EXPECT_FALSE(gw_->Set(Json::object()));
  EXPECT_FALSE(gw_->Set(Json{{"gateway", {{"v", 9}}}}));
  EXPECT_FALSE(gw_->Status()["configured"].get<bool>());
}

TEST_F(L7GatewayTest, ListensOnlyWhileFl7IsConnected) {
  Make();
  uint16_t port = FreePort();
  ASSERT_TRUE(gw_->Set(Json{{"gateway", Doc(port)}, {"digest", "d1"}}));
  // No f-l7: nothing listens, so a SYN to the node port is reset by the
  // kernel.
  EXPECT_EQ(gw_->Listening(), 0u);
  EXPECT_FALSE(Connects(port));
  gw_->Connected(peer_[0]);
  EXPECT_EQ(gw_->Listening(), 1u);
  auto h = Received();
  ASSERT_TRUE(h);
  EXPECT_TRUE(l7::IsGatewayUpdate(h->doc));
  EXPECT_EQ(h->doc["gateway"], Doc(port));
  EXPECT_GE(h->Fd(std::format("gw.{}", port)), 0);
  EXPECT_GE(h->Fd("gwbroker"), 0);
  EXPECT_TRUE(Connects(port));
  auto st = gw_->Status();
  EXPECT_EQ(st["digest"], "d1");
  EXPECT_TRUE(st["listeners"][0]["listening"].get<bool>());
  h->CloseAll();
  gw_->Disconnected();
  EXPECT_EQ(gw_->Listening(), 0u);
  EXPECT_FALSE(Connects(port)) << "with f-l7 gone the port must refuse";
  EXPECT_GE(gw_->Status()["drained"].get<uint64_t>(), 1u)
      << "the connection queued while f-l7 never accepted it is reset";
}

TEST_F(L7GatewayTest, AChangeKeepsTheListenersItStillNamesAndTellsFl7) {
  Make();
  uint16_t a = FreePort();
  uint16_t b = FreePort();
  ASSERT_TRUE(gw_->Set(Json{{"gateway", Doc(a)}}));
  gw_->Connected(peer_[0]);
  auto first = Received();
  ASSERT_TRUE(first);
  first->CloseAll();
  ASSERT_TRUE(gw_->Set(Json{{"gateway", Doc(a, b)}, {"digest", "d2"}}));
  auto second = Received();
  ASSERT_TRUE(second);
  EXPECT_GE(second->Fd(std::format("gw.{}", a)), 0);
  EXPECT_GE(second->Fd(std::format("gw.{}", b)), 0);
  second->CloseAll();
  EXPECT_EQ(made_, (std::vector<uint16_t>{a, b})) << "a kept, b made";
  ASSERT_TRUE(gw_->Set(Json{{"gateway", Doc(b)}}));
  auto third = Received();
  ASSERT_TRUE(third);
  EXPECT_LT(third->Fd(std::format("gw.{}", a)), 0);
  third->CloseAll();
  EXPECT_FALSE(Connects(a)) << "a port no listener names is closed";
  EXPECT_TRUE(Connects(b));
}

TEST_F(L7GatewayTest, APortItCannotListenOnIsSaid) {
  Make();
  uint16_t a = FreePort();
  busy_.insert(a);
  ASSERT_TRUE(gw_->Set(Json{{"gateway", Doc(a)}}));
  gw_->Connected(peer_[0]);
  auto h = Received();
  ASSERT_TRUE(h);
  EXPECT_LT(h->Fd(std::format("gw.{}", a)), 0);
  h->CloseAll();
  auto st = gw_->Status();
  EXPECT_FALSE(st["listeners"][0]["listening"].get<bool>());
  EXPECT_EQ(st["listeners"][0]["error"], std::strerror(EADDRINUSE));
}

}  // namespace
}  // namespace f
