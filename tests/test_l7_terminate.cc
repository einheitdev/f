/// @file test_l7_terminate.cc
/// @brief f-l7's terminated connections for `proxy to`
/// (f/l7/terminate.h), on real loopback sockets.
///
/// The ruleset is the compiler's (`tests/data/l7/proxy.json`, from
/// `proxy.fw`), its ports moved to the test listener's: a listener on
/// 127.0.0.1 stands in for f-l7's transparent one (an accepted
/// connection's local end is the destination the client asked for),
/// a conntrack map that answers TERMINATE for every key stands in for
/// the datapath's, and the dialer connects to local servers standing in
/// for the upstream proxies and the original destination. The relay,
/// the decision, the PROXY v2 header, resets and half-closes are the
/// real code's.

#include "f/l7/terminate.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "f/l7/proxy_v2.h"
#include "f/l7/ruleset.h"
#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Ports, sizes and times are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using Bytes = std::vector<uint8_t>;
using nlohmann::json;

auto Text(std::string_view s) -> Bytes { return {s.begin(), s.end()}; }

/// A conntrack map that holds every flow as TERMINATE of `zone`, or
/// none.
class AnyCt : public CtMap {
 public:
  auto Lookup(std::span<const uint8_t> /*key*/, ConnValue* out)
      -> bool override {
    if (!holds) {
      return false;
    }
    *out = ConnValue{};
    out->l7_state = static_cast<uint8_t>(State::kTerminate);
    out->l7_base = zone;
    out->l7_copies = tail;
    return true;
  }
  auto UpdateExisting(std::span<const uint8_t> /*key*/,
                      const ConnValue& /*value*/) -> int override {
    return ENOENT;
  }
  bool holds = true;
  uint32_t zone = 0;
  /// The datapath tail's pick the terminate step kept (0: none).
  uint8_t tail = 0;
};

class Drops : public DropSink {
 public:
  void Dropped(const DropNotice& notice) override {
    std::lock_guard lock(mu);
    seen.push_back(notice);
  }
  void Named(const NameNotice& notice) override {
    std::lock_guard lock(mu);
    named.push_back(notice);
  }
  auto All() -> std::vector<DropNotice> {
    std::lock_guard lock(mu);
    return seen;
  }
  auto Names() -> std::vector<NameNotice> {
    std::lock_guard lock(mu);
    return named;
  }
  std::mutex mu;
  std::vector<DropNotice> seen;
  std::vector<NameNotice> named;
};

/// `ruleset` with every zone recording allowed names (`l7_names =
/// all`).
auto RecordingNames(json ruleset) -> json {
  for (auto& [id, z] : ruleset["zones"].items()) {
    (void)id;
    z["names"] = "all";
  }
  return ruleset;
}

/// A TCP listener on 127.0.0.1, its port.
auto Listen(uint16_t* port) -> int {
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
  ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
  ::listen(fd, 64);
  socklen_t len = sizeof(a);
  ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
  // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)
  *port = ntohs(a.sin_port);
  return fd;
}

void Timeouts(int fd) {
  timeval tv{.tv_sec = 3, .tv_usec = 0};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

auto ConnectTo(uint16_t port) -> int {
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  Timeouts(fd);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(port);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

auto AcceptFrom(int listener) -> int {
  pollfd p{.fd = listener, .events = POLLIN, .revents = 0};
  if (::poll(&p, 1, 3000) != 1) {
    return -1;
  }
  int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
  if (fd >= 0) {
    Timeouts(fd);
  }
  return fd;
}

/// Reads until `n` bytes are in, the end of stream, or an error.
auto ReadN(int fd, size_t n) -> Bytes {
  Bytes out;
  std::array<uint8_t, 4096> buf{};
  while (out.size() < n) {
    ssize_t r = ::recv(fd, buf.data(), std::min(buf.size(), n - out.size()),
                       0);
    if (r <= 0) {
      break;
    }
    out.insert(out.end(), buf.begin(), buf.begin() + r);
  }
  return out;
}

/// What a read finds once the far side is gone: 0 for an end of
/// stream, else the errno (ECONNRESET for a reset).
auto EndOf(int fd) -> int {
  std::array<uint8_t, 64> buf{};
  ssize_t r = ::recv(fd, buf.data(), buf.size(), 0);
  if (r == 0) {
    return 0;
  }
  return r < 0 ? errno : -1;
}

void SendAll(int fd, std::span<const uint8_t> b) {
  ::send(fd, b.data(), b.size(), MSG_NOSIGNAL);
}

/// The compiled ruleset with its destination ports moved: `moves` maps
/// a port the policy names to the one the test listens on.
auto Retarget(json j, const std::map<int, int>& moves) -> json {
  if (j.is_object()) {
    if (j.value("field", "") == "pkt.dst_port" && j.contains("value") &&
        moves.contains(j["value"].get<int>())) {
      j["value"] = moves.at(j["value"].get<int>());
    }
    for (auto& [k, v] : j.items()) {
      (void)k;
      v = Retarget(v, moves);
    }
  } else if (j.is_array()) {
    for (auto& v : j) {
      v = Retarget(v, moves);
    }
  }
  return j;
}

auto Compiled() -> json {
  return json::parse(
      ReadFile(std::string(F_SOURCE_DIR) + "/tests/data/l7/proxy.json")
          .value_or("{}"));
}

/// Stands in for the far legs: an upstream proxy's address is the
/// `proxies` server's, every onward connection goes to `origin`.
class LocalDialer : public Dialer {
 public:
  auto Onward(const Tuple& flow) -> std::expected<int, int> override {
    onward_to.store(flow.dport);
    if (refuse_onward) {
      return std::unexpected(refuse_with);
    }
    return Start(origin);
  }
  auto ToProxy(const Tuple& /*flow*/, const Upstream& up)
      -> std::expected<int, int> override {
    std::lock_guard lock(mu);
    proxied.push_back(up.name);
    if (fail_proxy) {
      return std::unexpected(proxy_error);
    }
    return Start(proxy);
  }
  auto Start(uint16_t port) -> std::expected<int, int> {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    sockaddr_storage a{};
    socklen_t len = SockaddrOf(kFamilyIpv4, testing::V4(127, 0, 0, 1), port,
                               &a);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), len) != 0 &&
        errno != EINPROGRESS) {
      int err = errno;
      ::close(fd);
      return std::unexpected(err);
    }
    return fd;
  }
  uint16_t origin = 0;
  uint16_t proxy = 0;
  bool fail_proxy = false;
  /// The errno a proxy leg fails with.
  int proxy_error = ECONNREFUSED;
  /// fwd refuses the onward leg for its destination.
  bool refuse_onward = false;
  /// The errno fwd refuses it with.
  int refuse_with = EPERM;
  std::atomic<uint16_t> onward_to{0};
  std::mutex mu;
  std::vector<std::string> proxied;
};

class TerminatorTest : public ::testing::Test {
 protected:
  void SetUp() override {
    listener_ = Listen(&port_);
    origin_ = Listen(&dialer_.origin);
    proxy_ = Listen(&dialer_.proxy);
  }

  void TearDown() override {
    stop_.store(true);
    if (thread_.joinable()) {
      thread_.join();
    }
    term_.reset();
    for (int fd : {listener_, origin_, proxy_}) {
      ::close(fd);
    }
  }

  /// Starts a terminator on `ruleset` (the compiled one with its ports
  /// moved), turning on a thread of its own.
  void Start(const json& ruleset, Limits limits = {},
             TermLimits term = {}) {
    shared_ = std::make_unique<Shared>(limits);
    auto rs = LoadRuleset(ruleset.dump());
    ASSERT_TRUE(rs.has_value()) << rs.error();
    ct_.zone = rs->zones.begin()->first;
    auto policy = std::make_shared<Policy>();
    policy->ruleset = std::move(*rs);
    shared_->SetPolicy(policy);
    term_ = std::make_unique<Terminator>(shared_.get(), term);
    term_->Rebind(listener_, -1, CtMaps{&ct_, &ct_}, &dialer_, &drops_);
    thread_ = std::thread([this] {
      while (!stop_.load()) {
        term_->Turn(10);
      }
    });
  }

  /// Polls `cond` for up to two seconds.
  static auto Eventually(const std::function<bool()>& cond) -> bool {
    for (int i = 0; i < 200; ++i) {
      if (cond()) {
        return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return cond();
  }

  auto Count(const std::atomic<uint64_t>& c) -> uint64_t { return c.load(); }

  uint16_t port_ = 0;
  int listener_ = -1;
  int origin_ = -1;
  int proxy_ = -1;
  AnyCt ct_;
  Drops drops_;
  LocalDialer dialer_;
  std::unique_ptr<Shared> shared_;
  std::unique_ptr<Terminator> term_;
  std::thread thread_;
  std::atomic<bool> stop_{false};
};

TEST_F(TerminatorTest, AWholePortGoesToItsProxyWithTheHeaderFirst) {
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto request = Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
  SendAll(c, request);
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0);
  // The header: the client's address and port, the destination it
  // asked for, the Host as the authority; then the request, whole.
  auto head = ReadN(p, kProxyV2Fixed + 12 + 3 + 15 + request.size());
  auto h = DecodeProxyV2(head);
  ASSERT_TRUE(h);
  sockaddr_in local{};
  socklen_t len = sizeof(local);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  ::getsockname(c, reinterpret_cast<sockaddr*>(&local), &len);
  EXPECT_EQ(h->flow.family, kFamilyIpv4);
  EXPECT_EQ(h->flow.saddr, testing::V4(127, 0, 0, 1));
  EXPECT_EQ(h->flow.sport, ntohs(local.sin_port));
  EXPECT_EQ(h->flow.dport, port_);
  EXPECT_EQ(h->authority, "www.example.com");
  EXPECT_EQ(Bytes(head.begin() + static_cast<std::ptrdiff_t>(h->size),
                  head.end()),
            request);
  {
    std::lock_guard lock(dialer_.mu);
    EXPECT_EQ(dialer_.proxied, std::vector<std::string>{"squid"});
  }
  // The answer comes back; the client's close reaches the proxy.
  auto answer = Text("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  SendAll(p, answer);
  EXPECT_EQ(ReadN(c, answer.size()), answer);
  ::shutdown(c, SHUT_WR);
  EXPECT_EQ(EndOf(p), 0);
  ::close(p);
  EXPECT_EQ(EndOf(c), 0);
  ::close(c);
  EXPECT_TRUE(Eventually([&] { return term_->Connections() == 0; }));
  EXPECT_EQ(Count(shared_->counters.term_proxied), 1U);
  EXPECT_EQ(Count(shared_->counters.term_closed), 1U);
  EXPECT_EQ(shared_->counters.term_open.load(), 0);
}

TEST_F(TerminatorTest, ARuleByNameAboveTheProxyResetsTheClient) {
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  ASSERT_TRUE(Eventually([&] { return !drops_.All().empty(); }));
  auto d = drops_.All().front();
  EXPECT_EQ(d.name, "blocked.test");
  ASSERT_TRUE(d.block_rule);
  EXPECT_EQ(*d.block_rule, 1U);
  EXPECT_EQ(d.wire.dport, port_);
  EXPECT_FALSE(d.refused);
  EXPECT_EQ(Count(shared_->counters.term_denied), 1U);
  std::lock_guard lock(dialer_.mu);
  EXPECT_TRUE(dialer_.proxied.empty());
}

TEST_F(TerminatorTest, AnAllowedFlowIsConnectedOnwardAndRelayedBothWays) {
  // 8443's proxy takes names under .internal; this one is not: the
  // last rule, `redirect to wan`, allows it.
  Start(Retarget(Compiled(), {{8443, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto hello = testing::TypicalHello("www.example.com");
  SendAll(c, hello);
  int o = AcceptFrom(origin_);
  ASSERT_GE(o, 0);
  EXPECT_EQ(ReadN(o, hello.size()), hello);
  EXPECT_EQ(dialer_.onward_to.load(), port_);
  // Bytes both ways, more than one read's worth.
  Bytes big(3 * Terminator::kChunk + 17, 0x5A);
  std::thread writer([&] { SendAll(o, big); });
  EXPECT_EQ(ReadN(c, big.size()), big);
  writer.join();
  // The client half-closes; the origin still answers, then closes.
  ::shutdown(c, SHUT_WR);
  EXPECT_EQ(EndOf(o), 0);
  SendAll(o, Text("bye"));
  ::close(o);
  EXPECT_EQ(ReadN(c, 3), Text("bye"));
  EXPECT_EQ(EndOf(c), 0);
  ::close(c);
  EXPECT_TRUE(Eventually([&] { return term_->Connections() == 0; }));
  EXPECT_EQ(Count(shared_->counters.term_onward), 1U);
}

TEST_F(TerminatorTest, AProxyByNameGetsTheSniAsTheAuthority) {
  Start(Retarget(Compiled(), {{8443, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto hello = testing::TypicalHello("app.internal");
  SendAll(c, hello);
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0);
  auto got = ReadN(p, kProxyV2Fixed + 12 + 3 + 12 + hello.size());
  auto h = DecodeProxyV2(got);
  ASSERT_TRUE(h);
  EXPECT_EQ(h->authority, "app.internal");
  EXPECT_EQ(Bytes(got.begin() + static_cast<std::ptrdiff_t>(h->size),
                  got.end()),
            hello);
  std::lock_guard lock(dialer_.mu);
  EXPECT_EQ(dialer_.proxied, std::vector<std::string>{"envoy"});
  ::close(p);
  ::close(c);
}

TEST_F(TerminatorTest, AllowedAndProxiedNamesAreFlowRecordsWhereAsked) {
  // `l7_names = all`: an onward connection's name and a proxied one's
  // are flow records at fwd, as the park's allowed names are.
  Start(RecordingNames(Retarget(Compiled(), {{8443, port_}})));
  for (const char* name : {"www.example.com", "app.internal"}) {
    int c = ConnectTo(port_);
    ASSERT_GE(c, 0);
    SendAll(c, testing::TypicalHello(name));
    int far = AcceptFrom(std::string_view(name) == "app.internal" ? proxy_
                                                                  : origin_);
    ASSERT_GE(far, 0);
    ::close(far);
    ::close(c);
  }
  ASSERT_TRUE(Eventually([&] { return drops_.Names().size() == 2; }));
  auto names = drops_.Names();
  EXPECT_EQ(names[0].name, "www.example.com");
  EXPECT_EQ(names[1].name, "app.internal");
  for (const auto& n : names) {
    EXPECT_TRUE(n.allowed);
    EXPECT_EQ(n.wire.dport, port_);
    EXPECT_EQ(n.key.dport, port_);
    EXPECT_NE(n.rule, kRuleNone);
  }
  EXPECT_EQ(Count(shared_->counters.names_recorded), 2U);
  EXPECT_TRUE(drops_.All().empty());
}

TEST_F(TerminatorTest, NoFlowRecordWhereTheZoneRecordsDropsAlone) {
  Start(Retarget(Compiled(), {{8443, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, testing::TypicalHello("www.example.com"));
  int o = AcceptFrom(origin_);
  ASSERT_GE(o, 0);
  ::close(o);
  ::close(c);
  EXPECT_TRUE(Eventually([&] { return term_->Connections() == 0; }));
  EXPECT_TRUE(drops_.Names().empty());
}

TEST_F(TerminatorTest, AConnectionConntrackDoesNotHoldIsReset) {
  ct_.holds = false;
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_unverified) == 1; }));
}

TEST_F(TerminatorTest, NoHelloBeforeTheDeadlineIsAReset) {
  Limits limits;
  limits.hello_timeout_ns = 100'000'000;
  Start(Retarget(Compiled(), {{80, port_}}), limits);
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto t0 = std::chrono::steady_clock::now();
  EXPECT_EQ(EndOf(c), ECONNRESET);
  auto waited = std::chrono::steady_clock::now() - t0;
  EXPECT_GE(waited, std::chrono::milliseconds(90));
  EXPECT_LT(waited, std::chrono::milliseconds(1500));
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_deadline) == 1; }));
}

TEST_F(TerminatorTest, AProxyTheRulesNeedNoNameForWaitsBrieflyForOne) {
  // Only `proxy to squid if pkt.dst_port == <port>` and the default:
  // decided before a byte is read. A client that does not speak first
  // (a server-first protocol) is handed on once the wait for a name is
  // over, with no authority in the header.
  json rs = Retarget(Compiled(), {{80, port_}});
  auto& zone = rs["zones"]["lan"];
  json rules = json::array();
  for (const auto& r : zone["rules"]) {
    if (r["action"] == "proxy" && r["upstream"] == "squid") {
      rules.push_back(r);
    }
  }
  rules.push_back(zone["rules"].back());
  zone["rules"] = rules;
  zone["first_rule"] = rules[0]["rule"];
  TermLimits term;
  term.authority_wait_ns = 100'000'000;
  Start(rs, {}, term);
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0);
  auto got = ReadN(p, kProxyV2Fixed + 12);
  auto h = DecodeProxyV2(got);
  ASSERT_TRUE(h);
  EXPECT_TRUE(h->authority.empty());
  // The server speaks first, through the relay.
  SendAll(p, Text("220 ready\r\n"));
  EXPECT_EQ(ReadN(c, 11), Text("220 ready\r\n"));
  SendAll(c, Text("QUIT\r\n"));
  EXPECT_EQ(ReadN(p, 6), Text("QUIT\r\n"));
  ::close(p);
  ::close(c);
}

/// The compiled ruleset with only the whole-port `proxy to squid` and
/// the default, squid made `mode = transparent`.
auto TransparentOnly(json rs) -> json {
  auto& zone = rs["zones"]["lan"];
  json rules = json::array();
  for (const auto& r : zone["rules"]) {
    if (r["action"] == "proxy" && r["upstream"] == "squid") {
      rules.push_back(r);
    }
  }
  rules.push_back(zone["rules"].back());
  zone["rules"] = rules;
  zone["first_rule"] = rules[0]["rule"];
  rs["upstreams"]["squid"]["mode"] = "transparent";
  return rs;
}

TEST_F(TerminatorTest, ATransparentProxyGetsTheBytesAloneAndAtOnce) {
  // No header: the proxy reads the client from the leg's own source,
  // which fwd binds. Nothing to wait for either, so a server that
  // speaks first is connected at once, long before the wait for a name.
  TermLimits term;
  term.authority_wait_ns = 5'000'000'000;
  Start(TransparentOnly(Retarget(Compiled(), {{80, port_}})), {}, term);
  auto t0 = std::chrono::steady_clock::now();
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0);
  EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(2));
  SendAll(p, Text("220 ready\r\n"));
  EXPECT_EQ(ReadN(c, 11), Text("220 ready\r\n"));
  auto request = Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
  SendAll(c, request);
  // The request, from its first byte: no PROXY header before it.
  EXPECT_EQ(ReadN(p, request.size()), request);
  ::close(p);
  ::close(c);
  EXPECT_TRUE(Eventually([&] { return term_->Connections() == 0; }));
  EXPECT_EQ(Count(shared_->counters.term_proxied), 1U);
}

TEST_F(TerminatorTest, ATransparentLegFwdRefusesIsAResetAndADrop) {
  for (int why : {kProxyFamilyRefused, kProxyRouteRefused,
                  kProxyTupleTaken}) {
    dialer_.fail_proxy = true;
    dialer_.proxy_error = why;
    Start(TransparentOnly(Retarget(Compiled(), {{80, port_}})));
    int c = ConnectTo(port_);
    ASSERT_GE(c, 0);
    EXPECT_EQ(EndOf(c), ECONNRESET);
    ::close(c);
    ASSERT_TRUE(Eventually([&] { return !drops_.All().empty(); })) << why;
    EXPECT_TRUE(drops_.All().back().refused);
    EXPECT_EQ(Count(shared_->counters.term_proxy_refused), 1U) << why;
    EXPECT_EQ(Count(shared_->counters.term_connect_failed), 0U) << why;
    stop_.store(true);
    thread_.join();
    stop_.store(false);
    term_.reset();
  }
  // Under proxy_v2 the same errno is a far leg that failed: the box's
  // own leg is never refused so.
  dialer_.proxy_error = kProxyRouteRefused;
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_connect_failed) == 1; }));
  EXPECT_EQ(Count(shared_->counters.term_proxy_refused), 0U);
}

TEST_F(TerminatorTest, AProxyThatRefusesResetsTheClient) {
  dialer_.fail_proxy = true;
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_connect_failed) == 1; }));
}

TEST_F(TerminatorTest, TheParksPerSourceCapBoundsSilentConnections) {
  Limits limits;
  limits.per_source = 1;
  Start(Retarget(Compiled(), {{80, port_}}), limits);
  int first = ConnectTo(port_);
  ASSERT_GE(first, 0);
  ASSERT_TRUE(Eventually([&] { return term_->Connections() == 1; }));
  int second = ConnectTo(port_);
  ASSERT_GE(second, 0);
  EXPECT_EQ(EndOf(second), ECONNRESET);
  EXPECT_EQ(Count(shared_->counters.term_capped), 1U);
  ::close(second);
  ::close(first);
}

TEST_F(TerminatorTest, AClientResetIsPassedOnAsAReset) {
  Start(Retarget(Compiled(), {{8443, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto hello = testing::TypicalHello("www.example.com");
  SendAll(c, hello);
  int o = AcceptFrom(origin_);
  ASSERT_GE(o, 0);
  ASSERT_EQ(ReadN(o, hello.size()), hello);
  linger l{.l_onoff = 1, .l_linger = 0};
  ::setsockopt(c, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
  ::close(c);
  EXPECT_EQ(EndOf(o), ECONNRESET);
  ::close(o);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_reset) == 1; }));
}

/// `ruleset` with its zone's entries from `tail` on decided by the
/// datapath (fwl's rule 10), as beside an FQDNPolicy's `tls`.
auto WithTail(json ruleset, size_t tail) -> json {
  for (auto& [id, z] : ruleset["zones"].items()) {
    (void)id;
    z["tail"] = tail;
  }
  return ruleset;
}

TEST_F(TerminatorTest, TheTailDecidesByThePickTheEntryKeeps) {
  // From entry 4 (`redirect to wan`) on, the datapath decides: a
  // terminated connection no proxy takes is decided by the pick the
  // terminate step kept in its entry (`l7_copies`, the entry plus one),
  // as a parked flow's copy carries it.
  ct_.tail = 5;
  Start(WithTail(Retarget(Compiled(), {{8443, port_}}), 4));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto hello = testing::TypicalHello("www.example.com");
  SendAll(c, hello);
  int o = AcceptFrom(origin_);
  ASSERT_GE(o, 0);
  EXPECT_EQ(ReadN(o, hello.size()), hello);
  ::close(o);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_onward) == 1; }));
}

TEST_F(TerminatorTest, AnOnwardLegFwdRefusesIsAResetAndADrop) {
  // An endpoints zone's onward leg to a destination the node would not
  // have masqueraded for: fwd refuses it (EPERM), and f-l7 resets the
  // client and reports a drop by the rule that allowed it.
  dialer_.refuse_onward = true;
  Start(Retarget(Compiled(), {{8443, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, testing::TypicalHello("www.example.com"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  ASSERT_TRUE(Eventually([&] { return !drops_.All().empty(); }));
  auto d = drops_.All().front();
  EXPECT_EQ(d.name, "www.example.com");
  EXPECT_TRUE(d.refused);
  EXPECT_EQ(Count(shared_->counters.term_onward_refused), 1U);
  EXPECT_EQ(Count(shared_->counters.term_onward_refused_route), 0U);
  EXPECT_EQ(Count(shared_->counters.term_onward), 0U);
  EXPECT_EQ(Count(shared_->counters.term_connect_failed), 0U);
}

TEST_F(TerminatorTest, AnOnwardLegRefusedForItsRouteIsCountedApart) {
  // fwd refuses the leg because its route would not leave by the
  // masquerading zone's interface (EXDEV): a reset and a drop as for
  // its destination, counted with those and apart.
  dialer_.refuse_onward = true;
  dialer_.refuse_with = kOnwardRouteRefused;
  Start(Retarget(Compiled(), {{8443, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, testing::TypicalHello("www.example.com"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  ASSERT_TRUE(Eventually([&] { return !drops_.All().empty(); }));
  EXPECT_TRUE(drops_.All().front().refused);
  EXPECT_EQ(Count(shared_->counters.term_onward_refused), 1U);
  EXPECT_EQ(Count(shared_->counters.term_onward_refused_route), 1U);
  EXPECT_EQ(Count(shared_->counters.term_connect_failed), 0U);
}

TEST_F(TerminatorTest, AFarLegThatFailsIsNotARefusal) {
  // A connect that fails at once (no route on the node) is a far leg
  // that failed, not fwd's refusal.
  dialer_.refuse_onward = true;
  dialer_.refuse_with = ENETUNREACH;
  Start(Retarget(Compiled(), {{8443, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, testing::TypicalHello("www.example.com"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_connect_failed) == 1; }));
  EXPECT_EQ(Count(shared_->counters.term_onward_refused), 0U);
}

TEST_F(TerminatorTest, NoPickAtTheTailIsAReset) {
  // An entry with no pick (0): no rule decides, and f-l7 fails closed.
  ct_.tail = 0;
  Start(WithTail(Retarget(Compiled(), {{8443, port_}}), 4));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, testing::TypicalHello("www.example.com"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_EQ(Count(shared_->counters.term_onward), 0U);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_denied) == 1; }));
}

/// `proxy to` across fwd's restart (`Hold`, `Rebind`, `Drain`): the
/// terminator's thread paused for each call, as f-l7 pauses it.
class ProxyHoldTest : public TerminatorTest {
 protected:
  void Pause() {
    stop_.store(true);
    thread_.join();
    stop_.store(false);
  }

  void Resume() {
    thread_ = std::thread([this] {
      while (!stop_.load()) {
        term_->Turn(10);
      }
    });
  }

  /// fwd went, having handed its link: held.
  void Away() {
    Pause();
    term_->SetHoldable(true);
    term_->Hold();
    Resume();
  }

  /// The next fwd's handoff: `listener` (the test's own by default) and
  /// the dialer.
  void Back(int listener = -1) {
    Pause();
    term_->Rebind(listener < 0 ? listener_ : listener, -1,
                  CtMaps{.ct4 = &ct_, .ct6 = &ct_}, &dialer_, &drops_);
    Resume();
  }

  /// The ruleset in force from now on, as the next handoff puts it.
  void Reload(const json& ruleset) {
    auto rs = LoadRuleset(ruleset.dump());
    ASSERT_TRUE(rs.has_value()) << rs.error();
    auto policy = std::make_shared<Policy>();
    policy->ruleset = std::move(*rs);
    shared_->SetPolicy(policy);
  }

  auto Proxied() -> std::vector<std::string> {
    std::lock_guard lock(dialer_.mu);
    return dialer_.proxied;
  }
};

TEST_F(ProxyHoldTest, HeldListenersQueueUntilTheNextFwdsHandoff) {
  Start(Retarget(Compiled(), {{80, port_}}));
  Away();
  // The kernel completes the handshake and queues it: no reset.
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto request = Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
  SendAll(c, request);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  EXPECT_EQ(Count(shared_->counters.term_accepted), 0U)
      << "nothing is accepted on a held listener";
  Back();
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0) << "the queued connection was not served";
  auto got = ReadN(p, kProxyV2Fixed + 12 + 3 + 15 + request.size());
  auto h = DecodeProxyV2(got);
  ASSERT_TRUE(h);
  EXPECT_EQ(h->authority, "www.example.com");
  EXPECT_EQ(Bytes(got.begin() + static_cast<std::ptrdiff_t>(h->size),
                  got.end()),
            request);
  SendAll(p, Text("late"));
  EXPECT_EQ(ReadN(c, 4), Text("late"));
  ::close(p);
  ::close(c);
  EXPECT_EQ(Count(shared_->counters.term_reset), 0U);
}

TEST_F(ProxyHoldTest, ALegDueWhileHeldIsDecidedByTheNextRuleset) {
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_accepted) == 1; }));
  Away();
  auto request = Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
  SendAll(c, request);
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.term_held) == 1; }));
  Pause();
  EXPECT_EQ(term_->ProxyWaiting(), 1U);
  Resume();
  EXPECT_TRUE(Proxied().empty())
      << "no leg is asked while no fwd is there to open it";
  // The next fwd's ruleset hands that port to no proxy: the default
  // (`redirect to wan`) connects it onward, its bytes kept.
  Pause();
  Reload(Retarget(Compiled(), {{80, 1}}));
  Resume();
  Back();
  int o = AcceptFrom(origin_);
  ASSERT_GE(o, 0) << "not decided by the ruleset in force after";
  EXPECT_EQ(ReadN(o, request.size()), request);
  EXPECT_EQ(dialer_.onward_to.load(), port_);
  EXPECT_TRUE(Proxied().empty());
  SendAll(o, Text("onward"));
  EXPECT_EQ(ReadN(c, 6), Text("onward"));
  ::close(o);
  ::close(c);
  EXPECT_EQ(Count(shared_->counters.term_hold_expired), 0U);
}

TEST_F(ProxyHoldTest, ALegAskedAsTheBrokerWentWaitsForTheNext) {
  dialer_.fail_proxy = true;
  dialer_.proxy_error = ENOTCONN;
  Start(Retarget(Compiled(), {{80, port_}}));
  Pause();
  term_->SetHoldable(true);
  Resume();
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.term_held) == 1; }));
  EXPECT_EQ(Count(shared_->counters.term_connect_failed), 0U);
  Pause();
  dialer_.fail_proxy = false;
  Resume();
  Back();
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0);
  ::close(p);
  ::close(c);
}

TEST_F(ProxyHoldTest, NotHoldableABrokerThatWentIsAResetAsBefore) {
  // An fwd that handed no link (one from before): nothing keeps its
  // listeners served while it is away, so nothing waits for the next.
  dialer_.fail_proxy = true;
  dialer_.proxy_error = ENOTCONN;
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_connect_failed) == 1; }));
  EXPECT_EQ(Count(shared_->counters.term_held), 0U);
}

TEST_F(ProxyHoldTest, NoFwdBackInTimeIsAReset) {
  TermLimits tl;
  tl.proxy_hold_ns = 200'000'000;
  Start(Retarget(Compiled(), {{80, port_}}), {}, tl);
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_accepted) == 1; }));
  Away();
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_hold_expired) == 1; }));
}

TEST_F(ProxyHoldTest, UnheldWhatWaitedIsResetAndTheListenersAsBefore) {
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_accepted) == 1; }));
  Away();
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.term_held) == 1; }));
  // One more queues while held.
  int q = ConnectTo(port_);
  ASSERT_GE(q, 0);
  Pause();
  term_->Unhold();
  Resume();
  EXPECT_EQ(EndOf(c), ECONNRESET);
  EXPECT_EQ(Count(shared_->counters.term_hold_expired), 1U);
  // The queued one is accepted again, and with no broker its leg fails
  // as it did before the hold.
  SendAll(q, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  EXPECT_EQ(EndOf(q), ECONNRESET);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_connect_failed) == 1; }));
  ::close(c);
  ::close(q);
}

TEST_F(ProxyHoldTest, ARelayedConnectionGoesOnWhileHeld) {
  Start(Retarget(Compiled(), {{80, port_}}));
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto request = Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
  SendAll(c, request);
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0);
  ReadN(p, kProxyV2Fixed + 12 + 3 + 15 + request.size());
  Away();
  SendAll(p, Text("while away"));
  EXPECT_EQ(ReadN(c, 10), Text("while away"));
  SendAll(c, Text("still here"));
  EXPECT_EQ(ReadN(p, 10), Text("still here"));
  Back();
  SendAll(p, Text("back"));
  EXPECT_EQ(ReadN(c, 4), Text("back"));
  ::close(p);
  ::close(c);
}

TEST_F(ProxyHoldTest, TheListenersOfTheFwdThatWentAreDrainedThenClosed) {
  TermLimits tl;
  tl.drain_ns = 300'000'000;
  Start(Retarget(Compiled(), {{80, port_}}), {}, tl);
  Away();
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto request = Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
  SendAll(c, request);
  // The next fwd's listener, on another port; the one that queued is
  // the terminator's to drain.
  uint16_t next_port = 0;
  int next = Listen(&next_port);
  Pause();
  Reload(Retarget(Compiled(), {{80, port_}}));
  term_->Rebind(next, -1, CtMaps{.ct4 = &ct_, .ct6 = &ct_}, &dialer_,
                &drops_);
  term_->Drain({::dup(listener_)});
  EXPECT_EQ(term_->Draining(), 1U);
  Resume();
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0) << "what the old listener queued was not served";
  ::close(p);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_drained) == 1; }));
  EXPECT_TRUE(Eventually([&] {
    Pause();
    bool done = term_->Draining() == 0;
    Resume();
    return done;
  })) << "the old listener was not let go of";
  ::close(next);
}

TEST_F(ProxyHoldTest, AListenerBeingDrainedIsHeldAgainForTheNextFwd) {
  // fwd B took the hold over (its handoff: A's listener drained) and
  // went before handing its link: A's program, still attached, gives
  // A's listener the SYNs, so it is held as it was before B, neither
  // accepted on nor closed when its drain would have ended, and drained
  // anew from C's handoff.
  TermLimits tl;
  tl.drain_ns = 300'000'000;
  Start(Retarget(Compiled(), {{80, port_}}), {}, tl);
  Away();
  uint16_t b_port = 0;
  int b_listener = Listen(&b_port);
  Pause();
  term_->Rebind(b_listener, -1, CtMaps{.ct4 = &ct_, .ct6 = &ct_}, &dialer_,
                &drops_);
  term_->Drain({::dup(listener_)});
  Resume();
  Away();
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  auto request = Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
  SendAll(c, request);
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  Pause();
  EXPECT_EQ(term_->Draining(), 1U) << "closed while held";
  Resume();
  EXPECT_EQ(Count(shared_->counters.term_accepted), 0U)
      << "accepted on while held";
  // C's handoff: what A's listener queued is served.
  uint16_t c_port = 0;
  int c_listener = Listen(&c_port);
  Pause();
  term_->Rebind(c_listener, -1, CtMaps{.ct4 = &ct_, .ct6 = &ct_}, &dialer_,
                &drops_);
  term_->Drain({b_listener});
  EXPECT_EQ(term_->Draining(), 2U);
  Resume();
  int p = AcceptFrom(proxy_);
  ASSERT_GE(p, 0) << "what A's listener queued was not served";
  ::close(p);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_drained) == 1; }));
  EXPECT_TRUE(Eventually([&] {
    Pause();
    bool done = term_->Draining() == 0;
    Resume();
    return done;
  })) << "the listeners drained were not let go of";
  ::close(c_listener);
}

TEST_F(ProxyHoldTest, UnheldAListenerBeingDrainedIsDrainedAgain) {
  TermLimits tl;
  tl.drain_ns = 200'000'000;
  Start(Retarget(Compiled(), {{80, port_}}), {}, tl);
  Pause();
  term_->Drain({::dup(listener_)});
  Resume();
  Away();
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  Pause();
  EXPECT_EQ(term_->Draining(), 1U);
  term_->Unhold();
  Resume();
  EXPECT_TRUE(Eventually([&] {
    Pause();
    bool done = term_->Draining() == 0;
    Resume();
    return done;
  }));
}

TEST_F(ProxyHoldTest, AConnectionWaitsTheBoundInAllAcrossTwoFwds) {
  // A's going, then B's handoff, whose broker went as the leg was asked
  // (B died): the connection waits on, but not past the bound from the
  // first time it waited.
  TermLimits tl;
  tl.proxy_hold_ns = 600'000'000;
  Start(Retarget(Compiled(), {{80, port_}}), {}, tl);
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_accepted) == 1; }));
  Away();
  auto first = std::chrono::steady_clock::now();
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.term_held) == 1; }));
  std::this_thread::sleep_for(std::chrono::milliseconds(400));
  Pause();
  dialer_.fail_proxy = true;
  dialer_.proxy_error = ENOTCONN;
  Resume();
  Back();
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.term_held) == 2; }))
      << "B's broker that went is waited past";
  Away();
  EXPECT_EQ(EndOf(c), ECONNRESET);
  auto waited = std::chrono::steady_clock::now() - first;
  EXPECT_LT(waited, std::chrono::milliseconds(900))
      << "the second wait gave it more time than the bound";
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_hold_expired) == 1; }));
  ::close(c);
}

TEST_F(ProxyHoldTest, AnEarlyDecisionByTheRulesetBeforeIsMadeAgain) {
  // Admitted under a ruleset that hands the port to squid (decided by
  // the tuple, waiting for the name); the next handoff's drops it. The
  // bytes come after: the connection is dropped, not proxied by the
  // ruleset before.
  json rs = Retarget(Compiled(), {{80, port_}});
  auto& zone = rs["zones"]["lan"];
  json proxy = json::array();
  json dropping = json::array();
  for (const auto& r : zone["rules"]) {
    if (r["action"] == "proxy" && r["upstream"] == "squid") {
      proxy.push_back(r);
    }
    if (r["rule"] == 1) {
      json d = r;
      d["when"]["all"].erase(2);
      dropping.push_back(d);
    }
  }
  json before = rs;
  before["zones"]["lan"]["rules"] = proxy;
  before["zones"]["lan"]["rules"].push_back(zone["rules"].back());
  before["zones"]["lan"]["first_rule"] = proxy[0]["rule"];
  json after = rs;
  after["zones"]["lan"]["rules"] = dropping;
  for (const auto& r : before["zones"]["lan"]["rules"]) {
    after["zones"]["lan"]["rules"].push_back(r);
  }
  after["zones"]["lan"]["first_rule"] = dropping[0]["rule"];
  TermLimits tl;
  tl.authority_wait_ns = 2'000'000'000;
  Start(before, {}, tl);
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_accepted) == 1; }));
  Pause();
  Reload(after);
  Resume();
  Back();
  SendAll(c, Text("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"));
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Proxied().empty()) << "proxied by the ruleset before";
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.term_denied) == 1; }));
}

TEST(L7KernelDialer, BothLegsComeFromFwd) {
  // f-l7 connects nothing itself: the onward leg and the proxy leg are
  // fwd's, and a TIME_WAIT fwd destroyed on the way is counted.
  struct Broker : SocketBroker {
    auto Onward(const Tuple& flow) -> std::expected<OpenedLeg, int> override {
      onward = flow;
      return OpenedLeg{
          .fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                         0),
          .tw_destroyed = true};
    }
    auto Proxy(const Tuple& flow, const ProxyAddr& up)
        -> std::expected<int, int> override {
      proxy_flow = flow;
      proxy = up;
      return std::unexpected(EPERM);
    }
    Tuple onward;
    Tuple proxy_flow;
    ProxyAddr proxy;
  } broker;
  Counters counters;
  KernelDialer dialer(&broker, &counters);
  Tuple flow;
  flow.family = kFamilyIpv4;
  flow.saddr = testing::V4(192, 168, 1, 20);
  flow.daddr = testing::V4(203, 0, 113, 9);
  flow.sport = 40000;
  flow.dport = 443;
  auto fd = dialer.Onward(flow);
  ASSERT_TRUE(fd);
  ::close(*fd);
  EXPECT_EQ(broker.onward.sport, 40000);
  EXPECT_EQ(counters.term_tw_destroyed.load(), 1U);
  Upstream up;
  up.name = "squid";
  up.family = kFamilyIpv4;
  up.addr = testing::V4(10, 0, 2, 5);
  up.port = 3128;
  auto refused = dialer.ToProxy(flow, up);
  ASSERT_FALSE(refused);
  EXPECT_EQ(refused.error(), EPERM);
  EXPECT_EQ(broker.proxy.port, 3128);
  EXPECT_EQ(broker.proxy.addr, up.addr);
  EXPECT_EQ(broker.proxy_flow.dport, 443);
}

TEST(L7KernelDialer, NoBrokerNoConnection) {
  Counters counters;
  KernelDialer dialer(nullptr, &counters);
  Tuple flow;
  flow.family = kFamilyIpv4;
  auto fd = dialer.Onward(flow);
  ASSERT_FALSE(fd);
  EXPECT_EQ(fd.error(), ENOTCONN);
  EXPECT_EQ(dialer.ToProxy(flow, Upstream{}).error(), ENOTCONN);
}

TEST(L7Terminate, TheTupleOfAnAcceptedConnection) {
  sockaddr_storage peer{};
  sockaddr_storage local{};
  SockaddrOf(kFamilyIpv4, testing::V4(10, 0, 0, 2), 40000, &peer);
  SockaddrOf(kFamilyIpv4, testing::V4(203, 0, 113, 9), 443, &local);
  Tuple t;
  ASSERT_TRUE(TupleOfAccepted(peer, local, &t));
  EXPECT_EQ(t.family, kFamilyIpv4);
  EXPECT_EQ(t.saddr, testing::V4(10, 0, 0, 2));
  EXPECT_EQ(t.daddr, testing::V4(203, 0, 113, 9));
  EXPECT_EQ(t.sport, 40000);
  EXPECT_EQ(t.dport, 443);
  SockaddrOf(kFamilyIpv6, testing::V6(0x2001, 2), 40000, &peer);
  SockaddrOf(kFamilyIpv6, testing::V6(0x2001, 9), 80, &local);
  ASSERT_TRUE(TupleOfAccepted(peer, local, &t));
  EXPECT_EQ(t.family, kFamilyIpv6);
  EXPECT_EQ(t.daddr, testing::V6(0x2001, 9));
  // Mixed families are no connection.
  SockaddrOf(kFamilyIpv4, testing::V4(10, 0, 0, 2), 1, &peer);
  EXPECT_FALSE(TupleOfAccepted(peer, local, &t));
}

// Gateway API passthrough (f/l7/gateway.h): a listener standing in for
// a Gateway's node port, two local servers for two backends, and a
// dialer that connects a backend's endpoint to the server of its port.
class GatewayDialer : public Dialer {
 public:
  auto Onward(const Tuple& /*flow*/) -> std::expected<int, int> override {
    return std::unexpected(EPERM);
  }
  auto ToProxy(const Tuple& /*flow*/, const Upstream& /*up*/)
      -> std::expected<int, int> override {
    return std::unexpected(EPERM);
  }
  auto ToBackend(const Tuple& flow, const ProxyAddr& to)
      -> std::expected<int, int> override {
    {
      std::lock_guard lock(mu);
      asked.push_back(to.port);
      from_port = flow.dport;
    }
    if (refuse) {
      return std::unexpected(kBackendRefused);
    }
    if (gone) {
      // fwd's end of the broker pair closed as the leg was asked.
      return std::unexpected(ENOTCONN);
    }
    LocalDialer d;
    return d.Start(to.port);
  }
  auto Asked() -> std::vector<uint16_t> {
    std::lock_guard lock(mu);
    return asked;
  }
  bool refuse = false;
  std::atomic<bool> gone{false};
  std::mutex mu;
  std::vector<uint16_t> asked;
  uint16_t from_port = 0;
};

class GatewayTerminatorTest : public ::testing::Test {
 protected:
  void SetUp() override {
    listener_ = Listen(&port_);
    one_ = Listen(&one_port_);
    two_ = Listen(&two_port_);
  }

  void TearDown() override {
    stop_.store(true);
    if (thread_.joinable()) {
      thread_.join();
    }
    term_.reset();
    for (int fd : {listener_, one_, two_}) {
      ::close(fd);
    }
  }

  /// The routes: `one.example.test` to the first server, any other name
  /// under `example.test` split 3:1 between the two, `nothing.test` to
  /// a share with no endpoint, and the rest reset.
  auto Routes() -> json {
    auto ep = [](uint16_t port) {
      return json{{"address", "127.0.0.1"}, {"port", port}};
    };
    return json{
        {"v", 1},
        {"listeners",
         {{{"port", port_},
           {"name", "app/gw:443"},
           {"routes",
            {{{"route", "app/one"},
              {"host", "one.example.test"},
              {"backends",
               {{{"weight", 1}, {"endpoints", {ep(one_port_)}}}}}},
             {{"route", "app/split"},
              {"host", "*.example.test"},
              {"backends",
               {{{"weight", 3}, {"endpoints", {ep(one_port_)}}},
                {{"weight", 1}, {"endpoints", {ep(two_port_)}}}}}},
             {{"route", "app/none"},
              {"host", "nothing.test"},
              {"backends", {{{"weight", 1}}}}},
             {{"route", ""}, {"host", "*"}, {"backends", json::array()}}}}}}}};
  }

  void Start(const json& routes, Limits limits = {},
             TermLimits term_limits = {}) {
    shared_ = std::make_unique<Shared>(limits);
    term_ = std::make_unique<Terminator>(shared_.get(), term_limits);
    term_->SetDraw([this] { return draws_.fetch_add(uint64_t{1} << 32); });
    term_->SetGateway({{.fd = listener_, .port = port_}}, Config(routes),
                      &dialer_);
    Resume();
  }

  static auto Config(const json& routes)
      -> std::shared_ptr<const GatewayConfig> {
    auto cfg = ParseGatewayConfig(routes);
    EXPECT_TRUE(cfg.has_value()) << cfg.error();
    return cfg ? std::make_shared<const GatewayConfig>(std::move(*cfg))
               : nullptr;
  }

  /// The terminator's thread stopped, so that it may be called.
  void Pause() {
    stop_.store(true);
    thread_.join();
    stop_.store(false);
  }

  void Resume() {
    thread_ = std::thread([this] {
      while (!stop_.load()) {
        term_->Turn(10);
      }
    });
  }

  /// The gateway as f-l7 holds it while fwd is away (`dialer` null) or
  /// as the next fwd hands it.
  void Regate(const json& routes, Dialer* dialer) {
    Pause();
    term_->SetGateway({{.fd = listener_, .port = port_}}, Config(routes),
                      dialer);
    Resume();
  }

  /// A client to the listener sending a ClientHello for `name`; the
  /// backend server's end of it when one is reached, else -1.
  auto Through(std::string_view name, int* client) -> int {
    *client = ConnectTo(port_);
    if (*client < 0) {
      return -1;
    }
    SendAll(*client, testing::TypicalHello(name));
    return -1;
  }

  static auto Eventually(const std::function<bool()>& cond) -> bool {
    for (int i = 0; i < 200; ++i) {
      if (cond()) {
        return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return cond();
  }

  static auto Count(const std::atomic<uint64_t>& c) -> uint64_t {
    return c.load();
  }

  uint16_t port_ = 0;
  uint16_t one_port_ = 0;
  uint16_t two_port_ = 0;
  int listener_ = -1;
  int one_ = -1;
  int two_ = -1;
  GatewayDialer dialer_;
  std::atomic<uint64_t> draws_{0};
  std::unique_ptr<Shared> shared_;
  std::unique_ptr<Terminator> term_;
  std::thread thread_;
  std::atomic<bool> stop_{false};
};

TEST_F(GatewayTerminatorTest, ANameGoesToItsRoutesBackendBytesUnchanged) {
  Start(Routes());
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  int b = AcceptFrom(one_);
  ASSERT_GE(b, 0) << "the route's backend was not connected to";
  // The ClientHello arrives as the client sent it: no header, nothing
  // rewritten.
  auto hello = testing::TypicalHello("one.example.test");
  EXPECT_EQ(ReadN(b, hello.size()), hello);
  // Both ways, then a half-close passed on.
  SendAll(b, Text("server says"));
  EXPECT_EQ(ReadN(c, 11), Text("server says"));
  SendAll(c, Text("client says"));
  EXPECT_EQ(ReadN(b, 11), Text("client says"));
  ::shutdown(c, SHUT_WR);
  EXPECT_EQ(EndOf(b), 0);
  ::close(b);
  EXPECT_EQ(EndOf(c), 0);
  ::close(c);
  EXPECT_EQ(dialer_.from_port, port_)
      << "fwd is asked by the listener's node port";
  EXPECT_TRUE(Eventually([&] {
    return Count(shared_->counters.gw_routed) == 1 &&
           Count(shared_->counters.gw_accepted) == 1;
  }));
}

TEST_F(GatewayTerminatorTest, AWildcardSplitsByWeight) {
  Start(Routes());
  // Draws step through the four slots of 3:1: three to the first
  // server, one to the second, per four connections.
  std::map<uint16_t, int> got;
  for (int i = 0; i < 8; ++i) {
    int c = -1;
    Through(std::format("n{}.example.test", i), &c);
    ASSERT_GE(c, 0);
    ASSERT_TRUE(Eventually([&] { return dialer_.Asked().size() ==
                                        static_cast<size_t>(i + 1); }));
    uint16_t to = dialer_.Asked().back();
    int b = AcceptFrom(to == one_port_ ? one_ : two_);
    ASSERT_GE(b, 0);
    got[to]++;
    ::close(b);
    ::close(c);
  }
  EXPECT_EQ(got[one_port_], 6);
  EXPECT_EQ(got[two_port_], 2);
}

TEST_F(GatewayTerminatorTest, ANameNoRouteTakesIsResetNotHeld) {
  Start(Routes());
  for (std::string_view name : {"other.test", "example.test"}) {
    int c = -1;
    Through(name, &c);
    ASSERT_GE(c, 0);
    EXPECT_EQ(EndOf(c), ECONNRESET) << name;
    ::close(c);
  }
  EXPECT_TRUE(dialer_.Asked().empty());
  EXPECT_EQ(Count(shared_->counters.gw_no_route), 2u);
}

TEST_F(GatewayTerminatorTest, AListenerWithoutRoutesResets) {
  auto routes = Routes();
  routes["listeners"][0]["routes"] = json::array();
  Start(routes);
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
}

TEST_F(GatewayTerminatorTest, AShareWithNoEndpointResets) {
  Start(Routes());
  int c = -1;
  Through("nothing.test", &c);
  ASSERT_GE(c, 0);
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_EQ(Count(shared_->counters.gw_no_backend), 1u);
}

TEST_F(GatewayTerminatorTest, ALegFwdRefusesResets) {
  dialer_.refuse = true;
  Start(Routes());
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_EQ(Count(shared_->counters.gw_refused), 1u);
}

TEST_F(GatewayTerminatorTest, NoHelloBeforeTheDeadlineIsAReset) {
  Limits limits;
  limits.hello_timeout_ns = 200'000'000;
  Start(Routes(), limits);
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_EQ(Count(shared_->counters.gw_deadline), 1u);
}

TEST_F(GatewayTerminatorTest, NoGatewayNoConnection) {
  Start(Routes());
  Pause();
  // No routes: a connection already queued is reset when its hello
  // comes.
  term_->SetGateway({{.fd = listener_, .port = port_}}, nullptr, nullptr);
  Resume();
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
}

// fwd started again: f-l7 holds the listeners, with the routes and no
// dialer, until the next fwd hands them back.

TEST_F(GatewayTerminatorTest, HeldListenersQueueUntilTheNextFwdServesThem) {
  Start(Routes());
  Regate(Routes(), nullptr);
  int c = -1;
  // The kernel completes the handshake and queues it: no reset.
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  EXPECT_EQ(Count(shared_->counters.gw_accepted), 0u)
      << "nothing is accepted on a held listener";
  EXPECT_TRUE(dialer_.Asked().empty());
  Regate(Routes(), &dialer_);
  int b = AcceptFrom(one_);
  ASSERT_GE(b, 0) << "the queued connection was not served";
  auto hello = testing::TypicalHello("one.example.test");
  EXPECT_EQ(ReadN(b, hello.size()), hello);
  SendAll(b, Text("late"));
  EXPECT_EQ(ReadN(c, 4), Text("late"));
  ::close(b);
  ::close(c);
}

TEST_F(GatewayTerminatorTest, AHelloReadWhileHeldIsRoutedByTheNextRoutes) {
  Start(Routes());
  int c = ConnectTo(port_);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(Eventually(
      [&] { return Count(shared_->counters.gw_accepted) == 1; }));
  Regate(Routes(), nullptr);
  SendAll(c, testing::TypicalHello("one.example.test"));
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.gw_held) == 1; }));
  Pause();
  EXPECT_EQ(term_->GatewayWaiting(), 1u);
  Resume();
  EXPECT_TRUE(dialer_.Asked().empty())
      << "no route is decided by the routes of the fwd that went";
  // The next fwd's routes send the name to the second server.
  auto next = Routes();
  next["listeners"][0]["routes"][0]["backends"][0]["endpoints"][0]["port"] =
      two_port_;
  Regate(next, &dialer_);
  int b = AcceptFrom(two_);
  ASSERT_GE(b, 0) << "not routed by the routes handed after";
  auto hello = testing::TypicalHello("one.example.test");
  EXPECT_EQ(ReadN(b, hello.size()), hello);
  ::close(b);
  ::close(c);
  EXPECT_EQ(dialer_.Asked(), std::vector<uint16_t>{two_port_});
  EXPECT_EQ(Count(shared_->counters.gw_hold_expired), 0u);
}

TEST_F(GatewayTerminatorTest, ALegAskedAsTheBrokerWentWaitsForTheNext) {
  dialer_.gone.store(true);
  Start(Routes());
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.gw_held) == 1; }));
  EXPECT_EQ(Count(shared_->counters.term_connect_failed), 0u);
  dialer_.gone.store(false);
  Regate(Routes(), &dialer_);
  int b = AcceptFrom(one_);
  ASSERT_GE(b, 0);
  auto hello = testing::TypicalHello("one.example.test");
  EXPECT_EQ(ReadN(b, hello.size()), hello);
  ::close(b);
  ::close(c);
}

TEST_F(GatewayTerminatorTest, NoFwdBackInTimeIsAReset) {
  TermLimits tl;
  tl.gateway_hold_ns = 200'000'000;
  dialer_.gone.store(true);
  Start(Routes(), {}, tl);
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
  EXPECT_TRUE(Eventually(
      [&] { return Count(shared_->counters.gw_hold_expired) == 1; }));
}

TEST_F(GatewayTerminatorTest, TheGatewayDroppedResetsWhatWaited) {
  dialer_.gone.store(true);
  Start(Routes());
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  ASSERT_TRUE(
      Eventually([&] { return Count(shared_->counters.gw_held) == 1; }));
  Pause();
  term_->SetGateway({}, nullptr, nullptr);
  Resume();
  EXPECT_EQ(EndOf(c), ECONNRESET);
  ::close(c);
}

TEST_F(GatewayTerminatorTest, ARelayedConnectionGoesOnWhileHeld) {
  Start(Routes());
  int c = -1;
  Through("one.example.test", &c);
  ASSERT_GE(c, 0);
  int b = AcceptFrom(one_);
  ASSERT_GE(b, 0);
  auto hello = testing::TypicalHello("one.example.test");
  EXPECT_EQ(ReadN(b, hello.size()), hello);
  Regate(Routes(), nullptr);
  SendAll(b, Text("while away"));
  EXPECT_EQ(ReadN(c, 10), Text("while away"));
  SendAll(c, Text("still here"));
  EXPECT_EQ(ReadN(b, 10), Text("still here"));
  Regate(Routes(), &dialer_);
  SendAll(b, Text("back"));
  EXPECT_EQ(ReadN(c, 4), Text("back"));
  ::close(b);
  ::close(c);
}

TEST(L7Terminate, OnlyAPairThatWentIsTheBrokerGone) {
  EXPECT_TRUE(BrokerGone(ENOTCONN));
  EXPECT_TRUE(BrokerGone(EPIPE));
  EXPECT_TRUE(BrokerGone(ECONNRESET));
  EXPECT_FALSE(BrokerGone(kBackendRefused));
  EXPECT_FALSE(BrokerGone(ETIMEDOUT));
  EXPECT_FALSE(BrokerGone(ECONNREFUSED));
  EXPECT_FALSE(BrokerGone(ENETUNREACH));
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
