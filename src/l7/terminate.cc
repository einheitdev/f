/// @file terminate.cc
/// @brief f-l7's terminated connections for `proxy to`
/// (f/l7/terminate.h).

#include "f/l7/terminate.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <random>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <utility>

#include "f/l7/facts.h"
#include "f/l7/proxy_v2.h"

namespace f::l7 {

namespace {

constexpr uint64_t kNsPerSec = 1'000'000'000;
constexpr uint64_t kNsPerMs = 1'000'000;
// The listeners' tags: connections are numbered from 1, shifted past
// the side bit.
constexpr uint64_t kTagListen4 = 0;
constexpr uint64_t kTagListen6 = 1;
constexpr uint64_t kSideUp = 1;
// A Gateway listener's tag: this bit and its index. Connections never
// number this high.
constexpr uint64_t kTagGateway = uint64_t{1} << 63;
// A listener of an fwd that went (`Drain`): this bit and its index.
constexpr uint64_t kTagDrain = uint64_t{1} << 62;
constexpr int kMaxEvents = 64;
// Connections taken from one listener per turn at most.
constexpr int kAcceptBurst = 64;
// Reads per side per event at most, so one busy flow cannot starve the
// others of the worker.
constexpr int kReadsPerEvent = 8;
constexpr uint64_t kSweepNs = 50 * kNsPerMs;
// TCP's own: tcp_states.h's TCP_TIME_WAIT is not this header's.

auto MonoNs() -> uint64_t {
  timespec ts{};
  ::clock_gettime(CLOCK_MONOTONIC, &ts);
  return (static_cast<uint64_t>(ts.tv_sec) * kNsPerSec) +
         static_cast<uint64_t>(ts.tv_nsec);
}

void NoDelay(int fd) {
  int one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

/// Closes `fd` with a RST when `reset`, else with a FIN.
void CloseSocket(int fd, bool reset) {
  if (fd < 0) {
    return;
  }
  if (reset) {
    linger l{.l_onoff = 1, .l_linger = 0};
    ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
  }
  ::close(fd);
}

/// The name a proxy is told the client asked for: the SNI, else the
/// Host, when valid.
auto AuthorityOf(const Facts& facts) -> std::string {
  if (facts.sni_status == FieldStatus::kValid) {
    return facts.sni;
  }
  if (facts.host_status == FieldStatus::kValid) {
    return facts.host;
  }
  return {};
}

void Bump(std::atomic<uint64_t>& c) {
  c.fetch_add(1, std::memory_order_relaxed);
}

}  // namespace

auto SockaddrOf(uint8_t family, const decltype(Tuple::saddr)& addr,
                uint16_t port, sockaddr_storage* out) -> socklen_t {
  *out = sockaddr_storage{};
  if (family == kFamilyIpv4) {
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    std::memcpy(&sin.sin_addr, addr.data(), 4);
    std::memcpy(out, &sin, sizeof(sin));
    return sizeof(sin);
  }
  if (family == kFamilyIpv6) {
    sockaddr_in6 sin6{};
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(port);
    std::memcpy(&sin6.sin6_addr, addr.data(), 16);
    std::memcpy(out, &sin6, sizeof(sin6));
    return sizeof(sin6);
  }
  return 0;
}

auto TupleOfAccepted(const sockaddr_storage& peer,
                     const sockaddr_storage& local, Tuple* out) -> bool {
  *out = Tuple{};
  if (peer.ss_family == AF_INET && local.ss_family == AF_INET) {
    sockaddr_in p{};
    sockaddr_in l{};
    std::memcpy(&p, &peer, sizeof(p));
    std::memcpy(&l, &local, sizeof(l));
    out->family = kFamilyIpv4;
    std::memcpy(out->saddr.data(), &p.sin_addr, 4);
    std::memcpy(out->daddr.data(), &l.sin_addr, 4);
    out->sport = ntohs(p.sin_port);
    out->dport = ntohs(l.sin_port);
    return true;
  }
  if (peer.ss_family == AF_INET6 && local.ss_family == AF_INET6) {
    sockaddr_in6 p{};
    sockaddr_in6 l{};
    std::memcpy(&p, &peer, sizeof(p));
    std::memcpy(&l, &local, sizeof(l));
    out->family = kFamilyIpv6;
    std::memcpy(out->saddr.data(), &p.sin6_addr, 16);
    std::memcpy(out->daddr.data(), &l.sin6_addr, 16);
    out->sport = ntohs(p.sin6_port);
    out->dport = ntohs(l.sin6_port);
    return true;
  }
  return false;
}

auto BrokerGone(int error) -> bool {
  return error == ENOTCONN || error == EPIPE || error == ECONNRESET;
}

KernelDialer::KernelDialer(SocketBroker* broker, Counters* counters)
    : broker_(broker), counters_(counters) {}

auto KernelDialer::Onward(const Tuple& flow) -> std::expected<int, int> {
  if (broker_ == nullptr) {
    return std::unexpected(ENOTCONN);
  }
  auto leg = broker_->Onward(flow);
  if (!leg) {
    return std::unexpected(leg.error());
  }
  if (leg->tw_destroyed) {
    Bump(counters_->term_tw_destroyed);
  }
  NoDelay(leg->fd);
  return leg->fd;
}

auto KernelDialer::ToProxy(const Tuple& flow, const Upstream& up)
    -> std::expected<int, int> {
  if (broker_ == nullptr) {
    return std::unexpected(ENOTCONN);
  }
  auto fd = broker_->Proxy(
      flow, ProxyAddr{.family = up.family, .addr = up.addr, .port = up.port});
  if (fd) {
    NoDelay(*fd);
  }
  return fd;
}

auto KernelDialer::ToBackend(const Tuple& flow, const ProxyAddr& to)
    -> std::expected<int, int> {
  if (broker_ == nullptr) {
    return std::unexpected(ENOTCONN);
  }
  auto fd = broker_->Backend(flow, to);
  if (fd) {
    NoDelay(*fd);
  }
  return fd;
}

Terminator::Terminator(Shared* shared, TermLimits limits, Clock clock)
    : shared_(shared), limits_(limits), clock_(std::move(clock)) {
  epfd_ = ::epoll_create1(EPOLL_CLOEXEC);
}

Terminator::~Terminator() {
  for (auto& [id, c] : conns_) {
    (void)id;
    CloseSocket(c.client, true);
    CloseSocket(c.up, true);
    if (c.pended) {
      shared_->Unpend(c.flow.family, c.flow.saddr);
    }
    shared_->counters.term_open.fetch_sub(1, std::memory_order_relaxed);
  }
  conns_.clear();
  for (const auto& d : drain_) {
    ::close(d.fd);
  }
  if (epfd_ >= 0) {
    ::close(epfd_);
  }
}

auto Terminator::Now() const -> uint64_t {
  return clock_ ? clock_() : MonoNs();
}

void Terminator::Rebind(int listen4, int listen6, CtMaps maps,
                        Dialer* dialer, DropSink* drops) {
  Listening(false);
  listen4_ = listen4;
  listen6_ = listen6;
  maps_ = maps;
  dialer_ = dialer;
  drops_ = drops;
  bool held = std::exchange(holding_, false);
  Listening(true);
  if (held) {
    ResumeDrains();
  }
  if (dialer == nullptr) {
    return;
  }
  // What waited for a broker is decided now, by the ruleset in force
  // and this one's.
  uint64_t now = Now();
  std::vector<uint64_t> waiting;
  for (const auto& [id, c] : conns_) {
    if (c.phase == Phase::kAwait && c.gw_port == 0) {
      waiting.push_back(id);
    }
  }
  for (uint64_t id : waiting) {
    if (Conn* c = Find(id); c != nullptr) {
      Redecide(*c, now);
    }
  }
}

void Terminator::Listening(bool on) {
  if (on == listening_) {
    return;
  }
  for (auto [fd, tag] : {std::pair{listen4_, kTagListen4},
                         std::pair{listen6_, kTagListen6}}) {
    if (fd < 0) {
      continue;
    }
    if (!on) {
      ::epoll_ctl(epfd_, EPOLL_CTL_DEL, fd, nullptr);
      continue;
    }
    // Accept takes a burst, which a blocking listener would hang on.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): fcntl(2).
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u64 = tag;
    ::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev);
  }
  listening_ = on;
}

void Terminator::Hold() {
  // The kernel queues what comes until a broker is there to serve it,
  // on the listeners being drained too: the program held may be the
  // one that gives them SYNs.
  Listening(false);
  for (const auto& d : drain_) {
    ::epoll_ctl(epfd_, EPOLL_CTL_DEL, d.fd, nullptr);
  }
  dialer_ = nullptr;
  holding_ = true;
}

void Terminator::Unhold() {
  holding_ = false;
  std::vector<uint64_t> waiting;
  for (const auto& [id, c] : conns_) {
    if (c.phase == Phase::kAwait && c.gw_port == 0) {
      waiting.push_back(id);
    }
  }
  for (uint64_t id : waiting) {
    if (Conn* c = Find(id); c != nullptr) {
      Bump(shared_->counters.term_hold_expired);
      End(*c, true);
    }
  }
  Listening(true);
  ResumeDrains();
}

void Terminator::Drain(const std::vector<int>& listeners) {
  uint64_t until = Now() + limits_.drain_ns;
  for (int fd : listeners) {
    if (fd >= 0) {
      drain_.push_back({.fd = fd, .until_ns = until});
    }
  }
  if (!holding_) {
    WatchDrains();
  }
}

void Terminator::ResumeDrains() {
  uint64_t until = Now() + limits_.drain_ns;
  for (auto& d : drain_) {
    d.until_ns = until;
  }
  WatchDrains();
}

void Terminator::WatchDrains() {
  for (size_t i = 0; i < drain_.size(); ++i) {
    int fd = drain_[i].fd;
    ::epoll_ctl(epfd_, EPOLL_CTL_DEL, fd, nullptr);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): fcntl(2).
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u64 = kTagDrain | i;
    ::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev);
  }
}

auto Terminator::ProxyWaiting() const -> size_t {
  return static_cast<size_t>(
      std::ranges::count_if(conns_, [](const auto& kv) {
        return kv.second.phase == Phase::kAwait && kv.second.gw_port == 0;
      }));
}

void Terminator::AwaitLeg(Conn& c, uint64_t now) {
  // The bound is the connection's, from the first time it waited: an
  // fwd that went again after deciding it gives it no more time.
  if (c.hold_until_ns == 0) {
    c.hold_until_ns = now + limits_.proxy_hold_ns;
  } else if (now >= c.hold_until_ns) {
    Bump(shared_->counters.term_hold_expired);
    End(c, true);
    return;
  }
  if (c.phase != Phase::kAwait) {
    Bump(shared_->counters.term_held);
  }
  c.phase = Phase::kAwait;
  c.deadline_ns = c.hold_until_ns;
  Update(c);
}

auto Terminator::ActsAtOnce(const Decision& early, const ZoneRules& zone,
                            const Policy& policy) -> bool {
  if (early.state != State::kTerminate) {
    return true;
  }
  const Rule& rule = zone.rules.at(early.position);
  auto up = policy.ruleset.upstreams.find(rule.upstream);
  return up != policy.ruleset.upstreams.end() && up->second.transparent;
}

void Terminator::Redecide(Conn& c, uint64_t now) {
  c.phase = Phase::kPeek;
  auto policy = shared_->GetPolicy();
  const ZoneRules* zone = nullptr;
  if (policy) {
    auto z = policy->ruleset.zones.find(c.zone_id);
    if (z != policy->ruleset.zones.end()) {
      zone = &z->second;
    }
  }
  if (zone == nullptr) {
    // The zone is no longer held for Layer 7: nothing to decide it by.
    Bump(shared_->counters.term_unverified);
    End(c, true);
    return;
  }
  FlowView view;
  view.wire = c.flow;
  view.tail = c.tail;
  c.early = DecideEarly(*zone, view, policy->tables);
  c.early_of = policy;
  auto r = ExtractFacts(c.head);
  if (r.status == Extraction::kDone || c.client_eof ||
      c.head.size() >= kHeadMax) {
    Decide(c, false, now);
    return;
  }
  if (c.early && ActsAtOnce(*c.early, *zone, *policy)) {
    Act(c, *c.early, FinalFacts(c.head).facts, *zone, now);
    return;
  }
  // The bytes the rules now need, or the name for a header, are read
  // from here as from a connection just accepted.
  c.deadline_ns = now + (c.early ? limits_.authority_wait_ns
                                 : shared_->GetLimits().hello_timeout_ns);
  Update(c);
}

void Terminator::SetGateway(std::vector<GatewayListen> listeners,
                            std::shared_ptr<const GatewayConfig> config,
                            Dialer* dialer) {
  for (const auto& l : gw_listen_) {
    if (l.fd >= 0) {
      ::epoll_ctl(epfd_, EPOLL_CTL_DEL, l.fd, nullptr);
    }
  }
  // Held: routes and no dialer.
  bool held = dialer == nullptr && config != nullptr;
  gw_listen_ = std::move(listeners);
  for (size_t i = 0; i < gw_listen_.size(); ++i) {
    int fd = gw_listen_[i].fd;
    // Held, the listeners are accepted on by none, so the kernel queues
    // what comes until a broker is there to serve it.
    if (fd < 0 || held) {
      continue;
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): fcntl(2).
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u64 = kTagGateway | i;
    ::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev);
  }
  gw_ = std::move(config);
  gw_dialer_ = dialer;
  if (held) {
    return;
  }
  // What waited for a dialer is decided now, by these routes; with no
  // gateway at all, reset.
  uint64_t now = Now();
  std::vector<uint64_t> waiting;
  for (const auto& [id, c] : conns_) {
    if (c.phase == Phase::kAwait && c.gw_port != 0) {
      waiting.push_back(id);
    }
  }
  for (uint64_t id : waiting) {
    Conn* c = Find(id);
    if (c == nullptr) {
      continue;
    }
    if (dialer == nullptr) {
      Bump(shared_->counters.gw_hold_expired);
      End(*c, true);
      continue;
    }
    c->phase = Phase::kPeek;
    DecideGateway(*c, false, now);
  }
}

auto Terminator::GatewayWaiting() const -> size_t {
  return static_cast<size_t>(
      std::ranges::count_if(conns_, [](const auto& kv) {
        return kv.second.phase == Phase::kAwait && kv.second.gw_port != 0;
      }));
}

void Terminator::AwaitDialer(Conn& c, uint64_t now) {
  if (c.phase != Phase::kAwait) {
    Bump(shared_->counters.gw_held);
  }
  c.phase = Phase::kAwait;
  c.deadline_ns = now + limits_.gateway_hold_ns;
  Update(c);
}

void Terminator::Turn(int timeout_ms) {
  std::array<epoll_event, kMaxEvents> events{};
  int n = ::epoll_wait(epfd_, events.data(), kMaxEvents, timeout_ms);
  uint64_t now = Now();
  for (int i = 0; i < n; ++i) {
    const epoll_event& ev = events.at(static_cast<size_t>(i));
    uint64_t tag = ev.data.u64;
    if (tag == kTagListen4 || tag == kTagListen6) {
      Accept(tag == kTagListen4 ? listen4_ : listen6_);
      continue;
    }
    if ((tag & kTagGateway) != 0) {
      size_t i = tag & ~kTagGateway;
      if (i < gw_listen_.size()) {
        Accept(gw_listen_[i].fd, gw_listen_[i].port);
      }
      continue;
    }
    if ((tag & kTagDrain) != 0) {
      size_t i = tag & ~kTagDrain;
      if (i < drain_.size()) {
        uint64_t before = shared_->counters.term_accepted.load();
        Accept(drain_[i].fd);
        shared_->counters.term_drained.fetch_add(
            shared_->counters.term_accepted.load() - before,
            std::memory_order_relaxed);
      }
      continue;
    }
    Conn* c = Find(tag >> 1);
    if (c == nullptr) {
      continue;
    }
    if ((tag & kSideUp) != 0) {
      OnUp(*c, ev.events, now);
    } else {
      OnClient(*c, ev.events, now);
    }
  }
  if (now - last_sweep_ >= kSweepNs) {
    Sweep(now);
    last_sweep_ = now;
  }
}

auto Terminator::Find(uint64_t id) -> Conn* {
  auto it = conns_.find(id);
  return it == conns_.end() ? nullptr : &it->second;
}

void Terminator::Accept(int listener, uint16_t gw_port) {
  if (listener < 0) {
    return;
  }
  for (int i = 0; i < kAcceptBurst; ++i) {
    sockaddr_storage peer{};
    socklen_t plen = sizeof(peer);
    // accept4(2) and getsockname(2) take the generic address.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-reinterpret-cast)
    int fd = ::accept4(listener, reinterpret_cast<sockaddr*>(&peer), &plen,
                       SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      return;
    }
    sockaddr_storage local{};
    socklen_t llen = sizeof(local);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &llen);
    // NOLINTEND(cppcoreguidelines-pro-type-reinterpret-cast)
    Bump(gw_port != 0 ? shared_->counters.gw_accepted
                      : shared_->counters.term_accepted);
    Tuple flow;
    if (!TupleOfAccepted(peer, local, &flow)) {
      Bump(shared_->counters.term_unverified);
      CloseSocket(fd, true);
      continue;
    }
    if (gw_port != 0) {
      AdmitGateway(fd, flow, gw_port, Now());
      continue;
    }
    Admit(fd, flow, Now());
  }
}

void Terminator::Admit(int fd, const Tuple& flow, uint64_t now) {
  Counters& cnt = shared_->counters;
  // Only a flow the datapath terminated: a TERMINATE entry for its
  // tuple, which names the zone (`l7_base`). Anything else that reached
  // the listener (a connection to its own loopback address) is not
  // one.
  ConnValue v{};
  std::array<uint8_t, sizeof(ConnKey6)> key{};
  CtMap* map = flow.family == kFamilyIpv4 ? maps_.ct4 : maps_.ct6;
  if (map == nullptr || !map->Lookup(KeyBytes(flow, &key), &v) ||
      v.l7_state != static_cast<uint8_t>(State::kTerminate)) {
    Bump(cnt.term_unverified);
    CloseSocket(fd, true);
    return;
  }
  auto policy = shared_->GetPolicy();
  const ZoneRules* zone = nullptr;
  if (policy) {
    auto z = policy->ruleset.zones.find(v.l7_base);
    if (z != policy->ruleset.zones.end()) {
      zone = &z->second;
    }
  }
  if (zone == nullptr) {
    Bump(cnt.term_unverified);
    CloseSocket(fd, true);
    return;
  }
  if (conns_.size() >= limits_.max_conns) {
    Bump(cnt.term_capped);
    CloseSocket(fd, true);
    return;
  }
  if (shared_->TryPend(flow.family, flow.saddr) != Shared::Pend::kOk) {
    Bump(cnt.term_capped);
    CloseSocket(fd, true);
    return;
  }
  NoDelay(fd);
  uint64_t id = next_id_++;
  Conn& c = conns_[id];
  cnt.term_open.fetch_add(1, std::memory_order_relaxed);
  c.id = id;
  c.client = fd;
  c.flow = flow;
  c.zone_id = v.l7_base;
  c.tail = v.l7_copies;
  c.pended = true;
  c.deadline_ns = now + shared_->GetLimits().hello_timeout_ns;
  FlowView view;
  view.wire = flow;
  view.tail = c.tail;
  c.early = DecideEarly(*zone, view, policy->tables);
  c.early_of = policy;
  if (c.early) {
    // Decided by the tuple alone (dropped or connected onward now, its
    // bytes read when they come), or to a transparent proxy (no header,
    // so no name to wait for).
    if (ActsAtOnce(*c.early, *zone, *policy)) {
      Act(c, *c.early, Facts{}, *zone, now);
      return;
    }
    // To a proxy: the name for its header, if it comes soon.
    c.deadline_ns = now + limits_.authority_wait_ns;
  }
  Update(c);
}

void Terminator::AdmitGateway(int fd, const Tuple& flow, uint16_t port,
                              uint64_t now) {
  Counters& cnt = shared_->counters;
  // As a terminated connection: the caps the park's waiting flows are
  // held to, then the name read before anything is decided.
  if (conns_.size() >= limits_.max_conns ||
      shared_->TryPend(flow.family, flow.saddr) != Shared::Pend::kOk) {
    Bump(cnt.term_capped);
    CloseSocket(fd, true);
    return;
  }
  NoDelay(fd);
  uint64_t id = next_id_++;
  Conn& c = conns_[id];
  cnt.term_open.fetch_add(1, std::memory_order_relaxed);
  c.id = id;
  c.client = fd;
  c.flow = flow;
  c.gw_port = port;
  c.pended = true;
  c.deadline_ns = now + shared_->GetLimits().hello_timeout_ns;
  Update(c);
}

void Terminator::DecideGateway(Conn& c, bool deadline, uint64_t now) {
  Counters& cnt = shared_->counters;
  auto r = ExtractFacts(c.head);
  if (r.status != Extraction::kDone) {
    if (deadline) {
      // No ClientHello in time: nothing to route by.
      Bump(cnt.gw_deadline);
      Bump(cnt.term_deadline);
      End(c, true);
      return;
    }
    r = FinalFacts(c.head);
  }
  Unpend(c);
  if (gw_dialer_ == nullptr && gw_ != nullptr) {
    // fwd is away: decided by the routes the next one hands, and its
    // leg asked of that one's broker; never by the routes before.
    AwaitDialer(c, now);
    return;
  }
  std::string_view name;
  if (r.facts.sni_status == FieldStatus::kValid) {
    name = r.facts.sni;
  }
  const GatewayListener* listener =
      gw_ ? gw_->Listener(c.gw_port) : nullptr;
  const GatewayRoute* route =
      listener != nullptr ? RouteFor(*listener, name) : nullptr;
  if (route == nullptr || route->backends.empty()) {
    // A name no route of the listener takes: reset, never a hang.
    Bump(cnt.gw_no_route);
    End(c, true);
    return;
  }
  if (!draw_) {
    auto gen = std::make_shared<std::mt19937_64>(std::random_device()());
    draw_ = [gen] { return (*gen)(); };
  }
  const GatewayEndpoint* ep = PickEndpoint(*route, draw_());
  if (ep == nullptr) {
    // The share picked has no endpoint (a Service with none ready, a
    // reference that does not resolve): that share of connections
    // fails, as the Gateway API says.
    Bump(cnt.gw_no_backend);
    End(c, true);
    return;
  }
  ProxyAddr to{.family = ep->family, .addr = ep->addr, .port = ep->port};
  auto up = gw_dialer_ != nullptr ? gw_dialer_->ToBackend(c.flow, to)
                                  : std::unexpected(ENOTCONN);
  if (!up && gw_dialer_ != nullptr && BrokerGone(up.error())) {
    // fwd went as the leg was asked: as above.
    AwaitDialer(c, now);
    return;
  }
  if (!up) {
    Bump(up.error() == kBackendRefused ? cnt.gw_refused
                                       : cnt.term_connect_failed);
    End(c, true);
    return;
  }
  Bump(cnt.gw_routed);
  c.up = *up;
  c.phase = Phase::kConnecting;
  c.deadline_ns = now + limits_.connect_timeout_ns;
  c.to_up = std::move(c.head);
  c.to_up_off = 0;
  c.head = {};
  Update(c);
}

void Terminator::OnClient(Conn& c, uint32_t events, uint64_t now) {
  switch (c.phase) {
    case Phase::kPeek:
      ReadHead(c, now);
      return;
    case Phase::kConnecting:
      // The client is not read while the far leg connects: it reset.
      if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
        End(c, true);
      }
      return;
    case Phase::kRelay:
      if ((events & EPOLLOUT) != 0 && !Flush(c, true)) {
        return;
      }
      if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) != 0 &&
          !Pump(c, true)) {
        return;
      }
      Update(c);
      return;
    case Phase::kAwait:
      // Not read while it waits: its bytes are kept as they came.
      return;
  }
}

void Terminator::OnUp(Conn& c, uint32_t events, uint64_t now) {
  (void)now;
  if (c.phase == Phase::kConnecting) {
    int err = 0;
    socklen_t len = sizeof(err);
    if (::getsockopt(c.up, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
      err = errno;
    }
    if (err != 0) {
      Bump(shared_->counters.term_connect_failed);
      End(c, true);
      return;
    }
    if ((events & (EPOLLOUT | EPOLLERR | EPOLLHUP)) == 0) {
      return;
    }
    Connected(c);
    return;
  }
  if (c.phase != Phase::kRelay) {
    return;
  }
  if ((events & EPOLLOUT) != 0 && !Flush(c, false)) {
    return;
  }
  if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) != 0 &&
      !Pump(c, false)) {
    return;
  }
  Update(c);
}

void Terminator::ReadHead(Conn& c, uint64_t now) {
  while (c.head.size() < kHeadMax) {
    size_t room = std::min(buf_.size(), kHeadMax - c.head.size());
    ssize_t n = ::recv(c.client, buf_.data(), room, 0);
    if (n > 0) {
      c.head.insert(c.head.end(), buf_.begin(), buf_.begin() + n);
      continue;
    }
    if (n == 0) {
      c.client_eof = true;
      break;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      break;
    }
    End(c, true);
    return;
  }
  auto r = ExtractFacts(c.head);
  if (r.status == Extraction::kDone || c.client_eof ||
      c.head.size() >= kHeadMax) {
    Decide(c, false, now);
    return;
  }
  Update(c);
}

void Terminator::Decide(Conn& c, bool deadline, uint64_t now) {
  if (c.gw_port != 0) {
    DecideGateway(c, deadline, now);
    return;
  }
  Counters& cnt = shared_->counters;
  auto policy = shared_->GetPolicy();
  const ZoneRules* zone = nullptr;
  if (policy) {
    auto z = policy->ruleset.zones.find(c.zone_id);
    if (z != policy->ruleset.zones.end()) {
      zone = &z->second;
    }
  }
  if (zone == nullptr) {
    Bump(cnt.term_unverified);
    End(c, true);
    return;
  }
  // Decided early by a policy since replaced: by this one, so that what
  // it refuses is not let through by the one before.
  EarlyNow(c, policy, *zone);
  auto r = ExtractFacts(c.head);
  if (r.status != Extraction::kDone) {
    // The bytes will not become whole: the deadline, the client's end
    // of stream, or as many as are read.
    if (deadline && !c.early) {
      // No hello or head in time, and the rules need one: reset, as the
      // park resets at its deadline.
      Bump(cnt.term_deadline);
      End(c, true);
      return;
    }
    r = FinalFacts(c.head);
  }
  if (c.early) {
    Act(c, *c.early, r.facts, *zone, now);
    return;
  }
  FlowView view;
  view.wire = c.flow;
  view.tail = c.tail;
  Act(c, Evaluate(*zone, r.facts, view, policy->tables), r.facts, *zone, now);
}

void Terminator::EarlyNow(Conn& c,
                          const std::shared_ptr<const Policy>& policy,
                          const ZoneRules& zone) {
  if (!c.early || c.early_of.lock() == policy) {
    return;
  }
  FlowView view;
  view.wire = c.flow;
  view.tail = c.tail;
  c.early = DecideEarly(zone, view, policy->tables);
  c.early_of = policy;
}

void Terminator::Act(Conn& c, const Decision& d, const Facts& facts,
                     const ZoneRules& zone, uint64_t now) {
  Counters& cnt = shared_->counters;
  Unpend(c);
  if ((d.state == State::kAllow || d.state == State::kTerminate) &&
      dialer_ == nullptr && holding_) {
    // fwd is away: the leg is asked of the next one's broker, once its
    // handoff decides the connection again.
    AwaitLeg(c, now);
    return;
  }
  if (d.state == State::kAllow || d.state == State::kTerminate) {
    std::expected<int, int> up = std::unexpected(EINVAL);
    std::vector<uint8_t> preamble;
    bool transparent = false;
    if (d.state == State::kAllow) {
      up = dialer_ != nullptr ? dialer_->Onward(c.flow)
                              : std::unexpected(ENOTCONN);
      if (up) {
        Bump(cnt.term_onward);
      }
    } else {
      auto policy = shared_->GetPolicy();
      const Rule& rule = zone.rules.at(d.position);
      auto it = policy ? policy->ruleset.upstreams.find(rule.upstream)
                       : decltype(policy->ruleset.upstreams)::const_iterator{};
      if (policy && it != policy->ruleset.upstreams.end() &&
          dialer_ != nullptr) {
        up = dialer_->ToProxy(c.flow, it->second);
        // A transparent proxy sees the client as the leg's source, and
        // takes no header.
        transparent = it->second.transparent;
        if (!transparent) {
          preamble = EncodeProxyV2(c.flow, AuthorityOf(facts));
        }
      }
      if (up) {
        Bump(cnt.term_proxied);
      }
    }
    if (!up && d.state == State::kAllow &&
        (up.error() == kOnwardRangeRefused ||
         up.error() == kOnwardRouteRefused)) {
      // fwd refused the onward leg for its destination: the node would
      // not have given it the node's address (an endpoints zone's leg
      // to a pod, a node, the cluster's own ranges, a link-local
      // service), or its route would not leave by the interface the
      // node masquerades on. Reset, and a drop by the rule that
      // allowed it.
      Bump(cnt.term_onward_refused);
      if (up.error() == kOnwardRouteRefused) {
        Bump(cnt.term_onward_refused_route);
      }
      Refused(c, d, facts, now);
      End(c, true);
      return;
    }
    if (!up && transparent &&
        (up.error() == kProxyFamilyRefused ||
         up.error() == kProxyRouteRefused ||
         up.error() == kProxyTupleTaken)) {
      // fwd refused the leg to a transparent proxy: the flow is of the
      // other family, the proxy's replies to the client's address would
      // not come back to the box, or the leg's 4-tuple is another
      // connection's. Reset, and a drop by the rule that proxied it.
      Bump(cnt.term_proxy_refused);
      Refused(c, d, facts, now);
      End(c, true);
      return;
    }
    if (!up && holdable_ && dialer_ != nullptr &&
        BrokerGone(up.error())) {
      // fwd went as the leg was asked: as above.
      AwaitLeg(c, now);
      return;
    }
    if (!up) {
      Bump(cnt.term_connect_failed);
      End(c, true);
      return;
    }
    Named(c, d, facts, zone, now);
    c.up = *up;
    c.phase = Phase::kConnecting;
    c.deadline_ns = now + limits_.connect_timeout_ns;
    c.to_up = std::move(preamble);
    c.to_up.insert(c.to_up.end(), c.head.begin(), c.head.end());
    c.to_up_off = 0;
    c.head.clear();
    c.head.shrink_to_fit();
    Update(c);
    return;
  }
  // A drop or a reject, or no rule (a ruleset that ends without its
  // default): the client is reset, and fwd told.
  Bump(cnt.term_denied);
  Refused(c, d, facts, now);
  End(c, true);
}

void Terminator::Refused(const Conn& c, const Decision& d,
                         const Facts& facts, uint64_t now) {
  if (drops_ == nullptr) {
    return;
  }
  DropNotice notice;
  notice.ts_ns = now;
  notice.zone_id = c.zone_id;
  notice.block_rule = d.block_rule;
  notice.refused = d.state != State::kDeny;
  auto policy = shared_->GetPolicy();
  notice.policy_id = policy ? policy->ruleset.policy_id : 0;
  notice.wire = c.flow;
  notice.proto = kIpProtoTcp;
  notice.name = AuthorityOf(facts);
  drops_->Dropped(notice);
}

void Terminator::Named(const Conn& c, const Decision& d, const Facts& facts,
                       const ZoneRules& zone, uint64_t now) {
  // As the park does for an allowed flow (decision 3): its name a flow
  // record at fwd where the zone asks (`l7_names = all`), at most so
  // many a second a zone; one handed to a proxy as one connected
  // onward, its rule saying which.
  std::string name = d.name.empty() ? AuthorityOf(facts) : d.name;
  if (name.empty() || zone.names != Names::kAll || drops_ == nullptr) {
    return;
  }
  Counters& cnt = shared_->counters;
  bool tell = shared_->TakeName(c.zone_id, now);
  Bump(tell ? cnt.names_recorded : cnt.names_suppressed);
  if (!tell) {
    return;
  }
  NameNotice named;
  named.ts_ns = now;
  named.allowed = true;
  named.zone_id = c.zone_id;
  named.rule = d.rule;
  named.block_rule = d.block_rule;
  auto policy = shared_->GetPolicy();
  named.policy_id = policy ? policy->ruleset.policy_id : 0;
  named.key = c.flow;
  named.wire = c.flow;
  named.proto = kIpProtoTcp;
  named.name = std::move(name);
  drops_->Named(named);
}

void Terminator::Connected(Conn& c) {
  c.phase = Phase::kRelay;
  if (!Flush(c, false)) {
    return;
  }
  Update(c);
}

auto Terminator::Flush(Conn& c, bool to_client) -> bool {
  int fd = to_client ? c.client : c.up;
  auto& pending = to_client ? c.to_client : c.to_up;
  size_t& off = to_client ? c.to_client_off : c.to_up_off;
  while (off < pending.size()) {
    ssize_t w = ::send(fd, pending.data() + off, pending.size() - off,
                       MSG_NOSIGNAL | MSG_DONTWAIT);
    if (w < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return true;
      }
      End(c, true);
      return false;
    }
    off += static_cast<size_t>(w);
  }
  pending.clear();
  pending.shrink_to_fit();
  off = 0;
  // What the other side ended is ended here too, once all of it is
  // through.
  bool eof = to_client ? c.up_eof : c.client_eof;
  bool& shut = to_client ? c.client_shut : c.up_shut;
  if (eof && !shut) {
    ::shutdown(fd, SHUT_WR);
    shut = true;
  }
  if (c.client_eof && c.up_eof && c.to_up.empty() && c.to_client.empty()) {
    End(c, false);
    return false;
  }
  return true;
}

auto Terminator::Pump(Conn& c, bool from_client) -> bool {
  int from = from_client ? c.client : c.up;
  int to = from_client ? c.up : c.client;
  auto& pending = from_client ? c.to_up : c.to_client;
  bool& eof = from_client ? c.client_eof : c.up_eof;
  for (int i = 0; i < kReadsPerEvent && pending.empty() && !eof; ++i) {
    ssize_t n = ::recv(from, buf_.data(), buf_.size(), 0);
    if (n == 0) {
      eof = true;
      break;
    }
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        break;
      }
      // A reset of one side is a reset of the other.
      End(c, true);
      return false;
    }
    ssize_t w = ::send(to, buf_.data(), static_cast<size_t>(n),
                       MSG_NOSIGNAL | MSG_DONTWAIT);
    if (w < 0) {
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        End(c, true);
        return false;
      }
      w = 0;
    }
    if (w < n) {
      pending.assign(buf_.begin() + w, buf_.begin() + n);
      break;
    }
  }
  if (pending.empty()) {
    return Flush(c, !from_client);
  }
  return true;
}

void Terminator::Unpend(Conn& c) {
  if (c.pended) {
    shared_->Unpend(c.flow.family, c.flow.saddr);
    c.pended = false;
  }
}

void Terminator::End(Conn& c, bool reset) {
  Unpend(c);
  Counters& cnt = shared_->counters;
  Bump(reset ? cnt.term_reset : cnt.term_closed);
  if (c.client >= 0) {
    ::epoll_ctl(epfd_, EPOLL_CTL_DEL, c.client, nullptr);
  }
  if (c.up >= 0) {
    ::epoll_ctl(epfd_, EPOLL_CTL_DEL, c.up, nullptr);
  }
  CloseSocket(c.client, reset);
  CloseSocket(c.up, reset);
  cnt.term_open.fetch_sub(1, std::memory_order_relaxed);
  conns_.erase(c.id);
}

void Terminator::Watch(int fd, uint64_t tag, uint32_t want, uint32_t* have) {
  if (fd < 0 || want == *have) {
    return;
  }
  epoll_event ev{};
  ev.events = want;
  ev.data.u64 = tag;
  if (*have == 0) {
    ::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev);
  } else if (want == 0) {
    // Nothing wanted: out of the set, so that a socket whose both ends
    // are done does not report its hang-up again and again.
    ::epoll_ctl(epfd_, EPOLL_CTL_DEL, fd, nullptr);
  } else {
    ::epoll_ctl(epfd_, EPOLL_CTL_MOD, fd, &ev);
  }
  *have = want;
}

void Terminator::Update(Conn& c) {
  uint32_t client = 0;
  uint32_t up = 0;
  switch (c.phase) {
    case Phase::kPeek:
      client = EPOLLIN | EPOLLRDHUP;
      break;
    case Phase::kConnecting:
      up = EPOLLOUT;
      break;
    case Phase::kRelay:
      if (c.to_up.empty() && !c.client_eof) {
        client |= EPOLLIN | EPOLLRDHUP;
      }
      if (!c.to_client.empty()) {
        client |= EPOLLOUT;
      }
      if (c.to_client.empty() && !c.up_eof) {
        up |= EPOLLIN | EPOLLRDHUP;
      }
      if (!c.to_up.empty()) {
        up |= EPOLLOUT;
      }
      break;
    case Phase::kAwait:
      // Nothing watched while it waits for a dialer.
      break;
  }
  Watch(c.client, c.id << 1, client, &c.client_events);
  Watch(c.up, (c.id << 1) | kSideUp, up, &c.up_events);
}

void Terminator::Sweep(uint64_t now) {
  // The listeners of an fwd that went, past their while: what they
  // queued is taken a last time, then they are closed. Not while held.
  if (!holding_ && std::ranges::any_of(drain_, [now](const Drained& d) {
        return now >= d.until_ns;
      })) {
    std::vector<Drained> keep;
    for (const auto& d : drain_) {
      ::epoll_ctl(epfd_, EPOLL_CTL_DEL, d.fd, nullptr);
      if (now < d.until_ns) {
        keep.push_back(d);
        continue;
      }
      uint64_t before = shared_->counters.term_accepted.load();
      Accept(d.fd);
      shared_->counters.term_drained.fetch_add(
          shared_->counters.term_accepted.load() - before,
          std::memory_order_relaxed);
      ::close(d.fd);
    }
    drain_ = std::move(keep);
    WatchDrains();
  }
  std::vector<uint64_t> due;
  for (const auto& [id, c] : conns_) {
    if (c.phase != Phase::kRelay && now >= c.deadline_ns) {
      due.push_back(id);
    }
  }
  for (uint64_t id : due) {
    Conn* c = Find(id);
    if (c == nullptr) {
      continue;
    }
    if (c->phase == Phase::kPeek) {
      Decide(*c, true, now);
    } else if (c->phase == Phase::kAwait) {
      // No fwd came back in time to route it, or to ask its leg of.
      Bump(c->gw_port != 0 ? shared_->counters.gw_hold_expired
                           : shared_->counters.term_hold_expired);
      End(*c, true);
    } else {
      Bump(shared_->counters.term_connect_failed);
      End(*c, true);
    }
  }
}

}  // namespace f::l7
