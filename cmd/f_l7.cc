/// @file f_l7.cc
/// @brief f-l7: decides the flows a policy holds for Layer 7 inspection
/// (f.planning LAYER7_REDESIGN.md § 3; LAYER7_PHASE1.md milestone 4).
///
/// It connects to fwd's handoff socket and is handed everything it
/// works with (f/l7/handoff.h): it opens nothing itself and needs no
/// capability. N workers drain the copy rings, worker i rings i, i + N,
/// ...; a heartbeat thread writes into `fwl_l7_cfg` every 100 ms while
/// every worker is turning, so a stuck f-l7 is a gone one to the
/// datapath (§ 2.12). A handoff after a reload replaces the ruleset;
/// one after fwd restarted replaces the maps and sockets too, and the
/// flows in hand are kept.

#include <bpf/libbpf.h>
#include <poll.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "f/l7/broker.h"
#include "f/l7/daemon.h"
#include "f/l7/decided.h"
#include "f/l7/gateway.h"
#include "f/l7/handoff.h"
#include "f/l7/health.h"
#include "f/l7/intake.h"
#include "f/l7/policy_store.h"
#include "f/l7/proxy_hold.h"
#include "f/l7/quic.h"
#include "f/l7/raw_socket.h"
#include "f/l7/report.h"
#include "f/l7/seccomp.h"
#include "f/l7/table_delta.h"
#include "f/l7/terminate.h"
#include "f/l7_abi.h"

namespace {

using f::l7::kRingMaps;

// Set by SIGTERM and SIGINT: a signal handler has nowhere else to say it.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::atomic<bool> g_stop{false};
constexpr int kPollMs = 500;
constexpr uint64_t kNsPerSec = 1'000'000'000;
constexpr uint64_t kNsPerMs = 1'000'000;
constexpr uint64_t kNsPerUs = 1'000;
constexpr auto kHeartbeatPeriod =
    std::chrono::milliseconds(f::l7::kHeartbeatPeriodMs);
constexpr auto kReconnect = std::chrono::milliseconds(500);
// While Gateway listeners are held for the next fwd: the wait between
// tries to connect, and the poll that checks the hold's bound.
constexpr auto kReconnectHeld = std::chrono::milliseconds(100);
constexpr int kPollHeldMs = 100;
// The counters are written every this many heartbeats (once a second).
constexpr uint64_t kStatsEvery = 10;

void OnSignal(int /*sig*/) { g_stop.store(true); }

auto NowNs() -> uint64_t {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (static_cast<uint64_t>(ts.tv_sec) * kNsPerSec) +
         static_cast<uint64_t>(ts.tv_nsec);
}

/// Drop events to fwd, over the datagram socket it handed over. A full
/// socket loses the event: fwd's log is a log, not an account.
class DgramDrops : public f::l7::DropSink {
 public:
  void SetFd(int fd) { fd_.store(fd); }

  void Dropped(const f::l7::DropNotice& notice) override {
    int fd = fd_.load();
    if (fd < 0) {
      return;
    }
    auto bytes = f::l7::EncodeDropNotice(notice);
    ::send(fd, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
  }

  void Named(const f::l7::NameNotice& notice) override {
    Send(f::l7::EncodeTagged(f::l7::kNameTag,
                             f::l7::NameNoticeJson(notice)));
  }

  /// One tagged datagram (f/l7/report.h); lost when the socket is full.
  void Send(const std::vector<uint8_t>& bytes) {
    int fd = fd_.load();
    if (fd < 0 || bytes.size() > f::l7::kDatagramMax) {
      return;
    }
    ::send(fd, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
  }

 private:
  std::atomic<int> fd_{-1};
};

/// The descriptors of the handoff in force, owned.
struct Held {
  f::l7::Handoff handoff;
  std::unique_ptr<f::l7::FdCtMap> ct4;
  std::unique_ptr<f::l7::FdCtMap> ct6;
  std::unique_ptr<f::l7::FdHopMap> hops;
  std::unique_ptr<f::l7::RawSender> sender;
  /// `proxy to`: fwd's broker and the dialer over it.
  std::unique_ptr<f::l7::FdBroker> broker;
  std::unique_ptr<f::l7::KernelDialer> dialer;
};

/// The listeners of one `proxy to` worker: `listen4.<i>` and
/// `listen6.<i>` of a handoff, -1 where it has none.
struct ListenPair {
  int v4 = -1;
  int v6 = -1;
};

/// Every worker's listeners a handoff carries, in worker order.
auto ListenersOf(const f::l7::Handoff& h) -> std::vector<ListenPair> {
  std::vector<ListenPair> out;
  for (size_t i = 0;; ++i) {
    ListenPair p{
        .v4 = h.Fd(std::format("{}{}", f::l7::kFdListen4, i)),
        .v6 = h.Fd(std::format("{}{}", f::l7::kFdListen6, i))};
    if (p.v4 < 0 && p.v6 < 0) {
      return out;
    }
    out.push_back(p);
  }
}

/// Every worker's listeners `h` carries, taken out of it (owned by the
/// caller, `h` closing none of them), by worker.
auto TakeListeners(f::l7::Handoff* h) -> std::vector<std::vector<int>> {
  std::vector<std::vector<int>> out;
  for (const auto& p : ListenersOf(*h)) {
    std::vector<int> fds;
    for (int fd : {p.v4, p.v6}) {
      if (fd >= 0) {
        fds.push_back(fd);
      }
    }
    out.push_back(std::move(fds));
  }
  for (auto& f : h->fds) {
    if (f.name.starts_with(f::l7::kFdListen4) ||
        f.name.starts_with(f::l7::kFdListen6)) {
      f.fd = -1;
    }
  }
  return out;
}

class Service : public f::l7::Intake::Host {
 public:
  Service(f::l7::Limits limits, f::l7::TermLimits term_limits,
          size_t workers, std::string stats_path, std::string health_path,
          bool offers_ahead, size_t max_table_entries)
      : shared_(limits),
        offers_ahead_(offers_ahead),
        term_limits_(term_limits),
        proxy_hold_(term_limits.proxy_hold_ns, term_limits.drain_ns),
        stats_path_(std::move(stats_path)),
        health_path_(std::move(health_path)) {
    for (size_t i = 0; i < workers; ++i) {
      workers_.push_back(std::make_unique<Slot>(&shared_));
    }
    store_.SetMaxEntries(max_table_entries);
  }

  Service(const Service&) = delete;
  auto operator=(const Service&) -> Service& = delete;
  Service(Service&&) = delete;
  auto operator=(Service&&) -> Service& = delete;
  ~Service() override {
    StopWorkers();
    StopTerms();
    StopGateway();
  }

  /// Takes a handoff: the policy, and the maps and sockets.
  auto Take(f::l7::Handoff handoff) -> bool {
    return intake_.Take(std::move(handoff));
  }

  /// A table update (f/l7/handoff.h): the tables a runtime write
  /// changed, whole or as a delta (f/l7/table_delta.h), the flows and
  /// the workers left as they are (f/l7/intake.h).
  void Update(const nlohmann::json& doc) { intake_.Update(doc); }

  /// Intake::Host: the workers stopped, before a handoff is put in
  /// force.
  void Quiesce() override { StopWorkers(); }

  /// Intake::Host: what f-l7 tells fwd goes on datagram socket `fd`.
  void ReportOn(int fd) override { drops_.SetFd(fd); }
  void Report(const std::vector<uint8_t>& bytes) override {
    drops_.Send(bytes);
  }
  void Failed(std::string why) override { Fail(std::move(why)); }
  void Log(f::l7::Intake::Level level, std::string_view text) override {
    switch (level) {
      case f::l7::Intake::Level::kInfo:
        spdlog::info("{}", text);
        break;
      case f::l7::Intake::Level::kWarn:
        spdlog::warn("{}", text);
        break;
      case f::l7::Intake::Level::kError:
        spdlog::error("{}", text);
        break;
    }
  }

  /// Intake::Host: the handoff's maps and sockets, the workers and the
  /// terminators on them.
  auto Install(f::l7::Handoff handoff) -> bool override {
    auto policy = shared_.GetPolicy();
    auto zones = policy ? policy->ruleset.zones.size() : 0;
    auto next = std::make_unique<Held>();
    next->handoff = std::move(handoff);
    const auto& h = next->handoff;
    next->ct4 = std::make_unique<f::l7::FdCtMap>(h.Fd(f::l7::kFdConntrack));
    // What relabels a decided flow's entry in place after a reload
    // (`SweepDecided`); an fwd that hands none leaves -1.
    next->ct4->SetRelabel(h.Fd(f::l7::kFdRelabel4));
    if (h.Fd(f::l7::kFdRelabel4) < 0) {
      spdlog::warn("handoff: no relabel program; after a reload a decided "
                   "flow's entry is written whole, and a new connection's "
                   "SYN in that moment is written over");
    }
    if (h.Fd(f::l7::kFdConntrack6) >= 0) {
      next->ct6 =
          std::make_unique<f::l7::FdCtMap>(h.Fd(f::l7::kFdConntrack6));
      next->ct6->SetRelabel(h.Fd(f::l7::kFdRelabel6));
    }
    // The link-layer send wants both the socket and the map.
    int link = -1;
    if (h.Fd(f::l7::kFdLink) >= 0 && h.Fd(f::l7::kFdHop) >= 0) {
      link = h.Fd(f::l7::kFdLink);
      next->hops = std::make_unique<f::l7::FdHopMap>(h.Fd(f::l7::kFdHop));
    }
    next->sender = std::make_unique<f::l7::RawSender>(
        h.Fd(f::l7::kFdRaw4), h.Fd(f::l7::kFdRaw6), link);
    // The workers are stopped: no verdict is written while the flows a
    // reload's rules moved are written with where those are now.
    SweepDecided(*next);
    f::l7::CtMaps maps{.ct4 = next->ct4.get(),
                       .ct6 = next->ct6.get(),
                       .hops = next->hops.get()};
    for (auto& w : workers_) {
      w->worker.Rebind(maps, next->sender.get(), &drops_);
    }
    // `proxy to`: the terminators keep the connections they hold, and
    // take this handoff's listeners and broker.
    StopTerms();
    // Held across fwd's restart: the listeners of the fwd that went
    // are drained of what they queued, by these terminators. Its link
    // stays attached until this fwd's own comes (f/l7/proxy_hold.h).
    std::vector<std::vector<int>> drains;
    auto held_for = proxy_hold_.Installed();
    if (held_for && held_) {
      drains = TakeListeners(&held_->handoff);
    }
    auto pairs = ListenersOf(h);
    next->broker = std::make_unique<f::l7::FdBroker>(h.Fd(f::l7::kFdBroker));
    next->dialer = std::make_unique<f::l7::KernelDialer>(
        next->broker.get(), &shared_.counters);
    while (terms_.size() < pairs.size()) {
      terms_.push_back(std::make_unique<TermSlot>(&shared_, term_limits_));
    }
    while (terms_.size() < drains.size()) {
      terms_.push_back(std::make_unique<TermSlot>(&shared_, term_limits_));
    }
    for (size_t i = 0; i < terms_.size(); ++i) {
      ListenPair p = i < pairs.size() ? pairs[i] : ListenPair{};
      terms_[i]->term.SetHoldable(proxy_hold_.Holdable());
      // What waited for a broker is decided again by the ruleset just
      // taken, its legs asked of this one.
      terms_[i]->term.Rebind(p.v4, p.v6, maps, next->dialer.get(), &drops_);
      if (i < drains.size()) {
        terms_[i]->term.Drain(drains[i]);
      }
    }
    {
      std::lock_guard lock(cfg_mu_);
      cfg_fd_ = h.Fd(f::l7::kFdCfg);
    }
    auto old = std::move(held_);
    held_ = std::move(next);
    if (old) {
      old->handoff.CloseAll();
    }
    if (held_for) {
      spdlog::info("proxy to: the next fwd's handoff {} ms after the one "
                   "before went; the listeners held drained for {} ms",
                   *held_for / kNsPerMs, term_limits_.drain_ns / kNsPerMs);
    }
    if (!StartWorkers()) {
      taken_.store(false);
      return false;
    }
    StartTerms();
    Fail("");
    taken_.store(true);
    spdlog::info(
        "handoff taken: {} zone(s) held, policy {:08x} stamp {:06x}, {} "
        "worker(s), {} proxy listener(s), mark 0x{:x}, {}",
        zones, shared_.GetPolicy()->ruleset.policy_id,
        shared_.GetPolicy()->ruleset.stamp, workers_.size(),
        pairs.size(), held_->handoff.doc.value("mark", 0U),
        held_->hops ? "sent on the forwarded link where there is one"
                    : "sent by the raw sockets");
    return true;
  }

  /// A gateway update (f/l7/gateway.h, f/l7/handoff.h): the Gateways'
  /// routes and listeners it carries replace those before, whatever
  /// ruleset is held. The connections relayed go on.
  void Gateway(f::l7::Handoff h) {
    auto cfg = f::l7::ParseGatewayConfig(
        h.doc.value("gateway", nlohmann::json()));
    if (!cfg) {
      spdlog::error("gateway update refused: {}; no Gateway is served",
                    cfg.error());
      h.CloseAll();
      DropGateway();
      return;
    }
    std::vector<f::l7::GatewayListen> listen;
    for (const auto& l : cfg->listeners) {
      int fd = h.Fd(std::format("{}{}", f::l7::kFdGateway, l.port));
      if (fd >= 0) {
        listen.push_back({.fd = fd, .port = l.port});
      }
    }
    StopGateway();
    auto next = std::make_unique<GatewayHeld>();
    next->adopt = h.doc.value(std::string(f::l7::kGatewayAdopt), 0) >=
                  f::l7::kGatewayAdoptVersion;
    next->handoff = std::move(h);
    next->broker = std::make_unique<f::l7::FdBroker>(
        next->handoff.Fd(f::l7::kFdGatewayBroker));
    next->dialer = std::make_unique<f::l7::KernelDialer>(
        next->broker.get(), &shared_.counters);
    next->listen = listen;
    next->config =
        std::make_shared<const f::l7::GatewayConfig>(std::move(*cfg));
    if (!gw_slot_) {
      gw_slot_ = std::make_unique<TermSlot>(&shared_, term_limits_);
    }
    size_t listeners = listen.size();
    size_t total = next->config->listeners.size();
    // The listeners held across fwd's restart come back as the same
    // sockets: what they queued meanwhile is accepted now, and what
    // waited for a broker decided by these routes.
    gw_slot_->term.SetGateway(std::move(listen), next->config,
                              next->dialer.get());
    auto old = std::move(gw_held_);
    gw_held_ = std::move(next);
    if (old) {
      old->handoff.CloseAll();
    }
    uint64_t held_since = gw_hold_since_;
    gw_hold_since_ = 0;
    StartGateway();
    if (held_since != 0) {
      spdlog::info("gateway: serving {} of {} listener(s); fwd handed them "
                   "back {} ms after it went",
                   listeners, total, (NowNs() - held_since) / kNsPerMs);
    } else {
      spdlog::info("gateway: serving {} of {} listener(s)", listeners,
                   total);
    }
  }

  /// A proxy-hold update (f/l7/handoff.h's `kUpdateProxyHold`): the
  /// sk_lookup link of the fwd in force, kept so that its program goes
  /// on sending terminated SYNs to the listeners if fwd goes (or none:
  /// nothing kept, and fwd's going is as before).
  void ProxyHold(f::l7::Handoff h) {
    int link = -1;
    for (auto& f : h.fds) {
      if (f.name == f::l7::kFdLookupLink && link < 0) {
        link = f.fd;
        f.fd = -1;
      }
    }
    h.CloseAll();
    // The program of the fwd before, if it still picked the listeners,
    // is let go: new connections go to this one's.
    proxy_hold_.Handed(link);
    StopTerms();
    for (auto& t : terms_) {
      t->term.SetHoldable(proxy_hold_.Holdable());
    }
    StartTerms();
    spdlog::info("proxy to: {}",
                 link >= 0 ? "fwd's sk_lookup link held: its listeners are "
                             "held across its restart"
                           : "no sk_lookup link from fwd");
  }

  /// fwd is gone. With its sk_lookup link (`ProxyHold`), the `proxy to`
  /// listeners are held until the next fwd's handoff or
  /// `proxy_hold_ns`: accepted on by none, the kernel queueing what the
  /// program still sends them, and a connection whose leg is due waits
  /// (f/l7/terminate.h's `Hold`). Without, as before: they are accepted
  /// on, and a connection's leg fails for want of a broker. The
  /// connections relayed go on either way.
  ///
  /// A second fwd that went before its handoff changes nothing: the
  /// first one's link picks, and the hold's time runs on. One that went
  /// after its handoff and before handing its own link is held for by
  /// the first one's, still attached (f/l7/proxy_hold.h).
  void HoldProxy() {
    if (proxy_hold_.Gone(held_ != nullptr) !=
        f::l7::ProxyHold::Step::kHold) {
      return;
    }
    StopTerms();
    for (auto& t : terms_) {
      t->term.Hold();
    }
    StartTerms();
    spdlog::info("proxy to: fwd is gone; its listeners held, accepted on "
                 "by none, and a connection's leg waits for the next fwd "
                 "(at most {} s)",
                 term_limits_.proxy_hold_ns / kNsPerSec);
  }

  /// Whether `proxy to`'s listeners are held for an fwd that went.
  [[nodiscard]] auto HoldingProxy() const -> bool {
    return proxy_hold_.Holding();
  }

  /// No fwd handed off in time: the link let go (the kernel no longer
  /// sends terminated SYNs to the listeners), what waited reset, and
  /// the listeners accepted on as before the hold.
  void CheckProxyHold() {
    bool holdable = proxy_hold_.Holdable();
    auto step = proxy_hold_.Check();
    if (step != f::l7::ProxyHold::Step::kUnhold) {
      if (holdable && !proxy_hold_.Holdable()) {
        // The link retiring let go, and no other: a broker that goes
        // from here is a reset again, as with no link.
        StopTerms();
        for (auto& t : terms_) {
          t->term.SetHoldable(false);
        }
        StartTerms();
      }
      return;
    }
    spdlog::warn("proxy to: no fwd handed off within {} s; the listeners "
                 "are no longer held, and what waited is reset",
                 term_limits_.proxy_hold_ns / kNsPerSec);
    StopTerms();
    for (auto& t : terms_) {
      t->term.Unhold();
    }
    StartTerms();
  }

  /// fwd is gone. With an fwd that takes the listeners back (the last
  /// update's `adopt`), they are held, accepted on by none, until the
  /// next fwd hands them again or `gateway_hold_ns` passes: the kernel
  /// queues what comes meanwhile, and a connection read waits; nothing
  /// is routed by the routes before. Otherwise, and after that,
  /// `DropGateway`. The connections relayed go on either way.
  void HoldGateway() {
    if (!gw_slot_ || !gw_held_) {
      return;
    }
    if (!gw_held_->adopt) {
      DropGateway();
      return;
    }
    StopGateway();
    gw_slot_->term.SetGateway(gw_held_->listen, gw_held_->config, nullptr);
    // The broker went with fwd.
    gw_held_->dialer.reset();
    gw_held_->broker.reset();
    for (auto& f : gw_held_->handoff.fds) {
      if (f.name == f::l7::kFdGatewayBroker && f.fd >= 0) {
        ::close(f.fd);
        f.fd = -1;
      }
    }
    bool again = gw_hold_since_ != 0;
    if (!again) {
      gw_hold_since_ = NowNs();
    }
    StartGateway();
    if (!again) {
      spdlog::info("gateway: fwd is gone; its {} listener(s) held, "
                   "accepted on by none, until the next fwd takes them "
                   "back (at most {} s)",
                   gw_held_->listen.size(),
                   term_limits_.gateway_hold_ns / kNsPerSec);
    }
  }

  /// Whether Gateway listeners are held for an fwd that went.
  [[nodiscard]] auto HoldingGateway() const -> bool {
    return gw_hold_since_ != 0;
  }

  /// No fwd took the held listeners back in time: dropped.
  void CheckGatewayHold() {
    if (gw_hold_since_ != 0 &&
        NowNs() - gw_hold_since_ >= term_limits_.gateway_hold_ns) {
      spdlog::warn("gateway: no fwd took the Gateway listeners back "
                   "within {} s; they are closed, and a connection to "
                   "them reset",
                   term_limits_.gateway_hold_ns / kNsPerSec);
      DropGateway();
    }
  }

  /// What f-l7 sends first on connecting to fwd (f/l7/handoff.h's
  /// `kHello`): the Gateway listeners it holds for an fwd that went.
  void Hello(int sock) {
    std::vector<f::l7::NamedFd> fds;
    auto ports = nlohmann::json::array();
    if (gw_hold_since_ != 0 && gw_held_) {
      for (const auto& l : gw_held_->listen) {
        fds.push_back({std::format("{}{}", f::l7::kFdGateway, l.port), l.fd});
        ports.push_back(l.port);
      }
    }
    nlohmann::json doc = {
        {std::string(f::l7::kHello), f::l7::kHelloVersion},
        {"gateway", ports},
        {std::string(f::l7::kHelloProxyHold), f::l7::kProxyHoldVersion}};
    if (auto sent = f::l7::SendHandoff(sock, std::move(doc), fds); !sent) {
      spdlog::warn("hello to fwd failed: {}", sent.error());
      return;
    }
    if (!fds.empty()) {
      spdlog::info("hello: {} Gateway listener(s) held handed to fwd",
                   fds.size());
    }
  }

  /// No Gateway listener is accepted on and no new connection routed
  /// (they reset until fwd hands them again); the connections relayed
  /// go on, those that waited for fwd are reset.
  void DropGateway() {
    gw_hold_since_ = 0;
    if (!gw_slot_) {
      return;
    }
    StopGateway();
    gw_slot_->term.SetGateway({}, nullptr, nullptr);
    if (gw_held_) {
      gw_held_->handoff.CloseAll();
      gw_held_.reset();
    }
    StartGateway();
  }

  /// After a handoff, before the workers turn again: every allowed
  /// flow whose index a reload gave an entry that forwards another way
  /// is written with an entry that forwards its way, and every one no
  /// entry in force forwards that way, or whose entry no ruleset f-l7
  /// holds names, is failed closed (f/l7/decided.h).
  void SweepDecided(const Held& h) {
    auto policy = shared_.GetPolicy();
    if (!policy) {
      return;
    }
    auto kept = shared_.KeptByAge(NowNs());
    std::vector<const f::l7::Ruleset*> older;
    std::vector<const f::l7::Ruleset*> newer;
    older.reserve(kept.older.size());
    newer.reserve(kept.newer.size());
    for (const auto& p : kept.older) {
      older.push_back(&p->ruleset);
    }
    for (const auto& p : kept.newer) {
      newer.push_back(&p->ruleset);
    }
    f::l7::Remap remap(policy->ruleset, older, newer);
    uint64_t started = NowNs();
    f::l7::SweepCounts n;
    for (auto [map, size] :
         {std::pair{h.ct4.get(), sizeof(f::ConnKey)},
          std::pair{h.ct6.get(), sizeof(f::ConnKey6)}}) {
      if (map == nullptr) {
        continue;
      }
      auto r = f::l7::SweepDecided(*map, size, remap);
      n.seen += r.seen;
      n.moved += r.moved;
      n.gone += r.gone;
      n.unknown += r.unknown;
      n.skipped += r.skipped;
    }
    auto& c = shared_.counters;
    c.sweeps.fetch_add(1, std::memory_order_relaxed);
    c.swept_moved.fetch_add(n.moved, std::memory_order_relaxed);
    c.swept_gone.fetch_add(n.gone, std::memory_order_relaxed);
    c.swept_unknown.fetch_add(n.unknown, std::memory_order_relaxed);
    if (n.moved + n.gone + n.unknown > 0) {
      spdlog::info(
          "decided flows across the reload: {} moved to an entry that "
          "forwards their way, {} failed closed (their way gone), {} failed "
          "closed (no ruleset names their entry), {} left as they changed; "
          "{} entries read in {} us",
          n.moved, n.gone, n.unknown, n.skipped, n.seen,
          (NowNs() - started) / kNsPerUs);
    }
  }

  /// A ruleset fwd offered ahead of a reload (f/l7/handoff.h): kept
  /// beside the one in force for the copies the reload's programs
  /// stamp with it, until the handoff puts it in force. Nothing else
  /// changes; one that does not read is refused and changes nothing.
  void Prepare(const nlohmann::json& doc) {
    auto& c = shared_.counters;
    auto policy = f::l7::PolicyOf(doc);
    std::string why = policy ? f::l7::BudgetError(policy->tables,
                                                  store_.MaxEntries())
                             : policy.error();
    if (!why.empty()) {
      c.ruleset_offer_errors.fetch_add(1, std::memory_order_relaxed);
      spdlog::error("ruleset offered ahead refused: {}; its copies wait "
                    "for the handoff",
                    why);
      return;
    }
    uint32_t stamp = policy->ruleset.stamp;
    uint32_t id = policy->ruleset.policy_id;
    shared_.Prepare(std::make_shared<const f::l7::Policy>(std::move(*policy)),
                    NowNs());
    c.rulesets_offered.fetch_add(1, std::memory_order_relaxed);
    spdlog::info("ruleset offered ahead: policy {:08x} stamp {:06x} of {}, "
                 "kept until its handoff",
                 id, stamp, doc.value("bundle", std::string{}));
  }

  /// Writes the heartbeat while every worker turns; and the stats.
  void Heartbeat() {
    uint64_t now = NowNs();
    bool live = !workers_.empty();
    for (const auto& w : workers_) {
      if (!w->running.load() || now - w->seen.load() > kStuckNs) {
        live = false;
      }
    }
    for (const auto& t : terms_) {
      if (t->running.load() && now - t->seen.load() > kStuckNs) {
        live = false;
      }
    }
    std::lock_guard lock(cfg_mu_);
    if (live && cfg_fd_ >= 0) {
      f::l7::FdCfgMap cfg(cfg_fd_);
      if (!f::l7::WriteHeartbeat(cfg, now) && !hb_failed_) {
        spdlog::warn("heartbeat write failed: {}", std::strerror(errno));
        hb_failed_ = true;
      }
    }
  }

  /// The counters to fwd, for `show l7` (f/l7/report.h), and to the
  /// `--stats` file when there is one.
  void WriteStats() {
    nlohmann::json counters = nlohmann::json::object();
    for (const auto& [name, value] : f::l7::CounterValues(shared_.counters)) {
      counters[std::string(name)] = value;
    }
    const auto& limits = shared_.GetLimits();
    auto policy = shared_.GetPolicy();
    nlohmann::json report = {
        {"v", f::l7::kReportVersion},
        {"ts_ns", NowNs()},
        {"pid", ::getpid()},
        {"workers", workers_.size()},
        {"policy_id", policy ? policy->ruleset.policy_id : 0},
        {"stamp", policy ? policy->ruleset.stamp : 0},
        // Rulesets kept beside the one in force, for copies a reload's
        // programs stamped with them.
        {"rulesets_kept", shared_.Kept(NowNs())},
        {"zones", policy ? policy->ruleset.zones.size() : 0},
        // What `--max-table-entries` bounds, and the bound (0: none).
        {"table_entries", policy ? policy->tables.Entries() : 0},
        {"max_table_entries", store_.MaxEntries()},
        {"counters", counters},
        {"limits",
         {{"per_source", limits.per_source},
          {"global", limits.global},
          {"hello_timeout_ms", limits.hello_timeout_ns / kNsPerMs},
          {"stall_ms", limits.stall_release_ns / kNsPerMs},
          {"names_per_s", limits.names_per_s}}}};
    drops_.Send(f::l7::EncodeTagged(f::l7::kReportTag, report));
    if (!health_path_.empty()) {
      WriteFile(health_path_,
                f::l7::HealthJson(HealthNow(), std::time(nullptr)));
    }
    if (stats_path_.empty()) {
      return;
    }
    nlohmann::json j = counters;
    j["workers"] = workers_.size();
    WriteFile(stats_path_, j);
  }

  /// A JSON document into `path`, whole (tmp + rename).
  static void WriteFile(const std::string& path, const nlohmann::json& j) {
    std::string tmp = path + ".tmp";
    {
      std::ofstream out(tmp, std::ios::trunc);
      out << j.dump() << "\n";
    }
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
  }

  /// Whether f-l7 is connected to fwd's handoff socket. A new
  /// connection has had no handoff taken on it, and a handoff kept to
  /// try again was the connection's before.
  void SetConnected(bool connected) {
    connected_.store(connected);
    intake_.ConnectionChanged();
  }

  /// The facts f-l7's state is read from (f/l7/health.h).
  auto HealthNow() -> f::l7::Health {
    f::l7::Health h;
    h.connected = connected_.load();
    h.taken = taken_.load();
    uint64_t now = NowNs();
    h.workers_live = !workers_.empty();
    for (const auto& w : workers_) {
      if (!w->running.load() || now - w->seen.load() > kStuckNs) {
        h.workers_live = false;
      }
    }
    {
      std::lock_guard lock(cfg_mu_);
      h.heartbeat_failed = hb_failed_;
    }
    std::lock_guard lock(health_mu_);
    h.failure = failure_;
    return h;
  }

  [[nodiscard]] auto Counters() const -> const f::l7::Counters& {
    return shared_.counters;
  }

 private:
  static constexpr uint64_t kStuckNs = 1'000'000'000;
  static constexpr int kBusyPollMs = 5;
  static constexpr int kIdlePollMs = 50;
  static constexpr uint64_t kBusySweepNs = 5'000'000;
  static constexpr uint64_t kIdleSweepNs = 50'000'000;
  static constexpr int kTermPollMs = 50;

  /// A `proxy to` worker: its terminator and thread.
  struct TermSlot {
    TermSlot(f::l7::Shared* shared, f::l7::TermLimits limits)
        : term(shared, limits) {}
    f::l7::Terminator term;
    std::thread thread;
    std::atomic<bool> running{false};
    std::atomic<uint64_t> seen{0};
  };

  void StartTerms() {
    terms_stopping_.store(false);
    for (auto& t : terms_) {
      t->seen.store(NowNs());
      t->running.store(true);
      t->thread = std::thread([this, slot = t.get()] {
        while (!terms_stopping_.load() && !g_stop.load()) {
          slot->term.Turn(kTermPollMs);
          slot->seen.store(NowNs());
        }
        slot->running.store(false);
      });
    }
  }

  /// The Gateway terminator's thread.
  void StartGateway() {
    if (!gw_slot_) {
      return;
    }
    gw_stopping_.store(false);
    gw_slot_->seen.store(NowNs());
    gw_slot_->running.store(true);
    gw_slot_->thread = std::thread([this, slot = gw_slot_.get()] {
      while (!gw_stopping_.load() && !g_stop.load()) {
        slot->term.Turn(kTermPollMs);
        slot->seen.store(NowNs());
      }
      slot->running.store(false);
    });
  }

  void StopGateway() {
    gw_stopping_.store(true);
    if (gw_slot_ && gw_slot_->thread.joinable()) {
      gw_slot_->thread.join();
    }
  }

  void StopTerms() {
    terms_stopping_.store(true);
    for (auto& t : terms_) {
      if (t->thread.joinable()) {
        t->thread.join();
      }
      t->running.store(false);
    }
  }

  struct Slot {
    explicit Slot(f::l7::Shared* shared)
        : worker(shared, {}, nullptr, nullptr) {}
    f::l7::Worker worker;
    ring_buffer* rb = nullptr;
    std::thread thread;
    std::atomic<bool> running{false};
    std::atomic<uint64_t> seen{0};
  };

  // libbpf's ring_buffer_sample_fn.
  // NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
  static auto OnRing(void* ctx, void* data, size_t size) -> int {
    auto* slot = static_cast<Slot*>(ctx);
    slot->worker.OnRecord(
        std::span<const uint8_t>(static_cast<const uint8_t*>(data), size),
        NowNs());
    return 0;
  }

  auto StartWorkers() -> bool {
    stopping_.store(false);
    for (size_t i = 0; i < workers_.size(); ++i) {
      Slot& s = *workers_[i];
      for (size_t r = i; r < kRingMaps.size(); r += workers_.size()) {
        std::string_view ring = kRingMaps.at(r);
        int fd = held_->handoff.Fd(ring);
        if (s.rb == nullptr) {
          s.rb = ring_buffer__new(fd, &Service::OnRing, &s, nullptr);
          if (s.rb == nullptr) {
            RingFailed(ring, errno);
            return false;
          }
        } else if (ring_buffer__add(s.rb, fd, &Service::OnRing, &s) != 0) {
          RingFailed(ring, errno);
          return false;
        }
      }
      s.seen.store(NowNs());
      s.running.store(true);
      s.thread = std::thread([this, &s] { Run(s); });
    }
    return true;
  }

  /// A ring fwd handed over that cannot be read: said once, with the
  /// likely cause when bpf(2) itself was refused, and kept as the
  /// failure the readiness probe reports.
  void RingFailed(std::string_view ring, int err) {
    std::string why = std::format("ring {}: {}", ring, std::strerror(err));
    if (err == EPERM) {
      why += "; bpf(2) is refused to f-l7: a seccomp profile of the "
             "container runtime (Kubernetes' RuntimeDefault) refuses it "
             "without CAP_BPF; run f-l7 with a profile that allows it "
             "(the chart's l7.seccompProfile: Unconfined, the default, "
             "or a Localhost profile)";
    }
    spdlog::error("{}", why);
    Fail(why);
  }

  void StopWorkers() {
    stopping_.store(true);
    for (auto& w : workers_) {
      if (w->thread.joinable()) {
        w->thread.join();
      }
      w->running.store(false);
      if (w->rb != nullptr) {
        ring_buffer__free(w->rb);
        w->rb = nullptr;
      }
    }
  }

  void Run(Slot& s) {
    uint64_t last_sweep = NowNs();
    while (!stopping_.load() && !g_stop.load()) {
      bool busy = s.worker.Flows() > 0;
      ring_buffer__poll(s.rb, busy ? kBusyPollMs : kIdlePollMs);
      uint64_t now = NowNs();
      if (now - last_sweep >= (busy ? kBusySweepNs : kIdleSweepNs)) {
        s.worker.Sweep(now);
        last_sweep = now;
      }
      s.seen.store(now);
    }
    s.running.store(false);
  }

  f::l7::Shared shared_;
  /// Whether fwd is told f-l7 reads a ruleset offered ahead of a reload
  /// (`--no-offers-ahead` says not, as an f-l7 from before them).
  bool offers_ahead_ = true;
  /// The policy in force, whole or by deltas; published into `shared_`.
  f::l7::PolicyStore store_{[this](std::shared_ptr<const f::l7::Policy> p) {
    shared_.SetPolicy(std::move(p), NowNs());
  }};
  /// What f-l7 makes of fwd's handoffs and table updates, and tells it
  /// back (f/l7/intake.h).
  f::l7::Intake intake_{&store_, &shared_.counters, this, offers_ahead_};
  f::l7::TermLimits term_limits_;
  /// `proxy to` across fwd's restart: the sk_lookup links f-l7 keeps,
  /// and the hold's time (f/l7/proxy_hold.h).
  f::l7::ProxyHold proxy_hold_;
  std::vector<std::unique_ptr<TermSlot>> terms_;
  std::atomic<bool> terms_stopping_{false};
  /// Gateway API passthrough: what the last gateway update handed (its
  /// listeners and broker), and the terminator that serves it.
  struct GatewayHeld {
    f::l7::Handoff handoff;
    std::unique_ptr<f::l7::FdBroker> broker;
    std::unique_ptr<f::l7::KernelDialer> dialer;
    /// The listeners it handed (borrowed from `handoff`) and its routes.
    std::vector<f::l7::GatewayListen> listen;
    std::shared_ptr<const f::l7::GatewayConfig> config;
    /// Whether the fwd that sent it takes them back (`kGatewayAdopt`).
    bool adopt = false;
  };
  std::unique_ptr<GatewayHeld> gw_held_;
  /// When fwd went, while its Gateway listeners are held; 0 otherwise.
  uint64_t gw_hold_since_ = 0;
  std::unique_ptr<TermSlot> gw_slot_;
  std::atomic<bool> gw_stopping_{false};
  std::string stats_path_;
  std::string health_path_;
  std::vector<std::unique_ptr<Slot>> workers_;
  std::atomic<bool> stopping_{false};
  DgramDrops drops_;
  std::unique_ptr<Held> held_;
  std::mutex cfg_mu_;
  int cfg_fd_ = -1;
  bool hb_failed_ = false;
  std::atomic<bool> connected_{false};
  std::atomic<bool> taken_{false};
  std::mutex health_mu_;
  std::string failure_;

  /// Why the last handoff was not taken; "" once one is.
  void Fail(std::string why) {
    std::lock_guard lock(health_mu_);
    failure_ = std::move(why);
  }
};

auto Connect(const std::string& path) -> int {
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return -1;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    return -1;
  }
  std::ranges::copy(path, std::begin(addr.sun_path));
  // connect(2) takes the generic address.
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

/// `--probe`: judges the stats file; 0 when the probe passes.
auto Probe(const std::string& health_path, f::l7::Probe probe) -> int {
  nlohmann::json doc;
  std::ifstream in(health_path);
  if (in) {
    doc = nlohmann::json::parse(in, nullptr, /*allow_exceptions=*/false);
  }
  auto r = f::l7::Judge(doc.is_discarded() ? nlohmann::json() : doc,
                        std::time(nullptr), probe);
  std::fputs((r.say + "\n").c_str(), r.pass ? stdout : stderr);
  return r.pass ? 0 : 1;
}

/// The CPUs this process may run on (its affinity mask: a container's
/// cpuset), or 0 when that cannot be read.
auto CpusAllowed() -> size_t {
  cpu_set_t set;
  CPU_ZERO(&set);
  if (sched_getaffinity(0, sizeof(set), &set) != 0) {
    return 0;
  }
  return static_cast<size_t>(CPU_COUNT(&set));
}

}  // namespace

// CLI11 reports a bad option by exception, which CLI11_PARSE catches;
// nothing else here throws.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main(int argc, char** argv) -> int {
  CLI::App app{"f-l7: decides the flows f's policy holds for Layer 7 rules"};
  std::string socket_path(f::l7::kHandoffSocket);
  // 0: one a CPU f-l7 may run on, at most one a ring (`WorkersFor`).
  size_t workers = 0;
  uint32_t hello_timeout_ms = f::l7::kHelloTimeoutMs;
  uint32_t per_source = f::l7::kPerSourcePendingCap;
  uint32_t global = f::l7::kGlobalPendingCap;
  uint32_t stall_ms = f::l7::kStallReleaseMs;
  uint32_t names_per_s = f::l7::kAllowedNamesPerSecond;
  f::l7::TermLimits term_limits;
  uint32_t authority_wait_ms = static_cast<uint32_t>(
      term_limits.authority_wait_ns / kNsPerMs);
  size_t max_relayed = term_limits.max_conns;
  uint64_t gateway_hold_ms = term_limits.gateway_hold_ns / kNsPerMs;
  uint64_t proxy_hold_ms = term_limits.proxy_hold_ns / kNsPerMs;
  std::string stats_path;
  std::string health_path;
  std::string log_level = "info";
  std::string seccomp = "enforce";
  std::string probe;
  bool no_offers_ahead = false;
  size_t max_table_entries = 0;
  app.add_option("-s,--socket", socket_path, "fwd's handoff socket");
  app.add_option("-w,--workers", workers,
                 "worker threads, 1 to 4; 0 (the default): one a CPU "
                 "f-l7 may run on, at most 4")
      ->check(CLI::Range(0, static_cast<int>(f::l7::kRings)));
  app.add_option("--hello-timeout-ms", hello_timeout_ms,
                 "time a client has to send its whole hello or head");
  app.add_option("--per-source", per_source,
                 "pending flows one client address may have");
  app.add_option("--global", global, "pending flows in all");
  app.add_option("--stall-ms", stall_ms,
                 "a prefix that has not grown this long is released");
  app.add_option("--names-per-s", names_per_s,
                 "allowed names told fwd as flow records, a second per "
                 "zone (l7_names = all); 0: none");
  app.add_option("--authority-wait-ms", authority_wait_ms,
                 "proxy to: how long a connection the rules hand to a "
                 "proxy without reading its name waits for the name to "
                 "put in the PROXY header");
  app.add_option("--max-relayed", max_relayed,
                 "proxy to: terminated connections one worker holds at "
                 "most");
  app.add_option("--gateway-hold-ms", gateway_hold_ms,
                 "Gateway API: how long the Gateway listeners are held "
                 "for an fwd that went, accepted on by none, and a "
                 "connection read waits for it, before they are closed "
                 "and it reset");
  app.add_option("--proxy-hold-ms", proxy_hold_ms,
                 "proxy to: how long the listeners are held for an fwd "
                 "that went (one that handed its sk_lookup link), "
                 "accepted on by none, and a connection whose leg is due "
                 "waits for the next one's broker, before it is reset");
  app.add_flag("--no-offers-ahead", no_offers_ahead,
               "do not take a reload's ruleset before its programs are "
               "attached (as an f-l7 from before that): their copies "
               "wait for the handoff after the attach; for tests");
  app.add_option("--max-table-entries", max_table_entries,
                 "the most entries f-l7 holds in all its tables together "
                 "(the ipcache's too); a handoff or table update past it "
                 "is refused, said to fwd, and what f-l7 held stays in "
                 "force; 0 (the default): no bound");
  app.add_option("--health", health_path,
                 "write f-l7's state here as JSON, once a second: what "
                 "--probe reads (f/l7/health.h)");
  app.add_option("--stats", stats_path,
                 "write the counters here as JSON, once a second");
  app.add_option("--log-level", log_level, "trace, debug, info, warn, error");
  app.add_option("--seccomp", seccomp,
                 "enforce (the default): a system call off f-l7's list "
                 "kills it; log: the kernel logs it instead")
      ->check(CLI::IsMember({"enforce", "log"}));
  app.add_option("--probe", probe,
                 "ready or alive: judge the --health file a running f-l7 "
                 "writes and exit 0 or 1 (a container's probes); starts "
                 "nothing")
      ->check(CLI::IsMember({"ready", "alive"}));
  CLI11_PARSE(app, argc, argv);
  if (!probe.empty()) {
    return Probe(health_path, *f::l7::ProbeOf(probe));
  }
  // Before the seccomp filter, which has no sched_getaffinity(2).
  workers = f::l7::WorkersFor(workers, CpusAllowed());
  spdlog::set_level(spdlog::level::from_str(log_level));
  spdlog::set_pattern("%l %v");

  struct sigaction sa{};
  sa.sa_handler = OnSignal;
  sigaction(SIGTERM, &sa, nullptr);
  sigaction(SIGINT, &sa, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  // QUIC's Initial keys and AES are OpenSSL's libcrypto, whose first
  // use reads its configuration and loads its provider: done here,
  // before the seccomp filter, which would refuse what that takes.
  if (!f::l7::quic::Warm()) {
    spdlog::warn("libcrypto has no AES-128-GCM: QUIC flows are decided "
                 "with their names absent");
  }

  // Before a byte of anyone's is read, and before the first thread, so
  // every thread is under it. No filter, no f-l7: the policy's fail
  // mode decides held flows while it is down, as for any crash.
  auto mode = f::l7::SeccompModeOf(seccomp);
  if (auto installed = f::l7::InstallSeccomp(
          mode.value_or(f::l7::SeccompMode::kEnforce));
      !installed) {
    spdlog::critical("seccomp filter not installed: {}; not starting",
                     installed.error());
    return 1;
  }
  spdlog::info("seccomp filter installed ({})", seccomp);

  f::l7::Limits limits;
  limits.hello_timeout_ns = uint64_t{hello_timeout_ms} * kNsPerMs;
  limits.per_source = per_source;
  limits.global = global;
  limits.stall_release_ns = uint64_t{stall_ms} * kNsPerMs;
  limits.names_per_s = names_per_s;
  // A ruleset a reload replaced is kept for the flows its programs
  // parked, which wait at most their deadline.
  limits.keep_ns = std::max(limits.keep_ns, 3 * limits.hello_timeout_ns);
  term_limits.authority_wait_ns = uint64_t{authority_wait_ms} * kNsPerMs;
  term_limits.max_conns = max_relayed;
  term_limits.gateway_hold_ns = gateway_hold_ms * kNsPerMs;
  term_limits.proxy_hold_ns = proxy_hold_ms * kNsPerMs;
  Service service(limits, term_limits, workers, stats_path, health_path,
                  !no_offers_ahead, max_table_entries);

  std::thread heartbeat([&service] {
    uint64_t ticks = 0;
    while (!g_stop.load()) {
      service.Heartbeat();
      if (++ticks % kStatsEvery == 0) {
        service.WriteStats();
      }
      std::this_thread::sleep_for(kHeartbeatPeriod);
    }
  });

  spdlog::info("f-l7 starting: {} worker(s), handoff at {}", workers,
               socket_path);
  bool said_waiting = false;
  while (!g_stop.load()) {
    int sock = Connect(socket_path);
    if (sock < 0) {
      if (!said_waiting) {
        spdlog::info("waiting for fwd at {}: {}", socket_path,
                     std::strerror(errno));
        said_waiting = true;
      }
      service.CheckGatewayHold();
      service.CheckProxyHold();
      // Sooner while connections queue for the next fwd.
      bool holding = service.HoldingGateway() || service.HoldingProxy();
      std::this_thread::sleep_for(holding ? kReconnectHeld : kReconnect);
      continue;
    }
    said_waiting = false;
    service.SetConnected(true);
    spdlog::info("connected to fwd");
    service.Hello(sock);
    while (!g_stop.load()) {
      service.CheckGatewayHold();
      service.CheckProxyHold();
      pollfd pfd{.fd = sock, .events = POLLIN, .revents = 0};
      bool holding = service.HoldingGateway() || service.HoldingProxy();
      if (::poll(&pfd, 1, holding ? kPollHeldMs : kPollMs) <= 0) {
        continue;
      }
      auto h = f::l7::RecvHandoff(sock);
      if (!h) {
        spdlog::warn("handoff connection: {}; reconnecting", h.error());
        break;
      }
      if (f::l7::IsTableUpdate(h->doc) || f::l7::IsTableDelta(h->doc)) {
        h->CloseAll();
        service.Update(h->doc);
        continue;
      }
      if (f::l7::IsRulesetOffer(h->doc)) {
        h->CloseAll();
        service.Prepare(h->doc);
        continue;
      }
      if (f::l7::IsGatewayUpdate(h->doc)) {
        service.Gateway(std::move(*h));
        continue;
      }
      if (f::l7::IsProxyHoldUpdate(h->doc)) {
        service.ProxyHold(std::move(*h));
        continue;
      }
      service.Take(std::move(*h));
    }
    service.SetConnected(false);
    // The Gateways' listeners are fwd's to hand: with fwd gone, nothing
    // is routed by what fwd may since have taken away. They are held
    // for the next fwd, which takes them back from the hello.
    service.HoldGateway();
    // `proxy to`'s, where fwd handed its sk_lookup link, until the next
    // fwd's handoff.
    service.HoldProxy();
    ::close(sock);
  }
  heartbeat.join();
  service.WriteStats();
  spdlog::info("f-l7 stopping");
  return 0;
}
