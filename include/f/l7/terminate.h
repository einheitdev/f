/// @file terminate.h
/// @brief f-l7's half of `proxy to` (LAYER7_REDESIGN.md § 12): the
/// connections it terminates, decided on their opening bytes and then
/// handed to a proxy, connected onward, or reset.
///
/// A TCP port a policy hands to a proxy is terminated: the zone's
/// `@xdp` program marks the SYN's conntrack entry TERMINATE (its
/// `l7_base` the zone's id) and passes it up, fwd's policy route makes
/// it local, and the namespace's sk_lookup program gives it to one of
/// f-l7's listeners, which fwd made (`IP_TRANSPARENT`, so the accepted
/// socket answers from the address the client asked for) and handed
/// over. A `Terminator` is one worker's share of that: its listeners
/// (one per family), an epoll set, and the connections it holds.
///
/// A connection it accepts is checked against conntrack (a TERMINATE
/// entry for its tuple, whose zone the ruleset has), counted against
/// the park's per-source and global pending caps, and decided by the
/// zone's rules from its first L7 rule on (`Evaluate`) with the facts
/// its opening bytes give (`ExtractFacts`) and the datapath tail's pick
/// the entry keeps (`l7_copies`), read until a hello or a
/// request head is whole, the client half-closes, or the hello deadline
/// (reset, as the park resets). A connection the rules decide without
/// L7 fields (`DecideEarly`) is acted on at once: dropped, or connected
/// onward; one handed to a proxy waits up to `authority_wait_ns` for
/// the name to put in the header.
///
/// - drop or reject: the client is reset, and fwd told of the drop;
/// - allow or redirect: connected onward to the original destination,
///   from the client's own address, or the node's for an endpoints
///   zone's connection (a Kubernetes node's pods), by a socket fwd
///   makes (`Dialer`, f/l7/broker.h), then relayed; the zone a redirect
///   names is the box's routes', which pick the way out;
/// - proxy to: connected to the upstream, the PROXY v2 header first
///   (f/l7/proxy_v2.h), then relayed.
///
/// An allowed or proxied connection's name is a flow record at fwd
/// where its zone records names (`l7_names = all`), bounded as the
/// park's are.
///
/// The relay moves bytes both ways through user space (decision 8),
/// one read's worth (`kChunk`) held back per direction while the far
/// side cannot take it, half-closes passed on, a reset of either side
/// passed on as a reset of the other. Every socket f-l7 holds dies with
/// it: a restart resets (or closes) every terminated connection; new
/// ones queue in fwd's listeners meanwhile.
///
/// fwd's restart is not f-l7's: where the fwd that went handed f-l7 its
/// sk_lookup link (so the kernel goes on sending terminated SYNs to the
/// listeners while no fwd runs), the terminator holds (`Hold`): the
/// listeners accepted on by none, the kernel queueing what comes, and a
/// connection whose far leg is due, or was being asked as the broker
/// went, waiting with its bytes for the next fwd's broker. That one's
/// handoff decides it again by the ruleset then in force (`Rebind`),
/// and its new listeners replace the old, which are accepted on for a
/// while yet (`Drain`) for what they queued. The relay goes on
/// throughout.
#ifndef INCLUDE_F_L7_TERMINATE_H_
#define INCLUDE_F_L7_TERMINATE_H_

#include <sys/socket.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "f/l7/broker.h"
#include "f/l7/daemon.h"
#include "f/l7/eval.h"
#include "f/l7/gateway.h"
#include "f/l7_abi.h"

namespace f::l7 {

/// Opens the far leg of a terminated connection: a non-blocking socket
/// whose connect has started, which the caller owns, or an errno.
class Dialer {
 public:
  Dialer() = default;
  Dialer(const Dialer&) = delete;
  Dialer(Dialer&&) = delete;
  auto operator=(const Dialer&) -> Dialer& = delete;
  auto operator=(Dialer&&) -> Dialer& = delete;
  virtual ~Dialer() = default;
  /// To the flow's original destination (`daddr`:`dport`), from the
  /// client's address (`saddr`:`sport`) or the one the zone's rewrites
  /// give it: an allowed flow.
  virtual auto Onward(const Tuple& flow) -> std::expected<int, int> = 0;
  /// To an upstream, from the box's own address, for `flow`.
  virtual auto ToProxy(const Tuple& flow, const Upstream& up)
      -> std::expected<int, int> = 0;
  /// To the Gateway backend `to` a route picked for `flow` (a
  /// connection accepted on a Gateway's node port), from the node's own
  /// address. ENOTSUP where the dialer does not do them.
  virtual auto ToBackend(const Tuple& flow, const ProxyAddr& to)
      -> std::expected<int, int> {
    (void)flow;
    (void)to;
    return std::unexpected(ENOTSUP);
  }
};

/// Whether a dialer's errno says the broker went (fwd's end of the
/// pair closed, as when fwd stops), not that a leg was refused or its
/// connect failed.
auto BrokerGone(int error) -> bool;

/// The kernel's, through fwd: f-l7 opens no connection itself
/// (f/l7/broker.h), fwd opens and connects both legs, and destroys a
/// TIME_WAIT socket in an onward leg's way, which is counted here.
class KernelDialer : public Dialer {
 public:
  KernelDialer(SocketBroker* broker, Counters* counters);
  auto Onward(const Tuple& flow) -> std::expected<int, int> override;
  auto ToProxy(const Tuple& flow, const Upstream& up)
      -> std::expected<int, int> override;
  auto ToBackend(const Tuple& flow, const ProxyAddr& to)
      -> std::expected<int, int> override;

 private:
  SocketBroker* broker_;
  Counters* counters_;
};

/// The address `port` at `addr` of `family` (4 or 6), as a sockaddr.
auto SockaddrOf(uint8_t family, const decltype(Tuple::saddr)& addr,
                uint16_t port, sockaddr_storage* out) -> socklen_t;

/// The tuple of an accepted connection: the peer is the client
/// (`saddr`), the local end the destination it asked for (`daddr`).
/// False for a family that is neither.
auto TupleOfAccepted(const sockaddr_storage& peer,
                     const sockaddr_storage& local, Tuple* out) -> bool;

/// A Gateway listener f-l7 accepts on (f/l7/gateway.h): its
/// descriptor, borrowed, and the node port its routes are under.
struct GatewayListen {
  int fd = -1;
  uint16_t port = 0;
};

/// A terminator's bounds, beside the park's (`Limits`).
struct TermLimits {
  /// How long a connection handed to a proxy without its name being
  /// needed waits for the name (its first bytes) before it goes on
  /// without one: what a protocol whose server speaks first costs.
  uint64_t authority_wait_ns = 250'000'000;
  /// How long an onward or proxy connect may take.
  uint64_t connect_timeout_ns = 10'000'000'000;
  /// Terminated connections one terminator holds at most; more are
  /// reset at once.
  size_t max_conns = 8192;
  /// How long a Gateway connection whose name is read waits for a
  /// broker to ask its backend's leg of, while fwd is away (it is
  /// reset after): what an fwd started again, the kubelet's back-off
  /// included, may take.
  uint64_t gateway_hold_ns = 60'000'000'000;
  /// How long a terminated connection whose far leg is due waits for
  /// the next fwd's broker while fwd is away (`Hold`; reset after).
  uint64_t proxy_hold_ns = 60'000'000'000;
  /// How long the listeners of an fwd that went are accepted on after
  /// the next one's handoff (`Drain`): a handshake the kernel had begun
  /// on one completes into its queue for a while yet.
  uint64_t drain_ns = 5'000'000'000;
};

class Terminator {
 public:
  /// The bytes moved per read, and held back at most per direction.
  static constexpr size_t kChunk = 16384;
  /// The opening bytes read at most for the facts: the reassembler's
  /// bound (16 KiB of hello and a record header).
  static constexpr size_t kHeadMax = 16384 + 5;

  using Clock = std::function<uint64_t()>;
  /// A uniform 64-bit number, for a Gateway route's pick of a backend.
  using Draw = std::function<uint64_t()>;

  /// `clock` is CLOCK_MONOTONIC unless a test gives another.
  Terminator(Shared* shared, TermLimits limits, Clock clock = nullptr);
  Terminator(const Terminator&) = delete;
  Terminator(Terminator&&) = delete;
  auto operator=(const Terminator&) -> Terminator& = delete;
  auto operator=(Terminator&&) -> Terminator& = delete;
  ~Terminator();

  /// The listeners to accept on (-1: none of that family), borrowed,
  /// and what the connections are checked and dialled by. The
  /// connections held are kept; with a dialer, those that waited for
  /// one (`Hold`) are decided again by the ruleset in force now, from
  /// the bytes they sent, and their legs asked of it. Only while
  /// nothing else calls this terminator.
  void Rebind(int listen4, int listen6, CtMaps maps, Dialer* dialer,
              DropSink* drops);

  /// Whether a far leg asked as the broker went (`BrokerGone`) waits
  /// for the next fwd's (`Hold`) rather than being reset: true once the
  /// fwd in force handed f-l7 what keeps its listeners served while it
  /// is away. False (the default) is the terminator as before it.
  void SetHoldable(bool holdable) { holdable_ = holdable; }
  /// fwd went, and `SetHoldable`: the listeners are kept and accepted
  /// on by none (the kernel queues new connections), and a connection
  /// whose far leg is due waits, its bytes kept and nothing more read,
  /// for the next `Rebind` with a dialer, or until it has waited
  /// `proxy_hold_ns` in all, however many fwds went meanwhile, when it
  /// is reset. The listeners being drained (`Drain`) are kept as the
  /// others, accepted on by none and closed by none: the program f-l7
  /// holds may be the one that gives them SYNs (an fwd that went after
  /// its handoff and before its link, f/l7/proxy_hold.h). The next
  /// `Rebind` or `Unhold` drains them for `drain_ns` from then. The
  /// connections relayed go on.
  void Hold();
  /// No fwd came back in time: what waits is reset, and the listeners
  /// are accepted on again with no broker, so a new connection's leg
  /// fails as it did before `Hold`.
  void Unhold();
  /// The listeners of an fwd that went, owned from here: accepted on
  /// (their connections admitted as any other's) for `drain_ns`, then
  /// closed; while held (`Hold`), neither.
  void Drain(const std::vector<int>& listeners);
  /// Terminated connections waiting for a broker now (`Hold`).
  [[nodiscard]] auto ProxyWaiting() const -> size_t;
  /// Listeners of an fwd that went still accepted on (`Drain`).
  [[nodiscard]] auto Draining() const -> size_t { return drain_.size(); }

  /// Gateway API passthrough (f/l7/gateway.h): the Gateway listeners
  /// to accept on (replacing those before), the routes their
  /// connections are decided by, and the dialer their legs to the
  /// backends are asked of. A connection accepted on one is read until
  /// its ClientHello is whole (or the hello deadline), its name matched
  /// against the routes of the listener's node port, a backend picked
  /// and connected to, and the bytes moved unchanged; a name no route
  /// takes, a share with no endpoint, or a leg fwd refuses is reset.
  /// The connections held are kept. Only while nothing else calls this
  /// terminator.
  ///
  /// Routes and no `dialer` hold the gateway while fwd is away: the
  /// listeners are kept and accepted on by none (the kernel queues what
  /// comes), and a connection whose name is read, or whose leg the
  /// broker could not be asked of (it went: `BrokerGone`), waits, its
  /// bytes kept, for the next call with a dialer, which decides it by
  /// the routes it gives (never by those before), or for
  /// `gateway_hold_ns`, when it is reset. No routes and no dialer: no
  /// gateway, and what waited is reset.
  void SetGateway(std::vector<GatewayListen> listeners,
                  std::shared_ptr<const GatewayConfig> config,
                  Dialer* dialer);
  /// Gateway connections waiting for a dialer now.
  [[nodiscard]] auto GatewayWaiting() const -> size_t;
  /// The draws a route's pick reads (tests); a random device otherwise.
  void SetDraw(Draw draw) { draw_ = std::move(draw); }

  /// Waits up to `timeout_ms` for events, handles them, and the
  /// deadlines.
  void Turn(int timeout_ms);

  /// The connections held now.
  [[nodiscard]] auto Connections() const -> size_t { return conns_.size(); }

 private:
  /// kAwait: a Gateway connection read and waiting for a dialer, or a
  /// terminated one waiting for a broker (above).
  enum class Phase : uint8_t { kPeek, kConnecting, kRelay, kAwait };

  /// A listener of an fwd that went (`Drain`), and until when.
  struct Drained {
    int fd = -1;
    uint64_t until_ns = 0;
  };

  struct Conn {
    uint64_t id = 0;
    int client = -1;
    int up = -1;
    Phase phase = Phase::kPeek;
    Tuple flow;
    uint32_t zone_id = 0;
    /// The datapath tail's pick the terminate step kept for the SYN
    /// (the entry's `l7_copies`): what decides the connection where the
    /// rules before the tail do not, as a parked flow's copy carries it.
    uint16_t tail = 0;
    /// The node port of the Gateway listener it came in by; 0 for a
    /// terminated connection.
    uint16_t gw_port = 0;
    bool pended = false;
    uint64_t deadline_ns = 0;
    /// What the rules said before the bytes (`DecideEarly`), and of
    /// which policy: one that has since been replaced (a reload, the
    /// next fwd's handoff) decides it again (`Decide`).
    std::optional<Decision> early;
    std::weak_ptr<const Policy> early_of;
    /// Until when it may wait for a broker (`Hold`), from the first
    /// time it did; 0 before.
    uint64_t hold_until_ns = 0;
    std::vector<uint8_t> head;
    std::vector<uint8_t> to_up;
    size_t to_up_off = 0;
    std::vector<uint8_t> to_client;
    size_t to_client_off = 0;
    bool client_eof = false;
    bool up_eof = false;
    bool client_shut = false;
    bool up_shut = false;
    uint32_t client_events = 0;
    uint32_t up_events = 0;
  };

  void Accept(int listener, uint16_t gw_port = 0);
  void Admit(int fd, const Tuple& flow, uint64_t now);
  void AdmitGateway(int fd, const Tuple& flow, uint16_t port, uint64_t now);
  /// A Gateway connection's route and backend, by its name (above).
  void DecideGateway(Conn& c, bool deadline, uint64_t now);
  /// A Gateway connection to wait for a dialer (above).
  void AwaitDialer(Conn& c, uint64_t now);
  /// A terminated connection to wait for a broker (`Hold`).
  void AwaitLeg(Conn& c, uint64_t now);
  /// A terminated connection that waited, decided again by the ruleset
  /// in force now (`Rebind`).
  void Redecide(Conn& c, uint64_t now);
  /// Whether `early` is acted on before any byte (`Admit`): a decision
  /// by the tuple alone, or to a transparent proxy, which takes no
  /// header to wait for a name for.
  [[nodiscard]] static auto ActsAtOnce(const Decision& early,
                                       const ZoneRules& zone,
                                       const Policy& policy) -> bool;
  /// The listeners `listen4_` and `listen6_` in the epoll set, or out.
  void Listening(bool on);
  /// `drain_` in the epoll set again, by their index now.
  void WatchDrains();
  /// `drain_` drained again after a hold, for `drain_ns` from now.
  void ResumeDrains();
  /// `c.early` decided again by `policy`, its zone `zone`, where it was
  /// decided by another.
  static void EarlyNow(Conn& c, const std::shared_ptr<const Policy>& policy,
                       const ZoneRules& zone);
  void OnClient(Conn& c, uint32_t events, uint64_t now);
  void OnUp(Conn& c, uint32_t events, uint64_t now);
  void ReadHead(Conn& c, uint64_t now);
  void Decide(Conn& c, bool deadline, uint64_t now);
  void Act(Conn& c, const Decision& d, const Facts& facts,
           const ZoneRules& zone, uint64_t now);
  /// An allowed or proxied connection's name, a flow record at fwd
  /// where its zone records names (`l7_names = all`).
  void Named(const Conn& c, const Decision& d, const Facts& facts,
             const ZoneRules& zone, uint64_t now);
  /// A drop event at fwd for a connection reset by `d`'s rule, or for
  /// one `d` allowed whose onward leg fwd refused.
  void Refused(const Conn& c, const Decision& d, const Facts& facts,
               uint64_t now);
  void Connected(Conn& c);
  /// Reads `from`, writes `to`; what `to` cannot take waits in
  /// `pending`. False when the connection was ended.
  auto Pump(Conn& c, bool from_client) -> bool;
  auto Flush(Conn& c, bool to_client) -> bool;
  /// Ends the connection: both sockets closed, cleanly or by a reset.
  void End(Conn& c, bool reset);
  void Unpend(Conn& c);
  /// The epoll interest of both sockets, from the connection's state.
  void Update(Conn& c);
  void Watch(int fd, uint64_t tag, uint32_t want, uint32_t* have);
  void Sweep(uint64_t now);
  auto Find(uint64_t id) -> Conn*;
  [[nodiscard]] auto Now() const -> uint64_t;

  Shared* shared_;
  TermLimits limits_;
  Clock clock_;
  int epfd_ = -1;
  int listen4_ = -1;
  int listen6_ = -1;
  CtMaps maps_;
  Dialer* dialer_ = nullptr;
  DropSink* drops_ = nullptr;
  bool listening_ = false;
  bool holdable_ = false;
  bool holding_ = false;
  std::vector<Drained> drain_;
  std::vector<GatewayListen> gw_listen_;
  std::shared_ptr<const GatewayConfig> gw_;
  Dialer* gw_dialer_ = nullptr;
  Draw draw_;
  uint64_t next_id_ = 1;
  uint64_t last_sweep_ = 0;
  std::unordered_map<uint64_t, Conn> conns_;
  std::array<uint8_t, kChunk> buf_{};
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_TERMINATE_H_
