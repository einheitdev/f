/// @file daemon.h
/// @brief f-l7's flow state machine: copies in, verdicts, re-injected
/// segments and RSTs out (LAYER7_REDESIGN.md § 2.4 to § 2.13;
/// LAYER7_PHASE1.md milestone 4).
///
/// One `Worker` per thread drains its rings (worker i takes rings i,
/// i + N, ...); the datapath picks a flow's ring by its tuple, so a
/// flow's copies stay in order on one worker and a worker's flow table
/// needs no lock. Everything outside the process is behind an
/// interface: the conntrack maps (`CtMap`), the raw sockets (`Sender`),
/// the drop events (`DropSink`) and the clock (the `now_ns` every call
/// is given), so the whole machine runs in a test.
///
/// A pending flow's copies are reassembled against `l7_base`; when the
/// contiguous prefix is a whole ClientHello or request head (or cannot
/// become one), the zone's rules decide. The verdict is written before
/// anything is sent. Allow: the held bytes go out in the client's own
/// segments, through the raw socket on the egress interface the park's
/// FIB lookup named, and the decided bytes stay here until the server
/// acknowledges past them, for the guard's resend. Deny: a RST to each
/// side and a drop event. A prefix that has not grown for the stall
/// time is released (sent, and frozen); the deadline decides with
/// whatever the bytes say by then; the per-source and global caps
/// refuse a flow at once, with RSTs.

#ifndef INCLUDE_F_L7_DAEMON_H_
#define INCLUDE_F_L7_DAEMON_H_

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "f/l7/bounds.h"
#include "f/l7/decided.h"
#include "f/l7/eval.h"
#include "f/l7/quic.h"
#include "f/l7/reassembly.h"
#include "f/l7/report.h"
#include "f/l7/segments.h"
#include "f/l7_abi.h"

namespace f::l7 {

/// What f-l7 decides by: a bundle's ruleset and its tables' entries.
struct Policy {
  Ruleset ruleset;
  MemoryTables tables;
};

/// § 2.12's bounds and timers, in nanoseconds where they are times.
struct Limits {
  uint64_t hello_timeout_ns = uint64_t{kHelloTimeoutMs} * 1'000'000;
  uint32_t per_source = kPerSourcePendingCap;
  uint32_t global = kGlobalPendingCap;
  uint64_t stall_release_ns = uint64_t{kStallReleaseMs} * 1'000'000;
  /// How long decided bytes are kept for the guard at most: a server
  /// that has not acknowledged them by then is not answering.
  uint64_t retain_ns = 10'000'000'000;
  /// How often a retained flow's entry is read, to let it go once the
  /// datapath cleared its guard.
  uint64_t retain_check_ns = 100'000'000;
  /// Allowed names told fwd a second, per zone (`l7_names = all`); 0
  /// tells none.
  uint32_t names_per_s = kAllowedNamesPerSecond;
  /// How long a ruleset no longer in force (or offered ahead of a
  /// reload and not yet handed off) is kept for the copies stamped with
  /// it: longer than any flow it parked may wait for its deadline.
  uint64_t keep_ns = 3 * (uint64_t{kHelloTimeoutMs} * 1'000'000);
};

/// Rulesets kept beside the one in force, at most (`Limits::keep_ns`):
/// a burst of reloads lets the oldest go, and a copy stamped with one
/// waits for its deadline and is refused, as with no ruleset.
inline constexpr size_t kRulesetsKept = 4;

/// A token bucket per zone: `per_s` a second, as many at once. Not
/// thread safe; `Shared` holds it under its lock.
class NameBudget {
 public:
  explicit NameBudget(uint32_t per_s) : per_s_(per_s) {}
  /// One more for `zone_id` at `now_ns`, or false: over the rate.
  auto Take(uint32_t zone_id, uint64_t now_ns) -> bool;

 private:
  struct Bucket {
    double tokens = 0;
    uint64_t at_ns = 0;
    bool seen = false;
  };
  uint32_t per_s_;
  std::map<uint32_t, Bucket> buckets_;
};

/// Where a packet goes. `ifindex` is the interface the output path
/// sends it out of (0: where the route says), by the raw socket. With
/// `link`, it goes as a whole frame on that link instead, as the
/// datapath forwarded the flow's own segments (`fwl_l7_hop`), and by
/// the raw socket only if that send fails. `local`: the flow is one the
/// box's own socket opened (the copies' `kFlagLocal`), which nothing
/// forwards: its packets, built one hop down as forwarding would take
/// them, go out with that hop given back.
struct Hop {
  uint32_t ifindex = 0;
  std::optional<LinkHop> link;
  bool local = false;
};

/// How a packet left, or that it did not.
enum class SendResult : uint8_t {
  kFailed,
  /// By the raw socket, through the output path.
  kRoute,
  /// As a frame on the link forwarding used.
  kLink,
};

/// Where packets leave: the raw and packet sockets, or a test's list.
/// A packet is whole from its IP header on, its family the header's
/// version.
class Sender {
 public:
  Sender() = default;
  Sender(const Sender&) = delete;
  Sender(Sender&&) = delete;
  auto operator=(const Sender&) -> Sender& = delete;
  auto operator=(Sender&&) -> Sender& = delete;
  virtual ~Sender() = default;
  /// Sends `packet` by `hop`.
  virtual auto Send(std::span<const uint8_t> packet, const Hop& hop)
      -> SendResult = 0;
};

/// A held flow f-l7 denied, for fwd's drop events (decision 3: names
/// are recorded on drops).
struct DropNotice {
  uint64_t ts_ns = 0;
  uint32_t zone_id = 0;
  /// The deciding rule's index in its block; nullopt for the block's
  /// default, and for a flow refused by a cap or with no rules.
  std::optional<uint32_t> block_rule;
  /// True when no rule decided: a cap, or a zone the ruleset lacks.
  bool refused = false;
  uint32_t policy_id = 0;
  /// The packet as the client sent it.
  Tuple wire;
  /// The flow's protocol: TCP, or UDP for QUIC.
  uint8_t proto = kIpProtoTcp;
  uint32_t ifindex = 0;
  /// The SNI, else the Host, when valid; empty otherwise.
  std::string name;
};

class DropSink {
 public:
  DropSink() = default;
  DropSink(const DropSink&) = delete;
  DropSink(DropSink&&) = delete;
  auto operator=(const DropSink&) -> DropSink& = delete;
  auto operator=(DropSink&&) -> DropSink& = delete;
  virtual ~DropSink() = default;
  virtual void Dropped(const DropNotice& notice) = 0;
  /// A decided flow's name: every denied one that has a name, and an
  /// allowed one where its zone records names (`l7_names = all`).
  virtual void Named(const NameNotice& /*notice*/) {}
};

/// f-l7's own counters, every worker's together.
struct Counters {
  /// Ring records, and those refused by the decoder or unreadable.
  std::atomic<uint64_t> events{0};
  std::atomic<uint64_t> bad_events{0};
  std::atomic<uint64_t> guard_events{0};
  /// IPv6 copies behind extension headers, read past them.
  std::atomic<uint64_t> ext_headers{0};
  /// Flows that became pending here.
  std::atomic<uint64_t> flows{0};
  std::atomic<uint64_t> allowed{0};
  std::atomic<uint64_t> denied{0};
  /// Decided with no L7 fields (neither TLS nor HTTP).
  std::atomic<uint64_t> absent{0};
  std::atomic<uint64_t> deadline{0};
  std::atomic<uint64_t> cap_source{0};
  std::atomic<uint64_t> cap_global{0};
  std::atomic<uint64_t> released{0};
  /// Guarded (or late) copies answered with the decided bytes.
  std::atomic<uint64_t> guard_resends{0};
  /// Copies reaching into a released prefix, answered with it.
  std::atomic<uint64_t> frozen_resends{0};
  /// A guarded copy of a flow this f-l7 does not hold (a restart),
  /// decided again as if pending (decision 5).
  std::atomic<uint64_t> redecided{0};
  /// A pending flow met after a restart whose head the f-l7 before
  /// had released: those bytes reached the server and will not come
  /// again, so the flow cannot be decided by name. Reset (closed) or
  /// allowed uninspected (bypass), by the zone's fail mode, at once.
  std::atomic<uint64_t> lost_head_reset{0};
  std::atomic<uint64_t> lost_head_bypass{0};
  /// Copies of flows decided and let go: re-injected as they are
  /// (allowed, guard over), or dropped (denied, or gone).
  std::atomic<uint64_t> late_reinjected{0};
  std::atomic<uint64_t> late_dropped{0};
  std::atomic<uint64_t> packets_sent{0};
  /// Of those, sent as frames on the link forwarding used; and sends
  /// on the link the kernel refused, sent by the raw socket instead.
  std::atomic<uint64_t> link_sent{0};
  std::atomic<uint64_t> link_fallback{0};
  std::atomic<uint64_t> send_errors{0};
  std::atomic<uint64_t> rsts{0};
  std::atomic<uint64_t> build_errors{0};
  /// The verdict found no entry (reaped), or the write failed.
  std::atomic<uint64_t> verdict_gone{0};
  std::atomic<uint64_t> verdict_failed{0};
  /// A copy whose zone the ruleset does not have.
  std::atomic<uint64_t> unknown_zone{0};
  /// Flows whose decision waited for the ruleset their copies were
  /// stamped with (a reload's programs attached before fwd handed it);
  /// of those, the ones refused at their deadline because it never
  /// came (counted in `unknown_zone` too, as a flow with no rules).
  std::atomic<uint64_t> ruleset_waits{0};
  std::atomic<uint64_t> ruleset_unknown{0};
  /// Flows decided by a ruleset other than the one in force: the copies
  /// of a reload's old programs after the handoff, and of its new ones
  /// before it (offered ahead).
  std::atomic<uint64_t> ruleset_not_in_force{0};
  /// Rulesets fwd offered ahead of a reload, taken; and those refused.
  std::atomic<uint64_t> rulesets_offered{0};
  std::atomic<uint64_t> ruleset_offer_errors{0};
  /// A ruleset that replaced a kept one of another source with the
  /// same stamp (24 bits: rare, and then the older one is let go).
  std::atomic<uint64_t> ruleset_stamp_clashes{0};
  /// Flows allowed by a ruleset older than the one in force (a reload's
  /// old programs' copies after the handoff), written with the first
  /// entry of the one in force that forwards the way the deciding one
  /// did, where that is another (`decided_carried`), or refused where
  /// none does (`decided_rule_gone`). f/l7/decided.h.
  std::atomic<uint64_t> decided_carried{0};
  std::atomic<uint64_t> decided_rule_gone{0};
  /// What the sweeps after a handoff did to allowed entries: rewritten
  /// to an entry that forwards their way, failed closed because none
  /// does, or because no ruleset f-l7 holds names their entry; and how
  /// many sweeps ran (f/l7/decided.h, `SweepDecided`).
  std::atomic<uint64_t> sweeps{0};
  std::atomic<uint64_t> swept_moved{0};
  std::atomic<uint64_t> swept_gone{0};
  std::atomic<uint64_t> swept_unknown{0};
  std::atomic<uint64_t> retain_timeout{0};
  /// Allowed names told fwd as flow records, and those left out by
  /// the rate (`Limits::names_per_s`).
  std::atomic<uint64_t> names_recorded{0};
  std::atomic<uint64_t> names_suppressed{0};
  /// Table updates fwd sent after a runtime write, taken and refused
  /// (whole tables and deltas, f/l7/table_delta.h, together).
  std::atomic<uint64_t> table_updates{0};
  std::atomic<uint64_t> table_update_errors{0};
  /// Of those taken, deltas; deltas refused for a generation f-l7 did
  /// not hold; and the times the standby policy was copied whole
  /// (f/l7/policy_store.h).
  std::atomic<uint64_t> table_deltas{0};
  std::atomic<uint64_t> table_delta_gaps{0};
  std::atomic<uint64_t> table_standby_copies{0};
  /// QUIC (LAYER7_REDESIGN.md § 4): flows that became pending here,
  /// held datagrams sent on after an allow, guarded datagrams sent on
  /// (they agree with the decided connection, or are of another one
  /// allowed for itself) and dropped (they disagree, or are of another
  /// connection denied), and datagrams never sent: CRYPTO bytes other
  /// than the ones read, or an Initial that does not open.
  std::atomic<uint64_t> quic_flows{0};
  std::atomic<uint64_t> quic_sent{0};
  std::atomic<uint64_t> quic_guard_sent{0};
  std::atomic<uint64_t> quic_guard_dropped{0};
  std::atomic<uint64_t> quic_unsent{0};
  /// Flows pending now, and decided ones kept for the guard.
  std::atomic<int64_t> pending{0};
  std::atomic<int64_t> retained{0};
  /// `proxy to` (f/l7/terminate.h): connections f-l7's listeners took;
  /// those refused for no TERMINATE entry or no rules, for a cap, at
  /// the deadline; decided by a drop, connected onward, handed to a
  /// proxy; onward or proxy connects that failed; TIME_WAIT sockets fwd
  /// destroyed for an onward connect; connections ended cleanly or by
  /// a reset; terminated connections open now.
  std::atomic<uint64_t> term_accepted{0};
  std::atomic<uint64_t> term_unverified{0};
  std::atomic<uint64_t> term_capped{0};
  std::atomic<uint64_t> term_deadline{0};
  std::atomic<uint64_t> term_denied{0};
  std::atomic<uint64_t> term_onward{0};
  std::atomic<uint64_t> term_proxied{0};
  std::atomic<uint64_t> term_connect_failed{0};
  /// An onward leg fwd refused for its destination (an endpoints zone's
  /// destination the node would not have masqueraded for).
  std::atomic<uint64_t> term_onward_refused{0};
  /// Of those, the ones fwd refused for their route: the leg would have
  /// left by another interface than the masquerading zone's (a pod's
  /// veth, the tunnel, WireGuard).
  std::atomic<uint64_t> term_onward_refused_route{0};
  /// A leg to a transparent upstream fwd refused: the flow of the other
  /// family, a route the proxy's replies would not come back by, or
  /// the leg's 4-tuple another connection's.
  std::atomic<uint64_t> term_proxy_refused{0};
  std::atomic<uint64_t> term_tw_destroyed{0};
  std::atomic<uint64_t> term_closed{0};
  std::atomic<uint64_t> term_reset{0};
  /// Gateway API passthrough (f/l7/gateway.h): connections accepted on
  /// a Gateway's node port, sent to a backend, reset for a name no
  /// route takes, for a share with no endpoint, for a leg fwd refused,
  /// and at the hello deadline. Their relay is counted with the
  /// terminated connections' (`term_closed`, `term_reset`,
  /// `term_connect_failed`, `term_open`).
  std::atomic<uint64_t> gw_accepted{0};
  std::atomic<uint64_t> gw_routed{0};
  std::atomic<uint64_t> gw_no_route{0};
  std::atomic<uint64_t> gw_no_backend{0};
  std::atomic<uint64_t> gw_refused{0};
  std::atomic<uint64_t> gw_deadline{0};
  /// Gateway connections that waited for an fwd started again to route
  /// them (f/l7/terminate.h's `SetGateway`), and those of them reset
  /// because none came in time.
  std::atomic<uint64_t> gw_held{0};
  std::atomic<uint64_t> gw_hold_expired{0};
  /// `proxy to` connections that waited for an fwd started again to
  /// ask their leg of (f/l7/terminate.h's `Hold`), those of them reset
  /// because none came in time, and those accepted from the listeners
  /// of an fwd that went after the next one's handoff (`Drain`).
  std::atomic<uint64_t> term_held{0};
  std::atomic<uint64_t> term_hold_expired{0};
  std::atomic<uint64_t> term_drained{0};
  std::atomic<int64_t> term_open{0};
};

/// The counters as (name, value), in a fixed order, for status.
auto CounterValues(const Counters& c)
    -> std::vector<std::pair<std::string_view, int64_t>>;

/// Sends `packet` by `hop`, counting how it left (`link_sent`,
/// `link_fallback`, `send_errors`). True if it did.
auto SendCounted(Sender* sender, std::span<const uint8_t> packet,
                 const Hop& hop, Counters* counters) -> bool;

/// What every worker shares: the policy, the caps, the counters.
class Shared {
 public:
  explicit Shared(Limits limits)
      : limits_(limits), names_(limits.names_per_s) {}

  [[nodiscard]] auto GetLimits() const -> const Limits& { return limits_; }

  /// The policy in force; null until the first handoff.
  [[nodiscard]] auto GetPolicy() const -> std::shared_ptr<const Policy>;
  /// `policy` in force from `now_ns` (CLOCK_MONOTONIC) on: a handoff,
  /// or new tables for the ruleset in force. The policy it replaces is
  /// kept for `Limits::keep_ns` when its ruleset's stamp differs, for
  /// copies its programs stamped before a reload swapped them.
  void SetPolicy(std::shared_ptr<const Policy> policy, uint64_t now_ns = 0);
  /// A ruleset fwd offers before a reload attaches its programs
  /// (f/l7/handoff.h, `kUpdateRuleset`): not in force, but kept for
  /// `Limits::keep_ns`, so the copies the new programs stamp with it
  /// are decided by it before the handoff that puts it in force.
  void Prepare(std::shared_ptr<const Policy> policy, uint64_t now_ns);
  /// The policy a copy stamped `stamp` is decided by: the one in force
  /// if its ruleset has that stamp, else a kept one that has; null when
  /// none does (the ruleset has not come, or was let go).
  [[nodiscard]] auto PolicyFor(uint32_t stamp, uint64_t now_ns)
      -> std::shared_ptr<const Policy>;
  /// The rulesets kept beside the one in force, at `now_ns`.
  [[nodiscard]] auto Kept(uint64_t now_ns) -> size_t;
  /// The kept rulesets, at `now_ns`: those in force before the one in
  /// force now (`older`), and those offered ahead of a reload not yet
  /// handed off (`newer`).
  struct KeptRulesets {
    std::vector<std::shared_ptr<const Policy>> older;
    std::vector<std::shared_ptr<const Policy>> newer;
  };
  [[nodiscard]] auto KeptByAge(uint64_t now_ns) -> KeptRulesets;
  /// Whether `policy` is a kept one that was in force before the one in
  /// force now: a flow it decides is forwarded by the program of the
  /// one in force.
  [[nodiscard]] auto IsOlder(const Policy* policy) -> bool;

  enum class Pend : uint8_t { kOk, kSourceCap, kGlobalCap };

  /// Counts a new pending flow from `source` (the client's address,
  /// as it sent it), or refuses it by a cap.
  auto TryPend(uint8_t family, const decltype(Tuple::saddr)& source)
      -> Pend;
  void Unpend(uint8_t family, const decltype(Tuple::saddr)& source);
  /// Whether an allowed flow of `zone_id` may be told fwd now.
  auto TakeName(uint32_t zone_id, uint64_t now_ns) -> bool;

  Counters counters;

 private:
  /// A ruleset kept beside the one in force, until `until_ns`.
  struct KeptPolicy {
    std::shared_ptr<const Policy> policy;
    uint64_t until_ns = 0;
    /// Offered ahead of a reload, not yet in force; else one that was.
    bool offered = false;
  };
  /// Under `mu_`: `policy` kept (replacing one of its stamp), the
  /// expired and the oldest past `kRulesetsKept` let go.
  void KeepLocked(std::shared_ptr<const Policy> policy, uint64_t now_ns,
                  bool offered);
  void ExpireLocked(uint64_t now_ns);

  Limits limits_;
  mutable std::mutex mu_;
  std::shared_ptr<const Policy> policy_;
  /// Oldest first.
  std::vector<KeptPolicy> kept_;
  /// By the family and the address.
  std::map<std::array<uint8_t, 1 + 16>, uint32_t> per_source_;
  uint64_t global_ = 0;
  NameBudget names_;
};

/// The conntrack maps, by family; `ct6` may be null (no IPv6 flow is
/// held then). `hops` is the datapath's `fwl_l7_hop`, null where fwd
/// handed none (an older bundle): every packet then goes by the raw
/// socket.
struct CtMaps {
  CtMap* ct4 = nullptr;
  CtMap* ct6 = nullptr;
  HopMap* hops = nullptr;
};

class Worker {
 public:
  Worker(Shared* shared, CtMaps maps, Sender* sender, DropSink* drops);

  /// One ring record, at `now_ns` (CLOCK_MONOTONIC).
  void OnRecord(std::span<const uint8_t> record, uint64_t now_ns);
  /// Deadlines, stall releases, and decided flows whose guard is over
  /// (or, for QUIC, whose retain time is).
  void Sweep(uint64_t now_ns);
  /// New maps and sockets (a handoff after fwd restarted), the flows
  /// kept. Only while nothing else calls this worker.
  void Rebind(CtMaps maps, Sender* sender, DropSink* drops);

  [[nodiscard]] auto Pending() const -> size_t;
  [[nodiscard]] auto Retained() const -> size_t;
  [[nodiscard]] auto Flows() const -> size_t {
    return flows_.size() + quic_flows_.size();
  }

 private:
  using FlowId = std::array<uint8_t, 37>;

  struct FlowIdHash {
    auto operator()(const FlowId& id) const -> size_t;
  };

  struct Flow {
    explicit Flow(uint32_t base) : re(base) {}
    Reassembler re;
    Tuple key;
    Tuple wire;
    uint32_t zone_id = 0;
    uint32_t ingress_ifindex = 0;
    uint32_t egress_ifindex = 0;
    /// The box's own socket opened it (`kFlagLocal`).
    bool local = false;
    uint32_t client_ack = 0;
    /// The `tail` of the flow's latest copy event (eval.h, FlowView),
    /// and its `stamp`: the ruleset that pick is an entry of.
    uint16_t tail = 0;
    uint32_t stamp = 0;
    /// The `cgroups` of its latest copy event (eval.h, FlowView).
    uint32_t cgroups = 0;
    /// Whole, and waiting for the ruleset of its stamp (`Decide`).
    bool waiting = false;
    uint64_t created_ns = 0;
    uint64_t progress_ns = 0;
    uint64_t deadline_ns = 0;
    /// Decided and allowed: kept for the guard's resend.
    bool decided = false;
    uint64_t decided_ns = 0;
    uint64_t checked_ns = 0;
    /// Counted against the caps.
    bool counted = false;
    /// Bytes from the base an earlier f-l7 released (the entry's
    /// `l7_released`), which this one never held.
    size_t lost = 0;
  };

  /// One copy, read.
  struct Copy {
    std::span<const uint8_t> header;
    std::span<const uint8_t> payload;
    uint32_t seq = 0;
    uint32_t ack = 0;
    bool has_ack = false;
    uint16_t gso_size = 0;
  };

  /// One connection of a QUIC flow: a client may open several on one
  /// tuple, and each is decided by its own ClientHello.
  struct QuicConn {
    quic::InitialReader reader;
    /// Its datagrams held until the decision, whole from the IP header.
    std::vector<std::vector<uint8_t>> held;
    uint64_t deadline_ns = 0;
    bool decided = false;
    bool allowed = false;
    /// Whole, and waiting for the ruleset of the flow's stamp.
    bool waiting = false;
    uint8_t rule = kRuleNone;
  };

  /// A UDP flow the park holds (daemon_quic.cc).
  struct QuicFlow {
    uint32_t base = 0;
    Tuple key;
    Tuple wire;
    uint32_t zone_id = 0;
    uint32_t ingress_ifindex = 0;
    uint32_t egress_ifindex = 0;
    /// The box's own socket opened it (`kFlagLocal`).
    bool local = false;
    uint16_t tail = 0;
    /// The latest datagram's `stamp` (`Flow::stamp`).
    uint32_t stamp = 0;
    /// The latest datagram's `cgroups` (`Flow::cgroups`).
    uint32_t cgroups = 0;
    uint64_t created_ns = 0;
    /// This f-l7 wrote the flow's ALLOW, and when.
    bool written = false;
    uint64_t decided_ns = 0;
    /// The entry was allowed before this f-l7 held the flow (a restart,
    /// or the flow let go): each connection is decided for itself and
    /// the entry is not written.
    bool entry_decided = false;
    bool counted = false;
    /// The connection the entry is decided by first, then others.
    std::vector<QuicConn> conns;
  };

  static auto IdOf(const Tuple& key) -> FlowId;
  [[nodiscard]] auto MapOf(uint8_t family) const -> CtMap*;
  auto LookupEntry(const Tuple& key, ConnValue* out,
                   uint8_t proto = kIpProtoTcp) const -> bool;

  void OnUnknown(const Event& ev, const Copy& copy, uint64_t now_ns);
  void Place(Flow& flow, const Copy& copy, uint64_t now_ns);
  void Decide(Flow& flow, const Facts& facts, uint64_t now_ns);
  /// The policy a pending flow is decided by now: its stamp's. Null
  /// with `*wait` set while it may still come (before the deadline);
  /// null with `*wait` clear when it is too late, and the flow is
  /// refused as one with no rules.
  auto PolicyToDecide(uint32_t stamp, uint64_t deadline_ns, uint64_t now_ns,
                      bool* wait) -> std::shared_ptr<const Policy>;
  /// What an allowed flow's entry is written with (f/l7/decided.h): the
  /// deciding entry `rule` of `zone` (of `policy`), or, where `policy`
  /// is older than the one in force, the first entry of the one in force
  /// with its key (that forwards the same way); nullopt where that one
  /// has none.
  auto LabelFor(const Policy& policy, const ZoneRules& zone, uint8_t rule)
      -> std::optional<Label>;
  void Allow(Flow& flow, Label label, uint64_t now_ns);
  void Deny(Flow& flow, uint8_t rule, const DropNotice& notice);
  void Release(Flow& flow, uint64_t now_ns);
  void LostHead(Flow& flow, uint64_t now_ns);
  void Resend(const Flow& flow, size_t upto, const Copy& copy,
              std::atomic<uint64_t>* counter);
  /// Where a flow's packets to the server go: the link its forwarded
  /// segments left by, else the interface the park's FIB lookup named.
  [[nodiscard]] auto ServerHop(const Flow& flow) const -> Hop;
  /// The same for a QUIC flow: the link its held datagrams were sent
  /// by through the rules (`fwl_l7_hold`), recorded before each copy.
  [[nodiscard]] auto ServerHop(const QuicFlow& flow) const -> Hop;
  void Free(const FlowId& id);
  void Uncount(Flow& flow);

  void OnDatagram(const Event& ev, uint64_t now_ns);
  void DecideQuic(QuicFlow& flow, size_t index, uint64_t now_ns);
  void DenyQuic(QuicFlow& flow, uint8_t rule, const DropNotice& notice);
  void SendDatagram(const QuicFlow& flow, std::span<const uint8_t> packet,
                    std::atomic<uint64_t>* counter);
  void SweepQuic(uint64_t now_ns);
  void FreeQuic(const FlowId& id);
  void UncountQuic(QuicFlow& flow);

  Shared* shared_;
  CtMaps maps_;
  Sender* sender_;
  DropSink* drops_;
  std::unordered_map<FlowId, Flow, FlowIdHash> flows_;
  std::unordered_map<FlowId, QuicFlow, FlowIdHash> quic_flows_;
};

/// A flow's conntrack key as bytes, of `proto` (TCP or UDP).
auto KeyBytes(const Tuple& key, std::array<uint8_t, sizeof(ConnKey6)>* out,
              uint8_t proto = kIpProtoTcp) -> std::span<const uint8_t>;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_DAEMON_H_
