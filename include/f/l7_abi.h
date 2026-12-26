/// @file l7_abi.h
/// @brief The Layer 7 park's ABI: copy events, verdicts, the heartbeat.
///
/// f.planning/LAYER7_REDESIGN.md § 2; LAYER7_PHASE1.md milestone 1. For
/// a flow a policy holds for inspection, a zone's `@xdp` program copies
/// the client's opening data segments into one of `kRings` ring buffers
/// and drops them; f-l7 reads the copies, decides, and writes the
/// verdict into the flow's conntrack entry (the `l7_*` half of
/// `ConnValue`, include/f/types.h). This header is that ABI for the C++
/// side, f-l7's and fwd's: the event layout and its decoder, the
/// verdict write, and the heartbeat write.
///
/// The layout is `fwl/fwl/l7_abi.py`'s. `tests/test_l7_abi.cc` pins the
/// offsets here, and `fwl/tests/unit/test_l7_abi.py` holds the Python
/// and the C the emitter writes to these same numbers.

#ifndef INCLUDE_F_L7_ABI_H_
#define INCLUDE_F_L7_ABI_H_

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>

#include "f/types.h"

namespace f::l7 {

/// "FL7E": the first four bytes of every copy event.
inline constexpr uint32_t kEventMagic = 0x464C3745u;
inline constexpr uint8_t kEventVersion = 1;

/// A conntrack entry's `l7_state`.
enum class State : uint8_t {
  kNone = 0,
  kPending = 1,
  kAllow = 2,
  kDeny = 3,
  /// `proxy to` (LAYER7_REDESIGN.md § 12): the flow's connection ends
  /// in f-l7, which holds it by sockets; no verdict is written.
  kTerminate = 4,
};

/// `l7_rule` of an entry f-l7 has not decided, and of one the fail mode
/// allowed uninspected.
inline constexpr uint8_t kRuleNone = 0xFF;
inline constexpr uint8_t kRuleBypass = 0xFE;
/// The relabel program's request (fwl/fwl/l7_relabel.py): its size and
/// the room it has for a key, and its answers (an XDP action each).
inline constexpr size_t kRelabelRequestSize = 48;
inline constexpr size_t kRelabelKeyMax = 40;
inline constexpr uint32_t kRelabelBad = 0;
inline constexpr uint32_t kRelabelChanged = 1;
inline constexpr uint32_t kRelabelWritten = 2;
inline constexpr uint32_t kRelabelGone = 3;

/// Why a segment was copied: the flow is pending, or the segment
/// reaches into an allowed flow's guarded range.
enum class Kind : uint8_t {
  kPending = 0,
  kGuard = 1,
};

/// A tuple's and an event's `family`.
inline constexpr uint8_t kFamilyIpv4 = 4;
inline constexpr uint8_t kFamilyIpv6 = 6;

/// An event's `flags`: the copy holds less of the packet than it has.
inline constexpr uint8_t kFlagTruncated = 0x01;
/// ... and the packet is one the box's own socket sent (a park at an
/// endpoints zone's @tc_egress, `l7_abi.FLAG_LOCAL`): nothing forwards
/// it, so its flow's bytes go out with the TTL or hop limit they have.
inline constexpr uint8_t kFlagLocal = 0x02;

/// Bounds (LAYER7_REDESIGN.md § 2.3, § 2.7, § 10).
inline constexpr size_t kCopyMax = 8192;
inline constexpr uint8_t kCopiesPending = 64;
inline constexpr uint8_t kCopiesMax = 192;
/// A pending UDP flow's datagrams copied at most (`l7_abi.COPIES_UDP`).
inline constexpr uint8_t kCopiesUdp = 4;
/// The cgroup tables a copy event's `cgroups` has a bit for.
inline constexpr uint8_t kCgroupBits = 24;
/// A ruleset's stamp (`l7_abi.STAMP_*`): 24 bits, 0 for none.
inline constexpr uint32_t kStampMax = 0xFFFFFF;
/// The IP protocols the park holds: TCP, and UDP (QUIC) since phase 2.
inline constexpr uint8_t kIpProtoTcp = 6;
inline constexpr uint8_t kIpProtoUdp = 17;
inline constexpr size_t kRings = 4;
/// f-l7's worker threads: `asked` (f-l7 --workers, 1 to kRings), or
/// for 0, the default, one for each of the `cpus` CPUs it may run on,
/// at most one a ring (a worker drains its rings alone, so a fifth
/// would have none). The workers are what decide held connections, so
/// their number is a node's ceiling on new held connections a second.
constexpr auto WorkersFor(size_t asked, size_t cpus) -> size_t {
  if (asked != 0) return asked;
  return std::clamp<size_t>(cpus, 1, kRings);
}
inline constexpr size_t kRingBytes = size_t{4} << 20;
inline constexpr uint64_t kHeartbeatStaleNs = 1'000'000'000;

/// `fwl_l7_cfg` slots.
inline constexpr uint32_t kCfgHeartbeat = 0;
/// The SO_MARK bit of f-l7's raw sockets, which fwd writes (fd.yaml
/// `l7.mark`) and the egress tracker reads as "judged by f-l7".
inline constexpr uint32_t kCfgMark = 1;
/// The packet socket's second mark bit (fd.yaml `l7.link_mark`), which
/// fwd writes when it hands the socket and the link guard reads; 0 when
/// none was handed.
inline constexpr uint32_t kCfgLinkMark = 2;
/// The skb mark bit the tc companion gives a terminated flow's packets
/// (fd.yaml `l7.terminate_mark`), which fwd writes and routes to the box
/// itself; 0 when nothing terminates.
inline constexpr uint32_t kCfgTerminateMark = 3;
inline constexpr uint32_t kCfgSlots = 4;
/// fd.yaml `l7.link_mark`'s default: the bit above `kDefaultMark`.
inline constexpr uint32_t kDefaultLinkMark = 0x20000000u;
/// fd.yaml `l7.mark`'s default: one bit of the skb mark.
inline constexpr uint32_t kDefaultMark = 0x10000000u;

/// The pinned maps, by name.
inline constexpr std::array<std::string_view, kRings> kRingMaps = {
    "fwl_l7_ring0", "fwl_l7_ring1", "fwl_l7_ring2", "fwl_l7_ring3"};
inline constexpr std::string_view kCfgMap = "fwl_l7_cfg";
inline constexpr std::string_view kStatsMap = "fwl_l7_stats";
/// The box's own addresses, which fwd writes and the park reads to leave
/// a flow to the box itself unheld (`l7_abi.LOCAL_MAPS`): IPv4 keyed by
/// the address in network order (4 bytes), IPv6 by its 16 bytes, each
/// value a byte of 1.
inline constexpr std::string_view kLocalMap4 = "fwl_l7_local4";
inline constexpr std::string_view kLocalMap6 = "fwl_l7_local6";
inline constexpr uint32_t kLocalMax = 1024;
/// The link each held flow's segments last left by (`l7_abi.HOP_MAP`):
/// keyed by the flow's tuple as the box routes it (a `RawTuple`, as an
/// event's `key`), the interface an XDP redirect of one of its segments
/// went out of and the MACs that segment left with. The client-facing
/// program writes it on each forwarded segment of a held flow, and
/// takes it out when one goes anywhere else.
inline constexpr std::string_view kHopMap = "fwl_l7_hop";
/// The bit of a record's ifindex that says the flow was handed to the
/// kernel's forwarding (`l7_abi.HOP_INGRESS`): the record is the port
/// its segments came in by and the MACs they arrived with, and the link
/// guard turns f-l7's frame into that port's ingress.
inline constexpr uint32_t kHopIngress = 0x80000000u;
/// The zone ports (`l7_abi.INJECT_MAP`), keyed by ifindex (u32), each
/// value a byte saying the mode their XDP runs in: which fwd writes at
/// every load, and the park and the link guard read. Only into such a
/// port may a frame be turned to its ingress. Native XDP does not run
/// on it; into a generic-XDP port the guard sends it sealed
/// (`kSealMap`), and the zone's program passes a sealed frame by.
inline constexpr std::string_view kInjectMap = "fwl_l7_inject";
inline constexpr uint32_t kInjectMax = 1024;
inline constexpr uint8_t kInjectNative = 1;
inline constexpr uint8_t kInjectGeneric = 2;
/// The seal (`l7_abi.SEAL_MAP`): two slots of 16 random bytes, which fwd
/// writes and nothing but the datapath reads. The link guard appends
/// the current one (`kSealCurrent`) to a frame it turns into a
/// generic-XDP port's ingress; the zone's program takes a frame ending
/// in it, or in the previous one (`kSealPrevious`, which fwd keeps for
/// a moment after drawing a new one), exactly that much longer than its
/// IP packet, for the guard's and cuts it off. All zero: no seal.
inline constexpr std::string_view kSealMap = "fwl_l7_seal";
inline constexpr size_t kSealSize = 16;
inline constexpr uint32_t kSealSlots = 2;
inline constexpr uint32_t kSealCurrent = 0;
inline constexpr uint32_t kSealPrevious = 1;
/// The last frame the link guard refused (`l7_abi.REFUSAL_MAP`), and
/// the guard's program (`l7_guard.PROGRAM`).
inline constexpr std::string_view kRefusalMap = "fwl_l7_refusal";
inline constexpr std::string_view kLinkGuardProgram = "fwl_l7_link_guard";
/// Why the guard refused a frame (`l7_abi.REFUSAL_REASONS`), by value.
inline constexpr std::array<std::string_view, 9> kRefusalReasons = {
    "unknown",  "not_ip",      "group_destination",
    "not_tcp",  "no_link",     "other_macs",
    "not_held", "no_inject",   "not_terminated"};

/// `fwl_l7_stats` slots, in order (`l7_abi.STATS`).
inline constexpr std::array<std::string_view, 44> kStatNames = {
    "syn",
    "syn_live",
    "tfo_drop",
    "ct_full",
    "orphan",
    "untracked",
    "copy",
    "copy_cap",
    "ring_full",
    "trunc",
    "decided",
    "deny_drop",
    "guard_copy",
    "guard_drop",
    "guard_clear",
    "guard_stale",
    "unavailable_drop",
    "unavailable_bypass",
    "reply_deny_drop",
    "frag_drop",
    "malformed",
    "pending_pass",
    "unreachable",
    "tfo_strip",
    "reset_up",
    "reset_tx",
    "tc_strip",
    "tc_rst_server",
    "tc_rst_client",
    "tc_fail",
    "local",
    "link_refused",
    "udp_new",
    "terminate",
    "terminated",
    "reply_terminated",
    "terminate_fail",
    "tc_terminate",
    "lookup_hit",
    "lookup_drop",
    "sealed",
    "rule_moved",
    "syn_reheld",
    "syn_raced"};

/// The slot of `link_refused`, which the link guard counts.
inline constexpr uint32_t kStatLinkRefused = 31;
static_assert(kStatNames.at(kStatLinkRefused) == "link_refused");

/// The program name of a zone's tc ingress companion (LAYER7_PHASE1.md
/// milestone 7): what fwd attaches beside the zone's XDP program.
inline constexpr std::string_view kCompanionProgram = "fwl_l7_tc";
/// `proxy to`'s sk_lookup program (fwl/fwl/l7_lookup.py) and its
/// listener map: slot 0 the IPv4 listener, slot 1 the IPv6 one.
inline constexpr std::string_view kLookupProgram = "fwl_l7_lookup";
inline constexpr std::string_view kListenMap = "fwl_l7_listen";
inline constexpr uint32_t kListenSlot4 = 0;
inline constexpr uint32_t kListenSlot6 = 1;

/// One tuple of an event as the datapath writes it: addresses as on
/// the wire (IPv4 in word 0), ports in host order as conntrack keys
/// them, the family 4 or 6.
struct RawTuple {
  uint32_t saddr[4];
  uint32_t daddr[4];
  uint16_t sport;
  uint16_t dport;
  uint8_t family;
  /// 0, but in a copy event's `key`: the cgroup tables (`pkt.cgroup
  /// in`) the packet's socket is under, 24 bits little-endian, bit k
  /// for the k-th the zone's rules read (`Event::cgroups`); padding
  /// before, so 0 reads as under none.
  uint8_t pad[3];
};

static_assert(sizeof(RawTuple) == 40);

/// An event's header as the datapath writes it; the packet from its IP
/// header on follows, `len` bytes of it.
struct RawEvent {
  uint32_t magic;
  uint8_t version;
  uint8_t kind;
  uint8_t family;
  uint8_t flags;
  uint32_t zone_id;
  uint32_t base_seq;
  uint32_t ifindex;
  uint32_t egress_ifindex;
  uint16_t l4_off;
  uint16_t gso_size;
  uint16_t len;
  /// The entry of the zone's datapath tail the park picked, plus one;
  /// 0 for none (docs/FWL_V04_SPEC.md § Layer 7, "The datapath tail").
  uint16_t tail;
  uint32_t pkt_len;
  /// The copied packet's IP protocol, TCP or UDP (QUIC); padding before
  /// QUIC, so 0 reads as TCP.
  uint8_t proto;
  /// The ruleset the parking program was compiled with (its `l7.json`'s
  /// `stamp`), 24 bits little-endian; padding before, so 0 reads as a
  /// program that stamps nothing.
  uint8_t stamp[3];
  uint64_t ts_ns;
  RawTuple key;
  RawTuple wire;
};

static_assert(sizeof(RawEvent) == 128);

/// A `fwl_l7_hop` value as the datapath writes it.
struct RawHop {
  uint32_t ifindex;
  uint8_t dmac[6];
  uint8_t smac[6];
};

static_assert(sizeof(RawHop) == 16);

/// The link guard's last refusal as it writes it (`fwl_l7_refusal`).
struct RawRefusal {
  uint64_t ts_ns;
  uint32_t ifindex;
  uint32_t reason;
  uint16_t ethertype;
  uint8_t family;
  uint8_t pad;
  uint8_t dmac[6];
  uint8_t smac[6];
  uint32_t saddr[4];
  uint32_t daddr[4];
  uint16_t sport;
  uint16_t dport;
  uint32_t pad2;
};

static_assert(sizeof(RawRefusal) == 72);

/// A tuple, decoded.
struct Tuple {
  uint8_t family = 0;
  std::array<uint8_t, 16> saddr{};
  std::array<uint8_t, 16> daddr{};
  uint16_t sport = 0;
  uint16_t dport = 0;
};

/// The `RawTuple` of a tuple: a `fwl_l7_hop` key.
auto RawTupleOf(const Tuple& tuple) -> RawTuple;

/// The link a held flow's segments left by, decoded: the interface,
/// and the destination and source MACs of the frame forwarding sent.
/// With `ingress`, the flow was handed to the kernel's forwarding: the
/// interface is the port its segments came in by, the MACs those they
/// arrived with, and a frame sent on it enters that port (the link
/// guard turns it into the port's ingress), to be forwarded as they
/// were.
struct LinkHop {
  uint32_t ifindex = 0;
  std::array<uint8_t, 6> dmac{};
  std::array<uint8_t, 6> smac{};
  bool ingress = false;
};

/// `fwl_l7_hop`, by the flow's tuple. An interface so the send path
/// is testable without a kernel.
class HopMap {
 public:
  HopMap() = default;
  HopMap(const HopMap&) = delete;
  HopMap(HopMap&&) = delete;
  auto operator=(const HopMap&) -> HopMap& = delete;
  auto operator=(HopMap&&) -> HopMap& = delete;
  virtual ~HopMap() = default;
  /// The flow's link, or nullopt: no entry (its segments went to the
  /// stack, or none was forwarded yet), or one that names no interface.
  virtual auto Lookup(const Tuple& key) -> std::optional<LinkHop> = 0;
};

/// A `HopMap` over the map's descriptor.
class FdHopMap : public HopMap {
 public:
  explicit FdHopMap(int fd) : fd_(fd) {}

  auto Lookup(const Tuple& key) -> std::optional<LinkHop> override;

 private:
  int fd_;
};

/// One copy event, decoded. `data` points into the record it was
/// decoded from, which must outlive it.
struct Event {
  Kind kind = Kind::kPending;
  uint8_t family = 0;
  uint8_t flags = 0;
  uint32_t zone_id = 0;
  uint32_t base_seq = 0;
  uint32_t ifindex = 0;
  uint32_t egress_ifindex = 0;
  uint16_t l4_off = 0;
  uint16_t gso_size = 0;
  /// `RawEvent::tail`.
  uint16_t tail = 0;
  uint32_t pkt_len = 0;
  /// TCP or UDP (`RawEvent::proto`, 0 read as TCP).
  uint8_t proto = kIpProtoTcp;
  /// `RawEvent::stamp`: the ruleset to decide the copy by.
  uint32_t stamp = 0;
  /// `RawEvent::key.pad`: bit k set where the packet's socket is under
  /// a cgroup of the k-th cgroup table the zone's rules read, as the
  /// park found it (docs/FWL_V04_SPEC.md § pkt.cgroup); 0 for none.
  uint32_t cgroups = 0;
  uint64_t ts_ns = 0;
  /// The flow as the box routes it: what conntrack keys.
  Tuple key;
  /// The flow as the client sent it: what a RST to the client is from.
  Tuple wire;
  std::span<const uint8_t> data;
};

enum class DecodeError {
  kShort,
  kMagic,
  kVersion,
  kKind,
  kFamily,
  kLength,
};

/// What a record is wrong by, for a log line.
auto DecodeErrorName(DecodeError error) -> std::string_view;

/// Decodes one ring record. Refuses a record that does not say this
/// layout, because a changed layout read as this one is plausible
/// wrong data.
auto DecodeEvent(std::span<const uint8_t> record)
    -> std::expected<Event, DecodeError>;

/// The conntrack key of a tuple of family 4, and of family 6.
auto ConnKeyOf(const Tuple& tuple, uint8_t proto = kIpProtoTcp) -> ConnKey;
auto ConnKey6Of(const Tuple& tuple, uint8_t proto = kIpProtoTcp) -> ConnKey6;

/// A decision as f-l7 writes it.
struct Verdict {
  State state = State::kPending;
  /// After an allow: the length decided on, guarded until the server
  /// acknowledges past it.
  uint16_t guard = 0;
  uint8_t rule = kRuleNone;
  /// After an allow: the deciding entry's tag (`l7.json`'s `tag`, 0
  /// from a ruleset without them), written beside `rule` in the
  /// entry's `l7_released`, which a decided flow no longer needs. The
  /// dispatch forwards by an entry only a flow decided by an entry of
  /// that tag at that index (FWL_V04_SPEC.md § Layer 7, "A decided flow
  /// across a reload").
  uint16_t tag = 0;
};

/// The entry `old` with `verdict` written into its L7 half. The copy
/// count restarts, since guarded copies have a budget of their own.
auto ApplyVerdict(const ConnValue& old, const Verdict& verdict) -> ConnValue;

/// The tag beside a decided entry's `l7_rule` (`l7_released`): 0 for an
/// entry that is not allowed, or from before the tags.
auto TagOf(const ConnValue& v) -> uint16_t;

/// A relabel of an allowed entry (fwl/fwl/l7_relabel.py, `request`):
/// the label f-l7 read (`rule`, `tag`: `l7_rule`, `l7_released`) and
/// the one to write (`to_rule`, `to_tag`), or `deny`: failed closed
/// (DENY, the guard and the tag 0, the rule kept). The key is the map's
/// (a `ConnKey` or a `ConnKey6`), zero filled. This is the bytes the
/// relabel program reads as its packet.
struct RelabelRequest {
  std::array<uint8_t, kRelabelKeyMax> key{};
  uint8_t rule = 0;
  uint8_t to_rule = 0;
  uint16_t tag = 0;
  uint16_t to_tag = 0;
  uint8_t deny = 0;
  uint8_t pad = 0;
};
static_assert(sizeof(RelabelRequest) == kRelabelRequestSize,
              "fwl/fwl/l7_relabel.py REQUEST_FORMAT");

/// What the relabel program answers (its return value), and the
/// outcomes f-l7 adds: no program to ask, or it could not be run.
enum class RelabelResult {
  kWritten,
  /// The entry is no longer allowed by that label: left as it is.
  kChanged,
  kGone,
  kFailed,
  kUnsupported,
};

/// One conntrack map (`conntrack` or `conntrack6`), by its key bytes.
/// An interface so the verdict write is testable without a kernel.
class CtMap {
 public:
  virtual ~CtMap() = default;
  /// False if the key has no entry.
  virtual auto Lookup(std::span<const uint8_t> key, ConnValue* out) -> bool = 0;
  /// Replaces an existing entry only (BPF_EXIST); errno on failure.
  virtual auto UpdateExisting(std::span<const uint8_t> key,
                              const ConnValue& value) -> int = 0;
  /// Takes the entry out of the map, as it is at that moment, into
  /// `out` (BPF_MAP_LOOKUP_AND_DELETE_ELEM: the read and the delete
  /// under the lock of the key's bucket); false if there is none, or
  /// for a map that cannot.
  virtual auto Take(std::span<const uint8_t> key, ConnValue* out) -> bool {
    (void)key;
    (void)out;
    return false;
  }
  /// Puts `value` in only where the key has no entry (BPF_NOEXIST, under
  /// the same lock); errno on failure, EEXIST where there is one.
  virtual auto PutNew(std::span<const uint8_t> key, const ConnValue& value)
      -> int {
    (void)key;
    (void)value;
    return ENOTSUP;
  }
  /// The key after `key` (the first with `key` empty) into `next`, which
  /// is as long as a key; false at the end, or for a map that cannot be
  /// walked.
  virtual auto NextKey(std::span<const uint8_t> key, std::span<uint8_t> next)
      -> bool {
    (void)key;
    (void)next;
    return false;
  }
  /// Changes an allowed entry's label in place, as `r` asks, by the
  /// relabel program fwd loaded (fwl/fwl/l7_relabel.py): a
  /// compare-and-swap of the 64 bits from `state` on, made only while
  /// they say ALLOW by the label `r` read. Nothing is taken out of the
  /// map. kUnsupported for a map without the program.
  virtual auto Relabel(const RelabelRequest& r) -> RelabelResult {
    (void)r;
    return RelabelResult::kUnsupported;
  }
};

enum class WriteResult {
  kWritten,
  /// The entry is gone (reaped or evicted), or is no longer the flow's
  /// (another connection on the tuple, or one the datapath refused):
  /// nothing is written, and an entry is not made again for a flow
  /// conntrack no longer tracks.
  kGone,
  kFailed,
};

/// Whether the entry `v` is still the held connection whose client's
/// first data byte is `base`, and still open to a verdict: PENDING, or
/// ALLOW (decided again by an f-l7 that started after the verdict).
/// Not one a new SYN made PENDING again with its own base, nor one the
/// datapath denied (an orphan, `fwl_l7_orphaned`), nor one with no L7
/// state at all.
auto Decidable(const ConnValue& v, uint32_t base) -> bool;

/// What f-l7 puts back of an entry it took out to decide and may not:
/// the entry as it was, but one with no L7 state refused (DENY, rule
/// none). Such an entry is a rewrite's anchor that a segment of a flow
/// conntrack lost made, which the park refuses as an orphan
/// (`fwl_l7_orphaned`) when it meets it: a refusal the park wrote while
/// f-l7 had the entry out went into an entry no longer in the map, and
/// putting the anchor back as it was would undo it.
auto PutBack(const ConnValue& v) -> ConnValue;

/// The `state` mark a SYN that made or took an entry leaves on it,
/// until the opener's next segment (`opening`, CT_OPENING).
inline constexpr uint8_t kConnStateOpening = 0x80;

/// Whether `v` is a rewrite's anchor that a segment without SYN made
/// and the park refused as an orphan (`fwl_l7_orphaned`): DENY, rule
/// none, no base, not `opening`. While f-l7 has a held flow's entry out
/// of the map to write its verdict, the flow's own segment makes one
/// behind a masquerade; f-l7 puts the verdict in its place
/// (`WriteVerdict`). A new connection's entry is never one: its SYN
/// makes it PENDING from its own base.
auto GapOrphan(const ConnValue& v) -> bool;

/// Writes `verdict` into the entry of the flow held from `base`. A
/// newer connection's state is never written over by an older one's
/// verdict, which would hand it that verdict (0.18.2 and before), and
/// anything not `Decidable` is left as it is (kGone).
///
/// A TCP flow's entry is read first, and left alone if it is not
/// `Decidable`. Otherwise it is taken out of the map (`CtMap::Take`),
/// decided on as taken, and an entry is put back only where the key has
/// none (`CtMap::PutNew`): the verdict, or what was taken (`PutBack`)
/// if that is not `Decidable` after all. The take and the put are the
/// map's own operations, under the lock of the key's bucket, and the
/// park asks under the same lock whether a new connection's SYN is in
/// its entry before it lets the SYN on (`fwl_l7_ct_claim`,
/// fwl/fwl/l7park.py): a SYN written before the take is what is taken
/// and decided on; one written after the put finds its own state; one in
/// between finds no entry and makes the new connection's, which the put
/// then does not write over (kGone); and one whose stores went into the
/// entry taken, with an older connection's state put back over it, is
/// dropped (`syn_raced`) and sent again by the client.
/// A read, a check and a write back with BPF_EXIST (0.18.2) wrote an
/// older connection's ALLOW over a new connection's SYN made in the
/// microseconds between the two system calls; under load, about four
/// in a hundred new connections a SYN opened as fast as a verdict was
/// written were given it (fwl/tests/unit/test_l7_park.py,
/// `TestVerdictsAcrossCpus`). For those microseconds the flow has no
/// entry: its segments then are a lost flow's, dropped as orphans
/// (FWL_V04_SPEC.md, "A held connection whose entry is gone"), which a
/// held connection waiting for its verdict sends few of; behind a
/// masquerade such a segment makes an anchor the park refuses, and the
/// put takes that out again and puts the verdict in its place
/// (`GapOrphan`), so the segment costs a retransmission, not the
/// connection (1 in 1.9 million allowed connections of the 6.6 churn
/// bench before it did).
///
/// A UDP flow's is read, checked and written back (BPF_EXIST) as
/// before: a new QUIC connection on the tuple opens with an Initial,
/// which the datapath copies to f-l7 whatever the entry says
/// (`fwl_l7_quic_guarded`), so an older verdict over its entry is not
/// its own either way, and a datagram that met no entry would make a
/// new flow of a held one.
auto WriteVerdict(CtMap& map, std::span<const uint8_t> key, uint32_t base,
                  const Verdict& verdict) -> WriteResult;

/// Records in a pending flow's entry that its first `released` bytes
/// from `base` went to the server before a verdict (a stall release),
/// so that an f-l7 started later knows they will not come again. Only
/// into the same connection, still pending: an entry with another base
/// (a new SYN on the tuple) or already decided is left alone (kGone).
/// Written as `WriteVerdict` writes: put back with the old base over a
/// new connection's SYN, the record would make the new connection's
/// bytes the held one's.
auto WriteReleased(CtMap& map, std::span<const uint8_t> key, uint32_t base,
                   uint16_t released) -> WriteResult;

/// The heartbeat map (`fwl_l7_cfg`). An interface for the same reason.
class CfgMap {
 public:
  virtual ~CfgMap() = default;
  /// errno on failure.
  virtual auto Update(uint32_t slot, uint64_t value) -> int = 0;
};

/// f-l7 saying it is there, at `now_ns` on CLOCK_MONOTONIC (what
/// `bpf_ktime_get_ns` reads). False if the write failed.
auto WriteHeartbeat(CfgMap& map, uint64_t now_ns) -> bool;

/// `CtMap` and `CfgMap` over map file descriptors.
class FdCtMap : public CtMap {
 public:
  explicit FdCtMap(int fd) : fd_(fd) {}

  /// The relabel program for this map, which fwd handed (-1: none).
  void SetRelabel(int prog_fd) { relabel_fd_ = prog_fd; }

  auto Lookup(std::span<const uint8_t> key, ConnValue* out) -> bool override;
  auto UpdateExisting(std::span<const uint8_t> key, const ConnValue& value)
      -> int override;
  auto Take(std::span<const uint8_t> key, ConnValue* out) -> bool override;
  auto PutNew(std::span<const uint8_t> key, const ConnValue& value)
      -> int override;
  auto NextKey(std::span<const uint8_t> key, std::span<uint8_t> next)
      -> bool override;
  /// BPF_PROG_TEST_RUN of the relabel program on `r`. A run the kernel
  /// refuses leaves the map without the program from then on
  /// (kUnsupported), so the walk writes as it did before it.
  auto Relabel(const RelabelRequest& r) -> RelabelResult override;

 private:
  int fd_;
  int relabel_fd_ = -1;
};

class FdCfgMap : public CfgMap {
 public:
  explicit FdCfgMap(int fd) : fd_(fd) {}

  auto Update(uint32_t slot, uint64_t value) -> int override;

 private:
  int fd_;
};

}  // namespace f::l7

#endif  // INCLUDE_F_L7_ABI_H_
