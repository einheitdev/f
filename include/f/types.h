/// @file types.h
/// @brief Shared BPF/userspace data types.
///
/// This header is included by both the BPF C program (clang -target
/// bpf) and C++23 userspace code.  Use __cplusplus guards for C++
/// features.

#ifndef INCLUDE_F_TYPES_H_
#define INCLUDE_F_TYPES_H_

#ifdef __cplusplus
#include <cstdint>
#elif defined(__BPF__)
// BPF target: use kernel types, no libc.
#include <linux/types.h>
typedef __u8  uint8_t;
typedef __u16 uint16_t;
typedef __u32 uint32_t;
typedef __u64 uint64_t;
#else
#include <stdint.h>
#endif

// ============================================================================
// Enums — enum class in C++, plain enum in C.
// ============================================================================

#ifdef __cplusplus
namespace f {

enum class Proto : uint8_t {
  kAny = 0,
  kIcmp = 1,
  kTcp = 6,
  kUdp = 17,
};

#else

enum Proto {
  PROTO_ANY = 0,
  PROTO_ICMP = 1,
  PROTO_TCP = 6,
  PROTO_UDP = 17,
};

#endif

// ============================================================================
// Shared structs — identical layout in C and C++.
// ============================================================================

/// Connection tracking key.
struct ConnKey {
  uint32_t src_addr;
  uint32_t dst_addr;
  uint16_t src_port;
  uint16_t dst_port;
  uint8_t proto;
  uint8_t pad[3];
};

/// IPv6 connection tracking key, of the `conntrack6` map: what the
/// emitter's `struct fwl_conn_key6` declares, for a unit that reads
/// conntrack state and parses IPv6. Addresses are the 16 bytes on the
/// wire, ports host order, as in ConnKey. Its value is ConnValue.
struct ConnKey6 {
  uint32_t src_addr[4];
  uint32_t dst_addr[4];
  uint16_t src_port;
  uint16_t dst_port;
  uint8_t proto;
  uint8_t pad[3];
};

/// Connection tracking value.
///
/// The `l7_*` half is the Layer 7 park's (`fwl/fwl/l7_abi.py`,
/// `include/f/l7_abi.h`). `packets` was a u64 whose high half no flow
/// reached; it is a u32 and that half is `l7_base`, so the value keeps
/// its 24 bytes and a pinned map an older datapath made is adopted with
/// every entry's L7 state none. The count wraps at 2^32 packets.
struct ConnValue {
  uint64_t last_seen_ns;
  uint32_t packets;
  /// The client's ISN + 1: the first data byte of a held flow.
  uint32_t l7_base;
  uint8_t state;
  /// `f::l7::State`: none, pending, allow, deny.
  uint8_t l7_state;
  /// After an allow, the length f-l7 decided on; segments reaching into
  /// it are copied to f-l7, until the server acknowledges past it.
  uint16_t l7_guard;
  /// Copies sent to f-l7, pending and guarded.
  uint8_t l7_copies;
  /// The rule f-l7 decided by, `f::l7::kRuleNone` until it has.
  uint8_t l7_rule;
  /// A pending flow's prefix f-l7 released (sent on before a verdict,
  /// LAYER7_REDESIGN.md § 2.8), in bytes from `l7_base`. f-l7 writes
  /// it, the SYN of a new connection on the tuple clears it, and an
  /// f-l7 that starts after the release reads it: those bytes reached
  /// the server and will not come again. Once the flow is allowed, the
  /// deciding entry's tag instead (`f::l7::Verdict::tag`), which the
  /// dispatch reads beside `l7_rule`.
  uint16_t l7_released;
};

// NAT reply-mapping entry in the shared `fwl_nat` map. Byte-compatible
// with `struct fwl_nat_key`/`fwl_nat_value` the FWL emitter generates.
// Ports are host byte order (the emitter stores bpf_ntohs'd values);
// addresses are network byte order.
struct FwlNatKey {
  uint32_t src_addr;
  uint32_t dst_addr;
  uint16_t src_port;
  uint16_t dst_port;
  uint8_t proto;
  uint8_t pad[3];
};
struct FwlNatValue {
  /// Monotonic (bpf_ktime_get_ns) stamp of the last datapath touch:
  /// the egress rewrite that keeps using the mapping, or the de-NAT of
  /// one of its replies. This is what the daemon ages the table on —
  /// without it `fwl_nat` is monotone and its 65536 entries are a
  /// lifetime budget of translated flows rather than a concurrency
  /// budget (measured on the rig: 3613 entries/h at ~1 new flow/s).
  uint64_t last_seen_ns;
  uint32_t new_addr;
  uint16_t new_port;
  uint8_t nat_type;
  /// kFwlNatChain (nat_mgr.h): a packet another translation had rewritten installed
  /// this mapping (a port forward reached from its own segment), and
  /// its reply is undone through the mapping the result names as well.
  uint8_t flags;
};

/// IPv6 NAT reply-mapping entry in the shared `fwl_nat6` map (the tc
/// NAT's `masquerade6` and `snat_remote` over IPv6 Services): the
/// emitter's `struct fwl_nat6_key` / `fwl_nat6_value`, 40 and 32 bytes.
/// Addresses are the 16 bytes on the wire, ports host order, as in
/// FwlNatKey. Anchored in `conntrack6` (ConnKey6), as FwlNatKey is in
/// `conntrack`.
struct FwlNat6Key {
  uint32_t src_addr[4];
  uint32_t dst_addr[4];
  uint16_t src_port;
  uint16_t dst_port;
  uint8_t proto;
  uint8_t pad[3];
};
struct FwlNat6Value {
  /// The datapath's last-touch stamp, as in FwlNatValue.
  uint64_t last_seen_ns;
  uint32_t new_addr[4];
  uint16_t new_port;
  uint8_t nat_type;
  uint8_t pad[5];
};

/// Slots in the shared `fwl_nat_stats` per-CPU array. Numbered by the
/// FWL emitter's NAT header, not by any policy, so slot i means the
/// same event under every compilation.
enum FwlNatStat : uint32_t {
  kFwlNatStatInstalled = 0,   ///< reply mappings claimed
  kFwlNatStatRealloc = 1,     ///< source port moved to avoid a collision
  kFwlNatStatRefused = 2,     ///< no mapping could be claimed; packet dropped
  kFwlNatStatTableFull = 3,   ///< the refusal was the table hitting its cap
  kFwlNatStatDenat = 4,       ///< return packets translated back
  /// ICMP errors translated off their embedded datagram (RFC 5508).
  /// A SUBSET of kFwlNatStatDenat, not a separate event: an error is a
  /// return-direction translation like any other. Counted apart
  /// because it is the one whose absence looks like nothing at all —
  /// path-MTU discovery fails as "the network is slow", with no drop,
  /// no log, and every other counter still climbing.
  kFwlNatStatIcmpErr = 5,
  kFwlNatStatSlots = 6,
};

/// Slots in the shared `fwl_route_stats` per-CPU array, numbered by the
/// FWL emitter's routing header.
///
/// A `redirect to <zone>` forwards the frame with whatever destination
/// MAC it arrived carrying unless the box's own routing table says the
/// destination is reachable through that zone. Which of the two
/// happened is invisible on the wire to anything that captures
/// promiscuously — a frame addressed to the wrong MAC is on the cable
/// and in the tcpdump, and only the far side's stack discards it — so
/// the count is the operator's only view of whether this box is
/// routing or bridging.
enum FwlRouteStat : uint32_t {
  /// Next hop resolved through the zone the policy named; the frame
  /// was re-addressed and its TTL decremented.
  kFwlRouteStatRouted = 0,
  /// No usable route out that zone: forwarded L2-adjacent, exactly as
  /// a redirect did before routing existed. Correct for a zone hop on
  /// one segment, and a black hole for a masqueraded flow.
  kFwlRouteStatBridged = 1,
  /// The routing table was consulted and said no (blackhole,
  /// unreachable, prohibited). Dropped.
  kFwlRouteStatNoRoute = 2,
  /// Route known, next-hop MAC not. Handed to the stack so it can ARP.
  kFwlRouteStatNoNeigh = 3,
  /// TTL would have reached zero. Handed to the stack, which owns the
  /// ICMP time-exceeded.
  kFwlRouteStatTtl = 4,
  /// A route exists but leaves through a DIFFERENT interface than the
  /// zone the policy named. Forwarded L2-adjacent rather than stamped
  /// with a next hop that lives on another segment.
  kFwlRouteStatOffZone = 5,
  kFwlRouteStatSlots = 6,
};

/// Slots in the shared `fwl_egress_stats` per-CPU array, numbered by
/// the FWL emitter's egress-tracker header.
///
/// The tracker runs at the TC clsact egress hook and answers one
/// question per packet: did this box ORIGINATE this flow? XDP conntrack
/// only ever sees ingress, so without it a reply to the box's own DNS
/// query reads NEW and `default drop` eats it (measured: l12_01).
enum FwlEgressStat : uint32_t {
  /// Packets at the hook. The denominator; without it the rows below
  /// cannot be told from an idle interface.
  kFwlEgressStatSeen = 0,
  /// No socket on the skb: this box FORWARDED the packet rather than
  /// sent it. Deliberately not tracked — creating an entry for a
  /// forwarded flow would admit its replies, which is a policy change
  /// made by a component whose job is to observe.
  kFwlEgressStatNotLocal = 1,
  /// Locally originated but outside what v0.4 conntrack keys: not
  /// IPv4, a non-first fragment, or a protocol other than TCP/UDP/ICMP.
  kFwlEgressStatUntracked = 2,
  /// A conntrack entry created — one flow this box started.
  kFwlEgressStatTracked = 3,
  /// An existing entry re-stamped, in either direction. This is what
  /// keeps the occupancy cost at one entry per originated flow: a reply
  /// the box sends to a client refreshes the entry that client's own
  /// query created instead of adding its reverse.
  kFwlEgressStatRefreshed = 4,
  /// The insert failed — conntrack is at its cap. The packet still goes
  /// out and its reply will be dropped, so this is the one slot here
  /// that is an error rather than an accounting row.
  kFwlEgressStatRefused = 5,
  kFwlEgressStatSlots = 6,
};

// One zone's masquerade config (`fwl_nat_cfg_<zone>`, slot 0).
// `masq_addr` is the network-byte-order source the XDP masquerade
// action rewrites to: the address of the zone this one redirects to.
// One map per zone object, because two masquerading zones need not
// redirect to the same uplink.
struct FwlNatCfg {
  uint32_t masq_addr;
};

// One zone's IPv6 source (`fwl_nat6_cfg_<zone>`, slot 0): the 16 bytes
// of the IPv6 address fd recorded for the zone's endpoint, or zero.
struct FwlNat6Cfg {
  uint32_t masq_addr[4];
};

// IV-A3: one local endpoint address, as `fd` writes it into
// `fwl_ep_addr4` (key: the IPv4 address, network order) and
// `fwl_ep_addr6` (key: the 16 address bytes). The emitter's
// `struct fwl_ep_addr`, byte for byte: a delivering tc program reads
// it to re-address a frame to the pod and hand it to `ifindex`.
// `zone` is the zone_id (FNV-1a of the name, the manifest's
// `zone_ids`) of the endpoint's endpoints zone; the MACs are the
// pod's own and that of the node's side of its veth.
struct EndpointAddrValue {
  uint32_t ifindex;
  uint32_t ident;
  uint32_t zone;
  uint8_t mac[6];
  uint8_t host_mac[6];
};

// `fwl_ep_stats` slots: what a delivery did (per-CPU u64).
enum FwlEpStat : uint32_t {
  kFwlEpStatDelivered = 0,
  kFwlEpStatMiss = 1,
  kFwlEpStatTtl = 2,
  kFwlEpStatNotIp = 3,
  kFwlEpStatSlots = 4,
};

// `fwl_ep_guard` slots: what an endpoint's source check dropped
// (per-CPU u64). The emitter's FWL_EP_GUARD_* #defines; a frame the
// check passes is not counted.
enum FwlEpGuard : uint32_t {
  // IPv4 (or ARP) from an address fd has not recorded for this veth.
  kFwlEpGuardSrc4 = 0,
  // IPv6 from an address fd has not recorded for this veth, or a
  // link-local / unspecified source used for anything but the link.
  kFwlEpGuardSrc6 = 1,
  // An ARP whose sender address is not the endpoint's.
  kFwlEpGuardArp = 2,
  // Neither IPv4, IPv6 nor ARP, or a VLAN tag: nothing a pod sends.
  kFwlEpGuardL2 = 3,
  kFwlEpGuardSlots = 4,
};

// `LpmKey`, `RuleKey`, `RuleValue`, `RuleCounter`, `FwConfig`, `Action`,
// `Event` and `EventType` were here. They described the map and ring
// ABI of `bpf/fw.bpf.c`, the v0.1 single-program datapath, and went
// with it. Everything left is the ABI of what the FWL emitter actually
// generates, so a layout change here is a real compiler/daemon
// disagreement rather than a rule about a program nothing loads.

#ifdef __cplusplus
}  // namespace f
#endif

#endif  // INCLUDE_F_TYPES_H_
