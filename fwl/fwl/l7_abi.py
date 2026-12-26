"""The Layer 7 park's ABI, stated once: what the datapath and f-l7 share.

`f.planning/LAYER7_REDESIGN.md` § 2 and `LAYER7_PHASE1.md` milestone 1.
For a flow a policy holds for inspection, the zone's `@xdp` program
copies the client's opening data segments into a ring buffer and drops
them; f-l7 decides and writes the verdict into the flow's conntrack
entry. Three things cross between the two, and each is laid out here:

- the L7 half of the conntrack value (`struct fwl_conn_value`,
  `ConnValue` in `include/f/types.h`): the flow's park state, the
  client's first data sequence number, the guarded length, the copies
  sent, and the rule f-l7 decided by;
- the copy event each ring carries (`struct fwl_l7_event`,
  `include/f/l7_abi.h`), followed by the packet from its IP header on;
- the slots of `fwl_l7_cfg` (the heartbeat f-l7 writes) and of
  `fwl_l7_stats` (what the park did, per CPU).

The conntrack value keeps its 24 bytes. `packets` was a u64 whose high
half a live entry never reached; it is a u32 now and that half is
`l7_base`, and the L7 bytes take five of the seven pad bytes. So a
pinned `conntrack` made by an older datapath is adopted as it is, and
its entries read `L7_NONE`.

`fwl/tests/unit/test_l7_abi.py` holds this module to the C header and
to the C the emitter writes.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import struct

# The park state of a conntrack entry (`l7_state`).
L7_NONE = 0
L7_PENDING = 1
L7_ALLOW = 2
L7_DENY = 3
# `proxy to` (LAYER7_REDESIGN.md § 12): the flow's connection ends in
# f-l7, its packets go up to the box's own stack (`META_TERMINATE`).
L7_TERMINATE = 4
STATE_NAMES = {L7_NONE: "none", L7_PENDING: "pending", L7_ALLOW: "allow",
               L7_DENY: "deny", L7_TERMINATE: "terminate"}

# `l7_rule` of an entry the fail mode turned ALLOW (`bypass`), and of
# one f-l7 has not decided. Milestone 2 numbers the rules f-l7 decides
# by from 0. Beside it in a decided entry, in `l7_released` (which a
# decided flow no longer needs), the tag of the entry
# (`l7_rules.entry_tag`): the dispatch forwards by an entry only the
# flows decided by an entry of that tag at that index, 0 being an
# entry from before the tags.
RULE_NONE = 0xFF
RULE_BYPASS = 0xFE

# The conntrack value: last_seen_ns, packets, l7_base, state, l7_state,
# l7_guard, l7_copies, l7_rule, l7_released (the prefix f-l7 released
# before a verdict, which an f-l7 started after it reads).
CT_VALUE_FORMAT = "<QIIBBHBBH"
_CT_VALUE = struct.Struct(CT_VALUE_FORMAT)
CT_VALUE_SIZE = _CT_VALUE.size
CT_VALUE_OFFSETS = {
  "last_seen_ns": 0, "packets": 8, "l7_base": 12, "state": 16,
  "l7_state": 17, "l7_guard": 18, "l7_copies": 20, "l7_rule": 21,
  "l7_released": 22,
}

# The copy event. "FL7E".
MAGIC = 0x464C3745
VERSION = 1
KIND_PENDING = 0
KIND_GUARD = 1
KIND_NAMES = {KIND_PENDING: "pending", KIND_GUARD: "guard"}
# `flags`: the copy holds less of the packet than the packet has.
FLAG_TRUNCATED = 0x01
# ... and the packet is one the box's own socket sent (a park at an
# endpoints zone's @tc_egress): nothing forwards it, so f-l7 sends its
# flow's bytes with the TTL or hop limit it has, not one less.
FLAG_LOCAL = 0x02

# One tuple: both addresses as on the wire (IPv4 in word 0), the ports
# in host order as conntrack keys them, the family (4 or 6, 0 for none).
TUPLE_FORMAT = "16s16sHHB3x"
# magic, version, kind, family, flags, zone_id, base_seq, ifindex,
# egress_ifindex, l4_off, gso_size, len, tail, pkt_len, proto, pad,
# ts_ns, key (the routing view), wire (as the client sent it). `tail` is
# the entry of the zone's datapath tail the park picked for the segment,
# plus one, or 0 (`ast.L7Park.tail`; FWL_V04_SPEC.md § Layer 7, "The
# datapath tail"). `proto` is the IP protocol of the copied packet, TCP
# or UDP (QUIC); it was padding before QUIC, so 0 reads as TCP. `stamp`
# (three bytes, little-endian) is the ruleset the parking program was
# compiled with (`l7ruleset.stamp`), so f-l7 decides the copy by that
# ruleset and no other while a reload swaps programs; it was padding
# before, so 0 reads as a bundle that stamps nothing.
EVENT_FORMAT = "<IBBBBIIIIHHHHIB3sQ" + TUPLE_FORMAT + TUPLE_FORMAT
_EVENT = struct.Struct(EVENT_FORMAT)
EVENT_SIZE = _EVENT.size
TUPLE_SIZE = struct.calcsize("<" + TUPLE_FORMAT)
EVENT_OFFSETS = {
  "magic": 0, "version": 4, "kind": 5, "family": 6, "flags": 7,
  "zone_id": 8, "base_seq": 12, "ifindex": 16, "egress_ifindex": 20,
  "l4_off": 24, "gso_size": 26, "len": 28, "tail": 30, "pkt_len": 32,
  "proto": 36, "stamp": 37, "ts_ns": 40,
  "key": 48, "wire": 88,
}
# The key tuple's padding is `cgroups`: three bytes, little-endian, bit
# k set where the packet's socket is under a cgroup of the k-th cgroup
# table the zone's rules by name read (`l7_rules.cgroup_tables`;
# FWL_V04_SPEC.md § pkt.cgroup). Padding before, so 0 reads as under
# none. Not in EVENT_FORMAT, whose tuples skip their padding.
EVENT_CGROUPS_OFFSET = EVENT_OFFSETS["key"] + 37
CGROUP_BITS = 24

# A ruleset's stamp fits the event's three bytes; 0 is no stamp.
STAMP_BITS = 24
STAMP_MAX = (1 << STAMP_BITS) - 1

# Bounds (LAYER7_REDESIGN.md § 2.3, § 2.7, § 10).
COPY_MAX = 8192
COPIES_PENDING = 64
COPIES_MAX = COPIES_PENDING + 128
# A pending UDP flow's datagrams copied at most: a QUIC client's first
# Initials (LAYER7_REDESIGN.md § 4: a post-quantum ClientHello takes
# two).
COPIES_UDP = 4
# QUIC versions 1 and 2 (RFC 9000, RFC 9369): the park reads a
# datagram's long header far enough to know a 0-RTT or Handshake packet
# from an Initial.
QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF
IPPROTO_TCP = 6
IPPROTO_UDP = 17
RINGS = 4
RING_BYTES = 4 << 20
# A heartbeat older than this is f-l7 gone (§ 2.12).
HEARTBEAT_STALE_NS = 1_000_000_000

# `fwl_l7_cfg` slots (u64 each).
CFG_HEARTBEAT = 0
# The SO_MARK bit of f-l7's raw sockets, written by fwd (fd.yaml
# `l7.mark`): what an egress program reads as "judged already".
CFG_MARK = 1
# The second bit of f-l7's packet socket (fd.yaml `l7.link_mark`),
# written by fwd when it hands the socket: a frame carrying both marks
# came from that socket, and the link guard (`l7_guard.py`) lets it
# leave only as a held flow's frame on its recorded link. 0: no packet
# socket was handed.
CFG_LINK_MARK = 2
# The skb mark bit the tc companion sets on a terminated flow's packet
# (fd.yaml `l7.terminate_mark`), written by fwd, which routes packets
# carrying it to the box itself (`ip rule fwmark ... lookup <table>`,
# `local 0.0.0.0/0` and `local ::/0` there); 0: nothing terminates.
CFG_TERMINATE_MARK = 3
CFG_SLOTS = 4

# `fwl_l7_stats` slots, per CPU, in order.
STATS = (
  # A SYN made or reset an entry PENDING.
  "syn",
  # The SYN of an allowed flow again (a retransmission: its ISN, and
  # neither end has closed or reset): not a new connection, passed.
  "syn_live",
  # A Fast Open SYN carrying data, dropped: the companion could not be
  # told (no XDP metadata), or the forward cannot be handed to it (a
  # bridged frame flooded to several ports). The client sends a plain
  # SYN on its timer.
  "tfo_drop",
  # A SYN no entry could be made for: the table is full.
  "ct_full",
  # Data on a held port with no entry: evicted, or before the park.
  "orphan",
  # A flow whose entry predates the park: passed undecided.
  "untracked",
  # A pending flow's data segment copied and held.
  "copy",
  # A pending flow's data segment held without a copy (cap reached).
  "copy_cap",
  # A copy the ring had no room for.
  "ring_full",
  # A copy of less than the packet.
  "trunc",
  # A segment of a decided flow passed.
  "decided",
  # A segment of a denied flow dropped.
  "deny_drop",
  # A segment reaching into the guarded range copied and dropped.
  "guard_copy",
  # Such a segment dropped without a copy: the cap is reached, or it
  # lies wholly before the flow's first data byte.
  "guard_drop",
  # The server acknowledged past the guard: plain forwarding.
  "guard_clear",
  # A stale heartbeat ended a guard.
  "guard_stale",
  # A pending flow's data dropped because f-l7 is gone (closed).
  "unavailable_drop",
  # A pending flow allowed uninspected because f-l7 is gone (bypass).
  "unavailable_bypass",
  # A reply of a denied flow dropped.
  "reply_deny_drop",
  # A first fragment of a held flow dropped, IPv4's or IPv6's.
  "frag_drop",
  # A held segment whose lengths contradict each other, dropped.
  "malformed",
  # A pending flow's segment without data passed (ACK, FIN, RST).
  "pending_pass",
  # A TCP segment whose header the parse could not reach (an IPv6
  # extension-header chain past the bound, a header cut short),
  # dropped where a block holds flows.
  "unreachable",
  # A Fast Open SYN the rules forwarded, passed up to the zone's tc
  # companion to have its data stripped (LAYER7_REDESIGN.md § 2.11).
  "tfo_strip",
  # A pending flow's data segment met while f-l7 is gone (closed),
  # passed up to the companion for a RST to each side (§ 2.12).
  "reset_up",
  # Such a segment answered by a RST to the client alone, sent back by
  # XDP_TX: the driver keeps no XDP metadata, or the segment has IPv4
  # options or IPv6 extension headers.
  "reset_tx",
  # The companion stripped a Fast Open SYN's data.
  "tc_strip",
  # The companion sent a RST to the server, and one to the client.
  "tc_rst_server",
  "tc_rst_client",
  # A segment passed up that the companion could not answer: dropped.
  "tc_fail",
  # A segment the hold predicate matched, of a flow to one of the box's
  # own addresses (`LOCAL_MAPS`): not held, the block's rules go on
  # with every L7 rule false for it.
  "local",
  # A frame from f-l7's packet socket that is not a held flow's TCP
  # segment on the link the flow was forwarded by, dropped at the port's
  # egress by the link guard (`l7_guard.py`).
  "link_refused",
  # A UDP flow's datagram made its entry PENDING: the flow's first one
  # the park met, or one of a flow whose entry had no L7 state.
  "udp_new",
  # `proxy to` (LAYER7_REDESIGN.md § 12). A SYN to a terminated port
  # made or reset its entry TERMINATE and went up to the box's stack.
  "terminate",
  # A later segment of a terminated flow went up.
  "terminated",
  # A segment from the far side of a terminated flow (to f-l7's
  # transparent upstream socket) went up.
  "reply_terminated",
  # A terminated flow's segment that could not be handed up (no XDP
  # metadata), dropped.
  "terminate_fail",
  # The companion marked a terminated flow's segment for the box.
  "tc_terminate",
  # The namespace's sk_lookup program gave a terminated flow's SYN to
  # f-l7's listener.
  "lookup_hit",
  # ... refused a SYN to an address not the box's that it did not
  # recognise (no TERMINATE entry), or found no listener.
  "lookup_drop",
  # A frame the link guard turned into a generic-XDP port's ingress,
  # met there by the zone's program with the seal (`SEAL_MAP`): passed
  # up untouched, the seal cut off, as native XDP never meets it.
  "sealed",
  # A segment of an allowed flow whose entry names an entry this
  # program does not have at that index (`l7_rule` and the tag beside
  # it: a reload moved or took out the rule f-l7 decided it by),
  # dropped until f-l7 writes the entry again.
  "rule_moved",
  # A SYN with another sequence number on an allowed flow's tuple whose
  # entry did not read closed: a new connection on the tuple (a close
  # mark lost, or reset by a NAT anchor on the same key), held and read
  # as any new connection, never given the old one's verdict. Counted
  # here instead of `syn`.
  "syn_reheld",
  # A SYN of a new connection that took its entry while f-l7 had the
  # entry out of the map to write a verdict into it (`WriteVerdict`,
  # src/l7_abi.cc): dropped, so that no older connection's verdict is
  # ever this one's, and the client sends it again. A connection seen
  # here was opened from the port of one held a moment before.
  "syn_raced",
)
STAT = {name: i for i, name in enumerate(STATS)}

# The tag XDP leaves in front of a segment it passes up to the zone's
# tc ingress companion (`bpf_xdp_adjust_meta`): 32 bytes, the most
# XDP metadata may hold. "FL7M". `kind` says what the companion does:
# strip a Fast Open SYN's data and send it on (`ifindex`, or to the
# stack when 0), or answer a pending segment with a RST to each side
# (the server's at `base`, the client's from the `wire_*` tuple, which
# is the packet's own when zero: always so for IPv6, which the XDP NAT
# never translates). `l3_len` is the IP header's length field as the
# segment had it: XDP overwrites the field with 0xFFFF, so the stack
# drops a tagged segment no companion answered instead of forwarding
# its data unseen, and the companion puts it back.
META_MAGIC = 0x464C374D
META_STRIP = 1
META_RESET = 2
# A terminated flow's segment (`proxy to`): the companion marks it with
# `CFG_TERMINATE_MARK`, and the box's policy route makes it local.
META_TERMINATE = 3
META_KIND_NAMES = {META_STRIP: "strip", META_RESET: "reset",
                   META_TERMINATE: "terminate"}
META_POISON = 0xFFFF
# magic, kind, family, l3_len (network order), l4_off, pad, ifindex,
# base, wire_saddr, wire_daddr (as on the wire), wire_sport, wire_dport
# (network order).
META_FORMAT = "<IBBHHHII4s4sHH"
_META = struct.Struct(META_FORMAT)
META_SIZE = _META.size
META_OFFSETS = {
  "magic": 0, "kind": 4, "family": 5, "l3_len": 6, "l4_off": 8,
  "ifindex": 12, "base": 16, "wire_saddr": 20, "wire_daddr": 24,
  "wire_sport": 28, "wire_dport": 30,
}
# The TTL and hop limit of the companion's RSTs, as f-l7's
# (`src/l7/segments.cc` kRstTtl).
RST_TTL = 64

# The maps.
RING_MAPS = tuple(f"fwl_l7_ring{i}" for i in range(RINGS))
CFG_MAP = "fwl_l7_cfg"
STATS_MAP = "fwl_l7_stats"
SCRATCH_MAP = "fwl_l7_scratch"
# The tc companion's per-CPU buffer for the bytes it cuts off.
TC_SCRATCH_MAP = "fwl_l7_tcbuf"
# The box's own addresses, IPv4 (a u32 key, network order) and IPv6 (16
# bytes), each with a u8 value of 1: what fwd writes from the kernel's
# address list, and the park reads to leave a flow to the box itself
# unheld. A rule by name is about forwarded connections.
LOCAL_MAPS = ("fwl_l7_local4", "fwl_l7_local6")
LOCAL_MAX = 1024
# The link a held flow's segments last left by (LAYER7_REDESIGN.md
# § 2.6): keyed by the flow's tuple as the box routes it (`struct
# fwl_l7_tuple`, as an event's `key`), the value the interface an XDP
# redirect of one of the flow's segments went out of and the MACs that
# segment left with. The client-facing XDP program writes it whenever
# it forwards a segment of a held flow (a pending flow's ACK, the
# handshake's first; a guarded flow's segment past the guard) and takes
# it out when one goes anywhere else (a tagged frame, a flood, a drop).
# f-l7 sends the flow's segments as whole frames on that link (an
# AF_PACKET socket fwd hands it), so they leave as the forwarded ones
# did, routed by the lookup forwarding made (an `ip rule iif` one
# included); with no entry, by the raw socket.
#
# A segment the rules hand to the kernel's forwarding (XDP_PASS) is
# recorded too, where the port it came in by runs XDP of fwd's (its
# `INJECT_MAP`): its ifindex with `HOP_INGRESS` set, and the MACs it
# arrived with (the port's own as destination, the client's as
# source). f-l7 sends such a flow's segments as frames on that port,
# and the link guard turns each into the port's ingress
# (`bpf_redirect` with BPF_F_INGRESS), so the kernel receives it as it
# received the flow's own segments and forwards it the same way: the
# route lookup with its input interface, netfilter's conntrack and NAT.
HOP_MAP = "fwl_l7_hop"
HOP_MAX = 16384
# ifindex, dmac, smac.
HOP_FORMAT = "<I6s6s"
_HOP = struct.Struct(HOP_FORMAT)
HOP_SIZE = _HOP.size
HOP_OFFSETS = {"ifindex": 0, "dmac": 4, "smac": 10}
# The bit of a record's ifindex that says the frame enters the port
# rather than leaves by it. An ifindex is a positive int, so the bit is
# never one of its own, and the value keeps its 16 bytes: the pinned
# map, kept across a reload, keeps its shape.
HOP_INGRESS = 0x80000000
# The ports a frame may be turned into the ingress of: the zone ports,
# keyed by ifindex (u32), the value (u8) the mode their XDP runs in,
# which fwd writes at every load. Native XDP does not run on a frame
# that enters by a redirect, so the park does not hold f-l7's bytes
# again. Generic XDP does: into such a port the link guard sends the
# frame sealed (`SEAL_MAP`), and the zone's program lets a sealed frame
# by before anything else, the seal cut off.
INJECT_MAP = "fwl_l7_inject"
INJECT_MAX = 1024
INJECT_NATIVE = 1
INJECT_GENERIC = 2
# The seal (LAYER7_REDESIGN.md § 2.6): 16 random bytes fwd writes (an
# array of two slots), which neither f-l7 nor anything off the box can
# read. The link guard seals with the current one (SEAL_CURRENT); the
# zone's program takes either, the previous one (SEAL_PREVIOUS) being
# the one fwd replaced last, kept for frames the guard sealed with it
# that are still queued, until fwd clears it a moment later (all zero).
# fwd draws a new seal at its start and every ten minutes. The link
# guard appends it after the IP packet of a frame it turns into a
# generic-XDP port's ingress, where the Ethernet trailer is (IPv4 and
# IPv6 cut a frame to the length their header says, so the stack never
# reads them), and the zone's XDP program, finding a
# frame exactly that much longer than its IP packet ending in the
# seal, cuts it off and passes the frame up untouched, as native XDP
# never sees such a frame at all. A host sending the same frame cannot
# know the seal, so its copy is held as any other. All zero: no seal,
# nothing passes by it.
SEAL_MAP = "fwl_l7_seal"
SEAL_SIZE = 16
SEAL_SLOTS = 2
SEAL_CURRENT = 0
SEAL_PREVIOUS = 1
# The last frame the link guard refused (one slot), for fwd to name in
# its log and as a drop event; how many it refused is the
# `link_refused` slot of the tally.
REFUSAL_MAP = "fwl_l7_refusal"
# ts_ns, ifindex, reason, ethertype (host order), family, pad, dmac,
# smac, saddr, daddr (as on the wire), sport, dport (host order), pad.
REFUSAL_FORMAT = "<QIIHBx6s6s16s16sHHI"
_REFUSAL = struct.Struct(REFUSAL_FORMAT)
REFUSAL_SIZE = _REFUSAL.size
# Why a frame was refused.
REFUSAL_REASONS = {
  1: "not_ip",
  2: "group_destination",
  3: "not_tcp",
  4: "no_link",
  5: "other_macs",
  6: "not_held",
  7: "no_inject",
  8: "not_terminated",
}
REASON = {name: value for value, name in REFUSAL_REASONS.items()}


class L7AbiError(RuntimeError):
  """A record that does not have this layout."""


@dataclasses.dataclass(frozen=True)
class Refusal:
  """The last frame the link guard refused, decoded."""
  ts_ns: int
  ifindex: int
  reason: str
  ethertype: int
  family: int
  dmac: bytes
  smac: bytes
  saddr: str
  daddr: str
  sport: int
  dport: int

  @classmethod
  def unpack(cls, raw: bytes) -> "Refusal":
    """A slot's 72 bytes."""
    if len(raw) != REFUSAL_SIZE:
      raise L7AbiError(
        f"a refusal is {REFUSAL_SIZE} bytes, not {len(raw)}")
    (ts, ifindex, reason, etype, family, dmac, smac, sa, da, sp, dp,
     _pad) = _REFUSAL.unpack(raw)
    return cls(ts_ns=ts, ifindex=ifindex,
               reason=REFUSAL_REASONS.get(reason, str(reason)),
               ethertype=etype, family=family, dmac=dmac, smac=smac,
               saddr=address(family, sa), daddr=address(family, da),
               sport=sp, dport=dp)


@dataclasses.dataclass(frozen=True)
class Hop:
  """A `fwl_l7_hop` value: the interface and the frame's MACs."""
  ifindex: int
  dmac: bytes
  smac: bytes

  @property
  def ingress(self) -> bool:
    """Whether the frame enters the port (`HOP_INGRESS`)."""
    return bool(self.ifindex & HOP_INGRESS)

  @property
  def port(self) -> int:
    """The interface, without `HOP_INGRESS`."""
    return self.ifindex & ~HOP_INGRESS

  def pack(self) -> bytes:
    """The value's 16 bytes."""
    return _HOP.pack(self.ifindex, self.dmac, self.smac)

  @classmethod
  def unpack(cls, raw: bytes) -> "Hop":
    """A value from its 16 bytes."""
    if len(raw) != HOP_SIZE:
      raise L7AbiError(f"a hop is {HOP_SIZE} bytes, not {len(raw)}")
    return cls(*_HOP.unpack(raw))


def tuple_key(family: int, saddr: str, daddr: str, sport: int,
              dport: int) -> bytes:
  """A `struct fwl_l7_tuple` as a map key: a `fwl_l7_hop` key."""
  sa = ipaddress.ip_address(saddr).packed.ljust(16, b"\0")
  da = ipaddress.ip_address(daddr).packed.ljust(16, b"\0")
  return struct.pack("<" + TUPLE_FORMAT, sa, da, sport, dport, family)


@dataclasses.dataclass(frozen=True)
class CtValue:
  """A conntrack value, both halves."""
  last_seen_ns: int = 0
  packets: int = 0
  l7_base: int = 0
  state: int = 0
  l7_state: int = L7_NONE
  l7_guard: int = 0
  l7_copies: int = 0
  l7_rule: int = 0
  l7_released: int = 0

  def pack(self) -> bytes:
    """The value's 24 bytes."""
    return _CT_VALUE.pack(
      self.last_seen_ns, self.packets, self.l7_base, self.state,
      self.l7_state, self.l7_guard, self.l7_copies, self.l7_rule,
      self.l7_released)

  @classmethod
  def unpack(cls, raw: bytes) -> "CtValue":
    """A value from its 24 bytes."""
    if len(raw) != CT_VALUE_SIZE:
      raise L7AbiError(
        f"a conntrack value is {CT_VALUE_SIZE} bytes, not {len(raw)}")
    return cls(*_CT_VALUE.unpack(raw))


def onward_source(v: CtValue) -> int:
  """A TERMINATE entry's onward source (`fwl_l7_term_up`): the IPv4
  address the block's rewrites would have given the flow, as an int,
  0 for none. Its first two bytes, as on the wire, are in `l7_guard`,
  the last two in `l7_released`, each u16 in host (little-endian)
  order."""
  return int.from_bytes(struct.pack("<HH", v.l7_guard, v.l7_released),
                        "big")


def with_onward_source(v: CtValue, addr: int) -> CtValue:
  """`v` with the onward source `addr` (an IPv4 address as an int)."""
  guard, released = struct.unpack("<HH", addr.to_bytes(4, "big"))
  return dataclasses.replace(v, l7_guard=guard, l7_released=released)


@dataclasses.dataclass(frozen=True)
class Tuple:
  """A flow's tuple, client to server."""
  family: int
  saddr: str
  daddr: str
  sport: int
  dport: int


@dataclasses.dataclass(frozen=True)
class Event:
  """One copy event, decoded."""
  kind: int
  family: int
  flags: int
  zone_id: int
  base_seq: int
  ifindex: int
  egress_ifindex: int
  l4_off: int
  gso_size: int
  pkt_len: int
  ts_ns: int
  key: Tuple
  wire: Tuple
  data: bytes
  tail: int = 0
  proto: int = IPPROTO_TCP
  stamp: int = 0
  cgroups: int = 0


def address(family: int, raw: bytes) -> str:
  """An address as text from its 16 bytes (IPv4 in the first four)."""
  if family == 4:
    return str(ipaddress.IPv4Address(raw[:4]))
  if family == 6:
    return str(ipaddress.IPv6Address(raw))
  return ""


def _tuple(saddr: bytes, daddr: bytes, sport: int, dport: int,
           family: int) -> Tuple:
  return Tuple(family=family, saddr=address(family, saddr),
               daddr=address(family, daddr), sport=sport, dport=dport)


def decode(raw: bytes) -> Event:
  """One ring record: the header, then the copied bytes."""
  if len(raw) < EVENT_SIZE:
    raise L7AbiError(f"a copy event is at least {EVENT_SIZE} bytes, "
                     f"this one {len(raw)}")
  f = _EVENT.unpack_from(raw)
  (magic, version, kind, family, flags, zone_id, base_seq, ifindex,
   egress_ifindex, l4_off, gso_size, length, tail, pkt_len, proto,
   stamp, ts_ns) = f[:17]
  if magic != MAGIC:
    raise L7AbiError(f"magic 0x{magic:08X}, not 0x{MAGIC:08X}")
  if version != VERSION:
    raise L7AbiError(f"version {version}, not {VERSION}")
  if kind not in KIND_NAMES:
    raise L7AbiError(f"kind {kind} is none of {sorted(KIND_NAMES)}")
  if family not in (4, 6):
    raise L7AbiError(f"family {family} is neither 4 nor 6")
  if length > COPY_MAX or EVENT_SIZE + length > len(raw):
    raise L7AbiError(f"{length} bytes copied in a record of {len(raw)}")
  key = _tuple(*f[17:22])
  wire = _tuple(*f[22:27])
  return Event(
    kind=kind, family=family, flags=flags, zone_id=zone_id,
    base_seq=base_seq, ifindex=ifindex, egress_ifindex=egress_ifindex,
    l4_off=l4_off, gso_size=gso_size, pkt_len=pkt_len, ts_ns=ts_ns,
    key=key, wire=wire, data=bytes(raw[EVENT_SIZE:EVENT_SIZE + length]),
    tail=tail, proto=proto or IPPROTO_TCP,
    stamp=int.from_bytes(stamp, "little"),
    cgroups=int.from_bytes(
      raw[EVENT_CGROUPS_OFFSET:EVENT_CGROUPS_OFFSET + 3], "little"))


@dataclasses.dataclass(frozen=True)
class Meta:
  """The tag in front of a segment XDP passed up, decoded. `l3_len`
  is the IP length field the segment had, in host order; the wire
  tuple is None when the tag names none (the packet's own)."""
  kind: int
  family: int
  l3_len: int
  l4_off: int
  ifindex: int
  base: int
  wire_saddr: str | None
  wire_daddr: str | None
  wire_sport: int
  wire_dport: int


def _net16(raw: int) -> int:
  """A 16-bit field read little-endian off bytes in network order."""
  return struct.unpack("!H", struct.pack("<H", raw))[0]


def decode_meta(raw: bytes) -> Meta:
  """A tag's 32 bytes."""
  if len(raw) != META_SIZE:
    raise L7AbiError(f"a tag is {META_SIZE} bytes, not {len(raw)}")
  (magic, kind, family, l3_len, l4_off, _pad, ifindex, base, wsa, wda,
   wsp, wdp) = _META.unpack(raw)
  if magic != META_MAGIC:
    raise L7AbiError(f"magic 0x{magic:08X}, not 0x{META_MAGIC:08X}")
  if kind not in META_KIND_NAMES:
    raise L7AbiError(f"kind {kind} is none of {sorted(META_KIND_NAMES)}")
  named = wsa != bytes(4) or wda != bytes(4)
  return Meta(
    kind=kind, family=family, l3_len=_net16(l3_len), l4_off=l4_off,
    ifindex=ifindex, base=base,
    wire_saddr=str(ipaddress.IPv4Address(wsa)) if named else None,
    wire_daddr=str(ipaddress.IPv4Address(wda)) if named else None,
    wire_sport=_net16(wsp), wire_dport=_net16(wdp))


def c_defines() -> str:
  """The constants, as the C the emitter writes."""
  lines = [
    f"#define FWL_L7_NONE {L7_NONE}",
    f"#define FWL_L7_PENDING {L7_PENDING}",
    f"#define FWL_L7_ALLOW {L7_ALLOW}",
    f"#define FWL_L7_DENY {L7_DENY}",
    f"#define FWL_L7_TERMINATE {L7_TERMINATE}",
    f"#define FWL_L7_RULE_NONE 0x{RULE_NONE:02X}",
    f"#define FWL_L7_RULE_BYPASS 0x{RULE_BYPASS:02X}",
    # A decided entry's label, as the dispatch's cases read it: its
    # `l7_rule`, and the entry's tag f-l7 wrote beside it.
    "#define FWL_L7_LABEL(rule, tag) "
    "((((__u32)(tag)) << 8) | (__u32)(rule))",
    f"#define FWL_L7_MAGIC 0x{MAGIC:08X}u",
    f"#define FWL_L7_VERSION {VERSION}",
    # An object compiled without a ruleset stamps none.
    "#ifndef FWL_L7_STAMP",
    "#define FWL_L7_STAMP 0u",
    "#endif",
    f"#define FWL_L7_KIND_PENDING {KIND_PENDING}",
    f"#define FWL_L7_KIND_GUARD {KIND_GUARD}",
    f"#define FWL_L7_FLAG_TRUNCATED 0x{FLAG_TRUNCATED:02X}",
    f"#define FWL_L7_FLAG_LOCAL 0x{FLAG_LOCAL:02X}",
    f"#define FWL_L7_COPY_MAX {COPY_MAX}",
    f"#define FWL_L7_COPIES_PENDING {COPIES_PENDING}",
    f"#define FWL_L7_COPIES_MAX {COPIES_MAX}",
    f"#define FWL_L7_UDP_COPIES {COPIES_UDP}",
    f"#define FWL_L7_QUIC_V1 0x{QUIC_V1:08X}u",
    f"#define FWL_L7_QUIC_V2 0x{QUIC_V2:08X}u",
    f"#define FWL_L7_RINGS {RINGS}",
    f"#define FWL_L7_HEARTBEAT_STALE_NS {HEARTBEAT_STALE_NS}ULL",
    f"#define FWL_L7_CFG_HEARTBEAT {CFG_HEARTBEAT}",
    f"#define FWL_L7_CFG_MARK {CFG_MARK}",
    f"#define FWL_L7_CFG_SLOTS {CFG_SLOTS}",
    f"#define FWL_L7_META_MAGIC 0x{META_MAGIC:08X}u",
    f"#define FWL_L7_META_STRIP {META_STRIP}",
    f"#define FWL_L7_META_RESET {META_RESET}",
    f"#define FWL_L7_META_TERMINATE {META_TERMINATE}",
    f"#define FWL_L7_META_POISON 0x{META_POISON:04X}",
    f"#define FWL_L7_RST_TTL {RST_TTL}",
    f"#define FWL_L7_LOCAL_MAX {LOCAL_MAX}",
    f"#define FWL_L7_HOP_MAX {HOP_MAX}",
    f"#define FWL_L7_HOP_INGRESS 0x{HOP_INGRESS:08X}u",
    f"#define FWL_L7_INJECT_MAX {INJECT_MAX}",
    f"#define FWL_L7_INJECT_NATIVE {INJECT_NATIVE}",
    f"#define FWL_L7_INJECT_GENERIC {INJECT_GENERIC}",
    f"#define FWL_L7_SEAL_SIZE {SEAL_SIZE}",
    f"#define FWL_L7_SEAL_SLOTS {SEAL_SLOTS}",
    f"#define FWL_L7_SEAL_CURRENT {SEAL_CURRENT}",
    f"#define FWL_L7_SEAL_PREVIOUS {SEAL_PREVIOUS}",
    f"#define FWL_L7_CFG_LINK_MARK {CFG_LINK_MARK}",
    f"#define FWL_L7_CFG_TERMINATE_MARK {CFG_TERMINATE_MARK}",
  ]
  lines += [f"#define FWL_L7_REFUSE_{name.upper()} {value}"
            for value, name in REFUSAL_REASONS.items()]
  lines += [f"#define FWL_L7_ST_{name.upper()} {i}"
            for i, name in enumerate(STATS)]
  lines.append(f"#define FWL_L7_ST_SLOTS {len(STATS)}")
  return "\n".join(lines) + "\n"


C_STRUCTS = """\
// One tuple of a copy event: the addresses as on the wire (IPv4 in
// word 0), the ports in host order as conntrack keys them.
struct fwl_l7_tuple {
  __u32 saddr[4];
  __u32 daddr[4];
  __u16 sport;
  __u16 dport;
  __u8  family;
  // 0; in a copy event's `key`, the cgroup tables the packet's socket
  // is under (`cgroups`, 24 bits little-endian).
  __u8  pad[3];
};

// The header of a copy event; the packet from its IP header on follows.
// `key` is the flow as the box routes it (after this ingress's
// rewrites), which is what conntrack keys; `wire` is the flow as the
// client sent it, which is what a RST to the client comes from.
struct fwl_l7_event {
  __u32 magic;
  __u8  version;
  __u8  kind;
  __u8  family;
  __u8  flags;
  __u32 zone_id;
  __u32 base_seq;
  __u32 ifindex;
  __u32 egress_ifindex;
  __u16 l4_off;
  __u16 gso_size;
  __u16 len;
  __u16 tail;
  __u32 pkt_len;
  __u8  proto;
  __u8  stamp[3];
  __u64 ts_ns;
  struct fwl_l7_tuple key;
  struct fwl_l7_tuple wire;
};

// The last frame the link guard refused (l7_abi.REFUSAL_*).
struct fwl_l7_refusal {
  __u64 ts_ns;
  __u32 ifindex;
  __u32 reason;
  __u16 ethertype;
  __u8  family;
  __u8  pad;
  __u8  dmac[6];
  __u8  smac[6];
  __u32 saddr[4];
  __u32 daddr[4];
  __u16 sport;
  __u16 dport;
  __u32 pad2;
};

// A `fwl_l7_hop` value (l7_abi.HOP_*): the interface a held flow's
// forwarded segment left by and the MACs it left with.
struct fwl_l7_hop {
  __u32 ifindex;
  __u8  dmac[6];
  __u8  smac[6];
};

// The `fwl_l7_seal` value (l7_abi.SEAL_*): 16 random bytes.
struct fwl_l7_seal {
  __u64 w[2];
};

// The tag in front of a segment passed up to the zone's tc companion
// (l7_abi.META_*): 32 bytes, the most XDP metadata holds. The lengths,
// ports and addresses as on the wire, but `l4_off`, `ifindex` and
// `base`.
struct fwl_l7_meta {
  __u32 magic;
  __u8  kind;
  __u8  family;
  __u16 l3_len;
  __u16 l4_off;
  __u16 pad;
  __u32 ifindex;
  __u32 base;
  __u32 wire_saddr;
  __u32 wire_daddr;
  __u16 wire_sport;
  __u16 wire_dport;
};
"""
