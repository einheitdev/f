"""The Layer 7 park's state machine, in Python.

`l7park.py` writes it in C for the `@xdp` program; this is the same
machine stated once more, independently, for the oracles: milestone 1's
tests hold the BPF to it segment by segment, and milestone 2's
interpreter models held flows with it. Two functions, one per side of
the flow; each takes the flow's conntrack entry (or None) and returns
what the program does with the segment and what the entry is after it.

`LAYER7_REDESIGN.md` § 2.2 to § 2.12, with `LAYER7_PHASE1.md`'s
findings 3 (no released prefix in the datapath), 4 (the park makes
the entry, and marks it) and 6 (milestone 7: what goes up to the tc
companion). Milestone 5's park at an endpoints zone's @tc_ingress
(`tc`) is the same machine but for one thing: nothing goes up to a
companion; a fail-closed segment's RSTs are sent from the park itself.
"""
from __future__ import annotations

import dataclasses

from fwl import l7_abi
from fwl.l7_abi import CtValue

# TCP flag bits.
FIN = 0x01
SYN = 0x02
RST = 0x04
ACK = 0x10

# What the park's parse found.
TCP = "tcp"
UDP = "udp"
FRAG = "frag"
MALFORMED = "malformed"
OTHER = "other"
# A TCP segment whose header the parse could not reach: met before the
# hold predicate, which cannot be read on it (`parse_through.py`).
UNREACHABLE = "unreachable"


@dataclasses.dataclass(frozen=True)
class Segment:
  """What the park reads of a segment."""
  flags: int
  seq: int = 0
  ack_seq: int = 0
  paylen: int = 0
  parsed: str = TCP
  # No IPv4 options and no IPv6 extension headers: a segment the tc
  # companion rewrites into RSTs.
  plain: bool = True
  # A UDP datagram whose first packet is a QUIC long header that is not
  # a version 1 or 2 0-RTT or Handshake packet (`quic_guarded`): after
  # an ALLOW it still goes to f-l7.
  quic: bool = False


@dataclasses.dataclass(frozen=True)
class Outcome:
  """What the program does with a segment.

  `drop`: the segment goes no further towards the server. `copy`: the
  kind of copy event it puts in a ring (`l7_abi.KIND_*`), or None.
  `stat`: the `l7_abi.STATS` slot it moves, or None. `up`: the tag
  (`l7_abi.META_*`) it goes up to the zone's tc companion with: a
  RESET at once; a STRIP (a Fast Open SYN) where the block's rules
  forward it. `tx`: the RST to the client goes back in its place
  (XDP_TX). `local`: the segment is to one of the box's own addresses,
  and the park does not hold it: the block's rules go on with every L7
  rule false for it.
  """
  drop: bool
  copy: int | None = None
  stat: str | None = None
  up: int | None = None
  tx: bool = False
  local: bool = False
  # A second slot the segment moves: `udp_new` where a UDP datagram
  # turned its flow PENDING.
  also: str | None = None
  # A park at an endpoints zone's @tc_egress reset both ends of a
  # fail-closed flow (`tc_rst_server` and `tc_rst_client`): there no
  # route decides whether they leave, since each goes by the interface
  # the segment was leaving.
  resets: bool = False


def _sub32(a: int, b: int) -> int:
  """a - b as a signed 32-bit number: TCP's sequence arithmetic."""
  d = (a - b) & 0xFFFFFFFF
  return d - (1 << 32) if d & 0x80000000 else d


def stale(now: int, heartbeat: int) -> bool:
  """f-l7 is gone: its heartbeat is older than a second, or absent."""
  if heartbeat == 0:
    return True
  d = (now - heartbeat) & 0xFFFFFFFFFFFFFFFF
  if d & (1 << 63):
    d -= 1 << 64
  return d > l7_abi.HEARTBEAT_STALE_NS


def marks(state: int, flags: int) -> int:
  """The marks of the opener's segment, as on a NAT anchor."""
  if not flags & SYN:
    state &= ~0x80
  if flags & FIN:
    state |= 0x10
  if flags & RST:
    state |= 0x04
  return state & 0xFF


def closed(state: int) -> bool:
  """Both FINs, or a RST."""
  return (state & 0x30) == 0x30 or bool(state & 0x04)


def orphaned(entry: CtValue, anchored: bool = False) -> bool:
  """An entry without an L7 state that the held segment, not a SYN,
  made itself (`fwl_l7_orphaned`): a rewrite before the park made its
  anchor for a flow conntrack lost while it was held. `anchored`: the
  rewrite said so (`fwl_l7_anchor_said`), having made it or found it
  as one other segment without SYN left it; otherwise its one packet
  is this one, and no SYN made it (`opening`)."""
  return anchored or (entry.packets == 1 and not entry.state & 0x80)


def syn_again(entry: CtValue, seg: Segment) -> bool:
  """`fwl_l7_syn_again`: a SYN that is the allowed flow's own SYN
  retransmitted, its sequence number the one the entry was held from
  and neither end's FIN nor a RST marked. Any other SYN on an allowed
  entry starts a connection of its own, whatever the close marks say,
  and is held as any: a verdict is one connection's. Nor on an entry
  that reads `opening`: the allowed connection's hello ended that, and
  only a reset of the marks sets it again."""
  return (entry.l7_state == l7_abi.L7_ALLOW
          and entry.l7_base == (seg.seq + 1) & 0xFFFFFFFF
          and not entry.state & 0xB4)


def quic_guarded(payload: bytes) -> bool:
  """`fwl_l7_quic_guarded`: whether a datagram of an allowed flow goes
  to f-l7 all the same. A QUIC long header (the first byte's top bit)
  that is not a version 1 or 2 0-RTT or Handshake packet: an Initial,
  or another version's."""
  if len(payload) < 5 or not payload[0] & 0x80:
    return False
  version = int.from_bytes(payload[1:5], "big")
  t = (payload[0] >> 4) & 3
  if version == l7_abi.QUIC_V1 and t in (1, 2):
    return False
  if version == l7_abi.QUIC_V2 and t in (2, 3):
    return False
  return True


def udp_base(now: int) -> int:
  """`fwl_l7_udp_base`: a UDP flow's `l7_base`, a stamp of the time it
  turned PENDING, never 0."""
  return ((now >> 10) & 0xFFFFFFFF) | 1


def park_udp(entry: CtValue | None, seg: Segment, now: int, heartbeat: int,
             fail_open: bool) -> tuple[Outcome, CtValue | None]:
  """`fwl_l7_park_udp`: a UDP datagram the hold predicate matched. Its
  flow turns PENDING at the first datagram the park meets (the entry
  made, or one without an L7 state taken over), and is copied and held
  while pending, `COPIES_UDP` copies at most. After an ALLOW a datagram
  passes, but a QUIC Initial (`seg.quic`) still goes to f-l7. f-l7 gone:
  dropped (closed) or allowed uninspected (bypass)."""
  r = dataclasses.replace
  stat = None
  if entry is None:
    e = CtValue(last_seen_ns=now, packets=1, state=0x01,
                l7_state=l7_abi.L7_PENDING, l7_base=udp_base(now),
                l7_rule=l7_abi.RULE_NONE)
    stat = "udp_new"
  elif entry.l7_state == l7_abi.L7_NONE:
    e = r(entry, l7_base=udp_base(now), l7_guard=0, l7_released=0,
          l7_copies=0, l7_rule=l7_abi.RULE_NONE,
          l7_state=l7_abi.L7_PENDING)
    stat = "udp_new"
  else:
    e = entry
  e = r(e, last_seen_ns=now)

  def out(drop, s, copy=None):
    return Outcome(drop, copy=copy, stat=s, also=stat)
  if e.l7_state == l7_abi.L7_DENY:
    return out(True, "deny_drop"), e
  if e.l7_state == l7_abi.L7_ALLOW:
    if not seg.quic:
      return out(False, "decided"), e
    if stale(now, heartbeat):
      if fail_open:
        return out(False, "guard_stale"), e
      return out(True, "unavailable_drop"), e
    if e.l7_copies < l7_abi.COPIES_MAX:
      return (out(True, "guard_copy", l7_abi.KIND_GUARD),
              r(e, l7_copies=e.l7_copies + 1))
    return out(True, "guard_drop"), e
  if stale(now, heartbeat):
    if fail_open:
      return out(False, "unavailable_bypass"), r(
        e, l7_guard=0, l7_rule=l7_abi.RULE_BYPASS,
        l7_released=int(fail_open), l7_state=l7_abi.L7_ALLOW)
    return out(True, "unavailable_drop"), e
  if e.l7_copies < l7_abi.COPIES_UDP:
    return (out(True, "copy", l7_abi.KIND_PENDING),
            r(e, l7_copies=e.l7_copies + 1))
  return out(True, "copy_cap"), e


def terminate(entry: CtValue | None, seg: Segment, now: int, heartbeat: int,
              fail_open: bool, zone_id: int = 0,
              tail: int = 0) -> tuple[Outcome, CtValue | None] | None:
  """`fwl_l7_terminate`: a TCP segment to a port the block terminates for
  `proxy to` (LAYER7_REDESIGN.md § 12). None where the park goes on as
  for any held segment: an allowed flow's own SYN again (`syn_again`), a
  SYN while f-l7 is gone in a zone that bypasses, a segment of a flow
  decided otherwise. Every other segment goes up to the box's stack
  (`up` TERMINATE, the program's XDP_PASS), a SYN making or resetting
  the entry TERMINATE, but a SYN while f-l7 is gone in a zone that fails
  closed, which is dropped. A TERMINATE entry's `l7_base` is the zone's
  id, which f-l7 reads to know whose rules decide, and its `l7_copies`
  the datapath tail's pick for the SYN (`tail`, 0 without a tail), which
  f-l7 decides by where the rules before the tail do not."""
  r = dataclasses.replace
  if seg.flags & (SYN | ACK) == SYN:
    if entry is not None and syn_again(entry, seg):
      return None
    if stale(now, heartbeat):
      if fail_open:
        return None
      return Outcome(True, stat="unavailable_drop"), entry
    e = entry if entry is not None else CtValue(
      last_seen_ns=now, packets=1, state=0x81)
    return Outcome(False, stat="terminate", up=l7_abi.META_TERMINATE), r(
      e, last_seen_ns=now, state=0x81, l7_base=zone_id, l7_guard=0,
      l7_released=0, l7_copies=tail & 0xFF, l7_rule=l7_abi.RULE_NONE,
      l7_state=l7_abi.L7_TERMINATE)
  if entry is not None and entry.l7_state != l7_abi.L7_TERMINATE:
    return None
  if entry is not None:
    entry = r(entry, last_seen_ns=now, state=marks(entry.state, seg.flags))
  return (Outcome(False, stat="terminated", up=l7_abi.META_TERMINATE),
          entry)


def terminate_wire(entry: CtValue | None, seg: Segment, now: int,
                   heartbeat: int, fail_open: bool, zone_id: int = 0,
                   local: bool = False, tail: int = 0
                   ) -> tuple[Outcome, CtValue | None] | None:
  """`fwl_l7_term_wire`: the terminate step before a block's first
  source rewrite (`ast.L7Park.prewrite`), on the client's own tuple.
  As `terminate`, the datapath tail's pick (`tail`) kept as there, but
  None (the rewrites and the park go on) for anything not TCP, a
  segment to the box itself, and a later segment with no entry on that
  tuple: a flow parked before its port was terminated is keyed as
  rewritten."""
  if seg.parsed != TCP or local:
    return None
  if seg.flags & (SYN | ACK) != SYN and entry is None:
    return None
  return terminate(entry, seg, now, heartbeat, fail_open, zone_id, tail)


def park(entry: CtValue | None, seg: Segment, now: int, heartbeat: int,
         fail_open: bool, tc: bool = False,
         local: bool = False, term: bool = False,
         zone_id: int = 0, tail: int = 0,
         out: bool = False,
         anchored: bool = False) -> tuple[Outcome, CtValue | None]:
  """The client-facing side: a segment the hold predicate matched, or
  one whose header the parse could not reach (UNREACHABLE). `fail_open`
  is the fail mode as the park is told it: false for closed, else the
  bypass entry's tag (True, 1, from a caller with no tag), which a
  bypassed entry is written with beside RULE_BYPASS. `tc`: the
  park at an endpoints zone's @tc_ingress, which resets both ends of a
  fail-closed flow itself (the RSTs' own tally, which depends on the
  routes the FIB finds, is not modelled) and strips a Fast Open SYN
  where it stands (`up` is STRIP all the same: the rules decide).
  `out`: the park at an endpoints zone's @tc_egress, which holds the
  box's own flows (with `tc`): its resets go by the interface the
  segment was leaving, so their tally is modelled, for a segment
  without IPv4 options or IPv6 extension headers (`Outcome.resets`).
  `local`: the segment is to one of the box's own addresses, which the
  park leaves unheld (`fwl_l7_to_box`), its entry untouched. `term`:
  the block's terminate predicate holds for the segment too
  (`terminate`, which keeps `tail`, the datapath tail's pick).
  `anchored`: the block's XDP NAT said of the segment's anchor that it
  is an orphan's (`orphaned`)."""
  if seg.parsed == UNREACHABLE:
    return Outcome(True, stat="unreachable"), entry
  if seg.parsed == FRAG:
    return Outcome(True, stat="frag_drop"), entry
  if seg.parsed == MALFORMED:
    return Outcome(True, stat="malformed"), entry
  if seg.parsed not in (TCP, UDP):
    return Outcome(False), entry
  if local:
    return Outcome(False, stat="local", local=True), entry
  if seg.parsed == UDP:
    return park_udp(entry, seg, now, heartbeat, fail_open)
  if term:
    done = terminate(entry, seg, now, heartbeat, fail_open, zone_id, tail)
    if done is not None:
      return done
  r = dataclasses.replace
  if seg.flags & (SYN | ACK) == SYN:
    # A Fast Open SYN is a SYN to the park; a forward of it goes up.
    up = l7_abi.META_STRIP if seg.paylen else None
    base = (seg.seq + 1) & 0xFFFFFFFF
    if entry is not None:
      e = r(entry, last_seen_ns=now)
      if syn_again(e, seg):
        return Outcome(False, stat="syn_live", up=up), e
      # A new connection; on an allowed entry not marked closed it is
      # counted apart.
      reheld = e.l7_state == l7_abi.L7_ALLOW and not closed(e.state)
      state = e.state
      if e.l7_state != l7_abi.L7_PENDING or closed(e.state):
        state = 0x81
      return Outcome(False, stat="syn_reheld" if reheld else "syn",
                     up=up), r(
        e, state=state, l7_base=base, l7_guard=0, l7_released=0,
        l7_copies=0, l7_rule=l7_abi.RULE_NONE, l7_state=l7_abi.L7_PENDING)
    return Outcome(False, stat="syn", up=up), CtValue(
      last_seen_ns=now, packets=1, state=0x81,
      l7_state=l7_abi.L7_PENDING, l7_base=base, l7_rule=l7_abi.RULE_NONE)
  if entry is None:
    if seg.paylen:
      return Outcome(True, stat="orphan"), None
    return Outcome(False), None
  if entry.l7_state == l7_abi.L7_NONE:
    if orphaned(entry, anchored):
      return Outcome(True, stat="orphan"), r(
        entry, l7_rule=l7_abi.RULE_NONE, l7_state=l7_abi.L7_DENY)
    return Outcome(False, stat="untracked"), entry
  e = r(entry, last_seen_ns=now, state=marks(entry.state, seg.flags))
  if e.l7_state == l7_abi.L7_DENY:
    return Outcome(True, stat="deny_drop"), e
  if e.l7_state == l7_abi.L7_ALLOW:
    if not e.l7_guard or not seg.paylen:
      return Outcome(False, stat="decided"), e
    off = _sub32(seg.seq, e.l7_base)
    if off >= e.l7_guard:
      return Outcome(False, stat="decided"), e
    if stale(now, heartbeat):
      return Outcome(False, stat="guard_stale"), r(e, l7_guard=0)
    if off + seg.paylen > 0 and e.l7_copies < l7_abi.COPIES_MAX:
      return (Outcome(True, copy=l7_abi.KIND_GUARD, stat="guard_copy"),
              r(e, l7_copies=e.l7_copies + 1))
    return Outcome(True, stat="guard_drop"), e
  if not seg.paylen:
    return Outcome(False, stat="pending_pass"), e
  if stale(now, heartbeat):
    if fail_open:
      return Outcome(False, stat="unavailable_bypass"), r(
        e, l7_guard=0, l7_rule=l7_abi.RULE_BYPASS,
        l7_released=int(fail_open), l7_state=l7_abi.L7_ALLOW)
    if tc:
      return Outcome(True, stat="unavailable_drop",
                     resets=out and seg.plain), e
    if seg.plain:
      return Outcome(True, stat="unavailable_drop",
                     up=l7_abi.META_RESET), e
    return Outcome(True, stat="unavailable_drop", tx=True), e
  if e.l7_copies < l7_abi.COPIES_PENDING:
    return (Outcome(True, copy=l7_abi.KIND_PENDING, stat="copy"),
            r(e, l7_copies=e.l7_copies + 1))
  return Outcome(True, stat="copy_cap"), e


def reply(entry: CtValue | None, seg: Segment,
          now: int) -> tuple[Outcome, CtValue | None]:
  """The server-facing side, on the flow's reverse key: a denied flow's
  replies dropped, TCP's and UDP's; a TCP acknowledgment past the guard
  ends it; a terminated flow's segment goes up to the box (`up`
  TERMINATE)."""
  if seg.parsed not in (TCP, UDP) or entry is None:
    return Outcome(False), entry
  if entry.l7_state == l7_abi.L7_NONE:
    return Outcome(False), entry
  state = entry.state
  if seg.flags & FIN:
    state |= 0x20
  if seg.flags & RST:
    state |= 0x04
  e = dataclasses.replace(entry, last_seen_ns=now, state=state)
  if e.l7_state == l7_abi.L7_DENY:
    return Outcome(True, stat="reply_deny_drop"), e
  if e.l7_state == l7_abi.L7_TERMINATE:
    return (Outcome(False, stat="reply_terminated",
                    up=l7_abi.META_TERMINATE), e)
  if (e.l7_state == l7_abi.L7_ALLOW and e.l7_guard and seg.flags & ACK
      and _sub32(seg.ack_seq, (e.l7_base + e.l7_guard) & 0xFFFFFFFF) >= 0):
    return (Outcome(False, stat="guard_clear"),
            dataclasses.replace(e, l7_guard=0))
  return Outcome(False), e
