"""AST interpreter — independent oracle for the verification loop.

Walks the AST against a parsed packet (a dict of decoded fields)
and returns the XDP action the program would take. Implementation
must not share any code with the emitter beyond AST node definitions
— the whole point is independent evaluation.

Spec reference: docs/FWL_V02_SPEC.md (with FWL_V01_SPEC.md as the
v0.1 baseline). Methodology: docs/F_DEVELOPMENT_METHODOLOGY.md:307-311.
"""
from __future__ import annotations
import contextvars
import dataclasses
import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from . import ast
from . import dns_model
from . import drop_abi
from . import flow_abi
from . import l7_abi
from . import l7_model
from . import l7_rules
from . import log_abi
from . import node_sockets
from . import reject_abi
from . import service_lb
from . import table_entries
from . import topology as topo


class XdpAction(Enum):
  """The XDP return values an FWL program can produce."""
  PASS = "XDP_PASS"
  DROP = "XDP_DROP"
  # v0.4 § 6.3: `redirect to <zone>` returns XDP_REDIRECT. The
  # destination zone is reported separately on EvalResult.redirect_zone.
  REDIRECT = "XDP_REDIRECT"
  # `reject`: the frame, rebuilt as the answer, sent back out of the
  # port it came in by. A rejected packet that is not answered (not
  # from one host to one host, or past the second's budget) is DROP.
  TX = "XDP_TX"


@dataclass
class LogEvent:
  """A log event emitted by a `log` rule.

  `rule_index` is numbered within `zone`, never across the unit, so the
  pair identifies the rule. The BPF record carries `zone` as
  `log_abi.zone_id(zone)`; the oracle keeps the name, because the name
  is what a .pkt asserts on and what a bundle's `zone_ids` table
  resolves an id back to.
  """
  zone: str
  rule_index: int
  proto: str
  src_ip: str
  dst_ip: str
  src_port: int
  dst_port: int
  syn: bool
  ack: bool


@dataclass
class EvalResult:
  """Full evaluation result including side effects."""
  action: XdpAction
  counter_changes: dict[str, int] = field(default_factory=dict)
  log_events: list[LogEvent] = field(default_factory=list)
  # Set when the resulting action is REDIRECT: the destination zone
  # name (v0.4 § 6.3). None for every other action.
  redirect_zone: str | None = None
  # Phase 5 NAT: the packet's header fields after every NAT rewrite that
  # fired (src_ip/dst_ip as dotted-quad strings, src_port/dst_port as
  # ints), or None when no NAT action rewrote the packet. The .pkt
  # runner compares this against `expected.output_packet` and the BPF
  # oracle's captured frame.
  output_packet: dict[str, Any] | None = None
  # Per-endpoint anti-spoofing: the `fwl_ep_guard` slot a @tc_ingress
  # source check dropped the frame under (src4, src6, arp, l2), or None
  # when it passed or there was no check.
  guard_drop: str | None = None
  # Services: the `fwl_svc_stats` slots this packet moved, by name.
  service_stats: dict[str, int] = field(default_factory=dict)
  # Masquerade / SNAT to a remote backend: the `fwl_masq_stats` slots
  # this packet moved, by name.
  masq_stats: dict[str, int] = field(default_factory=dict)
  # Direct server return: the `fwl_dsr_stats` slots this packet moved.
  dsr_stats: dict[str, int] = field(default_factory=dict)
  # Encapsulation: the `fwl_tun_stats` slots this packet moved, by name;
  # the tunnel key a tunnel zone's @tc_egress gave it ({"remote": the
  # node's address as an int, "ident": the identity carried}), or None;
  # and the identity a tunnel zone's @tc_ingress stamped on it, or None.
  tunnel_stats: dict[str, int] = field(default_factory=dict)
  encap: dict[str, int] | None = None
  carried_ident: int | None = None
  # Handoff: the `fwl_handoff_stats` slots this packet moved, by name,
  # and the endpoint interface whose ingress a handoff zone's program
  # handed it to (None: it went on to the stack where it arrived).
  handoff_stats: dict[str, int] = field(default_factory=dict)
  handed_to: str | None = None
  # Drop events: the rule a Tier 1 block's policy dropped the packet by
  # (its index, or `drop_abi.RULE_DEFAULT` for the default) and the
  # packet as the rules saw it; None when no rule or default dropped it.
  # `evaluate_full` turns them into the record a zone with `drop_events`
  # writes (`drop_events`) and the tally slot it moved (`drop_stats`).
  drop_rule: int | None = None
  drop_packet: dict[str, Any] | None = None
  drop_events: list["DropEvent"] = field(default_factory=list)
  drop_stats: dict[str, int] = field(default_factory=dict)
  # Flow records: the rule of a Tier 1 block that admitted a NEW flow
  # whose conntrack entry this packet made (its index, or
  # `flow_abi.RULE_DEFAULT` for `default allow`) and the packet as the
  # rules saw it; None when the packet opened no flow. `evaluate_full`
  # turns them into the record a zone with `flow_records` writes
  # (`flow_records`) and the tally slot it moved (`flow_stats`).
  flow_rule: int | None = None
  flow_packet: dict[str, Any] | None = None
  flow_records: list["FlowRecord"] = field(default_factory=list)
  flow_stats: dict[str, int] = field(default_factory=dict)
  # Verdict provenance: what decided this packet's verdict. `rule` is
  # the index of the terminal rule that matched, in its block,
  # `drop_abi.RULE_DEFAULT` for the block's explicit `default`, or None
  # when no rule did. `decided_by` names the stage: `rule`, `default`,
  # `fallthrough` (no rule matched and the block has no `default`),
  # `prelude` (the frame left before the rules: not IP where the block
  # reads only IP), `function` (a Tier 2 body), `source_check`,
  # `services` (the Services translation refused or answered it),
  # `masquerade` (a reply translated back, or the masquerade refused
  # it) or `tunnel`. For a drop by a rule or the default, `rule` is
  # `drop_rule`: the index a drop event records.
  rule: int | None = None
  decided_by: str = ""
  # Layer 7: the `fwl_l7_stats` slots the park and the server-facing
  # check moved for this packet, by name.
  l7_stats: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class DropEvent:
  """One `fwl_drop_events` record, as the oracles compare it.

  `rule` is the rule's index in its block, or "default"; `family` 4, 6,
  or 0 for a frame that is neither (whose addresses are "").
  """
  zone: str
  hook: str
  rule: int | str
  family: int
  proto: str
  src: str
  dst: str
  src_port: int
  dst_port: int
  # The TCP flags the packet carried, by name in the header's bit order
  # (`drop_abi.TCP_FLAGS`), comma-separated; "" for none, and for a
  # packet that is not TCP.
  tcp_flags: str = ""


class RejectLimiter:
  """A program's budget of answers: `reject_abi.RATE` a second.

  The model of `fwl_reject_rl`, as `DropLimiter` is of `fwl_drop_rl`: a
  window opens at the first answer after the last one closed, a second
  long, and past its budget a `reject` is a `drop`.
  """

  def __init__(self, rate: int | None = None):
    self.rate = reject_abi.RATE if rate is None else rate
    self.now = 0.0
    self.start: float | None = None
    self.count = 0

  def advance(self, seconds: float) -> None:
    """Let `seconds` pass."""
    self.now += seconds

  def offer(self) -> bool:
    """Whether one more answer is sent now (and count it)."""
    if self.start is None or self.now - self.start >= 1.0:
      self.start = self.now
      self.count = 0
    if self.count < self.rate:
      self.count += 1
      return True
    return False


class DropLimiter:
  """The node's drop-event budget: `rate` records a second.

  The model of `fwl_drop_rl`: a window opens at the first drop after
  the last one closed, a second long, and holds up to `rate` records;
  a drop past them is suppressed. The oracles have no clock: a
  sequence's `advance` moves this one, as it ages the BPF window.
  """

  def __init__(self, rate: int):
    self.rate = rate
    self.now = 0.0
    self.start: float | None = None
    self.count = 0

  def advance(self, seconds: float) -> None:
    """Let `seconds` pass."""
    self.now += seconds

  def offer(self) -> bool:
    """Whether one more drop is recorded now (and count it)."""
    if self.start is None or self.now - self.start >= 1.0:
      self.start = self.now
      self.count = 0
    if self.count < self.rate:
      self.count += 1
      return True
    return False


def _zone_decl(program):
  """The declaration of the block's zone: the `endpoints` one of a tc
  block, the `zone` one of an XDP block; None for an undeclared zone."""
  hook = program.hook
  decls = getattr(program, "endpoints" if hook.is_tc else "zones", ())
  return next((d for d in decls if d.name == hook.interface), None)


def drop_events_rate(program) -> int:
  """The `drop_events` rate of the block's zone; 0 for none."""
  decl = _zone_decl(program)
  return decl.drop_events if decl is not None else 0


def counts_verdicts(program) -> bool:
  """Whether the block's zone says `stats = on`."""
  decl = _zone_decl(program)
  return decl is not None and decl.stats


# What a program returned, as `verdict_abi.VERDICTS` names it.
_VERDICT_OF = {
  XdpAction.PASS: "pass", XdpAction.DROP: "drop",
  XdpAction.REDIRECT: "redirect",
  # A reject is a drop that answers.
  XdpAction.TX: "drop",
}


def verdict_name(action) -> str:
  """The verdict counter row `action` is counted in."""
  return _VERDICT_OF.get(action, "other")


def build_drop_event(program, packet: dict[str, Any],
                     rule: int) -> DropEvent:
  """The record a recording block writes for `packet`, dropped by
  `rule`: what the frame says, as the helper reads it."""
  if "src_ip6" in packet:
    family = 6
    src = ipaddress.IPv6Address(packet["src_ip6"]).compressed
    dst = ipaddress.IPv6Address(packet["dst_ip6"]).compressed
  elif "src_ip" in packet:
    family = 4
    src, dst = str(packet["src_ip"]), str(packet["dst_ip"])
  else:
    family, src, dst = 0, "", ""
  proto = str(packet.get("proto", "")) if family else "0"
  ports = proto in ("tcp", "udp")
  flags = ""
  if proto == "tcp":
    flags = ",".join(n for n in drop_abi.TCP_FLAGS if packet.get(n))
  return DropEvent(
    zone=program.hook.interface,
    hook=program.hook.kind,
    rule="default" if rule == drop_abi.RULE_DEFAULT else rule,
    family=family, proto=proto, src=src, dst=dst,
    src_port=int(packet.get("src_port", 0)) if ports else 0,
    dst_port=int(packet.get("dst_port", 0)) if ports else 0,
    tcp_flags=flags,
  )


@dataclass(frozen=True)
class FlowRecord:
  """One `fwl_flow_events` record, as the oracles compare it.

  `rule` is the admitting rule's index in its block, or "default";
  `service` the frontend the flow was addressed to (`addr:port`,
  `[addr]:port` for IPv6), "" when it was addressed to no Service.
  """
  zone: str
  hook: str
  rule: int | str
  family: int
  proto: str
  src: str
  dst: str
  src_port: int
  dst_port: int
  service: str


class FlowLimiter:
  """The node's flow-record budget: of the flows `sample` keeps (one in
  `sample` by the tuple's hash), `rate` records a second.

  The model of `fwl_flow_rl`, as `DropLimiter` is of `fwl_drop_rl`: a
  window opens at the first sampled flow after the last one closed, a
  second long, and holds up to `rate` records; a flow past them is
  suppressed. A sequence's `advance` moves the clock.
  """

  def __init__(self, rate: int, sample: int = 1):
    self.rate = rate
    self.sample = sample
    self.now = 0.0
    self.start: float | None = None
    self.count = 0

  def advance(self, seconds: float) -> None:
    """Let `seconds` pass."""
    self.now += seconds

  def offer(self, record: "FlowRecord") -> str:
    """The tally slot one new flow moves: `unsampled`, `recorded` (and
    counted against the window) or `suppressed`."""
    proto = _FLOW_PROTO_NUMBERS.get(record.proto)
    if proto is None:
      proto = int(record.proto) if str(record.proto).isdigit() else 0
    if not flow_abi.sampled(self.sample, record.family, record.src,
                            record.dst, record.src_port,
                            record.dst_port, proto):
      return "unsampled"
    if self.start is None or self.now - self.start >= 1.0:
      self.start = self.now
      self.count = 0
    if self.count < self.rate:
      self.count += 1
      return "recorded"
    return "suppressed"


_FLOW_PROTO_NUMBERS = {"icmp": 1, "tcp": 6, "udp": 17, "icmp6": 58}


def _flow_decl(program):
  """The endpoints zone of a tc block, or None."""
  hook = program.hook
  if hook.kind not in (ast.HOOK_TC_INGRESS, ast.HOOK_TC_EGRESS):
    return None
  return next((e for e in getattr(program, "endpoints", ())
               if e.name == hook.interface), None)


def flow_records_rate(program) -> int:
  """The `flow_records` rate of a tc block's zone; 0 for none."""
  decl = _flow_decl(program)
  return decl.flow_records if decl is not None else 0


def flow_sample(program) -> int:
  """The `flow_sample` of a tc block's zone; 1 for none."""
  decl = _flow_decl(program)
  return decl.flow_sample if decl is not None else 1


def flow_limiter(program) -> FlowLimiter:
  """A fresh budget for the zone of `program`."""
  return FlowLimiter(flow_records_rate(program), flow_sample(program))


def _flow_service(program, record: "FlowRecord",
                  services: "ServiceState | None") -> str:
  """The frontend a recorded flow was addressed to: the Services
  translation's reverse entry for the record's reply tuple, unless it
  is a hairpin's, in a block whose zone translates that family."""
  decl = _flow_decl(program)
  if (decl is None or decl.services is None or services is None
      or record.proto not in ("tcp", "udp")):
    return ""
  proto = service_lb.PROTOS.get(record.proto)
  if record.family == 4:
    key = (_ipv4_to_int(record.dst), _ipv4_to_int(record.src),
           record.dst_port, record.src_port, proto)
  elif record.family == 6 and decl.services6 is not None:
    key = (ipaddress.IPv6Address(record.dst),
           ipaddress.IPv6Address(record.src), record.dst_port,
           record.src_port, proto)
  else:
    return ""
  rev = services.rev.get(key)
  # A direct flow given another port names no Service.
  if rev is None or rev.hairpin or rev.direct:
    return ""
  if record.family == 6:
    return f"[{ipaddress.IPv6Address(rev.addr).compressed}]:{rev.port}"
  return f"{_int_to_ipv4(rev.addr)}:{rev.port}"


def build_flow_record(program, packet: dict[str, Any], rule: int,
                      services: "ServiceState | None" = None
                      ) -> FlowRecord:
  """The record a recording block writes for the flow `packet` opened,
  admitted by `rule`: what the frame says, as the helper reads it, and
  the Service it was addressed to."""
  ev = build_drop_event(program, packet, rule)
  record = FlowRecord(
    zone=ev.zone, hook=ev.hook, rule=ev.rule, family=ev.family,
    proto=ev.proto, src=ev.src, dst=ev.dst, src_port=ev.src_port,
    dst_port=ev.dst_port, service="")
  return dataclasses.replace(
    record, service=_flow_service(program, record, services))


_TERMINAL_ACTION_TO_XDP = {
  ast.Action.ALLOW: XdpAction.PASS,
  ast.Action.DROP: XdpAction.DROP,
  # Until `evaluate_full` finds there is no answer to give.
  ast.Action.REJECT: XdpAction.TX,
  ast.Action.REDIRECT: XdpAction.REDIRECT,
}


# --- v0.4 conntrack state model -------------------------------------
#
# The interpreter is the conntrack oracle: it carries a table of
# forward 5-tuple keys and decides new/established/invalid the same way
# the emitted BPF program does (FWL_V04_SPEC.md § 4.3 "Semantics"),
# without sharing code with the emitter. IPv4 is always tracked; IPv6
# only by a program that reads conntrack AND parses IPv6 (`_tracks_v6`,
# the emitter's `conntrack6`), and in any other an IPv6 frame is NEW
# and creates nothing. A non-IP frame is always NEW. RELATED is
# an ICMP error whose EMBEDDED datagram names a tracked flow — the only
# way an error can be classified at all, because it carries no ports of
# its own and its own 5-tuple therefore matches nothing.


# Sentinel for "this frame is not conntracked" — an IPv6 frame in a
# program that does not track IPv6, or a frame with no readable 5-tuple.
_UNTRACKED = None


# The NAT-owned source-port range and probe budget. These MUST equal the
# emitter's FWL_NAT_PORT_BASE / FWL_NAT_PORT_MASK / FWL_NAT_ALLOC_TRIES:
# a reallocated port appears on the wire, and both oracles assert it.
_NAT_PORT_BASE = 49152
_NAT_PORT_MASK = 0x3FFF
_NAT_ALLOC_TRIES = 64
_U32 = 0xFFFFFFFF


def _nat_hash(a: int, b: int, p: int, q: int) -> int:
  """The emitter's `fwl_nat_hash`, in host-order integers.

  Independent implementation of the same function rather than a shared
  one: the oracles agree on the reallocated port only if two separately
  written mixes produce the same sequence, which is the whole basis for
  comparing them.
  """
  h = 2166136261
  for word in (a & _U32, b & _U32, p & 0xFFFF, q & 0xFFFF):
    h = ((h ^ word) * 16777619) & _U32
  return h ^ (h >> 15)


def nat_candidates(h: int) -> list[int]:
  """The NAT-owned ports a source NAT whose own port is held walks, in
  order, for a flow whose hash is `h` (`fwl_nat_walk`): from the hash's
  low bits, by a stride of the flow's own, odd, from its high half, so
  every port of the range is reachable and two flows seldom walk the
  same ones (FWL_V04_SPEC.md § NAT, "Port allocation")."""
  step = (h >> 16) | 1
  return [_NAT_PORT_BASE + ((h + i * step) & _NAT_PORT_MASK)
          for i in range(_NAT_ALLOC_TRIES)]


def _ct_key(packet: dict[str, Any], v6: bool = False) -> tuple | None:
  """Forward 5-tuple key for `packet`, or `_UNTRACKED` when untracked.

  Untracked covers IPv6 frames unless `v6` (the program tracks IPv6)
  and frames with no readable 5-tuple (non-IP or truncated below L3).
  Ports default to 0 for ICMP and any frame without an L4 header,
  mirroring the BPF key (where the port fields stay 0). An IPv6 key
  holds `ipaddress.IPv6Address` objects where an IPv4 key holds ints,
  so the two families can never name one flow.
  """
  if packet.get("ether_type") == 0x86DD:
    if not v6:
      return _UNTRACKED
    src6 = packet.get("src_ip6")
    dst6 = packet.get("dst_ip6")
    proto = packet.get("proto")
    if src6 is None or dst6 is None or proto is None:
      return _UNTRACKED
    return (proto, ipaddress.IPv6Address(src6),
            ipaddress.IPv6Address(dst6),
            int(packet.get("src_port") or 0),
            int(packet.get("dst_port") or 0))
  src = packet.get("src_ip")
  dst = packet.get("dst_ip")
  proto = packet.get("proto")
  if src is None or dst is None or proto is None:
    return _UNTRACKED
  sport = int(packet.get("src_port") or 0)
  dport = int(packet.get("dst_port") or 0)
  return (proto, _ipv4_to_int(src), _ipv4_to_int(dst), sport, dport)


# ICMPv4 types that carry the datagram that provoked them (RFC 792).
# Mirrors the emitter's FWL_ICMP_IS_ERROR; written out separately per
# the oracle-independence rule.
_ICMP_ERROR_TYPES = frozenset({3, 4, 5, 11, 12})


def _icmp_inner_key(packet: dict[str, Any]) -> tuple | None:
  """Forward 5-tuple of the datagram embedded in an ICMP error.

  None for anything that is not an ICMP error carrying a readable
  embedded datagram — a query type, a frame the builder cut before the
  embedded IP header + 8 transport bytes, or an outer header the parse
  never reached. Ports are 0 when the embedded datagram is itself ICMP,
  matching the key its own mapping was installed under.

  This tuple is the error's real identity. Its OWN 5-tuple is
  (error-sender, us, 0, 0, icmp), which belongs to no flow.
  """
  if packet.get("proto") != "icmp":
    return None
  if packet.get("icmp_type") not in _ICMP_ERROR_TYPES:
    return None
  proto = packet.get("_inner_proto")
  src = packet.get("_inner_src_ip")
  dst = packet.get("_inner_dst_ip")
  if proto is None or src is None or dst is None:
    return None
  return (
    proto, _ipv4_to_int(src), _ipv4_to_int(dst),
    int(packet.get("_inner_src_port") or 0),
    int(packet.get("_inner_dst_port") or 0),
  )


# ICMPv6 types that carry the datagram that provoked them (RFC 4443):
# destination unreachable, packet too big, time exceeded, parameter
# problem. Mirrors the emitter's `fwl_ct6_icmp_related`.
_ICMP6_ERROR_TYPES = frozenset({1, 2, 3, 4})


def _icmp6_inner_key(packet: dict[str, Any]) -> tuple | None:
  """Forward 5-tuple of the datagram embedded in an ICMPv6 error.

  The IPv6 counterpart of `_icmp_inner_key`, as an IPv6 key: None for
  anything that is not an ICMPv6 error carrying a readable embedded
  IPv6 header and transport ports.
  """
  if packet.get("proto") != "icmp6":
    return None
  if packet.get("icmp6_type") not in _ICMP6_ERROR_TYPES:
    return None
  proto = packet.get("_inner_proto")
  src = packet.get("_inner_src_ip")
  dst = packet.get("_inner_dst_ip")
  if proto is None or src is None or dst is None:
    return None
  return (
    proto, ipaddress.IPv6Address(src), ipaddress.IPv6Address(dst),
    int(packet.get("_inner_src_port") or 0),
    int(packet.get("_inner_dst_port") or 0),
  )


# The bits of a conntrack entry's `state` byte, written out here rather
# than imported from the emitter (the oracle-independence rule,
# F_DEVELOPMENT_METHODOLOGY.md:307-311). FWL_V04_SPEC.md § Conntrack,
# "The state byte".
#
# Every entry has CT_TRACKED from the moment it is made; it carries no
# other meaning. 0x02 is retired: an older datapath's FIN from the
# other side, which nothing sets now.
CT_TRACKED = 0x01
CT_RESET = 0x04
CT_UNDELIVERED = 0x08
CT_FIN_FORWARD = 0x10
CT_FIN_REVERSE = 0x20
# What the daemon's GC chooses an entry's idle timeout by. `unreplied`:
# a UDP flow a rule admitted, until something answers it. `opening`: a
# TCP flow a SYN opened, until the side that sent the SYN sends a
# segment without one.
CT_UNREPLIED = 0x40
CT_OPENING = 0x80


class ConntrackTable:
  """Conntrack entries by forward 5-tuple key, the interpreter's CT state.

  A connection is ESTABLISHED when the packet's forward key or its
  reverse (src/dst and sport/dport swapped) is present — matching the
  BPF lookup's forward-then-reverse probe. `create` adds the forward
  key, the side effect an allowed NEW packet produces.

  Each entry carries the `state` byte the BPF map's value does: `create`
  makes it `CT_TRACKED`, and `state_for(..., mark=True)` -- what a
  program that reads conntrack state does on every hit -- adds a TCP
  FIN's direction (`CT_FIN_FORWARD` on a hit on the entry's own key,
  `CT_FIN_REVERSE` on its reverse) and a RST (`CT_RESET`).

  An ICMP error is RELATED when the datagram it CARRIES names a tracked
  flow, forward or reverse. Nothing is created or refreshed for it: an
  error is evidence about a flow, not traffic belonging to one.

  A flow a `@tc_ingress` block opened is *undelivered* until a
  `@tc_egress` block admits a packet of it (FWL_V04_SPEC.md §
  Connection tracking, "Delivery"): in a `@tc_egress` block its
  forward key is as good as absent, so the endpoint it is delivered to
  judges its first packet as one from another node, and that block's
  admission is what delivers it. `hook` is the block's kind; None (an
  XDP block, a NAT anchor) is neither tc hook.
  """
  def __init__(self, entries=None, states=None):
    """`entries`: forward keys present at the start, each `CT_TRACKED`;
    `states`: {key: state byte} for entries that start otherwise (an
    entry an older datapath left in a pinned map, say)."""
    self._fwd: dict[tuple, int] = {k: CT_TRACKED for k in entries or ()}
    self._fwd.update(states or {})
    # Layer 7: each entry's park half (`l7_abi.CtValue`'s L7 fields),
    # for the entries that have one. An entry without is L7_NONE.
    self.l7: dict[tuple, l7_abi.CtValue] = {}
    # The TCP anchors a segment without SYN made and nothing has seen
    # since: their one packet is the one being evaluated
    # (`l7park.fwl_l7_orphaned` reads that off the entry's count).
    self._fresh: set[tuple] = set()
    # What the XDP NAT told the park of the anchor of the packet being
    # evaluated (`l7park.fwl_l7_anchored`): its key where it is an
    # orphan's, the anchor made by this segment without SYN or found as
    # one other such segment left it; None otherwise.
    self.anchored: tuple | None = None

  def l7_value(self, key: tuple) -> "l7_abi.CtValue | None":
    """The entry `key` as the park reads it, or None when absent. Its
    `packets` is 1 for an anchor the packet being evaluated made
    without SYN; otherwise as the park left it (0 for an entry it has
    no L7 half of: the count is not modelled past that one fact)."""
    if key not in self._fwd:
      return None
    v = self.l7.get(key) or l7_abi.CtValue(l7_rule=0)
    return dataclasses.replace(
      v, state=self._fwd[key],
      packets=1 if key in self._fresh else v.packets)

  def l7_put(self, key: tuple, value: "l7_abi.CtValue") -> None:
    """Write the entry `key` as the park leaves it."""
    self._fwd[key] = value.state
    self.l7[key] = value

  def entries(self) -> dict[tuple, int]:
    """Every entry's `state` byte, by forward key."""
    return dict(self._fwd)

  def state_for(self, packet: dict[str, Any], v6: bool = False,
                hook: str | None = None, mark: bool = False) -> ast.CtState:
    """Classify `packet` against the current table, as `hook` sees it.

    `v6`: the program tracks IPv6 flows (`_tracks_v6`); otherwise an
    IPv6 frame is NEW whatever the table holds.

    `mark`: the program reads conntrack state, so its probe is in the
    packet path and leaves a TCP FIN's or RST's mark on the entry it
    hits.
    """
    key = _ct_key(packet, v6)
    if key is None:
      return ast.CtState.NEW
    proto, src, dst, sport, dport = key
    rev = (proto, dst, src, dport, sport)
    fwd = key in self._fwd and not (
      hook == ast.HOOK_TC_EGRESS and self._fwd[key] & CT_UNDELIVERED)
    hit = key if fwd else rev if rev in self._fwd else None
    if hit is not None:
      # The probe counts a packet on the entry it hits.
      self._fresh.discard(hit)
      if mark and not fwd:
        self._fwd[hit] &= ~CT_UNREPLIED
      if mark and proto == "tcp":
        if fwd and not packet.get("syn", False):
          self._fwd[hit] &= ~CT_OPENING
        if packet.get("fin", False):
          self._fwd[hit] |= CT_FIN_FORWARD if fwd else CT_FIN_REVERSE
        if packet.get("rst", False):
          self._fwd[hit] |= CT_RESET
      return ast.CtState.ESTABLISHED
    if packet.get("ether_type") == 0x86DD:
      inner = _icmp6_inner_key(packet)
    else:
      inner = _icmp_inner_key(packet)
    if inner is not None:
      i_proto, i_src, i_dst, i_sport, i_dport = inner
      i_rev = (i_proto, i_dst, i_src, i_dport, i_sport)
      if inner in self._fwd or i_rev in self._fwd:
        return ast.CtState.RELATED
    # A TCP segment with no SYN for an untracked flow is a state-machine
    # violation (data/ACK/RST without a handshake we ever saw).
    if proto == "tcp" and not packet.get("syn", False):
      return ast.CtState.INVALID
    return ast.CtState.NEW

  def create(self, packet: dict[str, Any], v6: bool = False,
             hook: str | None = None, marks: bool = True) -> bool:
    """Insert `packet`'s forward key (no-op for untracked frames);
    whether that made an entry -- the flow opened.

    `marks`: the entry is an admission's, which starts `opening` (TCP)
    or `unreplied` (UDP). The tc NAT's anchor (`marks=False`) starts
    with neither, as the helper that writes it leaves it.

    In a `@tc_ingress` block the entry is undelivered; in a
    `@tc_egress` block an undelivered one is delivered instead, which
    makes no entry.
    """
    key = _ct_key(packet, v6)
    if key is None:
      return False
    if key in self._fwd:
      if hook == ast.HOOK_TC_EGRESS:
        self._fwd[key] &= ~CT_UNDELIVERED
      return False
    self._fwd[key] = CT_TRACKED
    if hook == ast.HOOK_TC_INGRESS:
      self._fwd[key] |= CT_UNDELIVERED
    # An admission makes an entry only for a packet that read `new`,
    # which a TCP segment without SYN never does: a TCP entry made here
    # was made by a SYN.
    if marks and key[0] == "tcp":
      self._fwd[key] |= CT_OPENING
    elif marks and key[0] == "udp":
      self._fwd[key] |= CT_UNREPLIED
    return True

  def egress_track(self, packet: dict[str, Any]) -> None:
    """What the bundle's egress tracker does with a packet this box's
    own stack sends (FWL_V04_SPEC.md § 6.9): an IPv4 flow whose entry
    exists either way round is kept (a reverse hit is that flow's
    reply, no longer `unreplied`); one with none is made, `tracked`
    alone. Written from the specification, not from the program."""
    if packet.get("ether_type") == 0x86DD:
      return
    key = _ct_key(packet)
    if key is None:
      return
    proto, src, dst, sport, dport = key
    if key in self._fwd:
      return
    rev = (proto, dst, src, dport, sport)
    if rev in self._fwd:
      self._fwd[rev] &= ~CT_UNREPLIED
      return
    self._fwd[key] = CT_TRACKED

  def anchor(self, packet: dict[str, Any], v6: bool = False,
             segment: bool = True, reopen: bool = False,
             tells: bool = False) -> None:
    """Track a flow the XDP NAT translated (`fwl_snat_egress`,
    `fwl_dnat_ingress`), or a masquerade at an endpoints zone's tc hook
    (`fwl_masq_snat`, and `fwl_masq6_snat` with `v6`): `packet` is the
    translated packet, always one from the side that opened the flow.

    The first makes the entry, `opening` when it is a TCP SYN. Every
    packet, the first included, leaves the marks a probe would on a
    hit on the entry's own key: the end of `opening`, the opener's
    FIN, a RST. A NAT anchor is never `unreplied`: no reply is seen
    where it is written. `segment` False: a later fragment, which
    carries no TCP header and so leaves no mark. `reopen` (the
    masquerade's `fwl_masq_seen`, the XDP NAT's `fwl_ct_anchor_seen`):
    a SYN without ACK on an entry that reads closed starts it again,
    `opening`, as a new connection on the tuple. `tells` (the XDP NAT):
    what it found of the anchor is told to a park after it
    (`anchored`).
    """
    key = _ct_key(packet, v6)
    if key is None:
      return
    tcp = key[0] == "tcp"
    lone = tcp and segment and not packet.get("syn", False)
    if key not in self._fwd:
      self._fwd[key] = CT_TRACKED
      if tcp and segment and packet.get("syn", False):
        self._fwd[key] |= CT_OPENING
      elif tcp:
        self._fresh.add(key)
    else:
      lone = lone and key in self._fresh
      self._fresh.discard(key)
    if tells:
      self.anchored = key if lone else None
    if not tcp or not segment:
      return
    state = self._fwd[key]
    closed = (state & (CT_FIN_FORWARD | CT_FIN_REVERSE)) == (
      CT_FIN_FORWARD | CT_FIN_REVERSE) or state & CT_RESET
    if (reopen and closed and packet.get("syn", False)
        and not packet.get("ack", False)):
      self._fwd[key] = CT_TRACKED | CT_OPENING
      return
    if not packet.get("syn", False):
      self._fwd[key] &= ~CT_OPENING
    if packet.get("fin", False):
      self._fwd[key] |= CT_FIN_FORWARD
    if packet.get("rst", False):
      self._fwd[key] |= CT_RESET

  def anchor_reply(self, packet: dict[str, Any], v6: bool = False) -> None:
    """A translated flow's reply (the masquerade's `fwl_masq_in`,
    `fwl_masq6_in`, the XDP NAT's `fwl_nat_mark_reply`), as it
    arrived, before it is translated back: its FIN (the other end's)
    and a RST are marked on the flow's anchor, the reply's tuple turned
    round. Nothing is made, and nothing else is marked."""
    if not (packet.get("fin", False) or packet.get("rst", False)):
      return
    key = _ct_key(packet, v6)
    if key is None or key[0] != "tcp":
      return
    proto, src, dst, sport, dport = key
    back = (proto, dst, src, dport, sport)
    if back not in self._fwd:
      return
    if packet.get("fin", False):
      self._fwd[back] |= CT_FIN_REVERSE
    if packet.get("rst", False):
      self._fwd[back] |= CT_RESET


class NatState:
  """Interpreter NAT model (Phase 5).

  Carries the masquerade source IP (the runtime WAN address the BPF
  program reads from its `fwl_nat_cfg` map; the .pkt supplies it via
  `state.nat.masq_ip`) and a set of pre-seeded reply-direction mappings
  used to de-NAT return traffic before rule evaluation. Each mapping is
  keyed by the inbound packet's forward 5-tuple
  `(proto, src, dst, sport, dport)` and records what to rewrite:
  `('dnat', new_addr, new_port)` rewrites the destination back to the
  original internal host (the reply of an egress SNAT/masquerade), and
  `('snat', new_addr, new_port)` rewrites the source (the reply of an
  inbound DNAT). Addresses are stored as 32-bit ints (the
  `_ipv4_to_int` convention); ports as ints.

  `chained` holds the keys of the mappings marked FWL_NAT_F_CHAIN: one a
  packet installed after another translation had rewritten it (a port
  forward reached from its own segment, a destination and a source NAT
  on one connection). Its reply is undone through it and then through
  the mapping the result names.
  """
  def __init__(self, masq_ip=None, mappings=None, masq_ip6=None,
               chained=None):
    self.masq_ip = masq_ip
    # The zone's IPv6 address (`state.nat.masq_ip6`, the slot of
    # `fwl_nat6_cfg`), an `ipaddress.IPv6Address`, or None. An IPv6
    # mapping's addresses are IPv6Address objects where an IPv4 one's
    # are ints, so the two families never name one key, as in
    # conntrack.
    self.masq_ip6 = masq_ip6
    self._reply: dict[tuple, tuple] = dict(mappings or {})
    self.chained: set[tuple] = set(chained or ())

  def is_chained(self, key: tuple) -> bool:
    """Whether the mapping under `key` is chained (FWL_NAT_F_CHAIN)."""
    return key in self.chained

  def view(self) -> dict[tuple, tuple]:
    """Every mapping as `(kind, new_addr, new_port, chained)`, as the
    BPF oracle's dump of `fwl_nat` reads."""
    return {k: (*v, k in self.chained) for k, v in self._reply.items()}

  def denat(self, packet: dict[str, Any]) -> tuple | None:
    """Return the rewrite to apply to a return packet, or None.

    The tuple is `(kind, new_addr_int, new_port_or_None)` where kind is
    'dnat' (rewrite dst) or 'snat' (rewrite src).
    """
    key = _ct_key(packet)
    if not isinstance(key, tuple):
      return None  # untracked frame: no reply mapping can apply
    return self._reply.get(key)

  def denat_icmp_error(self, packet: dict[str, Any]) -> tuple | None:
    """Return the rewrite for an ICMP error, off its embedded datagram.

    Mirrors `fwl_nat_denat_icmp_error` (RFC 5508 § 4.2). The embedded
    datagram is the packet this NAT already translated on its way out,
    so reversing its tuple yields the reply mapping's own key — no new
    state and no second table.

    Tried BEFORE the ordinary lookup, because an error's own 5-tuple is
    (error-sender, us, 0, 0, icmp), which can collide with the ports-0
    mapping of an unrelated ICMP echo the same host sent. Which header
    identifies the flow is not a preference: for an error it is the
    inner one.
    """
    inner = _icmp_inner_key(packet)
    if inner is None:
      return None
    proto, src, dst, sport, dport = inner
    return self._reply.get((proto, dst, src, dport, sport))

  def _claim(
    self, key: tuple, value: tuple, may_realloc: bool,
    came_as: tuple | None = None, syn: bool = False,
  ) -> int | None:
    """Claim `key` for `value`, or return None when refused.

    Mirrors `fwl_nat_claim`: the insert is BPF_NOEXIST, so a key another
    flow already holds is DETECTED rather than overwritten. When the
    caller owns the port (a source NAT) a replacement is taken from the
    NAT-owned range with the same bounded probe sequence the emitter
    walks; when it does not (a destination NAT names its port), the only
    answer is refusal. Returns the port actually claimed.

    The probe sequence has to be the emitter's exactly, not merely
    "some free port": both oracles assert the translated port that
    appears on the wire, so a different-but-valid choice here would read
    as a divergence.

    `syn`: a TCP SYN without ACK, a new connection, which takes its
    own port when it is free with no walk (`fwl_nat_claim`).

    `came_as` is the reverse of the tuple the packet has as it is
    translated. A mapping this claim installs is chained when one is
    held under it: another translation rewrote the packet first
    (`fwl_nat_mark_chain`). A claim that finds the flow's own mapping
    changes nothing.
    """
    proto, k_src, k_dst, k_sport, want = key
    held = self._reply.get(key)
    if held == value:
      # The same flow, already mapped.
      return want
    if not may_realloc or (syn and held is None):
      if held is not None:
        return None
      self._reply[key] = value
      self._mark_chain(key, came_as)
      return want
    # `fwl_nat_walk`: the flow's own mapping is looked for on every
    # port of the walk before a port is claimed, its own if free, else
    # the first free one. A moved flow whose own port is freed keeps
    # the port it was moved to; taking the first free port at every
    # packet moved it back mid-connection, and the server reset it.
    free = want if held is None else None
    for cand in nat_candidates(
        _nat_hash(value[1], k_src, value[2] or 0, k_sport)):
      cand_key = (proto, k_src, k_dst, k_sport, cand)
      cand_held = self._reply.get(cand_key)
      if cand_held is None:
        if free is None:
          free = cand
      elif cand_held == value:
        return cand
    if free is None:
      return None
    free_key = (proto, k_src, k_dst, k_sport, free)
    self._reply[free_key] = value
    self._mark_chain(free_key, came_as)
    return free

  def _mark_chain(self, key: tuple, came_as: tuple | None) -> None:
    """Mark the mapping just installed under `key` chained when the
    packet's reverse tuple `came_as` names a mapping."""
    if came_as is not None and came_as in self._reply:
      self.chained.add(key)

  def install_egress_reply(
    self, packet: dict[str, Any], new_saddr: int, syn: bool = False
  ) -> int | None:
    """Record how to de-NAT the reply to an egress SNAT/masquerade.

    Mirrors `fwl_snat_egress` in the emitter, which writes the reply
    mapping into `fwl_nat` before rewriting the frame. Until this
    existed the interpreter modelled only the *lookup* half of NAT: it
    could de-NAT a reply the .pkt pre-seeded via `state.nat.mappings`,
    but nothing it did ever created a mapping. A program whose SNAT
    stopped installing them was therefore indistinguishable from a
    correct one on this oracle.

    Keyed the way the reply arrives: source and destination swapped,
    with the translated address in the destination position. The
    translated port is the original when that key is free, and one from
    the NAT-owned range when a different flow already holds it.

    Returns the translated source port, or None when no mapping could be
    claimed — in which case NOTHING has been installed and the caller
    must drop the packet rather than translate it.
    """
    old_saddr = _ipv4_to_int(packet.get("src_ip"))
    daddr = _ipv4_to_int(packet.get("dst_ip"))
    proto = packet.get("proto")
    if old_saddr is None or daddr is None or proto is None:
      return None
    sport = int(packet.get("src_port") or 0)
    dport = int(packet.get("dst_port") or 0)
    # A frame with no L4 ports has no port to move, so a collision on
    # its ports-0 key can only be refused.
    may_realloc = proto in ("tcp", "udp")
    return self._claim(
      (proto, daddr, new_saddr, dport, sport),
      ("dnat", old_saddr, sport),
      may_realloc,
      came_as=(proto, daddr, old_saddr, dport, sport),
      syn=syn,
    )

  def install_ingress_reply(
    self, packet: dict[str, Any], new_daddr: int, new_dport: int | None
  ) -> bool:
    """Record how to de-NAT the reply to an ingress DNAT.

    Mirrors `fwl_dnat_ingress`. The reply comes back from the internal
    host, so it is keyed on the translated address/port as source and
    the original client as destination, and rewrites the source back to
    the public address the client believes it is talking to.

    The emitter only rewrites TCP and UDP here (it returns early for
    anything else), so neither does this. Returns False when a different
    flow holds the key: a destination NAT's port is the operator's, not
    the NAT's, so there is nothing to reallocate.
    """
    old_daddr = _ipv4_to_int(packet.get("dst_ip"))
    saddr = _ipv4_to_int(packet.get("src_ip"))
    proto = packet.get("proto")
    if old_daddr is None or saddr is None or proto not in ("tcp", "udp"):
      return True  # no rewrite applies; not a refusal
    sport = int(packet.get("src_port") or 0)
    old_dport = int(packet.get("dst_port") or 0)
    reply_sport = old_dport if new_dport is None else int(new_dport)
    got = self._claim(
      (proto, new_daddr, saddr, reply_sport, sport),
      ("snat", old_daddr, old_dport),
      False,
      came_as=(proto, old_daddr, saddr, old_dport, sport),
    )
    return got is not None


def _tracks_v6(program: ast.Program) -> bool:
  """Whether `program` tracks IPv6 flows: it reads conntrack state and
  has the IPv6 parse path. Mirrors the emitter's `_tracks_v6`, written
  separately (oracle independence)."""
  return (_program_uses_conntrack(program)
          and _program_touches_v6_surface(program))


def _program_uses_conntrack(program: ast.Program) -> bool:
  """True iff any rule or Tier 2 statement reads conntrack(pkt).state.

  Duplicated from the emitter's equivalent walk rather than imported:
  the oracle-independence rule (F_DEVELOPMENT_METHODOLOGY.md:307-311)
  keeps the interpreter from sharing the emitter's analysis, exactly
  as `_program_touches_v6_surface` mirrors `emitter._is_v6_active`.
  """
  for rule in program.rules:
    if _condition_uses_conntrack(rule.condition):
      return True
  if program.function is not None:
    if _stmts_use_conntrack(program.function.body):
      return True
  return False


def _stmts_use_conntrack(stmts) -> bool:
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      if _condition_uses_conntrack(s.rhs):
        return True
    elif isinstance(s, ast.IfStmt):
      if _condition_uses_conntrack(s.cond):
        return True
      if _stmts_use_conntrack(s.body):
        return True
      for cond, body in s.elif_branches:
        if _condition_uses_conntrack(cond):
          return True
        if _stmts_use_conntrack(body):
          return True
      if s.else_body is not None and _stmts_use_conntrack(s.else_body):
        return True
  return False


def _condition_uses_conntrack(node) -> bool:
  if isinstance(node, ast.ConntrackStateCompare):
    return True
  if isinstance(node, ast.NotOp):
    return _condition_uses_conntrack(node.inner)
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    return any(_condition_uses_conntrack(c) for c in node.operands)
  return False


def evaluate(
  program: ast.Program,
  packet: dict[str, Any],
  state: dict[Any, dict[Any, int]] | None = None,
  geoip_data: dict[str, list[str]] | None = None,
  conntrack: ConntrackTable | None = None,
  nat: "NatState | None" = None,
  table_data: dict[str, list[str]] | None = None,
  flow_data: dict | None = None,
) -> XdpAction:
  """Run `program` against `packet` and return the resulting XDP action.

  Rules execute top to bottom; first matching rule's action wins,
  modulo rate-limit gating. The optional `state` argument supplies
  pre-existing rate-limit bucket counts keyed by the rule's index in
  the program; absent buckets are treated as count=0. A
  `scope=global` rule reads its bundle-wide slot instead of its rule
  index (v0.4 § 6.7); `resolve_bucket_state` maps a rule-index seed
  onto it, and a caller may also key the seed by the slot directly to
  hand one shared budget to several zones' programs.

  **`state` IS MUTATED.** The emitted program writes its bucket on
  every packet whose rule condition matched, so this models the write
  as well as the read — otherwise two identical packets both see the
  seeded count and the gate decides the same way twice while the real
  program's bucket climbs. A caller that shares one seed between
  oracles must hand each of them its own copy, or the interpreter's
  updates leak into the other's starting state and the comparison is
  no longer between independent evaluations (`runner._private_rl_state`).

  v0.2 `geoip(...)` lookups consult `geoip_data` (a dict mapping
  country code → list of CIDR strings, mirroring the bundle's
  `geoip.json`). When the program references geoip but no data is
  supplied, every lookup returns "miss" — analogous to the daemon
  refusing to attach a bundle without `geoip.json`. Test harnesses
  that exercise geoip programs pass the dict explicitly via the
  `.pkt` `geoip_data:` block.

  `table_data` is the same arrangement for TABLES.md named tables: a
  table name → list of CIDR strings, mirroring what the bundle's
  payload holds for that table's LPM trie. A table absent from the
  dict is empty, so every lookup against it misses — which is what the
  corpus needs in order to plant an empty table and prove a passing
  case is not passing on a program that drops unconditionally.

  After all rules, the explicit default (if present) fires; otherwise
  the implicit XDP_PASS per FWL_V01_SPEC.md:70 / :116.

  v0.2: when the program is v0.1-shaped (does not touch any v6
  surface) and the packet is a v6-builder frame, every v0.1-style
  field read returns "unreadable" per PKT_V02_SPEC.md:122-127. This
  matches the BPF emitter's behaviour: a v0.1-shaped program produces
  no v6 parse path, so v6 frames hit the default action.
  """
  return evaluate_full(
    program, packet, state, geoip_data, conntrack, nat, table_data,
    flow_data,
  ).action


# `evaluate_full`'s `trace`, for the evaluation in progress: a context
# variable rather than one more argument through every layer between
# the entry point and the reads.
_TRACE: contextvars.ContextVar = contextvars.ContextVar(
  "fwl_interpreter_trace", default=None)


# The Layer 7 park's surroundings for the evaluation in progress (an
# `L7Env`); see evaluate_full.
_L7: contextvars.ContextVar = contextvars.ContextVar("fwl_l7", default=None)


# The box's own addresses (`ipaddress` objects) for the evaluation in
# progress, which `pkt.to_box` asks about; see evaluate_full. A context
# variable for the reason `_CPU` is one.
_BOX: contextvars.ContextVar = contextvars.ContextVar(
  "fwl_box", default=frozenset())


# The CPU the packet being evaluated is handled on; see evaluate_full.
# A context variable for the reason `_TRACE` is one: the bucket that
# reads it sits far below every signature that could carry it.
_CPU: contextvars.ContextVar = contextvars.ContextVar("fwl_cpu", default=0)


def evaluate_full(
  program: ast.Program,
  packet: dict[str, Any],
  state: dict[Any, dict[Any, int]] | None = None,
  geoip_data: dict[str, list[str]] | None = None,
  conntrack: ConntrackTable | None = None,
  nat: "NatState | None" = None,
  table_data: dict[str, list[str]] | None = None,
  flow_data: dict | None = None,
  endpoint_ident: int | None = None,
  endpoint_addrs: tuple | None = None,
  services: "ServiceState | None" = None,
  endpoints: tuple = (),
  carried_ident: int | None = None,
  tunnel_key: dict | None = None,
  drops: DropLimiter | None = None,
  trace: list | None = None,
  cpu: int = 0,
  flows: FlowLimiter | None = None,
  rejects: RejectLimiter | None = None,
  l7: "L7Env | None" = None,
  box: frozenset | None = None,
) -> EvalResult:
  """Run `program` against `packet` and return full results.

  `box` is the box's own addresses (`ipaddress` objects), what `fd`
  writes into `l7_abi.LOCAL_MAPS`, which `pkt.to_box` asks about. None
  takes them from `l7` (`L7Env.local`), and with neither the box has
  none: `pkt.to_box` is false.

  Layer 7: `l7` is what the park meets in a bundle that holds flows
  (`L7Env`: f-l7 stood in for, and whether its heartbeat is fresh),
  carried across a sequence. Given, every TCP segment the block's park
  does not hold meets the server-facing check before the rules; a
  block with a park holds, copies and dispatches (`_l7_park_step`).
  None in a bundle without a park; a block with one then meets an
  f-l7 that never wrote a heartbeat.

  `rejects` is the program's budget of `reject` answers, carried
  across a sequence's steps as `drops` is; a fresh one when None.

  `cpu` is the CPU the packet is handled on (a sequence step's `cpu`).
  Only a `precision=per_cpu` rate_limit reads it: its count is kept
  per CPU (`_rate_limit_bucket_hit`).

  Verdict provenance: `trace`, a list, receives what the rules read on
  the way to the verdict, in order -- each rule evaluated (`rule`,
  `matched`), each identity read (`ident`), each membership asked of a
  table (`member`) and each policy-table pair (`pair`, with the entry
  that admitted it or None), each tagged with the rule it was read
  for. Recording changes nothing the evaluation does; `EvalResult.rule`
  and `decided_by` say what decided, with or without it.

  Drop events: a block of a zone with `drop_events` records a packet its
  rules or its default dropped, if `drops` (the node's budget, carried
  across a sequence; a fresh one when None) allows; see `DropLimiter`.

  Flow records: a block of a zone with `flow_records` records the flow
  a packet opened -- admitted by a rule or the default, and making its
  conntrack entry -- if `flows` (the node's sample and budget, carried
  across a sequence; a fresh one when None) keeps it; see
  `FlowLimiter`.

  Encapsulation: `carried_ident` is the identity a tunnel zone's
  decapsulation stamped on the packet before it reached this program
  (the skb mark), read by `ident(pkt.src_ip, t, tunnel)`; None for a
  packet that did not arrive through a tunnel. A tunnel zone's own
  blocks are modelled around the policy (`decapsulate`, `encapsulate`):
  `tunnel_key` is the key the device decapsulated the packet with,
  {"remote": address int, "ident": int}, or None for none.

  Services: a block of an endpoints zone that names `services` first
  translates (@tc_ingress) or afterwards translates back (@tc_egress),
  through `services`, the flow maps carried across a sequence (a fresh
  one when None). See `translate_service` and `reverse_service`.

  Masquerade: a block of a zone with `masquerade` or `snat_remote`
  translates replies back first (@tc_ingress), sends a flow translated
  to a backend no local endpoint owns on (@tc_ingress, after the rules),
  and masquerades last (@tc_egress), over `nat` -- the reply mappings
  and the zone's address, `state.nat.masq_ip` -- and `endpoints`, the
  local endpoints `fd` recorded addresses for. Every other block is
  `_evaluate_policy` unchanged.
  """
  token = _TRACE.set(trace)
  cpu_token = _CPU.set(cpu)
  if box is None:
    box = l7.local if l7 is not None else frozenset()
  box_token = _BOX.set(frozenset(box))
  if l7 is None and getattr(program, "l7_park", None) is not None:
    l7 = L7Env(fresh=False)
  if l7 is not None:
    l7.stats = {}
    l7.last_key = None
    l7.tfo = False
  l7_token = _L7.set(l7)
  # The flow maps, made here when none were given so a flow record can
  # read what the translation left in them.
  services = services if services is not None else ServiceState()
  try:
    result = _evaluate_full(
      program, packet, state, geoip_data, conntrack, nat, table_data,
      flow_data, endpoint_ident, endpoint_addrs, services, endpoints,
      carried_ident, tunnel_key)
  finally:
    _L7.reset(l7_token)
    _BOX.reset(box_token)
    _CPU.reset(cpu_token)
    _TRACE.reset(token)
  if l7 is not None:
    _l7_after(result, l7, program.hook.is_tc)
    result.l7_stats = dict(l7.stats)
  if result.action is XdpAction.TX and result.decided_by != "l7":
    # What the entry program does with a block's `reject`
    # (`fwl_reject`): the answer, in the frame that was refused, when
    # there is one to give and the second has one left. The record and
    # the count below are of the packet that arrived, either way.
    refused = result.drop_packet if result.drop_packet is not None \
        else packet
    reply = reject_abi.answer(refused)
    rejects = rejects if rejects is not None else RejectLimiter()
    if reply is not None and rejects.offer():
      result.output_packet = reply
    else:
      result.action = XdpAction.DROP
      result.output_packet = None
  rate = drop_events_rate(program)
  if rate and result.drop_rule is not None:
    drops = drops if drops is not None else DropLimiter(rate)
    if drops.offer():
      result.drop_events = [build_drop_event(
        program, result.drop_packet, result.drop_rule)]
      result.drop_stats = {"recorded": 1}
    else:
      result.drop_stats = {"suppressed": 1}
  frate = flow_records_rate(program)
  if frate and result.flow_rule is not None:
    flows = flows if flows is not None else flow_limiter(program)
    record = build_flow_record(program, result.flow_packet,
                               result.flow_rule, services)
    slot = flows.offer(record)
    result.flow_stats = {slot: 1}
    if slot == "recorded":
      result.flow_records = [record]
  return result


def _evaluate_full(program, packet, state, geoip_data, conntrack, nat,
                   table_data, flow_data, endpoint_ident, endpoint_addrs,
                   services, endpoints, carried_ident,
                   tunnel_key) -> EvalResult:
  """`evaluate_full` before drop events."""
  args = (state, geoip_data, conntrack, nat, table_data, flow_data,
          endpoint_ident, endpoint_addrs, carried_ident)
  svc = services if services is not None else ServiceState()
  hand = _handoff_zone(program)
  if hand is not None:
    handed = evaluate_handoff(program, packet, hand, nat, endpoints,
                              svc.frags)
    # A handoff zone with blocks of its own (§ L3 devices): what is not
    # handed meets its rules.
    if not hand.l3_rules or handed.action == XdpAction.REDIRECT:
      return handed
  tun = _tunnel_zone(program)
  if tun is not None:
    return _evaluate_tunnel(program, packet, args, tun, table_data or {},
                            endpoints, tunnel_key, svc.frags)
  decl = _service_decl(program)
  masq = _nat_zone(program)
  if decl is None and masq is None:
    return _evaluate_policy(program, packet, *args, frags=svc.frags)
  ct = conntrack if conntrack is not None else ConntrackTable()
  nat = nat if nat is not None else NatState()
  # A tc block has no NAT rule: the zone's translation is modelled here,
  # around the policy, and the policy is evaluated without it.
  args = (state, geoip_data, ct, None, table_data, flow_data,
          endpoint_ident, endpoint_addrs, carried_ident)
  if program.hook.kind == ast.HOOK_TC_INGRESS:
    return _evaluate_ingress(program, packet, args, decl, masq, svc, nat,
                             ct, table_data, endpoints)
  return _evaluate_egress(program, packet, args, decl, masq, svc, nat, ct,
                          table_data, endpoints)


def _evaluate_ingress(program, packet, args, decl, masq, svc, nat, ct,
                      table_data, endpoints) -> EvalResult:
  """@tc_ingress of a translating zone: the source check, the reply
  translated back, the Services translation, the rules, and the send
  of a flow translated to a backend on another node."""
  # The source check runs before the translation, as the program's
  # does: a forged frame is never translated.
  if _source_checked(program):
    slot = check_endpoint_source(packet, args[7])
    if slot is not None:
      return EvalResult(action=XdpAction.DROP, guard_drop=slot,
                        decided_by="source_check")
  head = _nat_work_init(packet)
  rewrite: dict[str, Any] = {}
  work = packet
  if masq is not None:
    view, later = frag_view(packet, svc.frags)
    back = translate_reply(view, masq, nat, endpoints, ct)
    if masq.translates6 and _masq6_flow(view) is not None:
      back = translate_reply6(view, masq, nat, endpoints, ct)
    work, shown = frag_result(packet, view, later, back.packet,
                              back.rewrite)
    rewrite.update(shown)
    if back.action is not None:
      return EvalResult(action=back.action, masq_stats=back.stats,
                        output_packet={**head, **rewrite},
                        decided_by="masquerade")
  svc_stats: dict[str, int] = {}
  dsr_stats: dict[str, int] = {}
  remote = remote6 = False
  frontend = None
  taken = None
  if decl is not None and getattr(decl, "dsr", None) is not None:
    taken = dsr_in(work, decl, table_data or {}, svc, endpoints, args[7],
                   ct if _program_uses_conntrack(program) else None)
    if taken is not None and taken.action is not None:
      return EvalResult(action=taken.action, service_stats=taken.svc_stats,
                        dsr_stats=taken.stats, decided_by="dsr")
    if taken is not None:
      work = taken.packet
      rewrite.update(taken.rewrite)
      dsr_stats = taken.stats
  if decl is not None and taken is None:
    view, later = frag_view(work, svc.frags)
    if view.get("dst_ip") is not None and view.get("dst_port") is not None:
      frontend = (_ipv4_to_int(view["dst_ip"]), int(view["dst_port"]))
    # What a flow's move reads of the node's conntrack: the map this
    # object declares, per family.
    uses_ct = _program_uses_conntrack(program)
    if decl.services6 is not None and _svc6_flow(view) is not None:
      out = translate_service6(view, decl, table_data or {},
                               _service_slots(program, decl, True), svc,
                               endpoints,
                               ct if _tracks_v6(program) else None,
                               args[7])
    else:
      out = translate_service(view, decl, table_data or {},
                              _service_slots(program, decl), svc,
                              ct if uses_ct else None, endpoints,
                              args[7])
    if out.stats.get("no_backend") and out.action == XdpAction.REDIRECT:
      if later or (view is not work and view.get("ether_type") == 0x86DD):
        # A fragment the program cannot refuse: a later one has no
        # header, an IPv6 one would carry its fragment header.
        out = ServiceOutcome(packet=view, action=XdpAction.DROP,
                             stats=out.stats)
    work, shown = frag_result(work, view, later, out.packet, out.rewrite)
    rewrite.update(shown)
    if out.action is not None:
      return EvalResult(
        action=out.action, service_stats=out.stats,
        output_packet=({**head, **rewrite} if rewrite else None),
        decided_by="services")
    svc_stats = out.stats
    remote = (masq is not None and masq.snat_remote
              and "dst_ip" in out.rewrite
              and _local_endpoint(_ipv4_to_int(out.rewrite["dst_ip"]),
                                  endpoints) is None)
    remote6 = (masq is not None and masq.snat_remote
               and "dst_ip6" in out.rewrite
               and _local_endpoint6(out.rewrite["dst_ip6"],
                                    endpoints) is None)
    remote = remote or remote6
  result = _evaluate_policy(program, work, *args, frags=svc.frags)
  result.service_stats = svc_stats
  result.dsr_stats = dsr_stats
  if result.action == XdpAction.PASS and remote:
    view, later = frag_view(work, svc.frags)
    sent = None
    if (not remote6 and masq.dsr is not None and frontend is not None):
      sent, result.dsr_stats = dsr_send(view, masq, table_data, frontend)
    if sent is None:
      sent = (send_to_remote6 if remote6 else send_to_remote)(view, nat,
                                                              ct)
    work, shown = frag_result(work, view, later, sent.packet, sent.rewrite)
    rewrite.update(shown)
    result.action = sent.action
    result.masq_stats = sent.stats
  # The frame as it leaves, translated or not: a case can then assert
  # that a packet was left alone as well as that one was rewritten.
  if result.action != XdpAction.DROP:
    result.output_packet = {**head, **rewrite,
                            **(result.output_packet or {})}
  return result


def _evaluate_egress(program, packet, args, decl, masq, svc, nat, ct,
                     table_data, endpoints) -> EvalResult:
  """@tc_egress of a translating zone: the rules, then on a pass the
  Services reverse, then the masquerade."""
  result = _evaluate_policy(program, packet, *args, frags=svc.frags)
  if result.action != XdpAction.PASS:
    return result
  view, later = frag_view(packet, svc.frags)
  back = (reverse_service(view, svc) if decl is not None else None) or {}
  if back:
    result.service_stats = {"reversed": 1}
  work, rewrite = frag_result(packet, view, later, {**view, **back}, back)
  rewrite = dict(rewrite)
  if masq is not None and (
      masq.masquerade is not None or masq.masquerade6 is not None):
    view, later = frag_view(work, svc.frags)
    if _masq6_flow(view) is not None:
      out = (masquerade6_out(view, masq, nat, endpoints, table_data, ct)
             if masq.masquerade6 is not None else MasqOutcome(packet=view))
    else:
      out = (masquerade_out(view, masq, nat, endpoints, table_data, ct)
             if masq.masquerade is not None else MasqOutcome(packet=view))
    result.masq_stats = out.stats
    if out.action is not None:
      result.action = out.action
      result.output_packet = None
      result.decided_by = "masquerade"
      result.rule = None
      return result
    _, shown = frag_result(work, view, later, out.packet, out.rewrite)
    rewrite.update(shown)
  result.output_packet = {**_nat_work_init(packet),
                          **(result.output_packet or {}), **rewrite}
  return result


def _evaluate_policy(
  program: ast.Program,
  packet: dict[str, Any],
  state: dict[Any, dict[Any, int]] | None = None,
  geoip_data: dict[str, list[str]] | None = None,
  conntrack: ConntrackTable | None = None,
  nat: "NatState | None" = None,
  table_data: dict[str, list[str]] | None = None,
  flow_data: dict | None = None,
  endpoint_ident: int | None = None,
  endpoint_addrs: tuple | None = None,
  carried_ident: int | None = None,
  frags: dict | None = None,
) -> EvalResult:
  """Run `program`'s rules against `packet` and return full results.

  Like evaluate() but also returns counter_changes and log_events.

  Per-endpoint anti-spoofing: a `@tc_ingress` block of a zone that
  checks sources (the default) first runs `check_endpoint_source` over
  `endpoint_addrs`, the addresses `fd` recorded for the endpoint the
  program runs for. None is an endpoint with no address recorded, whose
  every IP frame is dropped.

  IV-A4: a `@tc_ingress` / `@tc_egress` block evaluates exactly as an
  XDP block does -- the same prelude early-out, the same rules, PASS
  for TC_ACT_OK and DROP for TC_ACT_SHOT -- with one input XDP has no
  counterpart for: `endpoint_ident`, the identity the endpoint map
  holds for the interface the program runs on, read by `pkt.endpoint`.
  None is an interface with no entry, which reads as world.

  v0.4: when the program reads `conntrack(pkt).state`, the `conntrack`
  table supplies the connection state (built from the .pkt's
  `state.conntrack` seed and/or carried across a multi-packet
  sequence). An explicit `allow` of a NEW IPv4 packet inserts the
  forward 5-tuple into the table — the side effect a later packet in
  the sequence observes as ESTABLISHED. The implicit fall-through
  XDP_PASS does not create an entry (only an explicit allow rule or
  `default allow` does).

  IP fragments: in a tc block the rules read a fragment through
  `frag_rules_view` over `frags` (`fwl_frag`, carried across a
  sequence), and whatever admits a first fragment -- as it would create
  conntrack state -- remembers it there for the datagram's later ones.
  """
  # `resolve_bucket_state` re-keys a rule-index seed onto the entry a
  # `scope=global` rule actually reads, and returns the caller's own
  # dict rather than a copy. Both halves matter: substituting a fresh
  # dict — which `state or {}` did for any empty one, because {} is
  # falsy — silently discarded the rate_limit bucket updates below on
  # every sequence whose case declared no `state:` block, so the
  # mutation landed in a throwaway and the next step started from
  # nothing again.
  if _source_checked(program):
    slot = check_endpoint_source(packet, endpoint_addrs)
    if slot is not None:
      return EvalResult(action=XdpAction.DROP, guard_drop=slot,
                        decided_by="source_check")
  state = resolve_bucket_state(program, state)
  geoip_data = geoip_data or {}
  # The frame as it is, before the v0.1 gate reshapes it: what a drop
  # event's helper reads.
  frame = packet
  packet = _gate_v6_packet_for_v01_program(program, packet)
  if _non_ip_early_out(program, packet):
    # The compiled program returns here, before the rules and before
    # the default. Nothing else runs: no counter, no log event, no
    # conntrack entry.
    return EvalResult(action=XdpAction.PASS, decided_by="prelude")
  note = None
  if program.hook.is_tc and frags is not None:
    packet, note = frag_rules_view(packet, frags)

  def admitted() -> None:
    if note is not None:
      frags[note[0]] = note[1]
  uses_ct = _program_uses_conntrack(program)
  track6 = _tracks_v6(program)
  ct = conntrack if conntrack is not None else ConntrackTable()
  hook = program.hook.kind
  ct_state = ct.state_for(packet, track6, hook, mark=uses_ct)
  # pkt.zone's constant value is the @xdp block's zone (the hook
  # argument); works for a Program (delegates to programs[0]) or a
  # ZoneProgram passed directly by the cross-zone runner (v0.4 § 6.4).
  zone_name = program.hook.interface
  ctx = _Ctx(
    geoip_data=geoip_data, ct_state=ct_state, zone_name=zone_name,
    nat=nat,
    helpers={h.name: h for h in getattr(program, "helpers", [])},
    table_data=table_data,
    flow_data=flow_data,
    endpoint_ident=endpoint_ident,
  )
  ctx.carried_ident = carried_ident
  ctx.ct = ct
  ctx.trace = _TRACE.get()
  # Seed the NAT working packet with the input header fields, then apply
  # ingress de-NAT (return traffic) before any rule evaluates — the BPF
  # program rewrites the destination of a reply before the rule body
  # runs, so the oracle does too.
  ctx.work = _nat_work_init(packet)
  # The TCP flags, which no rewrite touches and the NAT's anchor is
  # marked by (`ConntrackTable.anchor`; ACK for its reopen).
  ctx.tcp_flags = {k: bool(packet.get(k, False))
                   for k in ("syn", "ack", "fin", "rst")}
  # Layer 7, before the de-NAT: a segment the park holds remembers its
  # wire tuple (the packet itself, here); every other one meets the
  # server-facing check on its reverse key.
  l7env = _L7.get()
  park = getattr(program, "l7_park", None)
  dispatching = (l7env is not None and park is not None and park.dispatch
                 and program.function is None)
  held = dispatching and _l7_holds(program, packet, ctx)
  # f-l7's own segments skip every @tc_egress policy; the zone's
  # translation (`_evaluate_egress`) still applies to them.
  egress = program.hook.kind == ast.HOOK_TC_EGRESS
  if l7env is not None and egress and l7env.marked:
    return EvalResult(action=XdpAction.PASS, decided_by="l7_mark")
  # The park's fail-closed RST to the box's socket, put into an L3
  # device's ingress where its zone's @tc_egress holds the box's own
  # flows: a TCP RST with f-l7's mark goes on to the stack before the
  # server-facing check and the rules (§ L3 devices).
  if (l7env is not None and not egress and l7env.marked
      and program.hook.interface in l7env.tc_out_holders
      and _l3_decl(program) is not None and _own_rst(packet)):
    return EvalResult(action=XdpAction.PASS, decided_by="l7_own_rst")
  # The server-facing check parses as every prelude does, in
  # every @xdp block of the bundle (`fwl_l7_parse`), in a tc block
  # with a park, in the @tc_egress block of a zone whose @tc_ingress
  # holds flows, and in the @tc_ingress block of a zone whose
  # @tc_egress holds the box's own.
  checks = l7env is not None and (
    not program.hook.is_tc or park is not None
    or (egress and program.hook.interface in l7env.tc_holders)
    or (not egress
        and program.hook.interface in l7env.tc_out_holders))
  replied = checks and not held and _l7_reply(packet, ct, l7env)
  if replied == _L7_UP:
    return EvalResult(action=XdpAction.PASS, decided_by="l7")
  if replied:
    return EvalResult(action=XdpAction.DROP, decided_by="l7")
  _apply_ingress_denat(packet, ctx)
  # Nothing the XDP NAT told the park of an earlier packet stands for
  # this one (`fwl_l7_wire`).
  ct.anchored = None
  counters: dict[str, int] = {}
  log_events: list[LogEvent] = []
  # A Tier 2 rate_limit() can sit anywhere inside a nested condition,
  # far from the statement walker that holds the evaluation's state, so
  # both ride on the ctx rather than being threaded through every
  # scalar-eval signature.
  ctx.rate_limit_state = state
  ctx.rate_limit_counters = counters
  if program.function is not None:
    result = _exec_tier2(program.function, packet, ctx, state)
    action = result if result is not None else XdpAction.PASS
    # An explicit `allow` statement (result is PASS, not the
    # fall-through None) of a NEW packet creates conntrack state, and
    # so does a delivery to an endpoint (IV-A3): in a tc block every
    # redirect is one, and it admits the packet as `allow` does.
    admits = result is XdpAction.PASS or (
      result is XdpAction.REDIRECT and program.hook.is_tc)
    if uses_ct and admits and ct_state == ast.CtState.NEW:
      ct.create(packet, track6, hook)
    if admits:
      admitted()
    return EvalResult(
      action=action, redirect_zone=ctx.redirect_zone,
      output_packet=ctx.work if ctx.nat_fired else None,
      decided_by="function",
    )
  _capture_flow(program, packet, ctx)
  # Layer 7: a held segment's verdict is the rule f-l7 decided its flow
  # by (`forced`, a rule index or "default"); an undecided flow's
  # segment takes the first way it could be allowed (`pending`).
  forced = None
  pending = False
  # `proxy to` below a source rewrite: the terminate step took the
  # segment before the rewrites (`fwl_l7_term_wire`), and the source
  # they would have given it.
  took = False
  noted = 0
  for idx, rule in enumerate(program.rules):
    ctx.trace_rule = idx
    if (held and park.prewrite is not None and park.terminate is not None
        and idx == park.prewrite):
      ends = _l7_term_wire(program, packet, ctx, l7env)
      if ends is _L7_TOOK:
        took = True
      elif ends is not None:
        return EvalResult(action=ends, counter_changes=counters,
                          log_events=log_events, decided_by="l7")
    if took and idx == park.position:
      _l7_note_source(packet, ctx, l7env, noted)
      return EvalResult(action=XdpAction.PASS, counter_changes=counters,
                        log_events=log_events, decided_by="l7")
    if (l7env is not None and park is not None and idx == park.position
        and _l7_lost(packet)):
      # Whether the block holds it cannot be read: the park's model
      # drops it before the hold predicate.
      out, _ = l7_model.park(
        None, l7_model.Segment(flags=0, parsed=l7_model.UNREACHABLE),
        _L7_NOW, l7env.heartbeat(), park.fail_open)
      l7env.bump(out.stat)
      return EvalResult(action=XdpAction.DROP, counter_changes=counters,
                        log_events=log_events, decided_by="l7")
    if held and idx == park.position:
      ends, k = _l7_park_step(program, packet, ctx, l7env)
      # A flow to the box itself is not held: every L7 rule after the
      # park is false for it, as for a flow the block does not hold.
      held = ends is not _L7_TO_BOX
    if held and idx == park.position:
      if ends is not None:
        return EvalResult(action=ends, counter_changes=counters,
                          log_events=log_events, decided_by="l7")
      n = len(program.rules) - park.position
      k = _l7_label_entry(program, k)
      if k == _L7_MOVED and park.fail_open and l7_model.stale(
          _L7_NOW, l7env.heartbeat()):
        # f-l7 gone, in a zone that bypasses: the bypass's way.
        k = park.bypass
      if k == _L7_MOVED:
        # Decided by an entry this block does not have at that index:
        # dropped until f-l7 writes the entry again.
        l7env.bump("rule_moved")
        return EvalResult(action=XdpAction.DROP, counter_changes=counters,
                          log_events=log_events, decided_by="l7")
      if k is not None:
        forced = park.position + k if k < n else "default"
      else:
        pending = True
    if rule.action == ast.Action.PROXY:
      # `proxy to` matches no packet the rules walk: a flow it can take
      # is terminated at the park, and every other is one the rule's
      # packet part does not hold.
      continue
    if forced is not None:
      if forced == "default":
        break
      if idx != forced:
        continue
      matched = True
    elif (dispatching and idx >= park.position
          and _l7_reads(rule.condition)):
      # An L7 rule matches only a flow its block holds; for an
      # undecided one, a forwarding rule by its packet part alone.
      if not held or not pending or rule.action not in (
          ast.Action.ALLOW, ast.Action.REDIRECT):
        continue
      matched = all(_eval(c, packet, ctx, counters)
                    for c in _l7_conjuncts(rule.condition)
                    if not _l7_reads(c) and not _l7_only(c))
    else:
      matched = rule.condition is None or _eval(
        rule.condition, packet, ctx, counters)
    if ctx.trace is not None:
      ctx.trace.append({"kind": "rule", "rule": idx, "matched": matched})
    if not matched:
      continue
    if rule.modifier is not None and forced is None:
      if not _rate_limit_allows(
        rule.modifier, idx, packet, state, counters
      ):
        continue
    if rule.action in _TERMINAL_ACTION_TO_XDP:
      admits = rule.action == ast.Action.ALLOW or (
        rule.action == ast.Action.REDIRECT and program.hook.is_tc)
      opened = False
      if uses_ct and admits and ct_state == ast.CtState.NEW:
        opened = ct.create(packet, track6, hook)
      if admits:
        admitted()
      dropped = rule.action in (ast.Action.DROP, ast.Action.REJECT)
      return EvalResult(
        action=_TERMINAL_ACTION_TO_XDP[rule.action],
        counter_changes=counters,
        log_events=log_events,
        redirect_zone=(
          rule.redirect_zone
          if rule.action == ast.Action.REDIRECT else None
        ),
        output_packet=ctx.work if ctx.nat_fired else None,
        drop_rule=idx if dropped else None,
        drop_packet=_frame_at_drop(frame, ctx) if dropped else None,
        flow_rule=idx if opened else None,
        flow_packet=frame if opened else None,
        rule=idx,
        decided_by="rule",
      )
    if took and rule.action in ast.NAT_ACTIONS:
      # A terminated segment is not rewritten; the source is noted.
      masq = ctx.nat.masq_ip if ctx.nat is not None else None
      src = (rule.nat_addr if rule.action == ast.Action.SNAT
             else masq if rule.action == ast.Action.MASQUERADE else None)
      noted = (src or 0) & 0xFFFFFFFF
      continue
    if rule.action in ast.NAT_ACTIONS and _nat_can_parse(packet):
      # Non-terminal rewrite: translate the working packet and fall
      # through to the next rule (the terminal emits the rewrite) —
      # unless no reply mapping could be claimed, which is terminal.
      _before_src = (ctx.work.get("src_ip"), ctx.work.get("dst_ip"))
      if not _apply_nat(rule.action, rule.nat_addr, rule.nat_port,
                        ctx.work, ctx.nat, _new_syn(ctx)):
        return EvalResult(
          action=XdpAction.DROP,
          counter_changes=counters,
          log_events=log_events,
          output_packet=None,
        )
      ctx.nat_fired = True
      _track_source_nat(rule.action, ctx, _before_src)
    if rule.action == ast.Action.REMEMBER:
      _remember(rule, packet, ctx)
    if rule.action == ast.Action.OBSERVE:
      _observe_dns(rule, packet, ctx)
    if rule.action == ast.Action.COUNT and rule.counter_name:
      counters[rule.counter_name] = (
        counters.get(rule.counter_name, 0) + 1
      )
    if rule.action == ast.Action.LOG:
      sample = getattr(rule, "log_sample", None)
      if sample is not None and sample > 1:
        pass
      else:
        log_events.append(_build_log_event(idx, packet, zone_name))
  opened = False
  if program.default is not None:
    action = _TERMINAL_ACTION_TO_XDP[program.default.action]
    # An explicit `default allow` of a NEW packet creates state, the
    # same as an explicit allow rule. The implicit fall-through PASS
    # (no `default` clause) does not.
    if (uses_ct and program.default.action == ast.Action.ALLOW
        and ct_state == ast.CtState.NEW):
      opened = ct.create(packet, track6, hook)
    if program.default.action == ast.Action.ALLOW:
      admitted()
  else:
    action = XdpAction.PASS
  dropped = (program.default is not None
             and program.default.action in (ast.Action.DROP,
                                            ast.Action.REJECT))
  return EvalResult(
    action=action,
    counter_changes=counters,
    log_events=log_events,
    output_packet=ctx.work if ctx.nat_fired else None,
    drop_rule=drop_abi.RULE_DEFAULT if dropped else None,
    drop_packet=_frame_at_drop(frame, ctx) if dropped else None,
    flow_rule=flow_abi.RULE_DEFAULT if opened else None,
    flow_packet=frame if opened else None,
    rule=drop_abi.RULE_DEFAULT if program.default is not None else None,
    decided_by="default" if program.default is not None else "fallthrough",
  )


def _frame_at_drop(frame: dict[str, Any], ctx: "_Ctx") -> dict[str, Any]:
  """The frame a drop event's helper reads: as it arrived, or, where a
  NAT step of an XDP block rewrote it on the way to the drop (a reply
  translated back before the rules, a `dnat` rule above the drop), as
  that step left it."""
  if not ctx.nat_fired:
    return frame
  return {**frame, **ctx.work}


def _exec_tier2(
  func: ast.FunctionDef,
  packet: dict[str, Any],
  ctx: "_Ctx",
  state: dict[int, dict[Any, int]],
) -> XdpAction | None:
  """Execute a Tier 2 function body against `packet`.

  Returns the XdpAction reached by a terminal statement, or None
  when the body falls through (caller defaults to PASS per spec).
  """
  locals_: dict[str, Any] = {}
  return _exec_stmts(func.body, packet, ctx, state, locals_)


def _exec_stmts(
  stmts: list[ast.Stmt],
  packet: dict[str, Any],
  ctx: "_Ctx",
  state: dict[int, dict[Any, int]],
  locals_: dict[str, Any],
) -> XdpAction | None:
  """Run a Tier 2 statement block, returning the terminal action if hit."""
  for stmt in stmts:
    if isinstance(stmt, ast.ActionStmt):
      if stmt.action == ast.Action.ALLOW:
        return XdpAction.PASS
      if stmt.action == ast.Action.DROP:
        return XdpAction.DROP
      if stmt.action == ast.Action.REJECT:
        return XdpAction.TX
      if stmt.action == ast.Action.REDIRECT:
        ctx.redirect_zone = stmt.redirect_zone
        return XdpAction.REDIRECT
      if stmt.action in ast.NAT_ACTIONS:
        # Non-terminal rewrite: translate and fall through. Gated on
        # the same `fwl_find_ipv4` conditions the Tier 1 path uses.
        if _nat_can_parse(packet):
          _before_src = (ctx.work.get("src_ip"),
                         ctx.work.get("dst_ip"))
          if not _apply_nat(stmt.action, stmt.nat_addr, stmt.nat_port,
                            ctx.work, ctx.nat, _new_syn(ctx)):
            return XdpAction.DROP
          ctx.nat_fired = True
          _track_source_nat(stmt.action, ctx, _before_src)
        continue
      # LOG and COUNT are non-terminal: side effect omitted in test.
      continue
    if isinstance(stmt, ast.AssignStmt):
      locals_[stmt.name] = _eval_scalar(stmt.rhs, packet, ctx, locals_)
      continue
    if isinstance(stmt, ast.CallStmt):
      # v0.4 § 6.5: execute the helper inline with a FRESH local scope
      # (function-call semantics). A terminal action in the helper is
      # the packet's verdict and propagates; non-terminal side effects
      # (NAT rewrite, redirect_zone) already applied to `ctx`. The
      # analyzer guarantees the target resolves and is non-recursive.
      helper = ctx.helpers[stmt.name]
      result = _exec_stmts(helper.body, packet, ctx, state, {})
      if result is not None:
        return result
      continue
    if isinstance(stmt, ast.IfStmt):
      cond_value = _eval_scalar(stmt.cond, packet, ctx, locals_)
      if cond_value:
        result = _exec_stmts(stmt.body, packet, ctx, state, locals_)
        if result is not None:
          return result
        continue
      branch_taken = False
      for elif_cond, elif_body in stmt.elif_branches:
        if _eval_scalar(elif_cond, packet, ctx, locals_):
          result = _exec_stmts(elif_body, packet, ctx, state, locals_)
          if result is not None:
            return result
          branch_taken = True
          break
      if not branch_taken and stmt.else_body is not None:
        result = _exec_stmts(stmt.else_body, packet, ctx, state, locals_)
        if result is not None:
          return result
      continue
    raise AssertionError(f"unexpected stmt {type(stmt).__name__}")
  return None


def _eval_scalar(
  expr,
  packet: dict[str, Any],
  ctx: "_Ctx",
  locals_: dict[str, Any],
) -> Any:
  """Evaluate a Tier 2 scalar_expr or condition against the packet."""
  if isinstance(expr, ast.IntLiteral):
    return expr.value
  if isinstance(expr, ast.IPv4Literal):
    return expr.value
  if isinstance(expr, ast.Ipv6Literal):
    return expr.value
  if isinstance(expr, ast.ProtoLiteral):
    return expr.proto
  if isinstance(expr, ast.LocalRead):
    return locals_.get(expr.name)
  if isinstance(expr, ast.FieldRef):
    return _read_field(expr.name, packet)
  if isinstance(expr, ast.BoolField):
    if expr.field.name == ast.FIELD_TO_BOX:
      return _to_box(packet)
    val = _read_field(expr.field.name, packet)
    return bool(val) if val is not None else False
  if isinstance(expr, ast.Comparison):
    return _eval_tier2_comparison(expr, packet, ctx, locals_)
  if isinstance(expr, ast.PairIn):
    return _eval_pair_in(expr, packet, ctx)
  if isinstance(expr, ast.ConntrackStateCompare):
    return _eval_ct_state_compare(expr, ctx.ct_state)
  if isinstance(expr, ast.ZoneCompare):
    return _eval_zone_compare(expr, ctx.zone_name)
  if isinstance(expr, ast.NotOp):
    return not _eval_scalar(expr.inner, packet, ctx, locals_)
  if isinstance(expr, ast.AndOp):
    for c in expr.operands:
      if not _eval_scalar(c, packet, ctx, locals_):
        return False
    return True
  if isinstance(expr, ast.OrOp):
    for c in expr.operands:
      if _eval_scalar(c, packet, ctx, locals_):
        return True
    return False
  if isinstance(expr, ast.RateLimitCall):
    # Tier 2 buckets share the `state.rate_limit` mapping with Tier 1's
    # but are keyed by ("t2", call_index) so the two numbering schemes
    # cannot collide in a program that somehow held both.
    return _rate_limit_bucket_hit(
      threshold=expr.threshold,
      per_field=expr.per_field,
      state_key=rl_call_state_key(expr.call_index),
      packet=packet,
      state=ctx.rate_limit_state,
      counters=ctx.rate_limit_counters,
      precision=expr.precision,
    )
  raise AssertionError(f"unexpected scalar expr {type(expr).__name__}")


_FIELD_TO_PACKET_KEY = {
  ast.FIELD_PROTO: "proto",
  ast.FIELD_TTL: "ttl",
  ast.FIELD_SRC_IP: "src_ip",
  ast.FIELD_DST_IP: "dst_ip",
  ast.FIELD_SRC_IP6: "src_ip6",
  ast.FIELD_DST_IP6: "dst_ip6",
  ast.FIELD_SRC_PORT: "src_port",
  ast.FIELD_DST_PORT: "dst_port",
  ast.FIELD_TCP_SYN: "syn",
  ast.FIELD_TCP_ACK: "ack",
  ast.FIELD_TCP_FIN: "fin",
  ast.FIELD_TCP_RST: "rst",
  ast.FIELD_TCP_PSH: "psh",
  ast.FIELD_TCP_URG: "urg",
  ast.FIELD_TCP_ECE: "ece",
  ast.FIELD_TCP_CWR: "cwr",
  ast.FIELD_ICMP_TYPE: "icmp_type",
  ast.FIELD_ICMP_CODE: "icmp_code",
  ast.FIELD_ICMP6_TYPE: "icmp6_type",
  ast.FIELD_ICMP6_CODE: "icmp6_code",
  ast.FIELD_VLAN_ID: "vlan_id",
  ast.FIELD_VLAN_PRIORITY: "vlan_priority",
}


def _read_field(field_name: str, packet: dict[str, Any]) -> Any:
  """Read a packet field for a Tier 2 statement-position read.

  Normalises the wire value to Tier-2-friendly types: `proto` →
  `ast.Proto` enum, IPv4 → integer, IPv6 → integer, ports/booleans
  pass through as-is.
  """
  key = _FIELD_TO_PACKET_KEY[field_name]
  raw = packet.get(key)
  if raw is None:
    return None
  if field_name == ast.FIELD_PROTO:
    return _PROTO_FROM_STRING.get(raw)
  if field_name in ast.IP_FIELDS:
    return _ipv4_to_int(raw)
  if field_name in ast.IP6_FIELDS:
    return _ipv6_to_int(raw)
  return raw


_PROTO_FROM_STRING = {
  "tcp": ast.Proto.TCP,
  "udp": ast.Proto.UDP,
  "icmp": ast.Proto.ICMP,
  "icmp6": ast.Proto.ICMP6,
}


def _eval_tier2_comparison(
  cmp: ast.Comparison,
  packet: dict[str, Any],
  ctx: "_Ctx",
  locals_: dict[str, Any],
) -> bool:
  """Evaluate a Tier 2 comparison whose lvalue may be a local."""
  if cmp.lookup is not None:
    return _eval_ident_compare(cmp, packet, ctx)
  if isinstance(cmp.field, ast.LocalRead):
    lhs = locals_.get(cmp.field.name)
  else:
    lhs = _read_field(cmp.field.name, packet)
  if cmp.op == "in":
    if lhs is None:
      return False
    return _ip_or_port_or_proto_in(cmp, lhs, ctx)
  if isinstance(cmp.operand, ast.LocalRead):
    rhs = locals_.get(cmp.operand.name)
  elif isinstance(cmp.operand, ast.FieldRef):
    rhs = _read_field(cmp.operand.name, packet)
  elif isinstance(cmp.operand, ast.IntLiteral):
    rhs = cmp.operand.value
  elif isinstance(cmp.operand, ast.IPv4Literal):
    rhs = cmp.operand.value
  elif isinstance(cmp.operand, ast.Ipv6Literal):
    rhs = cmp.operand.value
  elif isinstance(cmp.operand, ast.ProtoLiteral):
    rhs = cmp.operand.proto
  else:
    rhs = None
  if lhs is None or rhs is None:
    return False
  if cmp.op == "==":
    return lhs == rhs
  if cmp.op == "!=":
    return lhs != rhs
  if cmp.op == "<":
    return lhs < rhs
  if cmp.op == ">":
    return lhs > rhs
  if cmp.op == "<=":
    return lhs <= rhs
  if cmp.op == ">=":
    return lhs >= rhs
  return False


def _ip_or_port_or_proto_in(cmp: ast.Comparison, lhs, ctx: "_Ctx") -> bool:
  """Tier 2 'in' membership dispatch."""
  field = cmp.field
  field_name = field.name if isinstance(field, ast.FieldRef) else None
  operand = cmp.operand
  # A table's family comes from its declaration, so it settles the key
  # width on its own — including when the LHS is a Tier 2 local, where
  # there is no field name to dispatch on. Checked first for that
  # reason: routed through the branches below, a `local in table`
  # matched none of them and fell out as False, so the interpreter
  # said allow where the compiled program dropped. The corpus caught
  # it; a positive-only reading of either oracle would not have.
  if isinstance(operand, ast.TableRef):
    if operand.family == "ipv4":
      return _ip_in_set(lhs, operand, ctx)
    if operand.family == "port":
      return _table_match(int(lhs), operand, ctx)
    return _ip6_in_set(lhs, operand, ctx)
  if field_name in ast.IP_FIELDS or (
    isinstance(field, ast.LocalRead) and isinstance(operand, ast.GeoIp)
    and operand.family == "ipv4"
  ) or (
    field_name is None
    and isinstance(operand, (ast.CidrLiteral, ast.CidrListLiteral))
  ):
    return _ip_in_set(lhs, operand, ctx)
  if field_name in ast.IP6_FIELDS or (
    isinstance(operand, (ast.Ipv6CidrLiteral, ast.Ipv6CidrListLiteral))
  ) or (
    isinstance(operand, ast.GeoIp) and operand.family == "ipv6"
  ):
    return _ip6_in_set(lhs, operand, ctx)
  if isinstance(operand, ast.RangeLiteral):
    return operand.lo <= lhs <= operand.hi
  if isinstance(operand, ast.ListLiteral):
    for item in operand.items:
      if isinstance(item, ast.IntLiteral) and item.value == lhs:
        return True
      if isinstance(item, ast.IPv4Literal) and item.value == lhs:
        return True
      if isinstance(item, ast.Ipv6Literal) and item.value == lhs:
        return True
      if isinstance(item, ast.ProtoLiteral) and item.proto == lhs:
        return True
    return False
  if isinstance(operand, ast.GeoIp):
    if operand.family == "ipv4":
      return _ip_in_set(lhs, operand, ctx)
    return _ip6_in_set(lhs, operand, ctx)
  return False


# v0.1-style fields the v6-builder packet exposes but a v0.1-shaped
# program must NOT see. Per PKT_V02_SPEC.md "Interpreter access to
# v6-builder decoded fields is gated by FWL_V02's v6-surface
# activation rule": these reads on a v6 frame from a non-activating
# program have to fall through, identical to the BPF runtime.
_V01_FIELDS_GATED_ON_V6 = (
  "proto", "src_port", "dst_port", "syn", "ack", "src_ip", "dst_ip",
  # No rule of such a program names it, but `pkt.to_box` reads the
  # destination of whichever family the block parses, and this block
  # parses no IPv6.
  "dst_ip6",
)


def _gate_v6_packet_for_v01_program(
  program: ast.Program, packet: dict[str, Any]
) -> dict[str, Any]:
  """Apply the PKT_V02 v6-builder activation gate to a packet dict.

  No-op when the packet is not a v6 builder (`ether_type != 0x86DD`)
  or when the program touches a v6 surface. Otherwise returns a copy
  of `packet` with the v0.1-style fields removed so subsequent reads
  fall through.
  """
  if packet.get("ether_type") != 0x86DD:
    return packet
  if _program_touches_v6_surface(program):
    return packet
  gated = dict(packet)
  for key in _V01_FIELDS_GATED_ON_V6:
    gated.pop(key, None)
  return gated


def _program_touches_v6_surface(program: ast.Program) -> bool:
  """See `_program_touches_v6_surface_rules`; a block with a Layer 7
  park parses IPv6 whatever its rules name, as the emitter's does."""
  if getattr(program, "l7_park", None) is not None:
    return True
  return _program_touches_v6_surface_rules(program)


def _program_touches_v6_surface_rules(program: ast.Program) -> bool:
  """True when the program activates the v6 parse path.

  Mirrors emitter._is_v6_active. Kept as an interpreter-private
  helper rather than imported across module boundaries because the
  oracle independence rule (F_DEVELOPMENT_METHODOLOGY.md:307-311)
  forbids the interpreter from sharing emission code.

  Walks both Tier 1 rules and Tier 2 function bodies — a Tier 2
  program activates v6 via `if pkt.src_ip6 in ::/0:` (or any other
  v6 surface inside the function), not via Tier 1 rules (the two
  shapes are mutually exclusive in v0.2).
  """
  for rule in program.rules:
    if _condition_touches_v6(rule.condition):
      return True
  if program.function is not None:
    if _stmts_touch_v6(program.function.body):
      return True
  return False


def _stmts_touch_v6(stmts) -> bool:
  """Walk Tier 2 stmts looking for any v6 surface activation."""
  for s in stmts:
    if isinstance(s, ast.IfStmt):
      if _condition_touches_v6(s.cond):
        return True
      if _stmts_touch_v6(s.body):
        return True
      for cond, body in s.elif_branches:
        if _condition_touches_v6(cond):
          return True
        if _stmts_touch_v6(body):
          return True
      if s.else_body is not None and _stmts_touch_v6(s.else_body):
        return True
    elif isinstance(s, ast.AssignStmt):
      if _condition_touches_v6(s.rhs):
        return True
  return False


def _referenced_field_names(program: ast.Program) -> set[str]:
  """Every `pkt.<field>` name the program reads, Tier 1 and Tier 2.

  Mirrors the PURPOSE of emitter._referenced_fields without importing
  it (oracle independence, as `_program_uses_conntrack` does): the
  emitted parse prelude — and with it the non-IP early-out — is
  omitted entirely for a program that reads no packet field, so a
  policy like `@xdp(eth0)\\ndefault drop` really does drop an ARP
  frame while one that reads a single field does not.

  A generic structural walk rather than a per-node-type match: the
  set of AST node types that can carry a FieldRef grows with the
  language, and a walk that misses one would silently under-report,
  which reads exactly like "no fields" — the shape this harness
  exists to prevent.
  """
  names: set[str] = set()
  seen: set[int] = set()

  def visit(node) -> None:
    if node is None or isinstance(node, (str, bytes, int, float, bool)):
      return
    if isinstance(node, (list, tuple, set, frozenset)):
      for item in node:
        visit(item)
      return
    if isinstance(node, dict):
      for item in node.values():
        visit(item)
      return
    if id(node) in seen:
      return
    seen.add(id(node))
    if isinstance(node, ast.FieldRef):
      names.add(node.name)
      return
    attrs = getattr(node, "__dict__", None)
    if attrs:
      for value in attrs.values():
        visit(value)

  for rule in program.rules:
    visit(rule.condition)
    if rule.modifier is not None:
      names.add(rule.modifier.per_field)
    if rule.action == ast.Action.LOG:
      # The log_event struct carries the whole L4 tuple, so a `log`
      # rule forces the full prelude even with no field in its
      # condition.
      names.add(ast.FIELD_SRC_IP)
  if program.function is not None:
    visit(program.function.body)
  if _program_uses_conntrack(program):
    names.add(ast.FIELD_PROTO)
  return names


# Decoded-dict keys that exist only once the L3 header has parsed.
# `pkt._strip_truncated_fields` removes the whole group on the same
# boundary the emitter sets v4_ok / v6_ok on.
_L3_PRESENCE_KEYS = (
  "proto", "src_ip", "dst_ip", "src_ip6", "dst_ip6",
)

# The two families the emitted prelude lets past its EtherType test.
_ETH_P_IP = 0x0800
_ETH_P_IPV6 = 0x86DD


def _resolved_ether_type(packet: dict[str, Any]) -> int:
  """What `fwl_l3p` holds after the prelude parses at most one tag.

  Only the `eth()` builder — and the QinQ path — can produce anything
  other than the two IP families, so an absent key means an IPv4 frame
  from one of the ordinary builders. Defaulting rather than raising
  keeps hand-built packet dicts (unit tests, generators) working.
  """
  return int(packet.get("ether_type", _ETH_P_IP))


def _program_reads_vlan(program: ast.Program) -> bool:
  """True iff any rule reads a VLAN field (the emitter's needs_vlan)."""
  names = _referenced_field_names(program)
  return bool(names & {ast.FIELD_VLAN_ID, ast.FIELD_VLAN_PRIORITY})


def _non_ip_early_out(
  program: ast.Program, packet: dict[str, Any]
) -> bool:
  """True when the emitted program returns XDP_PASS before any rule.

  The prelude's last line is
  `if (!v4_ok && !v6_ok [&& !vlan_ok]) return XDP_PASS;` — a frame
  whose L3 header never parsed leaves the program immediately,
  *ignoring the policy's default action*. Introduced in v0.2 so an
  explicit `default drop` would not silently drop ARP and kill the
  management plane (emitter.py:1005-1019, SOAK_INCIDENTS #3).

  The interpreter did not model it, so every `default drop` policy
  disagreed with the compiled program on any unparseable frame.
  Measured root on deb-02 before the fix: a 20-byte frame into
  `allow if pkt.proto == tcp / default drop` gave interpreter DROP,
  BPF PASS. No corpus case paired an unparseable frame with a `drop`
  default, which is why 1127 cases never noticed.

  `v4_ok || v6_ok` reads on the decoded dict as "any L3 field is
  present": the builders set `proto` together with the addresses, and
  `pkt._strip_truncated_fields` drops all of them on exactly the
  boundary the emitter gates v4_ok/v6_ok on. Testing the whole group
  rather than `proto` alone also keeps hand-built packet dicts (unit
  tests, generators) out of the early-out path.

  **`is_v6_frame` is part of the gate and has to be mirrored.** The
  emitted test is `!v4_ok && !v6_ok [&& !vlan_ok] && !is_v6_frame`,
  and the last conjunct is what `f` 473e815 added to close
  `finding/2026-06-28-arp-early-out-overrides-default-drop-v6`: an
  IPv6 frame must reach the default action even when its L3 header
  did not parse. This mirror omitted it, and the omission was
  invisible for the same reason the finding was — no corpus case
  paired a v6 frame whose L3 keys are absent with a `default drop`.

  Two frames make the keys absent: one truncated below 54 bytes, and
  an `eth(ethertype=0x86dd)` frame with no payload. Both gave
  interpreter PASS and BPF DROP, measured as root on deb-02, and both
  were found by a hunt reading this function the day the `eth()`
  builder made the second one buildable.

  The docstring here used to say the opposite — "do not extend this
  to the v0.1-shaped-program / IPv6-frame route" — on the reasoning
  that the finding was OPEN and this mirror was its only standing
  report. That reasoning expired when the product fixed it: the
  KNOWN_RED entry is gone, `v01_shaped_vs_v6_packet.pkt` asserts
  `bpf_action: drop` absolutely, and an untruncated v6 frame still
  carries `src_ip6` so the group test below returns first. **A
  standing instruction whose premise has changed is worth more
  attention than one that was always wrong.**

  Modelling the emitter faithfully is this function's job; whether the
  early-out is the right SECURITY semantic is a product question, and
  it is recorded as one.
  """
  if not _referenced_field_names(program):
    # A program that reads no field still gets a prelude — a
    # different, shorter one — and it still early-outs. This line used
    # to say "no prelude is emitted at all", which was simply wrong:
    # `emitter._emit_parse_prelude`'s no-fields branch emits the
    # EtherType test and nothing else, deliberately, so that an
    # unconditional `redirect` does not re-emit the switch's own BPDUs
    # out another port. (Found on an EX2300 by the storm_shield
    # hardware test; real fabric answers by blocking the port.)
    #
    # The consequence of the old answer: `@xdp(eth0) / default drop`
    # against an ARP frame gave interpreter DROP and BPF PASS. No
    # corpus case had ever sent a non-IP frame to a no-fields program
    # — the arm is untaken across all 90 of them — so 1434 cases never
    # noticed.
    #
    # The no-fields prelude tests the resolved EtherType and NOTHING
    # else: it does not bounds-check L3, so a 20-byte IPv4 frame does
    # NOT early out here even though it would in the full prelude.
    return _resolved_ether_type(packet) not in (
      _ETH_P_IP, _ETH_P_IPV6
    )
  if any(key in packet for key in _L3_PRESENCE_KEYS):
    return False  # v4_ok or v6_ok
  if _resolved_ether_type(packet) == _ETH_P_IPV6:
    # is_v6_frame. Set from the EtherType alone, BEFORE the 40-byte
    # bounds check, so a v6 frame whose header did not fit still
    # reaches the default action instead of being passed as non-IP.
    return False
  if _program_reads_vlan(program) and (
    "vlan_id" in packet or "vlan_priority" in packet
  ):
    return False  # vlan_ok keeps a tagged non-IP frame in the rules
  return True


def _condition_touches_v6(node) -> bool:
  if node is None:
    return False
  if isinstance(node, ast.Comparison):
    if (isinstance(node.field, ast.FieldRef)
        and node.field.name in ast.IP6_FIELDS):
      return True
    if (isinstance(node.operand, ast.FieldRef)
        and node.operand.name in ast.IP6_FIELDS):
      return True
    op = node.operand
    if isinstance(op, (ast.Ipv6Literal, ast.Ipv6CidrLiteral,
                       ast.Ipv6CidrListLiteral)):
      return True
    if isinstance(op, ast.ProtoLiteral) and op.proto == ast.Proto.ICMP6:
      return True
    if isinstance(op, ast.ListLiteral):
      for item in op.items:
        if isinstance(item, ast.Ipv6Literal):
          return True
    return False
  if isinstance(node, ast.FieldRef):
    return node.name in ast.IP6_FIELDS
  if isinstance(node, ast.Ipv6Literal):
    return True
  if isinstance(node, ast.PairIn):
    return any(_condition_touches_v6(r) for r in node.reads)
  if isinstance(node, ast.NotOp):
    return _condition_touches_v6(node.inner)
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    return any(_condition_touches_v6(c) for c in node.operands)
  return False


def _build_log_event(
  rule_idx: int, packet: dict[str, Any], zone: str
) -> LogEvent:
  """Construct a LogEvent from the current packet fields."""
  return LogEvent(
    zone=zone,
    rule_index=rule_idx,
    proto=packet.get("proto", ""),
    src_ip=packet.get("src_ip", "0.0.0.0"),
    dst_ip=packet.get("dst_ip", "0.0.0.0"),
    src_port=int(packet.get("src_port", 0)),
    dst_port=int(packet.get("dst_port", 0)),
    syn=bool(packet.get("syn", False)),
    ack=bool(packet.get("ack", False)),
  )


# The emitter declares every rate-limit bucket map as
# `BPF_MAP_TYPE_PERCPU_HASH` with `max_entries = 4096`
# (emitter._emit_rl_maps). A preallocated hash map refuses an insert of
# a NEW key once it is full: `bpf_map_update_elem` returns -E2BIG and
# the emitted program ticks the reserved `__rate_limit_overflow`
# counter. Modelled here because that is the ONLY divergence a
# key-space-exhaustion case can observe, and an oracle that cannot
# model the write cannot notice a defect in it.
RATE_LIMIT_MAP_MAX_ENTRIES = 4096
RATE_LIMIT_OVERFLOW_COUNTER = "__rate_limit_overflow"


def rl_call_state_key(call_index: int):
  """Which entry of the bucket state a Tier 2 rate_limit() addresses.

  Tagged rather than bare: Tier 1 keys are rule indices and Tier 2 keys
  are call indices, and although a program is a rule list xor a Tier 2
  body — so they cannot co-occur today — an untagged integer would make
  a future overlap silently route one tier's seeded state into the
  other's bucket. The `.pkt` loader accepts the bare integer and this
  is where it is disambiguated.
  """
  return ("t2", call_index)


def rl_state_key(mod: ast.RateLimit, rule_idx: int):
  """Which entry of the bucket state a rate_limit rule addresses.

  This is the interpreter's model of v0.4 § 6.7 scope, and it has to
  mirror the emitter's map naming exactly or the two oracles disagree
  on a program that compiles fine — the failure mode that reads as a
  compiler bug and is not one.

  ZONE scope (the default) addresses the rule's own index, so the
  bucket is private to the program holding the rule; two zones never
  meet even when their rate-limit rules sit at the same index, because
  each zone is evaluated against its own state.

  GLOBAL scope addresses the bundle-wide slot the analyzer assigned
  from the rule's structure. Every zone program holding that rule
  resolves to the same entry, so a budget spent on one zone is spent
  for all of them — the exact counterpart of the one pinned map the
  emitter gives them.
  """
  if mod.scope is ast.RlScope.GLOBAL:
    return ("global", mod.global_slot)
  return rule_idx


def resolve_bucket_state(
  program, state: dict[Any, dict[Any, int]] | None
) -> dict[Any, dict[Any, int]]:
  """Re-key a rule-index-keyed bucket seed onto the entries rules read.

  A `.pkt` seeds `state.rate_limit` by rule index, which is the only
  handle its author has. A GLOBAL-scoped rule reads its bundle slot
  instead, so the seed is moved there — otherwise the interpreter would
  quietly ignore a seed the BPF oracle honours (the runner writes it
  into the map the rule actually uses), and the two oracles would
  disagree on a program that compiles fine.

  Seeds already given under a slot key are passed through untouched, so
  a caller can seed one shared bucket for a whole bundle. When two
  rules share a slot and both are seeded, the larger count wins — an
  ill-formed seed either way, and taking the max keeps it conservative
  for a `drop` gate.

  The caller's own dict is re-keyed IN PLACE and handed back, never
  copied. `_rate_limit_allows` records each packet in its bucket, and
  a sequence hands one dict to every step so the counts accumulate
  across packets the way the loaded program's map does. A copy here —
  or the `state or {}` this replaced, which substituted a fresh dict
  for any empty one because {} is falsy — drops every update made
  under a key the seed did not already carry, and the interpreter
  silently stops modelling the write.
  """
  if state is None:
    return {}
  for idx, rule in enumerate(program.rules):
    if rule.modifier is None or idx not in state:
      continue
    key = rl_state_key(rule.modifier, idx)
    if key == idx:
      continue
    target = state.setdefault(key, {})
    for bucket_key, count in state[idx].items():
      if count > target.get(bucket_key, 0):
        target[bucket_key] = count
  return state


def _rate_limit_allows(
  mod: ast.RateLimit,
  rule_idx: int,
  packet: dict[str, Any],
  state: dict[Any, dict[Any, int]],
  counters: dict[str, int] | None = None,
) -> bool:
  """True iff the rate_limit gate lets the rule fire, and count this packet.

  Not a pure predicate: this also records the packet in its bucket,
  mirroring the emitted program, which updates the map on every packet
  whose rule condition matched. The name is kept for its call sites.

  The bucket key is the runtime value of mod.per_field. Buckets in
  `state` carry the count "so far" within the current 1-second window;
  the rule fires when count >= threshold (i.e., the rate has been
  exceeded — `drop ... limited by rate_limit(N)` drops once traffic
  passes N/sec).

  Which entry of `state` holds those buckets depends on the rule's
  zone scope — see `rl_state_key`.

  Lookups try the raw key first (matching the .pkt spec, which says
  IP buckets are dotted-quad strings and port buckets are integers).
  If that misses, IP keys are renormalized to integer form so the
  interpreter and the BPF runner cannot silently disagree on which
  bucket "1.2.3.4" and 16909060 refer to — surfaced by the
  explore-mode bug hunter (Finding 2).
  """
  return _rate_limit_bucket_hit(
    threshold=mod.threshold,
    per_field=mod.per_field,
    state_key=rl_state_key(mod, rule_idx),
    packet=packet,
    state=state,
    counters=counters,
    precision=mod.precision,
  )


def _rate_limit_bucket_hit(
  *,
  threshold: int,
  per_field: str,
  state_key,
  packet: dict[str, Any],
  state: dict[Any, dict[Any, int]],
  counters: dict[str, int] | None = None,
  precision: ast.RlPrecision = ast.RlPrecision.EXACT,
) -> bool:
  """The bucket rule itself, shared by both tiers.

  `precision` decides what "the bucket" is. EXACT (the default): one
  count per key, whichever CPU the packet is handled on -- the single
  counter below. PER_CPU: one count per key on each CPU
  (`_per_cpu_bucket_hit`), the CPU being the evaluation's (`_CPU`).

  One implementation on purpose. Tier 1's `limited by` modifier and
  Tier 2's `rate_limit(...)` condition are the same mechanism with
  different spellings, and two implementations is exactly how they
  came to disagree: Tier 2 answered a constant false in the emitter
  AND here, so every differential test agreed with itself and passed.
  """
  bucket_key = packet.get(per_field)
  if bucket_key is None:
    # The per= field isn't available on this packet (e.g. src_port
    # for an ICMP packet). Treat as bucket count = 0.
    bucket_key = 0
  # `setdefault`, not `get`: the count written below has to land in the
  # caller's state, not in a throwaway that the next packet of the
  # sequence never sees.
  buckets = state.setdefault(state_key, {})

  # Resolve which key this packet's bucket is stored under. IP buckets
  # may be seeded as dotted-quad (the .pkt spec's form) or as the
  # integer the BPF map uses; both must reach the same bucket or the
  # oracles silently disagree about what "1.2.3.4" means (Finding 2).
  key = bucket_key
  if key not in buckets and (
    per_field in ("src_ip", "dst_ip") and isinstance(key, str)
  ):
    int_key = _ipv4_str_to_int(key)
    if int_key in buckets:
      key = int_key

  # Decide on the count BEFORE this packet, then record this packet.
  # The emitted program does exactly this: it reads the stored count,
  # writes back count+1 unconditionally, and compares the PRE-increment
  # value against the threshold.
  #
  # The interpreter used to only read. That made it structurally
  # incapable of noticing a rate_limit defect across packets: two
  # identical packets both saw the seeded count, so the gate decided
  # the same way twice while the real program's bucket climbed. Proven
  # as root on deb-02 with a two-packet rate_limit(1) sequence — bpf
  # dropped the second packet, the interpreter passed it.
  #
  # No window expiry is modelled. The emitter forgets a bucket older
  # than one second, but BPF_PROG_TEST_RUN replays a sequence's packets
  # back to back in microseconds, so every step is inside one window.
  if precision is ast.RlPrecision.PER_CPU:
    return _per_cpu_bucket_hit(threshold, state_key, key, buckets, state,
                               counters, _CPU.get())
  current = buckets.get(key, 0)
  # A full bucket map cannot take a new key. The emitted program reads
  # `cur = 0` (the lookup missed), tries the insert, gets -E2BIG, ticks
  # __rate_limit_overflow and carries on with cur = 0 — so the gate for
  # that key can never fire again. Rate limiting silently stops working
  # for every key past capacity; that is the behaviour under test, not
  # an approximation of it.
  if key not in buckets and len(buckets) >= RATE_LIMIT_MAP_MAX_ENTRIES:
    if counters is not None:
      counters[RATE_LIMIT_OVERFLOW_COUNTER] = (
        counters.get(RATE_LIMIT_OVERFLOW_COUNTER, 0) + 1
      )
    return current >= threshold
  buckets[key] = current + 1
  return current >= threshold


def _per_cpu_bucket_hit(threshold, state_key, key, buckets, state,
                        counters, cpu: int) -> bool:
  """The bucket rule of a `precision=per_cpu` limiter, on `cpu`.

  A per-CPU hash map has one ELEMENT per key and one VALUE per CPU in
  it. So `buckets` still says which keys exist (and so when the map is
  full), and holds what a key's value is on a CPU that has not counted
  it yet: a seed (the BPF oracle writes `state.rate_limit` into every
  CPU's copy), or 0 for a key a packet inserted (the kernel zeroes the
  other CPUs' copies of an element a program creates). What each CPU
  has counted since lives under ("cpu", state_key), by (key, cpu).
  """
  lanes = state.setdefault(("cpu", state_key), {})
  if key not in buckets:
    if len(buckets) >= RATE_LIMIT_MAP_MAX_ENTRIES:
      if counters is not None:
        counters[RATE_LIMIT_OVERFLOW_COUNTER] = (
          counters.get(RATE_LIMIT_OVERFLOW_COUNTER, 0) + 1
        )
      return 0 >= threshold
    buckets[key] = 0
    current = 0
  else:
    current = lanes.get((key, cpu), buckets[key])
  lanes[(key, cpu)] = current + 1
  return current >= threshold


def _ipv4_str_to_int(addr: str) -> int:
  """Dotted-quad to host-order u32, matching runner._encode_rl_key."""
  value = 0
  for part in addr.split("."):
    value = (value << 8) | int(part)
  return value & 0xFFFFFFFF


class _Ctx:
  """Per-evaluation context carrying ancillary data the v0.2 walks need.

  `geoip_data` is the country-code → CIDR-list dict from the .pkt's
  geoip_data block (mirroring the bundle's geoip.json) and
  `table_data` the table-name → CIDR-list dict from its table_data
  block (mirroring the same payload's table tries). The Ctx avoids
  threading more positional arguments through every node-evaluation
  function.
  """
  def __init__(
    self,
    *,
    geoip_data: dict[str, list[str]],
    ct_state: ast.CtState = ast.CtState.NEW,
    zone_name: str | None = None,
    nat: "NatState | None" = None,
    helpers: dict[str, ast.FunctionDef] | None = None,
    table_data: dict[str, list[str]] | None = None,
    flow_data: dict | None = None,
    endpoint_ident: int | None = None,
  ):
    self.geoip_data = geoip_data
    # IV-A4: what the endpoint map holds for the interface a tc program
    # runs on -- `pkt.endpoint`. None when it holds nothing, which reads
    # as world.
    self.endpoint_ident = endpoint_ident
    # § Encapsulation: the identity a tunnel stamped on the packet, read
    # by `ident(pkt.src_ip, t, tunnel)`; None when none did.
    self.carried_ident: int | None = None
    # `pkt.cgroup in <t>` as f-l7 reads it, from a copy event's bits:
    # the table's resolved name -> its bit (`l7_rules.cgroup_tables`).
    # Set by `l7_decide`; empty elsewhere.
    self.cgroup_index: dict[str, int] = {}
    # TABLES.md: canonical table name -> its CIDR strings, mirroring
    # what the bundle's payload holds for `fwl_tbl_<id>`. Keyed by the
    # resolved name rather than the id, because a .pkt names tables the
    # way the policy does and the id is a kernel detail.
    # `or {}` would substitute a throwaway for an EMPTY dict, which
    # was harmless while tables were read-only and silently discards
    # writes now that `remember` exists: a caller passing {} to watch
    # what a policy learns would see nothing and conclude the policy
    # learned nothing.
    self.table_data = {} if table_data is None else table_data
    # The per-flow record, keyed by the forward 5-tuple. Same
    # `is None` care as table_data: a caller passing {} to watch
    # what a flow accumulated must see it.
    self.flow_data = {} if flow_data is None else flow_data
    self.flow_ok = False
    self.flow_record: dict | None = None
    # Tier 2 rate_limit() bucket state and the counter dict its
    # overflow slot ticks. Set by evaluate_full before any statement
    # runs; empty defaults keep a directly-constructed _Ctx usable.
    self.rate_limit_state: dict[Any, dict[Any, int]] = {}
    self.rate_limit_counters: dict[str, int] = {}
    # v0.4 § 6.5 multi-def: name -> helper FunctionDef, so a CallStmt in
    # a Tier 2 body executes the helper inline (the interpreter models
    # the split-invisible single unit).
    self.helpers = helpers or {}
    # Phase 5 NAT model + accumulator. `nat` supplies the masquerade IP
    # and pre-seeded reply mappings. `work` is the packet's header
    # fields as a NAT rewrite leaves them; `nat_fired` records whether
    # any rewrite (ingress de-NAT or an action) touched it.
    self.nat = nat
    self.work: dict[str, Any] = {}
    self.nat_fired = False
    # Conntrack table, so a source-NAT action can track the flow (insert
    # the post-NAT 5-tuple) from either the Tier 1 or Tier 2 walk.
    self.ct: "ConntrackTable | None" = None
    # The conntrack state of the packet under evaluation, computed once
    # from the conntrack table (v0.4). Every conntrack(pkt).state read
    # in this packet's evaluation sees the same value.
    self.ct_state = ct_state
    # The zone this @xdp block is attached to — pkt.zone's constant
    # value for the evaluation (v0.4 § 6.4).
    self.zone_name = zone_name
    # Set by a fired `redirect to <zone>` so evaluate_full can report
    # the destination on EvalResult.redirect_zone (v0.4 § 6.3).
    self.redirect_zone: str | None = None
    # Per-call resolved prefix lists keyed by the GeoIp call_index.
    # Memoising keeps repeated lookups cheap when a rule fires per
    # packet across a corpus run.
    self._resolved: dict[int, list] = {}
    # Verdict provenance (`evaluate_full`'s `trace`): the list the
    # table reads of this evaluation are appended to, and the rule
    # being evaluated; None records nothing.
    self.trace: list | None = None
    self.trace_rule: int | None = None
    # Layer 7: the facts f-l7 read from the flow (`l7_standin.Facts`)
    # while its rules are decided; None everywhere else, where every
    # L7 field is absent.
    self.l7_facts = None


_COUNT_OPS = {
  "==": lambda a, b: a == b,
  "!=": lambda a, b: a != b,
  "<": lambda a, b: a < b,
  ">": lambda a, b: a > b,
  "<=": lambda a, b: a <= b,
  ">=": lambda a, b: a >= b,
}


def _eval(
  node: ast.Condition,
  packet: dict[str, Any],
  ctx: "_Ctx",
  counters: dict[str, int] | None = None,
) -> bool:
  """Evaluate a condition node against a decoded packet."""
  if isinstance(node, ast.Comparison):
    return _eval_comparison(node, packet, ctx)
  if isinstance(node, ast.PairIn):
    return _eval_pair_in(node, packet, ctx)
  if isinstance(node, ast.CountCompare):
    cur = (counters or {}).get(node.call.counter_name, 0)
    val = node.operand.value  # type: ignore[union-attr]
    op_fn = _COUNT_OPS.get(node.op)
    return op_fn(cur, val) if op_fn else False
  if isinstance(node, ast.ConntrackStateCompare):
    return _eval_ct_state_compare(node, ctx.ct_state)
  if isinstance(node, ast.ZoneCompare):
    return _eval_zone_compare(node, ctx.zone_name)
  if isinstance(node, ast.L7Compare):
    return _eval_l7(node, ctx)
  if isinstance(node, ast.BoolField):
    if node.field.name == ast.FIELD_TO_BOX:
      return _to_box(packet)
    return bool(packet.get(_field_key(node.field.name), False))
  if isinstance(node, ast.NotOp):
    return not _eval(node.inner, packet, ctx, counters)
  if isinstance(node, ast.AndOp):
    for child in node.operands:
      if not _eval(child, packet, ctx, counters):
        return False
    return True
  if isinstance(node, ast.OrOp):
    for child in node.operands:
      if _eval(child, packet, ctx, counters):
        return True
    return False
  raise NotImplementedError(
    f"interpreter: unsupported node {type(node).__name__}"
  )


# --- Layer 7 (FWL_V04_SPEC.md § Layer 7) ---

# The interpreter has no clock: the park's "now", and a fresh heartbeat
# is this moment.
_L7_NOW = 10 ** 12


@dataclass
class L7Env:
  """The Layer 7 park's surroundings, carried across a sequence.

  `standin` is f-l7 (`l7_standin.Standin`), or None for none: copies
  then go nowhere. `fresh`: f-l7's heartbeat is current; False is
  f-l7 gone (or never there), which the zone's fail mode answers.
  `stats` is what the last packet moved, filled by `evaluate_full`.
  """
  standin: Any = None
  fresh: bool = True
  stats: dict = field(default_factory=dict)
  # The conntrack key of the entry the last packet's park or
  # server-facing check acted on, or None.
  last_key: tuple | None = None
  # The last packet is a Fast Open SYN the park let through
  # (`l7park.fwl_l7_mark_tfo`), settled by `_l7_after`.
  tfo: bool = False
  # The endpoints zones whose @tc_ingress block holds flows
  # (`emitter.tc_holding_zones`): their @tc_egress block runs the
  # server-facing check.
  tc_holders: frozenset = frozenset()
  # The endpoints zones whose @tc_egress block holds the box's own flows
  # (`emitter.tc_out_holding_zones`): their @tc_ingress block runs the
  # server-facing check.
  tc_out_holders: frozenset = frozenset()
  # The packet carries f-l7's mark (fd.yaml `l7.mark`): one f-l7 or a
  # tc park sent, which no @tc_egress policy judges (`fwl_l7_marked`).
  marked: bool = False
  # The box's own addresses (`ipaddress` objects), as fwd writes them
  # into `l7_abi.LOCAL_MAPS`: a flow to one is not held.
  local: frozenset = frozenset()

  def heartbeat(self) -> int:
    """The heartbeat as the cfg map would hold it."""
    return _L7_NOW if self.fresh else 0

  def bump(self, stat: str | None) -> None:
    """Count one `fwl_l7_stats` slot."""
    if stat:
      self.stats[stat] = self.stats.get(stat, 0) + 1


def _l7_reads(node) -> bool:
  """True when `node` compares a Layer 7 field."""
  if isinstance(node, ast.L7Compare):
    return True
  if isinstance(node, ast.NotOp):
    return _l7_reads(node.inner)
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    return any(_l7_reads(c) for c in node.operands)
  return False


def _l7_conjuncts(node) -> list:
  if isinstance(node, ast.AndOp):
    out = []
    for c in node.operands:
      out.extend(_l7_conjuncts(c))
    return out
  return [] if node is None else [node]


def _l7_protos(rule, tc: bool = False) -> tuple[str, ...]:
  """The protocols an L7 rule holds: the one it names, or TCP, and UDP
  too for a rule on a tls.* field (QUIC), at a gateway's @xdp park and
  an endpoints zone's @tc_ingress (`tc`) alike, worked out from the
  rule. A `proxy to` rule hands on a TCP connection."""
  del tc
  if rule.action == ast.Action.PROXY:
    return ("tcp",)
  for c in _l7_conjuncts(rule.condition):
    if (isinstance(c, ast.Comparison) and c.field.name == ast.FIELD_PROTO
        and c.op == "==" and isinstance(c.operand, ast.ProtoLiteral)):
      return (c.operand.proto.value,)
  if any(isinstance(n, ast.L7Compare) and n.field.startswith("quic.")
         for c in _l7_conjuncts(rule.condition) for n in _walk_l7(c)):
    return ("udp",)
  tls = any(isinstance(n, ast.L7Compare) and n.field.startswith("tls.")
            for c in _l7_conjuncts(rule.condition)
            for n in _walk_l7(c))
  return ("tcp", "udp") if tls else ("tcp",)


def _walk_l7(node):
  if isinstance(node, ast.NotOp):
    yield from _walk_l7(node.inner)
  elif isinstance(node, (ast.AndOp, ast.OrOp)):
    for c in node.operands:
      yield from _walk_l7(c)
  elif node is not None:
    yield node


def _l7_holds(program, packet: dict[str, Any], ctx: "_Ctx") -> bool:
  """Whether the block holds this packet's flow: a TCP or UDP packet of
  a protocol one of its L7 rules holds (`_l7_protos`), which that rule's
  packet part matches. Worked out from the rules here, not read from
  the analyzer's hold predicate."""
  proto = packet.get("proto")
  if proto not in ("tcp", "udp"):
    return False
  for rule in program.rules[program.l7_park.position:]:
    if (not (_l7_reads(rule.condition) or rule.action == ast.Action.PROXY)
        or proto not in _l7_protos(rule, program.hook.is_tc)):
      continue
    if all(_eval(c, packet, ctx) for c in _l7_conjuncts(rule.condition)
           if not _l7_reads(c) and not _l7_only(c)):
      return True
  return False


def _l7_terminates(program, packet: dict[str, Any], ctx: "_Ctx") -> bool:
  """Whether the block terminates this held packet's flow for `proxy
  to` (LAYER7_REDESIGN.md § 12): TCP to a destination port some `proxy
  to` rule's port conditions take, whatever else that rule reads; at
  an endpoints zone's @tc_ingress, one the rule's whole packet part
  takes (its ports, client and destination), as the datapath reads it.
  Worked out from the rules, as `_l7_holds` is."""
  if packet.get("proto") != "tcp":
    return False
  tc = program.hook.is_tc
  for rule in program.rules[program.l7_park.position:]:
    if rule.action != ast.Action.PROXY:
      continue
    part = [c for c in _l7_conjuncts(rule.condition)
            if not _l7_only(c) and not _l7_reads(c) and (
              tc or (isinstance(c, ast.Comparison) and c.lookup is None
                     and c.field.name == ast.FIELD_DST_PORT))]
    if all(_eval(c, packet, ctx) for c in part):
      return True
  return False


def _l7_only(node) -> bool:
  """Whether a conjunct reads a table f-l7 alone reads (`l7_only`):
  the datapath takes it as true, in the hold and in a pending
  connection's handshake; f-l7 reads it when it decides."""
  if isinstance(node, ast.NotOp):
    return _l7_only(node.inner)
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    return any(_l7_only(c) for c in node.operands)
  return (isinstance(node, ast.Comparison)
          and isinstance(node.operand, ast.TableRef)
          and node.operand.l7_only)


# What the prelude makes an IPv6 extension header's number of: the
# protocol of a packet whose chain the walk did not get past.
_EXT6_PROTOS = frozenset({"ipv6-hopopt", "ipv6-route", "ipv6-frag",
                          "ipv6-opts"})


def _l7_lost(packet: dict[str, Any]) -> bool:
  """A segment that may be TCP whose TCP header the park's parse cannot
  reach (`fwl_l4_lost`): an IPv6 chain it did not get past, or TCP with
  no transport field read that is no later fragment."""
  proto = packet.get("proto")
  if proto in _EXT6_PROTOS:
    return True
  if proto != "tcp" or "dst_port" in packet:
    return False
  return not packet.get("_frag_offset")


def _l7_segment(packet: dict[str, Any]) -> l7_model.Segment:
  if packet.get("proto") == "udp":
    payload = packet.get("payload", b"") or b""
    first_frag = ("_frag_offset" in packet and not packet["_frag_offset"]
                  and packet.get("_frag_more"))
    return l7_model.Segment(
      flags=0, paylen=len(payload),
      parsed=l7_model.FRAG if first_frag else l7_model.UDP,
      quic=l7_model.quic_guarded(payload))
  flags = 0
  for name, bit in (("fin", l7_model.FIN), ("syn", l7_model.SYN),
                    ("rst", l7_model.RST), ("ack", l7_model.ACK)):
    if packet.get(name, False):
      flags |= bit
  # A first fragment, of either family: the park does not reassemble.
  first_frag = ("_frag_offset" in packet and not packet["_frag_offset"]
                and packet.get("_frag_more"))
  return l7_model.Segment(
    flags=flags, seq=int(packet.get("seq", 0)),
    ack_seq=int(packet.get("ack_seq", 0)),
    paylen=len(packet.get("payload", b"") or b""),
    parsed=l7_model.FRAG if first_frag else l7_model.TCP,
    # IPv4 options or IPv6 extension headers: not a segment the tc
    # companion rewrites into RSTs.
    plain=packet.get("_ihl", 5) == 5 and not packet.get("_ext6"))


# What `_l7_reply` returns for a packet it passes up to the box.
_L7_UP = "up"


def _l7_reply(packet: dict[str, Any], ct: "ConntrackTable",
              env: L7Env) -> bool | str:
  """The server-facing check (`fwl_l7_reply`) on the packet's reverse
  key: whether it drops the packet, or `_L7_UP` where it passes it up
  to the box (a terminated flow's far side)."""
  key = _ct_key(packet, True)
  if key is None or key[0] not in ("tcp", "udp"):
    return False
  proto, src, dst, sport, dport = key
  rev = (proto, dst, src, dport, sport)
  out, new = l7_model.reply(ct.l7_value(rev), _l7_segment(packet), _L7_NOW)
  if new is not None and new.l7_state != l7_abi.L7_NONE:
    ct.l7_put(rev, new)
    env.last_key = rev
  env.bump(out.stat)
  if out.up == l7_abi.META_TERMINATE:
    # A terminated flow's far side: up to the box (XDP_PASS, tagged).
    return _L7_UP
  return out.drop


# What `_l7_term_wire` returns for a segment it took.
_L7_TOOK = object()


def _l7_term_wire(program, packet: dict[str, Any], ctx: "_Ctx",
                  env: L7Env) -> XdpAction | object | None:
  """The terminate step before the first source rewrite
  (`fwl_l7_term_wire`), for a held segment the terminate predicate
  matches, on its own (the client's) tuple: `_L7_TOOK` for one it
  terminated, an action for one it drops, None to go on."""
  if not _l7_terminates(program, packet, ctx):
    return None
  key = _ct_key(packet, True)
  if key is None or key[0] != "tcp":
    return None
  done = l7_model.terminate_wire(
    ctx.ct.l7_value(key), _l7_segment(packet), _L7_NOW, env.heartbeat(),
    program.l7_park.fail_open,
    zone_id=log_abi.zone_id(program.hook.interface),
    local=_l7_to_box(key, env), tail=l7_tail_pick(program, packet, ctx))
  if done is None:
    return None
  out, new = done
  if new is not None:
    ctx.ct.l7_put(key, new)
    env.last_key = key
  env.bump(out.stat)
  if out.drop:
    return XdpAction.DROP
  return _L7_TOOK


def _l7_note_source(packet: dict[str, Any], ctx: "_Ctx", env: L7Env,
                    src: int) -> None:
  """`fwl_l7_term_up`: a terminated SYN's entry is given the source the
  rewrites would have given it (none for IPv6, or where it is the
  client's own)."""
  if not packet.get("syn") or packet.get("ack"):
    return
  key = _ct_key(packet, True)
  v = ctx.ct.l7_value(key) if key is not None else None
  if v is None or v.l7_state != l7_abi.L7_TERMINATE:
    return
  own = packet.get("src_ip")
  if own is None or src == int(ipaddress.IPv4Address(str(own))):
    src = 0
  ctx.ct.l7_put(key, l7_abi.with_onward_source(v, src))
  env.last_key = key


# The park's outcomes after which a held segment leaves with the rule
# f-l7 decided its flow by: what `fwl_l7_park` returns it for.
_L7_DECIDED = frozenset({"decided", "guard_stale", "unavailable_bypass"})

# What `_l7_label_entry` returns for a label none of the dispatch's
# cases is.
_L7_MOVED = -1
# A block's ruleset tags (`l7_rules.ruleset_tags`), by the block.
_L7_TAGS: dict[int, tuple[Any, list[int]]] = {}


def _l7_tags(program) -> list[int]:
  """`l7_rules.ruleset_tags` of the block, worked out once."""
  from fwl import l7_rules  # pylint: disable=import-outside-toplevel
  hit = _L7_TAGS.get(id(program))
  if hit is None or hit[0] is not program:
    hit = (program, l7_rules.ruleset_tags(program,
                                          program.l7_park.position))
    _L7_TAGS[id(program)] = hit
  return hit[1]


def _l7_label_entry(program, label: int | None) -> int | None:
  """The entry of the block's ruleset a held segment's label names, as
  the dispatch's cases read it (`fwl_l7_label`: `l7_rule`, and the tag
  f-l7 wrote beside it): its index; None for a flow nobody decided
  (RULE_NONE); `_L7_MOVED` for a label no case is, a flow decided by an
  entry this block does not have at that index (a reload moved or took
  out its rule). A tag of 0 is an entry from before the tags, forwarded
  by the index alone."""
  if label is None or label == l7_abi.RULE_NONE:
    return None
  park = program.l7_park
  tags = _l7_tags(program)
  rule, tag = label & 0xFF, label >> 8
  if rule == l7_abi.RULE_BYPASS:
    if park.bypass is None:
      return _L7_MOVED
    k = park.bypass
  elif rule < len(tags):
    k = rule
  else:
    return _L7_MOVED
  if tag and tag != tags[k]:
    return _L7_MOVED
  return k


# What `_l7_park_step` returns in place of an action for a segment to
# one of the box's own addresses, which the park does not hold.
_L7_TO_BOX = object()


def _l7_to_box(key: tuple, env: L7Env) -> bool:
  """Whether the flow keyed `key` is to one of the box's own addresses
  (`fwl_l7_to_box`): its destination, as the block's rewrites left it."""
  dst = key[2]
  if isinstance(dst, int):
    dst = ipaddress.IPv4Address(dst)
  return ipaddress.ip_address(dst) in env.local


def _l7_park_step(program, packet: dict[str, Any], ctx: "_Ctx",
                  env: L7Env) -> tuple[XdpAction | None, int | None]:
  """The park, for a segment its block holds: (the action the segment
  ends with, or None for the rules; the `l7_rule` the segment leaves by
  or None for an undecided flow). Keyed by the tuple as the block's
  rewrites left it; a copy goes to f-l7, whose decision is written into
  the entry before the next packet. A segment passed up to the tc
  companion ends XDP_PASS (tagged); the client's RST sent in its place
  ends XDP_TX (`fwl_l7_reset`)."""
  park = program.l7_park
  view = {**packet, **{k: v for k, v in ctx.work.items()
                       if k in ("src_ip", "dst_ip", "src_port",
                                "dst_port", "src_ip6", "dst_ip6")}}
  key = _ct_key(view, True)
  if key is None or key[0] not in ("tcp", "udp"):
    return None, None
  seg = _l7_segment(packet)
  # Below a source rewrite the terminate step ran before the rewrites
  # (`_l7_term_wire`); what reaches the park is parked.
  term = (park.prewrite is None
          and _l7_terminates(program, view, ctx))
  said = ctx.ct.anchored == key
  ctx.ct.anchored = None
  out, new = l7_model.park(ctx.ct.l7_value(key), seg, _L7_NOW,
                           env.heartbeat(), _l7_fail(program),
                           anchored=said,
                           tc=program.hook.is_tc,
                           local=_l7_to_box(key, env), term=term,
                           out=program.hook.kind == ast.HOOK_TC_EGRESS,
                           zone_id=log_abi.zone_id(program.hook.interface),
                           tail=(l7_tail_pick(program, packet, ctx)
                                 if term else 0))
  if out.local:
    env.bump(out.stat)
    return _L7_TO_BOX, None
  if new is not None:
    ctx.ct.l7_put(key, new)
    env.last_key = key
  env.bump(out.also)
  env.bump(out.stat)
  if out.resets:
    env.bump("tc_rst_server")
    env.bump("tc_rst_client")
  if out.copy is not None and env.standin is not None:
    d = env.standin.copy(key, out.copy, new.l7_base, seg.seq,
                         packet.get("payload", b"") or b"", packet,
                         tail=l7_tail_pick(program, packet, ctx),
                         proto=key[0])
    if d is not None:
      ctx.ct.l7_put(key, dataclasses.replace(
        ctx.ct.l7_value(key), l7_state=d.state, l7_rule=d.rule,
        l7_guard=d.guard, l7_copies=0,
        l7_released=l7_decided_tag(program, d)))
  if out.up == l7_abi.META_RESET:
    env.bump("reset_up")
    return XdpAction.PASS, None
  if out.up == l7_abi.META_TERMINATE:
    # Up to the box, where f-l7's listener takes the connection.
    return XdpAction.PASS, None
  if out.tx:
    env.bump("reset_tx")
    return XdpAction.TX, None
  if out.drop:
    return XdpAction.DROP, None
  env.tfo = out.up == l7_abi.META_STRIP
  if out.stat in _L7_DECIDED:
    return None, (new.l7_released << 8) | new.l7_rule
  return None, None


def _l7_fail(program) -> int:
  """The fail mode as the park is told it: 0 for closed, else the
  bypass entry's tag."""
  park = program.l7_park
  if not park.fail_open:
    return 0
  return _l7_tags(program)[park.bypass] if park.bypass is not None else 1


def l7_decided_tag(program, d) -> int:
  """What f-l7 writes beside `l7_rule` (`l7_released`): the deciding
  entry's tag for an allowed flow, 0 for a denied one."""
  tags = _l7_tags(program)
  if d.state != l7_abi.L7_ALLOW or not 0 <= d.rule < len(tags):
    return 0
  return tags[d.rule]


def _l7_after(result: "EvalResult", env: L7Env, tc: bool = False) -> None:
  """`fwl_l7_after`: a Fast Open SYN the park let through and the
  rules forwarded goes up to the tc companion (XDP_PASS, tagged) to have
  its data taken off; whatever else the rules did stands. Modelled for a
  redirect into a zone of one interface: into one of several, the
  bridged frame's flood cannot be handed over and the program drops the
  SYN (`tfo_drop`), which needs the destination's interface count the
  interpreter is not given. At an endpoints zone's @tc_ingress (`tc`)
  the park takes the data off itself, and the SYN goes where the rules
  sent it."""
  if not env.tfo:
    return
  env.tfo = False
  if result.action in (XdpAction.PASS, XdpAction.REDIRECT):
    env.bump("tfo_strip")
    if not tc:
      result.action = XdpAction.PASS
      result.redirect_zone = None


def _l7_value(node: ast.L7Compare, facts):
  if facts is None:
    return None
  return {
    ast.FIELD_TLS_PRESENT: facts.tls_present,
    ast.FIELD_HTTP_PRESENT: facts.http_present,
    ast.FIELD_TLS_SNI: facts.sni,
    ast.FIELD_HTTP_HOST: facts.host,
    ast.FIELD_TLS_ALPN: facts.alpn,
    ast.FIELD_TLS_ECH: facts.ech,
    ast.FIELD_QUIC_VERSION: facts.quic_version,
  }[node.field]


def _l7_name(text: str) -> str:
  return text.strip().lower().rstrip(".")


def _eval_l7(node: ast.L7Compare, ctx: "_Ctx") -> bool:
  """An L7 comparison on the facts f-l7 read; false on an absent field,
  `!=` included."""
  value = _l7_value(node, ctx.l7_facts)
  if node.op == "is":
    return bool(value)
  if value is None:
    return False
  if node.field == ast.FIELD_TLS_ALPN:
    return node.value in value
  if node.field in (ast.FIELD_TLS_ECH, ast.FIELD_QUIC_VERSION):
    return (value == node.value) == (node.op == "==")
  if node.op == "==":
    return value == _l7_name(node.value)
  if node.op == "!=":
    return value != _l7_name(node.value)
  if node.op == "ends_with":
    return value.endswith(node.value.lower())
  if node.op == "in":
    entries = []
    for text in ctx.table_data.get(node.table.resolved, ()):
      try:
        e = table_entries.parse("fqdn", node.table.value, text)
      except table_entries.EntryError:
        e = None
      if e is not None:
        entries.append(e)
    return table_entries.fqdn_match(entries, value) is not None
  return False


def l7_tail_pick(program, packet: dict[str, Any], ctx: "_Ctx") -> int:
  """The copy event's `tail` for a segment of `program`'s block (the
  park's `fwl_l7t`): the entry of its datapath tail whose rule matches
  the packet first, the default if none does, plus one; 0 for a block
  with no datapath tail (`L7Park.tail`)."""
  park = program.l7_park
  if park.tail is None:
    return 0
  for i in range(park.tail, len(program.rules)):
    rule = program.rules[i]
    if rule.condition is None or _eval(rule.condition, packet, ctx):
      return i - park.position + 1
  return len(program.rules) - park.position + 1


def l7_decide(program, wire: dict[str, Any], facts,
              table_data: dict | None = None,
              tail: int | None = None) -> tuple[int, int]:
  """What f-l7 decides for a flow of `program`'s block: (L7_ALLOW or
  L7_DENY, the index of the deciding entry of its ruleset), from the
  block's rules from its first L7 rule on, the facts and the wire
  tuple's fields.

  A block with a datapath tail (`L7Park.tail`) reaching it is decided
  by the entry `tail` names (the copy event's: the entry plus one), and
  denied if it names none of the tail's (`RULE_NONE`, as f-l7 fails
  closed). With `tail` None the tail's rules are read from `wire`
  itself, which is then the whole packet (`explain --sni`)."""
  park = program.l7_park
  ctx = _Ctx(geoip_data={}, zone_name=program.hook.interface,
             table_data=table_data)
  ctx.l7_facts = facts
  ctx.cgroup_index = {name: k for k, name in
                      enumerate(l7_rules.cgroup_tables(program))}
  rules = program.rules[park.position:]
  forwarding = (ast.Action.ALLOW, ast.Action.REDIRECT)
  start = None if park.tail is None else park.tail - park.position
  for k, rule in enumerate(rules):
    if start is not None and k == start and tail is not None:
      pick = tail - 1
      if not start <= pick <= len(rules):
        return l7_abi.L7_DENY, l7_abi.RULE_NONE
      if pick < len(rules):
        return (l7_abi.L7_ALLOW if rules[pick].action in forwarding
                else l7_abi.L7_DENY, pick)
      break
    if rule.condition is None or _eval(rule.condition, wire, ctx):
      return (l7_abi.L7_ALLOW if rule.action in forwarding
              else l7_abi.L7_DENY, k)
  action = (program.default.action if program.default is not None
            else ast.Action.ALLOW)
  return (l7_abi.L7_ALLOW if action == ast.Action.ALLOW
          else l7_abi.L7_DENY, len(rules))


def _eval_ct_state_compare(
  node: ast.ConntrackStateCompare, ct_state: ast.CtState
) -> bool:
  """Evaluate `conntrack(pkt).state <op> ...` against the packet's state."""
  if node.op == "==":
    return ct_state == node.states[0]
  if node.op == "!=":
    return ct_state != node.states[0]
  if node.op == "in":
    return ct_state in node.states
  raise AssertionError(f"unexpected ct_state op {node.op}")


def _cgroup_in(ref: ast.TableRef, packet: dict[str, Any],
               ctx: "_Ctx") -> bool:
  """`pkt.cgroup in <table>`: some cgroup of the packet's socket, its
  own or an ancestor (`cgroups`, the case's `socket_cgroups`), is an
  entry of the table. A packet with no socket has no `cgroups` and is
  in no table. What f-l7 reads of a held flow instead is the copy
  event's `cgroups` (`cgroup_bits`): bit k for the k-th cgroup table
  the zone's rules by name read (`l7_rules.cgroup_tables`), set where
  the park found the socket under it."""
  chain = packet.get("cgroups")
  if chain is not None:
    return any(_table_match(int(c), ref, ctx) for c in chain)
  bits = packet.get("cgroup_bits")
  if bits is not None and ref.resolved in ctx.cgroup_index:
    return bool((int(bits) >> ctx.cgroup_index[ref.resolved]) & 1)
  return False


def _to_box(packet: dict[str, Any]) -> bool:
  """`pkt.to_box`: the packet's destination, IPv4 or IPv6, is one of
  the box's own addresses (`_BOX`). A packet whose network header did
  not parse has no destination, and is not to the box."""
  box = _BOX.get()
  for key, family in (("dst_ip", ipaddress.IPv4Address),
                      ("dst_ip6", ipaddress.IPv6Address)):
    raw = packet.get(key)
    if raw is None:
      continue
    return family(raw) in box
  return False


def _eval_zone_compare(node: ast.ZoneCompare, zone_name: str | None) -> bool:
  """Evaluate `pkt.zone <op> ...` — a compile-time constant (v0.4 § 6.4).

  pkt.zone equals the @xdp block's zone, so the comparison is decided
  by the static zone name alone.
  """
  if node.op == "==":
    return zone_name == node.zones[0]
  if node.op == "!=":
    return zone_name != node.zones[0]
  if node.op == "in":
    return zone_name in node.zones
  raise AssertionError(f"unexpected zone op {node.op}")


def _field_key(name: str) -> str:
  """Map an AST field name to the packet-dict key that pkt.py emits."""
  return _FIELD_TO_KEY[name]


_FIELD_TO_KEY = {
  ast.FIELD_PROTO: "proto",
  ast.FIELD_TTL: "ttl",
  ast.FIELD_SRC_IP: "src_ip",
  ast.FIELD_DST_IP: "dst_ip",
  ast.FIELD_SRC_IP6: "src_ip6",
  ast.FIELD_DST_IP6: "dst_ip6",
  ast.FIELD_SRC_PORT: "src_port",
  ast.FIELD_DST_PORT: "dst_port",
  ast.FIELD_TCP_SYN: "syn",
  ast.FIELD_TCP_ACK: "ack",
  ast.FIELD_TCP_FIN: "fin",
  ast.FIELD_TCP_RST: "rst",
  ast.FIELD_TCP_PSH: "psh",
  ast.FIELD_TCP_URG: "urg",
  ast.FIELD_TCP_ECE: "ece",
  ast.FIELD_TCP_CWR: "cwr",
  ast.FIELD_ICMP_TYPE: "icmp_type",
  ast.FIELD_ICMP_CODE: "icmp_code",
  ast.FIELD_ICMP6_TYPE: "icmp6_type",
  ast.FIELD_ICMP6_CODE: "icmp6_code",
  ast.FIELD_VLAN_ID: "vlan_id",
  ast.FIELD_VLAN_PRIORITY: "vlan_priority",
}


def _packet_value(field_name: str, packet: dict[str, Any]) -> Any:
  """Read a field's runtime value from the decoded packet dict."""
  return packet.get(_field_key(field_name))


def _ipv4_to_int(addr: str | int) -> int:
  """Coerce a packet's src_ip/dst_ip to a 32-bit integer."""
  if isinstance(addr, int):
    return addr
  parts = addr.split(".")
  value = 0
  for part in parts:
    value = (value << 8) | int(part)
  return value


def _int_to_ipv4(value: int) -> str:
  """Render a 32-bit integer (the `_ipv4_to_int` convention) as a
  dotted-quad string, the form the packet dict / output_packet uses."""
  return (f"{(value >> 24) & 0xff}.{(value >> 16) & 0xff}."
          f"{(value >> 8) & 0xff}.{value & 0xff}")


def _nat_work_init(packet: dict[str, Any]) -> dict[str, Any]:
  """The header fields a NAT rewrite may touch, copied from `packet`.

  Carries the dotted-quad src/dst IPs and src/dst ports (when present)
  so output_packet reports the post-rewrite 5-tuple regardless of which
  fields a given action changes.

  For an ICMP error the embedded datagram's tuple is carried too, under
  the names the BPF oracle's frame decoder reports. Seeding it (rather
  than adding it only when a rewrite touches it) is what lets a case
  assert that the inner header was left ALONE — the failure mode where
  the error reaches the right host still describing the wrong
  connection.
  """
  work: dict[str, Any] = {}
  for k in ("src_ip", "dst_ip", "src_port", "dst_port", "proto"):
    if packet.get(k) is not None:
      work[k] = packet[k]
  # The IPv4 header's length and a direct server return option, as the
  # decoder reports them.
  if packet.get("_ihl") is not None and packet.get("src_ip") is not None:
    work["ihl"] = packet["_ihl"]
    work["dsr"] = packet.get("_dsr")
  # A first fragment's ports, which the decoder reads after an IPv6
  # fragment header although the rules do not.
  l4 = packet.get("_frag_l4")
  if l4 is not None and packet.get("_frag_proto") in ("tcp", "udp"):
    work["src_port"], work["dst_port"] = l4[0], l4[1]
  # An ICMPv6 error's type and code, as the decoder reports them for an
  # IPv6 frame (an IPv6 NAT translates one without changing either).
  if packet.get("ether_type") == 0x86DD:
    for k in ("icmp6_type", "icmp6_code"):
      if packet.get(k) is not None:
        work[k] = packet[k]
  # IPv6 addresses in their canonical spelling, which is how the BPF
  # oracle's frame decoder reports them.
  for k in ("src_ip6", "dst_ip6"):
    if packet.get(k) is not None:
      work[k] = str(ipaddress.IPv6Address(_ipv6_to_int(packet[k])))
  for inner, out in (
    ("_inner_src_ip", "inner_src_ip"),
    ("_inner_dst_ip", "inner_dst_ip"),
    ("_inner_src_port", "inner_src_port"),
    ("_inner_dst_port", "inner_dst_port"),
  ):
    if packet.get(inner) is not None:
      work[out] = packet[inner]
  # An ICMPv6 error's embedded addresses, as the decoder names them.
  if packet.get("ether_type") == 0x86DD:
    for inner, out in (("_inner_src_ip", "inner_src_ip6"),
                       ("_inner_dst_ip", "inner_dst_ip6")):
      if packet.get(inner) is not None:
        work[out] = str(ipaddress.IPv6Address(packet[inner]))
  return work


def _nat_can_parse(packet: dict[str, Any]) -> bool:
  """Mirror `fwl_find_ipv4`: which frames the XDP NAT helpers touch.

  IPv4, read as every prelude reads it (through an 802.1Q or 802.1ad tag
  and an 802.1Q tag behind it, and past IPv4 options: the decoded
  fields are already that reading). The helper bails on a non-IPv4
  EtherType, on a frame too short for the fixed header, and on a header
  length below 20, whose transport header the prelude does not read
  either.
  """
  if packet.get("ether_type") not in (None, 0x0800):
    return False
  if "proto" not in packet:
    return False
  return packet.get("_ihl", 5) >= 5


def _apply_ingress_denat(packet: dict[str, Any], ctx: "_Ctx") -> None:
  """Rewrite return traffic before rule evaluation (Phase 5).

  A reply to an egress SNAT/masquerade arrives addressed to the
  translated tuple; the seeded reply mapping restores the original
  internal destination. Mirrors the BPF program's pre-rule de-NAT.

  A chained mapping's reply (a port forward reached from its own
  segment) is looked up once more by the tuple the first rewrite left
  and undone through that mapping too: two translations at most, as
  `fwl_nat_denat` undoes."""
  if ctx.nat is None:
    return
  if not _nat_can_parse(packet):
    return
  if _apply_icmp_error_denat(packet, ctx):
    return
  view = packet
  for _ in range(2):
    key = _ct_key(view)
    hit = ctx.nat.denat(view)
    if hit is None:
      return
    kind, new_addr, new_port = hit
    # `fwl_nat_mark_reply`: the reply's FIN and RST on the flow's
    # anchor, before it is translated back, whatever the mapping's kind.
    if (kind in ("dnat", "snat") and ctx.ct is not None
        and not _later_fragment(view)):
      ctx.ct.anchor_reply(view)
    if kind == "dnat":
      ctx.work["dst_ip"] = _int_to_ipv4(new_addr)
      if new_port is not None:
        ctx.work["dst_port"] = new_port
    elif kind == "snat":
      ctx.work["src_ip"] = _int_to_ipv4(new_addr)
      if new_port is not None:
        ctx.work["src_port"] = new_port
    else:
      return
    ctx.nat_fired = True
    if not ctx.nat.is_chained(key):
      return
    view = {**packet, **{k: ctx.work[k] for k in
                         ("src_ip", "dst_ip", "src_port", "dst_port")
                         if k in ctx.work}}


def _apply_icmp_error_denat(packet: dict[str, Any], ctx: "_Ctx") -> bool:
  """Translate an ICMP error in both places at once (RFC 5508 § 4.2).

  Returns True when the frame was translated. Mirrors
  `fwl_nat_denat_icmp_error`: the outer header is re-addressed to the
  host behind the NAT, and the EMBEDDED header is put back the way that
  host sent it. Either alone is useless — an error the guest receives
  describing a connection it never opened is discarded by its own
  stack, which is the same black hole as never delivering it.

  A chained mapping (a port forward reached from its own segment) is
  undone and the embedded tuple it leaves looked up once more, so both
  translations are undone, outer and embedded.

  The embedded transport checksum is not modelled because the emitter
  does not rewrite it: only 8 bytes of that header travel, so its
  checksum covers a payload the error does not carry.
  """
  # An embedded ICMP datagram has no ports, and its mapping is keyed on
  # ports 0 — there is nothing to put back.
  has_ports = packet.get("_inner_proto") in ("tcp", "udp")
  view = packet
  done = False
  for _ in range(2):
    inner = _icmp_inner_key(view)
    hit = ctx.nat.denat_icmp_error(view)
    if hit is None:
      break
    kind, new_addr, new_port = hit
    addr = _int_to_ipv4(new_addr)
    if kind == "dnat":
      ctx.work["dst_ip"] = addr
      ctx.work["inner_src_ip"] = addr
      if has_ports and new_port is not None:
        ctx.work["inner_src_port"] = new_port
    elif kind == "snat":
      ctx.work["src_ip"] = addr
      ctx.work["inner_dst_ip"] = addr
      if has_ports and new_port is not None:
        ctx.work["inner_dst_port"] = new_port
    else:
      break
    ctx.nat_fired = True
    done = True
    proto, src, dst, sport, dport = inner
    if not ctx.nat.is_chained((proto, dst, src, dport, sport)):
      break
    view = {**packet}
    for k in ("src_ip", "dst_ip", "src_port", "dst_port"):
      if f"inner_{k}" in ctx.work:
        view[f"_inner_{k}"] = ctx.work[f"inner_{k}"]
  return done


# `fwl_snat_egress` has TWO side effects on the maps, and the next two
# functions model one each. It writes the reply mapping into `fwl_nat`
# (so the reply can be de-NAT'd) AND inserts the post-NAT forward
# 5-tuple into conntrack (so the reply reads `established`). They are
# not two versions of the same model, and dropping either one leaves
# the interpreter modelling half a helper: without the mapping an SNAT
# that stopped installing them is indistinguishable from a correct one;
# without the conntrack insert, `masquerade` composed with `allow if
# conntrack(pkt).state == established` reports a divergence against a
# compiler that is right.
#
# They share one gate, the helper's `if (old_saddr == new_saddr)
# return;` early-out, which precedes both writes. `_snat_is_noop` is
# that gate read ahead of the rewrite; `_track_source_nat` reads it
# after, as "the source did not change" — so a translate-to-self
# creates neither a mapping nor a conntrack entry, which is what the
# helper does.


def _snat_is_noop(work: dict[str, Any], new_addr: int) -> bool:
  """True when SNAT would translate a source to the address it has.

  `fwl_snat_egress` returns at `if (old_saddr == new_saddr)` — before
  the reply mapping is installed. So translating to self is not merely
  a no-op rewrite: no return-path state is created either, and a later
  reply packet must NOT de-NAT. The interpreter installed the mapping
  anyway, which only shows up as a divergence on the second packet of
  a sequence.
  """
  src = work.get("src_ip")
  if not isinstance(src, str):
    return False
  return src == _int_to_ipv4(new_addr)


def _track_source_nat(action: ast.Action, ctx: "_Ctx",
                      before_src: Any) -> None:
  """Track a NAT'd flow in conntrack (mirrors the emitter's helpers).

  A NAT action that actually rewrote the packet inserts the post-NAT
  forward 5-tuple, so the reply (its reverse 5-tuple) reads
  `established`. For `masquerade`/`snat` only when the source changed —
  the BPF returns early when old == new — and only for IPv4 (ct.create
  is a no-op otherwise).

  The tuple is taken from `ctx.work`, i.e. AFTER the rewrite, and that
  is the whole mechanism behind NAT composing with `allow if
  established`: the reply arrives addressed to the translated endpoint,
  so only a post-NAT tuple makes its reverse match.

  `dnat` is here for the same reason and was not: a port forward's
  reply comes back from the internal server, whose tuple no rule ever
  tracked, so a stateful inside zone dropped every one of them. That is
  l11_04's defect in its destination-NAT form, and it also left half
  the reply mappings with no conntrack entry behind them for the
  collector to age against.
  """
  if action not in (ast.Action.MASQUERADE, ast.Action.SNAT,
                    ast.Action.DNAT):
    return
  if ctx.ct is None:
    return
  # `before_src` is the (src_ip, dst_ip) pair from before the rewrite.
  # Nothing rewritten means nothing translated means nothing to track:
  # the emitter's helpers return before their conntrack insert in every
  # such case (SNAT to self, DNAT of a frame with no L4 ports).
  if (ctx.work.get("src_ip"), ctx.work.get("dst_ip")) == before_src:
    return
  ctx.ct.anchor({**ctx.work, **ctx.tcp_flags}, reopen=True, tells=True)


def _new_syn(ctx: "_Ctx") -> bool:
  """Whether the packet is a TCP SYN without ACK: a new connection,
  which takes its own port when it is free with no walk
  (`fwl_nat_claim`'s `syn`)."""
  flags = getattr(ctx, "tcp_flags", None) or {}
  return (ctx.work.get("proto") == "tcp" and flags.get("syn", False)
          and not flags.get("ack", False))


def _apply_nat(action: ast.Action, nat_addr: int | None,
               nat_port: int | None, work: dict[str, Any],
               nat: "NatState | None", syn: bool = False) -> bool:
  """Apply one NAT rewrite action to the working packet dict `work`.

  The translated source port is the original whenever the reply mapping
  that key names is free; when a different flow holds it, one is taken
  from the NAT-owned range and the source port is rewritten too.
  masquerade rewrites the source to the masquerade IP
  (`state.nat.masq_ip`); snat to the literal target; dnat rewrites the
  destination address and port.

  Each rewrite also records the reply mapping, mirroring the emitter,
  which installs it before touching the frame. The mapping is derived
  from `work` BEFORE the rewrite — the reply is keyed on where the
  packet came from, not where it was translated to.

  Returns False when no mapping could be claimed. `work` is then
  untouched and the caller must drop: a translated packet with no
  mapping is a reply delivered to the firewall's own address or into
  another guest's socket, and both used to happen silently.
  """
  if action == ast.Action.SNAT and nat_addr is not None:
    if _snat_is_noop(work, nat_addr):
      return True
    if nat is not None:
      got = nat.install_egress_reply(work, nat_addr, syn)
      if got is None:
        return False
      if work.get("src_port") is not None:
        work["src_port"] = got
    work["src_ip"] = _int_to_ipv4(nat_addr)
  elif action == ast.Action.MASQUERADE:
    masq = nat.masq_ip if nat is not None else None
    if masq is not None:
      if _snat_is_noop(work, masq):
        return True
      got = nat.install_egress_reply(work, masq, syn)
      if got is None:
        return False
      if work.get("src_port") is not None:
        work["src_port"] = got
      work["src_ip"] = _int_to_ipv4(masq)
  elif action == ast.Action.DNAT and nat_addr is not None:
    # `fwl_dnat_ingress` returns before touching the frame for anything
    # that is not TCP or UDP — a destination NAT rewrites a port, and
    # there is none to rewrite. The interpreter rewrote the address
    # anyway, which no corpus case had ever put a packet through.
    if work.get("proto") not in ("tcp", "udp"):
      return True
    if nat is not None and not nat.install_ingress_reply(
        work, nat_addr, nat_port):
      return False
    work["dst_ip"] = _int_to_ipv4(nat_addr)
    if nat_port is not None:
      work["dst_port"] = nat_port
  return True


def _ipv6_to_int(addr: str | int) -> int:
  """Coerce a packet's src_ip6/dst_ip6 to a 128-bit integer.

  The packet dict carries v6 addresses as strings (the raw spelling
  the .pkt builder used). ipaddress.IPv6Address accepts any
  RFC-4291-valid form; canonicality is enforced at parse time on
  the program side, not the packet side.
  """
  if isinstance(addr, int):
    return addr
  return int(ipaddress.IPv6Address(addr))


def _eval_comparison(
  cmp: ast.Comparison, packet: dict[str, Any], ctx: "_Ctx"
) -> bool:
  """Evaluate a `field op operand` comparison.

  Returns False when the field is absent from the packet (e.g. asking
  for a port on an ICMP packet) — matching the spec's "rule does not
  match" semantics for missing fields.
  """
  if cmp.lookup is not None:
    return _eval_ident_compare(cmp, packet, ctx)
  if cmp.field.name == ast.FIELD_CGROUP:
    return _cgroup_in(cmp.operand, packet, ctx)
  if isinstance(cmp.operand, ast.FlowField):
    # False when no record existed: `!=` has nothing to differ from
    # and `==` has nothing to match. The opening packet of a flow
    # defines the baseline rather than tripping rules written on it.
    if not ctx.flow_ok or ctx.flow_record is None:
      return False
    key = ast.FLOW_FIELD_SOURCE[cmp.operand.name].split(".")[-1]
    want = ctx.flow_record.get(key)
    seen = _packet_value(cmp.field.name, packet)
    if want is None or seen is None:
      return False
    return (int(seen) == int(want) if cmp.op == "=="
            else int(seen) != int(want))

  actual = _packet_value(cmp.field.name, packet)
  if actual is None:
    return False

  field_name = cmp.field.name
  op = cmp.op
  operand = cmp.operand

  # Protocol enum
  if field_name == ast.FIELD_PROTO:
    if op == "==":
      return actual == operand.proto.value  # type: ignore[union-attr]
    if op == "!=":
      return actual != operand.proto.value  # type: ignore[union-attr]
    if op == "in":
      return _proto_in_set(actual, operand)

  # IP fields
  if field_name in ast.IP_FIELDS:
    actual_int = _ipv4_to_int(actual)
    if op == "==":
      return actual_int == operand.value  # type: ignore[union-attr]
    if op == "!=":
      return actual_int != operand.value  # type: ignore[union-attr]
    if op == "in":
      return _ip_in_set(actual_int, operand, ctx)

  # IPv6 fields
  if field_name in ast.IP6_FIELDS:
    actual_int = _ipv6_to_int(actual)
    if op == "==":
      return actual_int == operand.value  # type: ignore[union-attr]
    if op == "!=":
      return actual_int != operand.value  # type: ignore[union-attr]
    if op == "in":
      return _ip6_in_set(actual_int, operand, ctx)

  # Port fields, VLAN fields and pkt.ttl — all unsigned integers with
  # identical comparison + range/list membership semantics
  # (FWL_V04_SPEC.md "VLAN 802.1Q / Type rules"). ttl joins them rather
  # than getting a branch of its own: a second copy of six comparison
  # operators is a second place for them to disagree.
  if (field_name in ast.PORT_FIELDS or field_name in ast.VLAN_FIELDS
      or field_name == ast.FIELD_TTL):
    actual_int = int(actual)
    if op == "==":
      return actual_int == operand.value  # type: ignore[union-attr]
    if op == "!=":
      return actual_int != operand.value  # type: ignore[union-attr]
    if op == "<":
      return actual_int < operand.value   # type: ignore[union-attr]
    if op == ">":
      return actual_int > operand.value   # type: ignore[union-attr]
    if op == "<=":
      return actual_int <= operand.value  # type: ignore[union-attr]
    if op == ">=":
      return actual_int >= operand.value  # type: ignore[union-attr]
    if op == "in":
      return _port_in_set(actual_int, operand, ctx)

  # ICMP/ICMPv6 type and code: u8 integer comparisons (mirror ports).
  if field_name in ast.ICMP_FIELDS or field_name in ast.ICMP6_FIELDS:
    actual_int = int(actual)
    if op == "==":
      return actual_int == operand.value  # type: ignore[union-attr]
    if op == "!=":
      return actual_int != operand.value  # type: ignore[union-attr]
    if op == "<":
      return actual_int < operand.value   # type: ignore[union-attr]
    if op == ">":
      return actual_int > operand.value   # type: ignore[union-attr]
    if op == "<=":
      return actual_int <= operand.value  # type: ignore[union-attr]
    if op == ">=":
      return actual_int >= operand.value  # type: ignore[union-attr]
    if op == "in":
      return _port_in_set(actual_int, operand)

  raise NotImplementedError(
    f"interpreter: comparison {field_name} {op} not supported"
  )


def _ip_in_set(ip_value: int, operand: ast.Operand, ctx: "_Ctx") -> bool:
  """Membership test for an IP field's `in` operator."""
  if isinstance(operand, ast.CidrLiteral):
    return _cidr_match(ip_value, operand)
  if isinstance(operand, ast.CidrListLiteral):
    return any(_cidr_match(ip_value, c) for c in operand.items)
  if isinstance(operand, ast.ListLiteral):
    for item in operand.items:
      if isinstance(item, ast.IPv4Literal) and item.value == ip_value:
        return True
    return False
  if isinstance(operand, ast.GeoIp):
    return _geoip_match_v4(ip_value, operand, ctx)
  if isinstance(operand, ast.TableRef):
    return _table_match(ip_value, operand, ctx)
  raise TypeError(f"unexpected operand for ip in: {type(operand).__name__}")


def _cidr_match(ip_value: int, cidr: ast.CidrLiteral) -> bool:
  """True iff `ip_value` falls within the CIDR block."""
  if cidr.bits == 0:
    return True
  mask = ((1 << cidr.bits) - 1) << (32 - cidr.bits)
  return (ip_value & mask) == cidr.prefix


def _ip6_in_set(ip_value: int, operand: ast.Operand, ctx: "_Ctx") -> bool:
  """Membership test for an IPv6 field's `in` operator."""
  if isinstance(operand, ast.Ipv6CidrLiteral):
    return _ipv6_cidr_match(ip_value, operand)
  if isinstance(operand, ast.Ipv6CidrListLiteral):
    return any(_ipv6_cidr_match(ip_value, c) for c in operand.items)
  if isinstance(operand, ast.ListLiteral):
    for item in operand.items:
      if isinstance(item, ast.Ipv6Literal) and item.value == ip_value:
        return True
    return False
  if isinstance(operand, ast.GeoIp):
    return _geoip_match_v6(ip_value, operand, ctx)
  if isinstance(operand, ast.TableRef):
    return _table_match(ip_value, operand, ctx)
  raise TypeError(
    f"unexpected operand for ipv6 in: {type(operand).__name__}"
  )


def _capture_flow(program, packet: dict[str, Any],
                  ctx: "_Ctx") -> None:
  """Read this flow's record, or create it from this packet.

  Lookup FIRST, insert only on a miss -- the same ordering the emitted
  program uses, and for the same reason: the packet that creates the
  record must not also be judged against it.

  `ctx.flow_ok` stays False when there was no record, so every
  comparison against `flow.<field>` is False on a flow's opening
  packet in both directions.
  """
  ctx.flow_ok = False
  ctx.flow_record = None
  if not _uses_flow(program):
    return
  key = (packet.get("src_ip"), packet.get("dst_ip"),
         packet.get("src_port"), packet.get("dst_port"),
         packet.get("proto"))
  if None in key:
    return
  existing = ctx.flow_data.get(key)
  if existing is not None:
    ctx.flow_ok = True
    ctx.flow_record = existing
    return
  ctx.flow_data[key] = {"ttl": packet.get("ttl")}


def _uses_flow(program) -> bool:
  """Does any rule of this unit read `flow.<field>`?

  Walks the condition tree directly: this module has no shared walker
  and adding one for a single predicate would be a second traversal to
  keep in step with the emitter's.
  """
  def walk(node):
    if node is None:
      return False
    if isinstance(node, ast.Comparison):
      return isinstance(node.operand, ast.FlowField)
    if isinstance(node, ast.NotOp):
      return walk(node.inner)
    if isinstance(node, (ast.AndOp, ast.OrOp)):
      return any(walk(o) for o in node.operands)
    return False

  return any(walk(rule.condition)
             for rule in getattr(program, "rules", ()))


class DnsLearned:
  """A `kind = dns` table as this oracle holds it, with its own clock.

  (client, family, address) -> (name class, when it expires). For a
  table an endpoints zone's @tc_egress observes into, the client is
  None: the BPF oracle runs every step on one interface, so the
  endpoint part of the program's key is the same for all of them. For
  one an @xdp block observes into it is the (family, address) the
  response was delivered to, which a read asks with the packet's other
  address. The interpreter has no clock of its own; this one starts
  at 0 and moves by a sequence step's `advance`, as the BPF oracle ages
  the map's expiry times by the same amount. An entry is live while
  `now` is before its expiry -- the program's `now < expires`.

  Kept in the evaluation's `table_data` under the table's name, so a
  sequence's steps, which share that dict, share what was learned.
  """

  def __init__(self):
    self.now = 0.0
    self.entries: dict[tuple, tuple[int, float]] = {}

  def advance(self, seconds: float) -> None:
    """Let `seconds` pass."""
    self.now += seconds

  def learn(self, family: int, addr: int, ident: int, ttl: int,
            client: tuple[int, int] | None = None) -> None:
    """Hold `addr` for this endpoint (or `client`) under `ident` for
    `ttl` seconds; a second answer for it replaces the first, as
    BPF_ANY does."""
    self.entries[(client, family, addr)] = (ident, self.now + ttl)

  def read(self, family: int, addr: int,
           client: tuple[int, int] | None = None) -> int:
    """The class held for `addr`, or IDENT_MISS once it has expired."""
    found = self.entries.get((client, family, addr))
    if found is None or self.now >= found[1]:
      return ast.IDENT_MISS
    return found[0]


def advance_dns(table_data: dict | None, seconds: float) -> None:
  """Move the clock of every DNS-observed table in `table_data`."""
  for value in (table_data or {}).values():
    if isinstance(value, DnsLearned):
      value.advance(seconds)


def _dns_client(packet: dict[str, Any], ctx: "_Ctx",
                family: int) -> tuple[int, int] | None:
  """The client an @xdp block's observe learns for: the response's
  destination as the frame holds it when the rules run, which is after
  the NAT's reverse translation (`_apply_ingress_denat` writes it to
  `ctx.work`)."""
  key = "dst_ip" if family == 4 else "dst_ip6"
  value = ctx.work.get(key, packet.get(key))
  if value is None:
    return None
  if family == 4:
    return (4, _ipv4_to_int(value))
  return (6, _ipv6_to_int(value))


def _observe_dns(rule, packet: dict[str, Any], ctx: "_Ctx") -> None:
  """`observe dns_responses into <t>`: learn what the frame answers.

  The frame is the one the program reads (`_frame`, from the builder);
  `dns_model.parse` is the reference parse. Nothing is learned for a
  name the table's `names` do not class. Each answer is held for its
  own TTL between the table's `ttl_min` and `ttl`, for the endpoint
  or, in an @xdp block, for the client the response is addressed to.
  """
  frame = packet.get("_frame")
  if not frame:
    return
  ref = rule.observe_table
  # The NAT's reverse translation ran before the rules and rewrote the
  # frame the program parses: a DNAT reply's source port among it.
  src_port = ctx.work.get("src_port") if ref.dns_client else None
  resp = dns_model.parse(bytes(frame), src_port=src_port)
  if resp is None:
    return
  client = None
  if ref.dns_client:
    client = _dns_client(packet, ctx, dns_model.frame_family(frame))
    if client is None:
      return
  found = table_entries.lookup(
    ast.TABLE_FQDN_KIND, _resolve_table(ref.names, ctx), resp.name)
  if found is None:
    return
  learned = ctx.table_data.get(ref.resolved)
  if not isinstance(learned, DnsLearned):
    learned = DnsLearned()
    ctx.table_data[ref.resolved] = learned
  ttl_min, ttl_max = ref.ttl
  for ans in resp.answers:
    learned.learn(ans.family, ans.addr, found.value,
                  dns_model.clamp_ttl(ans.ttl, ttl_min, ttl_max), client)


def _bundle_reads_conntrack(program: ast.Program) -> bool:
  """True when some block of the unit, or a helper, reads conntrack."""
  for zp in program.programs:
    if any(_condition_uses_conntrack(r.condition) for r in zp.rules):
      return True
    if zp.function is not None and _stmts_use_conntrack(zp.function.body):
      return True
  return any(_stmts_use_conntrack(h.body) for h in program.helpers)


def box_egress(program: ast.Program, packet: dict[str, Any],
               conntrack: "ConntrackTable",
               table_data: dict[str, Any]) -> None:
  """A packet this box's own stack sends out of an interface the
  bundle's XDP is on, as the bundle's egress tracker meets it.

  An answer of the box's own resolver (FWL_V04_SPEC.md § DNS-observed
  tables, "This box's own resolver") is learned into every table that
  says `box_resolver = true`, for the client it is sent to: the
  frame's destination, as it leaves (nothing translates it). Then,
  when the unit reads conntrack, the flow is tracked
  (`ConntrackTable.egress_track`). The tracker passes every packet.
  """
  refs = ()
  for zp in program.programs:
    if zp.box_dns:
      refs = zp.box_dns
      break
  frame = packet.get("_frame")
  resp = dns_model.parse(bytes(frame)) if refs and frame else None
  if resp is not None:
    family = dns_model.frame_family(frame)
    value = packet.get("dst_ip" if family == 4 else "dst_ip6")
    if value is not None:
      client = ((4, _ipv4_to_int(value)) if family == 4
                else (6, _ipv6_to_int(value)))
      ctx = _Ctx(geoip_data={}, table_data=table_data)
      for ref in refs:
        found = table_entries.lookup(
          ast.TABLE_FQDN_KIND, _resolve_table(ref.names, ctx), resp.name)
        if found is None:
          continue
        learned = table_data.get(ref.resolved)
        if not isinstance(learned, DnsLearned):
          learned = DnsLearned()
          table_data[ref.resolved] = learned
        ttl_min, ttl_max = ref.ttl
        for ans in resp.answers:
          learned.learn(ans.family, ans.addr, found.value,
                        dns_model.clamp_ttl(ans.ttl, ttl_min, ttl_max),
                        client)
  if _bundle_reads_conntrack(program):
    conntrack.egress_track(packet)


def _remember(rule, packet: dict[str, Any], ctx: "_Ctx") -> None:
  """Insert a remembered address into the table this oracle can see.

  The entry is stored as a bare address, which `_resolve_table` reads
  as a /32 or /128 -- so the exact kinds need no second lookup path
  and cannot drift from the prefix one.

  TTL IS NOT MODELLED. This interpreter has no clock, and inventing
  one would make the oracle disagree with the BPF program for reasons
  that are not the policy's semantics. An entry here is live for the
  rest of the scenario, so a differential case that turns on EXPIRY
  cannot be written against this oracle and has to be a timed test on
  hardware. Cases that turn on presence or absence are unaffected,
  which is every case the corpus currently needs.
  """
  name = rule.remember_table.resolved
  value = _packet_value(rule.remember_key.name, packet)
  if value is None:
    return
  if rule.remember_table.family == "ipv6":
    entry = str(ipaddress.IPv6Address(_ipv6_to_int(value)))
  else:
    entry = _int_to_ipv4(_ipv4_to_int(value))
  entries = list(ctx.table_data.get(name, ()))
  if entry in entries:
    return
  entries.append(entry)
  ctx.table_data[name] = entries
  # The resolution cache is keyed per table and would otherwise answer
  # from the set as it stood before this insert.
  ctx._resolved.pop(("tbl", name), None)


def _resolve_table(node: ast.TableRef, ctx: "_Ctx") -> list:
  """Memoised resolution of a table to its parsed entries.

  Looked up by the CANONICAL name, not the one the reference wrote, so
  an alias and its target read the same set — which is what makes the
  alias free rather than a second table. Parsed by `table_entries`,
  the one model every oracle shares, against the declaration's kind
  and value type.

  Entries of the other family are dropped rather than refused: the
  compiler already refuses a source file whose entries do not match
  the declared `kind`, so anything reaching here of the wrong width
  came from a .pkt seed, and the BPF oracle's map would not hold it
  either. Silently agreeing with the map is the behaviour that keeps
  the two oracles comparable.
  """
  key = ("tbl", node.resolved)
  cached = ctx._resolved.get(key)
  if cached is not None:
    return cached
  out = []
  for text in ctx.table_data.get(node.resolved, ()):
    entry = table_entries.parse(node.kind, node.value, text)
    if entry is not None:
      out.append(entry)
  ctx._resolved[key] = out
  return out


def _table_match(value: int, node: ast.TableRef, ctx: "_Ctx") -> bool:
  """Membership of `value` in a table: any covering prefix, or exact.

  A trie answers "is there any covering prefix", so any match wins and
  the longest-prefix rule never changes the ANSWER here — only which
  entry produced it, which membership does not observe.
  """
  found = table_entries.lookup(node.kind, _resolve_table(node, ctx), value)
  return found is not None


def _table_ident(value: int, node: ast.TableRef, ctx: "_Ctx",
                 family: int = 4,
                 client: tuple[int, int] | None = None) -> int:
  """The identity a value table holds for an address, or IDENT_MISS.

  Here the longest-prefix rule DOES change the answer: a /16 mapped to
  one identity with a /32 inside it mapped to another is an ipBlock
  with an `except`, and the kernel's trie returns the /32's value for
  that host. A miss is identity 0, never "no answer".

  A DNS-observed table answers with the class this endpoint (or, keyed
  by client, `client`) learned the address under (`family` says which
  kind of address it is), or 0.
  """
  if node.kind == ast.TABLE_DNS_KIND:
    learned = ctx.table_data.get(node.resolved)
    if not isinstance(learned, DnsLearned):
      return ast.IDENT_MISS
    if node.dns_client and client is None:
      return ast.IDENT_MISS
    return learned.read(family, value, client)
  found = table_entries.lookup(node.kind, _resolve_table(node, ctx), value)
  return ast.IDENT_MISS if found is None else found.value


def _read_ident(
  cmp: ast.Comparison, packet: dict[str, Any], ctx: "_Ctx"
) -> int | None:
  """The identity one read gives: `pkt.endpoint`'s, or `ident(...)`'s
  -- None when the packet carries no such address."""
  if isinstance(cmp.lookup, ast.EndpointRef):
    ident = (ast.IDENT_MISS if ctx.endpoint_ident is None
             else ctx.endpoint_ident)
    _note_ident(ctx, cmp, None, ident)
    return ident
  actual = _packet_value(cmp.field.name, packet)
  if actual is None:
    return None
  if cmp.field.name in ast.IP_FIELDS:
    addr = _ipv4_to_int(actual)
  else:
    addr = _ipv6_to_int(actual)
  if cmp.carried and ctx.carried_ident is not None:
    _note_ident(ctx, cmp, actual, ctx.carried_ident, carried=True)
    return ctx.carried_ident
  ident = _table_ident(addr, cmp.lookup, ctx,
                       4 if cmp.field.name in ast.IP_FIELDS else 6,
                       _ident_client(cmp, packet))
  _note_ident(ctx, cmp, actual, ident)
  return ident


# The address a read of a client-keyed DNS table asks for as the
# client: the packet's other one, of the same family.
_OTHER_ADDRESS = {
  ast.FIELD_SRC_IP: ast.FIELD_DST_IP, ast.FIELD_DST_IP: ast.FIELD_SRC_IP,
  ast.FIELD_SRC_IP6: ast.FIELD_DST_IP6,
  ast.FIELD_DST_IP6: ast.FIELD_SRC_IP6,
}


def _ident_client(cmp: ast.Comparison,
                  packet: dict[str, Any]) -> tuple[int, int] | None:
  """The client a read of a client-keyed DNS table asks with, as the
  packet arrived; None for every other read."""
  if not (isinstance(cmp.lookup, ast.TableRef) and cmp.lookup.dns_client):
    return None
  other = _OTHER_ADDRESS[cmp.field.name]
  value = _packet_value(other, packet)
  if value is None:
    return None
  if other in ast.IP_FIELDS:
    return (4, _ipv4_to_int(value))
  return (6, _ipv6_to_int(value))


def _note_ident(ctx: "_Ctx", cmp: ast.Comparison, address, ident: int,
                carried: bool = False) -> None:
  """Record one identity read in the trace, when there is one."""
  if ctx.trace is None:
    return
  if isinstance(cmp.lookup, ast.EndpointRef):
    read, table = "pkt.endpoint", None
  else:
    read, table = cmp.field.name, cmp.lookup.resolved
  ctx.trace.append({
    "kind": "ident", "rule": ctx.trace_rule, "read": read,
    "table": table, "address": None if address is None else str(address),
    "ident": ident, "carried": carried})


# The IP protocol numbers of the decoded packet's `proto` names.
_PAIR_PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58,
                   "ipv6-frag": 44, "ipv6-hopopt": 0}


def _eval_pair_in(
  node: ast.PairIn, packet: dict[str, Any], ctx: "_Ctx"
) -> bool:
  """`(<local>, <peer>) in <policy table>` (FWL_V04_SPEC.md § Policy
  over identities at scale).

  False when the local read has no address in the packet. A peer read
  without one leaves only the any-peer entry to ask. The protocol is
  the packet's, 0 for a frame that is not IP; the port is its
  destination port where the packet has one this program reads, and
  otherwise unknown -- which only an entry for every port covers.
  """
  local = _read_ident(node.local, packet, ctx)
  if local is None:
    return False
  peer = _read_ident(node.peer, packet, ctx)
  is_ip = (packet.get("src_ip") is not None
           or packet.get("src_ip6") is not None)
  proto = _PAIR_PROTO_NUM.get(packet.get("proto"), 0) if is_ip else 0
  port = packet.get("dst_port")
  port = int(port) if port is not None else None
  found = table_entries.lookup(
    node.table.kind, _resolve_table(node.table, ctx),
    (local, peer, proto, port))
  if ctx.trace is not None:
    ctx.trace.append({
      "kind": "pair", "rule": ctx.trace_rule, "table": node.table.resolved,
      "local": local, "peer": peer, "proto": proto, "port": port,
      "entry": (None if found is None
                else table_entries.policy_key_text(found.key))})
  return found is not None


def _eval_ident_compare(
  cmp: ast.Comparison, packet: dict[str, Any], ctx: "_Ctx"
) -> bool:
  """`ident(<address>, <table>) <op> <operand>`.

  False when the packet carries no such address (a v6 packet asked for
  pkt.src_ip), exactly as every other comparison on that field is; the
  emitted program gates the read on the same parse flag.

  `pkt.endpoint` (IV-A4) is the same comparison over a different read:
  the endpoint map's entry for this interface, gated on nothing,
  because it describes the hook rather than the packet.
  """
  if isinstance(cmp.lookup, ast.EndpointRef):
    ident = (ast.IDENT_MISS if ctx.endpoint_ident is None
             else ctx.endpoint_ident)
    _note_ident(ctx, cmp, None, ident)
  else:
    actual = _packet_value(cmp.field.name, packet)
    if actual is None:
      return False
    if cmp.field.name in ast.IP_FIELDS:
      addr = _ipv4_to_int(actual)
    else:
      addr = _ipv6_to_int(actual)
    if cmp.carried and ctx.carried_ident is not None:
      ident = ctx.carried_ident
      _note_ident(ctx, cmp, actual, ident, carried=True)
    else:
      ident = _table_ident(addr, cmp.lookup, ctx,
                           4 if cmp.field.name in ast.IP_FIELDS else 6,
                           _ident_client(cmp, packet))
      _note_ident(ctx, cmp, actual, ident)
  operand = cmp.operand
  if cmp.op == "==":
    return ident == operand.value  # type: ignore[union-attr]
  if cmp.op == "!=":
    return ident != operand.value  # type: ignore[union-attr]
  if isinstance(operand, ast.TableRef):
    hit = _table_match(ident, operand, ctx)
    if ctx.trace is not None:
      ctx.trace.append({"kind": "member", "rule": ctx.trace_rule,
                        "table": operand.resolved, "value": ident,
                        "hit": hit})
    return hit
  return any(item.value == ident for item in operand.items)  # type: ignore


def _resolve_geoip_v4(node: ast.GeoIp, ctx: "_Ctx") -> list[tuple[int, int]]:
  """Memoised resolution of geoip(...) → list of (prefix, bits) for v4.

  Walks node.codes, looks up each in ctx.geoip_data, parses the
  CIDR strings via ipaddress, retains only IPv4 entries, and stores
  the resolved list keyed by call_index.
  """
  key = ("v4", node.call_index)
  if key in ctx._resolved:
    return ctx._resolved[key]
  prefixes: list[tuple[int, int]] = []
  for code in node.codes:
    for cidr in ctx.geoip_data.get(code, ()):
      net = ipaddress.ip_network(cidr, strict=False)
      if isinstance(net, ipaddress.IPv4Network):
        prefixes.append((int(net.network_address), net.prefixlen))
  ctx._resolved[key] = prefixes
  return prefixes


def _resolve_geoip_v6(node: ast.GeoIp, ctx: "_Ctx") -> list[tuple[int, int]]:
  """Memoised resolution of geoip(...) → list of (prefix, bits) for v6."""
  key = ("v6", node.call_index)
  if key in ctx._resolved:
    return ctx._resolved[key]
  prefixes: list[tuple[int, int]] = []
  for code in node.codes:
    for cidr in ctx.geoip_data.get(code, ()):
      net = ipaddress.ip_network(cidr, strict=False)
      if isinstance(net, ipaddress.IPv6Network):
        prefixes.append((int(net.network_address), net.prefixlen))
  ctx._resolved[key] = prefixes
  return prefixes


def _geoip_match_v4(ip_value: int, node: ast.GeoIp, ctx: "_Ctx") -> bool:
  """LPM lookup over the geoip call's v4 prefix list."""
  for prefix, bits in _resolve_geoip_v4(node, ctx):
    if bits == 0:
      return True
    mask = ((1 << bits) - 1) << (32 - bits)
    if (ip_value & mask) == (prefix & mask):
      return True
  return False


def _geoip_match_v6(ip_value: int, node: ast.GeoIp, ctx: "_Ctx") -> bool:
  """LPM lookup over the geoip call's v6 prefix list."""
  for prefix, bits in _resolve_geoip_v6(node, ctx):
    if bits == 0:
      return True
    mask = ((1 << bits) - 1) << (128 - bits)
    if (ip_value & mask) == (prefix & mask):
      return True
  return False


def _ipv6_cidr_match(ip_value: int, cidr: ast.Ipv6CidrLiteral) -> bool:
  """True iff `ip_value` (128-bit) falls within the IPv6 CIDR block."""
  if cidr.bits == 0:
    return True
  mask = ((1 << cidr.bits) - 1) << (128 - cidr.bits)
  return (ip_value & mask) == cidr.prefix


def _port_in_set(
  port_value: int, operand: ast.Operand, ctx: "_Ctx | None" = None
) -> bool:
  """Membership test for a port field's `in` operator."""
  if isinstance(operand, ast.TableRef):
    return _table_match(port_value, operand, ctx)
  if isinstance(operand, ast.RangeLiteral):
    return operand.lo <= port_value <= operand.hi
  if isinstance(operand, ast.ListLiteral):
    for item in operand.items:
      if isinstance(item, ast.IntLiteral) and item.value == port_value:
        return True
    return False
  raise TypeError(f"unexpected operand for port in: {type(operand).__name__}")


def _proto_in_set(proto_value: int, operand: ast.Operand) -> bool:
  """Membership test for `pkt.proto in [list]`.

  Per the v0.2 spec fix to FWL_V02_SPEC.md:566/:718, a proto-typed LHS
  admits `in` over a list of proto_keyword tokens; the analyzer
  enforces that every list item is a ProtoLiteral, so this only
  needs to handle ListLiteral.
  """
  if isinstance(operand, ast.ListLiteral):
    for item in operand.items:
      if (isinstance(item, ast.ProtoLiteral)
          and item.proto.value == proto_value):
        return True
    return False
  raise TypeError(
    f"unexpected operand for proto in: {type(operand).__name__}"
  )


# --- v0.4 § 6.3 forwarding model -------------------------------------
#
# What happens to a frame AFTER the policy said `redirect to <zone>`:
# which of the zone's interfaces it leaves through, and with which
# Ethernet header. Modelled from the spec's table (§ 6.3 "f routes"),
# with a FIB of its own over the case's `topology:` — never from the
# emitted C, and never by asking the kernel.


@dataclass
class RouteOutcome:
  """Where a redirected frame goes, and what it looks like when it does.

  `action` replaces the program's XDP_REDIRECT when the route lookup
  overrides it (XDP_DROP for an unroutable destination, XDP_PASS for an
  unresolved neighbour or an expiring TTL). `egress` names every
  interface the frame is transmitted on — one for a route, possibly
  several for a frame bridged into a zone of several interfaces, none
  when it is not transmitted at all. `rewrite` holds the header fields
  a route changed (eth_src, eth_dst, ttl); empty when the frame leaves
  as it arrived. `stats` are the `fwl_route_stats` slots the forward
  incremented, by name.
  """
  action: XdpAction
  egress: tuple[str, ...] = ()
  rewrite: dict[str, Any] = field(default_factory=dict)
  stats: dict[str, int] = field(default_factory=dict)


# The kernel route types `bpf_fib_lookup` reports as droppable.
_FIB_DROP_KINDS = frozenset({"blackhole", "unreachable", "prohibit"})


def _fib_lookup(
  net: topo.Topology, dst: ipaddress.IPv4Address,
) -> tuple[str, str | None, ipaddress.IPv4Address | None]:
  """Longest-prefix match over the connected and declared routes.

  Returns (result, egress interface, next hop) where result is
  "success", "no_neigh", one of `_FIB_DROP_KINDS`, or "not_fwded"
  (no route, or a destination the box itself owns). The next hop is the
  gateway of a `via` route and the destination itself when it is on a
  connected network — the distinction the kernel reports in
  `fib.ipv4_dst`.
  """
  if not net.forwarding:
    return "not_fwded", None, None
  best: tuple[int, str, Any] | None = None
  for i in net.interfaces:
    if i.addr is None:
      continue
    if dst == i.addr.ip or dst == i.addr.network.broadcast_address:
      # A local or broadcast route: the kernel does not forward it.
      return "not_fwded", None, None
    if dst in i.addr.network:
      plen = i.addr.network.prefixlen
      if best is None or plen > best[0]:
        best = (plen, "connected", i)
  for r in net.routes:
    if dst in r.dst and (best is None or r.dst.prefixlen > best[0]):
      best = (r.dst.prefixlen, "route", r)
  if best is None:
    return "not_fwded", None, None
  _, how, what = best
  if how == "connected":
    egress, hop = what.name, dst
  elif what.kind in _FIB_DROP_KINDS:
    return what.kind, None, None
  else:
    hop = what.via
    egress = next(
      i.name for i in net.interfaces
      if i.addr is not None and hop in i.addr.network
    )
  for nb in net.neighbours:
    if nb.iface == egress and nb.ip == hop:
      return "success", egress, hop
  return "no_neigh", egress, hop


def forward_redirect(
  packet: dict[str, Any],
  net: topo.Topology,
  members: list[str],
  declared: int,
) -> RouteOutcome:
  """Forward a frame the policy redirected into a zone (v0.4 § 6.3).

  `packet` is the frame as the policy left it (post-NAT addresses).
  `members` are the zone's interfaces this box has, in declared order
  (`topology.zone_members`) — the daemon's devmap. `declared` is how
  many interfaces the zone declares.

  A routed frame leaves through the ONE interface the FIB chose, which
  must be a member: the MACs written are that segment's. A bridged
  frame leaves with the header it arrived with — through the zone's
  only interface, or, for a zone declaring several, through every
  member but the one it arrived on (§ 6.3, "Bridged into a zone of
  several interfaces").
  """
  stats: dict[str, int] = {}

  def bump(name: str) -> None:
    stats[name] = stats.get(name, 0) + 1

  def bridged() -> RouteOutcome:
    bump("bridged")
    if declared > 1:
      out = tuple(m for m in members if m != net.ingress)
    else:
      out = tuple(members[:1])
    return RouteOutcome(XdpAction.REDIRECT, egress=out, stats=stats)

  # Nothing known about the zone, or not an untagged IPv4 frame with a
  # readable header. The datapath routes IPv6 too (`fwl_route_l2_v6`),
  # but a topology states no IPv6 address or route, so its FIB has no
  # IPv6 answer and the frame is bridged there as it is here.
  if not members or "dst_ip" not in packet or "vlan_id" in packet:
    return bridged()
  result, egress, hop = _fib_lookup(
    net, ipaddress.IPv4Address(packet["dst_ip"])
  )
  if result in _FIB_DROP_KINDS:
    bump("no_route")
    return RouteOutcome(XdpAction.DROP, stats=stats)
  if result == "no_neigh":
    bump("no_neigh")
    return RouteOutcome(XdpAction.PASS, stats=stats)
  if result != "success":
    return bridged()
  if egress not in members:
    bump("off_zone")
    return bridged()
  ttl = int(packet.get("ttl", 64))
  if ttl <= 1:
    bump("ttl")
    return RouteOutcome(XdpAction.PASS, stats=stats)
  bump("routed")
  neighbour = next(
    nb for nb in net.neighbours if nb.iface == egress and nb.ip == hop
  )
  return RouteOutcome(
    XdpAction.REDIRECT, egress=(egress,), stats=stats,
    rewrite={
      "eth_dst": neighbour.mac,
      "eth_src": net.interface(egress).mac,
      "ttl": ttl - 1,
    },
  )


# --- Per-endpoint anti-spoofing model --------------------------------
#
# What a pod may send from, modelled from the spec (FWL_V04_SPEC.md §
# Source addresses) over the decoded frame and the addresses `fd`
# recorded for the endpoint, never from the emitted C. The slot names
# are the `fwl_ep_guard` slots.

_ETH_P_ARP = 0x0806


def _source_checked(program: ast.Program) -> bool:
  """Whether the block is a @tc_ingress of a source-checked zone.

  `program` is a one-block Program or, from the cross-zone runner, a
  bare ZoneProgram, which carries no declarations and so no check.
  """
  hook = program.hook
  if hook.kind != ast.HOOK_TC_INGRESS:
    return False
  decl = next((e for e in getattr(program, "endpoints", ())
               if e.name == hook.interface), None)
  return decl is not None and decl.source_check


def check_endpoint_source(packet: dict[str, Any],
                          addrs: tuple | None) -> str | None:
  """The guard slot a pod's frame is dropped under, or None to pass it.

  `addrs` are the endpoint's recorded addresses (ipaddress objects or
  strings); None or empty is an endpoint with none. Passes:

    * IPv4 from a recorded address;
    * ARP whose sender is a recorded IPv4 address or 0.0.0.0;
    * IPv6 from a recorded address; from fe80::/10 only to fe80::/10 or
      ff00::/8; from :: only as a neighbour solicitation (ICMPv6 135);

  and drops a VLAN-tagged frame, a frame that is none of those three,
  and one whose header did not parse (slot l2).
  """
  mine = {ipaddress.ip_address(str(a)) for a in (addrs or ())}
  if "vlan_id" in packet:
    return "l2"
  if "src_ip" in packet:
    ok = ipaddress.ip_address(packet["src_ip"]) in mine
    return None if ok else "src4"
  if "src_ip6" in packet:
    src = ipaddress.IPv6Address(packet["src_ip6"])
    dst = ipaddress.IPv6Address(packet["dst_ip6"])
    if src.is_link_local:
      to_link = dst.is_link_local or dst.is_multicast
      return None if to_link else "src6"
    if src.is_unspecified:
      dad = (packet.get("proto") == "icmp6"
             and packet.get("icmp6_type") == 135)
      return None if dad else "src6"
    return None if src in mine else "src6"
  if packet.get("ether_type") == _ETH_P_ARP:
    spa = packet.get("arp_spa")
    if spa is None:
      return "arp"
    sender = ipaddress.IPv4Address(spa)
    probe = sender == ipaddress.IPv4Address(0)
    return None if probe or sender in mine else "arp"
  return "l2"


# --- IV-A3 delivery model --------------------------------------------
#
# What happens to a packet AFTER a @tc_ingress policy said `redirect to
# <endpoints zone>`: which local endpoint it is delivered to, and with
# which header -- or that it goes to the stack instead. Modelled from
# the spec (FWL_V04_SPEC.md § Forwarding to endpoints) over the case's
# `endpoints:` block, never from the emitted C.


@dataclass
class DeliveryOutcome:
  """Where an admitted packet goes, and what it looks like when it does.

  `action` is REDIRECT when the packet is delivered and PASS when it
  is handed to the stack. `delivered_to` names the endpoint's
  interface, or None. `rewrite` holds the header fields delivery
  changed (eth_dst, eth_src, and ttl or hop_limit). `stats` are the
  `fwl_ep_stats` slots the delivery incremented, by name.
  """
  action: XdpAction
  delivered_to: str | None = None
  rewrite: dict[str, Any] = field(default_factory=dict)
  stats: dict[str, int] = field(default_factory=dict)


def deliver_to_endpoint(packet: dict[str, Any], endpoints,
                        zone: str) -> DeliveryOutcome:
  """Deliver a packet the policy redirected into endpoints zone `zone`.

  `packet` is the frame's decoded fields; `endpoints` the local
  endpoints (`endpoint_addrs.Endpoint`, zones resolved). The packet is
  delivered when its destination address belongs to an endpoint of
  `zone` and its TTL (hop limit) would survive one more hop; it is
  then re-addressed as a router re-addresses a frame: the endpoint's
  MAC as destination, the node's side of its veth as source, TTL one
  less. Anything else -- no owner, another zone's endpoint, an
  expiring TTL, a tagged or non-IP frame -- is the stack's.
  """
  def stack(stat: str) -> DeliveryOutcome:
    return DeliveryOutcome(XdpAction.PASS, stats={stat: 1})

  if "vlan_id" in packet:
    return stack("not_ip")
  if "dst_ip" in packet:
    dst = ipaddress.ip_address(packet["dst_ip"])
    hop_field, hops = "ttl", int(packet.get("ttl", 64))
  elif "dst_ip6" in packet:
    dst = ipaddress.ip_address(packet["dst_ip6"])
    hop_field, hops = "hop_limit", int(packet.get("hop_limit", 64))
  else:
    return stack("not_ip")
  owner = next((e for e in endpoints if dst in e.addrs), None)
  if owner is None or owner.zone != zone:
    return stack("miss")
  if hops <= 1:
    return stack("ttl")
  return DeliveryOutcome(
    XdpAction.REDIRECT, delivered_to=owner.ifname,
    rewrite={"eth_dst": owner.mac, "eth_src": owner.host_mac,
             hop_field: hops - 1},
    stats={"delivered": 1},
  )


# --- Services model ---------------------------------------------------
#
# What an endpoints zone with `services = <table>` does around its
# policy (FWL_V04_SPEC.md § Services), from the spec and
# `service_lb` -- the selection definition `fd` fills the program's
# table with -- never from the emitted C. The two flow maps are state
# the program writes, so they are modelled as written, not only read.


@dataclass
class ServiceState:
  """`fwl_svc_fwd` and `fwl_svc_rev`, as the programs leave them.

  Keys are flows `(src, dst, sport, dport, proto)` of host-order ints.
  `fwd` maps a client's flow to a frontend to `(backend ip, backend
  port, service number)`; `rev` maps the reply's flow to a
  `service_lb.Rev`: the frontend ip and port, hairpin, and the flow's
  state and age, which say whether the entry still lives. `aff` is
  `fwl_svc_aff` and `fwl_svc6_aff`: (service number, client) ->
  `service_lb.Affine`,
  each entry's age in seconds since its client was last seen.
  `frags` is `fwl_frag`, which both translations read through: (family,
  source, destination, identification, protocol) -> a first fragment's
  (source port, destination port, ICMP type) (`frag_view`).
  """
  fwd: dict = field(default_factory=dict)
  rev: dict = field(default_factory=dict)
  aff: dict = field(default_factory=dict)
  frags: dict = field(default_factory=dict)
  # `fwl_svc_port` / `fwl_svc6_port`: a direct flow, as the client sent
  # it, -> the source port it leaves with (§ Services, "A 4-tuple two
  # flows would share").
  ports: dict = field(default_factory=dict)
  # Not a map: the TCP sockets of the node's own network namespace
  # (`node_sockets.NodeSocket`), which a `snat_remote` zone looks a
  # 4-tuple up in (`fwl_svc_sk_held`). The case's `node_sockets`.
  sockets: tuple = ()


@dataclass
class ServiceOutcome:
  """What translation did to one packet at @tc_ingress.

  `action` is a verdict that ends the program before any rule (DROP for
  a frontend with no backend, REDIRECT for a hairpin handed back to the
  pod), or None to go on to the policy with `packet`. `rewrite` holds
  the header fields the translation changed; `stats` the
  `fwl_svc_stats` slots it moved, by name.
  """
  packet: dict[str, Any]
  action: XdpAction | None = None
  rewrite: dict[str, Any] = field(default_factory=dict)
  stats: dict[str, int] = field(default_factory=dict)


# IP fragments (FWL_V04_SPEC.md § Fragments): what a translation reads of
# a fragment. Every step of both translations reads a packet through
# `frag_view`, as every parse of the program reads through `fwl_frag4`
# / `fwl_frag6`, and shows what it rewrote through `frag_result`.

_FRAG_PROTOS = frozenset({"tcp", "udp", "icmp", "icmp6"})
_PORT_KEYS = ("src_port", "dst_port")


def frag_view(packet: dict[str, Any],
              frags: dict) -> tuple[dict[str, Any], bool]:
  """The packet as a translation reads it, and whether it is a later
  fragment.

  Anything that is no fragment is returned as it is. A first fragment's
  transport bytes are remembered in `frags`, keyed by family, both
  addresses, the identification and the protocol; a later fragment is
  given its first fragment's. Either is read with its upper-layer
  protocol and its ports (or ICMP type), which the rules do not see in
  an IPv6 fragment or a later one. A later fragment whose first was not
  seen, and an ICMP error that is a fragment, are returned as they are,
  which no translation reads.
  """
  fid = packet.get("_frag_id")
  proto = packet.get("_frag_proto")
  if fid is None or "vlan_id" in packet or proto not in _FRAG_PROTOS:
    return packet, False
  if packet.get("_ext6"):
    # The translations read a fragment header straight after the fixed
    # header, and no other extension header (`fwl_frag6`).
    return packet, False
  v6 = packet.get("ether_type") == 0x86DD
  if v6:
    src, dst = (_ipv6_to_int(packet["src_ip6"]),
                _ipv6_to_int(packet["dst_ip6"]))
  elif packet.get("_ihl", 5) != 5:
    return packet, False
  else:
    src, dst = (_ipv4_to_int(packet["src_ip"]),
                _ipv4_to_int(packet["dst_ip"]))
  key = (6 if v6 else 4, src, dst, fid, proto)
  later = packet.get("_frag_offset", 0) != 0
  if later:
    l4 = frags.get(key)
  else:
    l4 = packet.get("_frag_l4")
    if l4 is not None:
      frags[key] = l4
  if l4 is None:
    return packet, False
  sport, dport, icmp_type = l4
  view = {**packet, "proto": proto}
  if proto == "icmp":
    if icmp_type in _ICMP_ERROR_TYPES:
      return packet, False
    view["icmp_type"] = icmp_type
  elif proto == "icmp6":
    if icmp_type is None or icmp_type < 128:
      return packet, False
    view["icmp6_type"] = icmp_type
  else:
    view["src_port"] = sport
    view["dst_port"] = dport
  return view, later


def frag_result(work: dict[str, Any], view: dict[str, Any], later: bool,
                packet: dict[str, Any],
                rewrite: dict[str, Any]) -> tuple[dict, dict]:
  """What a translation of `view` (read from `work`) did, as the frame
  shows it: (the packet the next step and the rules read, the rewrite
  the frame carries).

  For anything that is no fragment, the translation's own `packet` and
  `rewrite`. A later fragment has no ports to rewrite. And the rules
  read a fragment as `work` with the rewritten addresses, and a first
  fragment, of either family, with the rewritten ports (the prelude
  reads through an IPv6 fragment header, FWL_V04_SPEC.md §
  Parse-through).
  """
  if view is work:
    return packet, rewrite
  if later:
    rewrite = {k: v for k, v in rewrite.items() if k not in _PORT_KEYS}
  out = {**work, **rewrite}
  if not later and work.get("_frag_l4") is not None:
    # The first fragment's header now carries the rewritten ports, which
    # is what the next step reads there.
    sport, dport, icmp_type = work["_frag_l4"]
    out["_frag_l4"] = (rewrite.get("src_port", sport),
                       rewrite.get("dst_port", dport), icmp_type)
    # And what the rules read of it (`frag_rules_view`).
    fields = dict(work.get("_frag_fields") or {})
    fields.update({k: v for k, v in rewrite.items()
                   if k in _PORT_KEYS and k in fields})
    out["_frag_fields"] = fields
  return out, rewrite


# The rules' half of `fwl_frag` (FWL_V04_SPEC.md § IP fragments, "The
# rules"): in a tc block, what the rules read of a first fragment that
# they admitted is remembered under the addresses they read it with, in
# entries of their own (`_FRAG_RULES` in the key), and a later fragment
# of that datagram is read with it -- ports, TCP flags, ICMP type and
# code. Nothing else is: a later fragment whose first was not admitted
# here, or not seen, reads no transport field, as the prelude's
# tiny-fragment rule has it.

_FRAG_RULES = "rules"
# A first fragment's transport header is remembered only when it is
# whole: a TCP first fragment too short for its flags is not.
_FRAG_RULES_PROTOS = frozenset({"tcp", "udp", "icmp", "icmp6"})


def frag_rules_view(packet: dict[str, Any],
                    frags: dict) -> tuple[dict[str, Any], tuple | None]:
  """The packet as a tc block's rules read it, and what an admit of it
  remembers: (key, fields), or None.

  Anything that is no fragment, a tagged frame, an IPv4 header with
  options and a frame the prelude does not read as IP (`proto` gone) is
  returned as it is. An IPv6 fragment is read through its fragment
  header: its protocol is the upper layer's, and a first fragment's
  transport header is read behind it. A first fragment's transport
  fields are what an admit remembers; a later fragment is given those
  of its datagram's first, when they were remembered, and otherwise
  reads none.
  """
  fid = packet.get("_frag_id")
  proto = packet.get("_frag_proto")
  if fid is None or "vlan_id" in packet or "proto" not in packet:
    return packet, None
  if packet.get("_ext6"):
    # Noted and looked up only behind a fragment header straight after
    # the fixed header (`fwl_frag_note`, `fwl_frag_rules6`); the prelude
    # reads a first fragment's transport header itself.
    return packet, None
  v6 = packet.get("ether_type") == 0x86DD
  if v6:
    if packet.get("src_ip6") is None or packet.get("dst_ip6") is None:
      return packet, None
    src, dst = (_ipv6_to_int(packet["src_ip6"]),
                _ipv6_to_int(packet["dst_ip6"]))
  elif packet.get("_ihl", 5) != 5:
    return packet, None
  else:
    src, dst = (_ipv4_to_int(packet["src_ip"]),
                _ipv4_to_int(packet["dst_ip"]))
  view = dict(packet)
  if v6:
    view["proto"] = proto
  key = (_FRAG_RULES, 6 if v6 else 4, src, dst, fid, proto)
  if packet.get("_frag_offset", 0) == 0:
    fields = dict(packet.get("_frag_fields") or {})
    view.update(fields)
    first = v6 or packet.get("_frag_more", True)
    whole = proto in _FRAG_RULES_PROTOS and (
      proto != "tcp" or "syn" in fields)
    return view, ((key, fields) if first and whole else None)
  got = frags.get(key)
  if got is not None:
    view.update(got)
  return view, None


def _service_decl(program) -> "ast.EndpointsDecl | None":
  """The endpoints declaration of a tc block whose zone has Services."""
  hook = program.hook
  if not hook.is_tc:
    return None
  return next((e for e in getattr(program, "endpoints", ())
               if e.name == hook.interface and e.services is not None),
              None)


def _service_slots(program, decl, v6: bool = False) -> int:
  """The selection table size the frontend table declares."""
  ref = decl.services6 if v6 else decl.services
  t = next(t for t in program.tables if t.name == ref.resolved)
  return t.slots


def _svc_flow(packet: dict[str, Any]) -> tuple | None:
  """The flow translation reads, or None for a frame it leaves alone:
  anything but untagged IPv4 TCP or UDP with no options and both
  ports."""
  if "vlan_id" in packet:
    return None
  if packet.get("ether_type") not in (None, 0x0800):
    return None
  proto = service_lb.PROTOS.get(packet.get("proto"))
  if proto is None or packet.get("_ihl", 5) != 5:
    return None
  if (packet.get("src_ip") is None or packet.get("dst_ip") is None
      or packet.get("src_port") is None
      or packet.get("dst_port") is None):
    return None
  return (_ipv4_to_int(packet["src_ip"]), _ipv4_to_int(packet["dst_ip"]),
          int(packet["src_port"]), int(packet["dst_port"]), proto)


def _svc6_flow(packet: dict[str, Any]) -> tuple | None:
  """The IPv6 flow translation reads, or None: anything but untagged
  IPv6 whose next header is TCP or UDP, with both ports. Addresses are
  `ipaddress.IPv6Address`, as `service_lb` keys an IPv6 flow."""
  if "vlan_id" in packet or packet.get("ether_type") != 0x86DD:
    return None
  if packet.get("_ext6"):
    # An extension header other than a lone fragment header: the
    # translation does not read past it (`fwl_frag6`).
    return None
  proto = service_lb.PROTOS.get(packet.get("proto"))
  if proto is None:
    return None
  if (packet.get("src_ip6") is None or packet.get("dst_ip6") is None
      or packet.get("src_port") is None
      or packet.get("dst_port") is None):
    return None
  return (ipaddress.IPv6Address(_ipv6_to_int(packet["src_ip6"])),
          ipaddress.IPv6Address(_ipv6_to_int(packet["dst_ip6"])),
          int(packet["src_port"]), int(packet["dst_port"]), proto)


def _svc_entries(table_data, ref: ast.TableRef) -> list:
  out = []
  for text in table_data.get(ref.resolved, ()):
    e = table_entries.parse(ref.kind, ref.value, text)
    if e is not None:
      out.append(e)
  return out


def _svc_origin(table_data, ref, front, number: int, src: int):
  """The number a frontend's flow from `src` reaches, or None.

  A frontend whose value carries `+origins` is classified by its
  table's origins: the longest prefix of `number` covering the source
  gives the number whose backends are chosen from, and a source none
  covers is refused (None). Without the flag, `number` itself.
  """
  if not front.value & service_lb.ORIGINS_FLAG:
    return number
  if ref is None or not ref.name:
    return None
  hit = table_entries.lookup(ref.kind, _svc_entries(table_data, ref),
                             (number, int(src)))
  return None if hit is None else hit.value & service_lb.NUMBER_MAX


def _svc_timeout(table_data, ref, front: int) -> int | None:
  """The affinity timeout of the frontend numbered `front`, in seconds,
  or None: the frontend table names no affinity table, or the table
  has no entry for that number (affinity is then the stateless
  hash)."""
  if ref is None or not ref.name:
    return None
  hit = table_entries.lookup("affinity", _svc_entries(table_data, ref),
                             front)
  return None if hit is None else hit.value


def _svc_choose(state, table_data, ref, front_value: int, number: int,
                src, dst, sport: int, dport: int, proto: int,
                backends: set, slots: int):
  """A new flow's backend (`fwl_svc_choose`): the stateless selection,
  or under ClientIP affinity with a timeout the client's remembered
  backend or a new one (`service_lb.affine_select`)."""
  affinity = bool(front_value & service_lb.AFFINITY_FLAG)
  table = service_lb.population(backends, slots)
  timeout = (_svc_timeout(table_data, ref,
                          front_value & service_lb.NUMBER_MAX)
             if affinity else None)
  if timeout is None:
    return service_lb.select(table, src, dst, sport, dport, proto,
                             affinity)
  return service_lb.affine_select(state.aff, number, src, timeout, table,
                                  backends, dst, dport, proto)


def _svc_reject(packet: dict[str, Any]) -> ServiceOutcome:
  """A frontend with no backend, from a pod: ICMP port unreachable from
  the frontend, carrying the refused packet's header, handed back into
  the pod (REDIRECT), as kube-proxy's REJECT answers."""
  rewrite = {
    "proto": "icmp", "icmp_type": 3, "icmp_code": 3,
    "src_ip": packet["dst_ip"], "dst_ip": packet["src_ip"],
    "inner_src_ip": packet["src_ip"], "inner_dst_ip": packet["dst_ip"],
    "inner_src_port": int(packet["src_port"]),
    "inner_dst_port": int(packet["dst_port"]),
  }
  out = {k: v for k, v in packet.items()
         if k not in ("src_port", "dst_port")}
  return ServiceOutcome(packet={**out, **rewrite},
                        action=XdpAction.REDIRECT, rewrite=rewrite,
                        stats={"no_backend": 1})


def _svc6_reject(packet: dict[str, Any]) -> ServiceOutcome:
  """An IPv6 frontend with no backend, from a pod: ICMPv6 destination
  unreachable, port unreachable (1/4) from the frontend, carrying the
  refused packet's header, handed back into the pod (REDIRECT)."""
  rewrite = {
    "proto": "icmp6", "icmp6_type": 1, "icmp6_code": 4,
    "src_ip6": str(ipaddress.IPv6Address(_ipv6_to_int(packet["dst_ip6"]))),
    "dst_ip6": str(ipaddress.IPv6Address(_ipv6_to_int(packet["src_ip6"]))),
    "inner_src_ip6": str(ipaddress.IPv6Address(
      _ipv6_to_int(packet["src_ip6"]))),
    "inner_dst_ip6": str(ipaddress.IPv6Address(
      _ipv6_to_int(packet["dst_ip6"]))),
    "inner_src_port": int(packet["src_port"]),
    "inner_dst_port": int(packet["dst_port"]),
  }
  out = {k: v for k, v in packet.items()
         if k not in ("src_port", "dst_port")}
  return ServiceOutcome(packet={**out, **rewrite},
                        action=XdpAction.REDIRECT, rewrite=rewrite,
                        stats={"no_backend": 1})


def _svc_tcp_flags(packet: dict[str, Any]) -> int:
  """The TCP flags byte a translation reads (`fwl_svc_tcp_flags`): 0
  for UDP and for a later fragment, which has no transport header. A
  first fragment's are read behind its fragment header."""
  if packet.get("proto") != "tcp" or packet.get("_frag_offset", 0):
    return 0
  fields = {**(packet.get("_frag_fields") or {}), **packet}
  return sum(bit for name, bit in (("fin", 0x01), ("syn", 0x02),
                                   ("rst", 0x04), ("ack", 0x10))
             if fields.get(name))


def _svc_syn(flags: int) -> bool:
  """A SYN without ACK: a connection opened."""
  return flags & 0x12 == 0x02


def _svc_ct_held(ct: "ConntrackTable | None", flow: tuple) -> bool:
  """`fwl_svc_ct_held`: whether the node's conntrack holds a flow on
  `flow` (client -> backend, as it would leave) that has not closed --
  a direct flow no reverse entry names. False without conntrack in the
  object (`ct` None) or for its family."""
  if ct is None:
    return False
  src, dst, sport, dport, proto = flow
  name = service_lb.PROTO_NAMES[proto]
  st = ct.entries().get((name, src, dst, sport, dport))
  if st is None:
    return False
  return not (name == "tcp" and (
    st & CT_RESET or st & (CT_FIN_FORWARD | CT_FIN_REVERSE)
    == CT_FIN_FORWARD | CT_FIN_REVERSE))


def _svc_ct_opened(ct: "ConntrackTable | None", flow: tuple) -> bool:
  """`fwl_svc_ct_opened`: whether the node's conntrack holds a TCP
  connection on `flow` whose opener went on past its SYN (`opening`
  cleared). False without conntrack in the object."""
  if ct is None:
    return False
  src, dst, sport, dport, proto = flow
  name = service_lb.PROTO_NAMES[proto]
  st = ct.entries().get((name, src, dst, sport, dport))
  return st is not None and name == "tcp" and not st & CT_OPENING


def _svc_sk_held(state: ServiceState, flow: tuple) -> bool:
  """`fwl_svc_sk_held`: whether a TCP socket of the node's own owns
  `flow` (client, backend, client port, backend port, proto) as it
  arrives. Only TCP sockets are looked up."""
  src, dst, sport, dport, proto = flow
  return (proto == service_lb.PROTOS["tcp"]
          and node_sockets.held(state.sockets, src, sport, dst, dport))


def _svc_pick(state: ServiceState, flow: tuple, rk: tuple,
              ct) -> int | None:
  """`fwl_svc_pick`: the first of the source ports `flow` may be given
  (`service_lb.move_candidates`) whose reply tuple -- `rk` with that
  port -- no live flow holds, neither a recorded one nor one the node's
  conntrack has; None when all are held."""
  b, c, bport, _, proto = rk
  for p in service_lb.move_candidates(flow):
    ent = state.rev.get((b, c, bport, p, proto))
    if ent is not None and service_lb.rev_held(proto, ent):
      continue
    if _svc_ct_held(ct, (c, b, p, bport, proto)):
      continue
    return p
  return None


# What `_svc_direct` and `_svc_record` return for a flow's opening
# packet that a `snat_remote` zone drops: the tuple is held at this node.
SVC_HELD = -1


def _svc_direct(state: ServiceState, flow: tuple, flags: int,
                dsr: bool = False, moves: bool = False,
                ct=None, hold: bool = False) -> tuple[int | None, dict]:
  """`fwl_svc_direct`: a packet to no frontend. Returns the source port
  it leaves with when that is not its own, and the stats it moved.

  In a zone that moves flows (`moves`: every Services zone but a
  `snat_remote` one), a direct flow given another port before keeps
  it: its replies are recorded under that port, refreshed or written
  anew as a Service flow's are, until an opening packet -- a TCP SYN,
  any UDP datagram -- finds its entry ended, which forgets it and
  decides anew. A packet that opens a flow on a tuple a live Service
  flow (or another moved flow) holds is given the first free port
  (`_svc_pick`) and counted `moved`; with none free, `clash`, and the
  tuple is taken as below.

  A packet that opens a flow on a tuple whose reply a flow recorded
  that holds it no longer (or, with no free port, still does) takes
  that tuple: that reverse entry goes.

  In a zone that moves nothing (`snat_remote`), a packet to an address
  of this node's (`hold`) that opens a flow on a tuple a live flow holds
  is dropped (SVC_HELD), counted `clash`: the older flow keeps it.

  In a zone with `dsr`, a TCP segment that opens nothing, on a tuple
  whose live reverse entry a direct server return option wrote, is a
  packet of that flow: it refreshes the entry with what it shows."""
  src, dst, sport, dport, proto = flow
  tcp = proto == service_lb.PROTOS["tcp"]
  if tcp and not _svc_syn(flags) and dsr:
    key = (dst, src, dport, sport, proto)
    ent = state.rev.get(key)
    if ent is not None and ent.dsr and service_lb.rev_live(proto, ent):
      state.rev[key] = service_lb.rev_touch(
        ent, service_lb.rev_shows(proto, flags, False))
    return None, {}
  opens = not tcp or _svc_syn(flags)
  shows = service_lb.rev_shows(proto, flags, False)
  if moves and flow in state.ports:
    to = state.ports[flow]
    rk = (dst, src, dport, to, proto)
    ent = state.rev.get(rk)
    mine = (ent is not None and ent.direct and ent.state is not None
            and (ent.addr, ent.port, ent.moved_from) == (dst, dport, sport))
    if not opens or (mine and service_lb.rev_held(proto, ent)):
      if mine and not _svc_syn(flags) and service_lb.rev_live(proto, ent):
        state.rev[rk] = service_lb.rev_touch(ent, shows)
      else:
        state.rev[rk] = service_lb.Rev(dst, dport, False, shows, 0.0,
                                       False, sport, True)
      return to, {}
    # An opening packet on a mapping that has ended: forgotten, and the
    # flow decided anew.
    del state.ports[flow]
    if mine:
      del state.rev[rk]
  if not opens:
    return None, {}
  key = (dst, src, dport, sport, proto)
  ent = state.rev.get(key)
  if ent is None or ent.hairpin:
    return None, {}
  stats: dict[str, int] = {}
  if moves and service_lb.rev_held(proto, ent):
    to = _svc_pick(state, flow, key, ct)
    if to is not None:
      state.ports[flow] = to
      state.rev[(dst, src, dport, to, proto)] = service_lb.Rev(
        dst, dport, False, shows, 0.0, False, sport, True)
      return to, {"moved": 1}
    stats["clash"] = 1
  elif hold and service_lb.rev_held(proto, ent):
    return SVC_HELD, {"clash": 1}
  del state.rev[key]
  return None, stats


def _svc_keeps(state: ServiceState, flow: tuple, be_ip, be_port: int,
               alive: bool, flags: int, moved: int = 0) -> bool:
  """`fwl_svc_keeps`: whether `flow` keeps the backend `be_ip:be_port`
  it was given, from `moved` when it was given another port; `alive`:
  the backend is still in the backend table.

  A backend still there is kept, except by a SYN on a tuple whose last
  connection to it is over -- closed, or past its lifetime --, a new
  flow chosen for afresh. A backend that has left is kept by an
  established TCP connection, as kube-proxy's conntrack keeps it: a
  packet that is no SYN, of a flow whose reverse entry is this
  frontend's and still lives. UDP, a SYN, or an ended flow is chosen
  for afresh, as kube-proxy clears a removed endpoint's UDP entries."""
  src, dst, sport, dport, proto = flow
  if proto != service_lb.PROTOS["tcp"]:
    return alive
  syn = _svc_syn(flags)
  if alive and not syn:
    return True
  if not alive and syn:
    return False
  hairpin = be_ip == src
  ent = state.rev.get((be_ip, dst if hairpin else src, be_port,
                       sport if hairpin or not moved else moved, proto))
  if alive:
    # An entry with no lifetime is from before lifetimes: not over.
    return (ent is None or ent.state is None
            or (not service_lb.rev_closed(proto, ent.state)
                and service_lb.rev_live(proto, ent)))
  return (ent is not None and ent.addr == dst and ent.port == dport
          and service_lb.rev_live(proto, ent))


def _svc_record(state: ServiceState, flow: tuple, be_ip, be_port: int,
                hairpin: bool, flags: int, moved: int, fresh: bool,
                moves: bool, ct, hold: bool = False,
                node: bool = False) -> tuple[int, dict]:
  """The reply's tuple recorded, for client flow `flow` given backend
  `be_ip:be_port` and leaving from port `moved` (0: its own): a live
  entry of this flow refreshed, and a SYN, no entry, an ended one or
  another's written anew. Returns the port the flow leaves with (0:
  its own) and the stats moved.

  Before an entry is written anew for a packet that opens a flow (a TCP
  SYN, any UDP datagram), in a zone that moves flows (`moves`), the
  tuple is looked at: held by another live flow -- a recorded one, or,
  with no entry at all and a backend just chosen (`fresh`), a direct
  flow the node's conntrack holds (`_svc_ct_held`) -- the flow is
  given the first free port instead (`_svc_pick`, `moved`), or with
  none free takes the tuple (`clash`). A hairpin's tuple is the
  frontend's and is never shared.

  In a zone that moves nothing (`snat_remote`), a flow to a backend at
  an address of this node's (`hold`) that opens on a tuple so held is
  dropped instead (SVC_HELD, `clash`), and nothing is recorded; there a
  flow that kept its backend with no entry left is held by a direct
  connection conntrack has past its SYN (`_svc_ct_opened`). For a TCP
  flow to a backend at the node's own address (`node`: an address of
  this zone's), a socket of the node's that owns the tuple holds it too
  (`_svc_sk_held`), conntrack or none."""
  src, front, sport, front_port, proto = flow
  out = sport if hairpin or not moved else moved
  key = (be_ip, front if hairpin else src, be_port, out, proto)
  cport = 0 if out == sport else sport
  shows = service_lb.rev_shows(proto, flags, False)
  have = state.rev.get(key)
  ours = have is not None and (
    have.addr, have.port, have.hairpin, have.dsr, have.direct,
    have.moved_from) == (front, front_port, hairpin, False, False, cport)
  if ours and not _svc_syn(flags) and service_lb.rev_live(proto, have):
    state.rev[key] = service_lb.rev_touch(have, shows)
    return (0 if out == sport else out), {}
  stats: dict[str, int] = {}
  opens = proto != service_lb.PROTOS["tcp"] or _svc_syn(flags)
  if (moves or hold) and not hairpin and opens:
    t = (src, be_ip, out, be_port, proto)
    if have is not None:
      taken = not ours and service_lb.rev_held(proto, have)
    elif moves:
      taken = fresh and _svc_ct_held(ct, t)
    else:
      # A backend the flow kept, its reverse entry gone: only a direct
      # connection established past its SYN, never the flow's own.
      taken = ((_svc_ct_held(ct, t) and (fresh or _svc_ct_opened(ct, t)))
               or (node and _svc_sk_held(state, t)))
    if taken and not moves:
      return SVC_HELD, {"clash": 1}
    if taken:
      to = _svc_pick(state, flow, key, ct)
      if to is not None:
        out, cport = to, sport
        key = (be_ip, src, be_port, out, proto)
        stats["moved"] = 1
      else:
        stats["clash"] = 1
  state.rev[key] = service_lb.Rev(front, front_port, hairpin, shows, 0.0,
                                  False, cport, False)
  return (0 if out == sport else out), stats


def _svc_hairpin_reply(state: ServiceState, flow: tuple, flags: int):
  """The live hairpin entry `flow` is the reply of, refreshed; None
  when there is none."""
  hr = state.rev.get(flow)
  if hr is None or not hr.hairpin or not service_lb.rev_live(flow[4], hr):
    return None
  state.rev[flow] = service_lb.rev_touch(
    hr, service_lb.rev_shows(flow[4], flags, True))
  return hr


def translate_service6(packet: dict[str, Any], decl, table_data,
                       slots: int, state: ServiceState,
                       endpoints: tuple = (), ct=None,
                       own_addrs=()) -> ServiceOutcome:
  """@tc_ingress: `translate_service` for an IPv6 frontend.

  The same steps over the zone's `services6` / `backends6` tables, the
  IPv6 selection (`service_lb.Backend6`) and IPv6 flows in the same
  `state` (their addresses are IPv6Address, so they never meet an IPv4
  flow). A frontend with no backend answers ICMPv6 port unreachable.

  On a `snat_remote` zone (a NodePort) a flow whose backend is not a
  local endpoint (`endpoints`, the addresses `fd` recorded) is
  translated like any other; the caller then gives it the zone's IPv6
  address and sends it on (`send_to_remote6`).

  `ct` is the node's conntrack when the object tracks IPv6 flows in it
  (`conntrack6`), which a flow's move reads (`_svc_record`); else None.
  """
  flow = _svc6_flow(packet)
  if flow is None or decl.services6 is None:
    return ServiceOutcome(packet=packet)
  src, dst, sport, dport, proto = flow
  flags = _svc_tcp_flags(packet)
  hr = _svc_hairpin_reply(state, flow, flags)
  if hr is not None:
    vip, vport = hr.addr, hr.port
    rewrite = {"src_ip6": str(vip), "src_port": vport,
               "dst_ip6": str(src)}
    return ServiceOutcome(packet={**packet, **rewrite},
                          action=XdpAction.REDIRECT, rewrite=rewrite,
                          stats={"hairpin": 1})
  front = table_entries.lookup(
    "service6", _svc_entries(table_data, decl.services6),
    (int(dst), dport, proto))
  moves = not decl.snat_remote
  if front is None:
    to, stats = _svc_direct(
      state, flow, flags, moves=moves, ct=ct,
      hold=decl.snat_remote and _svc_local(dst, endpoints, own_addrs))
    if to == SVC_HELD:
      return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                            stats=stats)
    if to is None:
      return ServiceOutcome(packet=packet, stats=stats)
    rewrite = {"src_port": to}
    return ServiceOutcome(packet={**packet, **rewrite}, rewrite=rewrite,
                          stats=stats)
  number = _svc_origin(table_data, decl.origins6, front,
                       front.value & service_lb.NUMBER_MAX, src)
  if number is None:
    return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                          stats={"filtered": 1})
  affinity = bool(front.value & service_lb.AFFINITY_FLAG)
  backends = {service_lb.Backend6(e.key[1], e.key[2])
              for e in _svc_entries(table_data, decl.backends6)
              if e.key[0] == number}
  stats: dict[str, int] = {}
  have = state.fwd.get(flow)
  moved = 0
  if (have is not None and have[2] == number
      and _svc_keeps(state, flow, have[0], have[1],
                     service_lb.Backend6(int(have[0]), have[1]) in backends,
                     flags, service_lb.Fwd(*have).moved_to)):
    be = service_lb.Backend6(int(have[0]), have[1])
    moved = service_lb.Fwd(*have).moved_to
    fresh = False
    if affinity and decl.affinity6 is not None and decl.affinity6.name:
      service_lb.affine_touch(state.aff, number, src, be.ip, be.port)
  else:
    be = _svc_choose(state, table_data, decl.affinity6, front.value,
                     number, src, dst, sport, dport, proto, backends,
                     slots)
    if be is None:
      if decl.snat_remote:
        return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                              stats={"no_backend": 1})
      return _svc6_reject(packet)
    fresh = True
    stats["selected"] = 1
  be_ip = ipaddress.IPv6Address(be.ip)
  hairpin = be_ip == src
  out, more = _svc_record(
    state, flow, be_ip, be.port, hairpin, flags, moved, fresh, moves, ct,
    hold=decl.snat_remote and _svc_local(be_ip, endpoints, own_addrs),
    node=decl.snat_remote and _svc_node(be_ip, decl, endpoints,
                                        own_addrs))
  stats.update(more)
  if out == SVC_HELD:
    return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                          stats=stats)
  if fresh or out != moved:
    state.fwd[flow] = service_lb.Fwd(be_ip, be.port, number, out)
  rewrite = {"dst_ip6": str(be_ip), "dst_port": be.port}
  if out:
    rewrite["src_port"] = out
  stats["translated"] = 1
  if hairpin:
    rewrite["src_ip6"] = str(dst)
    stats["hairpin"] = 1
    return ServiceOutcome(packet={**packet, **rewrite},
                          action=XdpAction.REDIRECT, rewrite=rewrite,
                          stats=stats)
  return ServiceOutcome(packet={**packet, **rewrite}, rewrite=rewrite,
                        stats=stats)


def translate_service(packet: dict[str, Any], decl, table_data,
                      slots: int, state: ServiceState,
                      ct=None, endpoints: tuple = (),
                      own_addrs=()) -> ServiceOutcome:
  """@tc_ingress: translate a packet to a frontend to a backend.

  In order: the reply of a pod that reached itself through its Service
  (a hairpin entry in `rev`) is translated back and handed to the pod;
  a packet to no frontend is left alone; a flow keeps the backend
  `fwd` remembers while that backend is still in the backend table, and
  an established TCP connection keeps it after it has left (`_svc_keeps`)
  (refreshing its client's affinity entry, under a timeout);
  otherwise the backend is chosen from the selection table `fd` would
  build (`service_lb`) -- under ClientIP affinity with a timeout, the
  client's remembered one while it is fresh (`_svc_choose`) -- and a
  frontend with no backends refuses: ICMP
  port unreachable back into the pod, or a drop on a `snat_remote`
  zone (the uplink), which has no pod to hand it to. The
  reply's tuple is recorded in `rev`. A pod reaching itself is given
  the frontend as its source and handed back (REDIRECT).

  A flow whose 4-tuple at the backend another live flow holds leaves
  with another source port (`_svc_record`, `_svc_direct`); `ct` is the
  node's conntrack when the object reads it, else None. A `snat_remote`
  zone moves nothing: there a flow that would share a 4-tuple at an
  address of this node's (`endpoints`, `own_addrs`) is dropped.
  """
  flow = _svc_flow(packet)
  if flow is None:
    return ServiceOutcome(packet=packet)
  src, dst, sport, dport, proto = flow
  flags = _svc_tcp_flags(packet)
  hr = _svc_hairpin_reply(state, flow, flags)
  if hr is not None:
    vip, vport = hr.addr, hr.port
    rewrite = {"src_ip": _int_to_ipv4(vip), "src_port": vport,
               "dst_ip": _int_to_ipv4(src)}
    return ServiceOutcome(packet={**packet, **rewrite},
                          action=XdpAction.REDIRECT, rewrite=rewrite,
                          stats={"hairpin": 1})
  front = table_entries.lookup(
    "service", _svc_entries(table_data, decl.services), (dst, dport, proto))
  moves = not decl.snat_remote
  if front is None:
    to, stats = _svc_direct(
      state, flow, flags, getattr(decl, "dsr", None) is not None, moves,
      ct, hold=decl.snat_remote and _svc_local(dst, endpoints, own_addrs))
    if to == SVC_HELD:
      return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                            stats=stats)
    if to is None:
      return ServiceOutcome(packet=packet, stats=stats)
    rewrite = {"src_port": to}
    return ServiceOutcome(packet={**packet, **rewrite}, rewrite=rewrite,
                          stats=stats)
  number = _svc_origin(table_data, decl.origins, front,
                       front.value & service_lb.NUMBER_MAX, src)
  if number is None:
    return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                          stats={"filtered": 1})
  affinity = bool(front.value & service_lb.AFFINITY_FLAG)
  backends = {service_lb.Backend(e.key[1], e.key[2])
              for e in _svc_entries(table_data, decl.backends)
              if e.key[0] == number}
  stats: dict[str, int] = {}
  have = state.fwd.get(flow)
  moved = 0
  if (have is not None and have[2] == number
      and _svc_keeps(state, flow, have[0], have[1],
                     service_lb.Backend(have[0], have[1]) in backends,
                     flags, service_lb.Fwd(*have).moved_to)):
    be = service_lb.Backend(have[0], have[1])
    moved = service_lb.Fwd(*have).moved_to
    fresh = False
    if affinity and decl.affinity is not None and decl.affinity.name:
      service_lb.affine_touch(state.aff, number, src, be.ip, be.port)
  else:
    be = _svc_choose(state, table_data, decl.affinity, front.value,
                     number, src, dst, sport, dport, proto, backends,
                     slots)
    if be is None:
      if decl.snat_remote:
        return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                              stats={"no_backend": 1})
      return _svc_reject(packet)
    fresh = True
    stats["selected"] = 1
  hairpin = be.ip == src
  out, more = _svc_record(
    state, flow, be.ip, be.port, hairpin, flags, moved, fresh, moves, ct,
    hold=decl.snat_remote and _svc_local(be.ip, endpoints, own_addrs),
    node=decl.snat_remote and _svc_node(be.ip, decl, endpoints,
                                        own_addrs))
  stats.update(more)
  if out == SVC_HELD:
    return ServiceOutcome(packet=packet, action=XdpAction.DROP,
                          stats=stats)
  if fresh or out != moved:
    state.fwd[flow] = service_lb.Fwd(be.ip, be.port, number, out)
  rewrite = {"dst_ip": _int_to_ipv4(be.ip), "dst_port": be.port}
  if out:
    rewrite["src_port"] = out
  stats["translated"] = 1
  if hairpin:
    rewrite["src_ip"] = _int_to_ipv4(dst)
    stats["hairpin"] = 1
    return ServiceOutcome(packet={**packet, **rewrite},
                          action=XdpAction.REDIRECT, rewrite=rewrite,
                          stats=stats)
  return ServiceOutcome(packet={**packet, **rewrite}, rewrite=rewrite,
                        stats=stats)


# --- Direct server return (`dsr = <cidr4 set>`) -------------------------
#
# FWL_V04_SPEC.md § Direct server return, from the spec: the frontend's
# node sends a Service flow to a backend in the set with the client's
# own address, its first packet (a TCP SYN, every UDP datagram) carrying
# the frontend in an IPv4 option; the backend's node reads the option at
# its uplink, records the reply's reverse entry and removes it.


@dataclass
class DsrOutcome:
  """What direct server return did to one packet.

  `action` ends the program (DROP), or None to go on with `packet`.
  `rewrite` holds the header fields changed, `stats` the `fwl_dsr_stats`
  slots moved, `svc_stats` the `fwl_svc_stats` ones (an origin
  refusal)."""
  packet: dict[str, Any]
  action: XdpAction | None = None
  rewrite: dict[str, Any] = field(default_factory=dict)
  stats: dict[str, int] = field(default_factory=dict)
  svc_stats: dict[str, int] = field(default_factory=dict)


def _dsr_frontend(text: str) -> tuple[int, int]:
  """An option's `"<address>:<port>"` as (address, port) ints."""
  addr, port = text.rsplit(":", 1)
  return _ipv4_to_int(addr), int(port)


def dsr_in(packet: dict[str, Any], decl, table_data, state: ServiceState,
           endpoints, own_addrs=(), ct=None) -> DsrOutcome | None:
  """@tc_ingress of a zone with `dsr`, before the Services translation:
  a packet carrying the option, or None for one without it.

  Refused (DROP, `refused`): not a whole TCP or UDP packet, a frontend
  that is not one of this node's, a destination that is not one of its
  backends here; an origin table that does not admit the client drops
  it as the translation would (`filtered`). Accepted: the reply's
  reverse entry recorded as `_svc_record` records one (flagged `dsr`),
  the option removed, and the packet goes on to the rules -- not
  through the translation, as the frontend's flow translated. A local
  backend is an address `fd` recorded for an endpoint: one of
  `endpoints`, or of the endpoint the program runs for (`own_addrs`).

  A flow that opens (a SYN, any datagram) on a 4-tuple another live flow
  holds here is dropped instead, counted `clash` (`fwl_svc_stats`): a
  live entry of another frontend's, or with no entry, a direct flow --
  the node's conntrack's (`ct`, where the object reads it) or, at the
  node's own address, a TCP socket of the node's (`_svc_sk_held`)."""
  front_text = packet.get("_dsr")
  if (front_text is None or packet.get("_ihl") != 7 or "vlan_id" in packet
      or packet.get("ether_type") not in (None, 0x0800)):
    return None
  refused = DsrOutcome(packet=packet, action=XdpAction.DROP,
                       stats={"refused": 1})
  proto = service_lb.PROTOS.get(packet.get("proto"))
  if (proto is None or packet.get("_frag_offset", 0)
      or packet.get("_frag_more") or packet.get("src_port") is None
      or packet.get("dst_port") is None):
    return refused
  src, dst = _ipv4_to_int(packet["src_ip"]), _ipv4_to_int(packet["dst_ip"])
  sport, dport = int(packet["src_port"]), int(packet["dst_port"])
  vip, vport = _dsr_frontend(front_text)
  flags = _svc_tcp_flags(packet)
  front = table_entries.lookup(
    "service", _svc_entries(table_data, decl.services), (vip, vport, proto))
  if front is None:
    return refused
  number = _svc_origin(table_data, decl.origins, front,
                       front.value & service_lb.NUMBER_MAX, src)
  if number is None:
    return DsrOutcome(packet=packet, action=XdpAction.DROP,
                      svc_stats={"filtered": 1})
  backends = {service_lb.Backend(e.key[1], e.key[2])
              for e in _svc_entries(table_data, decl.backends)
              if e.key[0] == number}
  own = {int(ipaddress.ip_address(str(a))) for a in own_addrs or ()
         if ":" not in str(a)}
  if _local_endpoint(dst, endpoints) is None and dst not in own:
    return refused
  key = (dst, src, dport, sport, proto)
  shows = service_lb.rev_shows(proto, flags, False)
  have = state.rev.get(key)
  live = (have is not None and (have.addr, have.port, have.hairpin, have.dsr)
          == (vip, vport, False, True) and not _svc_syn(flags)
          and service_lb.rev_live(proto, have))
  # A backend that has left the frontend still takes an established TCP
  # connection's later packets: the sending node keeps it there.
  if (service_lb.Backend(dst, dport) not in backends
      and not (live and proto == service_lb.PROTOS["tcp"])):
    return refused
  if not live and (proto != service_lb.PROTOS["tcp"] or _svc_syn(flags)):
    if have is not None:
      ours = (have.addr, have.port, have.hairpin, have.dsr) == (
        vip, vport, False, True)
      taken = not ours and service_lb.rev_held(proto, have)
    else:
      t = (src, dst, sport, dport, proto)
      taken = _svc_ct_held(ct, t) or (
        _svc_node(dst, decl, endpoints, own_addrs) and _svc_sk_held(state, t))
    if taken:
      return DsrOutcome(packet=packet, action=XdpAction.DROP,
                        svc_stats={"clash": 1})
  if live:
    state.rev[key] = service_lb.rev_touch(have, shows)
  else:
    state.rev[key] = service_lb.Rev(vip, vport, False, shows, 0.0, True)
  rewrite = {"ihl": 5, "dsr": None}
  return DsrOutcome(packet={**packet, "_ihl": 5, "_dsr": None},
                    rewrite=rewrite, stats={"accepted": 1})


def dsr_send(work: dict[str, Any], decl, table_data,
             frontend: tuple[int, int]) -> tuple[MasqOutcome | None, dict]:
  """@tc_ingress of a zone with `dsr`, after the rules passed a Service
  flow's packet for a backend on another node: (the send, the
  `fwl_dsr_stats` slots moved), the send None for the snat_remote way.

  A backend outside the zone's `dsr` set goes the snat_remote way, and
  so does a fragment of a UDP datagram. A TCP SYN and every whole UDP
  datagram gain the option naming `frontend`; the packet keeps the
  client's address and is sent on by the FIB, which in the oracles'
  world has no route (`no_route`). The oracles' FIB never says a packet
  is too big, so neither the snat_remote way for a datagram nor the
  drop of a SYN that would not fit is reached here: the system tests
  and the FIB unit test hold those."""
  be = _ipv4_to_int(work["dst_ip"])
  peers = [ipaddress.IPv4Network(str(c), strict=False)
           for c in (table_data or {}).get(decl.dsr.resolved, ())]
  if not any(ipaddress.IPv4Address(be) in n for n in peers):
    return None, {}
  stats: dict[str, int] = {}
  if work.get("proto") == "udp":
    if work.get("_frag_offset", 0) or work.get("_frag_more"):
      return None, {"snat": 1}
    opt = True
  else:
    opt = _svc_syn(_svc_tcp_flags(work))
  rewrite: dict[str, Any] = {}
  if opt:
    rewrite = {"ihl": 7,
               "dsr": f"{_int_to_ipv4(frontend[0])}:{frontend[1]}"}
    stats["option"] = 1
  stats["sent"] = 1
  out = _masq_send({**work, **rewrite}, "forwarded")
  out.rewrite = rewrite
  return out, stats


def _reverse_service_error(packet: dict[str, Any],
                           state: ServiceState) -> dict[str, Any] | None:
  """An ICMP error about a translated flow, on its way to the client.

  The datagram it carries is the one the client's packet became (to
  the backend), so that datagram reversed is a recorded reply tuple.
  The datagram gets its frontend back as its destination, address and
  port, and the error the frontend as its source, as a reply has; a
  flow given another source port gets its own back in the datagram,
  and a direct one only that. None
  for anything else: not an untagged IPv4 ICMP error with no options,
  no whole embedded datagram (no `_inner_*` fields), not TCP or UDP
  inside, not sent to the datagram's source, no reply tuple, a
  hairpin's.
  """
  if "vlan_id" in packet or packet.get("ether_type") not in (None, 0x0800):
    return None
  if packet.get("proto") != "icmp" or packet.get("_ihl", 5) != 5:
    return None
  if packet.get("icmp_type") not in _ICMP_ERROR_TYPES:
    return None
  proto = service_lb.PROTOS.get(packet.get("_inner_proto"))
  if (proto is None or packet.get("_inner_src_ip") is None
      or packet.get("_inner_dst_ip") is None):
    return None
  in_src = _ipv4_to_int(packet["_inner_src_ip"])
  if in_src != _ipv4_to_int(packet["dst_ip"]):
    return None
  hit = state.rev.get((_ipv4_to_int(packet["_inner_dst_ip"]), in_src,
                       int(packet.get("_inner_dst_port") or 0),
                       int(packet.get("_inner_src_port") or 0), proto))
  # An error refreshes nothing, and one about an ended flow is left
  # alone.
  if hit is None or hit[2] or not service_lb.rev_live(proto, hit):
    return None
  out: dict[str, Any] = {}
  if not hit.direct:
    vip = _int_to_ipv4(hit[0])
    out = {"src_ip": vip, "inner_dst_ip": vip, "inner_dst_port": hit[1]}
  if hit.moved_from:
    out["inner_src_port"] = hit.moved_from
  return out or None


def reverse_service(packet: dict[str, Any],
                    state: ServiceState) -> dict[str, Any] | None:
  """@tc_egress, on a pass: the reply's source, translated back to the
  frontend its flow was addressed to; None when it is no such reply.
  An IPv6 reply is looked up among the IPv6 flows; an IPv4 ICMP error
  about a translated flow is translated off the datagram it carries
  (`_reverse_service_error`)."""
  flow = _svc_flow(packet)
  if flow is None:
    err = _reverse_service_error(packet, state)
    if err is not None:
      return err
    flow = _svc6_flow(packet)
    if flow is None:
      return None
    hit = _reverse_hit(packet, flow, state)
    if hit is None:
      return None
    return {"src_ip6": str(hit[0]), "src_port": hit[1],
            **({"dst_port": hit.moved_from} if hit.moved_from else {})}
  hit = _reverse_hit(packet, flow, state)
  if hit is None:
    return None
  # A flow given another source port gets its own back: the client's
  # socket is bound to it.
  return {"src_ip": _int_to_ipv4(hit[0]), "src_port": hit[1],
          **({"dst_port": hit.moved_from} if hit.moved_from else {})}


def _reverse_hit(packet: dict[str, Any], flow: tuple, state: ServiceState):
  """The live reverse entry a reply is translated by, refreshed by the
  reply; None for no entry or a hairpin's. An entry whose flow has
  ended is removed and translates nothing: its tuple may be another
  flow's now."""
  hit = state.rev.get(flow)
  if hit is None or hit.hairpin:
    return None
  proto = flow[4]
  if not service_lb.rev_live(proto, hit):
    del state.rev[flow]
    return None
  state.rev[flow] = service_lb.rev_touch(
    hit, service_lb.rev_shows(proto, _svc_tcp_flags(packet), True))
  return hit


# --- Masquerade / SNAT to a remote backend model ----------------------
#
# What an endpoints zone with `masquerade = <table>` or `snat_remote =
# on` does around its policy (FWL_V04_SPEC.md § Masquerade), from the
# spec, never from the emitted C. The reply mappings are `NatState`,
# the same model of `fwl_nat` the XDP NAT uses, written as well as read.
# The FIB lookup that sends a translated packet on is modelled for the
# oracles' world, which has no route: every send is the stack's,
# counted `no_route`. That a route sends it is the system tests' claim.

# The masquerade's port range and probe budget. MUST equal the
# emitter's FWL_MASQ_PORT_BASE / FWL_MASQ_PORT_MASK /
# FWL_MASQ_ALLOC_TRIES: the port is on the wire.
_MASQ_PORT_BASE = 61440
_MASQ_PORT_MASK = 0x0FFF
_MASQ_ALLOC_TRIES = 64


@dataclass
class MasqOutcome:
  """What the zone's translation did to one packet.

  `action` ends the program (DROP for a refused mapping, PASS for a
  packet sent on, which in the oracles' world has no route and so is
  the stack's), or None to go on with `packet`. `rewrite` holds the
  header fields changed; `stats` the `fwl_masq_stats` slots moved.
  """
  packet: dict[str, Any]
  action: XdpAction | None = None
  rewrite: dict[str, Any] = field(default_factory=dict)
  stats: dict[str, int] = field(default_factory=dict)


def _nat_zone(program) -> "ast.EndpointsDecl | None":
  """The endpoints declaration of a tc block whose zone translates
  sources (`masquerade`, `snat_remote`)."""
  hook = program.hook
  if not hook.is_tc:
    return None
  return next((e for e in getattr(program, "endpoints", ())
               if e.name == hook.interface
               and e.translates_addresses), None)


def _masq_flow(packet: dict[str, Any]) -> tuple | None:
  """(proto, src, dst, sport, dport) of a frame the translation reads:
  untagged IPv4 with no options, TCP or UDP with both ports, or ICMP
  (ports 0). None for anything else."""
  if "vlan_id" in packet:
    return None
  if packet.get("ether_type") not in (None, 0x0800):
    return None
  if packet.get("_ihl", 5) != 5:
    return None
  proto = packet.get("proto")
  if packet.get("src_ip") is None or packet.get("dst_ip") is None:
    return None
  src = _ipv4_to_int(packet["src_ip"])
  dst = _ipv4_to_int(packet["dst_ip"])
  if proto in ("tcp", "udp"):
    if packet.get("src_port") is None or packet.get("dst_port") is None:
      return None
    return (proto, src, dst, int(packet["src_port"]),
            int(packet["dst_port"]))
  if proto == "icmp" and packet.get("icmp_type") is not None:
    return (proto, src, dst, 0, 0)
  return None


def _local_endpoint(addr: int, endpoints) -> "Any | None":
  """The local endpoint `fd` recorded `addr` for, or None."""
  ip = ipaddress.IPv4Address(addr)
  return next((e for e in endpoints or () if ip in e.addrs), None)


def masq_candidates(h: int) -> list[int]:
  """The ports a masquerade's claim probes, in order, for a flow whose
  XDP NAT hash is `h`: from the hash's low bits, by a stride of the
  flow's own, odd, from its high half (`fwl_masq_step`), so every port
  of the range is reachable and two flows seldom walk the same ones
  (FWL_V04_SPEC.md § Masquerade)."""
  step = (h >> 16) | 1
  return [_MASQ_PORT_BASE + ((h + i * step) & _MASQ_PORT_MASK)
          for i in range(_MASQ_ALLOC_TRIES)]


def _claim_moved(nat: "NatState", key: tuple, value: tuple,
                 has_ports: bool) -> int | None:
  """Claim a reply mapping the masquerade's way, or None when refused.

  With ports, on a port from the masquerade range, probed from the XDP
  NAT's hash of the flow from the first try (`masq_candidates`): the
  original port is never kept, because the node's own sockets use it.
  Without (ICMP), on the ports-0 key or not at all. A key already
  holding this flow's value is the flow's own, from an earlier packet,
  and is looked for on every candidate before the first free one is
  claimed: a flow keeps a later port when an earlier one is freed.
  """
  if not has_ports:
    return _claim_ports0(nat, key, value)
  proto, k_src, k_dst, k_sport, _ = key
  h = _nat_hash(value[1], k_src, value[2] or 0, k_sport)
  return _claim_walk(nat, (proto, k_src, k_dst, k_sport), value,
                     masq_candidates(h))


def _claim_ports0(nat: "NatState", key: tuple, value: tuple) -> int | None:
  """A mapping with no ports (an echo request): its ports-0 key, or None
  when another flow holds it."""
  held = nat._reply.get(key)
  if held is None:
    nat._reply[key] = value
    return 0
  return 0 if held == value else None


def _claim_walk(nat: "NatState", head: tuple, value: tuple,
                cands: list[int]) -> int | None:
  """The masquerade's walk (`fwl_masq_walk`): the port of the flow's own
  mapping among `cands`, else the first free one, claimed; None when
  every one is another flow's. `head` is the key without its port."""
  for cand in cands:
    if nat._reply.get(head + (cand,)) == value:
      return cand
  for cand in cands:
    if head + (cand,) not in nat._reply:
      nat._reply[head + (cand,)] = value
      return cand
  return None


def _masq_snat(work: dict[str, Any], me: int, nat: "NatState",
               ct: "ConntrackTable") -> dict[str, Any] | None:
  """Give `work` the source `me`, as `fwl_masq_snat` does: the reply
  mapping, the translated flow tracked in conntrack, the rewrite.
  Returns the rewritten fields, or None when refused (nothing done)."""
  proto, src, dst, sport, dport = _masq_flow(work)
  has_ports = proto in ("tcp", "udp")
  got = _claim_moved(nat, (proto, dst, me, dport, sport),
                     ("dnat", src, sport), has_ports)
  if got is None:
    return None
  rewrite = {"src_ip": _int_to_ipv4(me)}
  if has_ports:
    rewrite["src_port"] = got
  ct.anchor({**work, **rewrite}, segment=not _later_fragment(work),
            reopen=True)
  return rewrite


def _masq_send(work: dict[str, Any], slot: str) -> MasqOutcome:
  """Send a translated packet on by the FIB: in the oracles' world
  there is no route, so it is the stack's, counted `no_route`. (`slot`
  is what a route would have counted.)"""
  del slot
  return MasqOutcome(packet=work, action=XdpAction.PASS,
                     stats={"no_route": 1})


def _translate_error(packet: dict[str, Any], decl, nat: "NatState",
                     endpoints) -> MasqOutcome:
  """An ICMP error about a translated flow, given back to its pod.

  The IPv4 `_translate_error6`. The datagram it carries is the
  translated one -- from the zone's address and port -- and was sent to
  the error's destination, so its reversed tuple is the mapping's key;
  an echo request's is keyed on ports 0. The outer destination and the
  embedded source and port become the pod's. Only for a mapping back
  to a local endpoint, except in a `snat_remote` zone, where an error
  for a NodePort flow's client is translated and sent back out, as its
  reply is. An error without its whole embedded header and 8 transport
  bytes carries no `_inner_*` fields and is left alone.
  """
  inner = packet.get("_inner_proto")
  if inner not in ("tcp", "udp", "icmp"):
    return MasqOutcome(packet=packet)
  if (packet.get("_inner_src_ip") is None
      or packet.get("_inner_dst_ip") is None):
    return MasqOutcome(packet=packet)
  in_src = _ipv4_to_int(packet["_inner_src_ip"])
  in_dst = _ipv4_to_int(packet["_inner_dst_ip"])
  if in_src != _ipv4_to_int(packet["dst_ip"]):
    return MasqOutcome(packet=packet)
  ports = inner != "icmp"
  sport = int(packet.get("_inner_src_port") or 0) if ports else 0
  dport = int(packet.get("_inner_dst_port") or 0) if ports else 0
  hit = nat._reply.get((inner, in_dst, in_src, dport, sport))
  if hit is None or hit[0] != "dnat":
    return MasqOutcome(packet=packet)
  pod = _int_to_ipv4(hit[1])
  local = _local_endpoint(hit[1], endpoints) is not None
  if not local and not decl.snat_remote:
    return MasqOutcome(packet=packet)
  rewrite = {"dst_ip": pod, "inner_src_ip": pod}
  work = {**packet, "dst_ip": pod, "_inner_src_ip": pod}
  if ports:
    rewrite["inner_src_port"] = hit[2]
    work["_inner_src_port"] = hit[2]
  if not local:
    out = _masq_send(work, "reply_forwarded")
    out.rewrite = rewrite
    return out
  return MasqOutcome(packet=work, rewrite=rewrite)


def _later_fragment(packet: dict[str, Any]) -> bool:
  """Whether `packet` is a later fragment, which carries no transport
  header (a translation reads its first fragment's ports)."""
  return packet.get("_frag_offset", 0) != 0


def translate_reply(packet: dict[str, Any], decl, nat: "NatState",
                    endpoints, ct: "ConntrackTable | None" = None
                    ) -> MasqOutcome:
  """@tc_ingress, first: the reply of a translated flow, translated back.

  An ICMP error is translated off the datagram it carries
  (`_translate_error`), never by its own ports-0 key; any other ICMP
  frame is looked up only as an echo reply. A hit rewrites the
  recorded side; in a `snat_remote` zone a restored destination that is
  no local endpoint is a remote backend's reply, sent back out. A TCP
  reply to a masqueraded flow leaves its FIN or RST on the flow's
  anchor in `ct` (`ConntrackTable.anchor_reply`).
  """
  flow = _masq_flow(packet)
  if flow is None:
    return MasqOutcome(packet=packet)
  if flow[0] == "icmp":
    if packet.get("icmp_type") in _ICMP_ERROR_TYPES:
      return _translate_error(packet, decl, nat, endpoints)
    if packet.get("icmp_type") != 0:
      return MasqOutcome(packet=packet)
  hit = nat._reply.get(flow)
  if hit is None:
    return MasqOutcome(packet=packet)
  kind, addr, port = hit
  if kind == "dnat" and ct is not None and not _later_fragment(packet):
    ct.anchor_reply(packet)
  ports = flow[0] in ("tcp", "udp")
  if kind == "dnat":
    rewrite = {"dst_ip": _int_to_ipv4(addr)}
    if ports:
      rewrite["dst_port"] = port
  else:
    rewrite = {"src_ip": _int_to_ipv4(addr)}
    if ports:
      rewrite["src_port"] = port
  work = {**packet, **rewrite}
  if (kind == "dnat" and decl.snat_remote
      and _local_endpoint(addr, endpoints) is None):
    out = _masq_send(work, "reply_forwarded")
    out.rewrite = rewrite
    return out
  return MasqOutcome(packet=work, rewrite=rewrite)


def send_to_remote(work: dict[str, Any], nat: "NatState",
                   ct: "ConntrackTable") -> MasqOutcome:
  """@tc_ingress of a `snat_remote` zone, after the rules passed a
  Service flow translated to a backend on another node: the zone's
  address as its source, then sent on."""
  flow = _masq_flow(work)
  if flow is None or flow[0] not in ("tcp", "udp"):
    return MasqOutcome(packet=work, action=XdpAction.PASS)
  if nat.masq_ip is None:
    return MasqOutcome(packet=work, action=XdpAction.PASS,
                       stats={"no_address": 1})
  rewrite = _masq_snat(work, nat.masq_ip, nat, ct)
  if rewrite is None:
    return MasqOutcome(packet=work, action=XdpAction.DROP)
  out = _masq_send({**work, **rewrite}, "forwarded")
  out.rewrite = rewrite
  return out


def masquerade_out(work: dict[str, Any], decl, nat: "NatState",
                   endpoints, table_data, ct: "ConntrackTable"
                   ) -> MasqOutcome:
  """@tc_egress, last: a local endpoint's packet to outside the cluster
  leaves from the zone's address.

  Masqueraded: TCP, UDP and an ICMP echo request, from an address `fd`
  recorded for an endpoint of another zone, to an address the table
  does not cover. Refused (no mapping to claim): DROP.
  """
  flow = _masq_flow(work)
  if flow is None:
    return MasqOutcome(packet=work)
  proto, src, dst = flow[0], flow[1], flow[2]
  if proto == "icmp" and work.get("icmp_type") != 8:
    return MasqOutcome(packet=work)
  owner = _local_endpoint(src, endpoints)
  if owner is None or owner.zone == decl.name:
    return MasqOutcome(packet=work)
  inside = [ipaddress.IPv4Network(str(c), strict=False)
            for c in (table_data or {}).get(decl.masquerade.resolved, ())]
  if any(ipaddress.IPv4Address(dst) in n for n in inside):
    return MasqOutcome(packet=work)
  if nat.masq_ip is None:
    return MasqOutcome(packet=work, stats={"no_address": 1})
  rewrite = _masq_snat(work, nat.masq_ip, nat, ct)
  if rewrite is None:
    return MasqOutcome(packet=work, action=XdpAction.DROP)
  return MasqOutcome(packet={**work, **rewrite}, rewrite=rewrite,
                     stats={"masqueraded": 1})


# --- IPv6 source NAT model ---------------------------------------------
#
# `masquerade6 = <cidr6 set>` and `snat_remote` over `services6`
# (FWL_V04_SPEC.md § Masquerade, "IPv6"), from the spec: the IPv4 model
# above with 16-byte addresses, ICMPv6 echo (128 out, 129 back), the
# never-masqueraded link-local and multicast ranges, and ICMPv6 errors
# translated back to the pod off the datagram they carry. Mappings live
# in the same `NatState`, keyed by `ipaddress.IPv6Address`.


def _nat6_hash(a, b, p: int, q: int) -> int:
  """The emitter's `fwl_nat6_hash`: FNV-1a over each address's four
  32-bit words, most significant first, then the two ports, then the
  same final shift as `_nat_hash`."""
  h = 2166136261
  words = []
  for addr in (a, b):
    v = int(addr)
    words += [(v >> s) & _U32 for s in (96, 64, 32, 0)]
  for word in words + [p & 0xFFFF, q & 0xFFFF]:
    h = ((h ^ word) * 16777619) & _U32
  return h ^ (h >> 15)


def _masq6_flow(packet: dict[str, Any]) -> tuple | None:
  """(proto, src, dst, sport, dport) of a frame the IPv6 translation
  reads: untagged IPv6 whose next header is TCP or UDP (both ports) or
  ICMPv6 (ports 0), addresses as `ipaddress.IPv6Address`. None for
  anything else."""
  if "vlan_id" in packet or packet.get("ether_type") != 0x86DD:
    return None
  if packet.get("_ext6"):
    # Not past an extension header other than a lone fragment header
    # (`fwl_frag6`).
    return None
  if packet.get("src_ip6") is None or packet.get("dst_ip6") is None:
    return None
  src = ipaddress.IPv6Address(_ipv6_to_int(packet["src_ip6"]))
  dst = ipaddress.IPv6Address(_ipv6_to_int(packet["dst_ip6"]))
  proto = packet.get("proto")
  if proto in ("tcp", "udp"):
    if packet.get("src_port") is None or packet.get("dst_port") is None:
      return None
    return (proto, src, dst, int(packet["src_port"]),
            int(packet["dst_port"]))
  if proto == "icmp6" and packet.get("icmp6_type") is not None:
    return (proto, src, dst, 0, 0)
  return None


def _local_endpoint6(addr, endpoints) -> "Any | None":
  """The local endpoint `fd` recorded IPv6 address `addr` for, or None."""
  ip = ipaddress.IPv6Address(_ipv6_to_int(addr) if isinstance(addr, str)
                             else int(addr))
  return next((e for e in endpoints or () if ip in e.addrs), None)


def _svc_local(addr, endpoints, own_addrs=()) -> bool:
  """Whether `addr` (an int, IPv4, or an IPv6Address) is one `fd`
  records in the address maps (`fwl_ep_addr4`/`6`): a local endpoint's
  (`endpoints`) or the endpoint's the program runs for (`own_addrs`)."""
  if isinstance(addr, ipaddress.IPv6Address):
    own = {ipaddress.ip_address(str(a)) for a in own_addrs or ()
           if ":" in str(a)}
    return addr in own or _local_endpoint6(int(addr), endpoints) is not None
  own = {int(ipaddress.ip_address(str(a))) for a in own_addrs or ()
         if ":" not in str(a)}
  return addr in own or _local_endpoint(addr, endpoints) is not None


def _svc_node(addr, decl, endpoints, own_addrs=()) -> bool:
  """Whether `addr` (an int, IPv4, or an IPv6Address) is the node's
  own: one `fd` recorded for an endpoint of zone `decl` itself (the
  uplink's address is the node's), as `ep->zone` is compared in the
  program -- the endpoint the program runs for (`own_addrs`) or one of
  `endpoints` in the zone (an entry naming none is the zone's)."""
  ip = (addr if isinstance(addr, ipaddress.IPv6Address)
        else ipaddress.IPv4Address(addr))
  if ip in {ipaddress.ip_address(str(a)) for a in own_addrs or ()}:
    return True
  return any(ip in e.addrs and (e.zone or decl.name) == decl.name
             for e in endpoints or ())


def _claim_moved6(nat: "NatState", key: tuple, value: tuple,
                  has_ports: bool) -> int | None:
  """`_claim_moved` for an IPv6 mapping: the same walk, with the IPv6
  hash."""
  if not has_ports:
    return _claim_ports0(nat, key, value)
  proto, k_src, k_dst, k_sport, _ = key
  h = _nat6_hash(value[1], k_src, value[2] or 0, k_sport)
  return _claim_walk(nat, (proto, k_src, k_dst, k_sport), value,
                     masq_candidates(h))


def _masq6_snat(work: dict[str, Any], me, nat: "NatState",
                ct: "ConntrackTable") -> dict[str, Any] | None:
  """`_masq_snat` for IPv6: the reply mapping, the translated flow in
  conntrack6, the rewritten fields; None when refused."""
  proto, src, dst, sport, dport = _masq6_flow(work)
  has_ports = proto in ("tcp", "udp")
  got = _claim_moved6(nat, (proto, dst, me, dport, sport),
                      ("dnat", src, sport), has_ports)
  if got is None:
    return None
  rewrite = {"src_ip6": str(me)}
  if has_ports:
    rewrite["src_port"] = got
  ct.anchor({**work, **rewrite}, v6=True,
            segment=not _later_fragment(work), reopen=True)
  return rewrite


# ICMPv6 errors (RFC 4443): destination unreachable, packet too big,
# time exceeded, parameter problem. Each carries the datagram that
# provoked it.
_ICMP6_ERROR_TYPES = frozenset({1, 2, 3, 4})


def _translate_error6(packet: dict[str, Any], nat: "NatState",
                      endpoints) -> MasqOutcome:
  """An ICMPv6 error about a translated flow, given back to its pod.

  The datagram it carries is the translated one -- from the zone's
  address and port -- and was sent to the error's destination, so its
  reversed tuple is the mapping's key. Translated only for a mapping
  back to a local endpoint: the outer destination and the embedded
  source and port become the pod's.
  """
  inner = packet.get("_inner_proto")
  if inner not in ("tcp", "udp", "icmp6"):
    return MasqOutcome(packet=packet)
  if (packet.get("_inner_src_ip") is None
      or packet.get("_inner_dst_ip") is None):
    return MasqOutcome(packet=packet)
  in_src = ipaddress.IPv6Address(packet["_inner_src_ip"])
  in_dst = ipaddress.IPv6Address(packet["_inner_dst_ip"])
  outer_dst = ipaddress.IPv6Address(_ipv6_to_int(packet["dst_ip6"]))
  if in_src != outer_dst:
    return MasqOutcome(packet=packet)
  sport = int(packet.get("_inner_src_port") or 0)
  dport = int(packet.get("_inner_dst_port") or 0)
  hit = nat._reply.get((inner, in_dst, in_src, dport, sport))
  if hit is None or hit[0] != "dnat":
    return MasqOutcome(packet=packet)
  pod = hit[1]
  if _local_endpoint6(pod, endpoints) is None:
    return MasqOutcome(packet=packet)
  rewrite = {"dst_ip6": str(pod), "inner_src_ip6": str(pod)}
  work = {**packet, "dst_ip6": str(pod), "_inner_src_ip": str(pod)}
  if inner != "icmp6":
    rewrite["inner_src_port"] = hit[2]
    work["_inner_src_port"] = hit[2]
  return MasqOutcome(packet=work, rewrite=rewrite)


def translate_reply6(packet: dict[str, Any], decl, nat: "NatState",
                     endpoints, ct: "ConntrackTable | None" = None
                     ) -> MasqOutcome:
  """`translate_reply` for IPv6: a reply (TCP, UDP, an echo reply) to
  a translated flow, or an ICMPv6 error about one, translated back; in
  a `snat_remote` zone a restored destination that is no local
  endpoint is a remote backend's reply, sent back out. A TCP reply's
  FIN or RST is marked on the flow's anchor in `ct`."""
  flow = _masq6_flow(packet)
  if flow is None:
    return MasqOutcome(packet=packet)
  if flow[0] == "icmp6":
    kind = packet.get("icmp6_type")
    if kind in _ICMP6_ERROR_TYPES:
      return _translate_error6(packet, nat, endpoints)
    if kind != 129:
      return MasqOutcome(packet=packet)
  hit = nat._reply.get(flow)
  if hit is None or hit[0] != "dnat":
    return MasqOutcome(packet=packet)
  if ct is not None and not _later_fragment(packet):
    ct.anchor_reply(packet, v6=True)
  _, addr, port = hit
  rewrite = {"dst_ip6": str(addr)}
  if flow[0] in ("tcp", "udp"):
    rewrite["dst_port"] = port
  work = {**packet, **rewrite}
  if decl.snat_remote and _local_endpoint6(addr, endpoints) is None:
    out = _masq_send(work, "reply_forwarded")
    out.rewrite = rewrite
    return out
  return MasqOutcome(packet=work, rewrite=rewrite)


def send_to_remote6(work: dict[str, Any], nat: "NatState",
                    ct: "ConntrackTable") -> MasqOutcome:
  """`send_to_remote` for an IPv6 Service flow: the zone's IPv6
  address as its source, then sent on."""
  flow = _masq6_flow(work)
  if flow is None or flow[0] not in ("tcp", "udp"):
    return MasqOutcome(packet=work, action=XdpAction.PASS)
  if nat.masq_ip6 is None:
    return MasqOutcome(packet=work, action=XdpAction.PASS,
                       stats={"no_address": 1})
  rewrite = _masq6_snat(work, nat.masq_ip6, nat, ct)
  if rewrite is None:
    return MasqOutcome(packet=work, action=XdpAction.DROP)
  out = _masq_send({**work, **rewrite}, "forwarded")
  out.rewrite = rewrite
  return out


# Never masqueraded, whatever the cluster's set says: link-local
# (fe80::/10) and multicast (ff00::/8).
_NEVER_MASQ6 = (ipaddress.IPv6Network("fe80::/10"),
                ipaddress.IPv6Network("ff00::/8"))


def masquerade6_out(work: dict[str, Any], decl, nat: "NatState",
                    endpoints, table_data, ct: "ConntrackTable"
                    ) -> MasqOutcome:
  """`masquerade_out` for IPv6: TCP, UDP and an ICMPv6 echo request
  from an address `fd` recorded for an endpoint of another zone, to an
  address the `masquerade6` set does not cover and that is neither
  link-local nor multicast, leaves from the zone's IPv6 address."""
  flow = _masq6_flow(work)
  if flow is None:
    return MasqOutcome(packet=work)
  proto, src, dst = flow[0], flow[1], flow[2]
  if proto == "icmp6" and work.get("icmp6_type") != 128:
    return MasqOutcome(packet=work)
  owner = _local_endpoint6(src, endpoints)
  if owner is None or owner.zone == decl.name:
    return MasqOutcome(packet=work)
  if any(dst in n for n in _NEVER_MASQ6):
    return MasqOutcome(packet=work)
  inside = [ipaddress.IPv6Network(str(c), strict=False)
            for c in (table_data or {}).get(decl.masquerade6.resolved, ())]
  if any(dst in n for n in inside):
    return MasqOutcome(packet=work)
  if nat.masq_ip6 is None:
    return MasqOutcome(packet=work, stats={"no_address": 1})
  rewrite = _masq6_snat(work, nat.masq_ip6, nat, ct)
  if rewrite is None:
    return MasqOutcome(packet=work, action=XdpAction.DROP)
  return MasqOutcome(packet={**work, **rewrite}, rewrite=rewrite,
                     stats={"masqueraded": 1})


# --- Handoff model ----------------------------------------------------
#
# A handoff zone (`endpoints wg { handoff = uplink }`, FWL_V04_SPEC.md
# § Handoff) has one fixed program, on an L3 device: from the spec,
# never from the emitted C. A packet is handed to the named zone's
# endpoint when its destination is an address recorded for that
# endpoint and the zone's reverse translation holds a mapping that
# gives it its destination back; it then leaves this device as a frame
# into that interface's ingress, addressed to the interface's own MAC.
# Anything else goes on to the stack untouched.


def _handoff_zone(program) -> "ast.EndpointsDecl | None":
  """The endpoints declaration of a tc block whose zone hands off: the
  @tc_ingress block of a handoff zone (with blocks of its own or not;
  its @tc_egress block hands nothing off)."""
  hook = program.hook
  if not hook.is_tc or hook.kind != ast.HOOK_TC_INGRESS:
    return None
  return next((e for e in getattr(program, "endpoints", ())
               if e.name == hook.interface and e.is_handoff), None)


def _handoff_key4(packet: dict[str, Any], view: dict[str, Any],
                  dst: int) -> tuple | None:
  """The reply-mapping key an IPv4 packet to `dst` is looked up by:
  TCP or UDP by its own 5-tuple, an echo reply on ports 0, an ICMP
  error (not a fragment) by the reversed tuple of the datagram it
  carries, which must come from `dst`. None for anything else."""
  proto = view.get("proto")
  src = _ipv4_to_int(view["src_ip"])
  if proto in ("tcp", "udp"):
    if view.get("src_port") is None or view.get("dst_port") is None:
      return None
    return (proto, src, dst, int(view["src_port"]), int(view["dst_port"]))
  if proto != "icmp":
    return None
  kind = view.get("icmp_type")
  if kind == 0:
    return (proto, src, dst, 0, 0)
  if kind not in _ICMP_ERROR_TYPES or packet.get("_frag_id") is not None:
    return None
  inner = packet.get("_inner_proto")
  in_src, in_dst = packet.get("_inner_src_ip"), packet.get("_inner_dst_ip")
  if inner not in ("tcp", "udp", "icmp") or in_src is None or (
      in_dst is None) or _ipv4_to_int(in_src) != dst:
    return None
  if inner == "icmp":
    if packet.get("_inner_icmp_type", 8) != 8:
      return None
    return (inner, _ipv4_to_int(in_dst), dst, 0, 0)
  return (inner, _ipv4_to_int(in_dst), dst,
          int(packet.get("_inner_dst_port") or 0),
          int(packet.get("_inner_src_port") or 0))


def evaluate_handoff(program, packet: dict[str, Any], decl, nat,
                     endpoints, frags: dict) -> EvalResult:
  """A handoff zone's program on one bare IP packet (§ Handoff).

  `nat` holds the reply mappings (`state.nat.mappings`), `endpoints` the
  addresses `fd` recorded, `frags` the fragments' first transport bytes
  the parses remember. Handed: REDIRECT, with the Ethernet header the
  frame was given and the interface it was handed to; else PASS.
  """
  target = next(e for e in program.endpoints if e.name == decl.handoff)
  mappings = nat._reply if nat is not None else {}
  passed = EvalResult(action=XdpAction.PASS, decided_by="handoff")
  if "vlan_id" in packet or packet.get("_ihl", 5) != 5:
    return passed
  view, _later = frag_view(packet, frags)
  owner = None
  key = None
  if packet.get("ether_type") == 0x86DD:
    if not target.translates6 or packet.get("dst_ip6") is None:
      return passed
    owner = _local_endpoint6(packet["dst_ip6"], endpoints)
    flow = _masq6_flow(view)
    if flow is not None and (
        flow[0] in ("tcp", "udp")
        or (flow[0] == "icmp6" and view.get("icmp6_type") == 129)):
      key = flow
  elif packet.get("ether_type") in (None, 0x0800):
    if packet.get("dst_ip") is None or packet.get("src_ip") is None:
      return passed
    dst = _ipv4_to_int(packet["dst_ip"])
    owner = _local_endpoint(dst, endpoints)
    key = _handoff_key4(packet, view, dst)
  if owner is None or owner.zone != target.name or key is None:
    return passed
  hit = mappings.get(key)
  if hit is None or hit[0] != "dnat":
    return passed
  return EvalResult(
    action=XdpAction.REDIRECT, decided_by="handoff",
    output_packet={"eth_dst": owner.host_mac, "eth_src": owner.mac},
    handoff_stats={"handed": 1}, handed_to=owner.ifname)


def _l3_decl(program) -> "ast.EndpointsDecl | None":
  """The endpoints declaration of a tc block whose zone's endpoint is an
  L3 device with blocks of rules (§ L3 devices)."""
  hook = program.hook
  if not hook.is_tc:
    return None
  return next((e for e in getattr(program, "endpoints", ())
               if e.name == hook.interface and e.is_l3 and e.l3_rules),
              None)


def _own_rst(packet: dict[str, Any]) -> bool:
  """Whether `packet` is what the park's fail-closed reset to the box's
  socket is: a TCP segment with RST set, IPv4 with no options (and not
  a fragment) or IPv6 with no extension header."""
  if packet.get("proto") != "tcp" or not packet.get("rst"):
    return False
  if packet.get("ether_type") == 0x86DD:
    return not packet.get("_ext6")
  return packet.get("_ihl", 5) == 5 and packet.get("_frag_id") is None


# --- Encapsulation model ----------------------------------------------
#
# What a tunnel zone (`endpoints overlay { tunnel = nodes }`) does around
# its policy (FWL_V04_SPEC.md § Encapsulation), from the spec, never from
# the emitted C: the decapsulation's checks and stamp before the
# @tc_ingress rules, the key after the @tc_egress rules pass a packet.


@dataclass
class TunnelOutcome:
  """What a tunnel zone's own step did to one packet.

  `action` is DROP when it refused the packet, else None. `stat` is the
  `fwl_tun_stats` slot moved. `remote` and `ident` are the key: the
  node's address (an int) and the identity carried.
  """
  stat: str
  action: XdpAction | None = None
  remote: int | None = None
  ident: int | None = None


def _tunnel_zone(program) -> "ast.EndpointsDecl | None":
  """The endpoints declaration of a tc block whose zone is a tunnel's."""
  hook = program.hook
  if not hook.is_tc:
    return None
  return next((e for e in getattr(program, "endpoints", ())
               if e.name == hook.interface and e.is_tunnel), None)


def tunnel_node(addr: int, decl, table_data, family: int = 4) -> int:
  """The node map's value for `addr`: the tunnel endpoint of the node
  that holds it, as an int, or 0 when no entry covers it. `family` 6
  asks the IPv6 node map (`tunnel6`)."""
  ref = decl.tunnel6 if family == 6 else decl.tunnel
  if ref is None:
    return 0
  entries = []
  for text in table_data.get(ref.resolved, ()):
    e = table_entries.parse(ref.kind, ref.value, text)
    if e is not None:
      entries.append(e)
  found = table_entries.lookup(ref.kind, entries, addr)
  return 0 if found is None else found.value


def _tunnel_ipv4(packet: dict[str, Any]) -> bool:
  """Whether the frame is untagged IPv4."""
  if "vlan_id" in packet:
    return False
  if packet.get("ether_type") not in (None, 0x0800):
    return False
  return packet.get("src_ip") is not None and packet.get("dst_ip") is not None


def _tunnel_ipv6(packet: dict[str, Any]) -> bool:
  """Whether the frame is untagged IPv6."""
  if "vlan_id" in packet:
    return False
  if packet.get("ether_type") not in (None, 0x86DD):
    return False
  return (packet.get("src_ip6") is not None
          and packet.get("dst_ip6") is not None)


def _tunnel_family(packet: dict[str, Any], decl) -> int | None:
  """4 or 6: the family a tunnel zone carries this frame as, or None
  when it carries it not at all -- not untagged IP, or a family whose
  node map the zone does not name (`tunnel` for IPv4, `tunnel6` for
  IPv6)."""
  if decl.tunnel is not None and _tunnel_ipv4(packet):
    return 4
  if decl.tunnel6 is not None and _tunnel_ipv6(packet):
    return 6
  return None


def _tunnel_addrs(packet: dict[str, Any], family: int) -> tuple[int, int]:
  """(source, destination) of the frame in `family`, as ints."""
  if family == 6:
    return (_ipv6_to_int(packet["src_ip6"]), _ipv6_to_int(packet["dst_ip6"]))
  return _ipv4_to_int(packet["src_ip"]), _ipv4_to_int(packet["dst_ip"])


def decapsulate(packet: dict[str, Any], decl, table_data,
                key: dict | None) -> TunnelOutcome:
  """The tunnel zone's @tc_ingress step, before its rules.

  A packet with no key is refused (`no_key`), as is one the zone does
  not carry: not untagged IP, or IPv4 without `tunnel`, IPv6 without
  `tunnel6` (`not_ip`). The inner source must be an address its
  family's node map files under the very node the key names as the
  sender (`bad_source`), and the identity may be neither 0 nor HOST,
  which is the receiving node's own (`bad_ident`). Otherwise the
  identity is stamped.
  """
  if key is None:
    return TunnelOutcome("no_key", XdpAction.DROP)
  family = _tunnel_family(packet, decl)
  if family is None:
    return TunnelOutcome("not_ip", XdpAction.DROP)
  src, _dst = _tunnel_addrs(packet, family)
  snode = tunnel_node(src, decl, table_data, family)
  if not snode or snode != key["remote"]:
    return TunnelOutcome("bad_source", XdpAction.DROP)
  ident = key["ident"]
  if ident in (0, ast.IDENT_HOST) or ident > ast.TUNNEL_IDENT_MAX:
    return TunnelOutcome("bad_ident", XdpAction.DROP)
  return TunnelOutcome("decapsulated", None, key["remote"], ident)


def encapsulate(packet: dict[str, Any], decl, table_data,
                endpoints) -> TunnelOutcome:
  """The tunnel zone's @tc_egress step, after its rules passed a packet.

  The destination's node from its family's node map (`no_node` without
  one); the sender's identity. IPv4: REMOTE_NODE for an address the node
  map files under itself (a node's own), else the identity `fd` recorded
  for the local endpoint that owns the source (`no_source` for neither).
  IPv6, whose node map's values are IPv4 and so never the address
  itself: the identity of the local endpoint that owns the source
  unless that is HOST (the uplink's record of the node's own address),
  else REMOTE_NODE for a source the IPv6 node map covers, else
  `no_source`. A destination on the sender's own node is a loop
  (`local`).
  """
  family = _tunnel_family(packet, decl)
  if family is None:
    return TunnelOutcome("not_ip", XdpAction.DROP)
  src, dst = _tunnel_addrs(packet, family)
  node = tunnel_node(dst, decl, table_data, family)
  if not node:
    return TunnelOutcome("no_node", XdpAction.DROP)
  snode = tunnel_node(src, decl, table_data, family)
  if family == 6:
    ep = _local_endpoint6(src, endpoints)
    if ep is not None and ep.ident != ast.IDENT_HOST:
      ident = ep.ident
    elif snode:
      ident = ast.IDENT_REMOTE_NODE
    else:
      return TunnelOutcome("no_source", XdpAction.DROP)
  elif snode and snode == src:
    ident = ast.IDENT_REMOTE_NODE
  else:
    ep = _local_endpoint(src, endpoints)
    if ep is None:
      return TunnelOutcome("no_source", XdpAction.DROP)
    ident = ep.ident
  if snode and snode == node:
    return TunnelOutcome("local", XdpAction.DROP)
  if ident == 0 or ident > ast.TUNNEL_IDENT_MAX:
    return TunnelOutcome("bad_ident", XdpAction.DROP)
  return TunnelOutcome("encapsulated", None, node, ident)


def _evaluate_tunnel(program, packet, args, decl, table_data, endpoints,
                     key, frags=None) -> EvalResult:
  """A tunnel zone's block: decapsulation and its stamp, then the rules
  (@tc_ingress); the rules, then the key (@tc_egress)."""
  if program.hook.kind == ast.HOOK_TC_INGRESS:
    out = decapsulate(packet, decl, table_data, key)
    if out.action is not None:
      return EvalResult(action=out.action, tunnel_stats={out.stat: 1},
                        decided_by="tunnel")
    # The stamp is on the packet before the rules read it, and stays
    # there whatever they decide.
    args = args[:8] + (out.ident,)
    result = _evaluate_policy(program, packet, *args, frags=frags)
    result.tunnel_stats = {out.stat: 1}
    result.carried_ident = out.ident
    return result
  result = _evaluate_policy(program, packet, *args, frags=frags)
  if result.action != XdpAction.PASS:
    return result
  out = encapsulate(packet, decl, table_data, endpoints)
  result.tunnel_stats = {out.stat: 1}
  if out.action is not None:
    result.action = out.action
    result.decided_by = "tunnel"
    result.rule = None
    return result
  result.encap = {"remote": out.remote, "ident": out.ident}
  return result
