"""f-l7, stood in for in the oracles: reassemble, parse, decide.

`LAYER7_PHASE1.md` milestone 2. f-l7 itself is milestones 3 and 4; the
oracles need what it does to a held flow so a sequence can run on: the
copies of a pending flow placed by sequence number against the flow's
base, the contiguous prefix parsed (`l7_parse.parse`), and once it is
a complete ClientHello or request head (or plainly neither), the
block's rules evaluated on the facts by a `decide` function the caller
gives (the interpreter's, `interpreter.l7_decide`). The decision is
what f-l7 writes into the conntrack entry: the state, the rule, and
the guard, the length of the bytes decided.

Both oracles drive one: the interpreter as its park copies a segment,
the BPF oracle with the copy events it drains from the rings after
each step. Re-injection, the stall release, the deadline and the caps
are f-l7's own (milestone 4) and not modelled.
"""
from __future__ import annotations

import dataclasses
from typing import Callable

from fwl import l7_abi
from fwl import l7_parse
from fwl import l7_quic

# What a decision gives: the l7_abi state (L7_ALLOW or L7_DENY) and the
# index of the deciding entry of the zone's ruleset. Its third argument
# is the copy event's `tail`: the entry of the zone's datapath tail the
# park picked, plus one (0 for none).
Decide = Callable[[dict, "Facts", int], tuple[int, int]]


@dataclasses.dataclass(frozen=True)
class Facts:
  """What f-l7 read from a flow's opening bytes. A name or list that was
  not read is None (absent); the two bools are always a value."""
  tls_present: bool = False
  sni: str | None = None
  alpn: tuple[str, ...] | None = None
  ech: str | None = None
  http_present: bool = False
  host: str | None = None
  # `quic.version`: `v1`, `v2` or `other` for a QUIC flow whose first
  # datagram was a long header, else None.
  quic_version: str | None = None


def quic_version(version: int) -> str | None:
  """`quic.version` of a flow whose first long header has `version`
  (0: none was read)."""
  if not version:
    return None
  return {l7_quic.VERSION_1: "v1",
          l7_quic.VERSION_2: "v2"}.get(version, "other")


def quic_facts(reader: l7_quic.Reader) -> Facts:
  """The facts a QUIC flow's Initials give: a ClientHello's, or none,
  and the version of its first long header."""
  result = l7_quic.facts_of(reader)
  facts = Facts() if result is None else facts_of(result)
  return dataclasses.replace(facts,
                             quic_version=quic_version(reader.version))


def facts_of(result: l7_parse.Result) -> Facts:
  """The facts a parse gives: none from an incomplete or invalid one."""
  if result.status != l7_parse.STATUS_OK:
    return Facts()
  if result.tls is not None:
    t = result.tls
    return Facts(tls_present=True, sni=t.sni, alpn=tuple(t.alpn),
                 ech="present" if t.ech else "none")
  if result.http is not None:
    return Facts(http_present=True, host=result.http.host)
  return Facts()


@dataclasses.dataclass(frozen=True)
class Decision:
  """What f-l7 writes: the state, the rule and the guarded length."""
  state: int
  rule: int
  guard: int
  facts: Facts


@dataclasses.dataclass
class _Flow:
  base: int
  data: dict[int, int] = dataclasses.field(default_factory=dict)
  decision: Decision | None = None
  # The `tail` of the flow's latest copy event.
  tail: int = 0
  # A UDP flow's Initials, read (`l7_quic.Reader`).
  quic: object = None

  def place(self, seq: int, payload: bytes) -> None:
    off = (seq - self.base) & 0xFFFFFFFF
    if off & 0x80000000:
      return
    for i, b in enumerate(payload):
      if off + i < l7_parse.MAX_REASSEMBLY:
        self.data.setdefault(off + i, b)

  def prefix(self) -> bytes:
    out = bytearray()
    while len(out) in self.data:
      out.append(self.data[len(out)])
    return bytes(out)


class Standin:
  """One f-l7 for one sequence: its flows by key, the decisions made.

  `decide(wire, facts, tail)` evaluates the zone's rules for a flow
  whose wire tuple is `wire` (the packet as the block's rules read it,
  as a builder's decoded fields), with the `tail` of its latest copy
  event, and returns (state, ruleset index).
  """

  def __init__(self, decide: Decide):
    self._decide = decide
    self.flows: dict[tuple, _Flow] = {}
    self.decisions: list[tuple[tuple, Decision]] = []

  def copy(self, key: tuple, kind: int, base: int, seq: int,
           payload: bytes, wire: dict, tail: int = 0,
           proto: str = "tcp") -> Decision | None:
    """One copy event; the decision it completed, if any.

    A guard copy of a flow already decided is answered by resending the
    decided bytes (nothing to write); one of a flow this f-l7 never saw
    (it restarted) is decided as a pending one (decision 5). A UDP copy
    (`proto`) is a QUIC flow's datagram, its payload read by
    `l7_quic.Reader`; a flow decided by it keeps its entry's state
    whatever its later Initials say (f-l7 decides a new connection on
    the tuple for itself and drops or sends on that datagram).
    """
    if proto == "udp":
      return self._copy_udp(key, base, payload, wire, tail)
    flow = self.flows.get(key)
    if flow is None or flow.base != base:
      flow = self.flows[key] = _Flow(base=base)
    if flow.decision is not None:
      return None
    del kind
    flow.tail = tail
    flow.place(seq, payload)
    prefix = flow.prefix()
    result = l7_parse.parse(prefix)
    if (result.status == l7_parse.STATUS_INCOMPLETE
        and len(prefix) < l7_parse.MAX_REASSEMBLY):
      return None
    facts = facts_of(result)
    state, rule = self._decide(wire, facts, flow.tail)
    decided = len(prefix)
    if result.status == l7_parse.STATUS_OK and result.consumed:
      decided = max(decided, result.consumed)
    guard = min(decided, 0xFFFF) if state == l7_abi.L7_ALLOW else 0
    flow.decision = Decision(state=state, rule=rule, guard=guard,
                             facts=facts)
    self.decisions.append((key, flow.decision))
    return flow.decision

  def _copy_udp(self, key: tuple, base: int, payload: bytes, wire: dict,
                tail: int) -> Decision | None:
    ukey = ("udp",) + tuple(key)
    flow = self.flows.get(ukey)
    if flow is None or flow.base != base:
      flow = self.flows[ukey] = _Flow(base=base)
      flow.quic = l7_quic.Reader()
    if flow.decision is not None:
      return None
    flow.tail = tail
    flow.quic.add(payload)
    if not flow.quic.done:
      return None
    facts = quic_facts(flow.quic)
    state, rule = self._decide(wire, facts, flow.tail)
    flow.decision = Decision(state=state, rule=rule, guard=0, facts=facts)
    self.decisions.append((ukey, flow.decision))
    return flow.decision
