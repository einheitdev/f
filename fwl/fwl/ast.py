"""AST node types for FWL v0.2.

One dataclass per spec production. The shape of these nodes is the
contract between the parser, the analyzer, the interpreter, and the
emitter — change cautiously.

Spec reference: docs/FWL_V02_SPEC.md grammar section. v0.2 is a
near-superset of v0.1; nodes added in v0.2 carry "v0.2" in their
docstring. Construct 1 (IPv6 fields) adds Ipv6Literal, Ipv6CidrLiteral,
Ipv6ListLiteral, Ipv6CidrListLiteral, the FIELD_SRC_IP6 / FIELD_DST_IP6
constants, and the ICMP6 proto value.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Union

from .errors import Span


class Action(Enum):
  """Action verbs (FWL_V01_SPEC.md:78).

  ALLOW and DROP are terminal — once a packet matches, evaluation
  stops and the action takes effect. REJECT is DROP that tells the
  sender: a TCP RST or an ICMP unreachable, out of the port the packet
  came in by (FWL_V04_SPEC.md § Reject; `reject_abi.py`).

  LOG and COUNT are non-terminal — they record the event but do not
  affect packet disposition; evaluation continues to the next rule
  (FWL_V01_SPEC.md:92).
  """
  ALLOW = "allow"
  DROP = "drop"
  REJECT = "reject"
  LOG = "log"
  COUNT = "count"
  # CONVERSATIONAL_RULES.md: `remember <operand> in <table>`.
  # Non-terminal like COUNT -- it writes a table entry and falls
  # through. This is the only verb that mutates state the policy
  # itself can read back on a later packet; conntrack and NAT
  # inserts are emitted machinery, not something a rule asked for.
  REMEMBER = "remember"
  # CONVERSATIONAL_RULES.md: `observe dns_responses into <table>`.
  # Non-terminal like REMEMBER: it parses the packet as a DNS response
  # and learns, for the endpoint it is delivered to, each answer's
  # address under the class of the name that was asked for
  # (FWL_V04_SPEC.md § DNS-observed tables). Falls through.
  OBSERVE = "observe"
  # v0.4 Phase 6.3: `redirect to <zone>` — a terminal action that sends
  # the packet out the destination zone's interface(s) via
  # bpf_redirect_map(). The target zone is carried on Rule.redirect_zone
  # / ActionStmt.redirect_zone (FWL_V04_SPEC.md § Zones / Redirect).
  REDIRECT = "redirect"
  # Phase 5 NAT: `masquerade`, `snat to <ip>`, `dnat to <ip>:<port>`.
  # Non-terminal rewrite actions — they translate the packet in place
  # and fall through, so a following terminal (redirect/allow) emits the
  # rewritten frame (FWL_V04_SPEC.md § NAT). masquerade/snat rewrite the
  # source; dnat rewrites the destination. The target address/port are
  # carried on Rule.nat_addr / Rule.nat_port (ActionStmt likewise).
  MASQUERADE = "masquerade"
  SNAT = "snat"
  DNAT = "dnat"
  # LAYER7_REDESIGN.md § 6 rule 9 and § 12: `proxy to <upstream>`. A
  # terminal, flow-scoped action: f-l7 terminates the connection and
  # hands it to the declared upstream (Rule.upstream). Kept out of
  # TERMINAL_ACTIONS: the datapath never acts on it, a terminated flow
  # leaves at the park.
  PROXY = "proxy"


TERMINAL_ACTIONS = frozenset({Action.ALLOW, Action.DROP, Action.REJECT,
                              Action.REDIRECT})

# NAT rewrite actions — non-terminal: they translate the packet and fall
# through to the next rule/statement (the terminal action emits it).
NAT_ACTIONS = frozenset({Action.MASQUERADE, Action.SNAT, Action.DNAT})


class Proto(Enum):
  """Protocol keywords used as enum operands for pkt.proto.

  v0.2 adds ICMP6 (next_header == 58 for IPv6 frames). `tcp`, `udp`
  match across both v4 and v6 in v6-active programs per the
  proto-enum table in FWL_V02_SPEC.md; `icmp` is byte 1 (admitted
  on either family in v6-active programs); `icmp6` is byte 58 and
  family-restricted to IPv6.
  """
  TCP = "tcp"
  UDP = "udp"
  ICMP = "icmp"
  ICMP6 = "icmp6"


class CtState(Enum):
  """Connection-tracking state keywords (FWL_V04_SPEC.md § 4.3).

  The value of `conntrack(pkt).state`. NEW means the packet's 5-tuple
  is absent from the conntrack table; ESTABLISHED means it was found
  (forward or reverse direction); INVALID is a TCP state-machine
  violation (a non-SYN TCP segment for an untracked flow). RELATED is
  an ICMP error whose EMBEDDED datagram names a tracked flow — its own
  5-tuple has no ports and matches nothing, so this is the only way an
  error can be classified at all.

  ESTABLISHED does not include RELATED, exactly as in nftables: a
  policy listing only `established` keeps dropping the ICMP errors its
  own outbound flows provoke, and for a masquerading gateway that
  means path-MTU discovery is dead. `in [established, related]` is the
  idiom.
  """
  NEW = "new"
  ESTABLISHED = "established"
  RELATED = "related"
  INVALID = "invalid"


# Field identifier strings keyed off the spec's accessor names. Using
# strings (not enums) keeps the AST extension-friendly: future fields
# don't require enum updates everywhere that matches on field type.
FIELD_PROTO = "pkt.proto"
FIELD_SRC_IP = "pkt.src_ip"
FIELD_DST_IP = "pkt.dst_ip"
FIELD_SRC_IP6 = "pkt.src_ip6"
FIELD_DST_IP6 = "pkt.dst_ip6"
FIELD_SRC_PORT = "pkt.src_port"
FIELD_DST_PORT = "pkt.dst_port"
FIELD_TCP_SYN = "pkt.tcp.syn"
FIELD_TCP_ACK = "pkt.tcp.ack"
# v0.4 adds the remaining six TCP flag bits. Each is a bool field with
# the same pkt.proto == tcp guard as syn/ack (FWL_V04_SPEC.md § 4.1).
FIELD_TCP_FIN = "pkt.tcp.fin"
FIELD_TCP_RST = "pkt.tcp.rst"
FIELD_TCP_PSH = "pkt.tcp.psh"
FIELD_TCP_URG = "pkt.tcp.urg"
FIELD_TCP_ECE = "pkt.tcp.ece"
FIELD_TCP_CWR = "pkt.tcp.cwr"
# v0.4 ICMP/ICMPv6 type and code (u8 fields, integer comparisons).
# ICMP fields require a pkt.proto == icmp guard; ICMPv6 fields require
# a pkt.proto == icmp6 guard (FWL_V04_SPEC.md § 4.2).
FIELD_ICMP_TYPE = "pkt.icmp.type"
FIELD_ICMP_CODE = "pkt.icmp.code"
FIELD_ICMP6_TYPE = "pkt.icmp6.type"
FIELD_ICMP6_CODE = "pkt.icmp6.code"
# v0.4 VLAN 802.1Q fields. L2 constructs — no protocol guard needed
# (FWL_V04_SPEC.md "VLAN 802.1Q / Type rules").
# v0.4 IPv4 header TTL. An L3 field like the addresses, readable on
# any IPv4 frame with no protocol guard. It exists because a packet
# forged by a machine that is not on the path almost never carries
# the TTL the rest of its flow does, and no other firewall language
# can name it (CONVERSATIONAL_RULES.md).
FIELD_TTL = "pkt.ttl"
# The per-flow record. `flow.ttl` is what the first packet of this
# flow carried; a later packet disagreeing with it did not come
# from where the rest of the flow came from.
FIELD_FLOW_TTL = "flow.ttl"
FLOW_FIELDS = frozenset({FIELD_FLOW_TTL})
# flow.<field> -> the pkt.<field> it is the remembered form of.
FLOW_FIELD_SOURCE = {FIELD_FLOW_TTL: FIELD_TTL}
FIELD_VLAN_ID = "pkt.vlan_id"
FIELD_VLAN_PRIORITY = "pkt.vlan_priority"
# v0.4 conntrack accessor. `conntrack(pkt).state` is a ct_state-typed
# read with no protocol guard — conntrack is evaluated on any frame
# (a non-IP or IPv6 frame reads NEW). Carried as a constant so the
# field tables and walks can name it uniformly (FWL_V04_SPEC.md § 4.3).
FIELD_CT_STATE = "conntrack(pkt).state"
# v0.4 Phase 6.4 zone field. `pkt.zone` is a compile-time constant
# within each @xdp(<zone>) block — the compiler knows which zone the
# program belongs to. Type: zone enum. Comparisons: ==, !=, in [...]
# against declared zone names (FWL_V04_SPEC.md § Zones / pkt.zone).
FIELD_ZONE = "pkt.zone"
# IV-A4: `pkt.endpoint` is the identity of the endpoint whose interface
# a tc program is running on -- "which pod am I". Not read from the
# packet and not a compile-time constant either: `fd` writes it into the
# endpoint map (ifindex -> identity) when it attaches the endpoint, and
# the program reads it from there. Compared like `ident(...)`: ==, !=,
# `in [...]`, `in <selector>`; a miss is IDENT_MISS.
FIELD_ENDPOINT = "pkt.endpoint"
# `pkt.to_box` is true when the packet's destination address, IPv4 or
# IPv6, is one of the box's own: what the kernel lists on any of its
# interfaces, which `fd` writes into two pinned maps
# (`l7_abi.LOCAL_MAPS`) at every load, before any program is attached,
# and once a second after. A bool field like the TCP flags, read with
# no protocol guard, at every hook (FWL_V04_SPEC.md § pkt.to_box).
FIELD_TO_BOX = "pkt.to_box"
# What `pkt.to_box` reads from the packet: its destination, in
# whichever family the packet is.
TO_BOX_READS = frozenset({"pkt.dst_ip", "pkt.dst_ip6"})
# `pkt.cgroup in <table>`: the cgroup v2 of the socket that sent the
# packet, or one of its ancestors, is an entry of a `kind = cgroup`
# table. Not read from the packet: the program asks the kernel for the
# ancestors of the skb's socket's cgroup (bpf_skb_ancestor_cgroup_id),
# level by level from the root, so it is a tc field, and read at a
# `@tc_egress` hook alone, where the box's own sockets' packets carry
# their socket. A packet with no socket (a forwarded one) is in no
# table (FWL_V04_SPEC.md § pkt.cgroup).
FIELD_CGROUP = "pkt.cgroup"
# How many levels of the hierarchy the read walks, from the root (level
# 0) down: an ancestor deeper than this is not asked about.
CGROUP_LEVELS = 16

IP_FIELDS = frozenset({FIELD_SRC_IP, FIELD_DST_IP})
IP6_FIELDS = frozenset({FIELD_SRC_IP6, FIELD_DST_IP6})
PORT_FIELDS = frozenset({FIELD_SRC_PORT, FIELD_DST_PORT})
TCP_FLAG_FIELDS = frozenset({
  FIELD_TCP_SYN, FIELD_TCP_ACK, FIELD_TCP_FIN, FIELD_TCP_RST,
  FIELD_TCP_PSH, FIELD_TCP_URG, FIELD_TCP_ECE, FIELD_TCP_CWR,
})
ICMP_FIELDS = frozenset({FIELD_ICMP_TYPE, FIELD_ICMP_CODE})
ICMP6_FIELDS = frozenset({FIELD_ICMP6_TYPE, FIELD_ICMP6_CODE})
VLAN_FIELDS = frozenset({FIELD_VLAN_ID, FIELD_VLAN_PRIORITY})

# Per-field valid integer ranges for v0.4 VLAN fields. vlan_id is a
# 12-bit VID (0..4095); vlan_priority is a 3-bit PCP (0..7).
VLAN_FIELD_MAX = {
  FIELD_VLAN_ID: 4095,
  FIELD_VLAN_PRIORITY: 7,
  # One octet in the IPv4 header. A literal above 255 is a typo,
  # not a rule, and saying so at compile time beats a comparison
  # that can never be true.
  FIELD_TTL: 255,
}


@dataclass(frozen=True)
class FlowField:
  """A read of the per-flow record, e.g. `flow.ttl`.

  Not a FieldRef: it is not read from the packet in front of the
  program but from what the first packet of this flow carried. A
  comparison against it is FALSE when no record exists, which makes
  the first packet of a flow the one that defines the baseline rather
  than the one that trips every rule written against it.
  """
  name: str
  span: "Span"


@dataclass(frozen=True)
class FieldRef:
  """A reference to a packet field, e.g. pkt.proto."""
  name: str
  span: Span


@dataclass(frozen=True)
class ProtoLiteral:
  """A bare protocol keyword (tcp, udp, icmp) as an operand."""
  proto: Proto
  span: Span


@dataclass(frozen=True)
class IntLiteral:
  """An integer operand (decimal or hex)."""
  value: int
  span: Span


@dataclass(frozen=True)
class IPv4Literal:
  """An IPv4 dotted-quad operand stored as a 32-bit big-endian int."""
  value: int
  span: Span


@dataclass(frozen=True)
class CidrLiteral:
  """An IPv4 CIDR operand: prefix bits + prefix length."""
  prefix: int  # 32-bit, masked
  bits: int    # 0..32
  span: Span


@dataclass(frozen=True)
class Ipv6Literal:
  """An IPv6 RFC 5952 canonical address (v0.2).

  Stored as a 128-bit integer in network byte order (high bits in
  the int's high bits — same convention as IPv4Literal). Parser
  validates canonicality before constructing the node; the source
  text that produced this literal is preserved on `.span` for
  error messages.
  """
  value: int  # 128-bit, masked
  span: Span


@dataclass(frozen=True)
class Ipv6CidrLiteral:
  """An IPv6 CIDR operand: prefix bits + prefix length (v0.2).

  prefix is the masked 128-bit value (host bits cleared) — analyser
  emits a warning when the source had non-zero host bits, identical
  to v0.1's IPv4-CIDR rule. bits is 0..128.
  """
  prefix: int  # 128-bit, masked
  bits: int    # 0..128
  span: Span


@dataclass(frozen=True)
class ListLiteral:
  """A `[a, b, c]` list operand. Element types must match the field."""
  items: list[Union["IntLiteral", "IPv4Literal", "Ipv6Literal"]]
  span: Span


@dataclass(frozen=True)
class CidrListLiteral:
  """A `[cidr1, cidr2]` list operand for IPv4 fields."""
  items: list["CidrLiteral"]
  span: Span


@dataclass(frozen=True)
class Ipv6CidrListLiteral:
  """A `[cidr1, cidr2]` list operand for IPv6 fields (v0.2).

  Distinct from CidrListLiteral so the analyser can type-check the
  family of every element uniformly. Mixed-family lists are
  syntactically a `ListLiteral` of mixed operand kinds; the analyser
  rejects them as a type error.
  """
  items: list["Ipv6CidrLiteral"]
  span: Span


@dataclass(frozen=True)
class RangeLiteral:
  """A `lo..hi` integer range operand (inclusive on both ends)."""
  lo: int
  hi: int
  span: Span


# GeoIp is a mutable dataclass (unlike the rest of the AST) because
# call_index and family are filled in by the analyzer pass after
# parsing — the parser doesn't know the call's source-order position
# or its host comparison's LHS family. The other fields (codes, span)
# are immutable in practice; the contract is that only the analyzer
# writes call_index/family, and only once.
@dataclass
class GeoIp:
  """`geoip(<CC>, <CC>, ...)` operand for IP-membership tests (v0.2).

  Codes are always uppercase 2-letter ISO 3166-1 alpha-2 strings;
  the parser enforces shape and the analyzer validates against the
  iso3166 frozen list. `call_index` is the zero-based source-order
  index assigned by the analyzer for the bundle manifest. Per
  FWL_V02_SPEC.md, each textual occurrence is its own call site
  bound to a single family — the family is inferred from the LHS
  of the host comparison and stored once type-checking succeeds.
  Both fields default to sentinel values (-1 / "") at parse time.
  """
  codes: tuple[str, ...]
  call_index: int = -1
  family: str = ""
  span: Span | None = None


# TableRef is mutable for the same reason GeoIp is: `table_id`,
# `resolved` and `family` are filled in by the analyzer once the
# reference has been matched against the unit's `table` declarations.
# The parser knows only the name the author wrote, which may be an
# alias.
@dataclass
class TableRef:
  """A named table as the RHS of `in` (TABLES.md).

  `name` is exactly what the source said — possibly an alias. The
  analyzer resolves it against the unit's `table` declarations and
  stamps `resolved` (the canonical table name), `table_id` (the small
  allocated integer the kernel map is named for) and `family`
  ("ipv4"/"ipv6", taken from the declaration's `kind`, not from the
  comparison's LHS: a table's key width exists before any packet
  does). All three default to sentinels at parse time.

  An unresolvable name is a compile error, never an empty map — a
  table that silently holds nothing is a rule that never matches,
  which in a blocklist is an open firewall.
  """
  name: str
  table_id: int = -1
  resolved: str = ""
  family: str = ""
  span: Span | None = None
  # The declaration's `kind` and `value`, stamped with the rest, so the
  # emitter and both oracles choose a map shape and a key layout from
  # the reference alone instead of a second lookup that could disagree.
  kind: str = ""
  value: str | None = None
  # On the target of `observe dns_responses into <t>`: the `kind = fqdn`
  # table its declaration names (`names = ...`), resolved like any
  # reference, so the observing object declares its trie and every
  # oracle seeds it. None everywhere else.
  names: "TableRef | None" = None
  # On a `kind = dns` reference: (ttl_min, ttl), the seconds an answer's
  # own TTL is held between, stamped with the rest.
  ttl: "tuple[int, int] | None" = None
  # On a `kind = dns` reference: True when the table is keyed by the
  # client's address (observed in an @xdp block) rather than by the
  # endpoint, stamped by the analyzer once the observes are known.
  dns_client: bool = False
  # The declaration's `l7_only`, stamped with the rest: f-l7 alone
  # reads the table, and the datapath has no map of it.
  l7_only: bool = False


Operand = Union[
  ProtoLiteral, IntLiteral, IPv4Literal, CidrLiteral,
  Ipv6Literal, Ipv6CidrLiteral,
  ListLiteral, CidrListLiteral, Ipv6CidrListLiteral,
  RangeLiteral, GeoIp, TableRef,
]


@dataclass(frozen=True)
class Comparison:
  """A field-vs-operand comparison.

  `op` is one of: '==', '!=', '<', '>', '<=', '>=', 'in'. Type
  compatibility between field and operand is enforced by the
  analyzer, not the parser.
  """
  field: FieldRef
  op: str
  operand: Operand
  span: Span
  # `ident(field, table) <op> operand` (TABLES.md values): when set, the
  # left-hand side is not `field` itself but the identity `lookup`
  # holds for it -- the value of the longest prefix covering the
  # address, or IDENT_MISS when none does. `field` stays the address
  # field, so every walk that decides which headers a program parses,
  # and which guards it needs, sees the read it really makes.
  lookup: "TableRef | EndpointRef | None" = None
  # `ident(pkt.src_ip, t, tunnel)` (§ Encapsulation): the identity a
  # tunnel carried for this packet, when it arrived through one, and
  # the table's otherwise. Only on `ident()` of `pkt.src_ip` or
  # `pkt.src_ip6`, only in a tc block.
  carried: bool = False


@dataclass(frozen=True)
class BoolField:
  """A bool field used directly as a condition (e.g. `pkt.tcp.syn`).

  Truthy when the underlying flag bit is set. `not pkt.tcp.syn` is
  modeled as NotOp wrapping a BoolField.
  """
  field: FieldRef
  span: Span


@dataclass(frozen=True)
class NotOp:
  """Logical NOT of a sub-condition."""
  inner: "Condition"
  span: Span


@dataclass(frozen=True)
class AndOp:
  """Left-to-right chain of `and` operands. Short-circuit evaluation."""
  operands: list["Condition"]
  span: Span


@dataclass(frozen=True)
class OrOp:
  """Left-to-right chain of `or` operands. Short-circuit evaluation."""
  operands: list["Condition"]
  span: Span


@dataclass(frozen=True)
class ConntrackStateCompare:
  """`conntrack(pkt).state` compared against state keyword(s) (v0.4).

  A self-contained Condition (like CountCompare) rather than a
  FieldRef-based Comparison: ct_state is its own type with no Tier 2
  local form, so keeping it off the generic field tables avoids
  polluting the port/IP type machinery.

  `op` is '==', '!=', or 'in'. For ==/!= `states` holds exactly one
  CtState; for `in` it holds the (de-duplicated, source-order) list of
  CtStates on the right of `in [ ... ]`.
  """
  op: str
  states: tuple[CtState, ...]
  span: Span


@dataclass(frozen=True)
class ZoneCompare:
  """`pkt.zone` compared against declared zone name(s) (v0.4 § 6.4).

  A self-contained Condition (like ConntrackStateCompare): pkt.zone is
  its own type (the zone enum) and resolves to a compile-time constant
  — the @xdp(<zone>) block the comparison lives in fixes pkt.zone's
  value, so the emitter folds the comparison to 1 or 0.

  `op` is '==', '!=', or 'in'. For ==/!= `zones` holds exactly one zone
  name; for `in` it holds the (de-duplicated, source-order) list of
  names on the right of `in [ ... ]`. Names are validated against the
  program's zone declarations by the analyzer.
  """
  op: str
  zones: tuple[str, ...]
  span: Span


@dataclass(frozen=True)
class PairIn:
  """`(<local read>, <peer read>) in <policy table>`.

  True when the table holds an entry covering the identity `local`
  reads, the identity `peer` reads (or the any-peer `*`), the packet's
  IP protocol and its destination port (FWL_V04_SPEC.md § Policy over
  identities at scale). `local` and `peer` are identity reads --
  `pkt.endpoint` or `ident(<address>, <table>[, tunnel])` -- carried as
  Comparisons with `op` READ_OP and no operand, so every walk that
  already handles an identity read (which fields a program parses,
  where `pkt.endpoint` may appear, which reads a tunnel carries) sees
  these through `reads`.

  If `local`'s address is not in the packet (an IPv6 packet asked for
  `pkt.src_ip`), the pair is false, as any comparison on that field
  is. If `peer`'s is not, only an entry for `*` can admit it.
  """
  local: Comparison
  peer: Comparison
  table: "TableRef"
  span: Span

  @property
  def reads(self) -> tuple[Comparison, Comparison]:
    """The two identity reads, local first."""
    return (self.local, self.peer)


# The `op` of an identity read inside a PairIn: not a comparison of its
# own, and no walk that evaluates one may treat it as one.
READ_OP = "read"


# Layer 7 (FWL_V04_SPEC.md § Layer 7): fields f-l7 reads from a held
# flow's opening bytes, once per flow. `tls.*` from a TLS ClientHello,
# `http.*` from an HTTP/1.x request head, `quic.*` from a QUIC flow's
# first long header.
FIELD_TLS_PRESENT = "tls.present"
FIELD_TLS_SNI = "tls.sni"
FIELD_TLS_ALPN = "tls.alpn"
FIELD_TLS_ECH = "tls.ech"
FIELD_HTTP_PRESENT = "http.present"
FIELD_HTTP_HOST = "http.host"
FIELD_QUIC_VERSION = "quic.version"
L7_BOOL_FIELDS = frozenset({FIELD_TLS_PRESENT, FIELD_HTTP_PRESENT})
L7_NAME_FIELDS = frozenset({FIELD_TLS_SNI, FIELD_HTTP_HOST})
L7_FIELDS = (L7_BOOL_FIELDS | L7_NAME_FIELDS
             | {FIELD_TLS_ALPN, FIELD_TLS_ECH, FIELD_QUIC_VERSION})
# `tls.ech`'s two values.
L7_ECH_VALUES = ("present", "none")
# `quic.version`'s values: the version of a QUIC flow's first long
# header, 1 or 2 (which f-l7 reads), or another (which it cannot).
L7_QUIC_VERSIONS = ("v1", "v2", "other")
# The operators of an L7 comparison. `is` is a bool field read bare.
L7_OPS = ("==", "!=", "ends_with", "contains", "in", "is")


@dataclass(frozen=True)
class L7Compare:
  """A comparison on a Layer 7 field, e.g. `tls.sni ends_with ".x"`.

  Not a Comparison: no packet holds the value, and every walk over
  packet fields must not see it as one. `op` is one of `L7_OPS`;
  `value` is the normalised name, suffix, ALPN string or `tls.ech`
  word, None for `in` (then `table`) and `is` (a bare bool field). On
  an absent field every comparison is false, `!=` included.
  """
  field: str
  op: str
  value: str | None
  table: "TableRef | None"
  span: Span


@dataclass(frozen=True)
class L7Held:
  """`l7`: the block holds this packet's flow for f-l7.

  True when the block's hold predicate matches the packet (the packet
  part of its L7 rules), which is what `allow if conntrack(pkt).state
  in [established, related] and not l7` needs to leave held flows to
  their decision. The parser's only: the analyzer replaces it with the
  hold predicate itself, so no analysed condition holds one.
  """
  span: Span


Condition = Union[
  Comparison, BoolField, NotOp, AndOp, OrOp,
  "CountCompare", ConntrackStateCompare, ZoneCompare, PairIn,
  L7Compare,
]


class RlScope(Enum):
  """Zone scope of a `rate_limit` bucket (FWL_V04_SPEC.md § 6.7).

  ZONE — the bucket is private to the zone program that holds the rule.
    N zones carrying the rule each get their own budget.
  GLOBAL — one bucket for the rule across the whole bundle: every zone
    program that holds that rule shares it, so the budget is spent
    once no matter which zone the traffic arrives on.
  """
  ZONE = "zone"
  GLOBAL = "global"


class RlPrecision(Enum):
  """How a `rate_limit` bucket is counted across CPUs (§ 6.7 `precision=`).

  EXACT — one counter per bucket key for every CPU, read and written
    under a lock, so the budget is N per second per key on the whole
    machine. The default.
  PER_CPU — one counter per bucket key on each CPU, no lock and no
    shared cache line, so the budget is N per second per key per CPU
    that handles the traffic. What every policy got before `precision=`
    existed; kept for flood guards at line rate.
  """
  EXACT = "exact"
  PER_CPU = "per_cpu"


# RateLimit is mutable so the analyzer can fill `global_slot` post-parse,
# mirroring the GeoIp / RateLimitCall call_index convention.
@dataclass
class RateLimit:
  """`rate_limit(<N>, per=<field>[, scope=...][, precision=...])`.

  FWL_V01_SPEC.md:266 for the base form, FWL_V04_SPEC.md § 6.7 for
  `scope=`.

  per_field is the bare bucket key name: src_ip, dst_ip, src_port,
  dst_port. The grammar restricts it to those four; the analyzer
  enforces threshold > 0.

  `scope` defaults to ZONE, which is what every pre-v0.4-§6.7 policy
  meant, so adding the field changes no deployed policy.
  `scope_explicit` records whether the author wrote `scope=` — it drives
  the multi-zone aggregate warning and nothing else, so an author who
  has stated intent is not nagged.
  `global_slot` is the bundle-wide bucket number the analyzer assigns to
  a GLOBAL-scoped rule; -1 for ZONE-scoped ones. Rules that are
  structurally identical share a slot, which is what makes one rule
  written into several zones one bucket.
  `precision` says whether the count is one for every CPU (EXACT, the
  default) or one per CPU; `precision_explicit` whether the author
  wrote `precision=`, which only the source renderers read.
  """
  threshold: int
  per_field: str
  span: Span
  scope: RlScope = RlScope.ZONE
  scope_explicit: bool = False
  global_slot: int = -1
  precision: RlPrecision = RlPrecision.EXACT
  precision_explicit: bool = False


@dataclass(frozen=True)
class Rule:
  """A single firewall rule: action + optional condition + optional modifier.

  v0.1 grammar: `<action> [if <condition>] [<modifier>]`. The
  `if` clause and the modifier are independently optional, so a rule
  may consist of just `<action>`, `<action> if <cond>`,
  `<action> limited by ...`, or all three together.

  `counter_name` is set only for COUNT actions and names the per-CPU
  counter to bump.
  """
  action: Action
  condition: Condition | None
  modifier: RateLimit | None
  span: Span
  counter_name: str | None = None
  log_sample: int | None = None
  # Set only for REDIRECT actions: the destination zone name
  # (FWL_V04_SPEC.md § Zones / Redirect).
  redirect_zone: str | None = None
  # Phase 5 NAT. `nat_addr` is the rewrite target IPv4 as a host-order
  # u32: the new source for SNAT, the new destination for DNAT. None for
  # MASQUERADE (the source is the runtime interface address) and every
  # non-NAT action. `nat_port` is the new destination port for DNAT
  # (None otherwise).
  nat_addr: int | None = None
  nat_port: int | None = None
  # Set only for REMEMBER actions: what to store and where. `remember_key`
  # is the operand whose value becomes the key; `remember_table` names the
  # table it is written into.
  remember_key: object | None = None
  remember_table: str | None = None
  # Set only for OBSERVE actions: what is observed (OBSERVE_DNS) and
  # the `kind = dns` table it is learned into, a TableRef like a
  # remember target.
  observe_what: str | None = None
  observe_table: object | None = None
  # Set only for PROXY actions: the `upstream` the connection is handed
  # to (LAYER7_REDESIGN.md § 12).
  upstream: str | None = None


@dataclass(frozen=True)
class CountCall:
  """A `count(name)` function call returning the counter's value."""
  counter_name: str
  span: Span


@dataclass(frozen=True)
class CountCompare:
  """A comparison involving count(name): count(n) op operand."""
  call: CountCall
  op: str
  operand: "Operand"
  span: Span


@dataclass(frozen=True)
class ChainMarker:
  """A `chain <name>` manual pipeline-split boundary (v0.4 § 6.6).

  Placed between Tier 1 rules, it forces the emitter to start a new
  tail-call stage at the following rule. `name` is a human label for
  the stage (surfaced in the emitted stage filename / manifest). The
  parser records the marker's position as a rule-index boundary on
  ZoneProgram.chain_boundaries; the node itself is not retained in the
  rule list.
  """
  name: str
  span: Span


# IV-A4: the program kinds a block can declare. `xdp` is every block
# before tc existed and stays the default, so an AST built without a
# kind is an XDP block. `tc_ingress` and `tc_egress` are the two clsact
# hooks of an endpoint's host-side interface: on a pod's veth, ingress
# is what the pod SENDS and egress what is delivered TO it.
HOOK_XDP = "xdp"
HOOK_TC_INGRESS = "tc_ingress"
HOOK_TC_EGRESS = "tc_egress"
HOOK_KINDS: tuple[str, ...] = (HOOK_XDP, HOOK_TC_INGRESS, HOOK_TC_EGRESS)
TC_HOOKS: frozenset[str] = frozenset({HOOK_TC_INGRESS, HOOK_TC_EGRESS})


@dataclass(frozen=True)
class Hook:
  """The `@xdp(<zone>)`, `@tc_ingress(<zone>)` or `@tc_egress(<zone>)` line.

  `interface` is the argument -- a zone name, or a bare interface name
  in the degenerate single-`@xdp` file. `kind` is which program the
  block compiles to (HOOK_KINDS).
  """
  interface: str
  span: Span
  kind: str = HOOK_XDP

  @property
  def is_tc(self) -> bool:
    """True for a `@tc_ingress` / `@tc_egress` block."""
    return self.kind in TC_HOOKS


@dataclass(frozen=True)
class EndpointRef:
  """The left side of `pkt.endpoint <op> <operand>` (IV-A4).

  Stands where an `ident(f, t)` comparison has its TableRef: the
  identity is read from a map rather than from the packet, by a key the
  program already has. Here the map is the endpoint map `fd` writes on
  `attach endpoint`, and the key is the ifindex the tc program runs on.
  Carried in `Comparison.lookup` so every walk that already handles an
  identity read handles this one, and branches only where the two
  differ: which map, and that no packet field gates it.
  """
  span: Span


@dataclass(frozen=True)
class DefaultRule:
  """An explicit `default <action>` final rule (FWL_V01_SPEC.md:105)."""
  action: Action
  span: Span


class LocalType(Enum):
  """Static types for Tier 2 locals (FWL_V02_SPEC.md § Tier 2 / Type rules).

  v0.2 has no list-shaped local types; the type universe is exactly
  the six scalars listed below. The smallest unsigned integer type
  containing an integer literal value (u16 for 0..65535, u32 for
  larger) is selected by the analyzer's literal-typing pass.
  """
  BOOL = "bool"
  U16 = "u16"
  U32 = "u32"
  IPV4 = "ipv4"
  IPV6 = "ipv6"
  PROTO = "proto"


@dataclass(frozen=True)
class LocalRead:
  """A local variable read inside a Tier 2 condition or scalar_expr.

  The grammar admits `identifier` in both `lvalue`/`rvalue` (locals
  on either side of a comparison) and `bool_primary` (a bare `bool`
  local as an `if` primary). The analyzer resolves the name to the
  function's locals, type-checks the use, and emits the
  read-before-assignment error when the name has no preceding
  assignment on every path. Stays as a `LocalRead` in the AST so the
  emitter can emit the C local variable name.
  """
  name: str
  span: Span


# RateLimitCall is mutable to let the analyzer fill `call_index`
# post-parse, mirroring the GeoIp convention.
@dataclass
class RateLimitCall:
  """`rate_limit(<N>, per=<field>)` as a primary inside a Tier 2 condition.

  Distinct from RateLimit (which is a Tier 1 rule modifier). Per
  FWL_V02_SPEC.md, this primary form is bool-valued: true when the
  bucket for the per-field bucket key is at or above the threshold.
  call_index is assigned by the analyzer in source-order, mirroring
  Tier 1 rate_limit's per-rule-idx slot allocation. `precision` is the
  modifier's (RlPrecision), and defaults the same way.
  """
  threshold: int
  per_field: str
  span: Span
  call_index: int = -1
  precision: RlPrecision = RlPrecision.EXACT
  precision_explicit: bool = False


@dataclass(frozen=True)
class AssignStmt:
  """A Tier 2 local-variable assignment (`name = scalar_expr`).

  RHS is the `scalar_expr` AST node — one of: Comparison, BoolField,
  NotOp, AndOp, OrOp, LocalRead, FieldRef, IntLiteral, IPv4Literal,
  Ipv6Literal, ProtoLiteral, RateLimitCall (analyzer-rejected here per
  spec), GeoIp (rejected per spec). The analyzer narrows the surface
  and infers the local's type from the first source-order assignment.
  """
  name: str
  rhs: "ScalarExpr"
  span: Span


@dataclass(frozen=True)
class ActionStmt:
  """A Tier 2 action statement: allow / drop / log / count <name>.

  allow and drop are terminal; log and count are non-terminal and
  fall through to the next statement. Mirrors Action+Rule from
  Tier 1 but as a statement form.
  """
  action: Action
  span: Span
  counter_name: str | None = None
  # Set only for REDIRECT actions in a Tier 2 body: destination zone.
  redirect_zone: str | None = None
  # Phase 5 NAT (Tier 2): rewrite target IPv4 (host-order u32) for
  # SNAT/DNAT, and destination port for DNAT. None for MASQUERADE and
  # non-NAT actions. Mirrors Rule.nat_addr / Rule.nat_port.
  nat_addr: int | None = None
  nat_port: int | None = None


@dataclass(frozen=True)
class CallStmt:
  """A Tier 2 `helper(pkt)` call statement (v0.4 § 6.5 multi-def).

  Invokes a top-level helper `def` (resolved by `name` against
  Program.helpers). The helper compiles to a `static __noinline` BPF
  function; the call site checks its return value and propagates a
  terminal verdict (allow/drop/redirect) while falling through on the
  helper's non-terminal fall-out. Non-terminal side effects (count,
  log, NAT rewrite, conntrack create) happen inside the helper.
  """
  name: str
  span: Span


@dataclass(frozen=True)
class IfStmt:
  """A Tier 2 `if` / `elif` / `else` chain (FWL_V02_SPEC.md grammar).

  An IfStmt holds the leading `if`'s condition and body, plus an
  ordered list of (cond, body) tuples for `elif` branches and an
  optional final `else` body. Each body is a list of statements.
  """
  cond: "Condition"
  body: list["Stmt"]
  elif_branches: list[tuple["Condition", list["Stmt"]]]
  else_body: list["Stmt"] | None
  span: Span


# A Tier 2 statement is one of these shapes.
Stmt = Union[IfStmt, AssignStmt, ActionStmt, CallStmt]


# A `scalar_expr` is the RHS of an `AssignStmt`, narrowed at analysis
# time. The grammar admits a broader set; the analyzer rejects
# list/CIDR/range/geoip_call/rate_limit_call RHSs with the spec's
# "scalar RHS" error message.
ScalarExpr = Union[
  Comparison, BoolField, NotOp, AndOp, OrOp,
  LocalRead, FieldRef,
  IntLiteral, IPv4Literal, Ipv6Literal, ProtoLiteral,
]


@dataclass(frozen=True)
class FunctionDef:
  """A Tier 2 `def <name>(pkt):` function (v0.2).

  `name` is the bare identifier; `body` is the ordered statement list
  (at least one statement, per FWL_V02_SPEC.md Edge cases). v0.2
  permits exactly one FunctionDef per Program; mixing with Tier 1
  rules is a compile error caught by the analyzer.
  """
  name: str
  body: list[Stmt]
  span: Span


@dataclass(frozen=True)
class EndpointsDecl:
  """An `endpoints <name>` declaration (IV-A4).

  A zone whose members are not listed: `fd` attaches them at runtime
  (`attach endpoint <ifname> <identity>`), one shared program per hook
  for every member, so a pod appearing or going away is an attach or a
  detach and never a compile. It shares the zone namespace -- `pkt.zone`
  compares against it like any zone -- and is the only thing a
  `@tc_ingress` / `@tc_egress` block may name.

  `hooks` is filled by the analyzer: the tc hooks the unit has a block
  for on this zone. IV-A3 delivery reads it -- a zone with a
  `@tc_egress` block polices what is delivered to its members, so a
  frame delivered into one must pass through that hook.
  """
  name: str
  span: Span
  hooks: tuple[str, ...] = ()
  # Per-endpoint anti-spoofing: the zone's @tc_ingress program drops a
  # frame whose source is not an address `fd` recorded for the veth it
  # arrived on. On unless `{ source_check = off }`.
  source_check: bool = True
  # Services (`{ services = <table> }`): the zone's @tc_ingress program
  # translates a packet to a Service frontend in that table to one of
  # its backends before any rule reads it, and its @tc_egress program
  # translates the replies back after the rules have passed them.
  # `services` is the frontend table and `backends` the backend table
  # its declaration names, both bound by the analyzer.
  services: "TableRef | None" = None
  backends: "TableRef | None" = None
  # IPv6 Services (`{ services6 = <table> }`): the same translation for
  # IPv6 frontends, from a `kind = service6` table whose `backends` is a
  # `kind = backend6` table. Its own maps (`fwl_svc6_*`), compiled in
  # only when a zone names one, so an IPv4-only bundle is unchanged.
  services6: "TableRef | None" = None
  backends6: "TableRef | None" = None
  # A frontend table's `origins = <table>` (`kind = origin`, and
  # `origin6` for `services6`), bound by the analyzer like `backends`:
  # a frontend whose value carries `+origins` is translated only for a
  # source that table classifies under its number, and to the number
  # it gives. Unnamed (an empty name) when the frontend table has none.
  origins: "TableRef | None" = None
  origins6: "TableRef | None" = None
  # A frontend table's `affinity = <table>` (`kind = affinity`), bound
  # by the analyzer like `origins`: a frontend whose value carries
  # `+affinity` and whose number has an entry there keeps each client on
  # the backend it was given until that client has sent it nothing for
  # the entry's seconds (`timeoutSeconds`). Unnamed when the frontend
  # table has none: affinity is then the stateless hash of the client.
  # `services` and `services6` may name the same table.
  affinity: "TableRef | None" = None
  affinity6: "TableRef | None" = None
  # Masquerade (`{ masquerade = <table> }`): the zone's @tc_egress
  # program gives a packet from a local endpoint of another zone, bound
  # for an address outside that `cidr4` table, the zone's own address
  # as its source, after every rule and the Services reverse; its
  # @tc_ingress program translates the replies back before anything
  # else. The zone's address is the one `fd` recorded for the endpoint
  # attached to it.
  masquerade: "TableRef | None" = None
  # IPv6 masquerade (`{ masquerade6 = <table> }`): the same for a pod's
  # IPv6 packet, bound for an address outside that `cidr6` table (and
  # never to a link-local or multicast one), translated to the zone's
  # IPv6 address. Its own maps (`fwl_nat6`, `fwl_nat6_cfg_<zone>`),
  # compiled in only when a zone translates IPv6, so an IPv4-only
  # bundle is unchanged.
  masquerade6: "TableRef | None" = None
  # `{ snat_remote = on }`: a Service flow this zone translates to a
  # backend that is not on this node is given the zone's address as
  # its source too, and sent on by a FIB lookup, so the reply comes
  # back through this node (NodePort, `externalTrafficPolicy:
  # Cluster`). Its reply is translated back and sent on the same way.
  snat_remote: bool = False
  # Direct server return (`{ dsr = <table> }`, needs `snat_remote`): a
  # Service flow this zone translates to a backend on another node
  # whose address that `cidr4` set covers keeps the client's address,
  # and its first packet (a TCP SYN; every UDP datagram) carries the
  # frontend to the backend's node in an IPv4 option, so that node
  # answers the client itself, from the frontend. The zone also reads
  # such an option from the wire: a packet to a local backend of the
  # frontend it names records the reverse entry that gives the reply
  # its frontend, and loses the option. A backend outside the set, a
  # fragment of a UDP datagram and IPv6 keep `snat_remote`.
  dsr: "TableRef | None" = None
  # XDP NodePort acceleration (`{ accelerate = xdp }`, needs
  # `snat_remote`): the zone gets a third object, `<zone>.xdp.bpf.o`,
  # which `fd` attaches to the endpoint's XDP hook in driver mode. It
  # takes a packet only where the tc objects' whole work on it is known
  # to end in a send back out of the same interface -- a frontend's
  # flow for a backend on another node, a `snat_remote` flow's reply --
  # and does that work there, with the same code; everything else is
  # XDP_PASS and the tc objects' (FWL_V04_SPEC.md § XDP NodePort).
  accelerate: bool = False
  accelerate_span: "Span | None" = None
  # Encapsulation (`{ tunnel = <table> }`): the zone's endpoint is a
  # collect_md tunnel device (VXLAN). Its @tc_egress program gives every
  # packet the stack sends into the device a tunnel key -- the node that
  # holds the destination, from that `cidr4`/`ipv4` table with `value =
  # ipv4`, and the sender's identity as the VNI -- after its rules; its
  # @tc_ingress program reads the key of every packet the device
  # decapsulated, checks the inner source against the node it came
  # from, and stamps the carried identity on the packet before its rules.
  tunnel: "TableRef | None" = None
  # IPv6 over the tunnel (`{ tunnel6 = <table> }`): the same for an
  # IPv6 inner packet, with the IPv6 node map -- a `cidr6`/`ipv6` table
  # with `value = ipv4`, each node's IPv6 podCIDR and IPv6 address
  # mapped to the node's (IPv4) tunnel endpoint. The underlay family is
  # the node map's value family. A zone that names `tunnel`, `tunnel6`
  # or both is a tunnel zone; each family crosses only if its map is
  # named.
  tunnel6: "TableRef | None" = None
  # Handoff (`{ handoff = <endpoints zone> }`): the zone's endpoint is
  # an L3 device (WireGuard), whose packets carry no Ethernet header.
  # Its @tc_ingress program is fixed: a packet addressed to the named
  # zone's own address, for which that zone's reverse translation holds
  # a reply mapping, is given an Ethernet header addressed to the named
  # zone's endpoint and redirected into that interface's ingress, where
  # the translation runs. Everything else goes on to the stack. The
  # name of the zone, and where it was written.
  handoff: str | None = None
  handoff_span: "Span | None" = None
  # An L3 device (`{ l3 = on }`, FWL_V04_SPEC.md § L3 devices): the
  # zone's endpoint carries bare IP packets, with no Ethernet header
  # (WireGuard, a TUN device), so its programs read the IP header at
  # the start of the packet. A handoff zone's endpoint is one, written
  # or not. Set by the analyzer: whether the zone's blocks are the
  # policy's (a handoff zone with none keeps its fixed program alone).
  l3: bool = False
  l3_span: "Span | None" = None
  l3_rules: bool = False
  # Socket-level Services (`{ sockets = host }`): the zone's frontends
  # are also translated for the node's own sockets -- the node's
  # processes and hostNetwork pods -- by cgroup programs at connect and
  # sendmsg time (connect4 / sendmsg4), with the frontend given back to
  # the application at recvmsg and getpeername. Needs `services`. One
  # object per bundle (`fwl_sock.bpf.o`), which `fd` attaches to a
  # cgroup; the per-packet translation at the veth is unchanged.
  sockets: str | None = None
  sockets_span: "Span | None" = None
  # Drop events (`{ drop_events = on | <rate> }`): the zone's tc
  # programs record each packet a rule or the default drops into the
  # bundle's `fwl_drop_events` ring, at most this many per second across
  # the node, and count what they recorded, suppressed and lost
  # (`fwl/drop_abi.py`). 0, the default, records nothing and emits
  # nothing: the zone's objects are what they were without it.
  drop_events: int = 0
  drop_events_span: "Span | None" = None
  # Verdict counters (`{ stats = on }`): each of the zone's tc programs
  # counts the packets and bytes of every verdict it returns in a
  # per-CPU array of its own (`fwl/verdict_abi.py`). Off, the default,
  # emits nothing.
  stats: bool = False
  stats_span: "Span | None" = None
  # Flow records (`{ flow_records = on | <rate> }`, `flow_sample = N`):
  # the zone's tc programs record each flow a rule or the default admits
  # as it opens -- the packet whose admission makes its conntrack entry
  # -- into the bundle's `fwl_flow_events` ring, at most this many per
  # second across the node, of the flows a 1-in-`flow_sample` hash of
  # the tuple keeps, and count what they recorded, suppressed, lost and
  # left out (`fwl/flow_abi.py`). 0, the default, records nothing and
  # emits nothing: the zone's objects are what they were without it.
  flow_records: int = 0
  flow_records_span: "Span | None" = None
  flow_sample: int = 1
  flow_sample_span: "Span | None" = None
  # Layer 7 (FWL_V04_SPEC.md § Layer 7), as a `zone` has them: what a
  # flow the zone's @tc_ingress block holds meets while f-l7 is gone,
  # and whether the names of the flows it allows are recorded too.
  l7_bypass: bool = False
  l7_unavailable_span: "Span | None" = None
  l7_names_all: bool = False
  l7_names_span: "Span | None" = None

  @property
  def is_tunnel(self) -> bool:
    """True when the zone's endpoint is a tunnel device (`tunnel`,
    `tunnel6` or both)."""
    return self.tunnel is not None or self.tunnel6 is not None

  @property
  def tunnel_maps(self) -> tuple:
    """The node maps the zone names, IPv4's first."""
    return tuple(r for r in (self.tunnel, self.tunnel6) if r is not None)

  @property
  def is_handoff(self) -> bool:
    """True when the zone hands replies to another zone (`handoff`)."""
    return self.handoff is not None

  @property
  def is_l3(self) -> bool:
    """True when the zone's endpoint is an L3 device (`l3 = on`, or a
    handoff zone's): its packets start at the IP header."""
    return self.l3 or self.handoff is not None

  @property
  def translates_addresses(self) -> bool:
    """True when the zone's programs carry the tc NAT (`fwl_nat`)."""
    return (self.masquerade is not None or self.masquerade6 is not None
            or self.snat_remote)

  @property
  def translates6(self) -> bool:
    """True when the zone's programs carry the IPv6 tc NAT (`fwl_nat6`):
    IPv6 masquerade, or `snat_remote` over IPv6 Services."""
    return self.masquerade6 is not None or (
      self.snat_remote and self.services6 is not None)

  @property
  def polices_delivery(self) -> bool:
    """True when the zone has a `@tc_egress` block (IV-A3)."""
    return HOOK_TC_EGRESS in self.hooks


@dataclass(frozen=True)
class ZoneDecl:
  """A `zone <name> = [<iface>, ...]` declaration (v0.4 § 6.1).

  Declared at the top of a .fw file, before any @xdp block. `name` is
  the zone identifier; `interfaces` is the ordered tuple of interface
  names (resolved to ifindexes by the daemon at load time). The
  analyzer rejects empty zones, duplicate zone names, and an interface
  appearing in more than one zone.
  """
  name: str
  interfaces: tuple[str, ...]
  span: Span
  # Drop events (`{ drop_events = on | <rate> }`): the zone's XDP
  # program records each packet a rule or the default drops into the
  # bundle's `fwl_drop_events` ring, as an endpoints zone's tc programs
  # do, at most this many per second across the node. 0, the default,
  # records nothing and emits nothing.
  drop_events: int = 0
  drop_events_span: "Span | None" = None
  # Layer 7 (FWL_V04_SPEC.md § Layer 7): `l7_unavailable = closed |
  # bypass`, what a held flow's data meets while f-l7 is gone, and
  # `l7_names = drops | all`, whether f-l7 records the names of the
  # flows it allows as well as of those it drops (decision 3).
  l7_bypass: bool = False
  l7_unavailable_span: "Span | None" = None
  l7_names_all: bool = False
  l7_names_span: "Span | None" = None
  # Verdict counters (`{ stats = on }`): the zone's program counts the
  # packets and bytes of every verdict it returns in a per-CPU array of
  # its own (`fwl/verdict_abi.py`). Off, the default, emits nothing.
  stats: bool = False
  stats_span: "Span | None" = None


# TABLES.md: the kinds a `table` declaration may name -- the shape of
# its key. `cidr4` and `cidr6` are LPM tries, the shape geoip() already
# proves end to end on the rig. `ipv4` and `ipv6` are exact-match hashes
# on one address: written by rules (`ttl`) or fed from a file
# (`source`). `ident` is an exact-match hash on a u32 identity, the key
# of a selector table, and `port` one on a u16 port. Anything else is
# refused at parse: an unimplemented kind that parses is worse than one
# that does not.
TABLE_KINDS: tuple[str, ...] = (
  "cidr4", "cidr6", "ipv4", "ipv6", "ident", "port", "service",
  "backend", "service6", "backend6", "origin", "origin6", "affinity",
  "policy", "fqdn", "dns", "cgroup",
)

# kind -> what its entries and its LHS must be: an address family, or
# "ident" / "port" for the scalar kinds.
TABLE_KIND_FAMILY: dict[str, str] = {
  "cidr4": "ipv4",
  "cidr6": "ipv6",
  "ipv4": "ipv4",
  "ipv6": "ipv6",
  "ident": "ident",
  "port": "port",
  "service": "service",
  "backend": "backend",
  "service6": "service6",
  "backend6": "backend6",
  "origin": "origin",
  "origin6": "origin6",
  "affinity": "affinity",
  "policy": "policy",
  "fqdn": "fqdn",
  "dns": "dns",
  "cgroup": "cgroup",
}

# A cgroup table (FWL_V04_SPEC.md § pkt.cgroup): cgroup v2 ids, each a
# u64 as the kernel numbers them (the inode number of the cgroup's
# directory), fed from a file, a set. Read only by `pkt.cgroup in`.
TABLE_CGROUP_KIND = "cgroup"
CGROUP_ID_MAX = (1 << 64) - 1

# Services: a frontend table (`kind = service`, `<vip>:<port>/<proto>`
# -> a service number) and its backend table (`kind = backend`,
# `<number>/<address>:<port>`). Read by the endpoints zone that names
# them (`endpoints pods { services = <table> }`), never by a rule.
# `service6` / `backend6` are the same over IPv6
# (`[<vip6>]:<port>/<proto>`, `<number>/[<address6>]:<port>`), read by
# a zone's `services6`.
TABLE_SERVICE_KINDS: frozenset[str] = frozenset(
  {"service", "backend", "service6", "backend6", "origin", "origin6",
   "affinity"})

# The frontend kinds, which carry a service number and name a backend
# table: kind -> the kind its `backends` must be.
TABLE_FRONTEND_KINDS: dict[str, str] = {
  "service": "backend", "service6": "backend6"}

# A frontend table's origins (`origins = <table>`): kind -> the kind
# that table must be. An origin entry, `<number>/<prefix>=<number>`,
# classifies a frontend's sources by longest prefix: a source no entry
# of the frontend's number covers is refused, and one that is covered
# is translated to the backends of the number the entry gives. It is
# how a LoadBalancer's `loadBalancerSourceRanges` and its
# `externalTrafficPolicy: Local` (in-cluster sources to every backend,
# the rest to this node's) are written (docs/FWL_V04_SPEC.md §
# Services, "Origins").
TABLE_ORIGIN_KINDS: dict[str, str] = {
  "service": "origin", "service6": "origin6"}

# A frontend table's affinity timeouts (`affinity = <table>`): kind ->
# the kind that table must be. An affinity entry, `<number>=<seconds>`,
# is ClientIP session affinity's `timeoutSeconds` for the frontend of
# that number: a client keeps the backend it was given while it keeps
# sending, and may be given another once it has been silent that long.
# The key is a number, not an address, so one table serves both
# families (docs/FWL_V04_SPEC.md § Services, "Affinity timeouts").
TABLE_AFFINITY_KINDS: dict[str, str] = {
  "service": "affinity", "service6": "affinity"}

# A policy table (FWL_V04_SPEC.md § Policy over identities at scale):
# NetworkPolicy admission held as data. An entry is (local identity,
# peer identity, protocol, destination port block), written
# `<local>/<peer>/<proto>[/<ports>]`; it is read only by `(<local
# read>, <peer read>) in <table>`, which is true when an entry covers
# the two identities, the packet's protocol and its destination port.
# An LPM trie, so a port block is one entry and one lookup. A set: the
# trie's value is a presence byte.
TABLE_POLICY_KIND = "policy"
# The peer that stands for every peer, `*` in an entry: an entry for it
# admits whatever the peer is, including a packet whose peer read has
# no address of its family to read.
POLICY_ANY_PEER: int = 0xFFFFFFFF
# The trie's prefix lengths, in bits of the key after `prefixlen`:
# local and peer (64), then the protocol (8), then the port (16).
POLICY_PLEN_ANY_PROTO: int = 64
POLICY_PLEN_PROTO: int = 72
POLICY_PLEN_PORT: int = 88

# DNS-observed tables (FWL_V04_SPEC.md § DNS-observed tables).
#
# `fqdn`: names and wildcards, each valued with a name class (a u32
# identity, never 0): `www.example.com=7`, `*.example.com=8`, `*=9`. A
# fed table, read only through the `names` of a `dns` table. An LPM
# trie keyed by the name written backwards, so a wildcard is a prefix
# of every name under it and one lookup finds the most specific entry.
TABLE_FQDN_KIND = "fqdn"
# `dns`: learned by `observe dns_responses into <table>`, never fed:
# (the endpoint, an answer's address) -> the class of the name the
# endpoint asked for, until the answer's own TTL, held between the
# table's `ttl_min` and `ttl`, runs out. Read with `ident(<address>,
# <table>)` in a tc block, which is the class for this endpoint, or 0.
TABLE_DNS_KIND = "dns"
# How a `dns` table is keyed, which the block that observes into it
# decides (FWL_V04_SPEC.md § DNS-observed tables): an endpoints zone's
# @tc_egress learns for the endpoint the answer is delivered to; an
# ordinary zone's @xdp for the client address it is delivered to, so a
# gateway classes what each of its clients resolved.
DNS_KEY_ENDPOINT = "endpoint"
DNS_KEY_CLIENT = "client"
# What `observe` may observe. A set expected to grow (CONVERSATIONAL_
# RULES.md); a word nobody implemented must not parse.
OBSERVE_DNS = "dns_responses"
OBSERVE_WHAT: tuple[str, ...] = (OBSERVE_DNS,)
# The bounds of the parse, the same in the program and the interpreter.
# A name is at most 255 bytes on the wire (RFC 1035 § 2.3.4), so the
# whole of any name fits: the trie's key holds 256 bytes. At most
# DNS_ANSWERS_MAX answer records are read; the rest are not learned.
# An answer's owner name is skipped over at most DNS_OWNER_LABELS_MAX
# labels before a compression pointer or the root.
DNS_NAME_WIRE_MAX = 255
DNS_KEY_NAME_BYTES = 256
DNS_ANSWERS_MAX = 8
DNS_OWNER_LABELS_MAX = 32
DNS_PORT = 53
# A `dns` table's `ttl_min` when it does not say: one second, so an
# answer with TTL 0 -- "do not cache" -- still lets the connection that
# asked for it open.
DNS_TTL_MIN_DEFAULT = 1

# The kinds keyed by an address: the only ones `ident(...)` can read and
# the only ones that may carry a `value`.
TABLE_ADDRESS_KINDS: frozenset[str] = frozenset(
  {"cidr4", "cidr6", "ipv4", "ipv6"}
)

# The value types a table may carry (`value = ...`): a u32 identity,
# read with `ident(...)`, and an IPv4 address -- a tunnel endpoint, read
# by an endpoints zone's `tunnel` or `tunnel6` (the node map: podCIDR ->
# the node that holds it). Both are four bytes, a host-order u32 in the
# map. A table with no `value` is a set and answers only `in`.
TABLE_VALUE_TYPES: tuple[str, ...] = ("ident", "ipv4")

# The kinds that may carry an IPv4 value: the node maps, keyed by the
# IPv4 (`tunnel`) or IPv6 (`tunnel6`) prefixes and addresses of the
# cluster, each mapped to a node's IPv4 tunnel endpoint.
TABLE_ADDR_VALUE_KINDS: frozenset[str] = frozenset(
  {"cidr4", "ipv4", "cidr6", "ipv6"}
)

# Encapsulation (FWL_V04_SPEC.md § Encapsulation). The reserved
# identities a tunnel treats specially: a node's own traffic is carried
# as REMOTE_NODE (what the receiving node calls the sender), and HOST is
# never accepted from a tunnel -- it is the receiving node's own. A
# carried identity is the 24 bits of a VXLAN network identifier.
IDENT_HOST: int = 1
IDENT_REMOTE_NODE: int = 2
TUNNEL_IDENT_MAX: int = 0xFFFFFF

# What `ident(...)` reads when no entry covers the address: the reserved
# identity 0, "world" -- an address the ipcache does not know. A miss is
# a value and not an absence, so `ident(a, t) == 1234` is false on a
# miss, `ident(a, t) != 1234` true, and `ident(a, t) in sel` true
# exactly when `sel` holds 0. No entry may map an address to 0 (fd
# refuses it): an entry that reads like a miss is a delete spelled
# differently.
IDENT_MISS: int = 0
IDENT_MAX: int = 0xFFFFFFFF

# The prefix kinds are tries and match a range; the exact kinds are
# hashes and match one address. A rule can only write the exact kinds:
# `remember pkt.src_ip` has one address to store and no prefix length
# to invent, and inventing /32 would silently make a learned table
# behave differently from a fed one that meant something by its masks.
TABLE_EXACT_KINDS: frozenset[str] = frozenset({"ipv4", "ipv6"})


@dataclass(frozen=True)
class TableDecl:
  """A `table <name> { ... }` declaration (TABLES.md).

  A named set whose contents come from outside the rule text. `kind`
  fixes the key width, `max_entries` the capacity the BPF map is
  created with, and `source` the file the contents are read from.

  All three are explicit on purpose. Everywhere else FWL infers
  element types; a table cannot, because the map must be created
  before any element exists and an empty table still has a key size.
  Capacity lives in the policy rather than the config so that it is
  reviewable and diffable beside the rules that depend on it.
  """
  name: str
  kind: str
  max_entries: int
  # None for a table rules write. Exactly one of `source` and `ttl_s`
  # is set: a fed table has a file behind it, a learned table has an
  # expiry instead, because nothing else would ever remove an entry a
  # rule inserted and an unbounded table is a denial of service.
  source: str | None
  span: Span
  ttl_s: int | None = None
  # True when `fd` may change the contents at runtime through its
  # control socket (`writable = true`). Only a fed table can be: every
  # runtime write goes through to `source` first, so the file is still
  # what a reload, a restart or a reboot reconciles against.
  writable: bool = False
  # `value = ident`: every entry carries a u32 identity, read with
  # `ident(field, table)`. None for a set, which answers only `in`.
  # "service" for a frontend table, whose entries carry a service
  # number.
  value: str | None = None
  # A frontend table's backend table (`backends = <table>`) and the
  # size of each service's selection table (`slots = <n>`). None for
  # every other kind.
  backends: str | None = None
  slots: int | None = None
  # A frontend table's origin table (`origins = <table>`), or None.
  origins: str | None = None
  # A frontend table's affinity table (`affinity = <table>`), or None.
  affinity: str | None = None
  # A `dns` table's name table (`names = <fqdn table>`) and the floor
  # an answer's TTL is held to (`ttl_min`); `ttl_s` is the ceiling.
  names: str | None = None
  ttl_min_s: int | None = None
  # A `dns` table's key, DNS_KEY_ENDPOINT or DNS_KEY_CLIENT: never
  # written in the policy, set by the analyzer from the block that
  # observes into it. None for every other kind.
  dns_key: str | None = None
  # `l7_only = true`: f-l7 alone reads it, in the packet part of L7
  # rules; the datapath reads every such comparison as true and has no
  # map of it (FWL_V04_SPEC.md § Layer 7, "Tables f-l7 alone reads").
  l7_only: bool = False
  # `box_resolver = true` on a `dns` table: the answers this box's own
  # DNS resolver sends (UDP from port 53, out of any interface the
  # bundle's XDP is on) are learned too, for the client each is sent
  # to, by the bundle's egress tracker. Makes the table client-keyed.
  box_resolver: bool = False


@dataclass(frozen=True)
class TableAlias:
  """A `table <alias> = <target>` declaration (TABLES.md).

  One table under a second name so a block of policy pasted from
  elsewhere keeps the vocabulary it was written with. The alias
  resolves at compile time and allocates nothing: alias and target are
  one table, one id, one set of contents.
  """
  name: str
  target: str
  span: Span


# `upstream` modes (LAYER7_REDESIGN.md § 12). `proxy_v2`: fwd connects
# the leg to the upstream from the box's own address and f-l7 sends a
# PROXY protocol v2 header first. `transparent`: fwd connects the leg
# from the client's own address and port and f-l7 sends no header; the
# proxy must route its replies to clients through the box (on the box
# itself, or behind a zone's port), `l7_rules._check_transparent_rule`.
UPSTREAM_PROXY_V2 = "proxy_v2"
UPSTREAM_TRANSPARENT = "transparent"
UPSTREAM_MODES = (UPSTREAM_PROXY_V2, UPSTREAM_TRANSPARENT)


@dataclass(frozen=True)
class UpstreamDecl:
  """An `upstream <name> { address = ... port = ... mode = ... }`
  declaration: the user's own proxy (Envoy, HAProxy, Squid) that
  `proxy to <name>` hands connections to (LAYER7_REDESIGN.md § 12).

  `address` is the proxy's address as written (IPv4 or IPv6), `family`
  4 or 6, `port` its port, `mode` one of `UPSTREAM_MODES`. `attr_spans`
  are the spans of the attributes as written, by name.
  """
  name: str
  address: str
  family: int
  port: int
  mode: str
  span: Span
  attr_spans: tuple = ()


@dataclass(frozen=True)
class L7Park:
  """Where an `@xdp` block holds flows for f-l7 (LAYER7_REDESIGN.md § 2).

  `position` is the index of the rule the park runs before (the
  block's first L7 rule; `len(rules)` for the end), which comes after
  every rewrite of the block. `hold` is the hold predicate: the packet
  part of the block's L7 rules, flow-stable fields only, which marks a
  flow PENDING at its SYN. `fail_open` is the zone's
  `l7_unavailable = bypass`: f-l7 gone, a pending flow is allowed
  uninspected instead of held.
  """
  position: int
  hold: Condition
  fail_open: bool = False
  # Set by the analyzer from L7 rules (milestone 2): the program
  # forwards a flow f-l7 allowed by the action of the rule it decided
  # by (`l7_rule`, counted from `position`; `len(rules) - position` is
  # the default), forwards a pending flow's handshake by the first
  # rule that could allow it, and treats every L7 rule as false for a
  # packet it does not hold. A park built without L7 rules (the
  # milestone-1 tests) leaves it False: the rules after the park run
  # as written.
  dispatch: bool = False
  # The `l7_rule` whose action a flow the fail mode bypasses is
  # forwarded by, or None (`l7_unavailable = closed`).
  bypass: int | None = None
  # The datapath tail: the index of the rule after the block's last L7
  # rule when some rule from there on reads what f-l7 cannot (an
  # identity, a policy pair, a table without a source), else None.
  # The park then reads those rules and the default on each segment it
  # copies and passes the entry they pick (`l7_rule` + 1) in the copy
  # event's `tail`; f-l7, when no rule before them decides the flow,
  # decides it by that entry (FWL_V04_SPEC.md § Layer 7, "The datapath
  # tail").
  tail: int | None = None
  # `proxy to` (LAYER7_REDESIGN.md § 12): the terminate predicate, the
  # part of the hold predicate whose flows f-l7 terminates (TCP to a
  # port some `proxy to` rule's packet part can match), or None for a
  # block without `proxy to`. At the SYN such a flow's entry turns
  # TERMINATE and its packets go up to the box's own stack, where
  # f-l7's listener takes the connection; the rest of the hold is
  # parked as before.
  terminate: "Condition | None" = None
  # `proxy to` below a source rewrite (`masquerade`, `snat`): the index
  # of the block's first rewrite, where the terminate step runs on the
  # packet as the client sent it, before any rewrite; a flow it
  # terminates is not rewritten, the source the rewrites would give it
  # is noted in its entry (`l7_guard`, `l7_released`) for the onward
  # leg, and it goes up at the park. None: the terminate step runs in
  # the park, as before.
  prewrite: int | None = None


@dataclass(frozen=True)
class ZoneProgram:
  """One @xdp(<zone>) block — the policy for a single zone (v0.4 § 6.2).

  Holds exactly what a v0.2 `Program` did: a hook plus either a Tier 1
  rule sequence (`rules` + optional `default`) or a single Tier 2
  `function`. `hook.interface` carries the @xdp argument — a zone name
  when the file declares zones, or a bare interface name in the
  degenerate single-block case (one implicit zone). Each zone compiles
  to its own BPF program.
  """
  hook: Hook
  rules: list[Rule] = field(default_factory=list)
  default: DefaultRule | None = None
  function: FunctionDef | None = None
  # v0.4 § 6.6: rule indices at which a manual `chain` forces a new
  # pipeline stage. Each value b means rules[b:] start a fresh stage.
  # Empty when the source has no `chain` markers.
  chain_boundaries: tuple[int, ...] = ()
  # True for the @tc_ingress block the analyzer gives a source-checked
  # endpoints zone whose policy writes none: it checks the source and
  # allows, which is what no block at all would have done minus the
  # check. Never set by the parser.
  implied: bool = False
  # Where this block holds flows for f-l7 (LAYER7_PHASE1.md milestone
  # 1). Never set by the parser yet: the L7 rules that will produce it
  # are milestone 2's.
  l7_park: L7Park | None = None
  # The `kind = dns` tables with `box_resolver = true`, on every @xdp
  # block, set by the analyzer: each such object declares their maps
  # (the learned map and its names trie), so `fd` fills the trie and
  # lists the table from a zone object, and the egress tracker that
  # writes them shares them by their pins. Never set by the parser.
  box_dns: tuple = ()

  @property
  def zone_name(self) -> str:
    """The zone this program is attached to (the @xdp argument)."""
    return self.hook.interface

  @property
  def unit_name(self) -> str:
    """The name of the object this block compiles to.

    The zone for an XDP block, which is the name every bundle has always
    used. A tc block appends its hook, because one endpoints zone has
    two programs (`pods_tc_ingress`, `pods_tc_egress`) and each object's
    private maps need a name of their own.
    """
    if self.hook.kind == HOOK_XDP:
      return self.hook.interface
    return f"{self.hook.interface}_{self.hook.kind}"


@dataclass(frozen=True)
class Program:
  """A complete FWL compilation unit (v0.4 § 6.1-6.2).

  A unit is an ordered list of zone declarations plus one or more
  `ZoneProgram` blocks (one per @xdp). The v0.1-v0.3 single-`@xdp`
  shape is the degenerate case: zero zone declarations and exactly one
  ZoneProgram. The `hook`/`rules`/`default`/`function` properties
  delegate to that single program so the analyzer, emitter, and
  interpreter's per-program code keeps working unchanged on
  single-zone files; multi-zone code iterates `programs` directly.
  """
  programs: list[ZoneProgram] = field(default_factory=list)
  zones: list[ZoneDecl] = field(default_factory=list)
  # TABLES.md: the unit's `table` declarations and the aliases onto
  # them. Bundle-global, not per-zone — a blocklist shared by every
  # zone is the case the feature exists for — so they live on the unit
  # rather than on a ZoneProgram.
  tables: list[TableDecl] = field(default_factory=list)
  table_aliases: list[TableAlias] = field(default_factory=list)
  # v0.4 § 6.5 multi-def: top-level helper `def`s shared across zones.
  # Each compiles to a `static __noinline` BPF function; zone bodies
  # invoke them via CallStmt. Empty in the v0.1-v0.3 shape.
  helpers: list[FunctionDef] = field(default_factory=list)
  # IV-A4: the unit's `endpoints` zones, whose members fd attaches at
  # runtime. Kept apart from `zones` because everything that reads
  # `zones` -- the manifest's attach plan, the devmaps, the
  # interface-overlap check -- is about interfaces named at compile
  # time, and an endpoints zone names none.
  endpoints: list[EndpointsDecl] = field(default_factory=list)
  # LAYER7_REDESIGN.md § 12: the unit's `upstream` declarations, which
  # `proxy to` names.
  upstreams: list[UpstreamDecl] = field(default_factory=list)
  # The SHA-256 (hex) of the source text the parser read, which the
  # manifest's `policy_source.sha256` also is; the first 32 bits are the
  # policy id a drop event carries (`drop_abi.policy_id`). Empty for a
  # unit not parsed from text.
  source_sha256: str = ""
  # Non-fatal diagnostics collected by the analyzer (errors.FwlWarning).
  # Rebuilt from scratch on every analyze() call, so re-analyzing a
  # program does not accumulate duplicates.
  warnings: list = field(default_factory=list)

  @property
  def hook(self) -> Hook:
    return self.programs[0].hook

  @property
  def rules(self) -> list[Rule]:
    return self.programs[0].rules

  @property
  def default(self) -> DefaultRule | None:
    return self.programs[0].default

  @property
  def function(self) -> FunctionDef | None:
    return self.programs[0].function

  @property
  def l7_park(self) -> L7Park | None:
    """The first block's park (the single-block shape's)."""
    return self.programs[0].l7_park if self.programs else None
