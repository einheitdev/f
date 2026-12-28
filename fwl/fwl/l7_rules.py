"""Layer 7 rules: the analyzer's rules 1 to 10 and the hold predicate.

`f.planning/LAYER7_REDESIGN.md` § 6 and `LAYER7_PHASE1.md` milestone 2;
`docs/FWL_V04_SPEC.md` § Layer 7 is the user-facing statement. A rule
that reads a `tls.*` or `http.*` field (an L7 rule) is decided once per
flow, by f-l7, on the flow's opening bytes. This module checks where
such rules may stand and what may stand beside and after them, and
gives each block that has any its `ast.L7Park`: the index of its first
L7 rule, the hold predicate (the packet part of its L7 rules, which
marks a flow PENDING at its SYN), the fail mode and the bypass rule.

`analyzer.analyze` calls `check_unit` once the tables are resolved and
the blocks analysed. Every refusal is a semantic error naming the rule.
"""
from __future__ import annotations

import dataclasses
import enum
import hashlib
import ipaddress

from . import ast
from . import rulemeta
from . import table_entries
from .errors import FwlError, FwlException, FwlWarning, Span

# At most this many entries in a zone's ruleset (the rules from the
# first L7 rule on and the default): `l7_rule` is a byte, and 0xFE and
# 0xFF are the fail mode's bypass and "undecided".
RULESET_MAX = 253

# The packet fields f-l7 can read from the wire tuple of a copy, and so
# the only ones a rule it decides may compare.
_TUPLE_FIELDS = frozenset({
  ast.FIELD_PROTO, ast.FIELD_SRC_IP, ast.FIELD_DST_IP, ast.FIELD_SRC_IP6,
  ast.FIELD_DST_IP6, ast.FIELD_SRC_PORT, ast.FIELD_DST_PORT,
})
# Fed table kinds f-l7 reads from their source files.
_TUPLE_TABLE_KINDS = frozenset({"cidr4", "cidr6", "ipv4", "ipv6", "port"})
_FORWARDING = frozenset({ast.Action.ALLOW, ast.Action.REDIRECT})
_DECIDING = _FORWARDING | {ast.Action.DROP, ast.Action.REJECT}
# Per-request fields, refused with a pointer to `proxy to`.
_PER_REQUEST = frozenset({
  "http.path", "http.method", "http.uri", "http.url", "http.target",
  "http.header", "http.headers", "http.user_agent", "http.cookie",
  "http.query", "http.status", "http.version", "http.body",
})


def _err(message: str, span: Span | None) -> FwlException:
  return FwlException(FwlError(category="semantic", message=message,
                               span=span))


def walk(node):
  """Every node of a condition, pre-order."""
  if node is None:
    return
  yield node
  if isinstance(node, ast.NotOp):
    yield from walk(node.inner)
  elif isinstance(node, (ast.AndOp, ast.OrOp)):
    for child in node.operands:
      yield from walk(child)


def l7_compares(node):
  """Every L7 comparison under `node`."""
  return [n for n in walk(node) if isinstance(n, ast.L7Compare)]


def reads_l7(node) -> bool:
  """True when `node` compares a Layer 7 field."""
  return bool(l7_compares(node))


def is_l7_rule(rule: ast.Rule) -> bool:
  """An L7 rule: one whose condition reads a `tls.*` or `http.*` field,
  or a `proxy to` rule, which is decided once per flow by f-l7 with or
  without L7 fields (LAYER7_REDESIGN.md § 6, rule 9)."""
  return rule.action == ast.Action.PROXY or reads_l7(rule.condition)


def is_proxy_rule(rule: ast.Rule) -> bool:
  """A `proxy to <upstream>` rule."""
  return rule.action == ast.Action.PROXY


def _leaves(node):
  return [n for n in walk(node)
          if not isinstance(n, (ast.NotOp, ast.AndOp, ast.OrOp))]


def conjuncts(cond) -> list:
  """The top-level `and` operands of `cond` (itself when not an and)."""
  if cond is None:
    return []
  if isinstance(cond, ast.AndOp):
    out = []
    for c in cond.operands:
      out.extend(conjuncts(c))
    return out
  return [cond]


def packet_part(cond) -> list:
  """The conjuncts of an L7 rule's condition that read no L7 field."""
  return [c for c in conjuncts(cond) if not reads_l7(c)]


def reads_l7_only(node) -> bool:
  """Whether a condition reads a table f-l7 alone reads (`l7_only`)."""
  return any(_l7_only_ref(n) for n in walk(node))


def _l7_only_ref(n) -> bool:
  return (isinstance(n, ast.Comparison)
          and isinstance(n.operand, ast.TableRef) and n.operand.l7_only)


def datapath_part(cond) -> list:
  """The packet part the datapath reads: every conjunct but those on a
  table f-l7 alone reads, which the datapath takes as true. So the
  datapath holds, and forwards the handshake of, a connection such a
  rule may decide; f-l7 reads the whole rule when it decides."""
  return [c for c in packet_part(cond) if not reads_l7_only(c)]


def check_l7_only(program: ast.Program) -> None:
  """Where a table f-l7 alone reads may be read: as `in`, in a conjunct
  of an L7 rule's packet part that reads such tables alone, joined by
  `or` (the datapath takes the conjunct as true, which a `not` or a
  mix would turn into a wrong answer). Anywhere else it would need a
  map no object has."""
  def refuse(n, where):
    raise _err(
      f"table '{n.operand.resolved or n.operand.name}' is l7_only: "
      f"f-l7 alone reads it, so it is read only by `in` in the packet "
      f"part of an L7 rule, {where}", n.span)
  for zp in program.programs:
    for rule in zp.rules:
      bad = [n for n in walk(rule.condition) if _l7_only_ref(n)]
      if not bad and not _reads_l7_only_ident(rule.condition):
        continue
      if _reads_l7_only_ident(rule.condition):
        raise _err(
          "an l7_only table holds no identity, and the datapath has no "
          "map of it to read one from", rule.span)
      if not is_l7_rule(rule):
        refuse(bad[0], "and this rule reads no tls.* or http.* field")
      for c in packet_part(rule.condition):
        if not reads_l7_only(c):
          continue
        for n in walk(c):
          if isinstance(n, ast.OrOp):
            continue
          if not _l7_only_ref(n) or n.op != "in":
            refuse(bad[0], "in a conjunct of its own (alone, or with "
                   "others like it joined by `or`)")
    if zp.function is not None:
      for operand in _function_l7_only(zp.function.body):
        refuse(operand, "never in a function body")
  for helper in program.helpers:
    for operand in _function_l7_only(helper.body):
      refuse(operand, "never in a `def`")


def _reads_l7_only_ident(cond) -> bool:
  return any(isinstance(n, ast.Comparison)
             and isinstance(n.lookup, ast.TableRef) and n.lookup.l7_only
             for n in walk(cond))


def _function_l7_only(body):
  for s in body:
    for cond in _stmt_conds(s):
      for n in walk(cond):
        if _l7_only_ref(n):
          yield n
    for sub in _stmt_bodies(s):
      yield from _function_l7_only(sub)


def reads_tls(node) -> bool:
  """True when `node` compares a `tls.*` field, which QUIC carries too."""
  return any(c.field.startswith("tls.") for c in l7_compares(node))


def reads_quic(node) -> bool:
  """True when `node` compares a `quic.*` field, which only a QUIC
  flow (UDP) has."""
  return any(c.field.startswith("quic.") for c in l7_compares(node))


def rule_protos(rule: ast.Rule, tc: bool = False) -> tuple[str, ...]:
  """The protocols an L7 rule holds: the one its packet part names, or,
  naming none, TCP, and UDP as well when it reads a `tls.*` field (TLS
  in QUIC, LAYER7_REDESIGN.md § 4 and § 6 rule 4), UDP alone when it
  reads a `quic.*` one. Rule 4 has refused any other protocol by the
  time this is asked. The same at an endpoints zone's park (`tc`, kept
  for the callers that say where). A `proxy to` rule hands a TCP
  connection on, and holds TCP alone."""
  del tc
  if is_proxy_rule(rule):
    return ("tcp",)
  for c in datapath_part(rule.condition):
    if (isinstance(c, ast.Comparison) and c.lookup is None
        and c.field.name == ast.FIELD_PROTO
        and isinstance(c.operand, ast.ProtoLiteral)):
      return (c.operand.proto.value,)
  if reads_quic(rule.condition):
    return ("udp",)
  return ("tcp", "udp") if reads_tls(rule.condition) else ("tcp",)


def l7_part(cond) -> list:
  """The conjuncts of an L7 rule's condition that read L7 fields."""
  return [c for c in conjuncts(cond) if reads_l7(c)]


def normal_name(text: str) -> str:
  """A name literal as `fqdn` entries are normalised."""
  return text.strip().lower().rstrip(".")


def valid_name(name: str) -> bool:
  """A name f-l7 can ever see: labels of [a-z0-9_-], at most 253."""
  if not name or len(name) > 253 or name.startswith("*"):
    return False
  try:
    table_entries.parse_fqdn_key(name)
  except table_entries.EntryError:
    return False
  return True


def _check_compare(cmp: ast.L7Compare) -> None:
  """Field, operator and value of one L7 comparison."""
  f = cmp.field
  if f.startswith("quic.") and f not in ast.L7_FIELDS:
    raise _err(
      f"'{f}' is not read: of QUIC, f-l7 reads `quic.version` and the "
      f"ClientHello, whose fields are `tls.*` as on TCP", cmp.span)
  if f in _PER_REQUEST or (f.startswith("http.") and f not in ast.L7_FIELDS):
    raise _err(
      f"'{f}' is not provided: f decides once per connection, on its "
      f"first request, and a keep-alive connection carries more; a rule "
      f"on '{f}' would be bypassed by the second request. Hand such "
      f"flows to a proxy that sees every request (`proxy to`, a later "
      f"phase). The HTTP fields are http.present and http.host", cmp.span)
  if f not in ast.L7_FIELDS:
    raise _err(
      f"unknown field '{f}' (the Layer 7 fields are "
      f"{', '.join(sorted(ast.L7_FIELDS))})", cmp.span)
  op = cmp.op
  if f in ast.L7_BOOL_FIELDS:
    if op != "is":
      raise _err(f"'{f}' is a bool: write `{f}` or `not {f}`", cmp.span)
    return
  if op == "is":
    raise _err(f"'{f}' is not a bool; compare it", cmp.span)
  if f in ast.L7_NAME_FIELDS:
    if op in ("==", "!="):
      if cmp.value is None or not cmp.value or '"' in cmp.value:
        raise _err(f"compare '{f}' with a quoted name", cmp.span)
      if not valid_name(normal_name(cmp.value)):
        raise _err(
          f"'{cmp.value}' is not a name '{f}' can hold: labels of 1 to "
          f"63 letters, digits, '-' or '_', at most 253 characters, as "
          f"f-l7 normalises it (lowercase, no trailing dot)", cmp.span)
      return
    if op == "ends_with":
      v = cmp.value or ""
      if not v.startswith("."):
        raise _err(
          f"`ends_with \"{v}\"` needs a leading dot: the match is by "
          f"whole labels, so write \".{v}\" (which matches www.{v} and "
          f"not not{v}); for the name itself use `== \"{v}\"`", cmp.span)
      if not valid_name(normal_name(v[1:])):
        raise _err(f"'{v}' is not a dot and a name", cmp.span)
      return
    if op == "in":
      return
    raise _err(
      f"'{f}' compares with ==, !=, ends_with or in <fqdn table>, not "
      f"'{op}'", cmp.span)
  if f == ast.FIELD_TLS_ALPN:
    if op != "contains":
      raise _err(
        "'tls.alpn' is a list: write `tls.alpn contains \"h2\"`", cmp.span)
    if not cmp.value or len(cmp.value.encode("latin-1", "replace")) > 255:
      raise _err("an ALPN protocol is 1 to 255 bytes", cmp.span)
    return
  if f == ast.FIELD_TLS_ECH:
    if op not in ("==", "!=") or cmp.value not in ast.L7_ECH_VALUES:
      raise _err(
        "'tls.ech' is `present` or `none`: write `tls.ech == present`",
        cmp.span)
  if f == ast.FIELD_QUIC_VERSION:
    if op not in ("==", "!=") or cmp.value not in ast.L7_QUIC_VERSIONS:
      raise _err(
        "'quic.version' is `v1`, `v2` or `other` (a version f-l7 cannot "
        "read): write `quic.version == other`", cmp.span)


def _check_table(cmp: ast.L7Compare, decls: dict) -> None:
  ref = cmp.table
  decl = decls.get(ref.resolved)
  if decl is None or decl.kind != ast.TABLE_FQDN_KIND:
    raise _err(
      f"`{cmp.field} in {ref.name}` needs a table of kind = fqdn, and "
      f"'{ref.name}' is {decl.kind if decl else 'not one'}", cmp.span)
  if decl.source is None:
    raise _err(f"table '{ref.name}' has no source for f-l7 to read",
               cmp.span)


def _leaf_name(n) -> str:
  if isinstance(n, ast.Comparison):
    if n.lookup is not None:
      return "an identity read"
    return n.field.name
  if isinstance(n, ast.BoolField):
    return n.field.name
  if isinstance(n, ast.ConntrackStateCompare):
    return "conntrack(pkt).state"
  if isinstance(n, ast.CountCompare):
    return f"count({n.call.counter_name})"
  if isinstance(n, ast.PairIn):
    return "a policy table pair"
  return type(n).__name__


def _per_packet(n) -> bool:
  """A leaf whose value differs between packets of one flow."""
  if _is_to_box(n):
    # The flow's destination, asked of the box's own addresses.
    return False
  if isinstance(n, (ast.BoolField, ast.ConntrackStateCompare,
                    ast.CountCompare)):
    return True
  if isinstance(n, ast.Comparison):
    if isinstance(n.operand, ast.FlowField):
      return True
    return n.field.name in ({ast.FIELD_TTL} | ast.VLAN_FIELDS
                            | ast.ICMP_FIELDS | ast.ICMP6_FIELDS)
  return False


def _tuple_readable(n, decls: dict) -> bool:
  """Whether f-l7 can answer a leaf from the wire tuple, fed tables of
  it and the flow's Layer 7 fields."""
  if isinstance(n, (ast.ZoneCompare, ast.L7Compare, ast.L7Held)):
    return True
  if _is_cgroup(n):
    # The park reads it for f-l7: the copy event's `cgroups`.
    decl = decls.get(n.operand.resolved)
    return decl is not None and decl.source is not None
  ok = (isinstance(n, ast.Comparison) and n.lookup is None
        and n.field.name in _TUPLE_FIELDS
        and not isinstance(n.operand, ast.GeoIp))
  if ok and isinstance(n.operand, ast.TableRef):
    decl = decls.get(n.operand.resolved)
    ok = (decl is not None and decl.kind in _TUPLE_TABLE_KINDS
          and decl.source is not None)
  return ok


def _check_per_flow(n, where: str, first: ast.Rule) -> None:
  """A leaf of a rule decided once per flow reads no per-packet value."""
  if _per_packet(n):
    raise _err(
      f"per-packet and per-flow do not mix: {_leaf_name(n)} differs "
      f"between the packets of one flow, and {where} is decided once per "
      f"flow; move the test above the first L7 rule "
      f"(line {first.span.line})", n.span)


def _is_cgroup(n) -> bool:
  return (isinstance(n, ast.Comparison) and n.lookup is None
          and n.field.name == ast.FIELD_CGROUP)


# How many cgroup tables the rules f-l7 decides may read in one block:
# the copy event carries a bit for each, in 24 bits (`l7_abi.h`,
# `Event::cgroups`).
CGROUP_TABLES_MAX = 24


def cgroup_tables(zp: ast.ZoneProgram) -> list[str]:
  """The cgroup tables (resolved names) the rules of a holding block
  read from its first L7 rule on, in order of first read: bit k of a
  copy event's `cgroups` is the k-th (FWL_V04_SPEC.md § pkt.cgroup).
  Empty for a block that holds nothing."""
  park = getattr(zp, "l7_park", None)
  if park is None:
    return []
  out: list[str] = []
  for r in zp.rules[park.position:]:
    for n in walk(r.condition):
      if _is_cgroup(n) and n.operand.resolved not in out:
        out.append(n.operand.resolved)
  return out


def _is_to_box(n) -> bool:
  return isinstance(n, ast.BoolField) and n.field.name == ast.FIELD_TO_BOX


def _check_tuple_leaf(n, decls: dict, where: str, first: ast.Rule,
                      last: ast.Rule) -> None:
  """A packet condition f-l7 must answer from the wire tuple."""
  if isinstance(n, (ast.ZoneCompare, ast.L7Compare, ast.L7Held)):
    return
  if _is_to_box(n):
    raise _err(
      f"pkt.to_box in {where}: the park holds no flow to the box's own "
      f"addresses, so for every flow f-l7 decides it is false, and f-l7 "
      f"does not know them; move the test above the first L7 rule "
      f"(line {first.span.line})", n.span)
  _check_per_flow(n, where, first)
  if not _tuple_readable(n, decls):
    below = ("" if last is first else
             f", or below the last (line {last.span.line})")
    raise _err(
      f"f-l7 cannot evaluate {_leaf_name(n)} ({where} is decided by f-l7 "
      f"from the flow's addresses, ports and protocol, fed tables of "
      f"those, and its Layer 7 fields); move the test above the first L7 "
      f"rule (line {first.span.line}){below}", n.span)


def _port_count(cmp: ast.Comparison) -> int | None:
  """How many destination ports a bounding conjunct holds, or None when
  it does not bound them (an operator other than ==, in)."""
  o = cmp.operand
  if cmp.op == "==" and isinstance(o, ast.IntLiteral):
    return 1
  if cmp.op == "in":
    if isinstance(o, ast.ListLiteral):
      return len({i.value for i in o.items})
    if isinstance(o, ast.RangeLiteral):
      return o.hi - o.lo + 1
    if isinstance(o, ast.TableRef):
      return 0
  return None


def _held_ports_unbounded(cmp: ast.Comparison) -> int:
  """Ports a non-bounding dst_port conjunct would hold."""
  v = getattr(cmp.operand, "value", None)
  if v is None:
    return 65536
  return {"!=": 65535, "<": v, ">": 65535 - v, "<=": v + 1,
          ">=": 65536 - v}.get(cmp.op, 65536)


def _check_hold(rule: ast.Rule, zone: str) -> None:
  """Rule 4: the packet part bounds pkt.proto and pkt.dst_port, where
  the datapath reads it (an `l7_only` table does not bound what the
  datapath holds)."""
  part = datapath_part(rule.condition)
  protos = [c for c in part if isinstance(c, ast.Comparison)
            and c.lookup is None and c.field.name == ast.FIELD_PROTO]
  for c in protos:
    if not (c.op == "==" and isinstance(c.operand, ast.ProtoLiteral)
            and c.operand.proto in (ast.Proto.TCP, ast.Proto.UDP)):
      raise _err("an L7 rule holds TCP, or UDP for QUIC: write `pkt.proto "
                 "== tcp` or `pkt.proto == udp`, or leave the protocol out "
                 "(a rule on tls.* then holds both)", c.span)
    if c.operand.proto == ast.Proto.UDP:
      http = [n for n in l7_compares(rule.condition)
              if n.field.startswith("http.")]
      if http:
        raise _err(
          f"'{http[0].field}' is HTTP/1 on TCP, which a UDP flow never "
          f"carries: f-l7 reads QUIC on UDP, and `tls.*` alone there",
          http[0].span)
  quic = [n for n in l7_compares(rule.condition)
          if n.field.startswith("quic.")]
  if quic:
    if any(c.operand.proto == ast.Proto.TCP for c in protos):
      raise _err(
        f"'{quic[0].field}' is QUIC's, which runs on UDP: write `pkt.proto "
        f"== udp`, or leave the protocol out", quic[0].span)
    http = [n for n in l7_compares(rule.condition)
            if n.field.startswith("http.")]
    if http:
      raise _err(
        f"'{http[0].field}' is HTTP/1 on TCP and '{quic[0].field}' QUIC on "
        f"UDP: no flow has both", http[0].span)
  ports = [c for c in part if isinstance(c, ast.Comparison)
           and c.lookup is None and c.field.name == ast.FIELD_DST_PORT]
  bounded = [c for c in ports if _port_count(c) is not None]
  if not bounded:
    held = min((_held_ports_unbounded(c) for c in ports), default=65536)
    raise _err(
      f"an L7 rule names its ports: as written this rule would hold "
      f"{held:,} TCP ports of zone '{zone}' for f-l7, every flow to "
      f"them parked until its first bytes are read. Bound pkt.dst_port "
      f"with a literal, a list, a range or a port table: `pkt.dst_port "
      f"== 443`, `pkt.dst_port in [80, 443]`", rule.span)


def _forwarding_key(action: ast.Action, zone: str | None) -> str:
  return f"redirect to {zone}" if action == ast.Action.REDIRECT else "allow"


def ruleset_entries(zp: ast.ZoneProgram, first: int) -> list:
  """(rule index or None for the default, action, redirect zone) of each
  entry of the zone's ruleset, in order: the rules from `first` on, then
  the default (an implicit default allows)."""
  out = [(i, r.action, r.redirect_zone)
         for i, r in enumerate(zp.rules) if i >= first]
  if zp.default is not None:
    out.append((None, zp.default.action, None))
  else:
    out.append((None, ast.Action.ALLOW, None))
  return out


def entry_identity(zp: ast.ZoneProgram, i: int | None) -> str:
  """What entry `i` of the zone's ruleset does with a flow it allowed,
  across compiles (None: the default): the zone and the way the entry
  forwards (`allow`, `redirect to <zone>`, `proxy to <upstream>`; a
  `drop` or `reject`, which allows nothing), never its place, its
  condition or its text. A flow f-l7 allowed is decided once: across a
  reload it is forwarded by an entry of the new ruleset that forwards
  the way the one that decided it did, wherever that entry stands, and
  failed closed where none does (FWL_V04_SPEC.md § Layer 7, "A decided
  flow across a reload")."""
  # The zone's name: what the block is attached to (the interpreter's
  # blocks have no `zone_name` of their own).
  zone = zp.hook.interface
  if i is None:
    action = (zp.default.action if zp.default is not None
              else ast.Action.ALLOW)
    return f"{zone}\n{action.value}"
  return f"{zone}\n{rulemeta.render_action(zp.rules[i])}"


def entry_key(identity: str) -> int:
  """An identity as 64 bits: what f-l7 tells two rulesets' entries
  apart by (`l7.json`'s `key`)."""
  digest = hashlib.sha256(identity.encode("utf-8")).digest()
  return int.from_bytes(digest[:8], "little")


def entry_tag(identity: str) -> int:
  """An identity as 16 bits, never 0 (`l7.json`'s `tag`): what f-l7
  writes beside `l7_rule` in a decided entry (`l7_released`, unused once
  a flow is decided), and what the dispatch's case of the entry reads
  with it, so a flow decided by another ruleset's entry of that index
  that forwards another way does not take this entry's way."""
  digest = hashlib.sha256(identity.encode("utf-8")).digest()
  return int.from_bytes(digest[8:10], "little") or 1


def reachable_entries(zp: ast.ZoneProgram, first: int) -> list[bool]:
  """Whether each entry of the zone's ruleset (as `ruleset_entries`
  lists them) can decide a flow: none after an unconditional rule (the
  default after a block's last `redirect to wan`, a rule after a
  `drop`), which f-l7 never reaches and the park never picks."""
  out = []
  open_ = True
  for i, _action, _zone in ruleset_entries(zp, first):
    out.append(open_)
    if i is not None and zp.rules[i].condition is None:
      open_ = False
  return out


def ruleset_tags(zp: ast.ZoneProgram, first: int) -> list[int]:
  """`entry_tag` of each entry of the zone's ruleset, in order (as
  `ruleset_entries` lists them); 0 for an entry no flow reaches
  (`reachable_entries`), which decides no flow and is no entry a flow
  decided before a reload moves to."""
  entries = ruleset_entries(zp, first)
  return [entry_tag(entry_identity(zp, i)) if reach else 0
          for (i, _action, _zone), reach in zip(
            entries, reachable_entries(zp, first))]


def _bypass_index(zp: ast.ZoneProgram, first: int, span) -> int:
  """The entry whose action a bypassed flow is forwarded by (finding 2)."""
  entries = ruleset_entries(zp, first)
  ways: dict[str, int] = {}
  for k, (i, action, zone) in enumerate(entries):
    if action in _FORWARDING:
      ways.setdefault(_forwarding_key(action, zone), k)
    # Nothing after an unconditional rule is reached.
    if i is not None and zp.rules[i].condition is None:
      break
  if len(ways) > 1:
    raise _err(
      f"zone '{zp.zone_name}': `l7_unavailable = bypass` forwards a "
      f"flow uninspected while f-l7 is gone, but the rules from its "
      f"first L7 rule on forward in {len(ways)} ways "
      f"({', '.join(ways)}), so an uninspected flow has no one action. "
      f"Make them forward one way, or fail closed", span)
  if ways:
    return next(iter(ways.values()))
  # Nothing forwards: every held flow is denied, and so is a bypassed
  # one, by the default.
  return len(entries) - 1


def _hold(zp: ast.ZoneProgram, l7_rules: list) -> ast.Condition:
  """The hold predicate: any L7 rule's packet part, with the protocols
  it holds where it names none (`rule_protos`: TCP, and UDP for a rule
  on tls.*)."""
  alts = []
  for r in l7_rules:
    part = datapath_part(r.condition)
    has_proto = any(isinstance(c, ast.Comparison) and c.lookup is None
                    and c.field.name == ast.FIELD_PROTO for c in part)
    if not has_proto:
      protos = rule_protos(r, zp.hook.is_tc)
      field = ast.FieldRef(name=ast.FIELD_PROTO, span=r.span)
      if len(protos) == 1:
        held = ast.Comparison(
          field=field, op="==",
          operand=ast.ProtoLiteral(proto=ast.Proto(protos[0]),
                                   span=r.span),
          span=r.span)
      else:
        held = ast.Comparison(
          field=field, op="in",
          operand=ast.ListLiteral(
            items=[ast.ProtoLiteral(proto=ast.Proto(p), span=r.span)
                   for p in protos], span=r.span),
          span=r.span)
      part = [held] + part
    alt = (part[0] if len(part) == 1
           else ast.AndOp(operands=part, span=r.span))
    if all(_key(alt) != _key(a) for a in alts):
      alts.append(alt)
  if len(alts) == 1:
    return alts[0]
  return ast.OrOp(operands=alts, span=l7_rules[0].span)


def _key(node):
  """A digest of an AST subtree without its source positions."""
  if isinstance(node, enum.Enum):
    return (type(node).__name__, node.value)
  if dataclasses.is_dataclass(node) and not isinstance(node, type):
    return (type(node).__name__,) + tuple(
      (f.name, _key(getattr(node, f.name)))
      for f in dataclasses.fields(node) if f.name != "span")
  if isinstance(node, (list, tuple)):
    return tuple(_key(x) for x in node)
  return node


def _replace_held(node, hold):
  """`node` with every `l7` the hold predicate itself."""
  if isinstance(node, ast.L7Held):
    return hold
  if isinstance(node, ast.NotOp):
    return ast.NotOp(inner=_replace_held(node.inner, hold), span=node.span)
  if isinstance(node, ast.AndOp):
    return ast.AndOp(operands=[_replace_held(c, hold)
                               for c in node.operands], span=node.span)
  if isinstance(node, ast.OrOp):
    return ast.OrOp(operands=[_replace_held(c, hold)
                              for c in node.operands], span=node.span)
  return node


def _has(node, cls) -> bool:
  return any(isinstance(n, cls) for n in walk(node))


def _tri(cond, proto: str, port: int | None,
         state: ast.CtState = ast.CtState.NEW, held: bool | None = None):
  """Three-valued: does `cond` hold for every (True), no (False) or some
  (None) packet of `proto` to `port` in conntrack state `state`? Only
  proto, dst_port (None: unknown), the state and, when `held` is not
  None, `l7` are known."""
  if cond is None:
    return True
  if isinstance(cond, ast.AndOp):
    vals = [_tri(c, proto, port, state, held) for c in cond.operands]
    if False in vals:
      return False
    return True if all(v is True for v in vals) else None
  if isinstance(cond, ast.OrOp):
    vals = [_tri(c, proto, port, state, held) for c in cond.operands]
    if True in vals:
      return True
    return False if all(v is False for v in vals) else None
  if isinstance(cond, ast.NotOp):
    v = _tri(cond.inner, proto, port, state, held)
    return None if v is None else not v
  if isinstance(cond, ast.L7Held):
    return held
  if isinstance(cond, ast.L7Compare):
    # Not held (UDP): an L7 field is absent.
    return None
  if isinstance(cond, ast.ConntrackStateCompare):
    hit = state in cond.states
    return not hit if cond.op == "!=" else hit
  if isinstance(cond, ast.Comparison) and cond.lookup is None:
    o = cond.operand
    if cond.field.name == ast.FIELD_PROTO and isinstance(o, ast.ProtoLiteral):
      eq = o.proto.value == proto
      return eq if cond.op == "==" else (not eq if cond.op == "!=" else None)
    if cond.field.name == ast.FIELD_PROTO and isinstance(o, ast.ListLiteral):
      return any(getattr(i, "proto", None) and i.proto.value == proto
                 for i in o.items)
    if cond.field.name == ast.FIELD_DST_PORT and port is not None:
      if isinstance(o, ast.IntLiteral):
        v = o.value
        return {"==": port == v, "!=": port != v, "<": port < v,
                ">": port > v, "<=": port <= v,
                ">=": port >= v}.get(cond.op)
      if isinstance(o, ast.ListLiteral):
        return port in {i.value for i in o.items}
      if isinstance(o, ast.RangeLiteral):
        return o.lo <= port <= o.hi
  return None


# Held ports beyond this many are not enumerated: the shortcut check
# then reads every pkt.dst_port test as unknown.
_HELD_PORTS_MAX = 4096


def _rule_ports(rule: ast.Rule) -> set | None:
  """The destination ports an L7 rule's packet part holds, or None when
  a port table names them (or there are too many to list)."""
  ports = None
  for c in datapath_part(rule.condition):
    if not (isinstance(c, ast.Comparison) and c.lookup is None
            and c.field.name == ast.FIELD_DST_PORT):
      continue
    o = c.operand
    if c.op == "==" and isinstance(o, ast.IntLiteral):
      these = {o.value}
    elif c.op == "in" and isinstance(o, ast.ListLiteral):
      these = {i.value for i in o.items}
    elif c.op == "in" and isinstance(o, ast.RangeLiteral):
      if o.hi - o.lo + 1 > _HELD_PORTS_MAX:
        return None
      these = set(range(o.lo, o.hi + 1))
    else:
      # A port table, or an operator that does not bound the ports.
      return None
    ports = these if ports is None else ports & these
  return ports


def held_ports(l7_rules: list) -> list:
  """The destination ports a block holds, sorted, or [None] when they
  cannot be listed (a port table): None is an unknown port to `_tri`."""
  out: set = set()
  for r in l7_rules:
    ports = _rule_ports(r)
    if ports is None:
      return [None]
    out |= ports
  if len(out) > _HELD_PORTS_MAX:
    return [None]
  return sorted(out)


def bypasses_l7(rule: ast.Rule, ports: list,
                protos: tuple[str, ...] = ("tcp",)) -> bool:
  """Whether `rule`, above a block's first L7 rule, forwards the
  established packets of a flow the block holds for f-l7 (the
  established shortcut without `and not l7`).

  The park passes a held flow's handshake and holds its first data,
  which is established, as is every later segment; a forwarding rule
  above the park that matches them lets them through whatever f-l7
  decides. A held QUIC flow's datagrams are held the same way, so
  `protos` names UDP where the block holds it. So: the rule forwards,
  tests the conntrack state (a rule that does not forwards the flow
  whatever its state, and it is never held at all), and for some held
  protocol and port may match a held packet in the established state
  (`l7` true). Tests this cannot decide (addresses,
  tables, a port table's ports) are read as possibly true."""
  if rule.action not in _FORWARDING:
    return False
  if not _has(rule.condition, ast.ConntrackStateCompare):
    return False
  return any(
    _tri(rule.condition, proto, port, ast.CtState.ESTABLISHED,
         True) is not False
    for proto in protos for port in ports)


def _passes_quic(zp: ast.ZoneProgram, l7_rules: list) -> bool:
  """Whether the block may forward a UDP/443 packet its L7 rules do not
  hold (decision 6, as phase 2 leaves it: a rule on tls.* that names no
  protocol holds QUIC too, and is not this warning's)."""
  hold = _hold(zp, l7_rules)
  if _tri(hold, "udp", 443) is not False:
    return False
  for r in zp.rules:
    if r in l7_rules:
      continue
    v = _tri(r.condition, "udp", 443)
    if r.modifier is not None and v is True:
      v = None
    if v is False:
      continue
    if r.action in _FORWARDING:
      return True
    if r.action in (ast.Action.DROP, ast.Action.REJECT) and v is True:
      return False
  return zp.default is None or zp.default.action == ast.Action.ALLOW


def _sni_allow_list(l7_rules: list) -> ast.Rule | None:
  for r in l7_rules:
    if r.action not in _FORWARDING:
      continue
    for c in l7_part(r.condition):
      if (isinstance(c, ast.L7Compare) and c.field == ast.FIELD_TLS_SNI
          and c.op in ("==", "ends_with", "in")):
        return r
  return None


def _warn(program: ast.Program, zp: ast.ZoneProgram,
          l7_rules: list) -> None:
  """Rule 7's warnings."""
  reads_sni = any(c.field == ast.FIELD_TLS_SNI
                  for r in l7_rules for c in l7_compares(r.condition))
  if reads_sni and _passes_quic(zp, l7_rules):
    program.warnings.append(FwlWarning(
      message=(
        f"zone '{zp.zone_name}' has tls.sni rules that hold TCP alone "
        f"(`pkt.proto == tcp`) and passes UDP/443: a browser that speaks "
        f"QUIC (HTTP/3) reaches those names uninspected. Leave the "
        f"protocol out of the rules, and f-l7 reads QUIC's ClientHello "
        f"too; or drop it, and browsers fall back to TCP within a "
        f"second: `drop if pkt.proto == udp and pkt.dst_port == 443` "
        f"above the rules that pass it"),
      span=l7_rules[0].span))
  allow = _sni_allow_list(l7_rules)
  observes = any(r.action == ast.Action.OBSERVE
                 for p in program.programs for r in p.rules) or any(
                   t.box_resolver for t in program.tables)
  if allow is not None and not observes:
    program.warnings.append(FwlWarning(
      message=(
        f"zone '{zp.zone_name}' allows by tls.sni with no DNS fallback: "
        f"a client using Encrypted Client Hello shows f its provider's "
        f"name (cloudflare-ech.com) instead of the real one, so this "
        f"rule cannot tell one site on that provider from another. Pair "
        f"name rules with `observe dns_responses` on the clients' DNS, "
        f"or a dns table with `box_resolver = true` where the clients "
        f"ask this box"),
      span=allow.span))


def _check_shortcuts(zp: ast.ZoneProgram, first: int,
                     l7_rules: list) -> None:
  """Rule 9: no established shortcut above the L7 rules lets a held
  flow's packets past f-l7's decision. Refused at compile and check
  only: fwd loads a bundle compiled before this rule as it was."""
  ports = held_ports(l7_rules)
  protos = tuple(sorted({p for r in l7_rules
                         for p in rule_protos(r, zp.hook.is_tc)}))
  first_line = zp.rules[first].span.line
  for r in zp.rules[:first]:
    if not bypasses_l7(r, ports, protos):
      continue
    raise _err(
      f"zone '{zp.zone_name}': the rule on line {r.span.line} forwards "
      f"established connections above the first L7 rule (line "
      f"{first_line}): "
      f"the packets of a connection f-l7 holds would be forwarded by "
      f"it before f-l7 decides, and a connection f-l7 denies would get "
      f"through all the same. Add `and not l7` to line {r.span.line}, "
      f"as in `allow if conntrack(pkt).state in [established, related] "
      f"and not l7`, to leave held connections to their decision",
      r.span)


def _zone_decl(program: ast.Program, zp: ast.ZoneProgram):
  """The declaration of a block's zone, which holds its L7 attributes:
  the `endpoints` one of a tc block, the `zone` one of an @xdp block;
  None for an undeclared zone."""
  decls = program.endpoints if zp.hook.is_tc else program.zones
  return next((z for z in decls if z.name == zp.zone_name), None)


def _endpoints_decl(program: ast.Program,
                    name: str) -> ast.EndpointsDecl | None:
  return next((e for e in program.endpoints if e.name == name), None)


def _check_tc_ingress(program: ast.Program, zp: ast.ZoneProgram,
                      first_rule: ast.Rule) -> None:
  """Rule 2 at an endpoints zone's @tc_ingress (milestone 5): the park
  sits after the zone's Services translation, and f-l7 re-injects into
  the node's output path, which meets every later hook a forwarded
  packet meets (the uplink's masquerade and the Services reverse at
  @tc_egress). What a zone's @tc_ingress does to a packet after its
  rules, or instead of handing it to the stack, re-injection cannot do,
  so a zone that does any is refused."""
  e = _endpoints_decl(program, zp.zone_name)
  if e is None:
    return
  why = None
  if e.is_tunnel:
    why = ("is a tunnel's: what it receives was judged on the node "
           "that sent it")
  elif e.is_l3:
    why = ("is an L3 device's: f-l7 holds the box's own connections at "
           "its @tc_egress, and nothing that arrives by it")
  elif e.snat_remote:
    why = ("sends a Service flow on to a remote backend after its "
           "rules (`snat_remote`), which a re-injected segment would "
           "not meet")
  elif e.masquerade is not None or e.masquerade6 is not None:
    why = ("is an uplink that masquerades: its @tc_ingress is where "
           "replies come back, and the flows f-l7 holds are the pods' "
           "own, at the pods' zone's @tc_ingress")
  elif e.accelerate:
    why = "is accelerated in XDP, which no park follows"
  if why is not None:
    raise _err(
      f"an L7 field in @tc_ingress({zp.zone_name}): endpoints "
      f"'{e.name}' {why}; L7 rules go in the @tc_ingress block of the "
      f"zone whose endpoints open the flows", first_rule.span)


def _check_tc_egress(program: ast.Program, zp: ast.ZoneProgram,
                     first_rule: ast.Rule) -> None:
  """Rule 2 at an endpoints zone's @tc_egress: the park there holds the
  flows the box's own sockets open out of the zone's interfaces (a
  Kubernetes node's processes and hostNetwork pods, out of its
  uplink), which enter f's view at that hook and no earlier. What the
  hook sees of anything else (a forwarded packet, which has no socket)
  is not held, and every L7 rule is false for it. A tunnel's zone holds
  there too: the box's own connections to other nodes' pods leave by
  it, and the park reads them before the key is set (a forwarded pod's
  packet inside has no socket and was held where it entered). So does
  an L3 device's (a WireGuard device's, § L3 devices), a handoff zone
  with blocks of its own among them: the box's own connections to
  other nodes' pods are routed into it with their socket. A zone that
  holds at its @tc_ingress as well is refused (one zone, one ruleset
  for f-l7), and so is a `proxy to` there (a connection of the box's
  own is not handed to a proxy by the box)."""
  why = None
  if any(p is not zp and p.zone_name == zp.zone_name
         and p.hook.kind == ast.HOOK_TC_INGRESS
         and any(is_l7_rule(r) for r in p.rules)
         for p in program.programs):
    why = ("holds flows at its @tc_ingress too, and f-l7 has one "
           "ruleset for a zone")
  elif any(is_proxy_rule(r) for r in zp.rules):
    why = ("would hand the box's own connections to a proxy, which a "
           "`proxy to` does only for connections the box forwards")
  if why is not None:
    raise _err(
      f"an L7 field in @tc_egress({zp.zone_name}): endpoints "
      f"'{zp.zone_name}' {why}", first_rule.span)


def l7_table_refs(program: ast.Program):
  """Every table an L7 comparison names, in source order."""
  for zp in program.programs:
    for rule in zp.rules:
      for c in l7_compares(rule.condition):
        if c.table is not None:
          yield c.table


def check_outside_rules(program: ast.Program) -> None:
  """Refuse an L7 field or `l7` anywhere but an `@xdp` block's rules:
  a `def` body or a shared helper (rule 2). Runs before the per-block
  passes, which do not know the L7 nodes."""
  def stmts(body):
    for s in body:
      for cond in _stmt_conds(s):
        for n in walk(cond):
          if isinstance(n, ast.L7Compare):
            raise _err(
              f"'{n.field}' in a `def` body: f-l7 decides a flow by "
              f"rules, so an L7 field is read only in a block of rules, "
              f"not in a shared helper or a def", n.span)
          if isinstance(n, ast.LocalRead) and n.name == "l7":
            pass
      for sub in _stmt_bodies(s):
        stmts(sub)
  for zp in program.programs:
    if zp.function is not None:
      stmts(zp.function.body)
  for helper in program.helpers:
    stmts(helper.body)


def _stmt_conds(s):
  if isinstance(s, ast.IfStmt):
    yield s.cond
    for cond, _ in s.elif_branches:
      yield cond
  elif isinstance(s, ast.AssignStmt):
    yield s.rhs


def _stmt_bodies(s):
  if isinstance(s, ast.IfStmt):
    yield s.body
    for _, body in s.elif_branches:
      yield body
    if s.else_body is not None:
      yield s.else_body


# The address fields of each family: a `proxy to` a transparent upstream
# reads one of its upstream's family, positively, so that it takes no
# connection of the other (`_check_transparent_rule`).
_FAMILY_FIELDS = {
  4: frozenset({ast.FIELD_SRC_IP, ast.FIELD_DST_IP}),
  6: frozenset({ast.FIELD_SRC_IP6, ast.FIELD_DST_IP6}),
}


def _check_transparent_address(u: ast.UpstreamDecl) -> None:
  """A transparent upstream's address: one a connection from a client's
  address can be made to and answered from. The leg to it leaves from
  the client's own address and port, so its replies are addressed to
  the client; the box catches them by the upstream's own address and
  port (on the box) or by the leg's conntrack entry (behind a zone's
  port). Loopback is refused: the kernel will not route a reply from
  127.0.0.0/8 or ::1 to a client's address. So are addresses nothing
  listens on as one host (unspecified, multicast, broadcast), IPv6
  link-local (the leg names no interface) and IPv4-mapped IPv6."""
  addr = ipaddress.ip_address(u.address)
  why = None
  if addr.is_loopback:
    why = ("a loopback address: the kernel routes no reply from it to a "
           "client's address; give the proxy one of the box's own "
           "addresses (a LAN or DMZ address) to listen on")
  elif addr.is_unspecified or addr.is_multicast or (
      addr.version == 4 and addr == ipaddress.IPv4Address(
        "255.255.255.255")):
    why = "not the address of one host"
  elif addr.version == 6 and addr.is_link_local:
    why = ("IPv6 link-local: the leg from a client's address names no "
           "interface; use a global or unique-local address")
  elif addr.version == 6 and addr.ipv4_mapped is not None:
    why = "IPv4-mapped: write the IPv4 address itself"
  if why is not None:
    raise _err(f"upstream '{u.name}': mode = transparent to {u.address}, "
               f"{why}", dict(u.attr_spans).get("address", u.span))


def _pins_family(rule: ast.Rule, family: int) -> bool:
  """Whether `rule` can only match connections of `family`: a conjunct
  of its packet part compares an address field of that family with
  `==` or `in` (a read of the other family's field never matches)."""
  fields = _FAMILY_FIELDS[family]
  for c in packet_part(rule.condition):
    if (isinstance(c, ast.Comparison) and c.lookup is None
        and c.field.name in fields and c.op in ("==", "in")):
      return True
  return False


def _check_transparent_rule(zp: ast.ZoneProgram, r: ast.Rule,
                            u: ast.UpstreamDecl) -> None:
  """A `proxy to` a transparent upstream (LAYER7_REDESIGN.md § 12,
  "Modes"): fwd connects the leg to the proxy from the client's own
  address and port, so the proxy sees the client as a proxy that reads
  no PROXY protocol header can. The proxy's replies are addressed to
  the client and must come back to the box: only a gateway's @xdp block
  is built for it, and only for connections of the upstream's own
  family (a client's IPv6 address cannot connect to an IPv4 proxy)."""
  if zp.hook.is_tc:
    raise _err(
      f"proxy to {u.name} in @{zp.hook.kind}({zp.zone_name}): upstream "
      f"'{u.name}' is mode = transparent, which an endpoints zone does "
      f"not build. In a cluster the proxy's replies to a pod's address "
      f"are routed to the pod, never back through f-l7, so a leg from "
      f"the pod's address cannot work; use mode = proxy_v2, whose "
      f"header carries the pod's address", r.span)
  if not _pins_family(r, u.family):
    other = 6 if u.family == 4 else 4
    field = "pkt.src_ip" if u.family == 4 else "pkt.src_ip6"
    raise _err(
      f"proxy to {u.name}: upstream '{u.name}' is mode = transparent at "
      f"an IPv{u.family} address, so it can take only IPv{u.family} "
      f"connections (the leg to it leaves from the client's own "
      f"address), and this rule can match IPv{other} ones too. Select "
      f"the family in the rule (`and {field} in [<your clients>]`), and "
      f"hand IPv{other} connections to an upstream with an IPv{other} "
      f"address in a rule of their own", r.span)


def _check_upstreams(program: ast.Program) -> None:
  """The `upstream` declarations and the `proxy to` rules that name
  them (LAYER7_REDESIGN.md § 12): names unique, each `proxy to` naming
  one, a transparent one only where its replies can come back. An
  upstream no rule names is a warning."""
  seen: dict[str, ast.UpstreamDecl] = {}
  for u in program.upstreams:
    if u.name in seen:
      raise _err(
        f"upstream '{u.name}' is declared twice (line "
        f"{seen[u.name].span.line} and line {u.span.line})", u.span)
    seen[u.name] = u
    if u.mode == ast.UPSTREAM_TRANSPARENT:
      _check_transparent_address(u)
    # fwd tells the modes apart by the proxy's address and port.
    same = next((o for o in seen.values() if o is not u
                 and ipaddress.ip_address(o.address)
                 == ipaddress.ip_address(u.address)
                 and o.port == u.port and o.mode != u.mode), None)
    if same is not None:
      raise _err(
        f"upstream '{u.name}' is {u.address} port {u.port} in mode = "
        f"{u.mode}, and upstream '{same.name}' (line {same.span.line}) "
        f"is the same proxy in mode = {same.mode}: a proxy's port takes "
        f"connections one way; give the other mode a port of its own",
        u.span)
  used = set()
  for zp in program.programs:
    for r in zp.rules:
      if not is_proxy_rule(r):
        continue
      if r.upstream not in seen:
        known = ", ".join(sorted(seen)) or "none is declared"
        raise _err(
          f"proxy to '{r.upstream}': no upstream of that name ({known}); "
          f"declare it as `upstream {r.upstream} {{ address = <ip> port "
          f"= <port> }}`", r.span)
      used.add(r.upstream)
      if seen[r.upstream].mode == ast.UPSTREAM_TRANSPARENT:
        _check_transparent_rule(zp, r, seen[r.upstream])
  for u in program.upstreams:
    if u.name not in used:
      program.warnings.append(FwlWarning(
        message=(f"upstream '{u.name}' is declared and no `proxy to` "
                 f"rule names it; it does nothing"),
        span=u.span))


def terminated_ports(proxy_rules: list) -> list:
  """The destination ports a block terminates for `proxy to`, sorted,
  or [None] when a port table names some (`held_ports` for the proxy
  rules alone)."""
  return held_ports(proxy_rules)


def _port_conjuncts(rule: ast.Rule) -> list:
  """The `pkt.dst_port` conjuncts of a rule's datapath part: what bounds
  the ports it holds (rule 4)."""
  return [c for c in datapath_part(rule.condition)
          if isinstance(c, ast.Comparison) and c.lookup is None
          and c.field.name == ast.FIELD_DST_PORT]


def _overlap(a: set | None, b: set | None) -> bool:
  """Whether two port sets may share a port; None (a port table) may
  share any."""
  if a is None or b is None:
    return True
  return bool(a & b)


def _check_proxy_rewrites(zp: ast.ZoneProgram, first: int,
                          where: ast.Rule) -> int | None:
  """Rule 9's rewrites: the index of the block's first source rewrite
  (`masquerade`, `snat`) above its first L7 rule, or None. A flow the
  block terminates is terminated before its rewrites, as the client
  sent it: its connection ends at this box from the client's own
  address, which is what the proxy is told, and no NAT mapping is made
  for it; the source the rewrites would have given it is noted in its
  entry, and an allowed flow's onward leg leaves from that address
  (fwd's broker). So nothing between the first rewrite and the first
  L7 rule may forward a packet (it would leave untranslated), and a
  `dnat` above `proxy to` is refused: its client asked for the box's
  own address, which is not a connection f-l7's listener may take."""
  rewrites = [i for i, r in enumerate(zp.rules[:first])
              if r.action in ast.NAT_ACTIONS]
  if not rewrites:
    return None
  dnat = next((zp.rules[i] for i in rewrites
               if zp.rules[i].action == ast.Action.DNAT), None)
  if dnat is not None:
    raise _err(
      f"zone '{zp.zone_name}' hands connections to a proxy (line "
      f"{where.span.line}) and forwards a port above it (dnat, line "
      f"{dnat.span.line}): a port forward's client connects to this "
      f"box's own address, and f-l7 terminates only connections "
      f"through the box, not to it. Forward the port to the proxy "
      f"itself (`dnat to <proxy address>:<port>`), which then sees the "
      f"client's own address, or hand the connections to the proxy in "
      f"a block without the forward", dnat.span)
  first_rw = rewrites[0]
  for r in zp.rules[first_rw + 1:first]:
    if r.action in (ast.Action.ALLOW, ast.Action.REDIRECT):
      rw = zp.rules[first_rw]
      raise _err(
        f"zone '{zp.zone_name}' hands connections to a proxy (line "
        f"{where.span.line}) below a {rw.action.value} (line "
        f"{rw.span.line}), and this rule forwards between the two: a "
        f"connection f-l7 terminates is taken before the rewrite, as "
        f"the client sent it, so a packet of one forwarded here would "
        f"leave untranslated. Move the rule above line {rw.span.line}",
        r.span)
  return first_rw


def _check_proxy(program: ast.Program, zp: ast.ZoneProgram, first: int,
                 l7_rules: list
                 ) -> tuple[ast.Condition | None, int | None]:
  """Rule 9 (LAYER7_REDESIGN.md § 6, § 12, decision 9): where `proxy
  to` may stand, and the terminate predicate. A TCP port some `proxy
  to` rule's packet part can match is terminated for every flow the
  block holds to it: the flow's connection ends in f-l7, which decides
  the rules from the first L7 rule on with the opening bytes it read,
  and hands it to the upstream, connects onward to the original
  destination (an allow), or resets it (a drop). The rest of the held
  ports are parked as before. (None, None) for a block without `proxy
  to`; the second is the first source rewrite above the first L7 rule
  (`_check_proxy_rewrites`), where the terminate step then runs."""
  proxies = [r for r in l7_rules if is_proxy_rule(r)]
  if not proxies:
    return None, None
  where = proxies[0]
  for r in proxies:
    for c in datapath_part(r.condition):
      if (isinstance(c, ast.Comparison) and c.lookup is None
          and c.field.name == ast.FIELD_PROTO
          and isinstance(c.operand, ast.ProtoLiteral)
          and c.operand.proto != ast.Proto.TCP):
        raise _err(
          f"proxy to hands on a TCP connection, not "
          f"{c.operand.proto.value}: write `pkt.proto == tcp` or leave "
          f"the protocol out", c.span)
    for c in l7_compares(r.condition):
      if c.field.startswith("quic."):
        raise _err(
          f"proxy to hands on a TCP connection, and '{c.field}' is "
          f"QUIC's, which runs on UDP", c.span)
  if zp.hook.is_tc:
    return _check_tc_proxy(zp, first, proxies), None
  prewrite = _check_proxy_rewrites(zp, first, where)
  # Decision 9: a `proxy to` by name on a port that other L7 rules
  # park would terminate every flow to the port, those included; the
  # policy says which it means.
  for p in proxies:
    if not reads_l7(p.condition):
      continue
    pp = _rule_ports(p)
    for r in l7_rules:
      if is_proxy_rule(r) or not _overlap(pp, _rule_ports(r)):
        continue
      raise _err(
        f"zone '{zp.zone_name}': the proxy to on line {p.span.line} reads "
        f"a name, and the rule on line {r.span.line} decides by name on "
        f"the same port{'s' if pp is None or len(pp) > 1 else ''}. A "
        f"port with a `proxy to` is terminated for every flow to it, so "
        f"that rule would be decided on connections f-l7 terminates, "
        f"not parked. Say which is meant: hand the whole port to the "
        f"proxy (a `proxy to` without a name, which the name rules may "
        f"then follow), or decide by name on another port (name the "
        f"ports as literals if a port table makes them overlap)",
        r.span)
  return _terminate_predicate(proxies, _port_conjuncts), prewrite


def _terminate_predicate(proxies: list, part_of) -> ast.Condition:
  """The terminate predicate: for each `proxy to` rule, TCP and
  `part_of(rule)`, any of them."""
  alts = []
  for r in proxies:
    tcp = ast.Comparison(
      field=ast.FieldRef(name=ast.FIELD_PROTO, span=r.span), op="==",
      operand=ast.ProtoLiteral(proto=ast.Proto.TCP, span=r.span),
      span=r.span)
    part = [tcp] + part_of(r)
    alt = ast.AndOp(operands=part, span=r.span)
    if all(_key(alt) != _key(a) for a in alts):
      alts.append(alt)
  return alts[0] if len(alts) == 1 else ast.OrOp(operands=alts,
                                                 span=proxies[0].span)


# The client's address fields: what a `proxy to` at an endpoints zone's
# @tc_ingress may select its connections by besides the protocol and
# the destination port.
_SOURCE_FIELDS = frozenset({ast.FIELD_SRC_IP, ast.FIELD_SRC_IP6})


def _source_conjunct(c) -> bool:
  """Whether a conjunct reads the client's address alone (`pkt.src_ip`
  and `pkt.src_ip6` against literals or tables), with `or` and `not`
  between such comparisons."""
  leaves = _leaves(c)
  return bool(leaves) and all(
    isinstance(n, ast.Comparison) and n.lookup is None
    and n.field.name in _SOURCE_FIELDS
    and not isinstance(n.operand, ast.GeoIp) for n in leaves)


def _proto_tcp(c) -> bool:
  return (isinstance(c, ast.Comparison) and c.lookup is None
          and c.field.name == ast.FIELD_PROTO
          and isinstance(c.operand, ast.ProtoLiteral)
          and c.operand.proto == ast.Proto.TCP)


def _tc_part(rule: ast.Rule) -> list:
  """A `proxy to` rule's terminate part at an endpoints zone's
  @tc_ingress: its whole packet part as the datapath reads it (its
  protocol, ports, client's and destination's addresses), so that only
  a connection the rule can take is terminated."""
  return [c for c in datapath_part(rule.condition) if not _proto_tcp(c)]


def _check_tc_proxy(zp: ast.ZoneProgram, first: int,
                    proxies: list) -> ast.Condition:
  """Rule 9 at an endpoints zone's @tc_ingress (a Kubernetes node's
  pods): the terminate predicate.

  A connection is terminated only where some `proxy to` can take it:
  the terminate predicate is each rule's packet part as the datapath
  reads it at the SYN (the protocol, the destination ports, the
  client's and the destination's addresses, against literals and
  tables), so a connection to another destination, port or from
  another pod is parked or passed as without the rule, from the pod's
  own address. A terminated connection f-l7 does not hand to the proxy
  (a name the rule does not take, or a rule after it that allows) is
  connected onward by fwd from the node's own address: from the pod's,
  its replies would be forwarded to the pod and never reach f-l7. Its
  destination sees the node, as a destination the node masquerades
  for sees it anyway. A rule reading the client by a table f-l7 alone
  reads (`l7_only`) is refused: the terminate predicate would take
  every pod's connections. No source rewrite may stand above it (none
  is built at a tc hook)."""
  rewrite = next((r for r in zp.rules[:first]
                  if r.action in ast.NAT_ACTIONS), None)
  if rewrite is not None:
    raise _err(
      f"proxy to in @{zp.hook.kind}({zp.zone_name}) below a "
      f"{rewrite.action.value} (line {rewrite.span.line}): an endpoints "
      f"zone translates no connection it terminates", rewrite.span)
  for r in proxies:
    for c in packet_part(r.condition):
      if _source_conjunct(c) and reads_l7_only(c):
        raise _err(
          f"proxy to in @{zp.hook.kind}({zp.zone_name}) selects its "
          f"clients by a table f-l7 alone reads (`l7_only`): the "
          f"datapath decides at the SYN which connections are "
          f"terminated, so the table must be one it reads too", r.span)
  return _terminate_predicate(proxies, _tc_part)


def check_unit(program: ast.Program) -> None:
  """Rules 1 to 10 over every block; stamps each block's `l7_park`."""
  _check_upstreams(program)
  decls = {t.name: t for t in program.tables}
  for k, zp in enumerate(program.programs):
    new = _check_block(program, zp, decls)
    if new is not zp:
      program.programs[k] = new
  for what, decls in (("zone", program.zones),
                      ("endpoints", program.endpoints)):
    for z in decls:
      held = any(p.l7_park is not None and p.zone_name == z.name
                 for p in program.programs)
      if not held and (z.l7_unavailable_span or z.l7_names_span):
        program.warnings.append(FwlWarning(
          message=(f"{what} '{z.name}' sets l7_unavailable or l7_names "
                   f"and has no L7 rule; the attribute does nothing"),
          span=z.l7_unavailable_span or z.l7_names_span))


def _check_block(program: ast.Program, zp: ast.ZoneProgram,
                 decls: dict) -> ast.ZoneProgram:
  l7_idx = [i for i, r in enumerate(zp.rules) if is_l7_rule(r)]
  held_used = [n for r in zp.rules for n in walk(r.condition)
               if isinstance(n, ast.L7Held)]
  if not l7_idx:
    if held_used:
      raise _err(
        "`l7` is true for a flow this block holds for f-l7, and this "
        "block holds none: no rule of it reads a tls.* or http.* field",
        held_used[0].span)
    return zp
  first = l7_idx[0]
  first_rule = zp.rules[first]
  for r in zp.rules:
    for c in l7_compares(r.condition):
      _check_compare(c)
      if c.op == "in":
        _check_table(c, decls)
  # Rule 2: where the park can sit.
  if zp.hook.kind == ast.HOOK_TC_EGRESS:
    _check_tc_egress(program, zp, first_rule)
  if zp.hook.kind == ast.HOOK_TC_INGRESS:
    _check_tc_ingress(program, zp, first_rule)
  if zp.chain_boundaries:
    raise _err(
      f"zone '{zp.zone_name}' holds flows for f-l7 and has a `chain`: "
      f"the park cannot sit in a split pipeline yet", first_rule.span)
  # Rule 3 and rule 4, rule by rule.
  for i in l7_idx:
    r = zp.rules[i]
    if r.action not in _DECIDING and not is_proxy_rule(r):
      raise _err(
        f"an L7 rule decides a flow: allow, drop, reject, redirect or "
        f"proxy, not {r.action.value}", r.span)
    if r.modifier is not None:
      raise _err(
        "per-packet and per-flow do not mix: a rate limit counts "
        "packets, and an L7 rule is decided once per flow", r.span)
    for c in conjuncts(r.condition):
      if not reads_l7(c):
        continue
      mixed = [n for n in _leaves(c)
               if not isinstance(n, ast.L7Compare)]
      if mixed:
        raise _err(
          f"an L7 field and {_leaf_name(mixed[0])} in one `or` or "
          f"`not`: write the rule as packet conditions `and` Layer 7 "
          f"conditions, so the packet part can say which flows are held",
          c.span if hasattr(c, "span") else r.span)
    for c in packet_part(r.condition):
      for n in _leaves(c):
        _check_tuple_leaf(n, decls, "an L7 rule", first_rule, first_rule)
    _check_hold(r, zp.zone_name)
  # Rules 5 and 8: what follows the first L7 rule. Rule 10: what follows
  # the last (the tail) may read what the datapath reads; the park then
  # reads it for f-l7 (`L7Park.tail`).
  last = l7_idx[-1]
  tail = None
  for i, r in enumerate(zp.rules):
    if i <= first or i in l7_idx:
      continue
    if r.action in ast.NAT_ACTIONS:
      raise _err(
        f"{r.action.value} after the first L7 rule: the park copies the "
        f"frame as the block's rewrites left it and f-l7 never "
        f"translates, so which rewrite a flow gets must not depend on "
        f"f-l7's decision; move it above line {first_rule.span.line}",
        r.span)
    if r.action not in _DECIDING:
      raise _err(
        f"{r.action.value} after the first L7 rule: the rules from "
        f"there on are decided once per flow by f-l7 for a held flow; "
        f"move it above line {first_rule.span.line}", r.span)
    if r.modifier is not None:
      raise _err(
        f"a rate limit after the first L7 rule counts packets, and the "
        f"rules from there on are decided once per flow; move it above "
        f"line {first_rule.span.line}", r.span)
    if i > last:
      for n in _leaves(r.condition):
        _check_per_flow(n, "a rule after the last L7 rule", first_rule)
        if not _tuple_readable(n, decls):
          tail = last + 1
      continue
    for n in _leaves(r.condition):
      _check_tuple_leaf(n, decls, "a rule after the first L7 rule",
                        first_rule, zp.rules[last])
  entries = ruleset_entries(zp, first)
  if len(entries) > RULESET_MAX:
    raise _err(
      f"zone '{zp.zone_name}': {len(entries)} rules from the first L7 "
      f"rule on, default included, and f-l7 numbers at most "
      f"{RULESET_MAX}", first_rule.span)
  decl = _zone_decl(program, zp)
  bypass = None
  if decl is not None and decl.l7_bypass:
    if tail is not None:
      raise _err(
        f"zone '{zp.zone_name}': `l7_unavailable = bypass` forwards a "
        f"held flow uninspected while f-l7 is gone, and the rules after "
        f"its last L7 rule (line {zp.rules[last].span.line}) read what "
        f"the datapath alone reads, which a bypassed flow would pass "
        f"unread. Fail closed, or have those rules read only addresses, "
        f"ports, protocol and fed tables of those",
        decl.l7_unavailable_span)
    bypass = _bypass_index(zp, first, decl.l7_unavailable_span)
  l7_rules = [zp.rules[i] for i in l7_idx]
  _check_shortcuts(zp, first, l7_rules)
  _warn(program, zp, l7_rules)
  terminate, prewrite = _check_proxy(program, zp, first, l7_rules)
  hold = _hold(zp, l7_rules)
  rules = zp.rules
  if held_used:
    rules = [dataclasses.replace(r, condition=_replace_held(r.condition,
                                                            hold))
             if r.condition is not None else r for r in zp.rules]
  park = ast.L7Park(position=first, hold=hold,
                    fail_open=bypass is not None, dispatch=True,
                    bypass=bypass, tail=tail, terminate=terminate,
                    prewrite=prewrite)
  out = dataclasses.replace(zp, rules=rules, l7_park=park)
  read = cgroup_tables(out)
  if len(read) > CGROUP_TABLES_MAX:
    raise _err(
      f"zone '{zp.zone_name}': the rules from the first L7 rule on read "
      f"{len(read)} cgroup tables, and a copy event carries a bit for "
      f"each of at most {CGROUP_TABLES_MAX}", first_rule.span)
  return out
