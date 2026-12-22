"""The warning for an `allow` that takes forwarded traffic past a NAT.

In an `@xdp` block, `allow` hands the packet to the kernel as it is, and
`masquerade` / `snat to` translate only what reaches them. An `allow`
above the block's source NAT that names no destination therefore takes
every connection it matches, to the box or to anywhere else, and a
connection to another host is forwarded with its private source address
and gets no answer. 0.17.0's firstboot wrote exactly that for a gateway
LAN's management ports (`allow if pkt.proto == tcp and pkt.dst_port ==
443`, above `masquerade`), and boxes provisioned by it keep those lines.

`analyzer.analyze` calls `warn` once the blocks are analysed. It warns,
never refuses: such a policy compiles and loads as it always did.
`docs/FWL_V04_SPEC.md` § NAT, "An `allow` above the masquerade", is the
user-facing statement.
"""
from __future__ import annotations

from . import ast
from .errors import FwlWarning

# DHCP's server and client ports. A rule for them is the box's own
# service on this link: a client with no lease broadcasts to
# 255.255.255.255, which nothing forwards, and one renewing a lease
# sends it to the server that gave it, on a gateway's LAN the box.
_DHCP_PORTS = frozenset({67, 68})

# Fields that exist only in an IPv6 packet. The XDP NAT translates IPv4
# only, so a rule that matches IPv6 alone takes nothing from it.
_V6_ONLY_FIELDS = ast.IP6_FIELDS | ast.ICMP6_FIELDS

_DST_FIELDS = frozenset({ast.FIELD_DST_IP, ast.FIELD_DST_IP6})

# The conntrack states of a flow conntrack already holds. A connection
# the masquerade translates is entered by its translated tuple, so its
# client's own packets never read either: the first reads `new` and the
# masquerade takes it, and a later TCP segment reads `invalid`.
_KNOWN_FLOW = frozenset({ast.CtState.ESTABLISHED, ast.CtState.RELATED})

_SOURCE_NAT = (ast.Action.MASQUERADE, ast.Action.SNAT)

def names_destination(cond) -> bool:
  """True when every packet `cond` matches is to an address it names.

  A positive `pkt.dst_ip` / `pkt.dst_ip6` test (`==` or `in`, against a
  literal, a list, a CIDR, a table or a country), or `pkt.to_box` (the
  box's own addresses), on every way through the condition: one in a
  conjunction is enough, and every branch of a disjunction needs one. A
  negation names nothing (`not pkt.dst_ip == 10.0.0.1` is every other
  address, `not pkt.to_box` every address but the box's), nor does
  `!=` or an `ident()` read, whose miss value covers the addresses the
  table does not hold.
  """
  if isinstance(cond, ast.BoolField):
    return cond.field.name == ast.FIELD_TO_BOX
  if isinstance(cond, ast.Comparison):
    return (cond.field.name in _DST_FIELDS and cond.op in ("==", "in")
            and cond.lookup is None)
  if isinstance(cond, ast.AndOp):
    return any(names_destination(c) for c in cond.operands)
  if isinstance(cond, ast.OrOp):
    return all(names_destination(c) for c in cond.operands)
  return False

def _int_values(operand) -> set[int] | None:
  """The integers `operand` names, or None when it is not a literal."""
  if isinstance(operand, ast.IntLiteral):
    return {operand.value}
  if isinstance(operand, ast.ListLiteral):
    values = set()
    for item in operand.items:
      if not isinstance(item, ast.IntLiteral):
        return None
      values.add(item.value)
    return values
  return None

def _exempt_test(cond) -> bool:
  """True when one test, standing alone, keeps the rule out of reach.

  Each is a reason a connection to another host cannot be taken: the
  test names the destination, matches IPv6 alone, matches only a flow
  conntrack already holds (`established`, `related`), or is DHCP's
  port.
  """
  if names_destination(cond):
    return True
  if isinstance(cond, ast.ConntrackStateCompare):
    matched = set(cond.states)
    if cond.op == "!=":
      matched = set(ast.CtState) - matched
    return matched <= _KNOWN_FLOW
  if isinstance(cond, ast.BoolField):
    return cond.field.name in _V6_ONLY_FIELDS
  if not isinstance(cond, ast.Comparison) or cond.op not in ("==", "in"):
    return False
  if cond.field.name in _V6_ONLY_FIELDS:
    return True
  if (cond.field.name == ast.FIELD_PROTO and cond.op == "=="
      and isinstance(cond.operand, ast.ProtoLiteral)):
    return cond.operand.proto is ast.Proto.ICMP6
  if cond.field.name == ast.FIELD_DST_PORT:
    values = _int_values(cond.operand)
    return bool(values) and values <= _DHCP_PORTS
  return False

def is_exempt(cond) -> bool:
  """True when an `allow` on `cond` cannot take a connection elsewhere.

  As `names_destination`, for every reason `_exempt_test` knows: one
  test of a conjunction, every branch of a disjunction. No condition
  at all takes everything.
  """
  if cond is None:
    return False
  if isinstance(cond, ast.AndOp):
    return any(is_exempt(c) for c in cond.operands)
  if isinstance(cond, ast.OrOp):
    return all(is_exempt(c) for c in cond.operands)
  return _exempt_test(cond)

def _first_source_nat(rules: list[ast.Rule]) -> int | None:
  """The index of the block's first NAT for forwarded traffic.

  A `masquerade` or `snat to` that names no destination. One that does
  (a hairpin's `snat to <box> if ... pkt.dst_ip == <public>`) is for
  the connections to that address, and is not what an `allow` above it
  takes traffic from.
  """
  for i, rule in enumerate(rules):
    if rule.action in _SOURCE_NAT and not (
        rule.condition is not None and names_destination(rule.condition)):
      return i
  return None

def _message(nat: ast.Rule, zone: str) -> str:
  """What the warning says of an `allow` above `nat`, in `zone`."""
  verb = nat.action.value
  return (
    f"this `allow` stands above the `{verb}` at line {nat.span.line} "
    f"and names no destination: connections this matches to other "
    f"hosts leave untranslated, with their private source address, "
    f"and their replies never come back (nor does a rule by name "
    f"below see them). If it is for this box, add `and pkt.to_box` (or "
    f"`and pkt.dst_ip == <this box's address in {zone}>`); if it is for "
    f"traffic passing "
    f"through, remove it so that traffic reaches the {verb}"
  )

def warn(program: ast.Program) -> None:
  """Append a warning for each `allow` that bypasses a source NAT.

  Only `@xdp` blocks written as rules: a tc block may not NAT, and in a
  Tier 2 function the order of statements is not the order a packet
  meets them.
  """
  for zp in program.programs:
    if zp.hook.kind != ast.HOOK_XDP or zp.function is not None:
      continue
    end = _first_source_nat(zp.rules)
    if end is None:
      continue
    nat = zp.rules[end]
    for rule in zp.rules[:end]:
      if rule.action is not ast.Action.ALLOW or is_exempt(rule.condition):
        continue
      program.warnings.append(FwlWarning(
        message=_message(nat, zp.zone_name), span=rule.span))
