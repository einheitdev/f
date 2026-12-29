"""Semantic analysis: protocol guards, types, default placement.

Walks the AST and rejects programs that parse but violate v0.1
semantics. Per spec FWL_V01_SPEC.md:382-400, errors are fatal — first
error encountered is reported and analysis stops.

Protocol guard model: at every point in a condition we track the set
of protocols the packet *might* be (`possible`), starting as None
(unconstrained). A `pkt.proto == X` comparison constrains `possible`
to {X} for the rest of the AND chain. AND propagates the constraint
forward; OR unions branch-exit constraints; NOT discards them. When
a port/flag field is accessed, `possible` must be a subset of the
field's allowed protocol set — None (unconstrained) does not satisfy
any guard requirement.
"""
from __future__ import annotations

import dataclasses
from enum import Enum

from . import ast
from . import l7_rules
from . import nat_bypass
from .errors import FwlError, FwlException, FwlWarning
from .iso3166 import ALPHA2_CODES


_ALL_PROTOS = frozenset({
  ast.Proto.TCP, ast.Proto.UDP, ast.Proto.ICMP, ast.Proto.ICMP6,
})


# Per-program prefix budget for all geoip() trie maps combined
# (FWL_V02_SPEC.md). Verified at bundle-time when geoip.json is read;
# the analyzer can't enforce it here because it doesn't see the
# data — but the cap is documented at the analyzer layer alongside
# the call-index allocation.
_GEOIP_PREFIX_BUDGET = 65536


# Allowed protocols per field. Empty set => no guard required.
# v0.2 IPv6 fields require no explicit guard — the parse short-
# circuits on EtherType, identical to v0.1's IPv4 L3 fields. Tier 1
# rules touching pkt.src_ip6/pkt.dst_ip6 against a v4 packet fall
# through with no field read happening at runtime.
_ALLOWED_PROTOS: dict[str, frozenset[ast.Proto]] = {
  ast.FIELD_PROTO: _ALL_PROTOS,
  # IV-A4: read from the endpoint map, not the packet; no guard.
  ast.FIELD_ENDPOINT: _ALL_PROTOS,
  ast.FIELD_SRC_IP: _ALL_PROTOS,
  ast.FIELD_DST_IP: _ALL_PROTOS,
  ast.FIELD_SRC_IP6: _ALL_PROTOS,
  ast.FIELD_DST_IP6: _ALL_PROTOS,
  ast.FIELD_SRC_PORT: frozenset({ast.Proto.TCP, ast.Proto.UDP}),
  ast.FIELD_DST_PORT: frozenset({ast.Proto.TCP, ast.Proto.UDP}),
  ast.FIELD_TCP_SYN: frozenset({ast.Proto.TCP}),
  ast.FIELD_TCP_ACK: frozenset({ast.Proto.TCP}),
  ast.FIELD_TCP_FIN: frozenset({ast.Proto.TCP}),
  ast.FIELD_TCP_RST: frozenset({ast.Proto.TCP}),
  ast.FIELD_TCP_PSH: frozenset({ast.Proto.TCP}),
  ast.FIELD_TCP_URG: frozenset({ast.Proto.TCP}),
  ast.FIELD_TCP_ECE: frozenset({ast.Proto.TCP}),
  ast.FIELD_TCP_CWR: frozenset({ast.Proto.TCP}),
  ast.FIELD_ICMP_TYPE: frozenset({ast.Proto.ICMP}),
  ast.FIELD_ICMP_CODE: frozenset({ast.Proto.ICMP}),
  ast.FIELD_ICMP6_TYPE: frozenset({ast.Proto.ICMP6}),
  ast.FIELD_ICMP6_CODE: frozenset({ast.Proto.ICMP6}),
  # v0.4 VLAN fields are L2 — readable on any frame, no proto guard
  # (FWL_V04_SPEC.md "VLAN 802.1Q / Type rules"). _ALL_PROTOS marks
  # "no guard required", identical to the L3 IP-field treatment.
  # pkt.ttl is L3, like the addresses: no guard.
  ast.FIELD_TTL: _ALL_PROTOS,
  ast.FIELD_VLAN_ID: _ALL_PROTOS,
  ast.FIELD_VLAN_PRIORITY: _ALL_PROTOS,
  # The destination address looked up in the box's own: L3, no guard.
  ast.FIELD_TO_BOX: _ALL_PROTOS,
  # The skb's socket's cgroup, asked of the kernel: no guard.
  ast.FIELD_CGROUP: _ALL_PROTOS,
}


# A `Possible` value is either None (no constraint, packet could be
# any protocol) or a frozenset of protos the packet must be one of.
Possible = frozenset[ast.Proto] | None


_MAX_COUNTERS = 256  # FWL_V01_SPEC.md:329


def analyze(program: ast.Program) -> ast.Program:
  """Run the semantic pass.

  Returns the same program object on success. Raises FwlException
  with category="semantic" on the first violation.

  v0.4 multi-zone: validates the zone declarations, the @xdp-to-zone
  bindings, and the `redirect to <zone>` / `pkt.zone` references against
  the declared zones, then runs the per-zone Tier 1/Tier 2 analysis on
  each @xdp block. The v0.1-v0.3 single-block file is the degenerate
  case (no zone decls, one ZoneProgram).

  v0.2 mutation contract: GeoIp operand nodes have `call_index` and
  `family` written during this pass; RateLimitCall nodes have
  `call_index` written; TableRef nodes have `table_id`, `resolved` and
  `family` written. Every other AST node stays immutable.
  """
  program.warnings.clear()
  declared = _collect_declared_zones(program)
  endpoint_zones = _collect_endpoint_zones(program, declared)
  _check_xdp_zone_bindings(program, declared, endpoint_zones)
  _imply_source_checks(program)
  _check_drop_events(program)
  _check_flow_records(program)
  _bind_services(program)
  # Before the tables resolve: the references it makes are resolved
  # with every other one.
  _attach_box_dns(program)
  # TABLES.md: tables are bundle-global, so they resolve once over the
  # whole unit and before any per-zone pass — which is also what lets a
  # reference from a shared helper resolve at all. The pass stamps each
  # TableRef with its canonical name, its allocated id and the family
  # its declaration fixed; the per-zone type-check then only has to
  # confirm that family against the comparison's LHS.
  _resolve_tables(program)
  # Layer 7 fields are read only in a block's rules (LAYER7_REDESIGN.md
  # § 6, rule 2); refused elsewhere before the passes that do not know
  # them.
  l7_rules.check_outside_rules(program)
  # `pkt.cgroup` is read in the rules of a @tc_egress block alone.
  _check_cgroup_outside_rules(program)
  # v0.4 § 6.5 multi-def: validate + type-check the shared helper defs
  # once, returning the set of callable names for the per-zone passes.
  helper_names = _analyze_helpers(program, declared)
  for zp in program.programs:
    _check_zone_references(zp, declared, endpoint_zones)
    _check_hook_constructs(zp, program.helpers, endpoint_zones)
    _analyze_program(zp, helper_names)
  _record_endpoint_hooks(program)
  # Layer 7: rules 1 to 8, and each holding block's park; then where
  # a table f-l7 alone reads may be read.
  l7_rules.check_unit(program)
  l7_rules.check_l7_only(program)
  # v0.4 § 6.7 rate-limit scope. Both passes are bundle-wide by
  # construction — a global bucket's slot number and the "how many
  # zones does this rule reach" question are properties of the unit,
  # not of any one zone — so they run after the per-zone analysis.
  _assign_global_rate_limit_slots(program)
  _warn_implicit_multizone_rate_limit(program)
  _warn_conntrack_reachable_by_ipv6(program)
  nat_bypass.warn(program)
  return program


def _analyze_helpers(
  program: ast.Program, declared: dict[str, ast.ZoneDecl]
) -> frozenset[str]:
  """Validate the unit's top-level helper defs (v0.4 § 6.5 multi-def).

  Each helper is a self-contained Tier 2 function: it type-checks and
  guard-checks independently (the verifier analyzes each BPF function
  once), so a helper that reads pkt.dst_port must guard on the protocol
  inside its own body. Rejects duplicate helper names, calls to
  undefined helpers, recursion (helpers may not form a call cycle — BPF
  forbids recursion), and helper-only unsupported constructs
  (geoip/rate_limit/pkt.zone, whose per-zone lowering does not compose
  with a shared, per-zone-duplicated function body in v0.4).
  """
  names: set[str] = set()
  for h in program.helpers:
    if h.name in names:
      raise FwlException(FwlError(
        category="semantic",
        message=f"duplicate helper def '{h.name}'",
        span=h.span,
      ))
    names.add(h.name)
  helper_names = frozenset(names)
  _check_helper_cycles(program.helpers, helper_names)
  for h in program.helpers:
    _reject_helper_unsupported(h)
    _check_zone_refs_stmts(h.body, declared)
    ctx = _Tier2Ctx(helper_names=helper_names)
    _check_stmts(h.body, ctx, established_guards=frozenset())
    _check_stack_budget(h, ctx)
  return helper_names


def _calls_in_stmts(stmts):
  """Yield every CallStmt reachable in a statement block (all branches)."""
  for s in stmts:
    if isinstance(s, ast.CallStmt):
      yield s
    elif isinstance(s, ast.IfStmt):
      yield from _calls_in_stmts(s.body)
      for _cond, body in s.elif_branches:
        yield from _calls_in_stmts(body)
      if s.else_body is not None:
        yield from _calls_in_stmts(s.else_body)


def _check_helper_cycles(
  helpers: list[ast.FunctionDef], helper_names: frozenset[str]
) -> None:
  """Reject recursion / mutual recursion among helper defs.

  BPF-to-BPF calls may not recurse; a call cycle would also make the
  emitter's per-function lowering non-terminating. Any call to a name
  that is not a declared helper is left for the per-body pass to report
  as "call to undefined helper".
  """
  graph: dict[str, list[str]] = {}
  by_name = {h.name: h for h in helpers}
  for h in helpers:
    graph[h.name] = [
      c.name for c in _calls_in_stmts(h.body) if c.name in by_name
    ]
  # Iterative DFS with a recursion stack for cycle detection.
  WHITE, GREY, BLACK = 0, 1, 2
  color = {n: WHITE for n in graph}

  def visit(node: str, path: list[str]) -> None:
    color[node] = GREY
    path.append(node)
    for nxt in graph[node]:
      if color[nxt] == GREY:
        cycle = " -> ".join(path[path.index(nxt):] + [nxt])
        raise FwlException(FwlError(
          category="semantic",
          message=f"recursive helper call cycle: {cycle}",
          span=by_name[node].span,
        ))
      if color[nxt] == WHITE:
        visit(nxt, path)
    path.pop()
    color[node] = BLACK

  for n in graph:
    if color[n] == WHITE:
      visit(n, [])


def _reject_helper_unsupported(func: ast.FunctionDef) -> None:
  """Reject constructs a shared helper may not use in v0.4 § 6.5."""
  for op in _walk_geoip_in_stmts(func.body):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"geoip() is not supported inside a helper def '{func.name}' "
        f"(v0.4 § 6.5); use it in the @xdp body"
      ),
      span=op.span,
    ))
  for call in _walk_rate_limit_in_stmts(func.body):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"rate_limit() is not supported inside a helper def "
        f"'{func.name}' (v0.4 § 6.5)"
      ),
      span=call.span,
    ))
  _reject_zone_field_stmts(func.name, func.body)
  for cmp in _endpoint_reads_in_stmts(func.body, _is_carried_read):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"ident(..., tunnel) is not supported inside a helper def "
        f"'{func.name}': a shared helper may be called from an @xdp "
        f"block, which has no tunnel stamp to read. Read it in the tc "
        f"block and branch there"
      ),
      span=cmp.span,
    ))
  for cmp in _endpoint_reads_in_stmts(func.body, _is_dns_read):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"ident(..., {cmp.lookup.name}) is not supported inside a "
        f"helper def '{func.name}': a DNS-observed table is keyed by "
        f"an endpoint or by a client's address, which only the block "
        f"that observes into it decides, and a shared helper may be "
        f"called from either. Read it in the block and branch there"
      ),
      span=cmp.span,
    ))
  for cmp in _endpoint_reads_in_stmts(func.body):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"pkt.endpoint is not supported inside a helper def "
        f"'{func.name}': a shared helper may be called from a block "
        f"that has no endpoint. Read it in the tc block and branch "
        f"there"
      ),
      span=cmp.span,
    ))


def _reject_zone_field_stmts(fname: str, stmts) -> None:
  """Reject pkt.zone anywhere in a helper body (its value is per-caller)."""
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      _reject_zone_field_expr(fname, s.rhs)
    elif isinstance(s, ast.IfStmt):
      _reject_zone_field_expr(fname, s.cond)
      _reject_zone_field_stmts(fname, s.body)
      for cond, body in s.elif_branches:
        _reject_zone_field_expr(fname, cond)
        _reject_zone_field_stmts(fname, body)
      if s.else_body is not None:
        _reject_zone_field_stmts(fname, s.else_body)


def _reject_zone_field_expr(fname: str, expr) -> None:
  if isinstance(expr, ast.ZoneCompare):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"pkt.zone is not supported inside a helper def '{fname}' "
        f"(v0.4 § 6.5): a shared helper has no single ingress zone"
      ),
      span=expr.span,
    ))
  if isinstance(expr, ast.NotOp):
    _reject_zone_field_expr(fname, expr.inner)
  elif isinstance(expr, (ast.AndOp, ast.OrOp)):
    for c in expr.operands:
      _reject_zone_field_expr(fname, c)


# --------------------------------------------------------------------
# v0.4 § 6.7 — rate_limit zone scope.
#
# A `scope=global` bucket is bundle-SHARED state: the emitter pins its
# map under one bundle-global name, so every zone object declaring it
# resolves to the same kernel map. The audit in commit 4a944e6 fixed
# the line such a name has to sit on — a map may only wear a
# bundle-global name when its size and the meaning of its indices are
# bundle-global too, never derived from one zone's own analysis. Both
# halves are held here and in the emitter:
#
#   max_entries — a constant in the emitted declaration (not
#     len(zone.rules)), so every object declares the map identically
#     and libbpf's pin-reuse check cannot fail with -EINVAL.
#   slot number — allocated over the WHOLE unit and from the rule's
#     STRUCTURE, never from its index inside a zone. Two zones holding
#     the same rule get the same slot, which is the sharing the author
#     asked for; two different rules never collide, whatever their
#     per-zone rule indices happen to be.
#
# Zone-scoped buckets are untouched: still one map per rule index, still
# zone-suffixed, still unpinned.

_SIGNATURE_SKIP_FIELDS = frozenset({
  # Source position: two zones' copies of one rule sit on different
  # lines and are still the same rule.
  "span",
  # Analyzer-assigned numbering — per-zone (geoip call_index) or the
  # very thing being allocated (global_slot).
  "call_index", "global_slot",
  # Whether the author WROTE `scope=`. `scope` itself is in the key, so
  # an explicit `scope=zone` and an omitted one are the same rule.
  "scope_explicit",
  # Likewise for `precision=`: `precision` is in the key, so two rules
  # counted differently are two rules, two slots and two maps -- they
  # could not share one, the two map types differ.
  "precision_explicit",
})


def _structural_key(node):
  """A hashable, source-position-free digest of an AST subtree.

  Two rules with the same key are the same rule written twice — same
  action, same condition, same rate-limit arguments — which is what
  "one bucket per rule across the bundle" has to mean for a rule that
  a multi-zone policy repeats once per zone.
  """
  if isinstance(node, Enum):
    return (type(node).__name__, node.value)
  if dataclasses.is_dataclass(node) and not isinstance(node, type):
    return (type(node).__name__,) + tuple(
      (f.name, _structural_key(getattr(node, f.name)))
      for f in dataclasses.fields(node)
      if f.name not in _SIGNATURE_SKIP_FIELDS
    )
  if isinstance(node, (list, tuple)):
    return tuple(_structural_key(x) for x in node)
  if isinstance(node, (set, frozenset)):
    return tuple(sorted(repr(_structural_key(x)) for x in node))
  if isinstance(node, dict):
    return tuple(
      (k, _structural_key(v)) for k, v in sorted(node.items())
    )
  return node


def _rate_limit_rules(program: ast.Program):
  """(zone_name, rule) for every Tier 1 rate_limit rule in the unit."""
  for zp in program.programs:
    for rule in zp.rules:
      if rule.modifier is not None:
        yield zp.zone_name, rule


def _assign_global_rate_limit_slots(program: ast.Program) -> None:
  """Number every `scope=global` bucket, bundle-wide, by rule identity.

  Runs over the whole unit in source order so the numbering is a
  property of the bundle and is therefore identical in every zone
  object the emitter writes — the requirement that makes one pinned
  name safe to share. ZONE-scoped modifiers keep slot -1; they are
  addressed by their per-zone rule index as before.
  """
  slots: dict[tuple, int] = {}
  for _zone, rule in _rate_limit_rules(program):
    mod = rule.modifier
    if mod.scope is not ast.RlScope.GLOBAL:
      mod.global_slot = -1
      continue
    key = _structural_key(rule)
    if key not in slots:
      slots[key] = len(slots)
    mod.global_slot = slots[key]


def _warn_implicit_multizone_rate_limit(program: ast.Program) -> None:
  """Warn when an unscoped rate_limit rule sits in more than one zone.

  Per-zone is the default and the safe-for-existing-policy choice, but
  it is more permissive than the naive reading: the same
  `rate_limit(N)` written into three zones permits 3N packets per
  second in total, and for a rule used as a DoS control that gap is
  security-relevant. The warning names the effective aggregate.

  It fires only for the IMPLICIT default. Once any copy of the rule
  says `scope=`, the author has stated intent and is not nagged again.
  """
  groups: dict[tuple, list[tuple[str, ast.Rule]]] = {}
  for zone, rule in _rate_limit_rules(program):
    if rule.modifier.scope is not ast.RlScope.ZONE:
      continue
    groups.setdefault(_structural_key(rule), []).append((zone, rule))
  for members in groups.values():
    zones: list[str] = []
    for zone, _rule in members:
      if zone not in zones:
        zones.append(zone)
    if len(zones) < 2:
      continue
    if any(r.modifier.scope_explicit for _z, r in members):
      continue
    mod = members[0][1].modifier
    aggregate = mod.threshold * len(members)
    program.warnings.append(FwlWarning(
      message=(
        f"rate_limit({mod.threshold}, per={mod.per_field}) appears in "
        f"{len(zones)} zones ({', '.join(zones)}) with no scope=; "
        f"scope defaults to zone, so each zone keeps its own bucket "
        f"and the bundle-wide aggregate is {aggregate}/s. Write "
        f"scope=global for one shared bucket, or scope=zone to say "
        f"per-zone is what you meant"
      ),
      span=mod.span,
    ))


def _collect_declared_zones(
  program: ast.Program,
) -> dict[str, ast.ZoneDecl]:
  """Validate zone declarations, returning a name -> ZoneDecl map.

  Compile errors (FWL_V04_SPEC.md § 6.1): an empty zone, a duplicate
  zone name, or an interface that appears in more than one zone.
  """
  by_name: dict[str, ast.ZoneDecl] = {}
  iface_owner: dict[str, str] = {}
  for zone in program.zones:
    if not zone.interfaces:
      raise FwlException(FwlError(
        category="semantic",
        message=f"zone '{zone.name}' is empty; a zone needs >= 1 interface",
        span=zone.span,
      ))
    if zone.name in by_name:
      raise FwlException(FwlError(
        category="semantic",
        message=f"duplicate zone name '{zone.name}'",
        span=zone.span,
      ))
    by_name[zone.name] = zone
    for iface in zone.interfaces:
      if iface in iface_owner:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"interface '{iface}' is in both zone '{iface_owner[iface]}' "
            f"and zone '{zone.name}'; an interface belongs to one zone"
          ),
          span=zone.span,
        ))
      iface_owner[iface] = zone.name
  return by_name


def _collect_endpoint_zones(
  program: ast.Program, declared: dict[str, ast.ZoneDecl]
) -> dict[str, ast.EndpointsDecl]:
  """Validate `endpoints` declarations, returning name -> declaration.

  An endpoints zone shares the zone namespace (`pkt.zone` compares
  against both), so its name may not repeat another endpoints zone or
  a listed zone.
  """
  by_name: dict[str, ast.EndpointsDecl] = {}
  for decl in program.endpoints:
    if decl.name in by_name or decl.name in declared:
      raise FwlException(FwlError(
        category="semantic",
        message=f"duplicate zone name '{decl.name}'",
        span=decl.span,
      ))
    by_name[decl.name] = decl
  return by_name


def _check_xdp_zone_bindings(
  program: ast.Program, declared: dict[str, ast.ZoneDecl],
  endpoint_zones: dict[str, ast.EndpointsDecl] | None = None,
) -> None:
  """Validate each block's zone binding.

  When the file declares zones, every @xdp argument must name a
  declared zone, and no two @xdp blocks may target the same zone. In
  the degenerate no-zones file the @xdp argument is a bare interface
  name (one implicit zone) and is accepted as-is.

  IV-A4: a `@tc_ingress` / `@tc_egress` block must name an `endpoints`
  zone, and an `@xdp` block must not. The pairing is the design, not a
  restriction of convenience: an endpoints zone has no interface list
  for a load-time attach to walk, and the hook a CNI needs on a pod's
  host-side veth is tc -- XDP there sees only what the pod sends and
  has no socket. One block per (zone, hook), so an endpoints zone has
  at most one ingress and one egress program, each shared by every
  member.
  """
  endpoint_zones = endpoint_zones or {}
  seen: set[tuple[str, str]] = set()
  for zp in program.programs:
    target = zp.hook.interface
    kind = zp.hook.kind
    if zp.hook.is_tc:
      if target not in endpoint_zones:
        where = (
          f"'{target}' is a zone with a fixed interface list"
          if target in declared else
          f"'{target}' is not a declared `endpoints` zone")
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"@{kind}({target}): {where}. A tc program is attached "
            f"at runtime to the members of an `endpoints` zone "
            f"(`endpoints {target}`), one shared program for all of "
            f"them"
          ),
          span=zp.hook.span,
        ))
      if (target, kind) in seen:
        raise FwlException(FwlError(
          category="semantic",
          message=f"more than one @{kind} block targets zone '{target}'",
          span=zp.hook.span,
        ))
      seen.add((target, kind))
      continue
    if target in endpoint_zones:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"@xdp({target}) names an `endpoints` zone, whose members "
          f"are attached at runtime as tc programs. Write "
          f"@tc_ingress({target}) for what its members send and "
          f"@tc_egress({target}) for what is delivered to them"
        ),
        span=zp.hook.span,
      ))
    if declared and target not in declared:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"@xdp({target}) names '{target}', which is not a declared "
          f"zone"
        ),
        span=zp.hook.span,
      ))
    if (target, kind) in seen:
      raise FwlException(FwlError(
        category="semantic",
        message=f"more than one @xdp block targets zone '{target}'",
        span=zp.hook.span,
      ))
    seen.add((target, kind))


def _check_zone_references(
  zp: ast.ZoneProgram, declared: dict[str, ast.ZoneDecl],
  endpoint_zones: dict[str, ast.EndpointsDecl] | None = None,
) -> None:
  """Validate `redirect to <zone>` and `pkt.zone` references in a block.

  Every redirect target and every zone name compared against pkt.zone
  must be a declared zone (FWL_V04_SPEC.md § 6.3-6.4). A redirect or
  pkt.zone reference in a file with no zone declarations is a compile
  error (there are no zones to name).

  An `endpoints` zone is a zone `pkt.zone` may name. It is a redirect
  destination only from a `@tc_ingress` block (IV-A3): there a
  redirect is delivery by lookup -- the packet's destination address
  in the endpoint address map -- and everywhere else it is refused,
  with the reason (`_check_redirect_target`).
  """
  endpoint_zones = endpoint_zones or {}
  compare_names: dict = {**declared, **endpoint_zones}
  hook = zp.hook.kind
  for rule in zp.rules:
    if rule.action == ast.Action.REDIRECT:
      _check_redirect_target(
        rule.redirect_zone, declared, rule.span, endpoint_zones, hook)
    _check_zone_compares(rule.condition, compare_names)
  if zp.default is not None and zp.default.action == ast.Action.REDIRECT:
    # default admits only allow/drop at the grammar level, so this is
    # defensive — a redirect can never reach here.
    _check_redirect_target(None, declared, zp.default.span)
  if zp.function is not None:
    _check_zone_refs_stmts(
      zp.function.body, compare_names, declared, endpoint_zones, hook)


def _check_redirect_target(
  zone_name: str | None, declared: dict[str, ast.ZoneDecl], span,
  endpoint_zones: dict | None = None, hook: str = ast.HOOK_XDP,
) -> None:
  """Raise if a redirect names a missing/undeclared zone.

  IV-A3: `redirect to <endpoints zone>` is delivery to a local endpoint
  by lookup, and only a `@tc_ingress` block may ask for it -- what a
  pod sends is the one place on a node where the kernel offers a
  delivery that skips the host stack and can still run the
  destination's own policy. From XDP the frame would skip the
  destination's `@tc_egress` program, and from `@tc_egress` the packet
  is already being delivered (FWL_V04_SPEC.md § Forwarding to
  endpoints).
  """
  if endpoint_zones and zone_name in endpoint_zones:
    if hook == ast.HOOK_TC_INGRESS:
      return
    if hook == ast.HOOK_TC_EGRESS:
      why = (
        "a @tc_egress program runs on what is already being delivered "
        "to its endpoint, and the kernel delivers into a pod only from "
        "an ingress hook. Write it in @tc_ingress, where a pod's "
        "packets are sent from")
    else:
      why = (
        "delivery from XDP would hand the frame straight to the pod's "
        "veth and skip that veth's @tc_egress program, which is where "
        "an endpoint's own policy is enforced; and it is dropped "
        "unless the pod's side of the veth has NAPI turned on, which "
        "fd cannot see from the node. Traffic from an uplink to a pod "
        "takes the host stack in this version: `allow` it")
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"redirect to '{zone_name}', an `endpoints` zone, from "
        f"@{hook}: {why} (RELEASE_GAP_MAP.md IV-A3, FWL_V04_SPEC.md "
        f"§ Forwarding to endpoints)"
      ),
      span=span,
    ))
  if not declared:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        "'redirect to' requires zone declarations; this file declares "
        "none"
      ),
      span=span,
    ))
  if zone_name not in declared:
    raise FwlException(FwlError(
      category="semantic",
      message=f"redirect to undeclared zone '{zone_name}'",
      span=span,
    ))


def _check_zone_compares(
  node, declared: dict[str, ast.ZoneDecl]
) -> None:
  """Walk a condition validating every ZoneCompare's zone names."""
  if node is None:
    return
  if isinstance(node, ast.ZoneCompare):
    if node.op not in ("==", "!=", "in"):
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"pkt.zone supports only '==', '!=' and 'in'; got '{node.op}'"
        ),
        span=node.span,
      ))
    if not declared:
      raise FwlException(FwlError(
        category="semantic",
        message="pkt.zone used in a file that declares no zones",
        span=node.span,
      ))
    for name in node.zones:
      if name not in declared:
        raise FwlException(FwlError(
          category="semantic",
          message=f"pkt.zone compared against undeclared zone '{name}'",
          span=node.span,
        ))
    return
  if isinstance(node, ast.NotOp):
    _check_zone_compares(node.inner, declared)
  elif isinstance(node, (ast.AndOp, ast.OrOp)):
    for c in node.operands:
      _check_zone_compares(c, declared)


def _check_zone_refs_stmts(
  stmts, declared: dict, redirect_zones: dict | None = None,
  endpoint_zones: dict | None = None, hook: str = ast.HOOK_XDP,
) -> None:
  """Walk Tier 2 statements validating redirect + pkt.zone references.

  `declared` is every name `pkt.zone` may compare against;
  `redirect_zones` the ones a redirect may name (the listed zones),
  defaulting to `declared` for a caller that has no endpoints zones.
  """
  if redirect_zones is None:
    redirect_zones = declared
  for s in stmts:
    if isinstance(s, ast.ActionStmt):
      if s.action == ast.Action.REDIRECT:
        _check_redirect_target(
          s.redirect_zone, redirect_zones, s.span, endpoint_zones, hook)
    elif isinstance(s, ast.AssignStmt):
      _check_zone_compares(s.rhs, declared)
    elif isinstance(s, ast.IfStmt):
      _check_zone_compares(s.cond, declared)
      _check_zone_refs_stmts(
        s.body, declared, redirect_zones, endpoint_zones, hook)
      for cond, body in s.elif_branches:
        _check_zone_compares(cond, declared)
        _check_zone_refs_stmts(
          body, declared, redirect_zones, endpoint_zones, hook)
      if s.else_body is not None:
        _check_zone_refs_stmts(
          s.else_body, declared, redirect_zones, endpoint_zones, hook)


def _is_endpoint_read(cmp: ast.Comparison) -> bool:
  return isinstance(cmp.lookup, ast.EndpointRef)


def _is_carried_read(cmp: ast.Comparison) -> bool:
  return cmp.carried


def _is_dns_read(cmp: ast.Comparison) -> bool:
  return (isinstance(cmp.lookup, ast.TableRef)
          and cmp.lookup.kind == ast.TABLE_DNS_KIND)


def dns_reads(zp: ast.ZoneProgram):
  """Every `ident(<address>, <dns table>)` read in a block, pairs' too.

  Public so the emitter asks the same walk.
  """
  for rule in zp.rules:
    yield from _endpoint_reads(rule.condition, _is_dns_read)
  if zp.function is not None:
    yield from _endpoint_reads_in_stmts(zp.function.body, _is_dns_read)


def _check_observe_hook(zp: ast.ZoneProgram) -> None:
  """`observe dns_responses` only where a response reaches its asker.

  A response is learned for whoever it is DELIVERED to. In an
  endpoints zone that is the endpoint an `@tc_egress` block runs for:
  what that hook sees is traffic toward the endpoint, while
  `@tc_ingress` sees what the endpoint sends -- a DNS server's
  answers, which would be learned for the server. In an ordinary
  zone's `@xdp` block it is the client address the response is
  addressed to, as it arrives on the zone's interfaces after the NAT's
  reverse translation (FWL_V04_SPEC.md § DNS-observed tables, "On a
  gateway").
  """
  for rule in zp.rules:
    if rule.action != ast.Action.OBSERVE:
      continue
    if zp.hook.kind == ast.HOOK_TC_INGRESS:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"`observe {rule.observe_what}` in @{zp.hook.kind}"
          f"({zp.zone_name}): a response is learned for the endpoint "
          f"it is delivered to, so it is observed in the @tc_egress "
          f"block of an `endpoints` zone, which sees traffic toward "
          f"the endpoint (or, on a gateway, in the @xdp block of the "
          f"zone the responses arrive on)"
        ),
        span=rule.span,
      ))


def _endpoint_reads(node, pred=_is_endpoint_read):
  """Yield every `pkt.endpoint` comparison under a condition node (or
  every comparison `pred` picks)."""
  if node is None:
    return
  if isinstance(node, ast.Comparison):
    if pred(node):
      yield node
    return
  if isinstance(node, ast.PairIn):
    for read in node.reads:
      if pred(read):
        yield read
    return
  if isinstance(node, ast.NotOp):
    yield from _endpoint_reads(node.inner, pred)
  elif isinstance(node, (ast.AndOp, ast.OrOp)):
    for c in node.operands:
      yield from _endpoint_reads(c, pred)


def _endpoint_reads_in_stmts(stmts, pred=_is_endpoint_read):
  """Yield every `pkt.endpoint` comparison in a Tier 2 body (or every
  comparison `pred` picks)."""
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      yield from _endpoint_reads(s.rhs, pred)
    elif isinstance(s, ast.IfStmt):
      yield from _endpoint_reads(s.cond, pred)
      yield from _endpoint_reads_in_stmts(s.body, pred)
      for cond, body in s.elif_branches:
        yield from _endpoint_reads(cond, pred)
        yield from _endpoint_reads_in_stmts(body, pred)
      if s.else_body is not None:
        yield from _endpoint_reads_in_stmts(s.else_body, pred)


def carried_reads(zp: ast.ZoneProgram):
  """Every `ident(pkt.src_ip[6], t, tunnel)` comparison in a block.

  What decides whether a tc object carries the stamp reader. Public so
  the emitter asks the same walk.
  """
  for rule in zp.rules:
    yield from _endpoint_reads(rule.condition, _is_carried_read)
  if zp.function is not None:
    yield from _endpoint_reads_in_stmts(zp.function.body, _is_carried_read)


def _block_actions(zp: ast.ZoneProgram, helpers) -> list:
  """(action, span, redirect zone) of every action a block can take.

  Helpers included.

  The helpers are the ones the block can reach, transitively, because
  a helper's `redirect` is the calling block's redirect.
  """
  by_name = {h.name: h for h in helpers}
  out: list = []
  seen: set[str] = set()

  def walk(stmts):
    for s in stmts:
      if isinstance(s, ast.ActionStmt):
        out.append((s.action, s.span, s.redirect_zone))
      elif isinstance(s, ast.CallStmt):
        if s.name in by_name and s.name not in seen:
          seen.add(s.name)
          walk(by_name[s.name].body)
      elif isinstance(s, ast.IfStmt):
        walk(s.body)
        for _cond, body in s.elif_branches:
          walk(body)
        if s.else_body is not None:
          walk(s.else_body)

  for rule in zp.rules:
    out.append((rule.action, rule.span, rule.redirect_zone))
  if zp.function is not None:
    walk(zp.function.body)
  # `default reject` is a reject as much as a rule's is.
  if zp.default is not None:
    out.append((zp.default.action, zp.default.span, None))
  return out


def _is_cgroup_read(cmp: ast.Comparison) -> bool:
  return cmp.lookup is None and cmp.field.name == ast.FIELD_CGROUP


def cgroup_reads(zp: ast.ZoneProgram):
  """Every `pkt.cgroup in <table>` in a block's rules, in order. Public
  so the emitter and the Layer 7 ruleset ask the same walk."""
  for rule in zp.rules:
    yield from _endpoint_reads(rule.condition, _is_cgroup_read)


def _check_cgroup_outside_rules(program) -> None:
  """`pkt.cgroup` in a Tier 2 body or a shared helper is refused: it is
  read in a @tc_egress block's rules, which is where the box's own
  sockets' packets are, and nowhere a helper could be called from
  another hook."""
  bodies = [(f"the Tier 2 body of @{zp.hook.kind}({zp.zone_name})",
             zp.function.body)
            for zp in program.programs if zp.function is not None]
  bodies += [(f"def {h.name}", h.body) for h in program.helpers]
  for where, body in bodies:
    reads = list(_endpoint_reads_in_stmts(body, _is_cgroup_read))
    if reads:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"pkt.cgroup in {where}: it is read only in the rules of a "
          f"@tc_egress block (FWL_V04_SPEC.md § pkt.cgroup)"
        ),
        span=reads[0].span,
      ))


def _check_cgroup_hook(zp: ast.ZoneProgram) -> None:
  """`pkt.cgroup` only at a @tc_egress hook: an XDP program has no
  skb, and what a tc ingress hook sees was received, and has no
  socket of the box's own until the stack has delivered it."""
  if zp.hook.kind == ast.HOOK_TC_EGRESS:
    return
  reads = list(cgroup_reads(zp))
  if not reads:
    return
  why = ("an XDP program runs before there is an skb, let alone a "
         "socket" if not zp.hook.is_tc else
         "a packet arriving has no socket of the box's own yet")
  raise FwlException(FwlError(
    category="semantic",
    message=(
      f"pkt.cgroup in @{zp.hook.kind}({zp.zone_name}): it is the cgroup "
      f"of the socket that sent the packet, read where the box's own "
      f"packets leave, at a @tc_egress hook; {why}"
    ),
    span=reads[0].span,
  ))


def _check_hook_constructs(
  zp: ast.ZoneProgram, helpers, endpoint_zones: dict | None = None,
) -> None:
  """Refuse what a block's hook cannot do (IV-A4, IV-A3).

  `pkt.endpoint` exists only in a tc block: an XDP program is attached
  to a zone's interfaces at load and has no endpoint to be. A tc block
  may not `redirect` to a listed zone -- the devmap XDP redirects
  through does not exist at this hook -- and only `@tc_ingress` may
  `redirect to` an endpoints zone, which is delivery by lookup (IV-A3,
  `_check_redirect_target`). A tc block may not NAT -- service
  translation is the agent's ClusterIP work (Part IV rank B), and the
  XDP NAT helpers rewrite through an `xdp_md`.
  """
  endpoint_zones = endpoint_zones or {}
  _check_observe_hook(zp)
  _check_cgroup_hook(zp)
  for read in dns_reads(zp):
    if read.lookup.dns_client and zp.hook.is_tc:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"ident(..., {read.lookup.name}) in @{zp.hook.kind}"
          f"({zp.zone_name}): '{read.lookup.resolved}' is observed into "
          f"by an @xdp block, which keys what it learns by the "
          f"client's address, and is read in @xdp blocks. An endpoints "
          f"zone's tc blocks read a table its own @tc_egress observes "
          f"into, keyed by the endpoint"
        ),
        span=read.span,
      ))
    if not read.lookup.dns_client and not zp.hook.is_tc:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"ident(..., {read.lookup.name}) in @xdp({zp.zone_name}): "
          f"'{read.lookup.resolved}' is observed into by an endpoints "
          f"zone's @tc_egress, which keys it by the endpoint that was "
          f"told the answer, and an XDP block has no endpoint. Read it "
          f"in a @tc_ingress / @tc_egress block of an `endpoints` zone, "
          f"or observe a table into an @xdp block, which keys it by "
          f"the client's address"
        ),
        span=read.span,
      ))
  if not zp.hook.is_tc:
    carried = list(carried_reads(zp))
    if carried:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"ident(..., tunnel) in @xdp({zp.zone_name}): the identity a "
          f"tunnel carried is stamped on the skb by a tunnel zone's "
          f"@tc_ingress program, and an XDP program has no skb. Read "
          f"it in a @tc_ingress / @tc_egress block"
        ),
        span=carried[0].span,
      ))
    reads = list(_endpoint_reads_in_rules(zp))
    if reads:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"pkt.endpoint in @xdp({zp.zone_name}): it is the identity "
          f"of the endpoint a tc program runs for, and an XDP block "
          f"has none. Read it in a @tc_ingress / @tc_egress block of "
          f"an `endpoints` zone"
        ),
        span=reads[0].span,
      ))
    return
  for action, span, target in _block_actions(zp, helpers):
    if action == ast.Action.REJECT:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"reject in @{zp.hook.kind}({zp.zone_name}): a reject answers "
          f"out of the port the packet came in by, which a zone's @xdp "
          f"block does. A tc block of an `endpoints` zone has no such "
          f"port to answer from yet; use `drop` here"
        ),
        span=span,
      ))
    if action == ast.Action.REDIRECT:
      if target in endpoint_zones:
        # Delivery: allowed from @tc_ingress, refused with its reason
        # anywhere else.
        _check_redirect_target(target, {}, span, endpoint_zones,
                               zp.hook.kind)
        continue
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"redirect to '{target}' in @{zp.hook.kind}({zp.zone_name}): "
          f"a tc program passes, drops, or delivers to an endpoint "
          f"(`redirect to <endpoints zone>`, from @tc_ingress). A "
          f"listed zone is reached through its devmap, which exists "
          f"only at the XDP hook"
        ),
        span=span,
      ))
    if action in ast.NAT_ACTIONS:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"{action.value} in @{zp.hook.kind}({zp.zone_name}): NAT is "
          f"not a rule action in a tc program. An endpoints zone "
          f"translates addresses by its attributes, at a fixed place "
          f"in its hooks: `services = <table>`, `masquerade = <table>` "
          f"and `snat_remote = on`"
        ),
        span=span,
      ))


def _check_drop_events(program: ast.Program) -> None:
  """`drop_events` where a drop can be named, at one rate per bundle.

  A drop event names the rule that dropped the packet by its position
  in its block, which a Tier 1 block has and a Tier 2 body does not; a
  tunnel zone's drops are its decapsulation's, which the attribute does
  not record. The rate is the node's -- one window for every program --
  so two zones asking for two rates would each be told the other's.
  """
  rates: dict[int, str] = {}
  for e in program.endpoints:
    if not e.drop_events:
      continue
    span = e.drop_events_span or e.span
    if e.is_tunnel:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has {_tunnel_attr(e)} and "
          f"drop_events; a tunnel zone's drops are its decapsulation's, "
          f"which drop events do not record"
        ),
        span=span,
      ))
    for zp in program.programs:
      if zp.zone_name == e.name and zp.function is not None:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"endpoints '{e.name}' has drop_events and a Tier 2 "
            f"{zp.hook.kind} block; a drop event names the rule that "
            f"dropped the packet, and a Tier 2 body has no rules"
          ),
          span=span,
        ))
    rates.setdefault(e.drop_events, e.name)
  for z in program.zones:
    _check_zone_attrs(program, z)
    if z.drop_events:
      rates.setdefault(z.drop_events, z.name)
  if len(rates) > 1:
    named = ", ".join(f"'{z}' {r}" for r, z in sorted(rates.items()))
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"zones ask for different drop_events rates ({named}); the rate "
        f"is the node's, one budget for every zone, so name one"
      ),
      span=next(d.drop_events_span or d.span
                for d in (*program.endpoints, *program.zones)
                if d.drop_events),
    ))


def _check_zone_attrs(program: ast.Program, z: ast.ZoneDecl) -> None:
  """A zone's `drop_events` and `stats` where a program can keep them.

  Both are things the zone's own `@xdp` program does, so a zone that is
  only a redirect destination has nothing to do either with; and a drop
  event names a rule, which a Tier 2 body does not have.
  """
  block = next((zp for zp in program.programs
                if not zp.hook.is_tc and zp.zone_name == z.name), None)
  for attr, on, span in (
      ("drop_events", bool(z.drop_events), z.drop_events_span),
      ("stats", z.stats, z.stats_span)):
    if on and block is None:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"zone '{z.name}' has {attr} and no @xdp block; it is the "
          f"zone's own program that records, and a zone that is only "
          f"redirected to runs none"
        ),
        span=span or z.span,
      ))
  if z.drop_events and block.function is not None:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"zone '{z.name}' has drop_events and a Tier 2 @xdp block; a "
        f"drop event names the rule that dropped the packet, and a "
        f"Tier 2 body has no rules"
      ),
      span=z.drop_events_span or z.span,
    ))


def _check_flow_records(program: ast.Program) -> None:
  """`flow_records` where a flow opens and its rule can be named, at one
  rate and one sample per bundle.

  A flow is recorded as it opens: the packet whose admission makes its
  conntrack entry. A zone none of whose blocks reads conntrack opens
  no flow, so it could record nothing; a Tier 2 body has no rule to
  name; a tunnel zone's admissions are its decapsulation's. The rate
  and the sample are the node's -- one window for every program, and a
  flow sampled on one node must be sampled on the next -- so two zones
  asking for two of either would each be told the other's.
  """
  rates: dict[tuple[int, int], str] = {}
  for e in program.endpoints:
    if e.flow_sample > 1 and not e.flow_records:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has flow_sample = {e.flow_sample} and "
          f"no flow_records; the sample is of the flows recorded"
        ),
        span=e.flow_sample_span or e.span,
      ))
    if not e.flow_records:
      continue
    span = e.flow_records_span or e.span
    if e.is_tunnel:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has {_tunnel_attr(e)} and "
          f"flow_records; a tunnel zone admits what its decapsulation "
          f"does, and the pods' zone records the flow"
        ),
        span=span,
      ))
    blocks = [zp for zp in program.programs if zp.zone_name == e.name]
    for zp in blocks:
      if zp.function is not None:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"endpoints '{e.name}' has flow_records and a Tier 2 "
            f"{zp.hook.kind} block; a flow record names the rule that "
            f"admitted the flow, and a Tier 2 body has no rules"
          ),
          span=span,
        ))
    if not any(_uses_conntrack(r.condition) for zp in blocks
               for r in zp.rules):
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has flow_records and none of its "
          f"blocks reads conntrack(pkt).state; a flow is recorded as "
          f"it opens, when its admission makes its conntrack entry, "
          f"and only a block that tracks flows makes one"
        ),
        span=span,
      ))
    rates.setdefault((e.flow_records, e.flow_sample), e.name)
  if len(rates) > 1:
    named = ", ".join(f"'{z}' {r} 1/{n}"
                      for (r, n), z in sorted(rates.items()))
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"zones ask for different flow_records rates or samples "
        f"({named}); both are the node's, one budget and one sample for "
        f"every zone, so name one"
      ),
      span=next(e.flow_records_span or e.span for e in program.endpoints
                if e.flow_records),
    ))


def _imply_source_checks(program: ast.Program) -> None:
  """Give a source-checked endpoints zone with no @tc_ingress block one.

  The source check runs in the program on what a pod sends. A zone
  whose policy writes no such block would otherwise have nothing on
  that hook and its pods could send from any address -- which every
  check that reads a pod by its address (another pod's hook, another
  node, an ipBlock) would believe. The block given is empty: it checks
  and allows, which is what no block did, minus the forgery. Idempotent,
  because a program may be analyzed twice.
  """
  have = {zp.zone_name for zp in program.programs
          if zp.hook.kind == ast.HOOK_TC_INGRESS}
  for e in program.endpoints:
    if e.source_check and e.name not in have:
      program.programs.append(ast.ZoneProgram(
        hook=ast.Hook(interface=e.name, span=e.span,
                      kind=ast.HOOK_TC_INGRESS),
        implied=True,
      ))


def _bind_services(program: ast.Program) -> None:
  """Bind each endpoints zone's `services = <table>` (Services) and
  `services6 = <table>` (the same over IPv6).

  The frontend table must be `kind = service` (`service6`) and the
  backend table its declaration names `kind = backend` (`backend6`);
  the zone's TableRefs are pointed at both so table resolution stamps
  them like any other reference. A zone with Services translates in
  its @tc_ingress program and translates replies back in its @tc_egress
  program, so it is given an empty block (it allows) on a hook its
  policy writes none for: without the second, a reply would reach the
  client from the backend's own address and the client's socket would
  refuse it. Idempotent, because a program may be analyzed twice.

  `services6` needs `services` in this version: the IPv6 translation
  reuses the IPv4 one's helpers and tally (one `fwl_svc_stats` for the
  node), and every cluster that has IPv6 Services also has IPv4 ones.
  """
  decls = {t.name: t for t in program.tables}
  aliases = {a.name: a.target for a in program.table_aliases}
  have = {(zp.zone_name, zp.hook.kind) for zp in program.programs}
  for e in program.endpoints:
    if e.services6 is not None and e.services is None:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has services6 = {e.services6.name} and "
          f"no services; IPv6 Services are translated beside IPv4 ones "
          f"in this version, so name both (services = <table> "
          f"services6 = <table>)"
        ),
        span=e.services6.span,
      ))
    for attr, ref, back_ref, origin_ref, aff_ref in (
        ("services", e.services, e.backends, e.origins, e.affinity),
        ("services6", e.services6, e.backends6, e.origins6,
         e.affinity6)):
      if ref is None:
        continue
      want = "service" if attr == "services" else "service6"
      target = aliases.get(ref.name, ref.name)
      decl = decls.get(target)
      if decl is None:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"endpoints '{e.name}' names {attr} = {ref.name}, which is "
            f"not a declared table"
          ),
          span=ref.span,
        ))
      if decl.kind != want:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"endpoints '{e.name}' names {attr} = {ref.name}, a table "
            f"of kind = {decl.kind}; {attr} are read from a frontend "
            f"table, kind = {want}"
          ),
          span=ref.span,
        ))
      back_kind = ast.TABLE_FRONTEND_KINDS[want]
      back = decls.get(aliases.get(decl.backends, decl.backends))
      if back is None or back.kind != back_kind:
        what = ("is not a declared table" if back is None
                else f"is kind = {back.kind}")
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"table '{decl.name}' names backends = {decl.backends}, "
            f"which {what}; a frontend table's service numbers index a "
            f"table of kind = {back_kind}"
          ),
          span=decl.span,
        ))
      back_ref.name = back.name
      if decl.origins is not None and origin_ref is not None:
        origin_kind = ast.TABLE_ORIGIN_KINDS[want]
        origin = decls.get(aliases.get(decl.origins, decl.origins))
        if origin is None or origin.kind != origin_kind:
          what = ("is not a declared table" if origin is None
                  else f"is kind = {origin.kind}")
          raise FwlException(FwlError(
            category="semantic",
            message=(
              f"table '{decl.name}' names origins = {decl.origins}, "
              f"which {what}; a frontend's sources are classified by a "
              f"table of kind = {origin_kind}"
            ),
            span=decl.span,
          ))
        origin_ref.name = origin.name
      if decl.affinity is not None and aff_ref is not None:
        aff_kind = ast.TABLE_AFFINITY_KINDS[want]
        aff = decls.get(aliases.get(decl.affinity, decl.affinity))
        if aff is None or aff.kind != aff_kind:
          what = ("is not a declared table" if aff is None
                  else f"is kind = {aff.kind}")
          raise FwlException(FwlError(
            category="semantic",
            message=(
              f"table '{decl.name}' names affinity = {decl.affinity}, "
              f"which {what}; a frontend's affinity timeouts are read "
              f"from a table of kind = {aff_kind}"
            ),
            span=decl.span,
          ))
        aff_ref.name = aff.name
    if e.services is not None:
      _imply_both_hooks(program, e, have)
  _bind_sockets(program)
  _bind_masquerade(program, decls, aliases, have)
  _bind_tunnel(program, decls, aliases, have)
  _bind_handoff(program, have)
  _bind_l3(program, have)
  _imply_l7_hooks(program, have)


def _imply_l7_hooks(program: ast.Program, have: set) -> None:
  """An endpoints zone whose @tc_ingress block holds flows for f-l7 is
  given both hooks: the server-facing half of the park runs in its
  @tc_egress program, the last hook every reply to one of its
  endpoints passes (FWL_V04_SPEC.md § Layer 7, "Endpoints zones").
  One whose @tc_egress block holds the box's own flows is given both
  as well: the server-facing half runs in its @tc_ingress program,
  where the servers' replies to the box arrive."""
  for e in program.endpoints:
    if any(zp.zone_name == e.name and zp.hook.is_tc
           and any(l7_rules.is_l7_rule(r) for r in zp.rules)
           for zp in program.programs):
      _imply_both_hooks(program, e, have)


def _bind_sockets(program: ast.Program) -> None:
  """Check each endpoints zone's `sockets = host` (socket-level LB).

  The socket programs translate the zone's own frontends, so the zone
  must name `services`. A bundle has one socket object and `fd` puts it
  on one cgroup, so at most one zone may ask for it: two would be two
  translations of one connect, and the second would read a backend as
  if it were a frontend. A tunnel zone translates nothing (see
  `_bind_tunnel`), so it has no frontends to offer either.
  """
  first = None
  for e in program.endpoints:
    if e.sockets is None:
      continue
    if e.services is None:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has sockets = {e.sockets} and no "
          f"services; the node's sockets are translated with the "
          f"zone's own frontends, so name them (services = <table>)"
        ),
        span=e.sockets_span or e.span,
      ))
    if first is not None:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{first.name}' and '{e.name}' both have sockets = "
          f"host; a node's sockets are translated once, by one set of "
          f"cgroup programs, so name one zone"
        ),
        span=e.sockets_span or e.span,
      ))
    first = e


def socket_zone(program: ast.Program) -> "ast.EndpointsDecl | None":
  """The endpoints zone whose frontends the node's sockets are
  translated with (`sockets = host`), or None."""
  for e in getattr(program, "endpoints", ()):
    if e.sockets is not None and e.services is not None:
      return e
  return None


def _tunnel_attr(e: ast.EndpointsDecl) -> str:
  """`tunnel = <t>`, `tunnel6 = <t>` or both, as the zone spells them."""
  pairs = (("tunnel", e.tunnel), ("tunnel6", e.tunnel6))
  return " and ".join(
    f"{attr} = {ref.name}" for attr, ref in pairs if ref is not None)


# Each node map attribute: the key kinds its table may have, and how
# the message names them.
_TUNNEL_MAPS = (
  ("tunnel", frozenset({"cidr4", "ipv4"}), "cidr4 (or ipv4)", "podCIDR"),
  ("tunnel6", frozenset({"cidr6", "ipv6"}), "cidr6 (or ipv6)",
   "IPv6 podCIDR"),
)


def _bind_tunnel(program: ast.Program, decls: dict, aliases: dict,
                 have: set) -> None:
  """Check each endpoints zone's `tunnel = <table>` and `tunnel6 =
  <table>` (§ Encapsulation).

  `tunnel` names the node map: a `cidr4` or `ipv4` table with `value =
  ipv4`, fed (the agent writes it from Node objects), mapping every
  node's podCIDR and address to that node's tunnel endpoint. `tunnel6`
  names the IPv6 one: a `cidr6` or `ipv6` table with `value = ipv4`,
  every node's IPv6 podCIDR and IPv6 address mapped to the same
  (IPv4) tunnel endpoint. A zone names either or both. A tunnel
  zone is a device's and nothing else's: it translates no Service and
  masquerades nothing, because what it sends is already judged and
  what it receives is somebody else's pods. It is given both hooks --
  encapsulation in one, decapsulation in the other -- because a
  collect_md device drops a packet with no key, and a decapsulated
  packet with no stamp is judged as world.
  """
  for e in program.endpoints:
    if not e.is_tunnel:
      continue
    for what, on in (("services", e.services is not None),
                     ("services6", e.services6 is not None),
                     ("masquerade", e.masquerade is not None),
                     ("masquerade6", e.masquerade6 is not None),
                     ("snat_remote", e.snat_remote)):
      if on:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"endpoints '{e.name}' has {_tunnel_attr(e)} and "
            f"{what}; a tunnel zone's endpoint is the tunnel device, "
            f"and what crosses it is translated (or not) at the pods' "
            f"and the uplink's zones"
          ),
          span=e.span,
        ))
    for attr, kinds, kinds_text, cidr_text in _TUNNEL_MAPS:
      ref = getattr(e, attr)
      if ref is None:
        continue
      target = aliases.get(ref.name, ref.name)
      decl = decls.get(target)
      if decl is None:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"endpoints '{e.name}' names {attr} = {ref.name}, which "
            f"is not a declared table"
          ),
          span=ref.span,
        ))
      if (decl.kind not in kinds or decl.value != "ipv4"
          or decl.ttl_s is not None):
        valued = (", value = " + decl.value if decl.value
                  else " with no value")
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"endpoints '{e.name}' names {attr} = {ref.name}, a table "
            f"of kind = {decl.kind}{valued}; the {attr} node map is "
            f"kind = {kinds_text} with value = ipv4: each node's "
            f"{cidr_text} and address, mapped to the node's tunnel "
            f"endpoint"
          ),
          span=ref.span,
        ))
    _imply_both_hooks(program, e, have)


def tunnel_zone(program, zp: ast.ZoneProgram) -> ast.EndpointsDecl | None:
  """The endpoints declaration of a tc block whose zone is a tunnel's,
  or None. Public so the emitter, the manifest and the oracles ask one
  question."""
  if not zp.hook.is_tc:
    return None
  for e in getattr(program, "endpoints", ()):
    if e.name == zp.zone_name and e.is_tunnel:
      return e
  return None


def _handoff_error(e: ast.EndpointsDecl, message: str,
                   span=None) -> FwlException:
  """A semantic error about endpoints zone `e`'s `handoff`."""
  return FwlException(FwlError(
    category="semantic",
    message=f"endpoints '{e.name}' has handoff = {e.handoff}: {message}",
    span=span or e.handoff_span or e.span,
  ))


def _bind_handoff(program: ast.Program, have: set | None = None) -> None:
  """Check each endpoints zone's `handoff = <endpoints zone>` (§ Handoff).

  A handoff zone's endpoint is an L3 device -- WireGuard -- whose
  packets have no Ethernet header. Its handoff is fixed, and the zone
  does nothing else: no Services, no masquerade, no tunnel, no
  sockets, no drop events. A policy that writes no block for it gets
  the fixed program alone, an implied @tc_ingress. One that writes a
  block for it (§ L3 devices) gets the handoff first at its
  @tc_ingress, then the rules, and both hooks. The zone it names must
  be another endpoints zone that translates addresses (`masquerade`,
  `masquerade6` or `snat_remote`) and is not itself a handoff zone:
  the packets handed to it are the replies its reverse translation
  holds a mapping for. Idempotent, because a program may be analyzed
  twice.
  """
  by_name = {e.name: e for e in program.endpoints}
  for e in program.endpoints:
    if not e.is_handoff:
      continue
    # A zone with blocks of its own (§ L3 devices) runs rules, not the
    # fixed program alone: each attribute is refused for the reason an
    # L3 device's zone refuses it.
    own = e.l3_rules or any(zp.zone_name == e.name and not zp.implied
                            for zp in program.programs)
    for what, on in (("services", e.services is not None),
                     ("services6", e.services6 is not None),
                     ("masquerade", e.masquerade is not None),
                     ("masquerade6", e.masquerade6 is not None),
                     ("snat_remote", e.snat_remote),
                     ("tunnel", e.tunnel is not None),
                     ("tunnel6", e.tunnel6 is not None),
                     ("sockets", e.sockets is not None),
                     ("drop_events", bool(e.drop_events)),
                     ("stats", e.stats),
                     ("flow_records", bool(e.flow_records))):
      if not on:
        continue
      if own:
        raise _handoff_error(
          e, f"and {what}; a handoff zone's endpoint is an L3 device, "
          f"and with blocks of its own it is refused as on any L3 "
          f"device's zone: {_L3_WHY[what]}", e.span)
      raise _handoff_error(
        e, f"and {what}; a handoff zone's endpoint is an L3 device and, "
        f"with no block of its own, its program is fixed, so it does "
        f"nothing else", e.span)
    target = by_name.get(e.handoff)
    if target is None:
      raise _handoff_error(e, "which is not a declared endpoints zone")
    if target.name == e.name:
      raise _handoff_error(e, "a zone cannot hand packets to itself")
    if target.is_handoff:
      raise _handoff_error(
        e, "which is a handoff zone itself; replies are handed to the "
        "zone that translates them")
    if not target.translates_addresses:
      raise _handoff_error(
        e, "which translates no addresses (no masquerade, masquerade6 "
        "or snat_remote); only replies its reverse translation holds a "
        "mapping for are handed to it, and it holds none")
    written = [zp for zp in program.programs
               if zp.zone_name == e.name and not zp.implied]
    if written or e.l3_rules:
      # Its blocks are the policy's (§ L3 devices): the handoff runs
      # first at its @tc_ingress, whichever block was written.
      object.__setattr__(e, "l3_rules", True)
      if have is not None:
        _imply_both_hooks(program, e, have)
      continue
    if not any(zp.zone_name == e.name for zp in program.programs):
      program.programs.append(ast.ZoneProgram(
        hook=ast.Hook(interface=e.name, span=e.span,
                      kind=ast.HOOK_TC_INGRESS),
        implied=True,
      ))


# What an L3 device's zone does not do: each attribute, and why.
_L3_REFUSED = (
  ("services", "Services are translated at the pods' and the uplink's "
   "zones"),
  ("services6", "Services are translated at the pods' and the uplink's "
   "zones"),
  ("masquerade", "the uplink masquerades"),
  ("masquerade6", "the uplink masquerades"),
  ("snat_remote", "the uplink sends Service flows on"),
  ("dsr", "the uplink sends Service flows on"),
  ("accelerate", "XDP runs on an Ethernet device"),
  ("tunnel", "a tunnel's device carries Ethernet frames"),
  ("tunnel6", "a tunnel's device carries Ethernet frames"),
  ("sockets", "the node's sockets are translated with the pods' zone"),
  ("drop_events", "its drops are recorded at the pods' zone"),
  ("stats", "its verdicts are not counted yet"),
  ("flow_records", "its flows are recorded at the pods' zone"),
)
# The same, by attribute: a handoff zone with blocks of its own says it.
_L3_WHY = dict(_L3_REFUSED)


def _l3_error(e: ast.EndpointsDecl, message: str, span=None):
  """A semantic error about L3 zone `e`."""
  return FwlException(FwlError(
    category="semantic",
    message=f"endpoints '{e.name}' is an L3 device's: {message}",
    span=span or e.l3_span or e.span,
  ))


def _bind_l3(program: ast.Program, have: set) -> None:
  """Check each endpoints zone whose endpoint is an L3 device (`l3 =
  on`, or a handoff zone with blocks of its own; FWL_V04_SPEC.md § L3
  devices).

  Its packets have no Ethernet header: the emitter reads the IP header
  at the start of the packet, by its `skb->protocol`, and nothing of
  this language that reads or writes a link-layer header has a place
  there. So such a zone holds blocks of rules (no `def` body) that
  allow, drop and count, read the IP and transport headers, conntrack,
  tables, the socket's cgroup and the box's own addresses, and hold
  the box's own connections for f-l7 at its @tc_egress; it refuses a
  VLAN field, `reject` (an answer is built as a frame), `redirect`
  (a delivery is a frame into a veth), NAT rewrites, `proxy to`, L7
  rules at its @tc_ingress (nothing forwarded is held there), and the
  zone attributes of `_L3_REFUSED`. A zone with blocks is given both
  hooks, as a tunnel's is: the @tc_ingress of one whose @tc_egress
  holds the box's own flows runs the server-facing check, and a
  connection its @tc_egress rules read the state of is tracked as it
  arrives where the policy says so.
  """
  for e in program.endpoints:
    if not e.is_l3:
      continue
    if e.is_handoff and not e.l3_rules:
      continue
    for attr, why in _L3_REFUSED:
      value = getattr(e, attr)
      if value is not None and value is not False and value != 0:
        raise _l3_error(e, f"it has {attr}, and {why}", e.span)
    written = any(zp.zone_name == e.name for zp in program.programs)
    if not e.is_handoff:
      # One whose policy writes no block has no program: its device is
      # attached and runs nothing of f's.
      if not (written or e.l3_rules):
        continue
      object.__setattr__(e, "l3_rules", True)
    for zp in program.programs:
      if zp.zone_name != e.name or not zp.hook.is_tc:
        continue
      where = f"@{zp.hook.kind}({e.name})"
      if zp.function is not None:
        raise _l3_error(e, f"{where} is a `def` body; an L3 device's "
                        f"block is rules", zp.hook.span)
      for rule in zp.rules:
        _check_l3_rule(e, zp, rule, where)
    _imply_both_hooks(program, e, have)


def _check_l3_rule(e: ast.EndpointsDecl, zp: ast.ZoneProgram, rule,
                   where: str) -> None:
  """Refuse what rule `rule` of L3 zone `e`'s block cannot do there."""
  if rule.action in (ast.Action.REJECT, ast.Action.REDIRECT,
                     ast.Action.PROXY) or rule.action in ast.NAT_ACTIONS:
    raise _l3_error(
      e, f"{where} line {rule.span.line if rule.span else '?'}: "
      f"`{rule.action.value}` builds or sends a frame, and the device "
      f"carries none", rule.span)
  fields = _all_fields(rule.condition)
  vlan = sorted(fields & ast.VLAN_FIELDS)
  if vlan:
    raise _l3_error(
      e, f"{where} reads {vlan[0]}, and its packets have no link-layer "
      f"header", rule.span)
  if (zp.hook.kind == ast.HOOK_TC_INGRESS
      and l7_rules.is_l7_rule(rule)):
    raise _l3_error(
      e, f"{where} has a rule by name; f-l7 holds the box's own "
      f"connections at an L3 device's @tc_egress, and nothing that "
      f"arrives by it", rule.span)


def l3_zone(program, zp: ast.ZoneProgram) -> ast.EndpointsDecl | None:
  """The endpoints declaration of a tc block whose zone's endpoint is
  an L3 device and whose blocks are rules (`_bind_l3`), or None. A
  handoff zone with no block of its own is not one: its program is the
  fixed handoff alone (`handoff_zone`)."""
  if not zp.hook.is_tc:
    return None
  for e in getattr(program, "endpoints", ()):
    if e.name == zp.zone_name and e.is_l3 and e.l3_rules:
      return e
  return None


def handoff_zone(program, zp: ast.ZoneProgram) -> ast.EndpointsDecl | None:
  """The endpoints declaration of a tc block whose zone is a handoff
  zone with its fixed program alone, or None. A handoff zone with
  blocks of its own is an L3 zone (`l3_zone`), whose @tc_ingress hands
  off first. Public so the emitter, the manifest and the oracles ask
  one question."""
  if not zp.hook.is_tc:
    return None
  for e in getattr(program, "endpoints", ()):
    if e.name == zp.zone_name and e.is_handoff and not e.l3_rules:
      return e
  return None


def handoff_target(program, e: ast.EndpointsDecl) -> ast.EndpointsDecl:
  """The endpoints zone handoff zone `e` hands packets to."""
  return next(t for t in program.endpoints if t.name == e.handoff)


def _imply_both_hooks(program: ast.Program, e: ast.EndpointsDecl,
                      have: set) -> None:
  """Give endpoints zone `e` an empty block on each hook it lacks."""
  for hook in (ast.HOOK_TC_INGRESS, ast.HOOK_TC_EGRESS):
    if (e.name, hook) not in have:
      program.programs.append(ast.ZoneProgram(
        hook=ast.Hook(interface=e.name, span=e.span, kind=hook),
        implied=True,
      ))
      have.add((e.name, hook))


def _bind_masquerade(program: ast.Program, decls: dict, aliases: dict,
                     have: set) -> None:
  """Check each endpoints zone's `masquerade` and `snat_remote`.

  `masquerade = <table>` names the addresses inside the cluster, which
  are never masqueraded: a `cidr4` set (no value), because it is asked
  one question, whether an address is covered. `snat_remote = on`
  translates the source of a Service flow, so it needs the zone's
  `services`. Either gives the zone both hooks: the translation is in
  one and its reverse in the other, and a reply that meets no reverse
  reaches the pod addressed to the node.
  """
  for e in program.endpoints:
    if e.snat_remote and e.services is None:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has snat_remote = on and no services: "
          f"it translates the source of a Service flow sent on to "
          f"another node, so the zone must translate Services "
          f"(`services = <table>`)"
        ),
        span=e.span,
      ))
    for attr, ref, kind in (("masquerade", e.masquerade, "cidr4"),
                            ("masquerade6", e.masquerade6, "cidr6")):
      if ref is not None:
        _check_cluster_set(e, attr, ref, kind, decls, aliases)
    if e.dsr is not None:
      _check_dsr(e, decls, aliases)
    if e.accelerate and not e.snat_remote:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"endpoints '{e.name}' has accelerate = xdp and no "
          f"snat_remote = on: XDP NodePort acceleration sends a Service "
          f"flow on to another node's backend, and its replies back, "
          f"before the stack sees them -- the work only a zone that "
          f"sends such flows on (`snat_remote = on`) does"
        ),
        span=e.accelerate_span,
      ))
    if e.translates_addresses:
      _imply_both_hooks(program, e, have)


def _check_dsr(e: ast.EndpointsDecl, decls: dict, aliases: dict) -> None:
  """`dsr = <table>` is about the flows `snat_remote` sends on, so it
  needs it; and it names a `cidr4` set with no value that no rule
  writes: the backends' addresses (the nodes that read the option)
  reached directly rather than from the zone's address."""
  if not e.snat_remote:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"endpoints '{e.name}' has dsr = {e.dsr.name} and no "
        f"snat_remote = on: direct server return is how a Service flow "
        f"sent on to another node's backend is answered, which only a "
        f"zone that sends such flows on (`snat_remote = on`) has"
      ),
      span=e.dsr.span,
    ))
  target = aliases.get(e.dsr.name, e.dsr.name)
  decl = decls.get(target)
  if decl is None:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"endpoints '{e.name}' names dsr = {e.dsr.name}, which is not "
        f"a declared table"
      ),
      span=e.dsr.span,
    ))
  if decl.kind != "cidr4" or decl.value or decl.ttl_s is not None:
    what = (f"kind = {decl.kind}" if decl.kind != "cidr4"
            else "a table with values" if decl.value
            else "a table rules write")
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"endpoints '{e.name}' names dsr = {e.dsr.name}, {what}; the "
        f"backends answered directly are a cidr4 set (kind = cidr4, "
        f"no value): IPv6 flows keep snat_remote"
      ),
      span=e.dsr.span,
    ))


def _check_cluster_set(e: ast.EndpointsDecl, attr: str, ref: ast.TableRef,
                       kind: str, decls: dict, aliases: dict) -> None:
  """`masquerade` / `masquerade6` names a set of `kind` (cidr4 / cidr6)
  with no value that no rule writes: the addresses inside the cluster,
  which are never masqueraded."""
  target = aliases.get(ref.name, ref.name)
  decl = decls.get(target)
  if decl is None:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"endpoints '{e.name}' names {attr} = {ref.name}, which is not "
        f"a declared table"
      ),
      span=ref.span,
    ))
  if decl.kind != kind or decl.value or decl.ttl_s is not None:
    what = (f"kind = {decl.kind}" if decl.kind != kind
            else "a table with values" if decl.value
            else "a table rules write")
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"endpoints '{e.name}' names {attr} = {ref.name}, {what}; the "
        f"addresses inside the cluster, which are never masqueraded, "
        f"are a {kind} set (kind = {kind}, no value)"
      ),
      span=ref.span,
    ))


def nat_zone(program, zp: ast.ZoneProgram) -> ast.EndpointsDecl | None:
  """The endpoints declaration of a tc block whose zone translates
  addresses (`masquerade`, `snat_remote`), or None. Public so the
  emitter, the manifest and the oracles ask one question."""
  if not zp.hook.is_tc:
    return None
  for e in getattr(program, "endpoints", ()):
    if e.name == zp.zone_name and e.translates_addresses:
      return e
  return None


def service_zone(program, zp: ast.ZoneProgram) -> ast.EndpointsDecl | None:
  """The endpoints declaration of a tc block whose zone has Services.

  None for an XDP block, for a zone without `services`, and for a bare
  ZoneProgram, which carries no declarations. Public so the emitter,
  the manifest and the interpreter ask one question.
  """
  if not zp.hook.is_tc:
    return None
  for e in getattr(program, "endpoints", ()):
    if e.name == zp.zone_name and e.services is not None:
      return e
  return None


def _record_endpoint_hooks(program: ast.Program) -> None:
  """Stamp each endpoints declaration with the hooks it has blocks for.

  IV-A3: how a frame is delivered to an endpoint depends on whether the
  destination zone polices what is delivered to it (a `@tc_egress`
  block), and a delivering object is emitted on its own, without the
  rest of the unit. The declaration is what travels with it.
  """
  hooks: dict[str, list[str]] = {}
  for zp in program.programs:
    if zp.hook.is_tc:
      hooks.setdefault(zp.zone_name, []).append(zp.hook.kind)
  # The declarations are written in place, as the pass writes a
  # GeoIp's call_index: the parsed program is the one the caller holds.
  for e in program.endpoints:
    object.__setattr__(e, "hooks", tuple(sorted(hooks.get(e.name, ()))))


def endpoint_deliveries(zp: ast.ZoneProgram) -> list[str]:
  """The endpoints zones a tc block delivers to, in first-seen order.

  `redirect to <endpoints zone>` (IV-A3). The analyzer admits no other
  redirect in a tc block, and a helper cannot deliver -- helpers are
  checked against the listed zones alone -- so the block's own rules
  and body are the whole answer. Empty for an XDP block. Public so the
  emitter, the manifest and the oracles ask one walk.
  """
  if not zp.hook.is_tc:
    return []
  seen: set[str] = set()
  out: list[str] = []
  for action, _span, target in _block_actions(zp, ()):
    if action == ast.Action.REDIRECT and target and target not in seen:
      seen.add(target)
      out.append(target)
  return out


def endpoint_reads(zp: ast.ZoneProgram):
  """Every `pkt.endpoint` comparison in a block (IV-A4).

  What decides whether a tc object carries the endpoint map. Public so
  the emitter and the manifest ask one walk rather than writing a
  second.
  """
  return _endpoint_reads_in_rules(zp)


def _endpoint_reads_in_rules(zp: ast.ZoneProgram):
  """Every `pkt.endpoint` read in a block's rules or Tier 2 body."""
  for rule in zp.rules:
    yield from _endpoint_reads(rule.condition)
  if zp.function is not None:
    yield from _endpoint_reads_in_stmts(zp.function.body)


def _analyze_program(
  program, helper_names: frozenset[str] = frozenset()
) -> object:
  """Per-@xdp-block analysis (Tier 1/Tier 2 dispatch).

  `program` is a ZoneProgram (or, in the single-block degenerate case,
  a Program delegating to it). Tier 1 vs Tier 2 mutual exclusion is
  enforced here: a block with both `rules`/`default` and `function`
  set raises the spec's "Tier 1 rule sequence or a single Tier 2
  function, not a mix" error.
  """
  # Mutual exclusion: per FWL_V02_SPEC.md § Tier 2 / Edge cases.
  has_tier1 = bool(program.rules) or program.default is not None
  has_tier2 = program.function is not None
  # v0.4 § 6.6: `chain` separates Tier 1 rules; a Tier 2 body is split
  # (if at all) at the parse/policy seam, not by a manual marker.
  if has_tier2 and getattr(program, "chain_boundaries", ()):
    raise FwlException(FwlError(
      category="semantic",
      message="'chain' is a Tier 1 stage boundary; not valid in a def body",
      span=program.function.span if program.function else None,
    ))
  if has_tier1 and has_tier2:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        "v0.2 program is either a Tier 1 rule sequence or a single "
        "Tier 2 function, not a mix"
      ),
      span=program.function.span if program.function else None,
    ))

  # A Tier 1 rule sequence cannot host a CallStmt (calls are Tier 2
  # statements), so a file with helpers but a rule-based @xdp body still
  # works — the helpers just go uncalled from that zone.
  if has_tier2:
    return _analyze_tier2(program, helper_names)
  return _analyze_tier1(program)


def _analyze_tier1(program) -> object:
  """Tier 1 analyzer pass — runs on rules + optional default."""
  # Source-order pass to assign geoip call indices. Walking before
  # the type-check pass guarantees the indices match the bundle
  # manifest's source-order convention regardless of which rule's
  # type-check happens to run first.
  _assign_geoip_call_indices(program)

  counter_names: set[str] = set()
  for rule in program.rules:
    if rule.condition is not None:
      _reject_locals_tier1(rule.condition)
      # `proxy to` hands on a TCP connection: its ports need no guard
      # of their own (l7_rules adds `pkt.proto == tcp` to its hold).
      _check(rule.condition,
             possible=(frozenset({ast.Proto.TCP})
                       if rule.action == ast.Action.PROXY else None))
    if rule.modifier is not None:
      _check_modifier(rule.modifier)
    if rule.action == ast.Action.COUNT and rule.counter_name is not None:
      counter_names.add(rule.counter_name)
    if rule.log_sample is not None and rule.log_sample < 1:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"log(sample=N) requires N >= 1 "
          f"(got {rule.log_sample})"
        ),
        span=rule.span,
      ))
    _check_nat_port(rule.action, rule.nat_port, rule.span)

  if len(counter_names) > _MAX_COUNTERS:
    # Find the rule that pushed us over so we can point at a span.
    span = next(
      (r.span for r in program.rules
       if r.action == ast.Action.COUNT),
      None,
    )
    raise FwlException(
      FwlError(
        category="semantic",
        message=(
          f"program declares {len(counter_names)} counters; "
          f"v0.1 limit is {_MAX_COUNTERS}"
        ),
        span=span,
      )
    )
  return program


def _analyze_tier2(
  program: ast.Program, helper_names: frozenset[str] = frozenset()
) -> ast.Program:
  """Tier 2 analyzer pass — type infer locals + dominator + reachability.

  Implementation detail per FWL_V02_SPEC.md § Tier 2:
  - Locals are typed by source-order first assignment.
  - Reads of unknown locals are read-before-assignment errors.
  - Statement-position pkt.<field> reads must be dominated by an
    appropriate guard.
  - Reachability check: statements after fully-terminating control
    flow are unreachable.
  - Stack budget warn at 256 / error at 450 bytes.
  """
  func = program.function
  assert func is not None
  _assign_geoip_call_indices_tier2(program)
  _assign_rate_limit_call_indices_tier2(program)
  ctx = _Tier2Ctx(helper_names=helper_names)
  _check_stmts(func.body, ctx, established_guards=frozenset())
  _check_stack_budget(func, ctx)
  if len(ctx.counter_names) > _MAX_COUNTERS:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"program declares {len(ctx.counter_names)} counters; "
        f"v0.1 limit is {_MAX_COUNTERS}"
      ),
      span=func.span,
    ))
  return program


class _Tier2Ctx:
  """Mutable state threaded through the Tier 2 walk."""
  def __init__(self, helper_names: frozenset[str] = frozenset()):
    self.locals: dict[str, ast.LocalType] = {}
    self.counter_names: set[str] = set()
    self.next_rate_limit_index = 0
    # v0.4 § 6.5: names of top-level helper defs a CallStmt may target.
    self.helper_names = helper_names


def _check_stmts(
  stmts: list[ast.Stmt],
  ctx: _Tier2Ctx,
  established_guards: frozenset[str],
) -> tuple[bool, frozenset[str]]:
  """Walk a statement block.

  Returns (terminates, guards_at_end). `terminates` is True if every
  control-flow path from the block start hits a terminal action.
  `guards_at_end` is the set of guards still active when statements
  fall through to the parent block.
  """
  guards = established_guards
  terminated = False
  for i, stmt in enumerate(stmts):
    if terminated:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"unreachable statement after terminal action "
          f"'{_last_terminal_name(stmts[:i])}'"
        ),
        span=getattr(stmt, "span", None),
      ))
    if isinstance(stmt, ast.ActionStmt):
      if stmt.action == ast.Action.COUNT and stmt.counter_name is not None:
        ctx.counter_names.add(stmt.counter_name)
      _check_nat_port(stmt.action, stmt.nat_port, stmt.span)
      if stmt.action in ast.TERMINAL_ACTIONS:
        terminated = True
    elif isinstance(stmt, ast.AssignStmt):
      _check_assign(stmt, ctx, guards)
    elif isinstance(stmt, ast.CallStmt):
      # v0.4 § 6.5: the target must be a declared helper. A call is
      # non-terminal for reachability (the helper *may* terminate, but
      # we cannot prove it does on every path) and establishes no
      # guards in the caller.
      if stmt.name not in ctx.helper_names:
        raise FwlException(FwlError(
          category="semantic",
          message=f"call to undefined helper '{stmt.name}'",
          span=stmt.span,
        ))
    elif isinstance(stmt, ast.IfStmt):
      branch_terms = []
      branch_cond_guards = _established_by(stmt.cond)
      _check_condition(stmt.cond, ctx, guards)
      then_terms, _ = _check_stmts(
        stmt.body, ctx, guards | branch_cond_guards
      )
      branch_terms.append(then_terms)
      for elif_cond, elif_body in stmt.elif_branches:
        elif_guards = _established_by(elif_cond)
        _check_condition(elif_cond, ctx, guards)
        elif_terms, _ = _check_stmts(
          elif_body, ctx, guards | elif_guards
        )
        branch_terms.append(elif_terms)
      if stmt.else_body is not None:
        else_terms, _ = _check_stmts(stmt.else_body, ctx, guards)
        branch_terms.append(else_terms)
      else:
        branch_terms.append(False)
      if all(branch_terms):
        terminated = True
    else:
      raise AssertionError(f"unexpected stmt {type(stmt).__name__}")
  return terminated, guards


def _check_nat_port(action: ast.Action, nat_port: int | None,
                    span) -> None:
  """Reject a `dnat to <ip>:<port>` whose port is out of range.

  The dotted-quad IP is range-checked at parse time; the port is the
  one NAT operand that can still be out of bounds here (Phase 5 NAT).
  """
  if action == ast.Action.DNAT and nat_port is not None:
    if not (1 <= nat_port <= 65535):
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"dnat target port out of range 1-65535 (got {nat_port})"
        ),
        span=span,
      ))


def _last_terminal_name(prev_stmts: list[ast.Stmt]) -> str:
  """Return 'allow'/'drop' label of the most recent terminal in scope."""
  for s in reversed(prev_stmts):
    if isinstance(s, ast.ActionStmt) and s.action in ast.TERMINAL_ACTIONS:
      return s.action.value
    if isinstance(s, ast.IfStmt):
      return "allow"
  return "allow"


def _check_assign(
  stmt: ast.AssignStmt, ctx: _Tier2Ctx, guards: frozenset[str]
) -> None:
  """Type-infer or type-check a Tier 2 assignment.

  First assignment binds the local's type; subsequent assignments
  must agree on type. Field reads on the RHS that are bare (not
  inside a comparison/in) are dominator-checked.
  """
  if stmt.name == "pkt":
    raise FwlException(FwlError(
      category="semantic",
      message="'pkt' is reserved; cannot be used as a local name",
      span=stmt.span,
    ))
  rhs_type = _infer_scalar_type(stmt.rhs, ctx, guards, bare_field_read=True)
  if stmt.name in ctx.locals:
    existing = ctx.locals[stmt.name]
    if existing != rhs_type:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"local '{stmt.name}' was bound as {existing.value}; "
          f"cannot reassign as {rhs_type.value}"
        ),
        span=stmt.span,
      ))
  else:
    ctx.locals[stmt.name] = rhs_type


def _infer_scalar_type(
  expr,
  ctx: _Tier2Ctx,
  guards: frozenset[str],
  *,
  bare_field_read: bool,
) -> ast.LocalType:
  """Infer the type of a scalar expression.

  `bare_field_read` controls whether a top-level FieldRef triggers
  the dominator check (true at assignment-RHS top level, false when
  the field is inside a comparison/in subtree).
  """
  if isinstance(expr, ast.IntLiteral):
    if expr.value > 0xFFFFFFFF:
      raise FwlException(FwlError(
        category="semantic",
        message=f"integer literal {expr.value} exceeds u32 range",
        span=expr.span,
      ))
    return ast.LocalType.U16 if expr.value <= 0xFFFF else ast.LocalType.U32
  if isinstance(expr, ast.IPv4Literal):
    return ast.LocalType.IPV4
  if isinstance(expr, ast.Ipv6Literal):
    return ast.LocalType.IPV6
  if isinstance(expr, ast.ProtoLiteral):
    return ast.LocalType.PROTO
  if isinstance(expr, ast.LocalRead):
    if expr.name not in ctx.locals:
      raise FwlException(FwlError(
        category="semantic",
        message=f"local '{expr.name}' read before assignment",
        span=expr.span,
      ))
    return ctx.locals[expr.name]
  if isinstance(expr, ast.FieldRef):
    if bare_field_read:
      _check_dominator(expr, guards)
    return _FIELD_LOCAL_TYPE[expr.name]
  if isinstance(expr, ast.BoolField):
    if bare_field_read:
      _check_dominator(expr.field, guards)
    return ast.LocalType.BOOL
  if isinstance(expr, (ast.Comparison, ast.PairIn)):
    _check_condition(expr, ctx, guards)
    return ast.LocalType.BOOL
  if isinstance(expr, (ast.AndOp, ast.OrOp, ast.NotOp)):
    _check_condition(expr, ctx, guards)
    return ast.LocalType.BOOL
  if isinstance(expr, ast.ConntrackStateCompare):
    _check_ct_state_compare(expr)
    return ast.LocalType.BOOL
  if isinstance(expr, ast.ZoneCompare):
    return ast.LocalType.BOOL
  if isinstance(expr, ast.RateLimitCall):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        "rate_limit(...) is only valid as the condition of an "
        "if-statement in Tier 2 or as the 'limited by' modifier "
        "of a Tier 1 rule"
      ),
      span=expr.span,
    ))
  if isinstance(
    expr,
    (ast.ListLiteral, ast.RangeLiteral, ast.CidrLiteral,
     ast.CidrListLiteral, ast.Ipv6CidrLiteral, ast.Ipv6CidrListLiteral,
     ast.GeoIp),
  ):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        "assignment RHS must be scalar (bool/integer/ipv4/ipv6/proto); "
        "list/range/CIDR literals are only valid on the right of 'in'"
      ),
      span=getattr(expr, "span", None),
    ))
  raise AssertionError(f"unexpected scalar expr {type(expr).__name__}")


_FIELD_LOCAL_TYPE = {
  ast.FIELD_PROTO: ast.LocalType.PROTO,
  ast.FIELD_SRC_IP: ast.LocalType.IPV4,
  ast.FIELD_DST_IP: ast.LocalType.IPV4,
  ast.FIELD_SRC_IP6: ast.LocalType.IPV6,
  ast.FIELD_DST_IP6: ast.LocalType.IPV6,
  ast.FIELD_SRC_PORT: ast.LocalType.U16,
  ast.FIELD_DST_PORT: ast.LocalType.U16,
  ast.FIELD_TCP_SYN: ast.LocalType.BOOL,
  ast.FIELD_TCP_ACK: ast.LocalType.BOOL,
  ast.FIELD_TCP_FIN: ast.LocalType.BOOL,
  ast.FIELD_TCP_RST: ast.LocalType.BOOL,
  ast.FIELD_TCP_PSH: ast.LocalType.BOOL,
  ast.FIELD_TCP_URG: ast.LocalType.BOOL,
  ast.FIELD_TCP_ECE: ast.LocalType.BOOL,
  ast.FIELD_TCP_CWR: ast.LocalType.BOOL,
  ast.FIELD_TO_BOX: ast.LocalType.BOOL,
  # ICMP type/code are u8 on the wire; v0.2 has no u8 LocalType, so
  # they hoist into a u16 local (the smallest unsigned scalar that
  # holds 0..255). Direct field comparisons still range-check 0..255.
  ast.FIELD_ICMP_TYPE: ast.LocalType.U16,
  ast.FIELD_ICMP_CODE: ast.LocalType.U16,
  ast.FIELD_ICMP6_TYPE: ast.LocalType.U16,
  ast.FIELD_ICMP6_CODE: ast.LocalType.U16,
  # VLAN fields are u16-typed for Tier 2 binding; the tighter VID/PCP
  # range checks are applied per-field at comparison time.
  # U16 rather than a byte type: the scalar universe has no u8,
  # and widening a one-octet field costs nothing while inventing
  # a seventh scalar for it would cost every pass that matches
  # on the set.
  ast.FIELD_TTL: ast.LocalType.U16,
  ast.FIELD_VLAN_ID: ast.LocalType.U16,
  ast.FIELD_VLAN_PRIORITY: ast.LocalType.U16,
}


def _check_condition(
  cond, ctx: _Tier2Ctx, guards: frozenset[str]
) -> None:
  """Walk a condition subtree, type-checking comparisons and locals."""
  if isinstance(cond, ast.Comparison):
    _check_tier2_comparison(cond, ctx, guards)
    return
  if isinstance(cond, ast.PairIn):
    _check_pair_in(cond)
    return
  if isinstance(cond, ast.BoolField):
    return
  if isinstance(cond, ast.ConntrackStateCompare):
    _check_ct_state_compare(cond)
    return
  if isinstance(cond, ast.ZoneCompare):
    # Validated in _check_zone_references; bool-valued constant.
    return
  if isinstance(cond, ast.LocalRead):
    if cond.name not in ctx.locals:
      raise FwlException(FwlError(
        category="semantic",
        message=f"local '{cond.name}' read before assignment",
        span=cond.span,
      ))
    if ctx.locals[cond.name] != ast.LocalType.BOOL:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{cond.name}' is type {ctx.locals[cond.name].value}; "
          f"only bool values are valid as a bare 'if' condition"
        ),
        span=cond.span,
      ))
    return
  if isinstance(cond, ast.NotOp):
    _check_condition(cond.inner, ctx, guards)
    return
  if isinstance(cond, (ast.AndOp, ast.OrOp)):
    for c in cond.operands:
      _check_condition(c, ctx, guards)
    return
  if isinstance(cond, ast.RateLimitCall):
    if cond.threshold <= 0:
      raise FwlException(FwlError(
        category="semantic",
        message="rate_limit threshold must be > 0",
        span=cond.span,
      ))
    if cond.threshold > _MAX_RL_THRESHOLD:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"rate_limit threshold {cond.threshold} exceeds "
          f"u32 max ({_MAX_RL_THRESHOLD}); the BPF counter is __u32"
        ),
        span=cond.span,
      ))
    needed = _RL_PER_FIELD_DOMINATOR[cond.per_field]
    if needed not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"rate_limit(per={cond.per_field}) call site does not "
          f"dominate the implicit read of pkt.{cond.per_field}"
        ),
        span=cond.span,
      ))
    if cond.call_index < 0:
      cond_call_index = ctx.next_rate_limit_index
      object.__setattr__(cond, "call_index", cond_call_index)
      ctx.next_rate_limit_index += 1
    return
  raise AssertionError(f"unexpected condition node {type(cond).__name__}")


def _check_tier2_comparison(
  cmp: ast.Comparison, ctx: _Tier2Ctx, guards: frozenset[str]
) -> None:
  """Type-check a Tier 2 comparison.

  Resolves both sides to a concrete type. Comparisons with a
  Tier 2 local on the LHS use the local's type; field reads inside
  a comparison are short-circuit-protected and don't trigger the
  dominator check.
  """
  if cmp.lookup is not None:
    _check_ident_comparison(cmp)
    return
  lhs_type, lhs_label = _resolve_lvalue_type(cmp.field, ctx)
  if cmp.op == "in":
    _check_in_operand(lhs_type, lhs_label, cmp.field, cmp.operand, ctx)
    if isinstance(cmp.operand, ast.GeoIp):
      family = "ipv4" if lhs_type == ast.LocalType.IPV4 else "ipv6"
      _bind_geoip(cmp.operand, family=family)
    return
  if cmp.op in ("==", "!="):
    rhs_type, rhs_label = _resolve_rvalue_type(cmp.operand, ctx)
    if lhs_type != rhs_type:
      raise FwlException(FwlError(
        category="semantic",
        message=f"cannot compare {lhs_label} with {rhs_label}",
        span=cmp.span,
      ))
    if (lhs_type == ast.LocalType.U16
        and isinstance(cmp.operand, ast.IntLiteral)):
      _check_u16_field_int(cmp.field, cmp.operand.value, cmp.operand.span)
    return
  if cmp.op in ("<", ">", "<=", ">="):
    rhs_type, rhs_label = _resolve_rvalue_type(cmp.operand, ctx)
    if lhs_type not in (ast.LocalType.U16, ast.LocalType.U32):
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"cannot compare {lhs_label} with {rhs_label} using {cmp.op}; "
          f"ordered comparisons require matching integer types (u16 or u32)"
        ),
        span=cmp.span,
      ))
    if lhs_type != rhs_type:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"cannot compare {lhs_label} with {rhs_label} using {cmp.op}; "
          f"ordered comparisons require matching integer types (u16 or u32)"
        ),
        span=cmp.span,
      ))
    if (lhs_type == ast.LocalType.U16
        and isinstance(cmp.operand, ast.IntLiteral)):
      _check_u16_field_int(cmp.field, cmp.operand.value, cmp.operand.span)
    return
  raise AssertionError(f"unexpected comparison op {cmp.op}")


def _resolve_lvalue_type(
  field, ctx: _Tier2Ctx
) -> tuple[ast.LocalType, str]:
  """Resolve a comparison's LHS to (LocalType, human label)."""
  if isinstance(field, ast.FieldRef):
    return _FIELD_LOCAL_TYPE[field.name], _FIELD_TYPE_LABEL[field.name]
  if isinstance(field, ast.LocalRead):
    if field.name not in ctx.locals:
      raise FwlException(FwlError(
        category="semantic",
        message=f"local '{field.name}' read before assignment",
        span=field.span,
      ))
    t = ctx.locals[field.name]
    return t, t.value
  raise AssertionError(f"unexpected lvalue {type(field).__name__}")


def _resolve_rvalue_type(
  operand, ctx: _Tier2Ctx
) -> tuple[ast.LocalType, str]:
  """Resolve a comparison's RHS scalar to (LocalType, human label)."""
  if isinstance(operand, ast.IntLiteral):
    if operand.value > 0xFFFFFFFF:
      raise FwlException(FwlError(
        category="semantic",
        message=f"integer literal {operand.value} exceeds u32 range",
        span=operand.span,
      ))
    t = ast.LocalType.U16 if operand.value <= 0xFFFF else ast.LocalType.U32
    return t, t.value
  if isinstance(operand, ast.IPv4Literal):
    return ast.LocalType.IPV4, "ipv4"
  if isinstance(operand, ast.Ipv6Literal):
    return ast.LocalType.IPV6, "ipv6"
  if isinstance(operand, ast.ProtoLiteral):
    return ast.LocalType.PROTO, f"proto keyword '{operand.proto.value}'"
  if isinstance(operand, ast.FieldRef):
    return _FIELD_LOCAL_TYPE[operand.name], _FIELD_TYPE_LABEL[operand.name]
  if isinstance(operand, ast.LocalRead):
    if operand.name not in ctx.locals:
      raise FwlException(FwlError(
        category="semantic",
        message=f"local '{operand.name}' read before assignment",
        span=operand.span,
      ))
    t = ctx.locals[operand.name]
    return t, t.value
  raise AssertionError(f"unexpected rvalue {type(operand).__name__}")


def _check_in_operand(
  lhs_type: ast.LocalType,
  lhs_label: str,
  lhs_node,
  operand,
  ctx: _Tier2Ctx,
) -> None:
  """Type-check the RHS of an `in` comparison given the LHS type."""
  if lhs_type == ast.LocalType.IPV4:
    if isinstance(operand, ast.GeoIp):
      return
    if isinstance(operand, ast.TableRef):
      _check_table_family(operand, "ipv4", lhs_label, None)
      return
    if isinstance(operand, (ast.CidrLiteral, ast.CidrListLiteral)):
      return
    if isinstance(operand, ast.ListLiteral):
      for item in operand.items:
        if not isinstance(item, ast.IPv4Literal):
          raise _type_error(lhs_label, "in", item, item.span)
      return
    raise _type_error(lhs_label, "in", operand, getattr(operand, "span", None))
  if lhs_type == ast.LocalType.IPV6:
    if isinstance(operand, ast.GeoIp):
      return
    if isinstance(operand, ast.TableRef):
      _check_table_family(operand, "ipv6", lhs_label, None)
      return
    if isinstance(operand, (ast.Ipv6CidrLiteral, ast.Ipv6CidrListLiteral)):
      return
    if isinstance(operand, ast.ListLiteral):
      for item in operand.items:
        if not isinstance(item, ast.Ipv6Literal):
          raise _type_error(lhs_label, "in", item, item.span)
      return
    raise _type_error(lhs_label, "in", operand, getattr(operand, "span", None))
  if lhs_type == ast.LocalType.U16:
    # VLAN fields carry the tighter VID/PCP range; ports use 0..65535.
    def _range_check(value, span):
      _check_u16_field_int(lhs_node, value, span)
    if isinstance(operand, ast.RangeLiteral):
      _range_check(operand.lo, operand.span)
      _range_check(operand.hi, operand.span)
      if operand.lo > operand.hi:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"range lower bound ({operand.lo}) exceeds upper "
            f"bound ({operand.hi})"
          ),
          span=operand.span,
        ))
      return
    if isinstance(operand, ast.ListLiteral):
      for item in operand.items:
        if not isinstance(item, ast.IntLiteral):
          raise _type_error(lhs_label, "in", item, item.span)
        _range_check(item.value, item.span)
      return
    # A port table holds ports. A VLAN id is a u16 too, and matching
    # one against a table of ports would be a coincidence of widths.
    if isinstance(operand, ast.TableRef) and not (
      isinstance(lhs_node, ast.FieldRef)
      and lhs_node.name not in ast.PORT_FIELDS
    ):
      _check_table_family(operand, "port", lhs_label, None)
      return
    raise _type_error(lhs_label, "in", operand, getattr(operand, "span", None))
  if lhs_type == ast.LocalType.PROTO:
    if isinstance(operand, ast.ListLiteral):
      for item in operand.items:
        if not isinstance(item, ast.ProtoLiteral):
          raise FwlException(FwlError(
            category="semantic",
            message=(
              "'proto' values may only appear with 'in' over a list of "
              f"proto_keyword tokens; got {_operand_label(item)}"
            ),
            span=item.span,
          ))
      return
    raise _type_error(lhs_label, "in", operand, getattr(operand, "span", None))
  raise _type_error(
    lhs_label, "in", operand, getattr(operand, "span", None)
  )


_RL_PER_FIELD_DOMINATOR = {
  "src_ip": "ipv4",
  "dst_ip": "ipv4",
  "src_port": "l4",
  "dst_port": "l4",
}


def _established_by(cond) -> frozenset[str]:
  """Return the guard tags established by entering the then-branch.

  Per FWL_V02_SPEC.md § Tier 2 / Edge cases / dominator semantics —
  polarity-aware, disjunction-aware. Each disjunct of an OR must
  independently establish a tag for that tag to propagate to the
  then-branch.
  """
  if isinstance(cond, ast.Comparison):
    return _comparison_guards(cond)
  if isinstance(cond, ast.AndOp):
    out = set()
    for c in cond.operands:
      out |= _established_by(c)
    return frozenset(out)
  if isinstance(cond, ast.OrOp):
    branch_guards = [_established_by(c) for c in cond.operands]
    if not branch_guards:
      return frozenset()
    common = set(branch_guards[0])
    for g in branch_guards[1:]:
      common &= g
    return frozenset(common)
  return frozenset()


def _comparison_guards(cmp: ast.Comparison) -> frozenset[str]:
  """Single-comparison guard contribution.

  Reading any v4 IP field (in any positive comparison form) gives v4.
  Reading any v6 IP field gives v6. proto == icmp6 (and the
  single-element list form) gives v6 + l3.
  """
  out: set[str] = set()
  field = cmp.field
  if isinstance(field, ast.FieldRef):
    if field.name in ast.IP_FIELDS:
      out.add("ipv4")
      out.add("l3")
    if field.name in ast.IP6_FIELDS:
      out.add("ipv6")
      out.add("l3")
    if field.name in ast.PORT_FIELDS:
      out.add("l4")
    if field.name == ast.FIELD_PROTO:
      if (
        cmp.op in ("==", "!=")
        and isinstance(cmp.operand, ast.ProtoLiteral)
        and cmp.operand.proto == ast.Proto.ICMP6
        and cmp.op == "=="
      ):
        out.add("ipv6")
        out.add("l3")
      if (
        cmp.op == "in"
        and isinstance(cmp.operand, ast.ListLiteral)
        and len(cmp.operand.items) == 1
        and isinstance(cmp.operand.items[0], ast.ProtoLiteral)
        and cmp.operand.items[0].proto == ast.Proto.ICMP6
      ):
        out.add("ipv6")
        out.add("l3")
      if (
        cmp.op in ("==", "!=")
        and isinstance(cmp.operand, ast.ProtoLiteral)
        and cmp.op == "=="
        and cmp.operand.proto in (ast.Proto.TCP, ast.Proto.UDP)
      ):
        out.add("l4")
      # pkt.proto == icmp / icmp6 establish the guard tags that
      # dominate pkt.icmp.* / pkt.icmp6.* reads in Tier 2. The icmp6
      # form also contributes ipv6 + l3 above (it implies the v6 path).
      if (
        cmp.op == "=="
        and isinstance(cmp.operand, ast.ProtoLiteral)
        and cmp.operand.proto == ast.Proto.ICMP
      ):
        out.add("icmp")
      if (
        cmp.op == "=="
        and isinstance(cmp.operand, ast.ProtoLiteral)
        and cmp.operand.proto == ast.Proto.ICMP6
      ):
        out.add("icmp6")
  return frozenset(out)


def _check_dominator(field: ast.FieldRef, guards: frozenset[str]) -> None:
  """Enforce the dominator rule for a bare field read."""
  name = field.name
  if name in ast.PORT_FIELDS:
    if "l4" not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{name}' read on a path not guarded by "
          f"'pkt.proto == tcp/udp'"
        ),
        span=field.span,
      ))
    return
  if name in ast.TCP_FLAG_FIELDS:
    if "l4" not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{name}' read on a path not guarded by 'pkt.proto == tcp'"
        ),
        span=field.span,
      ))
    return
  if name in ast.ICMP_FIELDS:
    if "icmp" not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{name}' read on a path not guarded by 'pkt.proto == icmp'"
        ),
        span=field.span,
      ))
    return
  if name in ast.ICMP6_FIELDS:
    if "icmp6" not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{name}' read on a path not guarded by 'pkt.proto == icmp6'"
        ),
        span=field.span,
      ))
    return
  if name in ast.IP_FIELDS:
    if "ipv4" not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{name}' read on a path not guarded by an IPv4-establishing "
          f"condition"
        ),
        span=field.span,
      ))
    return
  if name in ast.IP6_FIELDS:
    if "ipv6" not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{name}' read on a path not guarded by an IPv6-establishing "
          f"condition"
        ),
        span=field.span,
      ))
    return
  if name == ast.FIELD_PROTO:
    if "l3" not in guards:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          "'pkt.proto' read on a path not guarded by an L3-establishing "
          "condition"
        ),
        span=field.span,
      ))
    return


_LOCAL_WIDTH_BYTES = {
  ast.LocalType.BOOL: 1,
  ast.LocalType.U16: 2,
  ast.LocalType.U32: 4,
  ast.LocalType.IPV4: 4,
  ast.LocalType.IPV6: 16,
  ast.LocalType.PROTO: 1,
}

_STACK_WARN = 256
_STACK_HARD = 450


def _check_stack_budget(func: ast.FunctionDef, ctx: _Tier2Ctx) -> None:
  """Estimate stack usage from declared locals; warn/error per spec."""
  total = 0
  for t in ctx.locals.values():
    width = _LOCAL_WIDTH_BYTES[t]
    total += (width + 7) & ~7
  if total >= _STACK_HARD:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"function '{func.name}' estimated stack use is {total} bytes; "
        f"v0.2 limit is {_STACK_HARD} bytes"
      ),
      span=func.span,
    ))


def _assign_geoip_call_indices_tier2(program: ast.Program) -> None:
  """Source-order index assignment for Tier 2 geoip calls."""
  next_index = 0
  func = program.function
  if func is None:
    return
  for op in _walk_geoip_in_stmts(func.body):
    op.call_index = next_index
    next_index += 1


def _walk_geoip_in_stmts(stmts):
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      yield from _walk_geoip_in_expr(s.rhs)
    elif isinstance(s, ast.IfStmt):
      yield from _walk_geoip_in_expr(s.cond)
      yield from _walk_geoip_in_stmts(s.body)
      for cond, body in s.elif_branches:
        yield from _walk_geoip_in_expr(cond)
        yield from _walk_geoip_in_stmts(body)
      if s.else_body is not None:
        yield from _walk_geoip_in_stmts(s.else_body)


def _walk_geoip_in_expr(expr):
  if isinstance(expr, ast.Comparison) and isinstance(expr.operand, ast.GeoIp):
    yield expr.operand
    return
  if isinstance(expr, ast.NotOp):
    yield from _walk_geoip_in_expr(expr.inner)
  elif isinstance(expr, (ast.AndOp, ast.OrOp)):
    for c in expr.operands:
      yield from _walk_geoip_in_expr(c)


def rate_limit_calls_tier2(program: ast.Program) -> list:
  """Tier 2 rate_limit primaries, in the order indices were assigned.

  Public because four modules must agree on which bucket a given call
  owns: the analyzer stamps the index, the emitter names a map and a
  helper after it, the .pkt loader validates seeded state against it,
  and the runner writes that state into the kernel. Any two of them
  walking the tree separately is a silent mismatch — state seeded for
  one call lands in another call's bucket, and the corpus agrees with
  itself while testing nothing.

  Helper defs cannot contain rate_limit (rejected in
  `_check_helper_restrictions`), so the zone body is the whole search.
  """
  func = getattr(program, "function", None)
  if func is None:
    return []
  return list(_walk_rate_limit_in_stmts(func.body))


def _assign_rate_limit_call_indices_tier2(program: ast.Program) -> None:
  """Source-order index assignment for Tier 2 rate_limit_call instances."""
  for next_index, call in enumerate(rate_limit_calls_tier2(program)):
    object.__setattr__(call, "call_index", next_index)


def _walk_rate_limit_in_stmts(stmts):
  for s in stmts:
    if isinstance(s, ast.IfStmt):
      yield from _walk_rate_limit_in_expr(s.cond)
      yield from _walk_rate_limit_in_stmts(s.body)
      for cond, body in s.elif_branches:
        yield from _walk_rate_limit_in_expr(cond)
        yield from _walk_rate_limit_in_stmts(body)
      if s.else_body is not None:
        yield from _walk_rate_limit_in_stmts(s.else_body)


def _walk_rate_limit_in_expr(expr):
  if isinstance(expr, ast.RateLimitCall):
    yield expr
    return
  if isinstance(expr, ast.NotOp):
    yield from _walk_rate_limit_in_expr(expr.inner)
  elif isinstance(expr, (ast.AndOp, ast.OrOp)):
    for c in expr.operands:
      yield from _walk_rate_limit_in_expr(c)


def _reject_locals_tier1(node) -> None:
  """Tier 1 has no locals; any LocalRead is an unknown name."""
  for operand in _walk_operands(node):
    if isinstance(operand, ast.LocalRead):
      raise FwlException(FwlError(
        category="semantic",
        message=f"unknown name '{operand.name}'",
        span=operand.span,
      ))
  # Walk lvalues too — pkt.proto == <local_name> would put a
  # LocalRead on the rvalue side which _walk_operands yields as the
  # operand, but the lvalue side could also be a LocalRead in a Tier 1
  # program if a user mistakenly wrote `foo == 22`. Catch that here.
  for cmp in _walk_comparisons(node):
    if isinstance(cmp.field, ast.LocalRead):
      raise FwlException(FwlError(
        category="semantic",
        message=f"unknown name '{cmp.field.name}'",
        span=cmp.field.span,
      ))


_FIELD_TYPE_LABEL = {
  ast.FIELD_PROTO: "proto enum",
  ast.FIELD_SRC_IP: "ipv4",
  ast.FIELD_DST_IP: "ipv4",
  ast.FIELD_SRC_IP6: "ipv6",
  ast.FIELD_DST_IP6: "ipv6",
  ast.FIELD_SRC_PORT: "port (u16)",
  ast.FIELD_DST_PORT: "port (u16)",
  ast.FIELD_TCP_SYN: "bool",
  ast.FIELD_TCP_ACK: "bool",
  ast.FIELD_TCP_FIN: "bool",
  ast.FIELD_TCP_RST: "bool",
  ast.FIELD_TCP_PSH: "bool",
  ast.FIELD_TCP_URG: "bool",
  ast.FIELD_TCP_ECE: "bool",
  ast.FIELD_TCP_CWR: "bool",
  ast.FIELD_ICMP_TYPE: "icmp type (u8)",
  ast.FIELD_ICMP_CODE: "icmp code (u8)",
  ast.FIELD_ICMP6_TYPE: "icmp6 type (u8)",
  ast.FIELD_ICMP6_CODE: "icmp6 code (u8)",
  ast.FIELD_TTL: "ttl (u8)",
  ast.FIELD_VLAN_ID: "vlan_id (u16)",
  ast.FIELD_VLAN_PRIORITY: "vlan_priority (u16)",
}


def _operand_label(operand) -> str:
  """Human-readable type tag for a comparison operand."""
  if isinstance(operand, ast.ProtoLiteral):
    return f"proto keyword '{operand.proto.value}'"
  if isinstance(operand, ast.IntLiteral):
    return f"integer {operand.value}"
  if isinstance(operand, ast.IPv4Literal):
    return "ipv4 literal"
  if isinstance(operand, ast.CidrLiteral):
    return "ipv4 cidr"
  if isinstance(operand, ast.CidrListLiteral):
    return "ipv4 cidr list"
  if isinstance(operand, ast.Ipv6Literal):
    return "ipv6 literal"
  if isinstance(operand, ast.Ipv6CidrLiteral):
    return "ipv6 cidr"
  if isinstance(operand, ast.Ipv6CidrListLiteral):
    return "ipv6 cidr list"
  if isinstance(operand, ast.RangeLiteral):
    return "integer range"
  if isinstance(operand, ast.ListLiteral):
    return "list"
  if isinstance(operand, ast.TableRef):
    return f"table '{operand.name}'"
  return type(operand).__name__


def _check_port_int(value: int, span) -> None:
  """Spec error #7: port literal must be in 0..65535."""
  if not (0 <= value <= 65535):
    raise FwlException(
      FwlError(
        category="semantic",
        message=(
          f"port value {value} outside valid range 0..65535"
        ),
        span=span,
      )
    )


# u16-typed fields whose real range is narrower than a u16, so a
# literal outside it is a typo rather than a rule. pkt.ttl joins the
# VLAN fields here: one octet, and `pkt.ttl == 300` can never be true.
_NARROW_INT_FIELDS = frozenset(ast.VLAN_FIELDS | {ast.FIELD_TTL})

_VLAN_FIELD_LABEL = {
  ast.FIELD_TTL: "ttl",
  ast.FIELD_VLAN_ID: "vlan_id",
  ast.FIELD_VLAN_PRIORITY: "vlan_priority",
}


def _check_vlan_int(field_name: str, value: int, span) -> None:
  """Range-check a VLAN field literal (FWL_V04_SPEC.md compile errors).

  vlan_id must be 0..4095 (12-bit VID); vlan_priority must be 0..7
  (3-bit PCP). Applied to ==/!=/ordered operands and to every member
  of an `in` list/range.
  """
  max_val = ast.VLAN_FIELD_MAX[field_name]
  if not (0 <= value <= max_val):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"{_VLAN_FIELD_LABEL[field_name]} value {value} outside "
        f"valid range 0..{max_val}"
      ),
      span=span,
    ))


def _check_u16_field_int(field_node, value: int, span) -> None:
  """Range-check an int literal against a u16 field's domain.

  VLAN fields use their tighter VID/PCP ranges; every other u16
  field (ports, u16 locals) uses the 0..65535 port range.
  """
  if (isinstance(field_node, ast.FieldRef)
      and field_node.name in _NARROW_INT_FIELDS):
    _check_vlan_int(field_node.name, value, span)
  else:
    _check_port_int(value, span)


def _check_u8_int(value: int, span) -> None:
  """ICMP type/code literal must be in 0..255 (u8 wire field)."""
  if not (0 <= value <= 255):
    raise FwlException(
      FwlError(
        category="semantic",
        message=(
          f"icmp type/code value {value} outside valid range 0..255"
        ),
        span=span,
      )
    )


def _type_error(field_label: str, op: str, operand, span) -> FwlException:
  """Spec error #3: type mismatch in comparison."""
  return FwlException(
    FwlError(
      category="semantic",
      message=(
        f"cannot apply '{op}' to {field_label} with "
        f"{_operand_label(operand)}"
      ),
      span=span,
    )
  )


def _check_comparison_types(cmp: ast.Comparison) -> None:
  """Enforce the spec's comparison-operand type rules.

  Covers spec error #3 (type mismatch), #7 (port literal outside
  0..65535), #8 (range with lo > hi).
  """
  if cmp.lookup is not None:
    _check_ident_comparison(cmp)
    return
  field_name = cmp.field.name
  op = cmp.op
  operand = cmp.operand
  span = cmp.span
  field_label = _FIELD_TYPE_LABEL.get(field_name, field_name)

  if isinstance(operand, ast.FlowField):
    # `pkt.<f> <op> flow.<f>` compares the packet against what the
    # first packet of its flow carried. Only the matching pair is
    # meaningful: `pkt.ttl != flow.vlan_id` would compare a hop count
    # to a VLAN id and mean nothing, so it is refused rather than
    # given a definition nobody would want.
    want = ast.FLOW_FIELD_SOURCE[operand.name]
    if field_name != want:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{operand.name}' is the remembered form of '{want}', so it "
          f"can only be compared against '{want}', not '{field_name}'"
        ),
        span=span,
      ))
    if op not in ("==", "!="):
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"'{op}' is not defined between '{field_name}' and "
          f"'{operand.name}'. The record either matches this packet or "
          f"it does not; ordering two hop counts from different points "
          f"in one flow answers no question anyone asked"
        ),
        span=span,
      ))
    return

  if field_name == ast.FIELD_PROTO:
    if op in ("==", "!="):
      if not isinstance(operand, ast.ProtoLiteral):
        raise _type_error(field_label, op, operand, span)
      return
    if op == "in":
      if not isinstance(operand, ast.ListLiteral):
        raise _type_error(field_label, op, operand, span)
      for item in operand.items:
        if not isinstance(item, ast.ProtoLiteral):
          raise FwlException(FwlError(
            category="semantic",
            message=(
              "'proto' values may only appear with 'in' over a list of "
              f"proto_keyword tokens; got {_operand_label(item)}"
            ),
            span=item.span,
          ))
      return
    raise _type_error(field_label, op, operand, span)

  if field_name in ast.IP_FIELDS:
    if op in ("==", "!="):
      if not isinstance(operand, ast.IPv4Literal):
        raise _type_error(field_label, op, operand, span)
    elif op == "in":
      if isinstance(operand, ast.GeoIp):
        _bind_geoip(operand, family="ipv4")
      elif isinstance(operand, ast.TableRef):
        _check_table_family(operand, "ipv4", field_label, span)
      elif not isinstance(
        operand, (ast.CidrLiteral, ast.CidrListLiteral, ast.ListLiteral)
      ):
        raise _type_error(field_label, op, operand, span)
      elif isinstance(operand, ast.ListLiteral):
        for item in operand.items:
          if not isinstance(item, ast.IPv4Literal):
            raise _type_error(field_label, op, item, item.span)
    else:
      raise _type_error(field_label, op, operand, span)
    return

  if field_name in ast.IP6_FIELDS:
    if op in ("==", "!="):
      if not isinstance(operand, ast.Ipv6Literal):
        raise _type_error(field_label, op, operand, span)
    elif op == "in":
      if isinstance(operand, ast.GeoIp):
        _bind_geoip(operand, family="ipv6")
      elif isinstance(operand, ast.TableRef):
        _check_table_family(operand, "ipv6", field_label, span)
      elif not isinstance(
        operand,
        (ast.Ipv6CidrLiteral, ast.Ipv6CidrListLiteral, ast.ListLiteral),
      ):
        raise _type_error(field_label, op, operand, span)
      elif isinstance(operand, ast.ListLiteral):
        for item in operand.items:
          if not isinstance(item, ast.Ipv6Literal):
            raise _type_error(field_label, op, item, item.span)
    else:
      raise _type_error(field_label, op, operand, span)
    return

  if field_name in ast.PORT_FIELDS:
    if op in ("==", "!=", "<", ">", "<=", ">="):
      if not isinstance(operand, ast.IntLiteral):
        raise _type_error(field_label, op, operand, span)
      _check_port_int(operand.value, operand.span)
    elif op == "in":
      if isinstance(operand, ast.RangeLiteral):
        _check_port_int(operand.lo, operand.span)
        _check_port_int(operand.hi, operand.span)
        if operand.lo > operand.hi:
          raise FwlException(
            FwlError(
              category="semantic",
              message=(
                f"range lower bound ({operand.lo}) exceeds upper "
                f"bound ({operand.hi})"
              ),
              span=operand.span,
            )
          )
      elif isinstance(operand, ast.ListLiteral):
        for item in operand.items:
          if not isinstance(item, ast.IntLiteral):
            raise _type_error(field_label, op, item, item.span)
          _check_port_int(item.value, item.span)
      elif isinstance(operand, ast.TableRef):
        _check_table_family(operand, "port", field_label, span)
      else:
        raise _type_error(field_label, op, operand, span)
    else:
      raise _type_error(field_label, op, operand, span)
    return

  if field_name == ast.FIELD_CGROUP:
    if op != "in" or not isinstance(operand, ast.TableRef):
      raise FwlException(FwlError(
        category="semantic",
        message=(
          "pkt.cgroup is read only as `pkt.cgroup in <table>`, against "
          "a table of kind = cgroup: a cgroup is the socket's or one of "
          "its ancestors, which no single value says"
        ),
        span=span,
      ))
    _check_table_family(operand, ast.TABLE_CGROUP_KIND, field_label, span)
    return

  if field_name in _NARROW_INT_FIELDS:
    if op in ("==", "!=", "<", ">", "<=", ">="):
      if not isinstance(operand, ast.IntLiteral):
        raise _type_error(field_label, op, operand, span)
      _check_vlan_int(field_name, operand.value, operand.span)
    elif op == "in":
      if isinstance(operand, ast.RangeLiteral):
        _check_vlan_int(field_name, operand.lo, operand.span)
        _check_vlan_int(field_name, operand.hi, operand.span)
        if operand.lo > operand.hi:
          raise FwlException(FwlError(
            category="semantic",
            message=(
              f"range lower bound ({operand.lo}) exceeds upper "
              f"bound ({operand.hi})"
            ),
            span=operand.span,
          ))
      elif isinstance(operand, ast.ListLiteral):
        for item in operand.items:
          if not isinstance(item, ast.IntLiteral):
            raise _type_error(field_label, op, item, item.span)
          _check_vlan_int(field_name, item.value, item.span)
      else:
        raise _type_error(field_label, op, operand, span)
    else:
      raise _type_error(field_label, op, operand, span)
    return

  # ICMP/ICMPv6 type and code are u8 integer fields — same comparison
  # surface as ports (==/!=/ordered/in range or list) but bounded to
  # 0..255 (FWL_V04_SPEC.md § 4.2).
  if field_name in ast.ICMP_FIELDS or field_name in ast.ICMP6_FIELDS:
    if op in ("==", "!=", "<", ">", "<=", ">="):
      if not isinstance(operand, ast.IntLiteral):
        raise _type_error(field_label, op, operand, span)
      _check_u8_int(operand.value, operand.span)
    elif op == "in":
      if isinstance(operand, ast.RangeLiteral):
        _check_u8_int(operand.lo, operand.span)
        _check_u8_int(operand.hi, operand.span)
        if operand.lo > operand.hi:
          raise FwlException(FwlError(
            category="semantic",
            message=(
              f"range lower bound ({operand.lo}) exceeds upper "
              f"bound ({operand.hi})"
            ),
            span=operand.span,
          ))
      elif isinstance(operand, ast.ListLiteral):
        for item in operand.items:
          if not isinstance(item, ast.IntLiteral):
            raise _type_error(field_label, op, item, item.span)
          _check_u8_int(item.value, item.span)
      else:
        raise _type_error(field_label, op, operand, span)
    else:
      raise _type_error(field_label, op, operand, span)
    return

  # Bool fields shouldn't appear in a Comparison node — the grammar
  # routes them through bool_field/primary instead. Defensive check.
  if field_name in ast.TCP_FLAG_FIELDS:
    raise _type_error(field_label, op, operand, span)


_MAX_RL_THRESHOLD = (1 << 32) - 1


def _check_modifier(mod: ast.RateLimit) -> None:
  """Validate a rate_limit modifier.

  Threshold is bounded to u32 max because the emitted BPF C stores
  bucket counts as `__u32` (see emitter.py's fwl_rl_state struct).
  Without this bound, large literals like 10**40 are accepted by the
  analyzer and emitted as bare decimals into the C source, where
  clang rejects them with "integer literal is too large to be
  represented in any integer type" — a soundness gap discovered by
  the explore-mode bug hunter.
  """
  if mod.threshold <= 0:
    raise FwlException(
      FwlError(
        category="semantic",
        message="rate_limit threshold must be > 0",
        span=mod.span,
      )
    )
  if mod.threshold > _MAX_RL_THRESHOLD:
    raise FwlException(
      FwlError(
        category="semantic",
        message=(
          f"rate_limit threshold {mod.threshold} exceeds "
          f"u32 max ({_MAX_RL_THRESHOLD}); the BPF counter is __u32"
        ),
        span=mod.span,
      )
    )
  # Grammar already restricts per_field to one of the four valid
  # values, so no field-name check is needed here.


def _walk_operands(node):
  """Yield every Operand reachable under `node` (pre-order)."""
  if node is None:
    return
  if isinstance(node, ast.Comparison):
    # `ident(f, t) ...` reads a table on its left as well, and that
    # table needs resolving, a map and a manifest row like any other.
    if isinstance(node.lookup, ast.TableRef):
      yield node.lookup
    yield node.operand
    return
  if isinstance(node, ast.PairIn):
    for read in node.reads:
      if isinstance(read.lookup, ast.TableRef):
        yield read.lookup
    yield node.table
    return
  if isinstance(node, ast.NotOp):
    yield from _walk_operands(node.inner)
    return
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    for child in node.operands:
      yield from _walk_operands(child)


# Naming one of these makes a zone parse IPv6, and so track its flows.
_V6_ONLY_FIELDS = ast.IP6_FIELDS | ast.ICMP6_FIELDS


def _uses_conntrack(node) -> bool:
  """True if `conntrack(pkt).state` is read anywhere under `node`."""
  if node is None:
    return False
  if isinstance(node, ast.ConntrackStateCompare):
    return True
  if isinstance(node, ast.NotOp):
    return _uses_conntrack(node.inner)
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    return any(_uses_conntrack(c) for c in node.operands)
  return False


def _all_fields(node) -> set[str]:
  """Every field named anywhere under `node`, regardless of position."""
  out: set[str] = set()
  if node is None:
    return out
  if isinstance(node, ast.Comparison):
    out.add(node.field.name)
  elif isinstance(node, ast.PairIn):
    out |= {read.field.name for read in node.reads}
  elif isinstance(node, ast.BoolField):
    out.add(node.field.name)
  elif isinstance(node, ast.NotOp):
    out |= _all_fields(node.inner)
  elif isinstance(node, (ast.AndOp, ast.OrOp)):
    for child in node.operands:
      out |= _all_fields(child)
  return out


def _warn_conntrack_reachable_by_ipv6(program: ast.Program) -> None:
  """Say once per zone that its conntrack does not cover IPv6.

  Conntrack tracks IPv6 (`conntrack6`) only in a zone whose program
  parses IPv6 -- one that names an IPv6 field, address or `icmp6` --
  because an IPv6 key is made of what that parse reads. In a zone that
  names none, an IPv6 frame leaves `ct_state` at 0, which reads NEW, so
  an author who writes

      allow if conntrack(pkt).state == established

  gets a rule that admits return traffic on v4 and matches nothing on
  v6. The usual repair is a permissive v6 rule alongside it, at which
  point the policy is stateful on one family and open on the other,
  and nothing said so.

  **Once per zone, not once per rule.** The first version of this
  check fired per rule unless the rule named an IPv4 field, and it
  lit up 458 of the 466 conntrack cases in the corpus -- because
  `allow if conntrack(pkt).state == established` IS the idiomatic
  stateful rule and naming a v4 field in it is unnatural. What the
  author needs to know is one fact about the program, so it is said
  once.

  Quiet when the zone names an IPv6 field: that zone parses IPv6, and
  its conntrack tracks IPv6 flows as it tracks IPv4 ones.
  """
  for zp in program.programs:
    ct_rules = [r for r in zp.rules if _uses_conntrack(r.condition)]
    if not ct_rules:
      continue
    mentions_v6 = any(
      _all_fields(r.condition) & _V6_ONLY_FIELDS for r in zp.rules
    )
    if mentions_v6:
      continue
    program.warnings.append(FwlWarning(
      message=(
        f"zone {zp.zone_name}: this policy uses "
        f"conntrack(pkt).state ({len(ct_rules)} rule"
        f"{'s' if len(ct_rules) != 1 else ''}) and says nothing "
        f"about IPv6. Conntrack tracks IPv6 only in a zone that parses "
        f"it: here an IPv6 packet reads NEW whatever the conversation, "
        f"so these rules are stateful for v4 and have no effect on v6. "
        f"Decide what v6 should do here -- a rule naming "
        f"pkt.src_ip6/pkt.dst_ip6 parses IPv6, tracks its flows and "
        f"silences this"
      ),
      span=ct_rules[0].span,
    ))


def _walk_comparisons(node):
  """Yield every Comparison reachable under `node` (pre-order)."""
  if node is None:
    return
  if isinstance(node, ast.Comparison):
    yield node
    return
  if isinstance(node, ast.NotOp):
    yield from _walk_comparisons(node.inner)
    return
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    for child in node.operands:
      yield from _walk_comparisons(child)


def _walk_operands_in_stmts(stmts):
  """Yield every Operand reachable from a Tier 2 statement block."""
  for stmt in stmts:
    if isinstance(stmt, ast.AssignStmt):
      yield from _walk_operands(stmt.rhs)
    elif isinstance(stmt, ast.IfStmt):
      yield from _walk_operands(stmt.cond)
      yield from _walk_operands_in_stmts(stmt.body)
      for cond, body in stmt.elif_branches:
        yield from _walk_operands(cond)
        yield from _walk_operands_in_stmts(body)
      if stmt.else_body is not None:
        yield from _walk_operands_in_stmts(stmt.else_body)


def table_refs(program: ast.Program):
  """Every TableRef in a unit, in source order.

  Spans the Tier 1 rules and the Tier 2 body of every @xdp block plus
  every top-level helper def, because a table is bundle-global: unlike
  a geoip() call site, which is numbered inside one zone, a reference
  is to the same table wherever it is written.
  """
  for zp in program.programs:
    for rule in zp.rules:
      if (rule.action == ast.Action.REMEMBER
          and isinstance(rule.remember_table, ast.TableRef)):
        yield rule.remember_table
      if (rule.action == ast.Action.OBSERVE
          and isinstance(rule.observe_table, ast.TableRef)):
        yield rule.observe_table
        # Stamped by the resolution pass when the target was yielded,
        # so it is resolved in the same walk.
        if rule.observe_table.names is not None:
          yield rule.observe_table.names
      for operand in _walk_operands(rule.condition):
        if isinstance(operand, ast.TableRef):
          yield operand
    # What this box's own resolver answers, learned by the egress
    # tracker into maps every @xdp object declares (`_attach_box_dns`).
    for ref in zp.box_dns:
      yield ref
      if ref.names is not None:
        yield ref.names
    if zp.function is not None:
      for operand in _walk_operands_in_stmts(zp.function.body):
        if isinstance(operand, ast.TableRef):
          yield operand
  for helper in program.helpers:
    for operand in _walk_operands_in_stmts(helper.body):
      if isinstance(operand, ast.TableRef):
        yield operand
  # Services: an endpoints zone reads its frontend and backend tables
  # itself, so they are referenced -- and get maps, manifest rows and
  # oracle seeds -- exactly when some zone names them.
  for e in getattr(program, "endpoints", ()):
    if e.services is not None and e.backends is not None:
      yield e.services
      if e.backends.name:
        yield e.backends
      if e.origins is not None and e.origins.name:
        yield e.origins
      if e.affinity is not None and e.affinity.name:
        yield e.affinity
    if e.services6 is not None and e.backends6 is not None:
      yield e.services6
      if e.backends6.name:
        yield e.backends6
      if e.origins6 is not None and e.origins6.name:
        yield e.origins6
      if e.affinity6 is not None and e.affinity6.name:
        yield e.affinity6
    # Masquerade: the zone reads the cluster's addresses itself.
    if e.masquerade is not None:
      yield e.masquerade
    if e.masquerade6 is not None:
      yield e.masquerade6
    # Direct server return: the zone reads the backends it reaches
    # directly itself.
    if e.dsr is not None:
      yield e.dsr
    # Encapsulation: the zone reads the node maps itself.
    yield from e.tunnel_maps


def table_map_id(program: ast.Program) -> dict[str, int]:
  """Canonical table name -> the small integer its kernel map is named for.

  TABLES.md: the writer names a table whatever reads well and never
  sees this number; the kernel is the only place with a limit
  (BPF_OBJ_NAME_LEN is 16, so a map name truncates at 15 characters),
  so the emitted map is `fwl_tbl_<id>` and the manifest carries the
  mapping. `fd` reads the mapping and never re-derives it — a second
  implementation of the naming rule in another language is how the
  same defect got in three times.

  Allocation is by declaration order within the compilation. That is
  enough while a table's contents are resolved at compile time and
  nothing is adopted across a reload: an id names a map inside one
  bundle and means nothing outside it. The moment table contents
  outlive a policy edit (MapLifetime.EXTERNAL), the allocation has to
  move out of the compiler and be passed in, so that a retired id is
  never handed to an unrelated table -- TABLES.md's "never reuse an
  id" rule, which only bites once a stale pin can be adopted.
  """
  return {t.name: i for i, t in enumerate(program.tables)}


def _resolve_tables(program: ast.Program) -> None:
  """Bind every `in <table>` reference to a declaration (TABLES.md).

  Checks the declarations against each other (no duplicate name, no
  alias onto a missing table, no alias colliding with a real
  declaration), allocates each declared table its map id, and stamps
  every reference with the canonical name, the id and the family its
  `kind` fixes.

  An unresolvable name is a hard error naming the table and the line.
  It is deliberately not a warning and deliberately not an empty map:
  a table that holds nothing is a rule that never matches, and a rule
  in a blocklist that never matches is a hole nobody can see.
  """
  decls: dict[str, ast.TableDecl] = {}
  for decl in program.tables:
    if decl.name in decls:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"duplicate table declaration '{decl.name}' (first declared "
          f"on line {decls[decl.name].span.line})"
        ),
        span=decl.span,
      ))
    decls[decl.name] = decl

  aliases: dict[str, str] = {}
  for alias in program.table_aliases:
    if alias.name in decls:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"table alias '{alias.name}' collides with the table "
          f"declared on line {decls[alias.name].span.line}; an alias "
          f"names an existing table, it does not redeclare one"
        ),
        span=alias.span,
      ))
    if alias.name in aliases:
      raise FwlException(FwlError(
        category="semantic",
        message=f"duplicate table alias '{alias.name}'",
        span=alias.span,
      ))
    if alias.target not in decls:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"table alias '{alias.name}' points at '{alias.target}', "
          f"which is not a declared table"
        ),
        span=alias.span,
      ))
    aliases[alias.name] = alias.target

  ids = table_map_id(program)
  referenced: set[str] = set()
  for ref in table_refs(program):
    target = aliases.get(ref.name, ref.name)
    decl = decls.get(target)
    if decl is None:
      known = sorted(set(decls) | set(aliases))
      hint = (
        f" (declared tables: {', '.join(known)})" if known
        else " (this unit declares no tables)"
      )
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"unknown table '{ref.name}'{hint}. Declare it with a "
          f"`table {ref.name} {{ kind = ...  max = ...  source = "
          f"\"...\" }}` block to load it from a file, or with "
          f"`ttl = ...` instead of `source` to have rules write it: "
          f"an undeclared table cannot be given an empty map, because "
          f"a rule that never matches is a hole"
        ),
        span=ref.span,
      ))
    ref.resolved = decl.name
    ref.table_id = ids[decl.name]
    ref.family = ast.TABLE_KIND_FAMILY[decl.kind]
    ref.kind = decl.kind
    ref.value = decl.value
    ref.l7_only = decl.l7_only
    referenced.add(decl.name)
    if decl.kind == ast.TABLE_DNS_KIND:
      ref.ttl = (decl.ttl_min_s, decl.ttl_s)
      if ref.names is None:
        ref.names = ast.TableRef(name=decl.names, span=decl.span)

  # Layer 7: a table an L7 comparison names is f-l7's to read. It is
  # resolved like any other and counts as read, but no object holds a
  # map of it: the datapath never evaluates an L7 field.
  l7_read: set[str] = set()
  for ref in l7_rules.l7_table_refs(program):
    target = aliases.get(ref.name, ref.name)
    decl = decls.get(target)
    if decl is None:
      raise FwlException(FwlError(
        category="semantic",
        message=f"unknown table '{ref.name}'",
        span=ref.span,
      ))
    ref.resolved = decl.name
    ref.table_id = ids[decl.name]
    ref.family = ast.TABLE_KIND_FAMILY[decl.kind]
    ref.kind = decl.kind
    ref.value = decl.value
    l7_read.add(decl.name)

  # `referenced` now includes tables that are only written, because a
  # remember target is a TableRef like any other. Reads are recounted
  # here so that "written and read by nothing" stays distinguishable
  # from "declared and used by nothing" -- they are different mistakes
  # and only one of them costs a map update per packet.
  read: set[str] = set()
  for zp in program.programs:
    for rule in zp.rules:
      for operand in _walk_operands(rule.condition):
        if isinstance(operand, ast.TableRef) and operand.resolved:
          read.add(operand.resolved)
    if zp.function is not None:
      for operand in _walk_operands_in_stmts(zp.function.body):
        if isinstance(operand, ast.TableRef) and operand.resolved:
          read.add(operand.resolved)
  for helper in program.helpers:
    for operand in _walk_operands_in_stmts(helper.body):
      if isinstance(operand, ast.TableRef) and operand.resolved:
        read.add(operand.resolved)
  for e in program.endpoints:
    for ref in (e.services, e.backends, e.services6, e.backends6,
                e.origins, e.origins6, e.affinity, e.affinity6,
                e.masquerade, e.masquerade6, e.dsr, e.tunnel,
                e.tunnel6):
      if ref is not None and ref.resolved:
        read.add(ref.resolved)
  read |= l7_read
  observed = _check_observe_targets(program, decls)
  _key_dns_tables(program)
  for decl in program.tables:
    if decl.kind == ast.TABLE_DNS_KIND and decl.name not in observed:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"table '{decl.name}' is kind = dns and no rule observes into "
          f"it; it is filled only by `observe dns_responses into "
          f"{decl.name}`, so every read of it would be a miss"
        ),
        span=decl.span,
      ))
  # The observe reads its target's names table: it has a map, a
  # manifest row and an oracle seed because of that.
  for name in observed.values():
    read.add(name)

  written: set[str] = set()
  for rule, decl in _remember_targets(program, decls):
    written.add(decl.name)
    if decl.kind not in ast.TABLE_EXACT_KINDS:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"`remember ... in {rule.remember_table.name}` writes a table of "
          f"kind '{decl.kind}', which matches prefixes. A remembered "
          f"field is one address with no prefix length, and inventing "
          f"one would make this table behave unlike a fed table that "
          f"meant something by its masks. Declare it "
          f"kind = {'ipv4' if decl.kind == 'cidr4' else 'ipv6'}"
        ),
        span=rule.span,
      ))
    if decl.ttl_s is None:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"`remember ... in {rule.remember_table.name}` writes a table fed "
          f"from '{decl.source}'. A fed table is replaced wholesale by "
          f"its source, so a remembered entry would vanish at the next "
          f"reload. Drop 'source' and give it a 'ttl' instead"
        ),
        span=rule.span,
      ))
    want = ast.TABLE_KIND_FAMILY[decl.kind]
    got = "ipv6" if rule.remember_key.name.endswith("6") else "ipv4"
    if got != want:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"`remember {rule.remember_key.name} in "
          f"{rule.remember_table.name}` stores an {got} address in a "
          f"{want} table (kind = {decl.kind})"
        ),
        span=rule.span,
      ))

  written.update(observed)
  for decl in program.tables:
    if decl.name in written and decl.name not in read:
      program.warnings.append(FwlWarning(
        message=(
          f"table '{decl.name}' is remembered into but never matched "
          f"against; every entry it collects is written and read by "
          f"nothing, and it costs a map update per packet"
        ),
        span=decl.span,
      ))
      continue
    if decl.name not in read and decl.name not in written:
      program.warnings.append(FwlWarning(
        message=(
          f"table '{decl.name}' is declared but never matched against; "
          f"its contents are loaded and read by nothing"
        ),
        span=decl.span,
      ))


def _check_observe_targets(program, decls) -> dict[str, str]:
  """Check every `observe` rule's target; {dns table: its names table}.

  The target must be a `kind = dns` table, and the table its `names`
  attribute gives must be a declared `kind = fqdn` table (an alias is
  its target). The `names` reference was resolved with the rest, so an
  unknown name has been reported before this runs.
  """
  out: dict[str, str] = {}
  for zp in program.programs:
    for rule in zp.rules:
      if rule.action != ast.Action.OBSERVE:
        continue
      ref = rule.observe_table
      decl = decls.get(ref.resolved)
      if decl is None or decl.kind != ast.TABLE_DNS_KIND:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"`observe {rule.observe_what} into {ref.name}` learns into "
            f"a table of kind = {decl.kind if decl else '?'}; what a DNS "
            f"response teaches is (endpoint or client, address) -> name "
            f"class, which only a table of kind = dns holds"
          ),
          span=rule.span,
        ))
      if rule.condition is None:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"`observe {rule.observe_what} into {ref.name}` has no "
            f"condition, so it would believe a response from anyone. "
            f"Say which servers are trusted, e.g. `if conntrack(pkt)"
            f".state == established and pkt.src_ip in dns_servers`"
          ),
          span=rule.span,
        ))
      names = ref.names
      ndecl = decls.get(names.resolved) if names is not None else None
      if ndecl is None or ndecl.kind != ast.TABLE_FQDN_KIND:
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"table '{decl.name}' names '{decl.names}' as its names, "
            f"which is kind = {ndecl.kind if ndecl else '?'}; the names "
            f"a DNS-observed table classes answers by are a table of "
            f"kind = fqdn"
          ),
          span=decl.span,
        ))
      out[decl.name] = ndecl.name
  # A table this box's own resolver's answers are learned into is
  # observed by the egress tracker, and its names are checked alike.
  for decl in program.tables:
    if decl.kind != ast.TABLE_DNS_KIND or not decl.box_resolver:
      continue
    ndecl = decls.get(decl.names)
    if ndecl is None or ndecl.kind != ast.TABLE_FQDN_KIND:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"table '{decl.name}' names '{decl.names}' as its names, "
          f"which is kind = {ndecl.kind if ndecl else '?'}; the names "
          f"a DNS-observed table classes answers by are a table of "
          f"kind = fqdn"
        ),
        span=decl.span,
      ))
    out[decl.name] = ndecl.name
  return out


def _attach_box_dns(program: ast.Program) -> None:
  """Give every @xdp block the tables `box_resolver = true` learns into.

  This box's own resolver answers its clients through the local stack,
  which no XDP program sees; the bundle's egress tracker, at the clsact
  egress of every interface the XDP is on, reads those answers
  (FWL_V04_SPEC.md § DNS-observed tables, "This box's own resolver").
  The maps it writes are declared in every @xdp object as well, so
  `fd` fills the names trie and lists the table from a zone object, as
  for any other table, and the tracker shares them by their pins. A
  unit with no @xdp block has no such interface, and is refused.
  """
  boxed = [d for d in program.tables
           if d.kind == ast.TABLE_DNS_KIND and d.box_resolver]
  if not boxed:
    return
  slots = [i for i, zp in enumerate(program.programs)
           if zp.hook.kind == ast.HOOK_XDP]
  if not slots:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{boxed[0].name}' learns what this box's own DNS "
        f"resolver answers (box_resolver = true), which it reads where "
        f"the answers leave: the interfaces of the @xdp blocks. This "
        f"unit has none"
      ),
      span=boxed[0].span,
    ))
  refs = tuple(ast.TableRef(name=d.name, span=d.span) for d in boxed)
  for i in slots:
    program.programs[i] = dataclasses.replace(
      program.programs[i], box_dns=refs)


def box_dns_refs(program: ast.Program) -> tuple:
  """The resolved references of the tables `box_resolver = true` learns
  into (one per table), or () when there are none."""
  for zp in program.programs:
    if zp.box_dns:
      return zp.box_dns
  return ()


def _key_dns_tables(program: ast.Program) -> None:
  """Key every DNS-observed table by the block that observes into it.

  An endpoints zone's `@tc_egress` learns for the endpoint an answer is
  delivered to (DNS_KEY_ENDPOINT); an ordinary zone's `@xdp` for the
  client address it is delivered to (DNS_KEY_CLIENT). One table is
  keyed one way: the two keys are two map layouts, and a read cannot
  ask both. The declaration is replaced by one that says its key, and
  every reference to it is stamped, so the emitter, the manifest and
  both oracles choose the layout from what they already hold.
  """
  keyed: dict[str, tuple[str, ast.Rule]] = {}
  for zp in program.programs:
    for rule in zp.rules:
      if rule.action != ast.Action.OBSERVE:
        continue
      key = (ast.DNS_KEY_ENDPOINT if zp.hook.is_tc
             else ast.DNS_KEY_CLIENT)
      name = rule.observe_table.resolved
      first = keyed.get(name)
      if first is not None and first[0] != key:
        lines = {first[0]: first[1].span.line, key: rule.span.line}
        raise FwlException(FwlError(
          category="semantic",
          message=(
            f"table '{name}' is observed into by an endpoints zone's "
            f"@tc_egress (line {lines[ast.DNS_KEY_ENDPOINT]}), which "
            f"keys what it learns by the endpoint, and by an @xdp "
            f"block (line {lines[ast.DNS_KEY_CLIENT]}), which keys it "
            f"by the client's address. One table is keyed one way: "
            f"declare a second table for the other"
          ),
          span=rule.span,
        ))
      keyed.setdefault(name, (key, rule))
  # This box's own resolver's answers are learned for the client each
  # is sent to.
  for d in program.tables:
    if d.kind != ast.TABLE_DNS_KIND or not d.box_resolver:
      continue
    first = keyed.get(d.name)
    if first is not None and first[0] != ast.DNS_KEY_CLIENT:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"table '{d.name}' is observed into by an endpoints zone's "
          f"@tc_egress (line {first[1].span.line}), which keys what it "
          f"learns by the endpoint, and learns what this box's own "
          f"resolver answers (box_resolver = true), which it keys by "
          f"the client's address. One table is keyed one way: declare "
          f"a second table for the other"
        ),
        span=d.span,
      ))
    keyed.setdefault(d.name, (ast.DNS_KEY_CLIENT, None))
  program.tables[:] = [
    dataclasses.replace(d, dns_key=keyed[d.name][0])
    if d.kind == ast.TABLE_DNS_KIND and d.name in keyed else d
    for d in program.tables]
  for ref in table_refs(program):
    if ref.kind == ast.TABLE_DNS_KIND and ref.resolved in keyed:
      ref.dns_client = keyed[ref.resolved][0] == ast.DNS_KEY_CLIENT


def dns_report(program: ast.Program) -> list[str]:
  """One line per DNS-observed table, for `fwl compile`'s report: where
  it learns, what it is keyed by, its bounds, and where it is read."""
  out = []
  decls = {d.name: d for d in program.tables}
  for decl in program.tables:
    if decl.kind != ast.TABLE_DNS_KIND or decl.dns_key is None:
      continue
    learns = sorted({f"zone '{zp.zone_name}' @{zp.hook.kind}"
                     for zp in program.programs for r in zp.rules
                     if r.action == ast.Action.OBSERVE
                     and r.observe_table.resolved == decl.name})
    if decl.box_resolver:
      learns.append("this box's own resolver (the egress tracker)")
    reads = sorted({f"zone '{zp.zone_name}' @{zp.hook.kind}"
                    for zp in program.programs for r in dns_reads(zp)
                    if r.lookup.resolved == decl.name})
    keyed = ("the client address each response is delivered to"
             if decl.dns_key == ast.DNS_KEY_CLIENT
             else "the endpoint each response is delivered to")
    names = decls.get(decl.names)
    out.append(
      f"dns: {', '.join(learns)} learn{'s' if len(learns) == 1 else ''} "
      f"answers into '{decl.name}' (names from '{decl.names}', "
      f"{names.max_entries if names else '?'} at most), keyed by "
      f"{keyed}; each held for its TTL, from {decl.ttl_min_s} to "
      f"{decl.ttl_s} s, {decl.max_entries} entries at most, the least "
      f"recently used evicted first; read in "
      f"{', '.join(reads) if reads else 'no block'}")
  return out


def _remember_targets(program, decls):
  """Every `remember` rule paired with the table declaration it writes.

  The target is a TableRef the resolution pass has already bound, so
  an unknown name has been reported before this runs and the alias has
  already collapsed to a canonical name. Yields (rule, decl).
  """
  for zone_program in program.programs:
    for rule in zone_program.rules:
      if rule.action != ast.Action.REMEMBER:
        continue
      decl = decls.get(rule.remember_table.resolved)
      if decl is None:
        raise AssertionError(
          f"remember target '{rule.remember_table.name}' reached "
          f"validation unresolved; the resolution pass should have "
          f"bound it or refused the program"
        )
      yield rule, decl


def _check_table_family(
  ref: ast.TableRef, want: str, field_label: str, span
) -> None:
  """Reject a table whose key width cannot hold the LHS field.

  A table's family comes from its `kind` and exists before any packet
  does, so this is a mismatch between two declared things rather than
  an inference — and saying which is which is the whole content of the
  message.
  """
  if ref.family == want:
    return
  if ref.family in ast.TABLE_SERVICE_KINDS:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = {ref.family}: it is read by "
        f"the endpoints zone that names it (`endpoints <zone> {{ "
        f"services = ... }}`), which translates Services before any "
        f"rule runs, and cannot be matched against {field_label}"
      ),
      span=ref.span or span,
    ))
  if ref.family == ast.TABLE_FQDN_KIND:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = fqdn: it holds names, which "
        f"no packet field is. It classes the names a DNS-observed "
        f"table (kind = dns, `names = {ref.name}`) learns, and is read "
        f"by its `observe` alone"
      ),
      span=ref.span or span,
    ))
  if ref.family == ast.TABLE_DNS_KIND:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = dns: what it holds for an "
        f"address is the class of the name this endpoint (or client) "
        f"resolved it from, read with `ident(<address>, {ref.name})`, "
        f"not membership against {field_label}"
      ),
      span=ref.span or span,
    ))
  if ref.family == ast.TABLE_POLICY_KIND:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = policy: it holds pairs of "
        f"identities with a protocol and ports, and is read only as "
        f"`(<local>, <peer>) in {ref.name}`, never against "
        f"{field_label}"
      ),
      span=ref.span or span,
    ))
  if ref.family == ast.TABLE_CGROUP_KIND or want == ast.TABLE_CGROUP_KIND:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = {ref.kind or ref.family} and "
        f"cannot be matched against {field_label}; a table of kind = "
        f"cgroup holds cgroup ids, read only by `pkt.cgroup in <table>`"
      ),
      span=ref.span or span,
    ))
  if ref.family == "ident":
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = ident: it holds identities, "
        f"not addresses, and cannot be matched against {field_label}. "
        f"Ask for the identity of the address first, e.g. "
        f"`ident(pkt.src_ip, <ipcache>) in {ref.name}`"
      ),
      span=ref.span or span,
    ))
  if ref.family == "port":
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = port and cannot be matched "
        f"against {field_label}"
      ),
      span=ref.span or span,
    ))
  if want in ("ident", "port"):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{ref.resolved}' is kind = {ref.kind or ref.family}, "
        f"keyed by addresses, and cannot be matched against "
        f"{field_label}"
      ),
      span=ref.span or span,
    ))
  raise FwlException(FwlError(
    category="semantic",
    message=(
      f"table '{ref.resolved}' holds {ref.family} prefixes "
      f"(kind = {'cidr4' if ref.family == 'ipv4' else 'cidr6'}) and "
      f"cannot be matched against {field_label}"
    ),
    span=ref.span or span,
  ))


def _check_ident_comparison(cmp: ast.Comparison) -> None:
  """Type-check `ident(<address field>, <table>) <op> <operand>`.

  The left side is a u32 identity: the value of the longest prefix in
  the table that covers the address, or ast.IDENT_MISS (0, "world")
  when none does. So the table must carry values, its key family must
  be the field's, and the right side must be identities -- a literal,
  a list of them, or a table keyed by them (a selector). Identities
  are labels, not quantities, so only `==`, `!=` and `in` are defined:
  `ident(...) < 1000` would make a numbering scheme into policy.
  """
  _check_ident_rhs(cmp, _check_ident_read(cmp))


def _check_ident_read(cmp: ast.Comparison) -> str:
  """Type-check the left side of an identity comparison -- or one read
  of a pair -- and return how a message should name it."""
  table = cmp.lookup
  field = cmp.field.name
  if isinstance(table, ast.EndpointRef):
    return ast.FIELD_ENDPOINT
  label = f"ident({field}, {table.name})"
  if cmp.carried and field not in (ast.FIELD_SRC_IP, ast.FIELD_SRC_IP6):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"ident({field}, {table.name}, tunnel): a tunnel carries the "
        f"SENDER's identity, so only pkt.src_ip or pkt.src_ip6 may be "
        f"read through it"
      ),
      span=cmp.span,
    ))
  if cmp.carried:
    label = f"ident({field}, {table.name}, tunnel)"
  if table.kind == ast.TABLE_DNS_KIND:
    # Keyed by the endpoint and an address of either family: any
    # address field reads it. Only a tc block has an endpoint, which
    # `_check_hook_constructs` holds it to.
    if cmp.carried:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"{label}: a DNS-observed table is not an identity a tunnel "
          f"carries"
        ),
        span=cmp.span,
      ))
    return label
  if table.value == "ipv4":
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{table.resolved}' maps addresses to addresses (value = "
        f"ipv4), not to identities, so {label} has nothing to read. "
        f"Test membership with `{field} in {table.name}`"
      ),
      span=table.span or cmp.span,
    ))
  if table.value != "ident":
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{table.resolved}' holds no values, so {label} has "
        f"nothing to read. Declare it `value = ident` to map each "
        f"address to an identity, or test membership with "
        f"`{field} in {table.name}`"
      ),
      span=table.span or cmp.span,
    ))
  want = "ipv4" if field in ast.IP_FIELDS else "ipv6"
  if table.family != want:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"table '{table.resolved}' is kind = {table.kind}, keyed by "
        f"{table.family} addresses, and cannot be read with {field}"
      ),
      span=table.span or cmp.span,
    ))
  return label


def _check_pair_in(node: ast.PairIn) -> None:
  """Type-check `(<local>, <peer>) in <table>` (FWL_V04_SPEC.md § Policy
  over identities at scale): two identity reads and a policy table."""
  labels = [_check_ident_read(read) for read in node.reads]
  table = node.table
  if table.kind != ast.TABLE_POLICY_KIND:
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"({labels[0]}, {labels[1]}) in {table.name}: a pair of "
        f"identities is judged by a table of kind = policy, and "
        f"'{table.resolved}' is kind = {table.kind}"
      ),
      span=table.span or node.span,
    ))


def _check_ident_rhs(cmp: ast.Comparison, label: str) -> None:
  """The operator and right side of an identity comparison.

  Shared by `ident(f, t)` and `pkt.endpoint` (IV-A4), which are the
  same type -- a u32 identity with 0 for "world" -- read from different
  maps.
  """
  operand = cmp.operand
  if cmp.op in ("==", "!="):
    if not isinstance(operand, ast.IntLiteral):
      raise _ident_type_error(label, cmp.op, operand, cmp.span)
    _check_ident_int(operand.value, operand.span)
    return
  if cmp.op == "in":
    if isinstance(operand, ast.TableRef):
      _check_table_family(operand, "ident", label, cmp.span)
      return
    if isinstance(operand, ast.ListLiteral):
      for item in operand.items:
        if not isinstance(item, ast.IntLiteral):
          raise _ident_type_error(label, "in", item, item.span)
        _check_ident_int(item.value, item.span)
      return
    raise _ident_type_error(label, "in", operand, cmp.span)
  raise FwlException(FwlError(
    category="semantic",
    message=(
      f"'{cmp.op}' is not defined on an identity: {label} is a label, "
      f"not a quantity. Compare it with '==', '!=' or 'in'"
    ),
    span=cmp.span,
  ))


def _ident_type_error(label: str, op: str, operand, span) -> FwlException:
  """An identity compared against something that is not one."""
  return FwlException(FwlError(
    category="semantic",
    message=(
      f"cannot apply '{op}' to {label} with {_operand_label(operand)}; "
      f"an identity compares with an integer, a list of integers, or a "
      f"table of kind = ident"
    ),
    span=span,
  ))


def _check_ident_int(value: int, span) -> None:
  """An identity literal must fit the u32 the map stores."""
  if 0 <= value <= ast.IDENT_MAX:
    return
  raise FwlException(FwlError(
    category="semantic",
    message=(
      f"identity {value} is outside 0..{ast.IDENT_MAX}; identities are "
      f"u32"
    ),
    span=span,
  ))


def _assign_geoip_call_indices(program: ast.Program) -> None:
  """Walk the program in source order, numbering each GeoIp call.

  Every textual occurrence of `geoip(...)` is its own call site
  (FWL_V02_SPEC.md). The analyzer numbers them 0, 1, 2, ... in the
  rule-list order, matching the manifest emission order the bundle
  later writes.
  """
  next_index = 0
  for rule in program.rules:
    for operand in _walk_operands(rule.condition):
      if isinstance(operand, ast.GeoIp):
        operand.call_index = next_index
        next_index += 1


def _bind_geoip(node: ast.GeoIp, family: str) -> None:
  """Validate codes and bind family on a geoip() call site.

  - Empty code list → compile error.
  - Codes not in ISO 3166-1 alpha-2 list → compile error.
  - Duplicate codes are silently de-duplicated (FWL_V02_SPEC.md).

  Family ("ipv4" or "ipv6") is stamped on the node so the emitter
  and bundle-manifest writer can pick the right LPM trie key width.
  """
  if not node.codes:
    raise FwlException(FwlError(
      category="semantic",
      message="geoip requires at least one country code",
      span=node.span,
    ))
  for code in node.codes:
    if code not in ALPHA2_CODES:
      raise FwlException(FwlError(
        category="semantic",
        message=(
          f"unknown country code '{code}' "
          f"(not in ISO 3166-1 alpha-2)"
        ),
        span=node.span,
      ))
  # Silent dedup, preserve order of first appearance.
  seen: set[str] = set()
  unique: list[str] = []
  for code in node.codes:
    if code not in seen:
      seen.add(code)
      unique.append(code)
  node.codes = tuple(unique)
  node.family = family


def _check_ct_state_compare(node: ast.ConntrackStateCompare) -> None:
  """Validate a `conntrack(pkt).state` comparison (FWL_V04_SPEC.md § 4.3).

  ct_state admits only equality (==/!=) and set membership (in). The
  grammar routes `in` through its own dedicated production, so `op`
  here is `in` or one of the comp_op operators; the ordered operators
  (<, >, <=, >=) are rejected with a typed message rather than the
  bare syntax error a dedicated `==`/`!=` grammar rule would give.
  No protocol guard is required — conntrack is read on any frame (a
  non-IP or IPv6 frame reads NEW), so this returns without touching
  the guard state.
  """
  if node.op not in ("==", "!=", "in"):
    raise FwlException(FwlError(
      category="semantic",
      message=(
        f"conntrack(pkt).state supports only '==', '!=' and 'in'; "
        f"got '{node.op}'"
      ),
      span=node.span,
    ))


def _check(node: ast.Condition, possible: Possible) -> Possible:
  """Walk a condition node enforcing protocol guards.

  Returns the constraint set after this node evaluates true, for use
  by subsequent siblings in an AND chain.
  """
  if isinstance(node, ast.Comparison):
    _require_guard(node.field, possible)
    _check_comparison_types(node)
    if (
      node.field.name == ast.FIELD_PROTO
      and node.op == "=="
      and isinstance(node.operand, ast.ProtoLiteral)
    ):
      return _intersect(possible, frozenset({node.operand.proto}))
    return possible

  if isinstance(node, ast.CountCompare):
    return possible

  if isinstance(node, ast.PairIn):
    _check_pair_in(node)
    return possible

  if isinstance(node, ast.ConntrackStateCompare):
    _check_ct_state_compare(node)
    return possible

  if isinstance(node, ast.ZoneCompare):
    # Zone names + op are validated in _check_zone_references; pkt.zone
    # is a compile-time constant with no protocol-guard impact.
    return possible

  if isinstance(node, (ast.L7Compare, ast.L7Held)):
    # Layer 7: checked by `l7_rules.check_unit`, which has the block.
    return possible

  if isinstance(node, ast.BoolField):
    _require_guard(node.field, possible)
    return possible

  if isinstance(node, ast.NotOp):
    # `not X` doesn't tell us anything definite about X's
    # constraints. Walk the inner to enforce its required guards
    # but discard its returned constraint set.
    _check(node.inner, possible)
    return possible

  if isinstance(node, ast.AndOp):
    scope = possible
    # A conjunction with a Layer 7 field holds TCP flows only (the
    # compiler adds `pkt.proto == tcp` to its hold predicate), so its
    # ports need no protocol guard of their own.
    if any(l7_rules.reads_l7(child) for child in node.operands):
      scope = _intersect(scope, frozenset({ast.Proto.TCP}))
    for child in node.operands:
      scope = _check(child, scope)
    return scope

  if isinstance(node, ast.OrOp):
    # Each branch starts with the outer scope; the branches' exits
    # union into "the packet is one of these alternatives."
    branch_exits: list[Possible] = []
    for child in node.operands:
      branch_exits.append(_check(child, possible))
    return _union_exits(branch_exits)

  raise NotImplementedError(
    f"analyzer: unsupported node {type(node).__name__}"
  )


def _intersect(a: Possible, b: frozenset[ast.Proto]) -> Possible:
  """Intersect a possibility set with a new constraint."""
  if a is None:
    return frozenset(b)
  return a & b


def _union_exits(branches: list[Possible]) -> Possible:
  """Union of branch-exit possibility sets (OR semantics).

  If any branch is unconstrained (None), the union is unconstrained:
  the packet could be anything that branch allows.
  """
  result: frozenset[ast.Proto] = frozenset()
  for b in branches:
    if b is None:
      return None
    result = result | b
  return result


def _require_guard(field: ast.FieldRef, possible: Possible) -> None:
  """Raise FwlException if `field`'s required guard isn't satisfied."""
  allowed = _ALLOWED_PROTOS.get(field.name)
  if allowed is None:
    raise FwlException(
      FwlError(
        category="semantic",
        message=f"unknown field '{field.name}'",
        span=field.span,
      )
    )
  if allowed == _ALL_PROTOS:
    return
  if possible is not None and possible <= allowed:
    return
  options = " or ".join(sorted(p.value for p in allowed))
  raise FwlException(
    FwlError(
      category="semantic",
      message=(
        f"{field.name} requires 'pkt.proto == {options}' guard"
      ),
      span=field.span,
    )
  )
