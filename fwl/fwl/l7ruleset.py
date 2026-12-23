"""f-l7's ruleset, `l7.json`, and `fwl compile`'s Layer 7 report.

`LAYER7_PHASE1.md` milestone 2. The format is
`docs/reference/l7-ruleset.schema.json`; `docs/FWL_V04_SPEC.md`
§ Layer 7, "The ruleset f-l7 is given", says what f-l7 does with it.
For every block that holds flows: its zone id, its fail mode, its
names setting, the rules from its first L7 rule on and its default as
conditions over the facts and the wire tuple, and the tables they read.
The index of an entry in `rules` is the `l7_rule` f-l7 writes, and its
`tag` what it writes beside it (`l7_released`).

`report` is the analyzer's rule 6 made visible: per zone, the ports
held, the rules f-l7 decides and the fail mode.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json

from . import ast
from . import drop_abi
from . import l7_abi
from . import l7_rules
from . import log_abi

SCHEMA = "f-l7-ruleset/1"
FILE_NAME = "l7.json"

_PROTO_NUM = {ast.Proto.TCP: 6, ast.Proto.UDP: 17, ast.Proto.ICMP: 1,
              ast.Proto.ICMP6: 58}
_OPS = {"==": "eq", "!=": "ne", "<": "lt", ">": "gt", "<=": "le",
        ">=": "ge"}


def _addr(field: str, value: int) -> str:
  if field in ast.IP6_FIELDS:
    return str(ipaddress.IPv6Address(value))
  return str(ipaddress.IPv4Address(value))


def _prefixes(field: str, operand) -> list[str]:
  wide = 128 if field in ast.IP6_FIELDS else 32
  items = getattr(operand, "items", [operand])
  out = []
  for it in items:
    if hasattr(it, "bits"):
      out.append(f"{_addr(field, it.prefix)}/{it.bits}")
    else:
      out.append(f"{_addr(field, it.value)}/{wide}")
  return out


def _compare(cmp: ast.Comparison, cgroups: dict | None = None) -> dict:
  f, o = cmp.field.name, cmp.operand
  if f == ast.FIELD_CGROUP:
    # The copy event's bit for the table (`l7_rules.cgroup_tables`):
    # f-l7 reads no cgroup table, the park reads them for it.
    return {"field": f, "op": "in", "bit": (cgroups or {})[o.resolved]}
  if isinstance(o, ast.TableRef):
    return {"field": f, "op": "in_table", "table": o.table_id}
  if f == ast.FIELD_PROTO:
    if cmp.op == "in":
      return {"field": f, "op": "in",
              "values": [_PROTO_NUM[i.proto] for i in o.items]}
    return {"field": f, "op": _OPS[cmp.op], "value": _PROTO_NUM[o.proto]}
  if f in ast.PORT_FIELDS:
    if cmp.op == "in":
      if isinstance(o, ast.RangeLiteral):
        ranges = [[o.lo, o.hi]]
      else:
        ranges = [[i.value, i.value] for i in o.items]
      return {"field": f, "op": "in", "ranges": ranges}
    return {"field": f, "op": _OPS[cmp.op], "value": o.value}
  if cmp.op == "in":
    return {"field": f, "op": "in", "prefixes": _prefixes(f, o)}
  return {"field": f, "op": _OPS[cmp.op], "value": _addr(f, o.value)}


def _l7(cmp: ast.L7Compare) -> dict:
  f = cmp.field
  if cmp.op == "is":
    return {"field": f, "op": "true"}
  if cmp.op == "in":
    return {"field": f, "op": "in_table", "table": cmp.table.table_id}
  if f == ast.FIELD_TLS_ALPN:
    return {"field": f, "op": "contains", "value": cmp.value}
  if f in (ast.FIELD_TLS_ECH, ast.FIELD_QUIC_VERSION):
    return {"field": f, "op": _OPS[cmp.op], "value": cmp.value}
  if cmp.op == "ends_with":
    return {"field": f, "op": "ends_with", "value": cmp.value.lower()}
  return {"field": f, "op": _OPS[cmp.op],
          "value": l7_rules.normal_name(cmp.value)}


def when(cond, zone: str, cgroups: dict | None = None) -> dict:
  """A rule's condition as the ruleset's condition tree. `cgroups`:
  {cgroup table: its bit} of the zone's (`l7_rules.cgroup_tables`)."""
  if cond is None:
    return {"all": []}
  if isinstance(cond, ast.AndOp):
    return {"all": [when(c, zone, cgroups) for c in cond.operands]}
  if isinstance(cond, ast.OrOp):
    return {"any": [when(c, zone, cgroups) for c in cond.operands]}
  if isinstance(cond, ast.NotOp):
    return {"not": when(cond.inner, zone, cgroups)}
  if isinstance(cond, ast.L7Compare):
    return _l7(cond)
  if isinstance(cond, ast.ZoneCompare):
    hit = zone in cond.zones
    if cond.op == "!=":
      hit = not hit
    return {"all": []} if hit else {"any": []}
  if isinstance(cond, ast.Comparison):
    return _compare(cond, cgroups)
  raise ValueError(f"no ruleset form for {type(cond).__name__}")


# The condition of an entry of the datapath tail (`L7Park.tail`): f-l7
# never evaluates it, and so it is written false, which an f-l7 that
# did would read as no match.
_DATAPATH = {"any": []}


_PROTO_NUMBERS = {"tcp": 6, "udp": 17}


def _with_tcp(rule: ast.Rule, zone: str, tc: bool = False,
              cgroups: dict | None = None) -> dict:
  """An L7 rule's condition with the protocols its hold implies, as the
  datapath holds it: a rule naming no protocol reads TCP flows, and
  QUIC's (UDP) too where it reads a tls.* field
  (`l7_rules.rule_protos`)."""
  c = when(rule.condition, zone, cgroups)
  has_proto = any(isinstance(n, ast.Comparison)
                  and n.field.name == ast.FIELD_PROTO
                  for n in l7_rules.packet_part(rule.condition))
  if has_proto:
    return c
  protos = [_PROTO_NUMBERS[p] for p in l7_rules.rule_protos(rule, tc)]
  tcp = ({"field": ast.FIELD_PROTO, "op": "eq", "value": protos[0]}
         if len(protos) == 1 else
         {"field": ast.FIELD_PROTO, "op": "in", "values": protos})
  if "all" in c:
    return {"all": [tcp] + c["all"]}
  return {"all": [tcp, c]}


def _verdict(action: ast.Action) -> str:
  """What f-l7 does when the rule decides: write ALLOW or DENY into the
  flow's entry, or, for `proxy to`, hand the connection it terminated
  to the upstream (no verdict is written)."""
  if action == ast.Action.PROXY:
    return "proxy"
  return ("allow" if action in (ast.Action.ALLOW, ast.Action.REDIRECT)
          else "deny")


def _text(lines: list[str], line: int, fallback: str) -> str:
  if 0 < line <= len(lines):
    return lines[line - 1].split("#", 1)[0].strip() or fallback
  return fallback


def _held(zp: ast.ZoneProgram, proxies: bool = False) -> list[dict]:
  """The ports each L7 rule holds; with `proxies`, each `proxy to`
  rule's alone: the ports the block terminates (LAYER7_REDESIGN.md
  § 12)."""
  out = []
  for i, r in enumerate(zp.rules):
    if not l7_rules.is_l7_rule(r):
      continue
    if proxies and not l7_rules.is_proxy_rule(r):
      continue
    ports, table = [], None
    for c in l7_rules.packet_part(r.condition):
      if not (isinstance(c, ast.Comparison)
              and c.field.name == ast.FIELD_DST_PORT):
        continue
      o = c.operand
      if isinstance(o, ast.TableRef):
        table = o.table_id
      elif isinstance(o, ast.RangeLiteral):
        ports.append([o.lo, o.hi])
      elif isinstance(o, ast.ListLiteral):
        ports.extend([i.value, i.value] for i in o.items)
      elif isinstance(o, ast.IntLiteral):
        ports.append([o.value, o.value])
    for proto in l7_rules.rule_protos(r, zp.hook.is_tc):
      entry = {"rule": i, "proto": proto, "ports": ports}
      if table is not None:
        entry["port_table"] = table
      out.append(entry)
  return out


def _tables(program: ast.Program, zps: list) -> dict:
  ids = {}
  for zp in zps:
    park = zp.l7_park
    # The datapath tail's rules are not f-l7's to read (`_DATAPATH`).
    end = park.tail if park.tail is not None else len(zp.rules)
    for r in zp.rules[park.position:end]:
      for c in l7_rules.l7_compares(r.condition):
        if c.table is not None:
          ids[c.table.resolved] = c.table.table_id
      for n in l7_rules.walk(r.condition):
        # Not a cgroup table: the park reads it for f-l7 (`_compare`).
        if (isinstance(n, ast.Comparison)
            and isinstance(n.operand, ast.TableRef)
            and n.field.name != ast.FIELD_CGROUP):
          ids[n.operand.resolved] = n.operand.table_id
  decls = {t.name: t for t in program.tables}
  return {str(i): {"name": name, "kind": decls[name].kind,
                   "source": decls[name].source,
                   "writable": decls[name].writable}
          for name, i in sorted(ids.items(), key=lambda kv: kv[1])}


def ruleset(program: ast.Program, source_text: str | None = None
            ) -> dict | None:
  """The `l7.json` of a unit, or None for one that holds no flows. Its
  `stamp` is `stamp(program)`, the number the unit's parks write into
  every copy event."""
  rs = _ruleset(program, source_text)
  if rs is None:
    return None
  out = {}
  for k, v in rs.items():
    out[k] = v
    if k == "policy_id":
      out["stamp"] = stamp(program)
  return out


def stamp(program: ast.Program) -> int:
  """The unit's ruleset as a number of `l7_abi.STAMP_BITS` bits, never
  0 (no stamp); 0 for a unit that holds no flows.

  Every park of the unit writes it into its copy events, and `l7.json`
  carries it, so f-l7 decides a copy by the ruleset the program that
  parked it was compiled with: while a reload swaps a bundle's programs
  one hook at a time, and before f-l7 is handed the new ruleset, a copy
  from either program meets its own rules (FWL_V04_SPEC.md § Layer 7,
  "Reloads"). A digest of the ruleset itself, not of the source alone:
  the same source compiled by another fwl may number its rules
  otherwise. The rules' text is left out (the source's digest, which
  is in, covers it), so the emitter, which has no text, computes the
  same number."""
  rs = _ruleset(program, None)
  if rs is None:
    return 0
  text = json.dumps(rs, sort_keys=True, separators=(",", ":"))
  digest = hashlib.sha256(text.encode("utf-8")).digest()
  return int.from_bytes(digest[:3], "little") or 1


def _identity(zp: ast.ZoneProgram, i: int | None, reach: bool) -> dict:
  """An entry's `key` (64 bits, hex) and `tag` (16 bits): the way it
  forwards a flow it allows, across compiles
  (`l7_rules.entry_identity`), for a flow decided by it and forwarded
  after a reload (FWL_V04_SPEC.md § Layer 7, "A decided flow across a
  reload"). None for an entry no flow reaches (`reach` false)."""
  if not reach:
    return {}
  identity = l7_rules.entry_identity(zp, i)
  return {"key": f"{l7_rules.entry_key(identity):016x}",
          "tag": l7_rules.entry_tag(identity)}


def _ruleset(program: ast.Program, source_text: str | None) -> dict | None:
  """`ruleset` without its stamp."""
  zps = [zp for zp in program.programs
         if zp.l7_park is not None and zp.l7_park.dispatch]
  if not zps:
    return None
  lines = (source_text or "").splitlines()
  zones = {}
  for zp in zps:
    park = zp.l7_park
    # An endpoints zone's L7 attributes are on its `endpoints`
    # declaration.
    decls = program.endpoints if zp.hook.is_tc else program.zones
    decl = next((z for z in decls if z.name == zp.zone_name), None)
    rules = []
    reach = l7_rules.reachable_entries(zp, park.position)
    cgroups = {name: k for k, name in
               enumerate(l7_rules.cgroup_tables(zp))}
    for i, r in enumerate(zp.rules):
      if i < park.position:
        continue
      # The datapath tail's entries f-l7 never reads: the park picks one.
      cond = (_DATAPATH if park.tail is not None and i >= park.tail
              else _with_tcp(r, zp.zone_name, zp.hook.is_tc, cgroups)
              if l7_rules.is_l7_rule(r)
              else when(r.condition, zp.zone_name, cgroups))
      entry = {
        "rule": i, "line": r.span.line,
        "text": _text(lines, r.span.line, f"rule {i}"),
        "action": r.action.value, "verdict": _verdict(r.action),
        "when": cond,
      }
      if r.action == ast.Action.REDIRECT:
        entry["to"] = r.redirect_zone
      if r.action == ast.Action.PROXY:
        entry["upstream"] = r.upstream
      entry.update(_identity(zp, i, reach[len(rules)]))
      rules.append(entry)
    action = (zp.default.action if zp.default is not None
              else ast.Action.ALLOW)
    line = zp.default.span.line if zp.default is not None else 0
    rules.append({
      "rule": None, "line": line,
      "text": _text(lines, line, f"default {action.value}"),
      "action": action.value, "verdict": _verdict(action),
      "when": {"all": []}, **_identity(zp, None, reach[-1]),
    })
    zones[zp.zone_name] = {
      "zone_id": log_abi.zone_id(zp.zone_name),
      "fail": "bypass" if park.fail_open else "closed",
      "names": "all" if decl is not None and decl.l7_names_all else "drops",
      "first_rule": park.position,
      "held": _held(zp),
      "rules": rules,
      "bypass": park.bypass,
    }
    if park.tail is not None:
      # The entry the datapath tail starts at: from there on f-l7
      # decides by the entry the copy event's `tail` names.
      zones[zp.zone_name]["tail"] = park.tail - park.position
    if park.terminate is not None:
      # The ports whose connections f-l7 terminates (`proxy to`).
      zones[zp.zone_name]["terminate"] = _held(zp, proxies=True)
  upstreams = {
    u.name: {"address": u.address, "family": u.family, "port": u.port,
             "mode": u.mode}
    for u in program.upstreams
    if any(r.upstream == u.name for zp in zps for r in zp.rules)}
  extra = {"upstreams": upstreams} if upstreams else {}
  return {
    "schema": SCHEMA,
    "abi": l7_abi.VERSION,
    "policy_id": drop_abi.policy_id(program.source_sha256),
    "source_sha256": program.source_sha256,
    "tables": _tables(program, zps),
    "zones": zones,
    **extra,
  }


def _ports_text(entry: dict) -> str:
  parts = [f"{lo}" if lo == hi else f"{lo}-{hi}"
           for lo, hi in entry["ports"]]
  if "port_table" in entry:
    parts.append(f"table {entry['port_table']}")
  return f"{entry['proto']}/" + ",".join(parts)


def report(program: ast.Program) -> list[str]:
  """One line per zone that holds flows: the held ports, the rules f-l7
  decides, the fail mode (the analyzer's rule 6)."""
  rs = ruleset(program)
  if rs is None:
    return []
  out = []
  for zone, z in rs["zones"].items():
    parked = z["held"]
    if "terminate" in z:
      out.append(_terminate_text(zone, z, rs.get("upstreams", {})))
      parked = _parked(z["held"], z["terminate"])
    held = (", ".join(f"{_ports_text(h)} (rule {h['rule']})"
                      for h in parked)
            or "no port beside those it terminates")
    decided = [r["rule"] for r in z["rules"] if r["rule"] is not None]
    if "tail" in z:
      decided = decided[:z["tail"]]
    span = (f"rule {decided[0]}" if len(decided) == 1
            else f"rules {decided[0]}-{decided[-1]}")
    if "tail" in z:
      after = z["rules"][z["tail"]]["rule"]
      span += (f", and by the datapath's reading of rule {after} on and "
               f"the default" if after is not None
               else ", and by the datapath's reading of the default")
      out.append(
        f"l7: zone '{zone}' holds {held} for f-l7; f-l7 decides {span} "
        f"once per flow; fail closed: held while f-l7 is gone")
      continue
    fail = ("bypass: allowed uninspected while f-l7 is gone"
            if z["fail"] == "bypass"
            else "closed: held while f-l7 is gone")
    out.append(
      f"l7: zone '{zone}' holds {held} for f-l7; f-l7 decides {span} and "
      f"the default once per flow; fail {fail}")
  return out


def _parked(held: list, terminated: list) -> list:
  """The `held` entries a zone parks: those of a protocol or with ports
  it does not terminate (rule 6 lists the two sets apart). An entry
  held by a port table, or terminated by one, stays listed."""
  tcp: set = set()
  for t in terminated:
    if "port_table" in t:
      return held
    for lo, hi in t["ports"]:
      tcp |= set(range(lo, hi + 1))
  out = []
  for h in held:
    ports = {p for lo, hi in h["ports"] for p in range(lo, hi + 1)}
    if (h["proto"] == "tcp" and "port_table" not in h and ports
        and ports <= tcp):
      continue
    out.append(h)
  return out


def _terminate_text(zone: str, z: dict, upstreams: dict) -> str:
  """Rule 6's line for the ports a zone terminates for `proxy to`."""
  ports = ", ".join(f"{_ports_text(h)} (rule {h['rule']})"
                    for h in z["terminate"])
  names = []
  for r in z["rules"]:
    u = r.get("upstream")
    if u is None or any(n.startswith(f"{u} ") for n in names):
      continue
    up = upstreams.get(u, {})
    addr = up.get("address", "?")
    if up.get("family") == 6:
      addr = f"[{addr}]"
    names.append(f"{u} ({up.get('mode', '?')} to {addr}:"
                 f"{up.get('port', '?')})")
  return (f"l7: zone '{zone}' terminates {ports} in f-l7 for proxy to "
          f"{', '.join(names)}: the box answers every SYN to those ports, "
          f"f-l7 connects onward to the original destination for a flow "
          f"its rules allow and resets one they drop")
