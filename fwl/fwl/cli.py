"""`fwl` command-line interface.

Subcommands:
  parse <file>             Parse only; print AST.
  check <file>             Parse + semantic check.
  compile <file>           Full compile to .bpf.c (and .bpf.o via clang).
  interpret <file> <pkt>   AST interpreter against a test packet.
  test [--source F] <dir>  Run .pkt cases through the verification
                           loop, against F where a case embeds none.
  split <file> <dir>       A one-file policy as a policy directory.
  join <dir>               A policy directory as one file.
  upgrade-policy           Rewrite what 0.17.0's firstboot wrote for a
                           gateway's management ports.
  version                  Print version.

Every <file> may be a policy directory (`main.fw` and the files it
imports, fwl/policydir.py): its files are assembled into one text, and
an error names the file and its line.
"""
from __future__ import annotations
import dataclasses
import subprocess
import sys
from pathlib import Path

import click

from . import (
  accel,
  __version__, analyzer, ast, emitter, l7_explain, l7park, l7ruleset,
  log_abi, parser,
  pkt, policy_upgrade, policydir, rulemeta, runner, splitter
)
from .errors import FwlException


def _read_policy(source: Path) -> tuple[str, "policydir.Assembled | None"]:
  """The text of a policy file, or of a policy directory assembled
  (with where each of its files is). Exits with the error when the
  directory is not one."""
  if not source.is_dir():
    return source.read_text(encoding="utf-8"), None
  try:
    assembled = policydir.assemble_dir(source)
  except FwlException as exc:
    click.echo(exc.error.format(), err=True)
    sys.exit(1)
  return assembled.text, assembled


def _parse(text: str, assembled) -> ast.Program:
  """Parse `text`; a directory's is held to its layout, and its errors
  name their file."""
  if assembled is None:
    return parser.parse(text)
  return policydir.parse(assembled)


def _analyze(text: str, assembled) -> ast.Program:
  """Parse and analyze, or print the error (in its file) and exit."""
  try:
    return analyzer.analyze(_parse(text, assembled))
  except FwlException as exc:
    error = exc.error
    if assembled is not None:
      error = policydir.locate_error(error, assembled)
    click.echo(error.format(), err=True)
    sys.exit(1)


@click.group()
@click.version_option(__version__, "--version", "-V",
                      message="%(version)s")
def main() -> None:
  """FWL — Firewall Language compiler for eBPF/XDP."""


@main.command()
@click.argument("source", type=click.Path(exists=True, path_type=Path))
def parse(source: Path) -> None:
  """Parse SOURCE and print the AST."""
  text, assembled = _read_policy(source)
  try:
    program = _parse(text, assembled)
  except FwlException as exc:
    click.echo(exc.error.format(), err=True)
    sys.exit(1)
  click.echo(_format_program(program))


def _format_program(p: ast.Program) -> str:
  """One-rule-per-line summary of an AST. Easier to scan than dataclass repr."""
  lines: list[str] = []
  for z in p.zones:
    lines.append(f"zone {z.name} = [{', '.join(z.interfaces)}]")
  for e in p.endpoints:
    lines.append(f"endpoints {e.name}")
  for zp in p.programs:
    lines.append(f"@{zp.hook.kind}({zp.hook.interface})")
    for i, rule in enumerate(zp.rules):
      parts = [rule.action.value]
      if rule.action == ast.Action.COUNT and rule.counter_name:
        parts.append(rule.counter_name)
      if rule.action == ast.Action.REDIRECT and rule.redirect_zone:
        parts.append(f"to {rule.redirect_zone}")
      if rule.condition is not None:
        parts.append(f"if {_format_condition(rule.condition)}")
      if rule.modifier is not None:
        scope = ""
        if rule.modifier.scope is not ast.RlScope.ZONE:
          scope = f", scope={rule.modifier.scope.value}"
        if rule.modifier.precision is not ast.RlPrecision.EXACT:
          scope += f", precision={rule.modifier.precision.value}"
        parts.append(
          f"limited by rate_limit({rule.modifier.threshold}, "
          f"per={rule.modifier.per_field}{scope})"
        )
      lines.append(f"  [{i}] {' '.join(parts)}")
    if zp.default is not None:
      lines.append(f"  default {zp.default.action.value}")
    if zp.function is not None:
      lines.append(f"  def {zp.function.name}(pkt): "
                   f"({len(zp.function.body)} stmts)")
  return "\n".join(lines)


def _format_condition(node: ast.Condition) -> str:
  """Pretty-print a condition AST as the source-form expression."""
  if isinstance(node, ast.Comparison):
    lhs = node.field.name
    if isinstance(node.lookup, ast.TableRef):
      lhs = (f"ident({lhs}, {node.lookup.name}, tunnel)" if node.carried
             else f"ident({lhs}, {node.lookup.name})")
    return f"{lhs} {node.op} {_format_operand(node.operand)}"
  if isinstance(node, ast.PairIn):
    reads = []
    for read in node.reads:
      if isinstance(read.lookup, ast.TableRef):
        reads.append(
          f"ident({read.field.name}, {read.lookup.name}, tunnel)"
          if read.carried
          else f"ident({read.field.name}, {read.lookup.name})")
      else:
        reads.append(read.field.name)
    return f"({reads[0]}, {reads[1]}) in {node.table.name}"
  if isinstance(node, ast.BoolField):
    return node.field.name
  if isinstance(node, ast.NotOp):
    return f"not ({_format_condition(node.inner)})"
  if isinstance(node, ast.AndOp):
    return "(" + " and ".join(
      _format_condition(c) for c in node.operands
    ) + ")"
  if isinstance(node, ast.OrOp):
    return "(" + " or ".join(
      _format_condition(c) for c in node.operands
    ) + ")"
  return repr(node)


def _format_operand(op: ast.Operand) -> str:
  """Pretty-print an operand AST as the source-form literal."""
  if isinstance(op, ast.ProtoLiteral):
    return op.proto.value
  if isinstance(op, ast.IntLiteral):
    return str(op.value)
  if isinstance(op, ast.IPv4Literal):
    return _ipv4_str(op.value)
  if isinstance(op, ast.CidrLiteral):
    return f"{_ipv4_str(op.prefix)}/{op.bits}"
  if isinstance(op, ast.RangeLiteral):
    return f"{op.lo}..{op.hi}"
  if isinstance(op, ast.ListLiteral):
    return "[" + ", ".join(_format_operand(i) for i in op.items) + "]"
  if isinstance(op, ast.CidrListLiteral):
    return "[" + ", ".join(_format_operand(i) for i in op.items) + "]"
  if isinstance(op, ast.GeoIp):
    return f"geoip({', '.join(op.codes)})"
  if isinstance(op, ast.TableRef):
    return op.name
  return repr(op)


def _ipv4_str(value: int) -> str:
  """32-bit int back to dotted-quad."""
  return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


@main.command()
@click.argument("source", type=click.Path(exists=True, path_type=Path))
def check(source: Path) -> None:
  """Parse + semantic check of SOURCE without code generation."""
  text, assembled = _read_policy(source)
  program = _analyze(text, assembled)
  _echo_warnings(program, assembled)
  click.echo("ok")


def _echo_warnings(program: ast.Program, assembled=None) -> None:
  """Print the analyzer's non-fatal diagnostics to stderr.

  stderr, not stdout, so a warning never contaminates a compile whose
  output is being piped — `fwl compile` writes C to stdout.
  """
  for warning in program.warnings:
    if assembled is not None:
      warning = policydir.locate_warning(warning, assembled)
    click.echo(warning.format(), err=True)


@main.command()
@click.argument("source", type=click.Path(exists=True, path_type=Path))
@click.option(
  "-o", "--output", type=click.Path(path_type=Path, dir_okay=False),
  default=None,
  help="Write generated C to this file instead of stdout.",
)
@click.option(
  "--bundle", "bundle_dir", type=click.Path(path_type=Path), default=None,
  help=(
    "Emit a multi-zone bundle (one <zone>.bpf.c + .bpf.o per @xdp "
    "block, a shared header, and manifest.json) into this directory."
  ),
)
@click.option(
  "--geoip", "geoip_file", type=click.Path(exists=True, path_type=Path),
  default=None,
  help=(
    "Country -> CIDR-prefix data (JSON object, e.g. "
    '{"DE": ["1.2.0.0/16"]}). Required when the program uses '
    "geoip(); the bundle gains a geoip.json the daemon loads into "
    "the LPM tries at attach time."
  ),
)
def compile(source: Path, output: Path | None, bundle_dir: Path | None,
            geoip_file: Path | None) -> None:
  """Compile SOURCE to BPF C (single object) or a multi-zone bundle."""
  text, assembled = _read_policy(source)
  program = _analyze(text, assembled)
  _echo_warnings(program, assembled)
  # Layer 7 (the analyzer's rule 6): what each zone holds for f-l7 and
  # what f-l7 decides, beside the rule counts, on stderr like a note.
  for line in l7ruleset.report(program):
    click.echo(line, err=True)
  # DNS-observed tables: where each learns, what it is keyed by, its
  # bounds and its readers.
  for line in analyzer.dns_report(program):
    click.echo(line, err=True)

  geoip_data = None
  if geoip_file is not None:
    import json
    geoip_data = json.loads(geoip_file.read_text(encoding="utf-8"))

  if bundle_dir is not None:
    # Codegen errors were escaping as tracebacks: only `analyze` was
    # wrapped, so anything the emitter refuses -- an unclassified map,
    # a pipeline deeper than the kernel will follow -- reached the
    # operator as a Python stack instead of a sentence.
    try:
      _emit_bundle_dir(program, bundle_dir, geoip_data,
                       source=source, source_text=text,
                       assembled=assembled)
    except FwlException as exc:
      click.echo(exc.error.format(), err=True)
      sys.exit(1)
    return

  # A multi-zone unit has more than one program; a single C file cannot
  # represent it. Point the user at --bundle.
  if len(program.programs) > 1:
    click.echo(
      "error: this file declares multiple @xdp zones; use --bundle "
      "<dir> to emit one object per zone",
      err=True,
    )
    sys.exit(1)

  try:
    c_source = emitter.emit(program)
  except FwlException as exc:
    click.echo(exc.error.format(), err=True)
    sys.exit(1)
  if output is None:
    click.echo(c_source, nl=False)
  else:
    # A missing directory or a read-only path is the user's to fix;
    # say which, rather than print a Python stack.
    try:
      output.write_text(c_source, encoding="utf-8")
    except OSError as exc:
      click.echo(f"error: cannot write {output}: {exc.strerror}",
                 err=True)
      sys.exit(1)


def _collect_bundle_geoip(
  program: ast.Program,
) -> list[tuple[str, ast.GeoIp]]:
  """(zone, call) for every geoip() site across every @xdp block."""
  calls: list[tuple[str, ast.GeoIp]] = []
  for zp in program.programs:
    for rule in zp.rules:
      for n in emitter._walk(rule.condition):
        if (isinstance(n, ast.Comparison)
            and isinstance(n.operand, ast.GeoIp)):
          calls.append((zp.zone_name, n.operand))
    if zp.function is not None:
      calls.extend(
        (zp.zone_name, c)
        for c in emitter._collect_geoip_in_stmts(zp.function.body)
      )
  return calls


def _build_geoip_bundle_file(
  program: ast.Program, geoip_data: dict | None
) -> dict | None:
  """Resolve geoip() call sites against the data file.

  Returns the geoip.json payload ({"tries": [...]}), or None when the
  program has no geoip() calls. Errors out (exit 1) when calls exist
  but no data was provided, or when a referenced country has no
  prefixes of the call's family (a silently empty trie would make the
  rule a no-op). Trie names are zone-qualified to match the emitter's
  per-zone private-map naming.
  """
  calls = _collect_bundle_geoip(program)
  if not calls:
    return None
  if geoip_data is None:
    click.echo(
      "error: this program uses geoip() but no --geoip data file "
      "was provided; the tries would load empty and never match",
      err=True,
    )
    sys.exit(1)
  import ipaddress
  tries: dict[str, dict] = {}
  for zone, call in calls:
    # The name comes from the emitter's own map registry rather than
    # being spelled out again here: a trie is zone-private state, and a
    # second copy of the naming rule is a second thing to forget.
    name = emitter.MapNames(zone).geoip(call.call_index)
    prefixes: list[str] = []
    for code in call.codes:
      family_hits = 0
      for cidr in geoip_data.get(code, ()):
        net = ipaddress.ip_network(cidr, strict=False)
        is_v4 = isinstance(net, ipaddress.IPv4Network)
        if (call.family == "ipv4") == is_v4:
          prefixes.append(str(net))
          family_hits += 1
      if family_hits == 0:
        click.echo(
          f"error: geoip data has no {call.family} prefixes for "
          f"country '{code}'",
          err=True,
        )
        sys.exit(1)
    tries[name] = {
      "map": name, "family": call.family,
      "prefixes": sorted(prefixes),
    }
  return {"tries": [tries[k] for k in sorted(tries)]}


def _referenced_tables(program: ast.Program) -> list[ast.TableDecl]:
  """The declared tables some rule in this unit actually matches against.

  A table nobody references emits no map (the emitter declares only
  what a lookup needs), so the manifest must not promise the daemon a
  trie to fill. The analyzer already warns about the declaration; this
  is the other half of the same decision.
  """
  by_name = {t.name: t for t in program.tables}
  out: list[ast.TableDecl] = []
  seen: set[str] = set()
  for ref in analyzer.table_refs(program):
    # f-l7 alone reads it: no object holds a map of it.
    if ref.resolved in seen or by_name[ref.resolved].l7_only:
      continue
    seen.add(ref.resolved)
    out.append(by_name[ref.resolved])
  return out


def _manifest_tables(program: ast.Program) -> dict:
  """The manifest's `tables` block: the declaration, and not the data.

  TABLES.md is disk-authoritative: `source` names a path on the
  APPLIANCE, and the file is read at load by `fd`. So the compiler
  never opens it and the bundle never carries a prefix — what ships is
  the declaration the daemon needs in order to go and read it: the
  full name, the id its kernel map is named for, the key width, the
  capacity the map was created with, and the path.

  There is deliberately no entry count. The compiler does not know it
  and cannot know it; a number here would be the build host's guess
  about a file on another machine, and a stale guess about how much a
  blocklist holds is worse than no answer. `table show` reports the
  count from the live map, which is the only place it is true.

  Aliases are listed against the table they resolve to, so an operator
  reading a policy with a pasted block can answer "what is `badhosts`
  actually" without reading the whole file.
  """
  ids = analyzer.table_map_id(program)
  referenced = {t.name for t in _referenced_tables(program)}
  tables: dict[str, dict] = {}
  for decl in program.tables:
    # A written table lives under a different map name and a different
    # adoption rule. The name comes from the same function the emitter
    # calls, never from a second copy of the rule here: a manifest that
    # disagreed with the object would send `fd` looking for a pin that
    # does not exist, and it would find that out at load time on a box
    # that was about to carry traffic.
    learned = decl.ttl_s is not None
    names = emitter.MapNames()
    map_name = (names.learned_map(decl) if learned
                else names.table(ids[decl.name]))
    tables[decl.name] = {
      "id": ids[decl.name],
      "map": map_name,
      "kind": decl.kind,
      # `ident` for a table whose entries carry an identity, absent for
      # a set: what tells `fd` the map's value is a u32 to write and
      # read back, and the file's lines `<key> <identity>`.
      **({"value": decl.value} if decl.value else {}),
      "max": decl.max_entries,
      "source": decl.source,
      "ttl": decl.ttl_s,
      # DATA_SOURCES.md Decision 4: once a table can change from
      # outside, the bundle alone no longer says what the box enforces,
      # so the manifest has to say which tables can. `fd` refuses a
      # runtime write to any table this is not true of.
      "writable": decl.writable,
      # POLICY / EXTERNAL / LEARNED, so the daemon does not re-derive
      # the adoption rule from the shape of the other fields.
      "lifetime": (emitter.MapLifetime.LEARNED.value if learned
                   else emitter.MapLifetime.EXTERNAL.value),
      # Whether any rule reads it. `fd` fills only the tries that
      # exist, and a declared-but-unmatched table has no map in any
      # object — so this is the daemon's instruction not to go looking
      # for a pin that was never created.
      "referenced": decl.name in referenced,
    }
    if decl.kind == ast.TABLE_DNS_KIND:
      # A DNS-observed table: the names table it classes by, the
      # floor its TTLs are held to, `ttl` being the ceiling, and what
      # it is keyed by besides the answer's address -- the endpoint
      # (`fwl_dnl_`) or the client's address (`fwl_dnc_`), two map
      # layouts `fd` reads differently.
      tables[decl.name].update({
        "names": decl.names,
        "ttl_min": decl.ttl_min_s,
        "key": decl.dns_key or ast.DNS_KEY_ENDPOINT,
      })
    if decl.kind in ast.TABLE_FRONTEND_KINDS:
      # Services: the backend table this frontend table's numbers index,
      # the size of each selection table, and the map `fd` derives the
      # selection into -- so the daemon rebuilds it from the backend
      # table's file and never re-derives the name.
      tables[decl.name].update({
        "backends": decl.backends,
        "slots": decl.slots,
        "lb_map": emitter.svc_lb_map(ids[decl.name]),
      })
  aliases = {a.name: a.target for a in program.table_aliases}
  return {"tables": tables, "table_aliases": aliases}


def _manifest_endpoints(program: ast.Program,
                        compiled: dict[str, bool]) -> dict | None:
  """The manifest's `endpoints` block (IV-A4), or None for no endpoints.

  `zones` names every `endpoints` declaration, `programs` the tc
  objects -- one per (zone, hook) block, each with its entry program's
  name, which `fd` resolves in the object and reads back from the
  kernel to tell its own programs from anyone else's. `map` is the
  endpoint map's name when some program reads `pkt.endpoint`, so `fd`
  knows whether there is an identity to write, and `max` its capacity:
  past it an attach is refused rather than evicting a pod.

  IV-A3: `addr_maps` names the endpoint address maps (IPv4, IPv6 and
  the delivery tally) when some program delivers to an endpoint
  (`redirect to <endpoints zone>`), so `fd` knows there are addresses
  to write, and `addr_max` their capacity; each program lists the
  zones it `delivers` to. An older `fd` reads neither, attaches
  endpoints with no addresses, and every delivery falls to the stack.
  """
  if not program.endpoints:
    return None
  progs = []
  reads = False
  delivers = False
  checked: list[str] = []
  # Masquerade / SNAT to a remote backend: per translating zone, the
  # address slot of each of its objects, which fd writes from the
  # address of the endpoint attached to the zone.
  nat: dict[str, list[str]] = {}
  # The same for the zones that translate IPv6 too: the
  # `fwl_nat6_cfg_<object>` slots fd writes the zone's IPv6 address into.
  nat6: dict[str, list[str]] = {}
  for zp in program.programs:
    if not zp.hook.is_tc:
      continue
    stem = emitter.object_stem(zp)
    nz = analyzer.nat_zone(program, zp)
    if nz is not None:
      nat.setdefault(zp.zone_name, []).append(
        emitter.MapNames(zp.unit_name).nat_cfg())
      if nz.translates6:
        nat6.setdefault(zp.zone_name, []).append(
          emitter.MapNames(zp.unit_name).nat6_cfg())
    reads = reads or any(True for _ in analyzer.endpoint_reads(zp))
    targets = analyzer.endpoint_deliveries(zp)
    delivers = delivers or bool(targets)
    guarded = emitter.source_checked(zp, program.endpoints)
    if guarded:
      checked.append(zp.zone_name)
    progs.append({
      "zone": zp.zone_name,
      "hook": zp.hook.kind,
      "source": f"{stem}.bpf.c",
      "object": f"{stem}.bpf.o" if compiled.get(stem) else None,
      "program": emitter.target_for(zp).entry,
      "rules": rulemeta.zone_rules(zp),
      "delivers": targets,
      "source_check": guarded,
      # The analyzer gave the zone this block; the policy has none.
      "implied": zp.implied,
    })
    # Verdict counters: only where the zone asks.
    if emitter.counts_verdicts(zp, program.endpoints):
      progs[-1]["verdicts"] = emitter.verdict_map_name(zp)
  out = {
    "zones": [e.name for e in program.endpoints],
    "programs": progs,
    "map": emitter.ENDPOINT_MAP if reads else None,
    "max": emitter.ENDPOINT_MAP_MAX,
    # The address maps exist when some program delivers or checks its
    # pods' sources; the delivery tally only for the first, the source
    # check's for the second.
    "addr_maps": (
      {"v4": emitter.EP_ADDR_MAP4, "v6": emitter.EP_ADDR_MAP6,
       "stats": emitter.EP_STATS_MAP if delivers else None,
       "guard": emitter.EP_GUARD_MAP if checked else None}
      if delivers or checked or nat else None),
    "addr_max": emitter.EP_ADDR_MAP_MAX,
    # The endpoints zones whose @tc_ingress program drops what a pod
    # sends from an address fd has not recorded for its veth.
    "source_check": checked,
    # zone -> the `fwl_nat_cfg_<object>` maps fd writes the zone's
    # address into: the IPv4 address of the endpoint attached to it.
    "nat": {z: sorted(n) for z, n in nat.items()},
  }
  # Only where a zone translates IPv6, so an IPv4-only manifest is the
  # one it always was: zone -> the slots of its IPv6 address.
  if nat6:
    out["nat6"] = {z: sorted(n) for z, n in nat6.items()}
  return out


def _manifest_sockets(program: ast.Program, files: dict[str, str],
                      bundle_dir: Path, isa: str) -> dict | None:
  """The manifest's `sockets` block, or None: the socket object,
  compiled with the bundle's ISA, and what `fd` needs to attach it.

  `programs` maps each cgroup attach type to its entry program; `zone`
  is the endpoints zone whose frontends it translates and `scope` whose
  sockets (`host`: the namespace `fd` runs in, whose cookie `fd` writes
  into `config` before the programs go on). A declared object that did
  not compile is `null`, which `fd` refuses to load, as it refuses a
  zone's.
  """
  zone = analyzer.socket_zone(program)
  src = emitter.SOCK_SOURCE
  if zone is None or src not in files:
    return None
  obj = src.replace(".bpf.c", ".bpf.o")
  compiled = _compile_one(files[src], bundle_dir, obj, isa)
  return {
    "zone": zone.name,
    "scope": zone.sockets,
    "source": src,
    "object": obj if compiled else None,
    "programs": emitter.sock_programs(program),
    "config": emitter.SOCK_CFG_MAP,
    "stats": emitter.SOCK_STATS_MAP,
  }


def _manifest_zones(program: ast.Program) -> list[dict]:
  """Every zone the daemon must attach to, with its interfaces.

  The declared zones, plus one implicit zone per `@xdp` block whose
  argument is not a declared zone. That second case is the simple form
  the language has had since v0.1 — `@xdp(eth0)`, no `zone` line,
  where FWL_V04_SPEC.md § 6.2 says the argument names "one implicit
  zone whose name is the @xdp argument" and the v0.1 spec spells the
  hook `@xdp(<interface>)`. It is the form every example teaches and
  the first one anybody writes.

  Writing it out here rather than leaving the array empty is the same
  decision `emitter.emitting_zone_names` already made for the log ABI,
  and for the same reason: a consumer given only `program.zones` cannot
  resolve a unit that emits records under a name that is not in it. The
  daemon was that consumer, and the interfaces it derived from an empty
  array were an empty set — so it attached the program to nothing and
  reported a successful load.
  """
  zones = [
    {"name": z.name, "interfaces": list(z.interfaces)}
    for z in program.zones
  ]
  declared = {z["name"] for z in zones}
  for zp in program.programs:
    # A tc block names an `endpoints` zone, which has no interfaces for
    # a load-time attach and is described under `endpoints` instead.
    if zp.hook.is_tc:
      continue
    if zp.zone_name not in declared:
      zones.append(
        {"name": zp.zone_name, "interfaces": [zp.zone_name]}
      )
      declared.add(zp.zone_name)
  return zones


_BRANCH_RANGE_ERROR = "Branch target out of insn range"


def _place_in_files(manifest: dict, assembled) -> None:
  """A policy directory's manifest: each rule and default with the file
  it is in and its line there (`file`, `line`), and the source with its
  files. Everything else, the objects included, is what the one file
  the directory assembles to gives."""
  def place(entry) -> None:
    if isinstance(entry, dict) and entry.get("line"):
      entry["file"], entry["line"] = assembled.locate(entry["line"])

  def zone_entries(programs):
    for p in programs or []:
      rules = p.get("rules") if isinstance(p, dict) else None
      if isinstance(rules, dict):
        for r in rules.get("rules", []):
          place(r)
        place(rules.get("default"))

  zone_entries(manifest.get("programs"))
  endpoints = manifest.get("endpoints")
  if isinstance(endpoints, dict):
    zone_entries(endpoints.get("programs"))
  src = manifest.get("policy_source")
  if isinstance(src, dict):
    import hashlib
    src["form"] = "directory"
    text = assembled.text
    lines = text.split("\n")
    files = []
    for seg in assembled.segments:
      first = seg.first_line - 1
      body = "\n".join(lines[first:first + seg.lines])
      files.append({"name": seg.name, "first_line": seg.first_line,
                    "lines": seg.lines, "file_line": seg.file_line,
                    "sha256": hashlib.sha256(
                      body.encode("utf-8")).hexdigest()})
    src["files"] = files


def _compile_one(c_source: str, bundle_dir: Path, obj_name: str,
                 isa: str) -> bool:
  """Compile one generated C file into the bundle. True when it worked.

  Raises `subprocess.CalledProcessError` only for the branch-range
  failure, which the caller answers by rebuilding the whole bundle with
  a wider jump. Every other compile failure returns False, because a
  bundle with a missing object is already reported -- loudly, and by
  the caller -- as one `fd` will refuse.
  """
  from . import bpf_runner
  try:
    result = bpf_runner.compile_c(
      c_source, work_dir=bundle_dir, cpu=isa or None)
  except bpf_runner.BpfUnavailable:
    return False
  except subprocess.CalledProcessError as exc:
    stderr = (exc.stderr or b"")
    if isinstance(stderr, bytes):
      stderr = stderr.decode("utf-8", "replace")
    if _BRANCH_RANGE_ERROR in stderr:
      raise
    return False
  # compile_c writes fwl_prog.bpf.o; move it to the caller's name.
  result.obj_path.replace(bundle_dir / obj_name)
  return True


def _compile_zone_objects(program: ast.Program, files: dict,
                          bundle_dir: Path):
  """Compile every zone object, widening the jump once if clang asks.

  Returns `({zone: compiled}, isa_actually_used)`. The retry rebuilds
  ALL of them rather than only the one that failed: the manifest states
  one kernel floor for the bundle, so the objects have to agree about
  which instruction set they were built for.
  """
  for attempt_isa in ("", "v4"):
    compiled = {}
    try:
      for zp in program.programs:
        stem = emitter.object_stem(zp)
        compiled[stem] = _compile_one(
          files[f"{stem}.bpf.c"], bundle_dir, f"{stem}.bpf.o",
          attempt_isa)
      # XDP NodePort acceleration: each zone's XDP object.
      for p in accel.plans(program):
        stem = accel.object_stem(p.zone)
        if f"{stem}.bpf.c" in files:
          compiled[stem] = _compile_one(
            files[f"{stem}.bpf.c"], bundle_dir, f"{stem}.bpf.o",
            attempt_isa)
    except subprocess.CalledProcessError:
      # The branch-range failure, and only that one — `_compile_one`
      # swallows every other compile error. Fall through to the wider
      # instruction set.
      continue
    return compiled, attempt_isa
  return {emitter.object_stem(zp): False for zp in program.programs}, ""


def _emit_bundle_dir(program: ast.Program, bundle_dir: Path,
                     geoip_data: dict | None = None,
                     source: Path | None = None,
                     source_text: str | None = None,
                     assembled: "policydir.Assembled | None" = None
                     ) -> None:
  """Write a multi-zone bundle to `bundle_dir`.

  Emits each zone's `<zone>.bpf.c` and the shared header, compiles each
  C file to `<zone>.bpf.o` when clang is available, and writes a
  `manifest.json` describing the zones, per-zone objects, redirect
  topology, the per-zone RULES, and the bpffs-pinned shared maps the
  daemon must wire up. With geoip() in the program, also writes
  `geoip.json` (resolved prefix lists per trie) for the daemon to load.

  `source`/`source_text` are the policy file this program was compiled
  from. They are optional because tests and other callers build a
  bundle straight from an AST; when they are absent the manifest says
  the source is unknown rather than naming a file it did not read.
  """
  import json

  from . import bpf_runner

  geoip_payload = _build_geoip_bundle_file(program, geoip_data)

  bundle_dir.mkdir(parents=True, exist_ok=True)
  files = emitter.emit_bundle(program)
  for name, c_source in files.items():
    (bundle_dir / name).write_text(c_source, encoding="utf-8")

  # One ISA for the whole bundle, decided by what clang actually does
  # rather than by an estimate of what it will do.
  #
  # The default instruction set loads on every kernel this project
  # supports and emits a signed 16-bit branch offset, which stops at
  # about 32,767 instructions. `-mcpu=v4` adds `gotol` and removes the
  # limit, at the price of needing kernel 6.6. So the default is tried
  # first, always, and the wider jump is used only when clang says in
  # so many words that it needs one.
  #
  # An estimate was tried here first and it was wrong in the expensive
  # direction: a Tier 2 body of 1,200 branches ESTIMATES at 29,000
  # instructions and clang emits 161, because it folds repeated
  # comparisons into something far smaller than the source suggests.
  # Choosing v4 from that estimate would have stamped a kernel-6.6
  # floor onto bundles that load anywhere, i.e. refused them on boxes
  # that could run them perfectly.
  #
  # Bundle-wide because the manifest carries ONE kernel floor: a bundle
  # is loaded or refused whole, and a floor that applied to some of its
  # objects and not others would be a refusal nobody could act on.
  compiled_objects, isa = _compile_zone_objects(
    program, files, bundle_dir)
  min_kernel = bpf_runner.BPF_ISA_MIN_KERNEL.get(isa) if isa else None

  programs_meta = []
  for zp in program.programs:
    if zp.hook.is_tc:
      continue
    c_name = f"{zp.zone_name}.bpf.c"
    o_name = f"{zp.zone_name}.bpf.o"
    compiled = compiled_objects.get(zp.zone_name, False)
    programs_meta.append({
      "zone": zp.zone_name,
      "source": c_name,
      "object": o_name if compiled else None,
      # Helpers included: the daemon fills each `fwl_devmap_<zone>`
      # from this list, and a redirect performed inside a helper emits
      # the devmap all the same.
      "redirects_to": emitter._collect_redirect_zones(
        zp, program.helpers),
      # The daemon seeds fwl_nat_cfg (the masquerade source address)
      # only for zones that actually masquerade; a zone that merely
      # carries the shared de-NAT pass must not be treated as one.
      "masquerades": emitter._program_masquerades(zp, program.helpers),
      # This zone's policy as an operator reads it: the rules in
      # policy order, each with its action and its match. The loader
      # captures it in the same call that opens the object, so a
      # consumer never re-derives it from the bundle directory — the
      # same rule the counter table follows, for the same reason.
      "rules": rulemeta.zone_rules(zp),
    })
    # Drop events and verdict counters: only where the zone asks, so
    # every other manifest is the one it was. `fd` tells a consumer
    # which zones record, and reads the counters from the map named.
    rate = emitter.drop_events_rate(zp, program.endpoints, program.zones)
    if rate:
      programs_meta[-1]["drop_events"] = rate
    if emitter.counts_verdicts(zp, program.endpoints, program.zones):
      programs_meta[-1]["verdicts"] = emitter.verdict_map_name(zp)

  # The TC clsact egress conntrack tracker (v0.4 § 6.9). One object for
  # the whole bundle — what it does is a property of the box, not of a
  # policy — compiled and reported exactly like a zone object, because
  # the failure it must not have is the one zone objects already had: a
  # `null` here and a load that says "ok".
  egress_meta = None
  e_src = emitter.EGRESS_TRACKER_SOURCE
  if e_src in files:
    e_obj = e_src.replace(".bpf.c", ".bpf.o")
    # Built with the bundle's ISA, whatever the zone objects settled
    # on: one bundle, one kernel floor.
    e_compiled = _compile_one(files[e_src], bundle_dir, e_obj, isa)
    egress_meta = {
      "source": e_src,
      "object": e_obj if e_compiled else None,
      "program": emitter.EGRESS_TRACKER_PROG,
    }

  endpoints_meta = _manifest_endpoints(program, compiled_objects)
  l7_meta = l7park.manifest(program)
  l7_rules_json = l7ruleset.ruleset(program, source_text)
  if l7_meta is not None and l7_rules_json is not None:
    # What f-l7 decides by, beside the manifest (FWL_V04_SPEC.md §
    # Layer 7, "The ruleset f-l7 is given").
    l7_meta["ruleset"] = l7ruleset.FILE_NAME
  if l7_meta is not None:
    # Each holding zone's tc companion, built and reported as the egress
    # tracker is: fwd refuses a `null` rather than load a park whose
    # Fast Open SYNs and fail-closed resets nothing would answer.
    for zone, comp in l7_meta["companions"].items():
      built = _compile_one(files[comp["source"]], bundle_dir,
                           comp["object"], isa)
      if not built:
        comp["object"] = None
    guard = l7_meta.get("link_guard")
    if guard is not None and not _compile_one(
        files[guard["source"]], bundle_dir, guard["object"], isa):
      guard["object"] = None
    relabel = l7_meta.get("relabel")
    if relabel is not None and not _compile_one(
        files[relabel["source"]], bundle_dir, relabel["object"], isa):
      relabel["object"] = None
    lookup = l7_meta.get("terminate", {}).get("lookup")
    if lookup is not None and not _compile_one(
        files[lookup["source"]], bundle_dir, lookup["object"], isa):
      lookup["object"] = None
  # XDP NodePort acceleration: only where a zone asks, so every other
  # manifest is the one it was.
  accel_meta = accel.manifest(program, compiled_objects)
  if endpoints_meta is not None and accel_meta:
    endpoints_meta["accelerate"] = accel_meta
  sockets_meta = _manifest_sockets(program, files, bundle_dir, isa)

  manifest = {
    "version": "0.4",
    # The compiler that wrote this bundle: fwl's release, which is f's.
    # `version` above is the language and is the same on every bundle,
    # so it cannot say that a newer fwl would emit other objects. fwd
    # compares this with the fwl installed beside it when it starts,
    # and compiles the policy again where they differ, so a fix in the
    # emitted datapath is in force after an upgrade without a reload by
    # hand. A bundle without it was compiled before 0.18.2.
    "fwl_version": __version__,
    # The conntrack entries these objects write carry the marks fd's
    # GC chooses an idle timeout by (`opening`, `unreplied`:
    # emitter.CT_OPENING). fd gives a bundle without this key the one
    # short timeout TCP had before the marks: it cannot tell a SYN
    # nobody answered from a session.
    "ct_marks": 1,
    # The BPF ISA these objects were assembled for, and the kernel that
    # implies. `null` is clang's default and loads anywhere; "v4" needs
    # 6.6 for `gotol`, and on an older kernel the verifier rejects the
    # opcode with a message that names an instruction rather than a
    # cause. fd compares this against `uname -r` before the load, so an
    # operator gets a sentence instead.
    "bpf_isa": isa or None,
    "min_kernel": min_kernel,
    # Declared zones AND the implicit zone of a simple `@xdp(eth0)`
    # unit. The daemon derives every interface it attaches to from
    # this array; a program entry naming a zone the array does not
    # carry got no interfaces and was attached to none of them.
    "zones": _manifest_zones(program),
    "programs": programs_meta,
    # zone name -> the id its log events carry. The lookup table for
    # `fwl_log_events`, which is one ring for the whole bundle: a
    # record is (zone_id, rule_index), and a numeric id a consumer
    # cannot resolve to a name is no better than no id at all. It
    # ships with the bundle so the resolution needs nothing but the
    # artifact the events came from.
    "zone_ids": log_abi.zone_ids(emitter.emitting_zone_names(program)),
    "shared_pinned_maps": emitter.shared_pinned_map_names(files),
    # The pins fd may carry across a policy change; everything else
    # under its pin root is left over from a previous compilation and
    # is removed before the load. Taken from _MAP_KINDS so the decision
    # lives in one place and reaches the daemon without being restated.
    "persistent_maps": list(emitter.persistent_map_names(program)),
    # Present only when this policy reads conntrack at all. `fd`
    # attaches it to every interface the bundle attaches XDP to, and a
    # bundle that declares one and cannot attach it is a failed load —
    # see LoadZoneBundle. A bundle compiled before this field existed
    # has no tracker, and fd says so rather than assuming one.
    "egress_tracker": egress_meta,
    # The Layer 7 park (LAYER7_PHASE1.md milestone 1): which zones hold
    # flows for f-l7, and the maps f-l7 is handed. Only in a bundle that
    # holds any, so every other manifest is the one it was.
    **({"l7": l7_meta} if l7_meta is not None else {}),
    # IV-A4: the tc programs of the `endpoints` zones, which fd loads
    # with the bundle and attaches at runtime (`attach endpoint`) to as
    # many interfaces as it is asked to, one shared program per hook.
    # Not under `programs`, which is what fd attaches at load: an older
    # fd that does not know this key loads the XDP half and ignores it,
    # rather than trying to attach a tc object as XDP. `null` when the
    # policy declares no endpoints zone.
    "endpoints": endpoints_meta,
    # Socket-level Services: the cgroup programs fd attaches for the
    # node's own sockets (connect4, sendmsg4, recvmsg4, getpeername4).
    # Its own key, like `endpoints`, so an fd that does not know it
    # loads the rest and leaves the node's sockets untranslated, as
    # before. `null` when no endpoints zone has `sockets = host`.
    "sockets": sockets_meta,
    # The identity of the policy TEXT this bundle was compiled from,
    # so a box can be asked whether the `.fw` on disk is still the one
    # in the packet path. `null` when the caller built the bundle from
    # an AST and there is no file to name — an unknown source is a
    # state, not a reason to invent a digest.
    # TABLES.md: full names in the language, a short mapped id in the
    # kernel, and the mapping carried here so `fd` never re-derives it.
    **_manifest_tables(program),
    "policy_source": (
      rulemeta.source_identity(str(source), source_text)
      if source is not None and source_text is not None else None),
  }
  if assembled is not None:
    _place_in_files(manifest, assembled)
  (bundle_dir / "manifest.json").write_text(
    json.dumps(manifest, indent=2), encoding="utf-8"
  )
  if l7_rules_json is not None:
    (bundle_dir / l7ruleset.FILE_NAME).write_text(
      json.dumps(l7_rules_json, indent=2), encoding="utf-8")
  if geoip_payload is not None:
    (bundle_dir / "geoip.json").write_text(
      json.dumps(geoip_payload, indent=2), encoding="utf-8"
    )
  # Drop the scratch source compile_c leaves behind in the bundle dir.
  stray = bundle_dir / "fwl_prog.bpf.c"
  if stray.exists():
    stray.unlink()
  # Count what was compiled, not what was intended. When clang is
  # unavailable every entry gets `"object": null` and the bundle
  # cannot enforce anything, yet the sentence "wrote bundle: 2 zone
  # program(s)" read exactly the same as a successful compile —
  # `fd` refusing the bundle on load was the first anyone heard of it.
  built = sum(1 for p in programs_meta if p["object"] is not None)
  total = len(programs_meta)
  ep_programs = (endpoints_meta or {}).get("programs", [])
  ep_built = sum(1 for p in ep_programs if p["object"] is not None)
  if total or not ep_programs:
    click.echo(
      f"wrote bundle: {built}/{total} zone program(s) compiled to "
      f"{bundle_dir}"
    )
  else:
    click.echo(f"wrote bundle: endpoints only, to {bundle_dir}")
  if sockets_meta is not None:
    built_sock = sockets_meta["object"] is not None
    click.echo(
      f"sockets: {'compiled' if built_sock else 'NOT compiled'} "
      f"(cgroup connect4/sendmsg4/recvmsg4/getpeername4 for the node's "
      f"own sockets, zone '{sockets_meta['zone']}'), attached by `fd`"
    )
  if ep_programs:
    click.echo(
      f"endpoints: {ep_built}/{len(ep_programs)} tc program(s) compiled, "
      f"attached at runtime by `fd` (attach endpoint <ifname> "
      f"<identity>)"
    )
  for a in (endpoints_meta or {}).get("accelerate", []):
    if a["active"]:
      click.echo(
        f"accelerate: zone '{a['zone']}' XDP object "
        f"{'compiled' if a['object'] else 'NOT compiled'}, attached by "
        f"`fd` in driver mode with the zone's endpoint")
    else:
      click.echo(f"accelerate: zone '{a['zone']}' has no XDP object: "
                 f"{a['reason']}")
  if min_kernel:
    click.echo(
      f"note: built for BPF ISA {isa}, which needs kernel "
      f"{min_kernel} or newer. A zone in this policy is too large to "
      f"assemble with clang's default 16-bit branch offsets. `fd` "
      f"refuses the bundle on an older kernel rather than letting the "
      f"verifier reject an opcode it has never seen."
    )
  # What the rule count will cost, before it is paid. The compiler
  # knows the number and the operator has no other way to find out
  # short of measuring the box.
  for zp in program.programs:
    advice = splitter.advisory(zp)
    if advice:
      click.echo(f"note: zone {zp.zone_name!r}: {advice}", err=True)
  if ep_built < len(ep_programs):
    missing = [f"{p['zone']} {p['hook']}" for p in ep_programs
               if p["object"] is None]
    click.echo(
      f"warning: no compiled object for endpoint program(s) "
      f"{', '.join(missing)}. `fd` refuses a bundle that declares one "
      f"it cannot load.",
      err=True,
    )
  if built < total:
    missing = [p["zone"] for p in programs_meta if p["object"] is None]
    click.echo(
      f"warning: no compiled object for zone(s) "
      f"{', '.join(missing)} — clang is unavailable, or refused the "
      f"generated C even with the widest instruction set. This "
      f"bundle cannot be loaded; `fd` will refuse it.",
      err=True,
    )


@main.command()
@click.argument("source", type=click.Path(exists=True, path_type=Path))
@click.argument("pkt_file", type=click.Path(exists=True, path_type=Path))
@click.option("--sni", default=None,
              help="The server name the client's TLS ClientHello carries.")
@click.option("--host", "http_host", default=None,
              help="The Host of the client's first HTTP request.")
@click.option("--alpn", multiple=True,
              help="A protocol the ClientHello offers (repeatable).")
@click.option("--ech", is_flag=True, default=False,
              help="The ClientHello offers Encrypted Client Hello.")
def interpret(source: Path, pkt_file: Path, sni: str | None,
              http_host: str | None, alpn: tuple[str, ...],
              ech: bool) -> None:
  """Run SOURCE against the packet in PKT_FILE via the AST interpreter.

  Prints the verdict and what decided it. The case's own `source_fw:`,
  if it has one, is ignored: SOURCE is the policy.

  When the packet opens a connection its block holds for f-l7 (a Layer
  7 rule's ports), a second line `l7: {...}` says so in JSON: the rules
  whose answer depends on the name and what decides otherwise; with
  `--sni`, `--host`, `--alpn` or `--ech`, the rule f-l7 decides by,
  which is then the verdict on the first line.
  """
  text, assembled = _read_policy(source)
  _analyze(text, assembled)
  try:
    case = pkt.load(pkt_file, source_fw=text)
  except (ValueError, KeyError) as exc:
    click.echo(f"error: {pkt_file}: {exc}", err=True)
    sys.exit(1)
  case = dataclasses.replace(case, source_fw=text)
  if case.sequence:
    click.echo(
      f"error: {pkt_file} is a sequence; `fwl interpret` runs one "
      f"packet. Run it with `fwl test --source {source} {pkt_file}`.",
      err=True)
    sys.exit(1)
  try:
    block, result = runner.interpret_case(case)
  except ValueError as exc:
    click.echo(f"error: {pkt_file}: {exc}", err=True)
    sys.exit(1)
  given = l7_explain.facts(sni=sni, host=http_host, alpn=alpn, ech=ech)
  l7_out = l7_explain.explain(
    block, case.packet.fields, result, text, given,
    table_data=case.table_data or None,
    locate=assembled.locate if assembled is not None else None)
  if l7_out is not None and l7_out["decision"] is not None:
    click.echo(l7_explain.verdict_line(l7_out))
  else:
    click.echo(f"{result.action.value} "
               f"({decided_label(block, result, assembled)})")
  if l7_out is not None:
    import json
    click.echo("l7: " + json.dumps(l7_out, sort_keys=True))
  elif given is not None:
    # Asked about a name, and nothing here reads one: said, so a
    # verdict is not taken for a decision by name.
    click.echo("l7: " + '{"held": false}')


def decided_label(program: ast.Program, result, assembled=None) -> str:
  """What decided an interpreter verdict, in the words of the source:
  the rule (its index in its block and its line) or the default. In a
  policy directory the line is its file's: `at line 2 of
  zones/wan.fw`."""
  zp = program.programs[0] if program.programs else None
  where = f"zone {zp.zone_name}, " if zp and zp.zone_name else ""

  def at(line: int) -> str:
    if assembled is None:
      return f"at line {line}"
    name, in_file = assembled.locate(line)
    return f"at line {in_file} of {name}"

  if result.decided_by == "rule" and result.rule is not None:
    rules = zp.rules if zp else program.rules
    rule = rules[result.rule]
    return (f"{where}rule {result.rule} {at(rule.span.line)}: "
            f"{rule.action.value}")
  if result.decided_by == "default":
    default = zp.default if zp else program.default
    return (f"{where}default {default.action.value} "
            f"{at(default.span.line)}")
  if result.decided_by == "fallthrough":
    return f"{where}no rule matched and there is no default"
  if result.decided_by == "prelude":
    return f"{where}not IP: passed before the rules"
  return f"{where}decided by {result.decided_by or 'the program'}"


@main.command()
@click.argument(
  "directory", type=click.Path(exists=True, path_type=Path)
)
@click.option(
  "--source", "source", type=click.Path(exists=True, path_type=Path),
  default=None,
  help="The policy every case without its own `source_fw:` runs "
       "against, e.g. /etc/f/rules.fw, or a policy directory such as "
       "/etc/f/policy.",
)
def test(directory: Path, source: Path | None) -> None:
  """Run the .pkt cases under DIRECTORY (or one .pkt file) through all
  three oracles."""
  source_fw = None
  if source is not None:
    source_fw, assembled = _read_policy(source)
    try:
      analyzer.analyze(_parse(source_fw, assembled))
    except FwlException as exc:
      error = exc.error
      if assembled is not None:
        error = policydir.locate_error(error, assembled)
      click.echo(f"{source}: {error.format()}", err=True)
      sys.exit(1)
  results = runner.run_directory(directory, source_fw=source_fw)
  if not results:
    click.echo(f"error: no .pkt cases under {directory}", err=True)
    sys.exit(1)
  click.echo(runner.format_results(results))
  if not all(r.passed for r in results):
    sys.exit(1)


@main.command()
@click.argument("source", type=click.Path(exists=True, dir_okay=False,
                                          path_type=Path))
@click.argument("directory", type=click.Path(path_type=Path),
                required=False)
@click.option("--json", "as_json", is_flag=True,
              help="Print the files as one JSON object of name to text "
                   "instead of writing them.")
def split(source: Path, directory: Path | None, as_json: bool) -> None:
  """Write the one-file policy SOURCE as the policy directory DIRECTORY:
  main.fw, which imports zones/<zone>.fw for each zone, and those
  files. Comments and order are kept exactly, so
  `fwl join DIRECTORY` is SOURCE byte for byte and both compile to the
  same program."""
  import json
  text = source.read_text(encoding="utf-8")
  try:
    files = policydir.split(text)
  except FwlException as exc:
    click.echo(exc.error.format(), err=True)
    sys.exit(1)
  if as_json:
    click.echo(json.dumps(files, indent=1))
    return
  if directory is None:
    click.echo("error: name the directory to write, or ask for --json",
               err=True)
    sys.exit(1)
  if directory.exists() and any(directory.iterdir()):
    click.echo(f"error: {directory} is not empty", err=True)
    sys.exit(1)
  policydir.write_dir(directory, files)
  click.echo(f"wrote {len(files)} file(s) to {directory}: "
             f"{', '.join(policydir.order(files))}")


@main.command()
@click.argument("directory", type=click.Path(exists=True, file_okay=False,
                                             path_type=Path))
@click.option("-o", "--output", type=click.Path(path_type=Path,
                                                dir_okay=False),
              default=None, help="Write the file here instead of stdout.")
def join(directory: Path, output: Path | None) -> None:
  """The policy directory DIRECTORY as one file: main.fw with each
  import line replaced by the file it names."""
  _, assembled = _read_policy(directory)
  if output is None:
    click.echo(assembled.text, nl=False)
  else:
    output.write_text(assembled.text, encoding="utf-8")


@main.command("upgrade-policy")
@click.option("--config", "config", type=click.Path(path_type=Path),
              default=policy_upgrade.DEFAULT_CONFIG, show_default=True,
              help="fwd's fd.yaml, whose `watch.source` is the policy.")
@click.option("--source", "source", type=click.Path(path_type=Path),
              default=None, help="The policy (a file or a policy "
              "directory) instead of the one --config names.")
@click.option("--update-state", "state", type=click.Path(path_type=Path),
              default=policy_upgrade.UPDATE_STATE, show_default=True,
              help="f-update's state: nothing is changed while an "
              "update waits to be confirmed.")
def upgrade_policy(config: Path, source: Path | None, state: Path) -> None:
  """Rewrite the management lines 0.17.0's firstboot wrote.

  `allow if pkt.proto == tcp and pkt.dst_port == 22` (and 443), exactly
  as written, above a `masquerade` in an @xdp block, become `allow if
  pkt.to_box and ...`. Every other line stays. The policy is compiled as
  rewritten first and left alone if it does not compile; each changed
  file is kept beside it as `<name>.before-0.18`. Says one line for each
  change, and nothing when there is nothing to change. Exits 0 unless
  the policy had such lines and could not be rewritten.
  """
  result = policy_upgrade.run(config=config, source=source, state=state)
  for line in result.said:
    click.echo(line)
  sys.exit(1 if result.refused else 0)


@main.command()
def version() -> None:
  """Print the FWL compiler version."""
  click.echo(__version__)
