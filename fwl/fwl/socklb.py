"""Socket-level Services: the reference model, and its corpus format.

`endpoints <zone> { services = <table> sockets = host }` translates the
zone's frontends for the node's own sockets at connect and sendmsg time
(`emitter.emit_socket_object`). This module is what the socket programs
are held to: the same choice computed in Python from the same tables,
with `service_lb` -- the one definition the per-packet path and `fd`
are held to as well -- doing the selection.

The model is a mirror of the emitted C, step by step, and like the
interpreter it writes state: each socket's remembered backend
(`fwl_sock_fwd`), the reverse entries recvmsg and getpeername read
(`fwl_sock_rev`), and the stats. What it needs from the kernel to
predict a choice exactly is what the program reads at its hook: the
socket's cookie and the address and port it was bound to then. The
oracle reports both for every socket it makes.

The flow the socket path hashes is the socket's as the socket knows it
at the hook (see the emitter's comment): its bound address, or a
sendmsg's source; its bound port, or -- for a port the kernel has not
chosen yet -- a stand-in drawn from the cookie. For a socket bound
before it connects that is the 5-tuple its packets will carry, and the
choice is the per-packet path's for that tuple: the property
`tests/unit/test_socklb.py` holds across both paths on BPF.

A corpus case (`tests/corpus/36_socklb/*.sock`) is YAML:

    name: "..."
    source_fw: |            # a policy with `sockets = host`
      ...
    table_data:             # the frontend and backend tables, as fd
      services: [...]       # holds them
      svc_backends: [...]
    steps:
      - op: connect         # connect | sendto
        proto: tcp          # tcp | udp
        dst: 10.96.0.10:80
        bind: 10.0.0.1:40000   # optional: bound before the op
        socket: a           # optional: a name, to use one socket again
        netns: other        # optional: a socket in another namespace
        expect:
          backend: 10.244.0.20:8080   # or a list, or "any"
          peer: 10.96.0.10:80         # getpeername after a connect
          from: 10.96.0.10:80         # recvfrom's address after sendto
          refused: true               # EPERM: no backend
          untranslated: true          # left alone (no route here)
      - table_add: {svc_backends: ["1/10.244.0.23:8080"]}
      - table_del: {svc_backends: ["1/10.244.0.20:8080"]}
      - advance: 20         # seconds pass (ClientIP affinity timeouts)
    state:                  # optional: affinity entries as the case
      aff:                  # starts, as a `.pkt`'s state.services.aff
        - {number: 1, client: 10.0.0.1, backend: 10.244.0.20:8080,
           gen: 0, age: 5}
    expected:
      sock_stats: {connect: 1, selected: 1, reversed: 1}

The model and the kernel must agree on every step (the backend each
socket reached, what it read back, refusals) and on the stats; both
must satisfy the case's own `expect`s.

IPv6: a policy whose sockets zone names `services6` has the IPv6
programs too (connect6, sendmsg6, recvmsg6, getpeername6). A step's
`dst`, `bind` and `expect` addresses are then written in brackets,
`[fd00:96::10]:80`, and the step runs on an IPv6 socket; the tables are
the `service6` / `backend6` ones. An IPv6 address is an
`ipaddress.IPv6Address` in an endpoint tuple, as in `service_lb`'s
flows, so the two families never meet.
"""

from __future__ import annotations

import dataclasses
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import service_lb
from . import table_entries

PROTOS = service_lb.PROTOS

# `fwl_sock_stats` slot names, as `emitter.sock_stat_names` reads them.
STAT_NAMES = ("connect", "sendmsg", "selected", "no_backend", "reversed",
              "other_netns")


def _ip(text: str) -> int:
  return int(ipaddress.IPv4Address(text))


def parse_endpoint(text: str) -> tuple[int, int]:
  """`"<address>:<port>"` -> (host-order address, port)."""
  return service_lb.parse_endpoint(text)


def endpoint_text(ep: tuple) -> str:
  """(address, port) -> `"<address>:<port>"`, or `"[<address>]:<port>"`
  for an IPv6 one."""
  if isinstance(ep[0], ipaddress.IPv6Address):
    return f"[{ep[0]}]:{ep[1]}"
  return f"{ipaddress.IPv4Address(ep[0])}:{ep[1]}"


def is_v6(ep: tuple | None) -> bool:
  """Whether an endpoint tuple is IPv6."""
  return ep is not None and isinstance(ep[0], ipaddress.IPv6Address)


def standin_port(cookie: int) -> int:
  """The port an unbound socket's flow is hashed with: the kernel has
  not chosen one yet at connect4. The emitter's `fwl_sock_flow`."""
  folded = (cookie ^ (cookie >> 32)) & 0xFFFFFFFF
  return service_lb.mix32(folded) & 0xFFFF


@dataclass
class SocketFacts:
  """What a socket program reads at its hook, as the oracle saw it."""
  cookie: int
  # The bound address and port at the hook: (0, 0) for an unbound
  # socket's connect; a UDP socket's sendto is autobound first, so its
  # port is known and its address is 0 unless bound. An IPv6 socket's
  # address is an IPv6Address.
  src: Any = 0
  sport: int = 0
  # Whether the socket is in the namespace the programs translate.
  host: bool = True


@dataclass
class Outcome:
  """One socket operation's result, in the terms both oracles report."""
  # "translated", "refused" (EPERM, no backend) or "untranslated".
  verdict: str
  # The backend the socket reached, or None.
  backend: tuple[int, int] | None = None
  # What the application reads back for its peer: getpeername after a
  # connect, recvfrom's address after a sendto. None when not asked.
  seen: tuple[int, int] | None = None

  def describe(self) -> str:
    """A one-line form for a diff."""
    be = endpoint_text(self.backend) if self.backend else "-"
    seen = endpoint_text(self.seen) if self.seen else "-"
    return f"{self.verdict} backend={be} seen={seen}"


@dataclass
class Tables:
  """The frontend and backend tables, as `fd` would hold them."""
  # (vip, port, proto) -> (number, affinity); an IPv6 vip is an
  # IPv6Address.
  frontends: dict[tuple, tuple[int, bool]] = field(default_factory=dict)
  # number -> {Backend}
  backends: dict[int, set] = field(default_factory=dict)
  # number -> {Backend6}: the `backend6` table's own numbers.
  backends6: dict[int, set] = field(default_factory=dict)
  # number -> ClientIP affinity timeout in seconds (`kind = affinity`).
  timeouts: dict[int, int] = field(default_factory=dict)
  # The families whose frontend table names an affinity table: only
  # their programs keep affinity state at all.
  affinity_families: set = field(default_factory=set)

  def apply(self, table: str, kind: str, rows: list[str], add: bool):
    """A `table_add` / `table_del` of rows of the `kind` table."""
    v6 = kind in ("service6", "backend6")
    if kind == "affinity":
      for text in rows:
        if add:
          ent = table_entries.parse(kind, "seconds", text)
          self.timeouts[ent.key] = ent.value
        else:
          self.timeouts.pop(table_entries.parse_key(kind, text), None)
      return
    for text in rows:
      ent = table_entries.parse(kind, kind in ("service", "service6"),
                                text)
      if kind in ("service", "service6"):
        vip, port, proto = ent.key
        if v6:
          vip = ipaddress.IPv6Address(vip)
        if add:
          self.frontends[(vip, port, proto)] = (
            ent.value & service_lb.NUMBER_MAX,
            bool(ent.value & service_lb.AFFINITY_FLAG))
        else:
          self.frontends.pop((vip, port, proto), None)
      else:
        number, ip, port = ent.key
        groups = self.backends6 if v6 else self.backends
        group = groups.setdefault(number, set())
        b = (service_lb.Backend6 if v6 else service_lb.Backend)(ip, port)
        if add:
          group.add(b)
        else:
          group.discard(b)
          if not group:
            del groups[number]

  def selection(self, number: int, slots: int, v6: bool = False) -> list:
    """The selection table `fd` derives for `number`."""
    groups = self.backends6 if v6 else self.backends
    return service_lb.population(groups.get(number, ()), slots)


class Model:
  """The socket programs, in Python, with the state they write."""

  def __init__(self, tables: Tables, slots: int, slots6: int = 0):
    self.tables = tables
    self.slots = slots
    self.slots6 = slots6
    # (cookie, vip, vport, proto) -> (ip, port, number)
    self.fwd: dict[tuple, tuple] = {}
    # (cookie, ip, port, proto) -> (vip, vport)
    self.rev: dict[tuple, tuple] = {}
    # (number, client) -> service_lb.Affine: `fwl_svc_aff`, shared with
    # the per-packet translation.
    self.aff: dict[tuple, service_lb.Affine] = {}
    self.stats = {n: 0 for n in STAT_NAMES}

  def _bump(self, name: str) -> None:
    self.stats[name] += 1

  def translate(self, facts: SocketFacts, proto: int, dst: tuple[int, int],
                send: bool) -> Outcome:
    """connect4 (`send` False) or sendmsg4 (`send` True); connect6 and
    sendmsg6 for an IPv6 `dst`."""
    vip, vport = dst
    v6 = is_v6(dst)
    front = self.tables.frontends.get((vip, vport, proto))
    if front is None:
      return Outcome("untranslated")
    if not facts.host:
      self._bump("other_netns")
      return Outcome("untranslated")
    number, affinity = front
    fkey = (facts.cookie, vip, vport, proto)
    have = self.fwd.get(fkey)
    alive = (self.tables.backends6 if v6
             else self.tables.backends).get(number, set())
    be_cls = service_lb.Backend6 if v6 else service_lb.Backend
    stateful = affinity and (6 if v6 else 4) in self.tables.affinity_families
    if (have is not None and have[2] == number
        and be_cls(int(have[0]), have[1]) in alive):
      be = (have[0], have[1])
      if stateful:
        service_lb.affine_touch(self.aff, number, facts.src, be[0], be[1])
    else:
      sport = facts.sport or standin_port(facts.cookie)
      table = self.tables.selection(number,
                                    self.slots6 if v6 else self.slots, v6)
      timeout = self.tables.timeouts.get(number) if stateful else None
      if timeout is None:
        chosen = service_lb.select(table, int(facts.src), int(vip), sport,
                                   vport, proto, affinity)
      else:
        chosen = service_lb.affine_select(
          self.aff, number, facts.src, timeout, table,
          {be_cls(b.ip, b.port) for b in alive}, vip, vport, proto)
      if chosen is None:
        self._bump("no_backend")
        return Outcome("refused")
      be = ((ipaddress.IPv6Address(chosen.ip) if v6 else chosen.ip),
            chosen.port)
      self.fwd[fkey] = (be[0], be[1], number)
      self._bump("selected")
    self.rev[(facts.cookie, be[0], be[1], proto)] = (vip, vport)
    self._bump("sendmsg" if send else "connect")
    return Outcome("translated", backend=be)

  def unxlate(self, cookie: int, proto: int,
              addr: tuple[int, int]) -> tuple[int, int]:
    """recvmsg4 / getpeername4: what `addr` reads as for the socket."""
    got = self.rev.get((cookie, addr[0], addr[1], proto))
    if got is None:
      return addr
    self._bump("reversed")
    return got


# --- The corpus format ------------------------------------------------


@dataclass
class Step:
  """One step of a case: a socket operation or a table change."""
  op: str
  proto: int = 0
  dst: tuple[int, int] | None = None
  bind: tuple[int, int] | None = None
  socket: str | None = None
  netns: str = "host"
  expect: dict = field(default_factory=dict)
  tables: dict[str, list[str]] = field(default_factory=dict)
  # An `advance` step: the seconds that pass.
  seconds: float = 0.0


@dataclass
class Case:
  """A `.sock` case."""
  path: Path
  name: str
  source_fw: str
  table_data: dict[str, list[str]]
  steps: list[Step]
  expected: dict
  # `state.aff`: affinity entries as the case starts.
  affinity_seed: dict = field(default_factory=dict)


_OP_KEYS = {"op", "proto", "dst", "bind", "socket", "netns", "expect"}
_EXPECT_KEYS = {"backend", "peer", "from", "refused", "untranslated"}


def load(path: Path) -> Case:
  """Read a `.sock` case, refusing anything it does not know."""
  raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
  where = str(path)
  if not isinstance(raw, dict):
    raise ValueError(f"{where}: not a mapping")
  unknown = set(raw) - {"name", "source_fw", "table_data", "steps",
                        "expected", "state"}
  if unknown:
    raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
  steps = []
  for i, s in enumerate(raw.get("steps") or ()):
    at = f"{where}: steps[{i}]"
    if not isinstance(s, dict):
      raise ValueError(f"{at}: not a mapping")
    if "advance" in s:
      if len(s) != 1 or isinstance(s["advance"], bool) or not isinstance(
          s["advance"], (int, float)) or s["advance"] < 0:
        raise ValueError(f"{at}: an advance step is `advance: <seconds>`")
      steps.append(Step(op="advance", seconds=float(s["advance"])))
      continue
    if "table_add" in s or "table_del" in s:
      if len(s) != 1:
        raise ValueError(f"{at}: a table step has one key")
      op, tables = next(iter(s.items()))
      steps.append(Step(op=op, tables={
        k: list(v) for k, v in (tables or {}).items()}))
      continue
    if set(s) - _OP_KEYS:
      raise ValueError(f"{at}: unknown keys {sorted(set(s) - _OP_KEYS)}")
    if s.get("op") not in ("connect", "sendto"):
      raise ValueError(f"{at}: op is connect or sendto")
    if s.get("proto") not in PROTOS:
      raise ValueError(f"{at}: proto is tcp or udp")
    if s["op"] == "sendto" and s["proto"] != "udp":
      raise ValueError(f"{at}: sendto is a UDP operation")
    expect = dict(s.get("expect") or {})
    if set(expect) - _EXPECT_KEYS:
      raise ValueError(f"{at}: unknown expect keys "
                       f"{sorted(set(expect) - _EXPECT_KEYS)}")
    if s.get("netns", "host") not in ("host", "other"):
      raise ValueError(f"{at}: netns is host or other")
    steps.append(Step(
      op=s["op"], proto=PROTOS[s["proto"]],
      dst=parse_endpoint(s["dst"]),
      bind=parse_endpoint(s["bind"]) if s.get("bind") else None,
      socket=s.get("socket"), netns=s.get("netns", "host"),
      expect=expect))
  state = raw.get("state") or {}
  if not isinstance(state, dict) or set(state) - {"aff"}:
    raise ValueError(f"{where}: state holds aff only")
  seed = (service_lb.parse_affinity(state["aff"], f"{where}: state.aff",
                                    seed=True)
          if state.get("aff") is not None else {})
  return Case(path=Path(path), name=str(raw.get("name", path)),
              source_fw=str(raw.get("source_fw", "")),
              table_data={k: list(v) for k, v in
                          (raw.get("table_data") or {}).items()},
              steps=steps, expected=dict(raw.get("expected") or {}),
              affinity_seed=seed)


def check_expect(step: Step, out: Outcome) -> list[str]:
  """Where `out` breaks the step's own `expect`; empty when it holds."""
  e = step.expect
  bad = []
  if e.get("refused") and out.verdict != "refused":
    bad.append(f"expected refused, got {out.describe()}")
  if e.get("untranslated") and out.verdict != "untranslated":
    bad.append(f"expected untranslated, got {out.describe()}")
  want = e.get("backend")
  if want is not None and want != "any":
    allowed = [want] if isinstance(want, str) else list(want)
    got = endpoint_text(out.backend) if out.backend else None
    if got not in allowed:
      bad.append(f"expected backend in {allowed}, got {out.describe()}")
  if want == "any" and out.verdict != "translated":
    bad.append(f"expected a backend, got {out.describe()}")
  for key in ("peer", "from"):
    if key in e:
      got = endpoint_text(out.seen) if out.seen else None
      if got != e[key]:
        bad.append(f"expected {key} {e[key]}, got {out.describe()}")
  return bad


def run_model(case_tables: Tables, slots: int, steps: list[Step],
              facts: list[SocketFacts | None],
              kinds: dict[str, str],
              slots6: int = 0,
              affinity_seed: dict | None = None,
              ) -> tuple[list[Outcome | None], dict]:
  """The model over a case, given the facts the kernel run reported
  for each operation step (None for a table or advance step).

  `kinds` maps a table name to its kind (`service` / `backend`).
  Returns each step's outcome and the stats.
  """
  model = Model(case_tables, slots, slots6)
  model.aff = {k: dataclasses.replace(v)
               for k, v in (affinity_seed or {}).items()}
  outs: list[Outcome | None] = []
  for step, f in zip(steps, facts):
    if step.op == "advance":
      service_lb.age_affinity(model.aff, step.seconds)
      outs.append(None)
      continue
    if step.op in ("table_add", "table_del"):
      for name, rows in step.tables.items():
        case_tables.apply(name, kinds[name], rows,
                          step.op == "table_add")
      outs.append(None)
      continue
    out = model.translate(f, step.proto, step.dst, step.op == "sendto")
    if out.verdict == "translated":
      # The application reads the backend back through the reverse
      # program: getpeername after connect, recvfrom after sendto.
      out.seen = model.unxlate(f.cookie, step.proto, out.backend)
    outs.append(out)
  return outs, model.stats


def tables_from(table_data: dict[str, list[str]],
                kinds: dict[str, str],
                affinity_families=()) -> Tables:
  """The case's starting tables. `affinity_families`: the families
  (4, 6) whose frontend table names an affinity table."""
  t = Tables(affinity_families=set(affinity_families))
  for name, rows in table_data.items():
    if name in kinds:
      t.apply(name, kinds[name], rows, True)
  return t


def facts_from(report: dict[str, Any], step: Step) -> SocketFacts:
  """The facts a kernel run reported for an operation step."""
  if step.op == "connect":
    src, sport = report.get("pre", (0, 0))
  else:
    src, sport = report.get("post", (0, 0))
  if is_v6(step.dst):
    src = ipaddress.IPv6Address(int(src))
  return SocketFacts(cookie=int(report["cookie"]), src=src, sport=sport,
                     host=step.netns == "host")


# --- Running a case through both oracles -------------------------------


@dataclass
class CaseResult:
  """A case's verdict: what disagreed, and what each oracle said."""
  failures: list[str]
  kernel: list[Outcome | None]
  model: list[Outcome | None]
  kernel_stats: dict[str, int]
  model_stats: dict[str, int]


@dataclass
class _SeedOnly:
  """What `runner._service_flow_init` reads of a case: no flows, and
  the affinity entries a `.sock` case starts with."""
  affinity_seed: dict
  service_seed: tuple = ({}, {})


def kernel_outcome(report: dict) -> Outcome:
  """An oracle report in the model's terms."""
  backend = (parse_endpoint(report["backend"])
             if report.get("backend") else None)
  seen = parse_endpoint(report["seen"]) if report.get("seen") else None
  return Outcome(report["verdict"], backend=backend, seen=seen)


def _map_writes(before: dict, after: dict) -> dict:
  """The map writes that take `before` to `after` ({map: {k: v}})."""
  out: dict[str, dict[str, str | None]] = {}
  for name in set(before) | set(after):
    b, a = before.get(name, {}), after.get(name, {})
    w = {k.hex(): v.hex() for k, v in a.items() if b.get(k) != v}
    w.update({k.hex(): None for k in b if k not in a})
    if w:
      out[name] = w
  return out


def zone_tables(program, zone) -> tuple[dict[str, str], int, int]:
  """The sockets zone's tables: name -> kind for its frontend, backend
  and affinity tables (both families), and the IPv4 and IPv6 slot
  counts (0 for a family the zone does not translate)."""
  decls = {t.name: t for t in program.tables}
  kinds = {zone.services.resolved: "service",
           zone.backends.resolved: "backend"}
  slots = decls[zone.services.resolved].slots
  slots6 = 0
  if zone.services6 is not None:
    kinds[zone.services6.resolved] = "service6"
    kinds[zone.backends6.resolved] = "backend6"
    slots6 = decls[zone.services6.resolved].slots
  for ref in affinity_refs(zone).values():
    kinds[ref.resolved] = "affinity"
  return kinds, slots, slots6


def affinity_refs(zone) -> dict:
  """Family (4, 6) -> the affinity table its frontend table names."""
  out = {}
  for fam, ref in ((4, zone.affinity), (6, zone.affinity6)):
    if ref is not None and ref.name:
      out[fam] = ref
  return out


def run_case(case: Case, c_source: str | None = None) -> CaseResult:
  """Run `case` through the kernel (`sock_oracle`) and the model, and
  compare them with each other and with the case's expectations.

  `c_source` replaces the emitted socket object (a planted defect).
  Raises `bpf_runner.BpfUnavailable` when the kernel oracle cannot run.
  """
  from . import analyzer
  from . import emitter
  from . import parser
  from . import runner
  from . import sock_oracle

  program = analyzer.analyze(parser.parse(case.source_fw))
  zone = analyzer.socket_zone(program)
  if zone is None:
    raise ValueError(f"{case.path}: no endpoints zone has sockets = host")
  kinds, slots, slots6 = zone_tables(program, zone)
  if c_source is None:
    c_source = emitter.emit_socket_object(program, pinned=False)

  def maps_for(data):
    m = runner._build_table_map_init(program, data)
    m.update(runner._service_lb_init(program, data))
    return m

  data = {k: list(v) for k, v in case.table_data.items()}
  init = maps_for(data)
  current = init
  seeds = runner._service_flow_init(
    c_source, _SeedOnly(case.affinity_seed))
  init = {**init, **seeds}
  wire: list[dict] = []
  backends: set[str] = set()
  addresses: set[str] = set()

  def note_backends(rows, v6=False):
    for text in rows:
      _n, ip, port = table_entries.parse_backend_key(text, v6)
      backends.add(endpoint_text(
        (ipaddress.IPv6Address(ip) if v6 else ip, port)))

  note_backends(data.get(zone.backends.resolved, ()))
  if zone.backends6 is not None:
    note_backends(data.get(zone.backends6.resolved, ()), True)
  for step in case.steps:
    if step.op == "advance":
      ns = int(step.seconds * 1e9)
      wire.append({"age": {m: ns for m in (emitter.SVC_AFF_MAP,
                                           emitter.SVC6_AFF_MAP)}})
      continue
    if step.op in ("table_add", "table_del"):
      for name, rows in step.tables.items():
        have = data.setdefault(name, [])
        if step.op == "table_add":
          keys = {table_entries.split(r)[0] for r in rows}
          have[:] = [r for r in have
                     if table_entries.split(r)[0] not in keys] + rows
          if name == zone.backends.resolved:
            note_backends(rows)
          if (zone.backends6 is not None
              and name == zone.backends6.resolved):
            note_backends(rows, True)
        else:
          gone = {table_entries.split(r)[0] for r in rows}
          have[:] = [r for r in have
                     if table_entries.split(r)[0] not in gone]
      nxt = maps_for(data)
      wire.append({"writes": _map_writes(current, nxt)})
      current = nxt
      continue
    if step.bind:
      addresses.add(endpoint_text(step.bind).rsplit(":", 1)[0].strip("[]"))
    wire.append({
      "op": step.op,
      "proto": "tcp" if step.proto == PROTOS["tcp"] else "udp",
      "dst": endpoint_text(step.dst),
      "bind": endpoint_text(step.bind) if step.bind else None,
      "socket": step.socket, "netns": step.netns})

  run = sock_oracle.run(c_source, init, wire, sorted(backends),
                        sorted(addresses))
  kernel = [kernel_outcome(r) if r is not None else None
            for r in run.reports]
  facts = [facts_from(r, s) if r is not None else None
           for r, s in zip(run.reports, case.steps)]
  model, model_stats = run_model(
    tables_from(case.table_data, kinds, affinity_refs(zone)), slots,
    case.steps, facts, kinds, slots6, case.affinity_seed)

  failures: list[str] = []
  for i, (step, k, m) in enumerate(zip(case.steps, kernel, model)):
    if k is None:
      continue
    if (k.verdict, k.backend, k.seen) != (m.verdict, m.backend, m.seen):
      failures.append(f"step {i}: kernel {k.describe()} != model "
                      f"{m.describe()}")
    for why in check_expect(step, k):
      failures.append(f"step {i}: kernel: {why}")
    for why in check_expect(step, m):
      failures.append(f"step {i}: model: {why}")
  kstats = {k: v for k, v in run.stats.items() if v}
  mstats = {k: v for k, v in model_stats.items() if v}
  if kstats != mstats:
    failures.append(f"stats: kernel {kstats} != model {mstats}")
  want = case.expected.get("sock_stats")
  if want is not None and dict(want) != kstats:
    failures.append(f"stats: expected {dict(want)}, kernel {kstats}")
  return CaseResult(failures, kernel, model, kstats, mstats)
