"""Three-oracle test runner.

For each `.pkt` file: load, parse the embedded `source_fw`, evaluate
through the AST interpreter, compile and execute via BPF_PROG_RUN,
compare both to the file's `expected:` block. Reports per-oracle
pass/fail with diffs.

Methodology reference: docs/F_DEVELOPMENT_METHODOLOGY.md:132-181.
"""
from __future__ import annotations
import ipaddress
import re
import dataclasses
import struct
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import (
  accel, accel_oracle,
  analyzer, ast, bpf_runner, drop_abi, emitter, endpoint_oracle,
  flow_abi,
  handoff_oracle,
  l3_oracle,
  interpreter, l7_abi, l7_bench, l7_standin, log_abi,
  tunnel_oracle,
  netns_oracle,
  parser, pkt, service_lb, table_entries,
)
from . import endpoint_addrs as ep_addrs
from . import topology as topo
from .errors import FwlException


_EXPECTED_TO_XDP = {
  "allow": interpreter.XdpAction.PASS,
  "drop": interpreter.XdpAction.DROP,
  "pass": interpreter.XdpAction.PASS,
  "none": interpreter.XdpAction.PASS,
  # v0.4 § 6.3: `redirect to <zone>` returns XDP_REDIRECT.
  "redirect": interpreter.XdpAction.REDIRECT,
  # A `reject` that answered: the frame comes back as a TCP RST or an
  # ICMP unreachable (`expected.output_packet` says which). One that
  # did not answer is `drop`.
  "reject": interpreter.XdpAction.TX,
}


# What a test case calls each action (`expected.bpf_action`): failures
# are said in the words the case was written in, whichever hook ran.
_ACTION_WORDS = {
  interpreter.XdpAction.PASS: "allow",
  interpreter.XdpAction.DROP: "drop",
  interpreter.XdpAction.REDIRECT: "redirect",
  interpreter.XdpAction.TX: "reject",
}


def _word(action) -> str:
  """An action as a test case writes it: allow, drop or redirect."""
  return _ACTION_WORDS.get(action, getattr(action, "value", str(action)))


def _zone_program(program: ast.Program, ingress_zone: str | None,
                  hook: str = ast.HOOK_XDP):
  """Select the block a packet meets (v0.4 § 6, IV-A4).

  Returns a single-program `ast.Program` wrapping the chosen
  ZoneProgram so every downstream consumer (emit, evaluate_full,
  program.rules/.hook) works uniformly. `ingress_zone is None` keeps
  the whole program (the first/only block evaluates — the degenerate
  single-zone case) for an XDP case; a tc case with no zone takes the
  first block of its hook.

  `hook` picks between the blocks of one zone: an endpoints zone has a
  `@tc_ingress` and a `@tc_egress` block, and a case names which one it
  is about. A case that names a hook the unit has no block for is an
  error, never a silent fall back to another program.
  """
  if ingress_zone is None and hook == ast.HOOK_XDP:
    return program
  for zp in program.programs:
    if zp.hook.kind != hook:
      continue
    if ingress_zone is None or zp.zone_name == ingress_zone:
      # Carry the unit's helper defs (v0.4 § 6.5): a per-zone body may
      # call a shared helper, so the emitter and interpreter both need
      # them even when we isolate one @xdp block.
      # Tables come along for the same reason helpers do: they are a
      # property of the unit, not of an @xdp block, and a zone
      # isolated without them would emit no trie for a rule that
      # matches against one.
      return ast.Program(
        programs=[zp], zones=program.zones, helpers=program.helpers,
        tables=program.tables, table_aliases=program.table_aliases,
        endpoints=program.endpoints,
        source_sha256=program.source_sha256,
      )
  raise ValueError(
    f"ingress_zone {ingress_zone!r} matches no @{hook} block"
  )


def _endpoint_map_init(c_source: str, ident) -> dict:
  """The `fwl_endpoints` seed for a tc case (IV-A4).

  `fd` writes the identity under the ifindex of the endpoint's veth;
  under BPF_PROG_TEST_RUN the program runs on loopback, so the oracle
  writes it under that ifindex instead. Nothing when the object reads
  no `pkt.endpoint` (it declares no map) or the case gives no identity
  (an interface with no entry).
  """
  if ident is None or f"{emitter.ENDPOINT_MAP} SEC" not in c_source:
    return {}
  return {emitter.ENDPOINT_MAP: {
    struct.pack("<I", bpf_runner.TC_TEST_IFINDEX): struct.pack("<I", ident),
  }}


# IV-A3: the ifindex the BPF_PROG_TEST_RUN oracle files endpoint N's
# addresses under. Nothing executes the redirect there, so any value
# that is not loopback's will do; the endpoint oracle uses real ones.
_EP_TEST_IFINDEX_BASE = 100


def _case_endpoints(program: ast.Program, case: pkt.PktCase) -> tuple:
  """The case's endpoints with their zones filled in (IV-A3).

  An entry that names no zone belongs to the endpoints zone the case's
  block is written for, which is what `fd` resolves an attach without
  `zone` to when the policy declares one.
  """
  return ep_addrs.resolve_zones(case.endpoints, program.hook.interface)


def _endpoint_addr_map_init(c_source: str, endpoints: tuple,
                            sender: str | None = None) -> dict:
  """The address maps' seed for the BPF_PROG_TEST_RUN oracle (IV-A3).

  The `sender`, when the case names one, is the endpoint the program
  runs for, so its addresses are filed under the ifindex the test run
  shows the program: the source check compares the two.
  """
  if not endpoints or f"{emitter.EP_ADDR_MAP4} SEC" not in c_source:
    return {}
  index = {e.ifname: _EP_TEST_IFINDEX_BASE + k
           for k, e in enumerate(endpoints)}
  if sender is not None:
    index[sender] = bpf_runner.TC_TEST_ADDR_IFINDEX
  return ep_addrs.map_entries(endpoints, index.__getitem__,
                              emitter.EP_ADDR_MAP4, emitter.EP_ADDR_MAP6)


def _source_addr_map_init(c_source: str, program: ast.Program,
                          case: pkt.PktCase) -> dict:
  """The address maps' seed for a case's `endpoint_addrs`.

  What `fd` writes for the endpoint the program runs for, under the
  ifindex BPF_PROG_TEST_RUN shows it (loopback). Nothing for a case
  with `endpoints:`, which seeds them all (`_endpoint_addr_map_init`
  and the endpoint oracle), or an object without the maps.
  """
  if (case.endpoints or not case.endpoint_addrs
      or f"{emitter.EP_ADDR_MAP4} SEC" not in c_source):
    return {}
  me = ep_addrs.Endpoint(
    ifname="fwltest", addrs=case.endpoint_addrs, mac="0a:fe:00:00:00:02",
    host_mac="0a:fe:00:00:00:01", ident=case.endpoint_ident or 1,
    zone=program.hook.interface)
  return ep_addrs.map_entries((me,),
                              lambda _: bpf_runner.TC_TEST_ADDR_IFINDEX,
                              emitter.EP_ADDR_MAP4, emitter.EP_ADDR_MAP6)


def _check_spoof(expected: dict, got: dict[str, int] | None,
                 oracle: str) -> str | None:
  """Compare `spoof_stats` (the complete set of guard slots moved)."""
  want = expected.get("spoof_stats")
  if want is None or got is None or dict(got) == dict(want):
    return None
  return f"spoof_stats: expected {dict(want)}, got {dict(got)} ({oracle})"


def _guard_named(c_source: str, deltas: dict[int, int]) -> dict[str, int]:
  """Guard slot deltas by the names the emitted #defines give them."""
  names = emitter.guard_stat_names(c_source)
  return {names.get(k, str(k)): v for k, v in deltas.items()}


def _service_state(case: pkt.PktCase) -> interpreter.ServiceState:
  """A private copy of the case's `state.services` for the interpreter."""
  fwd, rev = case.service_seed
  aff = {k: dataclasses.replace(v) for k, v in case.affinity_seed.items()}
  return interpreter.ServiceState(fwd=dict(fwd), rev=dict(rev), aff=aff,
                                  ports=dict(case.ports_seed),
                                  sockets=case.node_sockets)


# The affinity maps, by family: an IPv4 client's entries go to the
# first, an IPv6 client's to the second.
_AFF_MAPS = (emitter.SVC_AFF_MAP, emitter.SVC6_AFF_MAP)
# The maps a step's `advance` ages: the affinity entries, the reverse
# entries (whose lifetime runs from their flow's last packet), and the
# drop events' and flow records' windows, whose start is a timestamp
# too.
_AGED_MAPS = _AFF_MAPS + (emitter.SVC_LIFE_MAP, emitter.SVC6_LIFE_MAP,
                          "fwl_drop_rl", "fwl_flow_rl", "fwl_reject_rl")


def _dns_learned_maps(program: ast.Program) -> tuple[str, ...]:
  """The learned maps of the DNS-observed tables a program reads or
  writes, which a step's `advance` ages too: each entry's value starts
  with its expiry time."""
  decls = {d.name: d for d in getattr(program, "tables", ())}
  names = emitter.MapNames()
  return tuple(sorted({
    names.learned_map(decls[ref.resolved])
    for ref in analyzer.table_refs(program)
    if ref.kind == ast.TABLE_DNS_KIND and ref.resolved in decls}))


# How long a seeded answer lasts (`state.dns`): through any sequence.
_DNS_SEED_TTL_S = 10 ** 9


def _seed_dns_tables(case: pkt.PktCase, tables: dict) -> dict:
  """`tables` with each `state.dns` table held as the interpreter holds
  a learned one, its answers live for the whole case."""
  for name, rows in (case.dns_seed or {}).items():
    learned = interpreter.DnsLearned()
    for client, family, addr, cls in rows:
      learned.learn(family, addr, cls, _DNS_SEED_TTL_S, client)
    tables[name] = learned
  return tables


def _build_dns_seed_map_init(program: ast.Program,
                             case: pkt.PktCase) -> dict:
  """`state.dns` as the learned maps' entries, in the layouts the
  datapath reads (`fwl_dnc_key`, `fwl_dns_key`), expiring never. An
  endpoint-keyed answer is under the test run's ifindex."""
  if not case.dns_seed:
    return {}
  decls = {d.name: d for d in getattr(program, "tables", ())}
  names = emitter.MapNames()
  out: dict[str, dict[bytes, bytes]] = {}
  value_of = struct.Struct("=QII")
  for name, rows in case.dns_seed.items():
    decl = decls.get(name)
    if decl is None or decl.kind != ast.TABLE_DNS_KIND:
      continue
    entries = {}
    for client, family, addr, cls in rows:
      addr16 = (addr.to_bytes(4, "big") if family == 4
                else addr.to_bytes(16, "big")).ljust(16, b"\0")
      if decl.dns_key == ast.DNS_KEY_CLIENT:
        if client is None:
          continue
        cfam, caddr = client
        c16 = (caddr.to_bytes(4, "big") if cfam == 4
               else caddr.to_bytes(16, "big")).ljust(16, b"\0")
        key = struct.pack("=I", cfam) + c16 + struct.pack("=I", family) + (
          addr16)
      else:
        key = struct.pack("=II", bpf_runner.TC_TEST_IFINDEX, family) + addr16
      entries[key] = value_of.pack(1 << 62, cls, 0)
    if entries:
      out[names.learned_map(decl)] = entries
  return out


def _interp_flows(state: interpreter.ServiceState) -> tuple:
  """The interpreter's Services maps in the form `_check_services`
  compares."""
  return (state.fwd, state.rev, service_lb.affinity_view(state.aff),
          state.ports)


def _service_lb_init(program: ast.Program,
                     tables: dict[str, list[str]]) -> dict:
  """The selection maps `fd` would derive from `tables` (Services).

  `{fwl_svclb_<id>: {number: value}}` for every frontend table a zone
  translates, from its backend table alone, by `service_lb` -- the
  definition `fd`'s C++ is held to. A number with no backend has no
  entry, as `fd` writes none.
  """
  out: dict[str, dict[bytes, bytes]] = {}
  decls = {t.name: t for t in program.tables}
  for e in program.endpoints:
    for front, back, v6 in ((e.services, e.backends, False),
                            (e.services6, e.backends6, True)):
      if front is None or front.table_id < 0:
        continue
      slots = decls[front.resolved].slots
      be_cls = service_lb.Backend6 if v6 else service_lb.Backend
      value = (service_lb.lb6_value_bytes if v6
               else service_lb.lb_value_bytes)
      groups: dict[int, set] = {}
      for text in tables.get(back.resolved, ()):
        ent = table_entries.parse("backend6" if v6 else "backend", False,
                                  text)
        if ent is None:
          continue
        groups.setdefault(ent.key[0], set()).add(
          be_cls(ent.key[1], ent.key[2]))
      out[emitter.svc_lb_map(front.table_id)] = {
        struct.pack("=I", n): value(
          service_lb.population(bs, slots), slots, len(bs))
        for n, bs in groups.items()
      }
  return out


def _seed_before_boot(case: pkt.PktCase,
                      now_ns: int | None = None) -> str | None:
  """Why the BPF oracle cannot seed `case`'s flows as old as it says
  (`bpf_runner.ClockBeforeBoot`): a reverse or affinity entry whose
  `age` is longer than the host has been up, which would be written as
  of boot and read younger. None when it can."""
  now = time.monotonic_ns() if now_ns is None else now_ns
  _, rev = case.service_seed
  ages = [v.age or 0 for v in rev.values()]
  ages += [v.age for v in case.affinity_seed.values()]
  oldest = int(max(ages, default=0) * 1e9)
  if oldest and oldest >= now:
    return bpf_runner.before_boot(oldest, now)
  return None


def _shallow_cgroup(case: pkt.PktCase,
                    own: list[int] | None = None) -> str | None:
  """Why the BPF oracle cannot give `case`'s socket the cgroups it
  names: a `BPF_PROG_TEST_RUN` packet's socket is in this process's
  cgroup, and `socket_cgroups` names more levels than that cgroup is
  below the root (a CI runner's process sits at the root). None when
  it can (`cgroup_map`)."""
  chain = tuple(getattr(case, "socket_cgroups", None) or ())
  if not chain:
    return None
  own = own_cgroups() if own is None else own
  if len(chain) <= len(own):
    return None
  return (f"skipped: socket_cgroups names {len(chain)} levels and this "
          f"process's cgroup is {len(own)} below the root")

def _service_flow_init(c_source: str, case: pkt.PktCase) -> dict:
  """The case's `state.services` as seeds of the two flow maps."""
  fwd, rev = case.service_seed
  out: dict[str, dict[bytes, bytes]] = {}
  # Reverse and affinity entries are each stamped their age before now:
  # the program compares that stamp with its own clock, which is this
  # one (bpf_ktime_get_ns is CLOCK_MONOTONIC).
  now = time.monotonic_ns()
  # Each family's flows go to its own pair of maps.
  for v6, fwd_map, rev_map, life_map, port_map in (
      (False, emitter.SVC_FWD_MAP, emitter.SVC_REV_MAP,
       emitter.SVC_LIFE_MAP, emitter.SVC_PORT_MAP),
      (True, emitter.SVC6_FWD_MAP, emitter.SVC6_REV_MAP,
       emitter.SVC6_LIFE_MAP, emitter.SVC6_PORT_MAP)):
    if f"{fwd_map} SEC" not in c_source:
      continue
    f = {k: v for k, v in fwd.items() if service_lb.is_v6_flow(k) == v6}
    r = {k: v for k, v in rev.items() if service_lb.is_v6_flow(k) == v6}
    ports = {k: v for k, v in getattr(case, "ports_seed", {}).items()
             if service_lb.is_v6_flow(k) == v6}
    if ports:
      out[port_map] = {service_lb.flow_key_bytes(k):
                       service_lb.port_value_bytes(v)
                       for k, v in ports.items()}
    if f:
      out[fwd_map] = {service_lb.flow_key_bytes(k):
                      service_lb.fwd_value_bytes(v) for k, v in f.items()}
    if r:
      out[rev_map] = {service_lb.flow_key_bytes(k):
                      service_lb.rev_value_bytes(v) for k, v in r.items()}
      life = {service_lb.flow_key_bytes(k):
              service_lb.life_value_bytes(v, now) for k, v in r.items()
              if v.state is not None}
      if life:
        out[life_map] = life
  for v6, name in zip((False, True), _AFF_MAPS):
    if f"{name} SEC" not in c_source:
      continue
    entries = {service_lb.aff_key_bytes(*k):
               service_lb.aff_value_bytes(v, now)
               for k, v in case.affinity_seed.items()
               if service_lb.is_v6_flow(k[1:]) == v6}
    if entries:
      out[name] = entries
  return out


def _service_bpf_flows(dumps: dict) -> tuple[dict, dict, dict, dict]:
  """The BPF oracle's flow-map dumps in the interpreter's tuple form."""
  now = time.monotonic_ns()
  fwd = {service_lb.flow_from_bytes(k): service_lb.fwd_from_bytes(v)
         for m in (emitter.SVC_FWD_MAP, emitter.SVC6_FWD_MAP)
         for k, v in dumps.get(m, {}).items()}
  rev = {}
  for m, lm in ((emitter.SVC_REV_MAP, emitter.SVC_LIFE_MAP),
                (emitter.SVC6_REV_MAP, emitter.SVC6_LIFE_MAP)):
    life = dumps.get(lm, {})
    for k, v in dumps.get(m, {}).items():
      rev[service_lb.flow_from_bytes(k)] = service_lb.rev_from_bytes(
        v, life.get(k), now)
  aff = dict(service_lb.aff_from_bytes(k, v, now)
             for m in _AFF_MAPS for k, v in dumps.get(m, {}).items())
  ports = {service_lb.flow_from_bytes(k): service_lb.port_from_bytes(v)
           for m in (emitter.SVC_PORT_MAP, emitter.SVC6_PORT_MAP)
           for k, v in dumps.get(m, {}).items()}
  return fwd, rev, service_lb.affinity_view(aff), ports


def _check_services(expected: dict, stats: dict | None,
                    flows: tuple | None, oracle: str) -> str | None:
  """Compare `service_stats` and `service_flows`, each a complete set.

  `flows` is (fwd, rev, affinity view, ports). The reverse entries are
  compared by frontend and hairpin, and by state where the expectation
  names one; the affinity entries, as a complete set, only when the
  expectation names `aff`; the direct flows given another port
  (`ports`), as a complete set, always -- none when it names none.
  """
  want = expected.get("service_stats")
  if want is not None and stats is not None and dict(stats) != dict(want):
    return (f"service_stats: expected {dict(want)}, got {dict(stats)} "
            f"({oracle})")
  if "service_flows" in expected and flows is not None:
    wfwd, wrev = service_lb.parse_flows(expected["service_flows"],
                                        "service_flows", seed=False)
    if ((wfwd, service_lb.rev_view(wrev))
        != (flows[0], service_lb.rev_view(flows[1]))):
      return (f"service_flows: expected "
              f"{service_lb.describe_flows(wfwd, wrev)}, got "
              f"{service_lb.describe_flows(flows[0], flows[1])} ({oracle})")
    state = service_lb.rev_state_diff(wrev, flows[1])
    if state:
      return f"service_flows: {state} ({oracle})"
    wports = service_lb.parse_ports(expected["service_flows"],
                                    "service_flows")
    if wports != flows[3]:
      return (f"service_flows.ports: expected "
              f"{service_lb.describe_ports(wports)}, got "
              f"{service_lb.describe_ports(flows[3])} ({oracle})")
    raw = expected["service_flows"].get("aff")
    if raw is not None:
      want_aff = service_lb.affinity_view(service_lb.parse_affinity(
        raw, "service_flows.aff", seed=False))
      if want_aff != flows[2]:
        return (f"service_flows.aff: expected "
                f"{service_lb.describe_affinity(want_aff)}, got "
                f"{service_lb.describe_affinity(flows[2])} ({oracle})")
  return None


def _tun_named(c_source: str, deltas: dict[int, int]) -> dict:
  """Tunnel slot deltas by the names the emitted #defines give them."""
  names = emitter.tun_stat_names(c_source)
  return {names.get(k, str(k)): v for k, v in deltas.items()}


def _service_named(c_source: str, deltas: dict[int, int]) -> dict:
  """Services slot deltas by the names the emitted #defines give them."""
  names = emitter.service_stat_names(c_source)
  return {names.get(k, str(k)): v for k, v in deltas.items()}


def _masq_zone(program: ast.Program) -> ast.EndpointsDecl | None:
  """The zone of a one-block program, when it translates sources."""
  return analyzer.nat_zone(program, program.programs[0])


def _tunnel_zone(program: ast.Program) -> ast.EndpointsDecl | None:
  """The zone of a one-block program, when it is a tunnel's."""
  return analyzer.tunnel_zone(program, program.programs[0])


def _handoff_zone(program: ast.Program) -> ast.EndpointsDecl | None:
  """The zone of a one-block program, when it is a handoff zone's."""
  return analyzer.handoff_zone(program, program.programs[0])


def _check_handoff(expected: dict, handed, stats: dict | None,
                   oracle: str) -> str | None:
  """Compare `handed_to` (one interface, or `none`) and `handoff_stats`
  (the complete set of slots moved) against the .pkt."""
  want = expected.get("handed_to")
  got = handed or "none"
  if want is not None and str(want) != got:
    return f"handed_to: expected {want}, got {got} ({oracle})"
  want_stats = expected.get("handoff_stats")
  if want_stats is not None and stats is not None and (
      dict(stats) != dict(want_stats)):
    return (f"handoff_stats: expected {dict(want_stats)}, got "
            f"{dict(stats)} ({oracle})")
  return None


def _carried_of(mark: int | None) -> int | None:
  """The identity a mark carries as a tunnel stamp, or None."""
  if mark is None or (mark & emitter.TUN_MARK_MASK) != emitter.TUN_MARK_MAGIC:
    return None
  return (mark >> 16) | ((mark & 0xFF) << 16)


def _node_addrs(program: ast.Program, table_data: dict) -> tuple:
  """The tunnel endpoints a tunnel zone's node maps hold: their values."""
  tun = _tunnel_zone(program)
  if tun is None:
    return ()
  out = set()
  for ref in tun.tunnel_maps:
    for text in (table_data or {}).get(ref.resolved, ()):
      e = table_entries.parse(ref.kind, ref.value, text)
      if e is not None:
        out.add(e.value)
  return tuple(sorted(out))


def _check_tunnel(expected: dict, stats: dict | None, encap,
                  carried, oracle: str) -> str | None:
  """Compare `tunnel_stats` (complete), `encap` and `carried_ident`."""
  want = expected.get("tunnel_stats")
  if want is not None and stats is not None and dict(stats) != dict(want):
    return (f"tunnel_stats: expected {dict(want)}, got {dict(stats)} "
            f"({oracle})")
  if "encap" in expected:
    w = expected["encap"]
    want_e = None if w == "none" else {
      "remote": int(ipaddress.IPv4Address(str(w["remote"]))),
      "ident": int(w["ident"])}
    if want_e != encap:
      def show(e):
        return "none" if e is None else (
          f"{ipaddress.IPv4Address(e['remote'])} ident {e['ident']}")
      return (f"encap: expected {show(want_e)}, got {show(encap)} "
              f"({oracle})")
  if "carried_ident" in expected:
    w = expected["carried_ident"]
    want_c = None if w == "none" else int(w)
    if want_c != carried:
      return (f"carried_ident: expected {w}, got "
              f"{'none' if carried is None else carried} ({oracle})")
  return None


def _dsr_named(c_source: str, deltas: dict[int, int]) -> dict:
  """Direct server return slot deltas by their #define names."""
  names = emitter.dsr_stat_names(c_source)
  return {names.get(k, str(k)): v for k, v in deltas.items()}


def _masq_named(c_source: str, deltas: dict[int, int]) -> dict:
  """Masquerade slot deltas by the names the emitted #defines give them."""
  names = emitter.masq_stat_names(c_source)
  return {names.get(k, str(k)): v for k, v in deltas.items()}


_PROTO_NAME = {n: p for p, n in pkt._CONNTRACK_PROTO_NUM.items()}


_PROTO6_NAME = {n: p for p, n in pkt._CONNTRACK6_PROTO_NUM.items()}


def _nat_from_bytes(dump: dict[bytes, bytes],
                    dump6: dict[bytes, bytes] | None = None) -> dict:
  """`fwl_nat` (and `fwl_nat6`, when given) as the BPF oracle dumped
  them, in NatState's tuple form: IPv4 addresses as ints, IPv6 ones as
  `ipaddress.IPv6Address`."""
  kinds = {n: k for k, n in _NAT_TYPE_NUM.items()}
  out = {}
  for key, value in dump.items():
    src, dst = struct.unpack_from(">II", key, 0)
    sport, dport, proto = struct.unpack_from("<HHB", key, 8)
    new = struct.unpack_from(">I", value, 8)[0]
    new_port, kind = struct.unpack_from("<HB", value, 12)
    out[(_PROTO_NAME.get(proto, str(proto)), src, dst, sport, dport)] = (
      kinds.get(kind, str(kind)), new, new_port)
  # struct fwl_nat6_key: two 16-byte addresses, the ports, the proto;
  # struct fwl_nat6_value: the stamp, the 16-byte address, port, kind.
  for key, value in (dump6 or {}).items():
    src = ipaddress.IPv6Address(key[0:16])
    dst = ipaddress.IPv6Address(key[16:32])
    sport, dport, proto = struct.unpack_from("<HHB", key, 32)
    new = ipaddress.IPv6Address(value[8:24])
    new_port, kind = struct.unpack_from("<HB", value, 24)
    out[(_PROTO6_NAME.get(proto, str(proto)), src, dst, sport, dport)] = (
      kinds.get(kind, str(kind)), new, new_port)
  return out


def _xdp_nat_from_bytes(dump: dict[bytes, bytes]) -> dict:
  """`fwl_nat` as the BPF oracle dumped it, as `NatState.view` reads:
  `(kind, new_addr, new_port, chained)` by key. `chained` is the value's
  FWL_NAT_F_CHAIN bit (its last byte)."""
  chains = {}
  for key, value in dump.items():
    src, dst = struct.unpack_from(">II", key, 0)
    sport, dport, proto = struct.unpack_from("<HHB", key, 8)
    chains[(_PROTO_NAME.get(proto, str(proto)), src, dst, sport, dport)] = (
      bool(value[15] & _NAT_F_CHAIN))
  return {k: (*v, chains[k]) for k, v in _nat_from_bytes(dump).items()}


def _check_xdp_nat(expected: dict, mappings: dict | None,
                   oracle: str) -> str | None:
  """Compare `nat_mappings` with the XDP NAT's `fwl_nat`, a complete
  set, the chain bit included (the tc NAT's are `_check_masq`'s)."""
  if "nat_mappings" not in expected or mappings is None:
    return None
  _, seeded = pkt._parse_nat_state({"mappings": expected["nat_mappings"]})
  want = {m[:5]: (m[7], m[5], m[6], m[8]) for m in seeded}
  if want == dict(mappings):
    return None

  def show(maps):
    return _describe_nat({k: v[:3] for k, v in maps.items()}) + (
      " chained " + _describe_nat({k: v[:3] for k, v in maps.items()
                                   if v[3]}))
  return (f"nat_mappings: expected {show(want)}, got "
          f"{show(dict(mappings))} ({oracle})")


def _describe_nat(mappings: dict) -> str:
  """Reply mappings, sorted, as `proto src:sp > dst:dp -> kind new:np`."""
  def ip(v):
    if isinstance(v, ipaddress.IPv6Address):
      return f"[{v}]"
    return str(ipaddress.IPv4Address(v))
  return "[" + ", ".join(
    f"{k[0]} {ip(k[1])}:{k[3]} > {ip(k[2])}:{k[4]} -> "
    f"{v[0]} {ip(v[1])}:{v[2]}"
    for k, v in sorted(mappings.items(), key=lambda kv: str(kv))) + "]"


def _check_masq(expected: dict, stats: dict | None, mappings: dict | None,
                oracle: str, dsr: dict | None = None) -> str | None:
  """Compare `masq_stats`, `dsr_stats` and `nat_mappings`, each a
  complete set."""
  want = expected.get("masq_stats")
  if want is not None and stats is not None and dict(stats) != dict(want):
    return (f"masq_stats: expected {dict(want)}, got {dict(stats)} "
            f"({oracle})")
  want = expected.get("dsr_stats")
  if want is not None and dsr is not None and dict(dsr) != dict(want):
    return (f"dsr_stats: expected {dict(want)}, got {dict(dsr)} "
            f"({oracle})")
  if "nat_mappings" in expected and mappings is not None:
    _, seeded = pkt._parse_nat_state(
      {"mappings": expected["nat_mappings"]})
    wmap = {m[:5]: (m[7], m[5], m[6]) for m in seeded}
    if wmap != dict(mappings):
      return (f"nat_mappings: expected {_describe_nat(wmap)}, got "
              f"{_describe_nat(dict(mappings))} ({oracle})")
  return None


def _interpreter_deliver(program, endpoints, result, fields):
  """Deliver a frame the policy redirected into an endpoints zone, or None.

  None when the program is not a tc block or did not redirect: the
  verdict stands as evaluated. A tc block's every redirect is into an
  endpoints zone (the analyzer refuses anything else there), and with
  no endpoints at all it is the stack's -- which is what a case run
  without its `endpoints:` must show.
  """
  if (not program.hook.is_tc
      or result.action != interpreter.XdpAction.REDIRECT
      or result.redirect_zone is None):
    # No zone: a Services hairpin, handed back into the pod it came
    # from rather than delivered by the policy.
    return None
  return interpreter.deliver_to_endpoint(
    {**fields, **(result.output_packet or {})}, endpoints,
    result.redirect_zone)


def _delivered_name(delivered) -> str:
  """A delivery as a .pkt names it: one interface, `none`, or several."""
  if not delivered:
    return "none"
  if len(delivered) == 1:
    return delivered[0]
  return ",".join(sorted(delivered))


def _check_delivery(expected: dict, delivered, stats, oracle: str):
  """Compare `delivered_to` and `endpoint_stats` against the .pkt.

  `endpoint_stats` is the complete set of slots that moved, so a case
  naming {delivered: 1} fails on a run that also counted a miss.
  `stats` None means this oracle cannot read the tally.
  """
  want = expected.get("delivered_to")
  got = _delivered_name(delivered)
  if want is not None and str(want) != got:
    return f"delivered_to: expected {want}, got {got} ({oracle})"
  want_stats = expected.get("endpoint_stats")
  if want_stats is not None and stats is not None and (
      dict(stats) != dict(want_stats)):
    return (f"endpoint_stats: expected {dict(want_stats)}, got "
            f"{dict(stats)} ({oracle})")
  return None


def _delivered_by_mac(action, raw: bytes, endpoints) -> list[str]:
  """Which endpoint a test-run frame was re-addressed to, by its MAC.

  What the BPF_PROG_TEST_RUN oracle can see of a delivery: the verdict
  and the frame. The endpoint oracle sees the interface itself.
  """
  if action != interpreter.XdpAction.REDIRECT or len(raw) < 6:
    return []
  dst = _mac_str(raw[0:6])
  return [e.ifname for e in endpoints if e.mac == dst]


def _source_step_ops(step_sources: list[str], program: ast.Program,
                     case: pkt.PktCase) -> list:
  """Each step's `endpoint_addrs`, as writes to the address maps:
  the new addresses under the test run's ifindex, the old ones gone.

  `step_sources` is the C of the object each step runs. Only an object
  with a source check has the maps; a step on one without them (the
  other hook, which checks no source) leaves the change to the next
  step that has them -- the interpreter's addresses are the same
  throughout, and only a source check reads them."""
  ops = []
  have = tuple(case.endpoint_addrs)
  pending = None
  ident = case.endpoint_ident or 1
  for step, src in zip(case.sequence, step_sources):
    if step.endpoint_ident not in (None, "detach"):
      ident = step.endpoint_ident
    if step.endpoint_addrs is not None:
      pending = step.endpoint_addrs
    if pending is None or f"{emitter.EP_ADDR_MAP4} SEC" not in src:
      ops.append(({}, {}))
      continue
    me = ep_addrs.Endpoint(
      ifname="fwltest", addrs=pending,
      mac="0a:fe:00:00:00:02", host_mac="0a:fe:00:00:00:01", ident=ident,
      zone=program.hook.interface)
    up = ep_addrs.map_entries((me,),
                              lambda _: bpf_runner.TC_TEST_ADDR_IFINDEX,
                              emitter.EP_ADDR_MAP4, emitter.EP_ADDR_MAP6)
    gone: dict[str, list[bytes]] = {}
    for a in have:
      if a not in pending:
        name = emitter.EP_ADDR_MAP4 if a.version == 4 else \
          emitter.EP_ADDR_MAP6
        gone.setdefault(name, []).append(a.packed)
    ops.append((up, gone))
    have, pending = tuple(pending), None
  return ops


def _endpoint_step_ops(c_source: str, steps) -> list:
  """Each step's endpoint relabel or detach, as map writes."""
  ops = []
  key = struct.pack("<I", bpf_runner.TC_TEST_IFINDEX)
  for step in steps:
    ident = step.endpoint_ident
    if ident is None or f"{emitter.ENDPOINT_MAP} SEC" not in c_source:
      ops.append(({}, {}))
    elif ident == "detach":
      ops.append(({}, {emitter.ENDPOINT_MAP: [key]}))
    else:
      ops.append(({emitter.ENDPOINT_MAP: {key: struct.pack("<I", ident)}},
                  {}))
  return ops


@dataclass
class OracleResult:
  """Outcome of running one oracle against one test case."""
  name: str             # "spec" | "interpreter" | "bpf"
  status: str           # "pass" | "fail" | "skip" | "error"
  detail: str = ""      # explanation for fail/skip/error


@dataclass
class CaseResult:
  """All-oracle outcome for a single .pkt case."""
  case: pkt.PktCase
  oracles: list[OracleResult]

  @property
  def passed(self) -> bool:
    """True iff no oracle failed or errored. Skips don't fail."""
    return all(o.status in ("pass", "skip") for o in self.oracles)


def _expected_action(case: pkt.PktCase) -> interpreter.XdpAction:
  """Map the .pkt expected.bpf_action string to an XdpAction."""
  raw = case.expected.get("bpf_action", "allow")
  try:
    return _EXPECTED_TO_XDP[raw]
  except KeyError as exc:
    raise ValueError(
      f"unknown expected.bpf_action: {raw!r}"
    ) from exc


def _spec_oracle(case: pkt.PktCase) -> OracleResult:
  """The spec oracle is just an existence check on the .pkt fields.

  Spec correctness of the expectation is human-reviewed at corpus
  authoring time (per F_DEVELOPMENT_METHODOLOGY.md:170). This oracle
  ensures the file at least has the fields the runner needs.
  """
  if case.expected.get("compiles", True) is False:
    # Compile-failure cases need no bpf_action — the interpreter and
    # bpf oracles verify that compilation actually fails.
    return OracleResult(
      "spec", "pass", "compile-failure case (no action)"
    )
  if "bpf_action" not in case.expected:
    return OracleResult(
      "spec", "fail",
      "expected.bpf_action missing — cannot verify",
    )
  return OracleResult("spec", "pass", "")


def _interpret(case: pkt.PktCase, program: ast.Program, trace=None):
  """(EvalResult, Services state, NAT state, NAT zone) of the
  interpreter over a single-packet case's `program` (one block)."""
  svc_state = _service_state(case)
  masq = _masq_zone(program)
  nat_state = _build_nat_state(case)
  if nat_state is None and (masq is not None
                            or "nat_mappings" in case.expected):
    nat_state = interpreter.NatState()
  table_data = case.table_data or None
  if case.dns_seed:
    table_data = _seed_dns_tables(case, dict(case.table_data or {}))
  result = interpreter.evaluate_full(
    program, case.packet.fields, _private_rl_state(case, program),
    geoip_data=(case.geoip_data or None),
    conntrack=_seed_table(case),
    nat=nat_state,
    table_data=table_data,
    endpoint_ident=case.endpoint_ident,
    endpoint_addrs=case.endpoint_addrs,
    services=svc_state,
    endpoints=_case_endpoints(program, case),
    carried_ident=case.carried_ident,
    tunnel_key=case.tunnel_key,
    trace=trace,
    box=frozenset(case.box_addrs),
  )
  return result, svc_state, nat_state, masq


def interpret_case(case: pkt.PktCase, trace=None):
  """(the case's block, the interpreter's EvalResult) for a
  single-packet case, as the interpreter oracle evaluates it: what
  decided the verdict is `EvalResult.rule` / `decided_by`."""
  program = analyzer.analyze(parser.parse(case.source_fw))
  program = _zone_program(program, case.ingress_zone, case.hook)
  return program, _interpret(case, program, trace)[0]


def _decided_where(program: ast.Program, result) -> str:
  """Where a verdict came from, for the message of a case that got
  another one: the line of the rule or of the default that decided, in
  the text the case ran on. Empty when neither did (a Tier 2 body, the
  prelude, the Services translation)."""
  try:
    zp = program.programs[0]
  except (AttributeError, IndexError):
    return ""
  rule = getattr(result, "rule", None)
  by = getattr(result, "decided_by", "")
  if by == "rule" and rule is not None and 0 <= rule < len(zp.rules):
    return f" (decided by line {zp.rules[rule].span.line})"
  if by == "default" and zp.default is not None:
    return f" (the default, line {zp.default.span.line})"
  return ""


def _compile_failure_result(case: pkt.PktCase,
                            message: str) -> OracleResult:
  """The interpreter oracle's verdict on a case that expects its program
  refused, which it was, with `message`: a pass when the case names no
  `compile_error_pattern` or the message matches it (a Python regex,
  searched for, as `load_error_pattern` is). A case refused for another
  reason than the one it states tests nothing of what it says."""
  pattern = case.expected.get("compile_error_pattern")
  if pattern is not None:
    try:
      matched = re.search(pattern, message) is not None
    except re.error as exc:
      return OracleResult(
        "interpreter", "error",
        f"compile_error_pattern is not a valid Python regex: {exc}",
      )
    if not matched:
      return OracleResult(
        "interpreter", "fail",
        f"refused, but not as compile_error_pattern {pattern!r} "
        f"says: {message}",
      )
  return OracleResult(
    "interpreter", "pass", f"compile failure as expected: {message}",
  )


def _interpreter_oracle(
  case: pkt.PktCase, expected: interpreter.XdpAction
) -> OracleResult:
  """Run the AST interpreter and compare to expected."""
  try:
    program = analyzer.analyze(parser.parse(case.source_fw))
  except FwlException as exc:
    if not case.expected.get("compiles", True):
      return _compile_failure_result(case, exc.error.message)
    return OracleResult(
      "interpreter", "error",
      f"unexpected compile error: {exc.error.format()}",
    )
  if not case.expected.get("compiles", True):
    return OracleResult(
      "interpreter", "fail",
      "expected compile failure but program parsed cleanly",
    )

  program = _zone_program(program, case.ingress_zone, case.hook)
  result, svc_state, nat_state, masq = _interpret(case, program)
  action, output_packet = result.action, result.output_packet
  tun_diff = _check_tunnel(
    case.expected, result.tunnel_stats, result.encap,
    (result.carried_ident if _tunnel_zone(program) is not None
     else case.carried_ident), "interpreter")
  if tun_diff:
    return OracleResult("interpreter", "fail", tun_diff)
  if _handoff_zone(program) is not None:
    hand_diff = _check_handoff(case.expected, result.handed_to,
                               result.handoff_stats, "interpreter")
    if hand_diff:
      return OracleResult("interpreter", "fail", hand_diff)
  svc_diff = _check_services(
    case.expected, result.service_stats, _interp_flows(svc_state),
    "interpreter")
  if svc_diff:
    return OracleResult("interpreter", "fail", svc_diff)
  masq_diff = _check_masq(
    case.expected, result.masq_stats,
    nat_state._reply if masq is not None else None, "interpreter",
    dsr=result.dsr_stats)
  if masq_diff:
    return OracleResult("interpreter", "fail", masq_diff)
  if masq is None:
    nat_diff = _check_xdp_nat(
      case.expected, nat_state.view() if nat_state else None,
      "interpreter")
    if nat_diff:
      return OracleResult("interpreter", "fail", nat_diff)
  spoof_diff = _check_spoof(
    case.expected,
    {result.guard_drop: 1} if result.guard_drop else {}, "interpreter")
  if spoof_diff:
    return OracleResult("interpreter", "fail", spoof_diff)
  endpoints = _case_endpoints(program, case)
  dlv = _interpreter_deliver(program, endpoints, result, case.packet.fields)
  if dlv is not None:
    action = dlv.action
  if case.endpoints or "delivered_to" in case.expected:
    diff = _check_delivery(
      case.expected, [dlv.delivered_to] if dlv and dlv.delivered_to else [],
      dlv.stats if dlv else {}, "interpreter")
    if diff:
      return OracleResult("interpreter", "fail", diff)
    # As with a topology: the frame's header is part of the claim.
    output_packet = {
      **_input_header(case), **(result.output_packet or {}),
      **(dlv.rewrite if dlv is not None else {}),
    }
  if case.topology is not None:
    fwd = _interpreter_forward(program, case, result)
    if fwd is not None:
      action = fwd.action
      diff = _check_forwarding(case, fwd.egress, fwd.stats, "interpreter")
      if diff:
        return OracleResult("interpreter", "fail", diff)
    # With a topology the frame's header is part of the claim, rewritten
    # or not, so there is always an output to compare against.
    output_packet = {
      **_input_header(case), **(result.output_packet or {}),
      **(fwd.rewrite if fwd is not None else {}),
    }
  if action != expected:
    return OracleResult(
      "interpreter", "fail",
      f"expected {_word(expected)}, got {_word(action)}"
      f"{_decided_where(program, result)}",
    )
  op_diff = _check_output_packet(
    case.expected.get("output_packet"), output_packet, "interpreter"
  )
  if op_diff:
    return OracleResult("interpreter", "fail", op_diff)
  want_zone = case.expected.get("redirect_zone")
  if want_zone is not None and result.redirect_zone != want_zone:
    return OracleResult(
      "interpreter", "fail",
      f"expected redirect to {want_zone}, got {result.redirect_zone}",
    )
  counter_diff = _check_counter_changes(
    case.expected.get("counter_changes", {}),
    result.counter_changes,
  )
  if counter_diff:
    return OracleResult("interpreter", "fail", counter_diff)
  log_diff = _check_log_events(
    case.expected.get("log_events", []),
    result.log_events,
  )
  if log_diff:
    return OracleResult("interpreter", "fail", log_diff)
  drop_diff = _check_drops(case.expected, result.drop_events,
                           result.drop_stats, "interpreter")
  if drop_diff:
    return OracleResult("interpreter", "fail", drop_diff)
  verdict_diff = _check_verdicts(
    case.expected, _interp_verdicts(program, action, case.packet.raw),
    "interpreter")
  if verdict_diff:
    return OracleResult("interpreter", "fail", verdict_diff)
  flow_diff = _check_flows(case.expected, result.flow_records,
                           result.flow_stats, "interpreter")
  if flow_diff:
    return OracleResult("interpreter", "fail", flow_diff)
  return OracleResult("interpreter", "pass", "")


def _mac_str(raw: bytes) -> str:
  """Six bytes as a lower-case colon-separated MAC."""
  return ":".join(f"{b:02x}" for b in raw)


def _input_header(case: pkt.PktCase) -> dict[str, Any]:
  """The test frame's own header fields, as a .pkt names them.

  What a frame forwarded unchanged carries out, so a bridged case can
  assert its MACs were left alone. A NAT rewrite or a route overrides
  these where it changed them.
  """
  raw = case.packet.raw
  out: dict[str, Any] = {"eth_dst": _mac_str(raw[0:6]),
                         "eth_src": _mac_str(raw[6:12])}
  for key in ("ttl", "src_ip", "dst_ip", "src_port", "dst_port"):
    if key in case.packet.fields:
      out[key] = case.packet.fields[key]
  if "_ihl" in case.packet.fields:
    out["ihl"] = case.packet.fields["_ihl"]
    out["dsr"] = case.packet.fields.get("_dsr")
  for key in ("src_ip6", "dst_ip6"):
    if key in case.packet.fields:
      out[key] = str(ipaddress.IPv6Address(case.packet.fields[key]))
  if case.packet.fields.get("ether_type") == 0x86DD:
    out["hop_limit"] = case.packet.fields.get("hop_limit", 64)
  return out


def _devmap_members(
  program: ast.Program, net: topo.Topology,
) -> dict[str, tuple[list[str], int]]:
  """zone -> (the interfaces `fd` would put in its devmap, declared count)."""
  return {
    z.name: (topo.zone_members(net, z.interfaces), len(z.interfaces))
    for z in program.zones
  }


def _interpreter_forward(
  program: ast.Program, case: pkt.PktCase, result: interpreter.EvalResult,
) -> interpreter.RouteOutcome | None:
  """Forward a redirected frame through the case's topology, or None.

  None when the program did not redirect: nothing is forwarded, and
  the verdict stands as evaluated.
  """
  if result.action != interpreter.XdpAction.REDIRECT:
    return None
  members, declared = _devmap_members(program, case.topology)[
    result.redirect_zone
  ]
  return interpreter.forward_redirect(
    {**case.packet.fields, **(result.output_packet or {})},
    case.topology, members, declared,
  )


def _check_forwarding(
  case: pkt.PktCase, egress, stats: dict[str, int], oracle: str,
) -> str | None:
  """Compare egress interfaces and route-stat deltas to the .pkt.

  `egress` compares as a set: a flood has no order. `route_stats` is
  the complete set of slots that moved, so a case that names
  {routed: 1} fails on a run that also counted off_zone.
  """
  want = case.expected.get("egress")
  if want is not None and sorted(egress) != sorted(want):
    return f"egress: expected {sorted(want)}, got {sorted(egress)} ({oracle})"
  want_stats = case.expected.get("route_stats")
  if want_stats is not None and dict(stats) != dict(want_stats):
    return (f"route_stats: expected {dict(want_stats)}, got "
            f"{dict(stats)} ({oracle})")
  return None


def _bpf_oracle(
  case: pkt.PktCase, expected: interpreter.XdpAction
) -> OracleResult:
  """Compile + (optionally) BPF_PROG_RUN and compare to expected.

  Skips with a clear message when CAP_BPF is unavailable, so the
  runner remains useful in development environments without root.
  Compilation alone still runs and catches structural emitter bugs.

  When a .pkt declares state: the BPF run is skipped because
  pre-populating BPF maps from .pkt state isn't implemented yet —
  running anyway would silently report a different action than the
  interpreter (which respects the state) and create false agreement
  for the wrong reason.
  """
  try:
    program = analyzer.analyze(parser.parse(case.source_fw))
  except FwlException:
    # The interpreter oracle already reports parse/semantic errors;
    # don't double-report.
    return OracleResult(
      "bpf", "skip", "skipped because compile failed (see interpreter)"
    )
  if not case.expected.get("compiles", True):
    return OracleResult(
      "bpf", "skip", "skipped: compile-failure expected"
    )

  program = _zone_program(program, case.ingress_zone, case.hook)
  c_source = emitter.emit(program)
  young = _seed_before_boot(case) or _shallow_cgroup(case)
  if young:
    return OracleResult("bpf", "skip", young)
  map_init = _build_map_init(program, case.state)
  for name, entries in _build_geoip_map_init(
    program, case.geoip_data or {}
  ).items():
    map_init[name] = entries
  for name, entries in _build_table_map_init(
    program, _bpf_cgroup_tables(program, case)
  ).items():
    map_init[name] = entries
  map_init.update(_build_conntrack_map_init(
    case.conntrack_seed, case.conntrack_seed_states))
  for name, entries in _build_nat_map_init(case).items():
    map_init[name] = entries
  map_init.update(_build_dns_seed_map_init(program, case))
  map_init.update(_endpoint_map_init(c_source, case.endpoint_ident))
  map_init.update(_source_addr_map_init(c_source, program, case))
  map_init.update(_service_lb_init(program, case.table_data or {}))
  map_init.update(_service_flow_init(c_source, case))
  map_init.update(_box_map_init(c_source, case))
  counter_slots = _parse_counter_table(c_source)
  n_slots = len(counter_slots)
  has_log = any(
    r.action == ast.Action.LOG for r in program.rules
  )

  endpoints = _case_endpoints(program, case) if case.endpoints else ()
  # A translating zone's endpoints are the addresses its program asks
  # about, not pods to deliver to: the plain test run, with them in the
  # address maps.
  masq = _masq_zone(program)
  tun = _tunnel_zone(program)
  l3 = analyzer.l3_zone(program, program.programs[0])
  if _handoff_zone(program) is not None or (
      l3 is not None and l3.is_handoff
      and case.hook == ast.HOOK_TC_INGRESS):
    # A handoff zone's @tc_ingress, with blocks of its own or not: its
    # handoff into the named zone's endpoints (`handoff_oracle`).
    map_init.pop(emitter.ENDPOINT_MAP, None)
    return _handoff_bpf_oracle(case, expected, c_source, map_init,
                               endpoints)
  if masq is not None or (tun is not None
                          and case.hook == ast.HOOK_TC_EGRESS):
    map_init.update(_endpoint_addr_map_init(c_source, endpoints))
  if case.node_sockets and (l3 is not None or tun is not None
                            or (endpoints and masq is None)
                            or case.topology is not None):
    # Only the plain run makes them (`bpf_runner.run_full`).
    return OracleResult("bpf", "fail",
                        "node_sockets are made for the plain test run of "
                        "a translating zone, not this oracle's")
  try:
    if l3 is not None:
      # An L3 device's packet exists only on a real one (`l3_oracle`).
      result = bpf_runner.run_sequence(
        c_source, [case.packet.raw], map_init, n_slots, has_log,
        l3_hooks=[case.hook])[0]
    elif tun is not None:
      # The tunnel key exists only on a real device (`tunnel_oracle`).
      map_init.pop(emitter.ENDPOINT_MAP, None)
      result = tunnel_oracle.run(
        c_source, case.packet.raw, map_init, n_slots, case.hook,
        endpoints, case.tunnel_key, case.endpoint_ident,
        _node_addrs(program, case.table_data or {}))
    elif endpoints and masq is None:
      # The program runs on a pod's veth among the case's endpoints, and
      # the delivery is which pod the kernel handed the frame to
      # (`endpoint_oracle`). It writes the endpoint maps itself, with
      # the ifindexes the namespace gives out.
      map_init.pop(emitter.ENDPOINT_MAP, None)
      result = endpoint_oracle.run(
        c_source, case.packet.raw, map_init, n_slots, endpoints,
        case.endpoint_ident, sender=case.sender,
        sender_addrs=() if case.sender else case.endpoint_addrs,
      )
    elif case.topology is not None:
      # The program runs inside the case's network, and the egress is
      # what the kernel transmitted (`netns_oracle`).
      result = netns_oracle.run(
        c_source, case.packet.raw, map_init, n_slots, case.topology, {
          f"fwl_devmap_{zone}": members
          for zone, (members, _) in
          _devmap_members(program, case.topology).items()
          if f"fwl_devmap_{zone} SEC" in c_source
        },
      )
    else:
      mark = (None if case.carried_ident is None
              else emitter.tunnel_mark(case.carried_ident))
      if mark is None and "carried_ident" in case.expected and (
          case.hook != ast.HOOK_XDP):
        # A mark of 0 read back is "no stamp", the same as the input.
        mark = 0
      result = bpf_runner.run_full(
        c_source, case.packet.raw, map_init, n_slots, has_log, mark=mark,
        sockets=case.node_sockets,
      )
  except bpf_runner.BpfUnavailable as exc:
    try:
      bpf_runner.check_compiles(c_source)
    except subprocess.CalledProcessError as cexc:
      stderr = cexc.stderr.decode("utf-8", "replace")
      return OracleResult(
        "bpf", "fail",
        f"clang failed to compile emitter output:\n{stderr}",
      )
    return OracleResult(
      "bpf", "skip",
      f"BPF_PROG_RUN unavailable ({exc}); clang compile passed",
    )
  except subprocess.CalledProcessError as exc:
    stderr = exc.stderr.decode("utf-8", "replace")
    return OracleResult(
      "bpf", "fail", f"clang failed:\n{stderr}"
    )
  except netns_oracle.NetnsError as exc:
    return OracleResult("bpf", "fail", str(exc))
  except RuntimeError as exc:
    # BPF_PROG_TEST_RUN of a `redirect to <zone>` program with an
    # unpopulated devmap aborts the redirect (retval XDP_ABORTED): the
    # kernel executes xdp_do_redirect, finds no devmap entry / no
    # XDP-target netdev in the test context, and reports ABORTED. The
    # program still loaded — the verifier accepted bpf_redirect_map —
    # so this confirms a real redirect, not a stub. The packet
    # physically crossing interfaces is proven by the netns system test
    # (tests/system/test_zone_redirect_netns.sh), which test-run cannot.
    if expected == interpreter.XdpAction.REDIRECT:
      return OracleResult(
        "bpf", "skip",
        "redirect program loaded (verifier-accepted bpf_redirect_map); "
        "behavioral crossing verified by the netns system test",
      )
    return OracleResult("bpf", "fail", f"BPF_PROG_RUN error: {exc}")

  if tun is not None:
    diff = _check_tunnel(case.expected, result.tunnel_stats, result.encap,
                         _carried_of(result.mark), "bpf")
    if diff is None and case.hook == ast.HOOK_TC_INGRESS:
      diff = _check_delivery(case.expected, result.delivered,
                             result.endpoint_stats, "bpf")
    if diff:
      return OracleResult("bpf", "fail", diff)
  elif case.hook != ast.HOOK_XDP and not endpoints and (
      case.topology is None):
    diff = _check_tunnel(
      case.expected,
      {k: v for k, v in _tun_named(c_source, result.tunnel_deltas).items()},
      None, _carried_of(result.mark_out), "bpf")
    if diff:
      return OracleResult("bpf", "fail", diff)
  if result.action != expected:
    return OracleResult(
      "bpf", "fail",
      f"expected {_word(expected)}, got {_word(result.action)}",
    )
  if case.topology is not None:
    diff = _check_forwarding(case, result.egress, result.route_stats, "bpf")
    if diff:
      return OracleResult("bpf", "fail", diff)
  if endpoints and masq is None and tun is None:
    diff = _check_delivery(case.expected, result.delivered,
                           result.endpoint_stats, "bpf")
    if diff:
      return OracleResult("bpf", "fail", diff)
  guard = getattr(result, "guard_deltas", None)
  spoof_diff = _check_spoof(
    case.expected, None if guard is None else _guard_named(c_source, guard),
    "bpf")
  if spoof_diff:
    return OracleResult("bpf", "fail", spoof_diff)
  if ((not endpoints or masq is not None) and case.topology is None
      and tun is None):
    svc_diff = _check_services(
      case.expected, _service_named(c_source, result.service_deltas),
      _service_bpf_flows(result.service_flows), "bpf")
    if svc_diff:
      return OracleResult("bpf", "fail", svc_diff)
  if masq is not None:
    masq_diff = _check_masq(
      case.expected, _masq_named(c_source, result.masq_deltas),
      _nat_from_bytes(result.nat_maps.get("fwl_nat", {}),
                      result.nat_maps.get("fwl_nat6")), "bpf",
      dsr=_dsr_named(c_source, result.dsr_deltas))
    if masq_diff:
      return OracleResult("bpf", "fail", masq_diff)
  elif "fwl_nat" in getattr(result, "nat_maps", {}):
    nat_diff = _check_xdp_nat(
      case.expected, _xdp_nat_from_bytes(result.nat_maps["fwl_nat"]),
      "bpf")
    if nat_diff:
      return OracleResult("bpf", "fail", nat_diff)

  want_op = case.expected.get("output_packet")
  if want_op is not None:
    op_diff = _check_output_packet(
      want_op, _decode_output_packet(result.output_packet), "bpf"
    )
    if op_diff:
      return OracleResult("bpf", "fail", op_diff)
    # A rewrite that asserts output fields must also leave valid
    # checksums — the wire-correctness a stub cannot fake.
    csum_diff = _checksum_diag(result.output_packet)
    if csum_diff:
      return OracleResult("bpf", "fail", csum_diff)

  expected_cc = case.expected.get("counter_changes", {})
  if expected_cc and counter_slots:
    named = _slot_deltas_to_named(
      result.counter_deltas, counter_slots
    )
    counter_diff = _check_counter_changes(expected_cc, named)
    if counter_diff:
      return OracleResult("bpf", "fail", counter_diff)

  # Every record's zone tag must resolve, through the compilation's own
  # id -> name table, to the zone this object was emitted for. Checked
  # on every logging case rather than only where a .pkt asserts `zone`:
  # the tag is a constant that travels source -> clang -> ring, and the
  # failure it guards against (a struct-layout slip putting the right
  # bytes at the wrong offset) is invisible to a field-by-field
  # comparison that never looks at it.
  zone_by_id = {
    zid: name for name, zid in
    log_abi.zone_ids(emitter.emitting_zone_names(program)).items()
  }
  emitted_zone = program.hook.interface
  for i, e in enumerate(result.log_events):
    got = zone_by_id.get(e.zone_id)
    if got != emitted_zone:
      return OracleResult(
        "bpf", "fail",
        f"log_events[{i}].zone_id 0x{e.zone_id:08X} resolves to "
        f"{got!r}, but this object was emitted for zone "
        f"{emitted_zone!r}",
      )

  expected_le = case.expected.get("log_events", [])
  if expected_le:
    bpf_log = [
      interpreter.LogEvent(
        zone=zone_by_id[e.zone_id],
        rule_index=e.rule_index, proto=e.proto,
        src_ip=e.src_ip, dst_ip=e.dst_ip,
        src_port=e.src_port, dst_port=e.dst_port,
        syn=e.syn, ack=e.ack,
      )
      for e in result.log_events
    ]
    log_diff = _check_log_events(expected_le, bpf_log)
    if log_diff:
      return OracleResult("bpf", "fail", log_diff)

  if not endpoints and tun is None:
    # The plain run's result and the topology's both carry them.
    verdict_diff = _check_verdicts(
      case.expected, getattr(result, "verdict_deltas", {}), "bpf")
    if verdict_diff:
      return OracleResult("bpf", "fail", verdict_diff)
  if not endpoints and case.topology is None and tun is None:
    drop_diff = _check_drops(case.expected, *_bpf_drops(result, program),
                             "bpf")
    if drop_diff:
      return OracleResult("bpf", "fail", drop_diff)
    flow_diff = _check_flows(case.expected, *_bpf_flows(result, program),
                             "bpf")
    if flow_diff:
      return OracleResult("bpf", "fail", flow_diff)
  return OracleResult("bpf", "pass", "")


def _handoff_bpf_oracle(case: pkt.PktCase, expected: interpreter.XdpAction,
                        c_source: str, map_init: dict,
                        endpoints: tuple) -> OracleResult:
  """A handoff zone's program on an L3 device (`handoff_oracle`): the
  case's packet without its Ethernet header, as WireGuard delivers it."""
  if case.packet.raw[12:14] == b"\x81\x00":
    return OracleResult("bpf", "error", "a handoff case's packet is the "
                        "IP datagram of its frame: no VLAN tag")
  try:
    result = handoff_oracle.run(c_source, case.packet.raw[14:], map_init,
                                endpoints)
  except bpf_runner.BpfUnavailable as exc:
    try:
      bpf_runner.check_compiles(c_source)
    except subprocess.CalledProcessError as cexc:
      return OracleResult(
        "bpf", "fail", "clang failed to compile emitter output:\n"
        + cexc.stderr.decode("utf-8", "replace"))
    return OracleResult("bpf", "skip", f"handoff oracle unavailable "
                        f"({exc}); clang compile passed")
  except subprocess.CalledProcessError as exc:
    return OracleResult("bpf", "fail", "clang failed:\n"
                        + exc.stderr.decode("utf-8", "replace"))
  except netns_oracle.NetnsError as exc:
    return OracleResult("bpf", "fail", str(exc))
  if result.other_host:
    return OracleResult(
      "bpf", "fail", f"handed to {', '.join(result.other_host)} addressed "
      f"to another host: that stack drops the frame (bpf)")
  if len(result.handed) > 1:
    return OracleResult("bpf", "fail", f"handed to {result.handed} (bpf)")
  diff = _check_handoff(case.expected,
                        result.handed[0] if result.handed else None,
                        result.handoff_stats, "bpf")
  if diff:
    return OracleResult("bpf", "fail", diff)
  if result.action != expected:
    return OracleResult(
      "bpf", "fail", f"expected {_word(expected)}, got {_word(result.action)}")
  want_op = case.expected.get("output_packet")
  if want_op is not None:
    got = _decode_output_packet(result.output_packet)
    op_diff = _check_output_packet(want_op, got, "bpf")
    if op_diff:
      return OracleResult("bpf", "fail", op_diff)
    csum_diff = _checksum_diag(result.output_packet)
    if csum_diff:
      return OracleResult("bpf", "fail", csum_diff)
  return OracleResult("bpf", "pass", "")


def _bpf_map_init(program, case, c_source):
  """Build the (map_init, n_counter_slots, has_log) triple for a run.

  Shared by the standard BPF oracle and the pipeline_equivalence check
  so both seed identical map state before BPF_PROG_TEST_RUN.
  """
  map_init = _build_map_init(program, case.state)
  for name, entries in _build_geoip_map_init(
    program, case.geoip_data or {}
  ).items():
    map_init[name] = entries
  for name, entries in _build_table_map_init(
    program, _bpf_cgroup_tables(program, case)
  ).items():
    map_init[name] = entries
  map_init.update(_build_conntrack_map_init(
    case.conntrack_seed, case.conntrack_seed_states))
  for name, entries in _build_nat_map_init(case).items():
    map_init[name] = entries
  map_init.update(_build_dns_seed_map_init(program, case))
  map_init.update(_endpoint_map_init(c_source, case.endpoint_ident))
  if case.endpoints:
    map_init.update(_endpoint_addr_map_init(
      c_source, _case_endpoints(program, case), case.sender))
  map_init.update(_source_addr_map_init(c_source, program, case))
  map_init.update(_service_lb_init(program, case.table_data or {}))
  map_init.update(_service_flow_init(c_source, case))
  map_init.update(_box_map_init(c_source, case))
  n_slots = len(_parse_counter_table(c_source))
  has_log = any(r.action == ast.Action.LOG for r in program.rules)
  return map_init, n_slots, has_log


def pipeline_equivalence(case: pkt.PktCase) -> OracleResult:
  """Run a program single-stage AND split, require identical results.

  The core anti-regression for the v0.4 § 6.6 pipeline splitter: the
  SAME program, forced single (`split=False`) and forced into a
  tail-call pipeline (`split=True`), must yield byte-identical verdicts,
  packet rewrites, and counter deltas on the packet — the semantic
  preservation a stub cannot fake. Returns:

    - pass: both forms ran on the kernel and agreed.
    - fail: the forms diverged (action / output_packet / counters).
    - skip: kernel BPF unavailable — both forms still compiled clean, so
      the split emitter is structurally sound even where it can't run
      (the divergence run happens on the real-kernel VM).
  """
  try:
    program = analyzer.analyze(parser.parse(case.source_fw))
  except FwlException:
    return OracleResult("pipeline", "skip", "compile failed (see interpreter)")
  shallow = _shallow_cgroup(case)
  if shallow:
    return OracleResult("pipeline", "skip", shallow)
  program = _zone_program(program, case.ingress_zone, case.hook)
  c_single = emitter.emit(program, split=False)
  c_split = emitter.emit(program, split=True)

  try:
    single = bpf_runner.run_full(*_run_args(program, case, c_single))
    split = bpf_runner.run_full(*_run_args(program, case, c_split))
  except bpf_runner.BpfUnavailable as exc:
    try:
      bpf_runner.check_compiles(c_single)
      bpf_runner.check_compiles(c_split)
    except subprocess.CalledProcessError as cexc:
      stderr = cexc.stderr.decode("utf-8", "replace")
      return OracleResult("pipeline", "fail", f"clang failed:\n{stderr}")
    return OracleResult(
      "pipeline", "skip",
      f"both forms compiled; kernel run unavailable ({exc})",
    )
  except subprocess.CalledProcessError as exc:
    stderr = exc.stderr.decode("utf-8", "replace")
    return OracleResult("pipeline", "fail", f"clang failed:\n{stderr}")

  if single.action != split.action:
    return OracleResult(
      "pipeline", "fail",
      f"action diverged: single={single.action.value} "
      f"split={split.action.value}",
    )
  if single.output_packet != split.output_packet:
    return OracleResult(
      "pipeline", "fail",
      "output_packet diverged between single and split forms",
    )
  if single.counter_deltas != split.counter_deltas:
    return OracleResult(
      "pipeline", "fail",
      f"counter deltas diverged: single={single.counter_deltas} "
      f"split={split.counter_deltas}",
    )
  return OracleResult("pipeline", "pass", "")


def _run_args(program, case, c_source):
  """Positional args for bpf_runner.run_full for one compiled form."""
  map_init, n_slots, has_log = _bpf_map_init(program, case, c_source)
  return (c_source, case.packet.raw, map_init, n_slots, has_log)


def _seq_spec_oracle(case: pkt.PktCase) -> OracleResult:
  """Existence check: every sequence step needs an expected.bpf_action."""
  for i, step in enumerate(case.sequence):
    if "bpf_action" not in step.expected:
      return OracleResult(
        "spec", "fail",
        f"sequence[{i}] ({step.name}) missing expected.bpf_action",
      )
  return OracleResult("spec", "pass", "")


def _station(case: pkt.PktCase, step) -> tuple:
  """(zone, hook): the block a sequence step's packet meets, the case's
  own for `step` None or a step that names neither."""
  if step is None:
    return (case.ingress_zone, case.hook)
  if step.from_box:
    return (step.zone or case.ingress_zone, BOX_HOOK)
  return (step.zone or case.ingress_zone, step.hook or case.hook)


# The station of a step the box itself sends (`PktStep.from_box`): the
# bundle's egress tracker on the zone's interfaces, not a block.
BOX_HOOK = "box"


def _station_program(full, station: tuple):
  """The block a station is, for its tables: a step the box sends is
  read as its zone's @xdp block, whose object declares every map the
  egress tracker shares."""
  zone, hook = station
  return _zone_program(full, zone, ast.HOOK_XDP if hook == BOX_HOOK
                       else hook)


def _station_source(full, station: tuple, force_nat: bool) -> str:
  """The C of the object a station's packet meets: a block's, or the
  bundle's egress tracker for a step the box sends, unpinned as the
  oracles load every object."""
  if station[1] == BOX_HOOK:
    return emitter.emit_egress_tracker(
      l7=emitter.bundle_holds_l7(full),
      box_dns=analyzer.box_dns_refs(full),
      decls=emitter.table_decls_by_name(full),
      ct=emitter.bundle_reads_conntrack(full), pinned=False)
  program = _zone_program(full, *station)
  # The other hook of a zone whose park is at @tc_egress carries the
  # server-facing check, which only the whole unit says.
  unit = full if out_holds(full, station[0]) else None
  return emitter.emit(program, force_nat=force_nat, unit=unit)


def out_holds(full, zone) -> bool:
  """Whether `zone`'s @tc_egress block holds the box's own flows (a
  case with no zone: some zone's does)."""
  held = emitter.tc_out_holding_zones(full)
  return bool(held) and (zone is None or zone in held)


def _seq_interpreter_oracle(case: pkt.PktCase) -> OracleResult:
  """Evaluate every step through one carried-over conntrack table."""
  try:
    program = analyzer.analyze(parser.parse(case.source_fw))
  except FwlException as exc:
    return OracleResult(
      "interpreter", "error",
      f"unexpected compile error: {exc.error.format()}",
    )
  # Both single-packet oracles have always done this and neither
  # sequence oracle did, so a multi-zone `sequence:` case ran against
  # whichever @xdp block came first and ignored its `ingress_zone`
  # entirely. Both oracles ignored it the same way, which is why no
  # differential run could notice: the case simply measured a
  # different program than it named.
  full = program
  program = _zone_program(program, case.ingress_zone, case.hook)
  # A step that names the zone's other hook meets that block's program,
  # with every piece of state carried over.
  programs = {_station(case, None): program}
  for step in case.sequence:
    if step.from_box:
      continue
    if _station(case, step) not in programs:
      programs[_station(case, step)] = _zone_program(
        full, *_station(case, step))
  ct = _seed_table(case)
  # NAT state is carried across the sequence for the same reason the
  # conntrack table is: the BPF oracle loads the program once, so its
  # `fwl_nat` map persists between packets. Passing no NatState here
  # (the previous behaviour) meant a sequence's reply packet was
  # evaluated with no mappings at all — the interpreter could not
  # observe a mapping installed by an earlier step, which is precisely
  # what makes an SNAT-then-reply case testable.
  nat = _build_nat_state(case) or interpreter.NatState()
  # One private copy carried across the steps: the buckets must
  # accumulate between packets, but must not reach the BPF oracle.
  rl_state = _private_rl_state(case, program)
  # The table contents, carried across steps and changed by each step's
  # table_add / table_del before its packet -- what `fd` does to a
  # running box between two packets.
  # Every block's tables: a step may write one only the zone's other
  # block reads.
  tables = _seed_dns_tables(
    case, _canonical_tables(full, case.table_data or {}))
  # The endpoint's identity, carried across steps and changed by a
  # step's `endpoint_ident` the way `fd` changes it on a running box.
  endpoint_ident = case.endpoint_ident
  endpoint_addrs = case.endpoint_addrs
  endpoints = _case_endpoints(program, case)
  svc_state = _service_state(case)
  # The node's drop-event budget, carried across the steps as the BPF
  # oracle's window is, and moved by each step's `advance`.
  drops = interpreter.DropLimiter(interpreter.drop_events_rate(program))
  # A `reject`'s budget of answers likewise.
  rejects = interpreter.RejectLimiter()
  # And the flow records' sample and budget.
  flows = interpreter.flow_limiter(program)
  # Layer 7: f-l7 stood in for, across the steps, deciding by this
  # interpreter's evaluation of the block's rules.
  l7env = _l7_env(full, program, tables, case.box_addrs)
  # Steps are numbered from 1, as a person counts them (`sequence[i]`
  # paths stay the YAML's 0-based index).
  for i, step in enumerate(case.sequence, 1):
    if l7env is not None:
      l7env.fresh = step.l7_heartbeat == "fresh"
    want = _EXPECTED_TO_XDP[step.expected.get("bpf_action", "allow")]
    service_lb.age_affinity(svc_state.aff, step.advance)
    service_lb.age_rev(svc_state.rev, step.advance)
    drops.advance(step.advance)
    rejects.advance(step.advance)
    flows.advance(step.advance)
    interpreter.advance_dns(tables, step.advance)
    _apply_table_ops(full, tables, step)
    if step.endpoint_ident == "detach":
      endpoint_ident = None
    elif step.endpoint_ident is not None:
      endpoint_ident = step.endpoint_ident
    if step.endpoint_addrs is not None:
      endpoint_addrs = step.endpoint_addrs
    if step.from_box:
      # The egress tracker passes every packet; what it learns and
      # tracks is what the next steps read.
      interpreter.box_egress(full, step.packet.fields, ct, tables)
      if want != interpreter.XdpAction.PASS:
        return OracleResult(
          "interpreter", "fail",
          f"step {i} ({step.name}): expected {_word(want)}, got pass")
      ct_diff = _check_conntrack(step.expected, ct.entries(),
                                 "interpreter")
      if ct_diff:
        return OracleResult(
          "interpreter", "fail", f"step {i} ({step.name}): {ct_diff}")
      continue
    res = interpreter.evaluate_full(
      programs[_station(case, step)], step.packet.fields, rl_state,
      geoip_data=(case.geoip_data or None), conntrack=ct, nat=nat,
      # `tables`, never `tables or None`: an empty dict is the one
      # `remember` writes into, and None would hand every step a
      # fresh one, forgetting what the steps before it learned.
      table_data=tables, endpoint_ident=endpoint_ident,
      endpoint_addrs=endpoint_addrs, services=svc_state,
      endpoints=endpoints, drops=drops, cpu=step.cpu, flows=flows,
      rejects=rejects, l7=l7env, box=frozenset(case.box_addrs),
    )
    l7_diff = _check_l7(
      step.expected, res.l7_stats,
      ct.l7_value(l7env.last_key) if l7env and l7env.last_key else None,
      program, "interpreter")
    if l7_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {l7_diff}")
    drop_diff = _check_drops(step.expected, res.drop_events,
                             res.drop_stats, "interpreter")
    if drop_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {drop_diff}")
    flow_diff = _check_flows(step.expected, res.flow_records,
                             res.flow_stats, "interpreter")
    if flow_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {flow_diff}")
    svc_diff = _check_services(
      step.expected, res.service_stats, _interp_flows(svc_state),
      "interpreter")
    if svc_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {svc_diff}")
    masq_diff = _check_masq(
      step.expected, res.masq_stats,
      nat._reply if _masq_zone(program) is not None else None,
      "interpreter", dsr=res.dsr_stats)
    if masq_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {masq_diff}")
    if _masq_zone(program) is None:
      nat_diff = _check_xdp_nat(step.expected, nat.view(), "interpreter")
      if nat_diff:
        return OracleResult(
          "interpreter", "fail", f"step {i} ({step.name}): {nat_diff}")
    dlv = _interpreter_deliver(program, endpoints, res, step.packet.fields)
    action = dlv.action if dlv is not None else res.action
    if action != want:
      return OracleResult(
        "interpreter", "fail",
        f"step {i} ({step.name}): expected {_word(want)}, "
        f"got {_word(action)}",
      )
    if ("redirect_zone" in step.expected and action == want
        and want == interpreter.XdpAction.REDIRECT
        and res.redirect_zone != step.expected["redirect_zone"]):
      return OracleResult(
        "interpreter", "fail",
        f"step {i} ({step.name}): expected a redirect to "
        f"{step.expected['redirect_zone']}, got one to "
        f"{res.redirect_zone}")
    verdict_diff = _check_verdicts(
      step.expected, _interp_verdicts(
        programs[_station(case, step)], action, step.packet.raw),
      "interpreter")
    if verdict_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {verdict_diff}")
    ct_diff = _check_conntrack(step.expected, ct.entries(), "interpreter")
    if ct_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {ct_diff}")
    if endpoints or "delivered_to" in step.expected:
      diff = _check_delivery(
        step.expected,
        [dlv.delivered_to] if dlv and dlv.delivered_to else [], None,
        "interpreter")
      if diff:
        return OracleResult(
          "interpreter", "fail", f"step {i} ({step.name}): {diff}")
      if dlv is not None and dlv.rewrite:
        res.output_packet = {**(res.output_packet or {}), **dlv.rewrite}
    # A sequence step may assert `output_packet` — the schema has always
    # allowed it — but nothing checked it, so the assertion was a no-op
    # and a case could claim to verify a rewrite while verifying only
    # the action. It is the only way to observe a NAT rewrite across a
    # sequence, since rule evaluation sees pre-rewrite values.
    op_diff = _check_output_packet(
      step.expected.get("output_packet"), res.output_packet, "interpreter"
    )
    if op_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {op_diff}"
      )
    # `counter_changes` and `log_events` have the same history as
    # `output_packet` did: the schema accepts them on a sequence step
    # (pkt._SEQUENCE_STEP_KEYS -> _EXPECTED_KEYS, and the counter names
    # are even validated against the policy) and NOTHING checked them,
    # so a case could claim to verify a rate-limited counter and verify
    # only the action. It is also the only way to observe the
    # side-effect emitter's bucket, which is per-packet state a
    # single-packet case cannot reach.
    cc_diff = _check_counter_changes(
      step.expected.get("counter_changes", {}), res.counter_changes
    )
    if cc_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {cc_diff}"
      )
    log_diff = _check_log_events(
      step.expected.get("log_events", []), res.log_events
    )
    if log_diff:
      return OracleResult(
        "interpreter", "fail", f"step {i} ({step.name}): {log_diff}"
      )
  return OracleResult("interpreter", "pass", "")


@dataclasses.dataclass
class _SeqInputs:
  """What a sequence's BPF run is given: the objects, the seeds, and
  what changes between the steps (`_seq_bpf_inputs`)."""
  program: Any
  full: Any
  c_source: str
  others: list
  hooks: list
  step_objects: list
  map_init: dict
  step_ops: list
  counter_slots: dict
  has_log: bool
  packets: list
  endpoints: tuple
  zone_by_id: dict
  emitted_zone: str


def _seq_bpf_inputs(program, case: pkt.PktCase) -> _SeqInputs:
  """The BPF run of a sequence case, before it runs: shared by the BPF
  oracle and the XDP NodePort oracle, which must seed and change the
  maps exactly as it does."""
  # See _seq_interpreter_oracle: without this the emitted object is
  # the first zone's, whatever the case declared.
  full = program
  program = _zone_program(program, case.ingress_zone, case.hook)
  # A sequence that crosses zones loads each as `fd` loads a bundle:
  # every zone reverses the NAT when any zone translates.
  force_nat = (any(s.zone for s in case.sequence)
               and emitter.bundle_uses_nat(full))
  c_source = emitter.emit(program, force_nat=force_nat)
  # The zone's other hook, when a step names it: its own object, loaded
  # onto this one's bundle-wide maps.
  # Or another zone's @xdp block, when a step names one: a gateway's
  # flow through both of its zones.
  first = _station(case, None)
  hooks = [first] + sorted({_station(case, s) for s in case.sequence}
                           - {first})
  others = [_station_source(full, h, force_nat) for h in hooks[1:]]
  step_objects = [hooks.index(_station(case, s)) for s in case.sequence]
  map_init = _build_map_init(program, case.state)
  for name, entries in _build_geoip_map_init(
    program, case.geoip_data or {}
  ).items():
    map_init[name] = entries
  # Every hook's tables: a table only the zone's other block reads (the
  # names a @tc_egress observe classes by) is that object's own map, and
  # is seeded where it is, as `fd` fills every map of the bundle.
  for h in hooks:
    for name, entries in _build_table_map_init(
      _station_program(full, h),
      _bpf_cgroup_tables(_station_program(full, h), case)
    ).items():
      map_init.setdefault(name, {}).update(entries)
  map_init.update(_build_conntrack_map_init(
    case.conntrack_seed, case.conntrack_seed_states))
  # Seed `fwl_nat` / `fwl_nat_cfg` here too. The single-packet path has
  # always done this; omitting it meant a sequence that declared
  # `state.nat` was run with those maps empty on this oracle and seeded
  # on the interpreter — a divergence built into the harness rather
  # than the compiler.
  for name, entries in _build_nat_map_init(case).items():
    map_init[name] = entries
  map_init.update(_build_dns_seed_map_init(full, case))
  map_init.update(_endpoint_map_init(c_source, case.endpoint_ident))
  endpoints = _case_endpoints(program, case) if case.endpoints else ()
  map_init.update(_endpoint_addr_map_init(c_source, endpoints, case.sender))
  map_init.update(_source_addr_map_init(c_source, program, case))
  map_init.update(_service_lb_init(program, case.table_data or {}))
  map_init.update(_service_flow_init(c_source, case))
  # Whichever of the step objects reads `pkt.to_box`: the maps are the
  # bundle's.
  map_init.update(_box_map_init("\n".join([c_source] + others), case))
  counter_slots = _parse_counter_table(c_source)
  has_log = any(r.action == ast.Action.LOG for r in program.rules)
  packets = [step.packet.raw for step in case.sequence]
  # The ring carries a numeric zone tag; resolving it needs this
  # compilation's own id -> name table, exactly as the single-packet
  # oracle does. A sequence step asserting `log_events` reaches the
  # same comparison, so it needs the same resolution.
  zone_by_id = {
    zid: name for name, zid in
    log_abi.zone_ids(emitter.emitting_zone_names(program)).items()
  }
  emitted_zone = program.hook.interface
  step_ops = [_merged_table_map_ops(
    [_station_program(full, h) for h in hooks], step)
    for step in case.sequence]
  # A step's endpoint relabel rides with its table writes: both are
  # `fd` changing a map between two packets on the same loaded object.
  for (t_up, t_del), (e_up, e_del), (a_up, a_del) in zip(
      step_ops, _endpoint_step_ops(c_source, case.sequence),
      _source_step_ops([([c_source] + others)[k] for k in step_objects],
                       program, case)):
    t_up.update(e_up)
    t_del.update(e_del)
    t_up.update(a_up)
    t_del.update(a_del)
  # Services: `fd` rederives a selection map whenever its backend table
  # changes, so a step that writes tables rewrites the selection map
  # from the tables as the step leaves them.
  tables = _canonical_tables(program, case.table_data or {})
  prev_lb = _service_lb_init(program, tables)
  for step, (t_up, t_del) in zip(case.sequence, step_ops):
    if not (step.table_add or step.table_del):
      continue
    _apply_table_ops(program, tables, step)
    lb = _service_lb_init(program, tables)
    for name, entries in lb.items():
      t_up.setdefault(name, {}).update(entries)
      gone = [k for k in prev_lb.get(name, {}) if k not in entries]
      if gone:
        t_del.setdefault(name, []).extend(gone)
    prev_lb = lb
  # A step's `advance`: the program's clock cannot be moved, so every
  # affinity entry's timestamp is moved back instead, before the packet.
  aged = _AGED_MAPS + _dns_learned_maps(program)
  step_ops = [
    (t_up, t_del, {m: int(step.advance * 1e9) for m in aged
                   if f"{m} SEC" in c_source} if step.advance else {})
    for step, (t_up, t_del) in zip(case.sequence, step_ops)]
  return _SeqInputs(
    program=program, full=full, c_source=c_source, others=others,
    hooks=hooks, step_objects=step_objects, map_init=map_init,
    step_ops=step_ops, counter_slots=counter_slots, has_log=has_log,
    packets=packets, endpoints=endpoints, zone_by_id=zone_by_id,
    emitted_zone=emitted_zone)


def _redirect_devmap_init(c_source: str, case: pkt.PktCase
                          ) -> dict[str, dict[bytes, bytes]]:
  """Slot 0 of every devmap of `c_source`, when a step expects a
  redirect: the test namespace's loopback (ifindex 1).

  `bpf_redirect_map` on an empty slot returns its flags' fallback,
  XDP_ABORTED, which BPF_PROG_TEST_RUN reports with no verdict. With an
  interface in the slot the program returns XDP_REDIRECT and its frame,
  which BPF_PROG_TEST_RUN hands back without sending it, so a
  sequence's redirecting steps are checked like any other step (the
  action, the frame, the NAT mappings). The zone it went to stays the
  interpreter's to check. Without such a step the maps stay empty."""
  if not any(s.expected.get("bpf_action") == "redirect"
             for s in case.sequence):
    return {}
  return {name: {struct.pack("<I", 0): struct.pack("<I", 1)}
          for name in re.findall(r"\}\s*(fwl_devmap_\w+)\s+SEC", c_source)}


def _seq_bpf_oracle(case: pkt.PktCase) -> OracleResult:
  """Load the program once and run every step's packet against it."""
  try:
    program = analyzer.analyze(parser.parse(case.source_fw))
  except FwlException:
    return OracleResult(
      "bpf", "skip", "skipped because compile failed (see interpreter)"
    )
  # An entry seeded older than the host, or one a step's `advance`
  # would age past boot (`bpf_runner.age_map` raises), cannot be shown.
  young = _seed_before_boot(case) or _shallow_cgroup(case)
  if young:
    return OracleResult("bpf", "skip", young)
  inp = _seq_bpf_inputs(program, case)
  try:
    l3_hooks = _l3_hooks(program, inp)
  except ValueError as exc:
    return OracleResult("bpf", "error", str(exc))
  if l3_hooks is not None:
    # The device runs both of the zone's objects, as `fd` attaches them:
    # what the egress program puts into its ingress meets the other.
    zone = inp.hooks[0][0]
    for hook in (ast.HOOK_TC_INGRESS, ast.HOOK_TC_EGRESS):
      if hook not in l3_hooks:
        inp.others.append(_station_source(program, (zone, hook), False))
        l3_hooks.append(hook)
  if emitter.bundle_holds_l7(inp.program):
    if l3_hooks is not None and bpf_runner._can_load_bpf():
      if not bpf_runner.can_build_netns():
        return OracleResult(
          "bpf", "skip", "an L3 device's case runs on a TUN device in a "
          "network namespace of its own, which this process may not make")
      # The bench's device is made in a namespace of the run's own.
      return bpf_runner.in_private_netns(
        _seq_l7_bpf_oracle, (case, inp, l3_hooks), [])
    return _seq_l7_bpf_oracle(case, inp, l3_hooks)
  # See _seq_interpreter_oracle: `_seq_bpf_inputs` selects the block
  # with `_zone_program(program, case.ingress_zone, case.hook)`, and
  # `inp.program` is that block.
  program, c_source, others = inp.program, inp.c_source, inp.others
  step_objects, map_init, step_ops = (inp.step_objects, inp.map_init,
                                      inp.step_ops)
  map_init.update(_redirect_devmap_init(c_source, case))
  counter_slots, has_log, packets = (inp.counter_slots, inp.has_log,
                                     inp.packets)
  endpoints, zone_by_id, emitted_zone = (inp.endpoints, inp.zone_by_id,
                                         inp.emitted_zone)
  try:
    results = bpf_runner.run_sequence(
      c_source, packets, map_init, len(counter_slots), has_log,
      step_map_ops=step_ops, others=others, step_objects=step_objects,
      shared=_shared_maps(c_source, others),
      step_cpus=[step.cpu for step in case.sequence],
      l3_hooks=l3_hooks, sockets=case.node_sockets,
    )
  except bpf_runner.BpfUnavailable as exc:
    try:
      bpf_runner.check_compiles(c_source)
    except subprocess.CalledProcessError as cexc:
      stderr = cexc.stderr.decode("utf-8", "replace")
      return OracleResult(
        "bpf", "fail",
        f"clang failed to compile emitter output:\n{stderr}",
      )
    if isinstance(exc, bpf_runner.ClockBeforeBoot):
      return OracleResult("bpf", "skip", f"{exc}; clang compile passed")
    return OracleResult(
      "bpf", "skip",
      f"BPF_PROG_RUN unavailable ({exc}); clang compile passed",
    )
  except subprocess.CalledProcessError as exc:
    stderr = exc.stderr.decode("utf-8", "replace")
    return OracleResult("bpf", "fail", f"clang failed:\n{stderr}")
  for i, (step, res) in enumerate(zip(case.sequence, results), 1):
    want = _EXPECTED_TO_XDP[step.expected.get("bpf_action", "allow")]
    if res.action != want:
      return OracleResult(
        "bpf", "fail",
        f"step {i} ({step.name}): expected {_word(want)}, "
        f"got {_word(res.action)}",
      )
    ct_diff = _check_conntrack(step.expected, _ct_from_bytes(res.ct_maps),
                               "bpf")
    if ct_diff:
      return OracleResult("bpf", "fail", f"step {i} ({step.name}): {ct_diff}")
    if endpoints or "delivered_to" in step.expected:
      diff = _check_delivery(
        step.expected,
        _delivered_by_mac(res.action, res.output_packet, endpoints), None,
        "bpf")
      if diff:
        return OracleResult("bpf", "fail", f"step {i} ({step.name}): {diff}")
    if not endpoints or _masq_zone(program) is not None:
      svc_diff = _check_services(
        step.expected, _service_named(c_source, res.service_deltas),
        _service_bpf_flows(res.service_flows), "bpf")
      if svc_diff:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): {svc_diff}")
    if _masq_zone(program) is not None:
      masq_diff = _check_masq(
        step.expected, _masq_named(c_source, res.masq_deltas),
        _nat_from_bytes(res.nat_maps.get("fwl_nat", {}),
                        res.nat_maps.get("fwl_nat6")), "bpf",
        dsr=_dsr_named(c_source, res.dsr_deltas))
      if masq_diff:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): {masq_diff}")
    elif "fwl_nat" in getattr(res, "nat_maps", {}):
      nat_diff = _check_xdp_nat(
        step.expected, _xdp_nat_from_bytes(res.nat_maps["fwl_nat"]), "bpf")
      if nat_diff:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): {nat_diff}")
    want_op = step.expected.get("output_packet")
    if want_op is not None:
      op_diff = _check_output_packet(
        want_op, _decode_output_packet(res.output_packet), "bpf"
      )
      if op_diff:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): {op_diff}"
        )
      csum_diff = _checksum_diag(res.output_packet)
      if csum_diff:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): {csum_diff}"
        )
    # See _seq_interpreter_oracle: the schema accepted these on a step
    # and neither sequence oracle read them.
    expected_cc = step.expected.get("counter_changes", {})
    if expected_cc and counter_slots:
      cc_diff = _check_counter_changes(
        expected_cc,
        _slot_deltas_to_named(res.counter_deltas, counter_slots),
      )
      if cc_diff:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): {cc_diff}"
        )
    # Same zone-tag check the single-packet oracle runs, and for the
    # same reason: the tag is a constant travelling source -> clang ->
    # ring, and a struct-layout slip that puts the right bytes at the
    # wrong offset is invisible to a field-by-field comparison that
    # never looks at it.
    for j, e in enumerate(res.log_events):
      got = zone_by_id.get(e.zone_id)
      if got != emitted_zone:
        return OracleResult(
          "bpf", "fail",
          f"step {i} ({step.name}): log_events[{j}].zone_id "
          f"0x{e.zone_id:08X} resolves to {got!r}, but this object "
          f"was emitted for zone {emitted_zone!r}",
        )
    drop_diff = _check_drops(step.expected, *_bpf_drops(res, program),
                             "bpf")
    if drop_diff:
      return OracleResult(
        "bpf", "fail", f"step {i} ({step.name}): {drop_diff}")
    verdict_diff = _check_verdicts(
      step.expected, getattr(res, "verdict_deltas", {}), "bpf")
    if verdict_diff:
      return OracleResult(
        "bpf", "fail", f"step {i} ({step.name}): {verdict_diff}")
    flow_diff = _check_flows(step.expected, *_bpf_flows(res, program),
                             "bpf")
    if flow_diff:
      return OracleResult(
        "bpf", "fail", f"step {i} ({step.name}): {flow_diff}")
    expected_le = step.expected.get("log_events", [])
    if expected_le:
      bpf_log = [
        interpreter.LogEvent(
          zone=zone_by_id[e.zone_id],
          rule_index=e.rule_index, proto=e.proto,
          src_ip=e.src_ip, dst_ip=e.dst_ip,
          src_port=e.src_port, dst_port=e.dst_port,
          syn=e.syn, ack=e.ack,
        )
        for e in res.log_events
      ]
      log_diff = _check_log_events(expected_le, bpf_log)
      if log_diff:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): {log_diff}"
        )
  return OracleResult("bpf", "pass", "")


def _l7_env(full, program, tables,
            local: tuple = ()) -> "interpreter.L7Env | None":
  """f-l7 stood in for, for a sequence of a unit that holds flows: it
  decides by the interpreter's evaluation of the case's block, which
  is the block whose park copies. `local` is the box's own addresses
  (the case's `box_addresses`). None for a unit without a park."""
  if not emitter.bundle_holds_l7(full):
    return None
  zp = program.programs[0]

  def decide(wire, facts, tail):
    return interpreter.l7_decide(zp, wire, facts, tables, tail=tail)
  return interpreter.L7Env(standin=l7_standin.Standin(decide),
                           tc_holders=emitter.tc_holding_zones(full),
                           tc_out_holders=emitter.tc_out_holding_zones(
                             full),
                           local=frozenset(local))


def _box_map_init(c_source: str, case: pkt.PktCase) -> dict:
  """The box's own addresses, the case's `box_addresses`, as fwd writes
  them into `l7_abi.LOCAL_MAPS` before the object is attached: nothing
  for an object that declares neither map (it neither reads
  `pkt.to_box` nor holds flows) or a case that names none."""
  if not case.box_addrs or not any(
      f"}} {name} SEC" in c_source for name in l7_abi.LOCAL_MAPS):
    return {}
  return l7_local_entries(case.box_addrs)


def l7_local_entries(local: tuple) -> dict[str, dict[bytes, bytes]]:
  """The box's own addresses as fwd writes them into
  `l7_abi.LOCAL_MAPS`: {map: {key: value}}, the IPv4 key the address in
  network order, the IPv6 key its 16 bytes, the value 1."""
  v4, v6 = l7_abi.LOCAL_MAPS
  out: dict[str, dict[bytes, bytes]] = {v4: {}, v6: {}}
  for a in local:
    out[v4 if a.version == 4 else v6][a.packed] = b"\x01"
  return out


def _l7_rule_name(value: l7_abi.CtValue, program) -> Any:
  """`l7_rule` as a case writes it: the rule's index in its block,
  `default`, `bypass`, or `none`."""
  if value.l7_rule == l7_abi.RULE_BYPASS:
    return "bypass"
  if value.l7_rule == l7_abi.RULE_NONE:
    return "none"
  zp = program.programs[0]
  park = zp.l7_park
  if park is None:
    return value.l7_rule
  k = park.position + value.l7_rule
  return k if k < len(zp.rules) else "default"


def _l7_tail_name(value: l7_abi.CtValue, program) -> Any:
  """A TERMINATE entry's datapath tail pick (`l7_copies`) as a case
  writes it: the picked rule's index in its block, `default`, or
  `none`."""
  if value.l7_copies == 0:
    return "none"
  zp = program.programs[0]
  park = zp.l7_park
  if park is None:
    return value.l7_copies - 1
  k = park.position + value.l7_copies - 1
  return k if k < len(zp.rules) else "default"


def _check_l7(expected: dict, stats: dict, value, program,
              oracle: str) -> str:
  """`expected.l7` against what the park did and the flow's entry."""
  want = expected.get("l7")
  if not want:
    return ""
  if "stats" in want:
    got = {k: v for k, v in stats.items() if v}
    if got != dict(want["stats"]):
      return f"l7 stats: expected {want['stats']}, got {got} ({oracle})"
  state = (l7_abi.STATE_NAMES[value.l7_state] if value is not None
           else "none")
  if "state" in want and want["state"] != state:
    return f"l7 state: expected {want['state']}, got {state} ({oracle})"
  if "rule" in want:
    got_rule = _l7_rule_name(value, program) if value is not None else None
    if want["rule"] != got_rule:
      return f"l7 rule: expected {want['rule']}, got {got_rule} ({oracle})"
  if "onward" in want:
    # A TERMINATE entry's onward source (`l7_abi.onward_source`).
    src = l7_abi.onward_source(value) if value is not None else 0
    got_onward = str(ipaddress.IPv4Address(src)) if src else "none"
    if want["onward"] != got_onward:
      return (f"l7 onward source: expected {want['onward']}, got "
              f"{got_onward} ({oracle})")
  if "tail" in want:
    # A TERMINATE entry's datapath tail pick (`l7_copies`): the tail's
    # entry plus one, 0 for none.
    got_tail = _l7_tail_name(value, program) if value is not None else None
    if want["tail"] != got_tail:
      return (f"l7 tail: expected {want['tail']}, got {got_tail} "
              f"({oracle})")
  if "guard" in want:
    got_guard = value.l7_guard if value is not None else None
    if want["guard"] != got_guard:
      return (f"l7 guard: expected {want['guard']}, got {got_guard} "
              f"({oracle})")
  return ""


def _ct_l7_from_bytes(dumps: dict) -> dict:
  """`conntrack` / `conntrack6` dumps as {interpreter key: CtValue}."""
  import ipaddress
  names = {v: k for k, v in pkt._CONNTRACK_PROTO_NUM.items()}
  names6 = {v: k for k, v in pkt._CONNTRACK6_PROTO_NUM.items()}
  out = {}
  for kb, vb in dumps.get("conntrack", {}).items():
    src, dst = struct.unpack(">II", kb[:8])
    sport, dport, proto = struct.unpack("<HHB", kb[8:13])
    out[(names.get(proto, proto), src, dst, sport, dport)] = (
      l7_abi.CtValue.unpack(vb))
  for kb, vb in dumps.get("conntrack6", {}).items():
    sport, dport, proto = struct.unpack("<HHB", kb[32:37])
    out[(names6.get(proto, proto), ipaddress.IPv6Address(kb[:16]),
         ipaddress.IPv6Address(kb[16:32]), sport, dport)] = (
      l7_abi.CtValue.unpack(vb))
  return out


def _l7_wire_fields(t: l7_abi.Tuple, proto: str = "tcp",
                    cgroups: int = 0) -> dict:
  """A copy event's wire tuple as a builder's decoded fields, with the
  event's `cgroups`, which `pkt.cgroup in` reads in its place
  (`interpreter._cgroup_in`)."""
  if t.family == 6:
    return {"proto": proto, "ether_type": 0x86DD, "src_ip6": t.saddr,
            "dst_ip6": t.daddr, "src_port": t.sport, "dst_port": t.dport,
            "cgroup_bits": cgroups}
  return {"proto": proto, "ether_type": 0x0800, "src_ip": t.saddr,
          "dst_ip": t.daddr, "src_port": t.sport, "dst_port": t.dport,
          "cgroup_bits": cgroups}


def _l7_feed(bench, standin, events, zp) -> None:
  """Hand the drained copies to f-l7's stand-in and write what it
  decides into the flow's entry, as f-l7 would before the next packet:
  the state, the rule, the guard and the rule's tag (`zp`'s)."""
  for ev in events:
    d = ev.data
    off = ev.l4_off
    udp = ev.proto == l7_abi.IPPROTO_UDP
    if udp:
      seq = 0
      ulen = struct.unpack(">H", d[off + 4:off + 6])[0]
      payload = d[off + 8:off + ulen]
    else:
      seq = struct.unpack(">I", d[off + 4:off + 8])[0]
      doff = (d[off + 12] >> 4) * 4
      payload = d[off + doff:ev.pkt_len]
    proto = "udp" if udp else "tcp"
    k = ev.key
    decision = standin.copy((k.family, k.saddr, k.daddr, k.sport, k.dport),
                            ev.kind, ev.base_seq, seq, payload,
                            _l7_wire_fields(ev.wire, proto, ev.cgroups),
                            tail=ev.tail,
                            proto=proto)
    if decision is not None:
      bench.verdict(k.saddr, k.daddr, k.sport, k.dport, decision.state,
                    guard=decision.guard, rule=decision.rule,
                    proto=ev.proto,
                    tag=interpreter.l7_decided_tag(zp, decision))


# The terminate mark the Layer 7 sequence oracle writes for a park at an
# endpoints zone (a Kubernetes node's `l7.terminate_mark`).
TERMINATE_MARK = 0x2000
# f-l7's mark (fd.yaml `l7.mark`) the oracle writes on an L3 device.
L3_L7_MARK = 0x10000000

_L7_SEQ_UNSUPPORTED = ("table_add", "table_del", "endpoint_ident",
                       "endpoint_addrs")


def _l3_hooks(full, inp) -> list[str] | None:
  """The hook of each object a sequence's steps run through, where they
  are an L3 device's zone's (FWL_V04_SPEC.md § L3 devices: run on a
  TUN device, `l3_oracle`), or None. Raises ValueError for a sequence
  that crosses from one into another zone: the device is the zone's
  alone."""
  zones = {zone for zone, _hook in inp.hooks}
  l3 = [e for e in full.endpoints
        if e.name in zones and e.is_l3 and e.l3_rules]
  if not l3:
    return None
  if len(zones) > 1 or any(hook not in (ast.HOOK_TC_INGRESS,
                                        ast.HOOK_TC_EGRESS)
                           for _zone, hook in inp.hooks):
    raise ValueError(
      f"a sequence on an L3 device's zone ({l3[0].name}) runs on that "
      f"device alone: its steps may name its two hooks, and no other "
      f"zone")
  return [hook for _zone, hook in inp.hooks]


def _seq_l7_bpf_oracle(case: pkt.PktCase, inp,
                       l3_hooks: list[str] | None = None) -> OracleResult:
  """A sequence of a unit that holds flows: the object loaded once in
  `l7_bench`, each step's frame run, the copies it made handed to
  f-l7's stand-in (deciding by the interpreter's evaluation, as
  LAYER7_PHASE1.md milestone 2 has it) and the decision written into
  the entry before the next step. Checks the verdict, `expected.l7`
  and `expected.conntrack`; a step that asks for anything else this
  oracle does not read fails rather than passing unread."""
  if not bpf_runner._can_load_bpf():
    try:
      bpf_runner.check_compiles(inp.c_source)
    except subprocess.CalledProcessError as exc:
      stderr = exc.stderr.decode("utf-8", "replace")
      return OracleResult(
        "bpf", "fail", f"clang failed to compile emitter output:\n{stderr}")
    return OracleResult(
      "bpf", "skip", "BPF_PROG_RUN unavailable; clang compile passed")
  readable = {"bpf_action", "l7", "conntrack", "redirect_zone"}
  for i, step in enumerate(case.sequence, 1):
    extra = (set(step.expected) - readable) | {
      k for k in _L7_SEQ_UNSUPPORTED if getattr(step, k, None)}
    if extra:
      return OracleResult(
        "bpf", "fail",
        f"step {i} ({step.name}): {sorted(extra)} is not read by the "
        f"Layer 7 sequence oracle")
  tables = _canonical_tables(inp.full, case.table_data or {})
  zp = inp.program.programs[0]

  def decide(wire, facts, tail):
    return interpreter.l7_decide(zp, wire, facts, tables, tail=tail)
  standin = l7_standin.Standin(decide)
  try:
    bench = l7_bench.L7Bench([inp.c_source] + inp.others,
                             l3_hooks=l3_hooks)
  except subprocess.CalledProcessError as exc:
    stderr = exc.stderr.decode("utf-8", "replace")
    return OracleResult("bpf", "fail", f"clang failed:\n{stderr}")
  with bench:
    for name, entries in inp.map_init.items():
      for k, v in entries.items():
        try:
          bench.map_put(name, k, v)
        except KeyError:
          break
    for name, entries in l7_local_entries(case.box_addrs).items():
      for k, v in entries.items():
        bench.map_put(name, k, v)
    if zp.hook.is_tc and zp.l7_park is not None and (
        zp.l7_park.terminate is not None):
      # A park at an endpoints zone marks a terminated segment itself,
      # with what fwd writes there (fd.yaml `l7.terminate_mark`).
      bench.terminate_mark(TERMINATE_MARK)
    if l3_hooks is not None:
      # On a real device the park's RSTs meet the zone's programs again,
      # by the mark fwd gives f-l7 (fd.yaml `l7.mark`).
      bench.l7_mark(L3_L7_MARK)
    for i, step in enumerate(case.sequence, 1):
      bench.heartbeat(l7_bench.now_ns() if step.l7_heartbeat == "fresh"
                      else 0)
      before_stats = bench.stats()
      before = _ct_l7_from_bytes({n: bench.dump(n)
                                  for n in ("conntrack", "conntrack6")})
      want = _EXPECTED_TO_XDP[step.expected.get("bpf_action", "allow")]
      # A step may meet the zone's other hook (a park at @tc_egress
      # and the server-facing check at the zone's @tc_ingress). A step
      # in another zone runs on the case's own object, as it always
      # has: every @xdp object carries the same server-facing check.
      obj = inp.step_objects[i - 1] if step.hook and not step.zone else 0
      try:
        action, _out = bench.run(step.packet.raw, obj=obj)
      except RuntimeError:
        # A redirect with no devmap entry aborts in BPF_PROG_TEST_RUN
        # (see _bpf_oracle); the zone it went to is the interpreter's
        # to check, and the dispatch's C is held to it by
        # test_l7_analyzer.
        if want != interpreter.XdpAction.REDIRECT:
          raise
        action = interpreter.XdpAction.REDIRECT
      if (action == interpreter.XdpAction.REDIRECT
          and inp.hooks[obj][1] == ast.HOOK_TC_EGRESS):
        # The only redirect a @tc_egress object makes is the park's at
        # a box's own segment it drops (`l7park.fwl_l7_consume`, to no
        # interface): a drop, which the socket counts as sent.
        action = interpreter.XdpAction.DROP
      _l7_feed(bench, standin, bench.events(), zp)
      after_stats = bench.stats()
      dumps = {n: bench.dump(n) for n in ("conntrack", "conntrack6")}
      after = _ct_l7_from_bytes(dumps)
      stats = {k: after_stats[k] - before_stats.get(k, 0)
               for k in after_stats}
      touched = [k for k, v in after.items()
                 if v.l7_state != l7_abi.L7_NONE and before.get(k) != v]
      if action != want:
        return OracleResult(
          "bpf", "fail",
          f"step {i} ({step.name}): expected {_word(want)}, "
          f"got {_word(action)}")
      if len(touched) > 1:
        return OracleResult(
          "bpf", "fail", f"step {i} ({step.name}): the packet changed "
          f"{len(touched)} held flows' entries")
      value = after[touched[0]] if touched else None
      diff = (_check_l7(step.expected, stats, value, inp.program, "bpf")
              or _check_conntrack(step.expected, _ct_from_bytes(dumps),
                                  "bpf")
              or (_check_l3_resets(stats, bench.l3)
                  if l3_hooks is not None else None))
      if diff:
        return OracleResult("bpf", "fail", f"step {i} ({step.name}): {diff}")
  return OracleResult("bpf", "pass", "")


def _check_l3_resets(stats: dict, outcome) -> str | None:
  """On an L3 device (`l3_oracle`), the RSTs the park counted are the
  ones the kernel moved: each `tc_rst_server` a TCP RST the device
  sent, each `tc_rst_client` a packet the stack took in from the
  device's ingress past its @tc_ingress program. None when they
  agree."""
  sent = sum(1 for p in outcome.sent
             if (f := l3_oracle.flow_of(p)) is not None and f[3] == 6
             and f[5] & 0x04)
  if sent != stats.get("tc_rst_server", 0):
    return (f"the park counted {stats.get('tc_rst_server', 0)} RSTs to "
            f"the server and the device sent {sent} (bpf)")
  if outcome.taken_in != stats.get("tc_rst_client", 0):
    return (f"the park counted {stats.get('tc_rst_client', 0)} RSTs to "
            f"the box's socket and the stack took {outcome.taken_in} in "
            f"from the device (bpf)")
  return None


def _shared_maps(c_source: str, others: list[str]) -> frozenset[str]:
  """The bundle-wide maps every one of a zone's objects declares: the
  names `fd` would pin once and load each object onto."""
  if not others:
    return frozenset()
  names = [set(re.findall(r"\}\s*(\w+)\s+SEC\(\"\.maps\"\)", src))
           for src in (c_source, *others)]
  return frozenset(
    n for n in set.intersection(*names)
    if (kind := emitter._map_kind(n)) is not None
    and kind.scope == emitter.MapScope.SHARED)


def _accel_view(step) -> tuple:
  """A chain step's maps as the oracles compare them (`accel_oracle`):
  a reverse entry's age is left out, as an affinity entry's is -- the
  two chains run some milliseconds apart."""
  fwd, rev, aff, ports = _service_bpf_flows(step.flows)
  rev = {k: v._replace(age=None) for k, v in rev.items()}
  return ((fwd, rev, aff, ports),
          _nat_from_bytes(step.tables.get("fwl_nat", {}),
                          step.tables.get("fwl_nat6")),
          _ct_from_bytes(step.tables))


def xdp_nodeport_oracle(case: pkt.PktCase) -> OracleResult | None:
  """XDP then tc is tc (FWL_V04_SPEC.md § XDP NodePort).

  For a case on the @tc_ingress block of a zone that sends Service
  flows on (`snat_remote`), with or without `accelerate = xdp`: the
  zone's XDP object is built as if it asked, and the case runs through
  `accel_oracle`'s two chains, which must agree; `expected.xdp`, where
  a case states it, is what the XDP object must have done. None for a
  case this oracle has nothing to say about."""
  if case.expected.get("compiles", True) is False:
    return None
  try:
    full = analyzer.analyze(parser.parse(case.source_fw))
    zp = _zone_program(full, case.ingress_zone, case.hook)
  except (FwlException, ValueError):
    return None
  if zp.programs[0].hook.kind != ast.HOOK_TC_INGRESS:
    return None
  zone = zp.programs[0].zone_name
  e = next((e for e in full.endpoints
            if e.name == zone and e.snat_remote), None)
  if e is None:
    return None
  steps = case.sequence or ()
  egress_steps = frozenset(i for i, s in enumerate(steps)
                           if s.hook == ast.HOOK_TC_EGRESS)
  p = accel.plan(full, e)
  if not p.active:
    return OracleResult("xdp", "skip", f"no XDP object: {p.reason}")
  accel_src = accel.emit_object(full, e)
  ingress_src = emitter.emit(zp)
  egress_src = emitter.emit(_zone_program(full, zone,
                                          ast.HOOK_TC_EGRESS))
  if case.sequence is not None:
    inp = _seq_bpf_inputs(full, case)
    packets, map_init, step_ops = inp.packets, inp.map_init, inp.step_ops
    wants = [s.expected.get("xdp") for s in case.sequence]
  else:
    map_init, _, _ = _bpf_map_init(zp, case, ingress_src)
    packets, step_ops = [case.packet.raw], None
    wants = [case.expected.get("xdp")]
  try:
    tc, xdp = accel_oracle.run(ingress_src, egress_src, accel_src,
                               packets, map_init, step_ops, egress_steps,
                               case.node_sockets)
  except bpf_runner.BpfUnavailable as exc:
    try:
      bpf_runner.check_compiles(accel_src)
    except subprocess.CalledProcessError as cexc:
      return OracleResult(
        "xdp", "fail", "clang failed on the XDP object:\n"
        + cexc.stderr.decode("utf-8", "replace"))
    return OracleResult("xdp", "skip",
                        f"kernel run unavailable ({exc}); clang passed")
  except subprocess.CalledProcessError as exc:
    return OracleResult("xdp", "fail", "clang failed:\n"
                        + exc.stderr.decode("utf-8", "replace"))
  except RuntimeError as exc:
    return OracleResult("xdp", "fail", str(exc))
  diff = accel_oracle.compare(tc, xdp, _accel_view)
  if diff:
    return OracleResult("xdp", "fail", diff)
  for i, (want, got) in enumerate(zip(wants, xdp), 1):
    if want is not None and accel_oracle.took(got) != want:
      return OracleResult(
        "xdp", "fail",
        f"step {i}: expected the XDP object to {want}, it did "
        f"{accel_oracle.took(got)}")
  return OracleResult("xdp", "pass", "")


def _with_xdp(oracles: list, case: pkt.PktCase, bpf: bool) -> list:
  """`oracles` and, where it has something to say, the XDP NodePort
  oracle's verdict."""
  if bpf:
    extra = xdp_nodeport_oracle(case)
    if extra is not None:
      oracles.append(extra)
  return oracles


def _run_sequence_case(case: pkt.PktCase, bpf: bool = True) -> CaseResult:
  """Run all oracles against a multi-packet `sequence:` case."""
  spec = _seq_spec_oracle(case)
  if spec.status != "pass":
    return CaseResult(case=case, oracles=[spec])
  oracles = [spec, _seq_interpreter_oracle(case)]
  if bpf:
    oracles.append(_seq_bpf_oracle(case))
  return CaseResult(case=case, oracles=_with_xdp(oracles, case, bpf))


def run_case(case: pkt.PktCase, bpf: bool = True) -> CaseResult:
  """Run all oracles against one .pkt case.

  `bpf` False leaves the BPF oracle out: the specification and the
  interpreter only, with no clang and no kernel (f-agent checking a
  FirewallPolicy's own cases on a node).
  """
  if case.sequence is not None:
    return _run_sequence_case(case, bpf)
  spec = _spec_oracle(case)
  if spec.status != "pass":
    return CaseResult(case=case, oracles=[spec])

  expected = (interpreter.XdpAction.PASS
              if case.expected.get("compiles", True) is False
              else _expected_action(case))
  oracles = [spec, _interpreter_oracle(case, expected)]
  if bpf:
    oracles.append(_bpf_oracle(case, expected))
  return CaseResult(case=case, oracles=_with_xdp(oracles, case, bpf))


def _build_map_init(
  program: ast.Program,
  state: dict[int, dict[Any, int]],
) -> dict[str, dict[bytes, bytes]]:
  """Translate .pkt state into the {map_name: {key: value}} layout.

  The map a rule's bucket lives in depends on its zone scope, so the
  name comes from the emitter's own `rl_map_name` rather than being
  spelled out here — a seed that went to `fwl_rl_map_<idx>` for a
  `scope=global` rule would land in a map the program never reads, and
  the BPF oracle would silently diverge from the interpreter.

  A `precision=per_cpu` bucket's value is `struct fwl_rl_state { __u64
  ts; __u32 count; }` packed to 16 bytes by the C compiler, and a
  per-CPU map takes nr_possible_cpus of them, each CPU seeded with the
  count. A `precision=exact` one is a `struct fwl_rl_shared`, one for
  every CPU (`_encode_rl_value_shared`).
  """
  if not state:
    return {}
  result: dict[str, dict[bytes, bytes]] = {}
  try:
    nr_cpus = bpf_runner.num_possible_cpus()
  except OSError:
    nr_cpus = 1
  # Tier 2 call sites first: a program is a rule list xor a Tier 2
  # body, so at most one of these lookups can match a given key.
  t2 = {c.call_index: c for c in _tier2_rate_limit_calls(program)}

  for idx, buckets in state.items():
    if not isinstance(idx, int):
      continue
    if idx in t2:
      per_field = t2[idx].per_field
      precision = t2[idx].precision
      map_name = emitter.MapNames().rate_limit_call(idx)
    elif idx < len(program.rules):
      rule = program.rules[idx]
      if rule.modifier is None:
        continue
      per_field = rule.modifier.per_field
      precision = rule.modifier.precision
      map_name = emitter.rl_map_name(rule.modifier, idx)
    else:
      continue
    entries: dict[bytes, bytes] = {}
    for raw_key, count in buckets.items():
      key_bytes = _encode_rl_key(per_field, raw_key)
      if precision is ast.RlPrecision.EXACT:
        value_bytes = _encode_rl_value_shared(count)
      else:
        value_bytes = _encode_rl_value_per_cpu(count, nr_cpus)
      entries[key_bytes] = value_bytes
    if entries:
      result[map_name] = entries
  return result


def _ct_key_bytes(key: tuple) -> tuple[str, bytes]:
  """The map a conntrack key belongs to and its key bytes.

  An IPv4 tuple `(proto, src_u32, dst_u32, sport, dport)` goes to
  `conntrack`, packed as the BPF program's `struct fwl_conn_key` (===
  the daemon's ConnKey): network-order addresses (big-endian, matching
  the program's raw `ip->saddr`), host-order ports (little-endian u16
  on the x86 test host, matching the bpf_ntohs'd port vars), the
  protocol byte, and 3 pad bytes. An IPv6 tuple (its addresses
  `ipaddress.IPv6Address`) goes to `conntrack6` as `struct
  fwl_conn_key6` (=== ConnKey6): the 16 address bytes as on the wire,
  then the same ports, protocol and padding.
  """
  import ipaddress
  proto, src, dst, sport, dport = key
  if isinstance(src, ipaddress.IPv6Address):
    proto_num = pkt._CONNTRACK6_PROTO_NUM[proto]
    return "conntrack6", (src.packed + dst.packed
                          + struct.pack("<HHB3x", sport, dport, proto_num))
  proto_num = pkt._CONNTRACK_PROTO_NUM[proto]
  return "conntrack", (struct.pack(">II", src, dst)
                       + struct.pack("<HHB3x", sport, dport, proto_num))


def _build_conntrack_map_init(
  seed: tuple, states: tuple = (),
) -> dict[str, dict[bytes, bytes]]:
  """Translate the conntrack seed into map key/value bytes, by map
  (`_ct_key_bytes`).

  The value is a `struct fwl_conn_value` whose `state` is the entry's
  in `states` ((key, state) pairs), else `tracked` (0x01), what every
  entry is made with. It has counted two packets: a seeded entry is a
  flow tracked before the case, never the anchor a lost flow's one
  segment just made, which the Layer 7 park refuses as an orphan
  (`l7park.fwl_l7_orphaned`). Empty maps are left out.
  """
  import time
  out: dict[str, dict[bytes, bytes]] = {}
  now_ns = time.monotonic_ns()
  given = dict(states)
  for key in seed:
    value = l7_abi.CtValue(
      last_seen_ns=now_ns, packets=2,
      state=given.get(key, pkt.CT_STATE_BITS["tracked"])).pack()
    name, kb = _ct_key_bytes(key)
    out.setdefault(name, {})[kb] = value
  return out


def _seed_table(case: pkt.PktCase) -> interpreter.ConntrackTable:
  """The interpreter's conntrack table as `case` seeds it."""
  return interpreter.ConntrackTable(case.conntrack_seed,
                                    dict(case.conntrack_seed_states))


def _ct_from_bytes(dumps: dict) -> dict[tuple, int]:
  """`conntrack` / `conntrack6` as the BPF oracle dumped them, as
  {interpreter key: state byte}."""
  import ipaddress
  names = {v: k for k, v in pkt._CONNTRACK_PROTO_NUM.items()}
  names6 = {v: k for k, v in pkt._CONNTRACK6_PROTO_NUM.items()}
  out: dict[tuple, int] = {}
  for kb, vb in dumps.get("conntrack", {}).items():
    src, dst = struct.unpack(">II", kb[:8])
    sport, dport, proto = struct.unpack("<HHB", kb[8:13])
    out[(names.get(proto, proto), src, dst, sport, dport)] = vb[16]
  for kb, vb in dumps.get("conntrack6", {}).items():
    sport, dport, proto = struct.unpack("<HHB", kb[32:37])
    out[(names6.get(proto, proto), ipaddress.IPv6Address(kb[:16]),
         ipaddress.IPv6Address(kb[16:32]), sport, dport)] = vb[16]
  return out


def _check_conntrack(expected: dict, table: dict, oracle: str) -> str:
  """`expected.conntrack` against `table` ({key: state byte}); the
  first entry whose state differs, or ''."""
  if "conntrack" not in expected:
    return ""
  want = pkt.parse_conntrack_expectation(expected["conntrack"],
                                         "expected.conntrack")
  for key, state in want.items():
    got = table.get(key)
    if got != state:
      return (f"conntrack {key}: expected state "
              f"{pkt.describe_ct_state(state)}, got "
              f"{pkt.describe_ct_state(got)} ({oracle})")
  return ""


_NAT_TYPE_NUM = {"snat": 1, "dnat": 2}
# `struct fwl_nat_value`'s `flags`: the emitter's FWL_NAT_F_CHAIN.
_NAT_F_CHAIN = 1


def _private_rl_state(case: pkt.PktCase, program=None) -> dict:
  """A private copy of the case's rate_limit buckets.

  The interpreter now *writes* these buckets (it models the emitted
  program's per-packet update, not just the lookup). `case.state` is
  shared by every oracle, and the BPF oracle seeds its maps from the
  same object — so handing the interpreter the original let its
  bucket updates leak into the BPF oracle's seed and drop a packet
  that should have passed. The oracles have to reach their verdicts
  from identical starting state and independent working copies; that
  independence is the whole basis for comparing them
  (F_DEVELOPMENT_METHODOLOGY.md:307-311).
  """
  raw = {idx: dict(buckets) for idx, buckets in (case.state or {}).items()}
  if program is None:
    return raw
  # A .pkt spells a Tier 2 bucket with the bare call index, because
  # that is what the author wrote in the source. The interpreter keys
  # those buckets under ("t2", idx) so the two numbering schemes can
  # never be confused for one another; translate here, at the one
  # boundary where the .pkt's spelling meets the interpreter's.
  t2 = {c.call_index for c in _tier2_rate_limit_calls(program)}
  if not t2:
    return raw
  return {
    (("t2", idx) if isinstance(idx, int) and idx in t2 else idx): buckets
    for idx, buckets in raw.items()
  }


def _tier2_rate_limit_calls(program: ast.Program) -> list:
  """Tier 2 rate_limit call sites, from the analyzer's own walk."""
  return analyzer.rate_limit_calls_tier2(program)


def _build_nat_state(case: pkt.PktCase):
  """Build the interpreter's NatState from the .pkt's state.nat block.

  Returns None when the case declares no NAT state (so the interpreter
  runs unchanged)."""
  if (case.nat_masq_ip is None and case.nat_masq_ip6 is None
      and not case.nat_mappings):
    return None  # no state.nat block: interpreter runs without NAT seed
  reply = {}
  chained = set()
  for (proto, src, dst, sport, dport, new, new_port, kind,
       chain) in case.nat_mappings:
    reply[(proto, src, dst, sport, dport)] = (kind, new, new_port)
    if chain:
      chained.add((proto, src, dst, sport, dport))
  return interpreter.NatState(masq_ip=case.nat_masq_ip, mappings=reply,
                              masq_ip6=case.nat_masq_ip6, chained=chained)


def _build_nat_map_init(case: pkt.PktCase) -> dict[str, dict[bytes, bytes]]:
  """Seed `fwl_nat` (reply mappings) and `fwl_nat_cfg` (masquerade IP)
  from the .pkt's state.nat block, byte-matching the emitted structs."""
  import time
  out: dict[str, dict[bytes, bytes]] = {}
  if case.nat_masq_ip is not None:
    out["fwl_nat_cfg"] = {
      struct.pack("<I", 0): struct.pack(">I", case.nat_masq_ip)
    }
  if case.nat_masq_ip6 is not None:
    out["fwl_nat6_cfg"] = {struct.pack("<I", 0): case.nat_masq_ip6.packed}
  v6 = [m for m in case.nat_mappings
        if isinstance(m[1], ipaddress.IPv6Address)]
  if v6:
    # struct fwl_nat6_key (40 bytes) / fwl_nat6_value (32), stamped now
    # as an IPv4 seed is.
    entries6: dict[bytes, bytes] = {}
    for proto, src, dst, sport, dport, new, new_port, kind, _ in v6:
      key = (src.packed + dst.packed + struct.pack("<HHB", sport, dport,
             pkt._CONNTRACK6_PROTO_NUM[proto]) + b"\x00" * 3)
      value = (struct.pack("<Q", time.monotonic_ns()) + new.packed
               + struct.pack("<HB", new_port, _NAT_TYPE_NUM[kind])
               + b"\x00" * 5)
      entries6[key] = value
    out["fwl_nat6"] = entries6
  v4 = [m for m in case.nat_mappings
        if not isinstance(m[1], ipaddress.IPv6Address)]
  if v4:
    entries: dict[bytes, bytes] = {}
    for proto, src, dst, sport, dport, new, new_port, kind, chain in v4:
      proto_num = pkt._CONNTRACK_PROTO_NUM[proto]
      key = (struct.pack(">I", src) + struct.pack(">I", dst)
             + struct.pack("<H", sport) + struct.pack("<H", dport)
             + struct.pack("<B", proto_num) + b"\x00\x00\x00")
      # struct fwl_nat_value: __u64 last_seen_ns, then the rewrite. A
      # seeded mapping is stamped "now" so it reads as a live flow —
      # the daemon's sweep is what ages it, and no oracle runs one.
      value = (struct.pack("<Q", time.monotonic_ns())
               + struct.pack(">I", new) + struct.pack("<H", new_port)
               + struct.pack("<B", _NAT_TYPE_NUM[kind])
               + struct.pack("<B", _NAT_F_CHAIN if chain else 0))
      entries[key] = value
    out["fwl_nat"] = entries
  return out


def _l2_end(raw: bytes) -> tuple[int, int]:
  """(where L3 starts, its EtherType), as every prelude reads a frame
  (`fwl_l3_of`): through an 802.1Q or 802.1ad tag and an 802.1Q tag
  behind it. EtherType 0 for a frame too short to say."""
  if len(raw) < 14:
    return 14, 0
  off = 12
  et = (raw[12] << 8) | raw[13]
  for tpids in ((0x8100, 0x88A8), (0x8100,)):
    if et not in tpids or len(raw) < off + 6:
      break
    off += 4
    et = (raw[off] << 8) | raw[off + 1]
  return off + 2, et


def _l3_offset(raw: bytes) -> int | None:
  """Offset of the IPv4 header (plain frame or tagged, `_l2_end`)."""
  off, et = _l2_end(raw)
  if et == 0x86DD:
    return None
  return off if len(raw) >= off + 20 else None


def _tcp_flag_names(flags: int) -> str:
  """A TCP flags byte as a case writes it: the set flags' names in the
  order fin, syn, rst, psh, ack, urg, joined by commas (`rst,ack`)."""
  names = ("fin", "syn", "rst", "psh", "ack", "urg")
  return ",".join(n for i, n in enumerate(names) if flags & (1 << i))


def _decode_output_packet(raw: bytes) -> dict[str, Any]:
  """Decode an output frame's NAT-relevant fields (IPv4, plain or
  tagged, `_l2_end`). Returns {eth_dst, eth_src, ttl, src_ip, dst_ip, src_port,
  dst_port}, plus the inner_* tuple when the frame is an ICMP error
  carrying an embedded datagram — a case whose whole point is that the
  translation happens in two headers, so a decoder that only reads the
  outer one could not tell a correct rewrite from half of one."""
  out: dict[str, Any] = {}
  if len(raw) >= 12:
    # v0.4 § 6.3: a routed frame is re-addressed to its next hop.
    out["eth_dst"] = ":".join(f"{b:02x}" for b in raw[0:6])
    out["eth_src"] = ":".join(f"{b:02x}" for b in raw[6:12])
  if len(raw) >= 54 and ((raw[12] << 8) | raw[13]) == 0x86DD:
    # IV-A3: a delivered IPv6 frame's hop limit is decremented. IPv6
    # Services rewrite the addresses and ports, and refuse with an
    # ICMPv6 error carrying the refused packet.
    out["hop_limit"] = raw[21]
    out.update(_decode_v6(raw))
    return out
  off = _l3_offset(raw)
  if off is None:
    return out
  ihl = (raw[off] & 0x0F) * 4
  out["ihl"] = ihl // 4
  # Direct server return: the option naming the frontend, or None.
  out["dsr"] = pkt.decode_dsr_option(raw[off + 20:off + ihl])
  out["ttl"] = raw[off + 8]
  out["src_ip"] = ".".join(str(b) for b in raw[off + 12:off + 16])
  out["dst_ip"] = ".".join(str(b) for b in raw[off + 16:off + 20])
  l4 = off + ihl
  # A later fragment's bytes there are payload, not ports.
  later = ((raw[off + 6] << 8) | raw[off + 7]) & 0x1FFF
  if len(raw) >= l4 + 4 and not later:
    out["src_port"] = (raw[l4] << 8) | raw[l4 + 1]
    out["dst_port"] = (raw[l4 + 2] << 8) | raw[l4 + 3]
  proto = raw[off + 9]
  if proto == 6 and len(raw) >= l4 + 14 and not later:
    out["tcp_flags"] = _tcp_flag_names(raw[l4 + 13])
  if proto == 1 and len(raw) >= l4 + 2 and not later:
    # What a `reject` answers with, and which of the two.
    out["icmp_type"] = raw[l4]
    out["icmp_code"] = raw[l4 + 1]
  inner = _decode_embedded_datagram(raw, off, ihl)
  if inner:
    # An ICMP error's own "ports" are the first four bytes of its
    # header — type/code/checksum — not ports at all. Reporting them
    # would let a case assert nonsense and have it pass.
    out.pop("src_port", None)
    out.pop("dst_port", None)
    out.update(inner)
  return out


def _decode_v6(raw: bytes) -> dict[str, Any]:
  """An IPv6 frame's addresses (canonical spelling), its ports for TCP
  or UDP, and for an ICMPv6 error (RFC 4443 types 1-4) the embedded
  datagram's tuple, as `inner_*` -- the IPv6 counterpart of what
  `_decode_output_packet` reports for IPv4."""
  out: dict[str, Any] = {
    "src_ip6": str(ipaddress.IPv6Address(raw[22:38])),
    "dst_ip6": str(ipaddress.IPv6Address(raw[38:54])),
  }
  nh = raw[20]
  l4 = 54
  if nh == 44 and len(raw) >= l4 + 8:
    # A fragment header: the ports are a first fragment's, after it.
    later = ((raw[l4 + 2] << 8) | raw[l4 + 3]) & 0xFFF8
    nh = 0 if later else raw[l4]
    l4 += 8
  if nh in (6, 17) and len(raw) >= l4 + 4:
    out["src_port"] = (raw[l4] << 8) | raw[l4 + 1]
    out["dst_port"] = (raw[l4 + 2] << 8) | raw[l4 + 3]
    if nh == 6 and len(raw) >= l4 + 14:
      out["tcp_flags"] = _tcp_flag_names(raw[l4 + 13])
  elif nh == 58 and len(raw) >= l4 + 8 + 40 + 4 and 1 <= raw[l4] <= 4:
    out["icmp6_type"] = raw[l4]
    out["icmp6_code"] = raw[l4 + 1]
    in_ip = l4 + 8
    out["inner_src_ip6"] = str(ipaddress.IPv6Address(
      raw[in_ip + 8:in_ip + 24]))
    out["inner_dst_ip6"] = str(ipaddress.IPv6Address(
      raw[in_ip + 24:in_ip + 40]))
    if raw[in_ip + 6] in (6, 17):
      in_l4 = in_ip + 40
      out["inner_src_port"] = (raw[in_l4] << 8) | raw[in_l4 + 1]
      out["inner_dst_port"] = (raw[in_l4 + 2] << 8) | raw[in_l4 + 3]
  return out


def _checksum_diag6(raw: bytes) -> str | None:
  """`_checksum_diag` for an untagged IPv6 frame: the TCP, UDP or
  ICMPv6 checksum over the pseudo-header (RFC 8200 § 8.1), bounded by
  the payload length. None when valid or not applicable -- including a
  TCP or UDP checksum of 0, which only the `.pkt` builders write (a
  frame never checksummed cannot show a rewrite broke it)."""
  if len(raw) < 54:
    return None
  nh = raw[20]
  plen = (raw[18] << 8) | raw[19]
  if 54 + plen > len(raw):
    return None
  seg = raw[54:54 + plen]
  if nh == 44 and len(seg) >= 8:
    return _checksum_diag_frag(raw[22:54], seg[0], seg[8:],
                               ((seg[2] << 8) | seg[3]) & 0xFFF8, True)
  if nh not in (6, 17, 58):
    return None
  if nh == 6 and len(seg) >= 20:
    stored = (seg[16] << 8) | seg[17]
  elif nh == 17 and len(seg) >= 8:
    stored = (seg[6] << 8) | seg[7]
  elif nh == 58 and len(seg) >= 4:
    stored = (seg[2] << 8) | seg[3]
  else:
    return None
  if stored == 0:
    # Never checksummed (the builders' ICMPv6), or UDP's "none".
    return None
  pseudo = raw[22:54] + plen.to_bytes(4, "big") + bytes([0, 0, 0, nh])
  if _ones_sum(pseudo + seg) != 0xFFFF:
    name = {6: "TCP", 17: "UDP", 58: "ICMPv6"}[nh]
    return f"{name} checksum invalid after rewrite (IPv6)"
  return None


def _checksum_diag_frag(addrs: bytes, proto: int, seg: bytes, off: int,
                        v6: bool) -> str | None:
  """`_checksum_diag` for a fragment's transport bytes `seg`.

  The transport checksum is the whole datagram's, and a fragment holds
  only part of it. The `.pkt` builders make the rest of a fragmented
  datagram zeros, `pkt.FRAG_DATAGRAM_LEN` bytes in all, so a first
  fragment's checksum can be checked on its own: over the pseudo-header
  for that length (`addrs` is source and destination) and the bytes it
  carries. A later fragment carries only zeros, and a translation that
  wrote anything into them -- a port, a checksum -- wrote into payload.
  """
  if off:
    if any(seg):
      return "a later fragment's payload changed"
    return None
  length = pkt.FRAG_DATAGRAM_LEN
  if proto == 6 and len(seg) >= 20:
    stored = (seg[16] << 8) | seg[17]
  elif proto == 17 and len(seg) >= 8:
    stored = (seg[6] << 8) | seg[7]
  elif proto in (1, 58) and len(seg) >= 4:
    stored = (seg[2] << 8) | seg[3]
  else:
    return None
  if stored == 0:
    return None
  if proto == 1:
    pseudo = b""
  elif v6:
    pseudo = addrs + length.to_bytes(4, "big") + bytes([0, 0, 0, proto])
  else:
    pseudo = addrs + bytes([0, proto]) + length.to_bytes(2, "big")
  if _ones_sum(pseudo + seg) != 0xFFFF:
    name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}[proto]
    return f"{name} checksum invalid after rewrite (first fragment)"
  return None


# ICMPv4 types that carry the datagram that provoked them (RFC 792).
_ICMP_ERROR_TYPES = frozenset({3, 4, 5, 11, 12})


def _decode_embedded_datagram(
  raw: bytes, off: int, ihl: int
) -> dict[str, Any]:
  """Decode the datagram embedded in an ICMP error, or {}.

  Requires the whole 8-byte ICMP header, the 20-byte embedded IP header
  and 8 embedded transport bytes — the same single bounds test the
  emitted program makes."""
  if raw[off + 9] != 1:
    return {}  # not ICMP
  icmp = off + ihl
  in_ip = icmp + 8
  in_l4 = in_ip + 20
  if len(raw) < in_l4 + 8:
    return {}
  if raw[icmp] not in _ICMP_ERROR_TYPES:
    return {}
  if (raw[in_ip] & 0x0F) != 5:
    return {}
  out: dict[str, Any] = {
    "inner_src_ip": ".".join(str(b) for b in raw[in_ip + 12:in_ip + 16]),
    "inner_dst_ip": ".".join(str(b) for b in raw[in_ip + 16:in_ip + 20]),
  }
  if raw[in_ip + 9] in (6, 17):
    out["inner_src_port"] = (raw[in_l4] << 8) | raw[in_l4 + 1]
    out["inner_dst_port"] = (raw[in_l4 + 2] << 8) | raw[in_l4 + 3]
  return out


def _ones_sum(data: bytes) -> int:
  """16-bit one's-complement sum of `data` (folded), the Internet
  checksum primitive."""
  if len(data) % 2:
    data = data + b"\x00"
  s = 0
  for i in range(0, len(data), 2):
    s += (data[i] << 8) | data[i + 1]
  while s >> 16:
    s = (s & 0xFFFF) + (s >> 16)
  return s


def _checksum_diag(raw: bytes) -> str | None:
  """Validate the IPv4 header checksum and the TCP/UDP checksum of an
  output frame (plain or tagged, `_l2_end`). Returns a diagnostic string on
  any invalid checksum, or None when all are valid / not applicable.

  This is the automatic guard behind the `checksum_verify` story: a NAT
  rewrite that corrupts a checksum is silently dropped on the wire, so
  the BPF oracle proves every rewritten frame is internally consistent.
  """
  if len(raw) < 14:
    return None  # not even an Ethernet header
  if ((raw[12] << 8) | raw[13]) == 0x86DD:
    return _checksum_diag6(raw)
  off, _ = _l2_end(raw)
  if len(raw) < off + 20:
    return None  # no IPv4 header to check
  ihl = (raw[off] & 0x0F) * 4
  if ihl < 20 or len(raw) < off + ihl:
    return None  # malformed / truncated IP header — not our concern
  # IP header checksum: the sum over the header (check field included)
  # must be 0xFFFF.
  if _ones_sum(raw[off:off + ihl]) != 0xFFFF:
    return "IP header checksum invalid after rewrite"
  proto = raw[off + 9]
  l4 = off + ihl
  seg = raw[l4:]
  frag = (raw[off + 6] << 8) | raw[off + 7]
  if frag & 0x3FFF:
    total = (raw[off + 2] << 8) | raw[off + 3]
    return _checksum_diag_frag(
      raw[off + 12:off + 20], proto, raw[l4:off + total],
      (frag & 0x1FFF) << 3, False)
  if proto == 1:
    # ICMP has no pseudo-header: its checksum covers the ICMP header
    # and everything after it, which for an error is the whole embedded
    # datagram. That is what makes an ICMP-error translation a
    # three-layer rewrite — outer IP, embedded IP, and this one over
    # both of the changes made inside it. Bounded by the IP header's
    # own total length so trailing Ethernet padding is excluded.
    total = (raw[off + 2] << 8) | raw[off + 3]
    if total < ihl or off + total > len(raw):
      return None  # frame shorter than its header claims; not our call
    if _ones_sum(raw[l4:off + total]) != 0xFFFF:
      return "ICMP checksum invalid after rewrite"
    in_ip = l4 + 8
    if (len(raw) >= in_ip + 20 and raw[l4] in _ICMP_ERROR_TYPES
        and (raw[in_ip] & 0x0F) == 5):
      if _ones_sum(raw[in_ip:in_ip + 20]) != 0xFFFF:
        return "embedded IP header checksum invalid after rewrite"
    return None
  if proto == 6 and len(seg) >= 20 or proto == 17 and len(seg) >= 8:
    if proto == 17:
      stored = (seg[6] << 8) | seg[7]
      if stored == 0:
        return None  # UDP with no checksum
    # Pseudo-header: src, dst, zero, proto, L4 length.
    pseudo = (raw[off + 12:off + 16] + raw[off + 16:off + 20]
              + bytes([0, proto]) + len(seg).to_bytes(2, "big"))
    if _ones_sum(pseudo + seg) != 0xFFFF:
      name = "TCP" if proto == 6 else "UDP"
      return f"{name} checksum invalid after rewrite"
  return None  # all checksums valid


def _check_output_packet(expected_op, got, oracle: str) -> str | None:
  """Compare the rewritten packet fields against expected.output_packet.

  Only the fields the .pkt lists are checked. Returns a diff string on
  mismatch, or None on agreement (or when nothing is expected)."""
  if not expected_op:
    return None  # nothing to check
  if got is None:
    return (f"expected output_packet {expected_op} but {oracle} produced "
            f"no rewrite")
  for field, want in expected_op.items():
    have = got.get(field)
    if have != want:
      return (f"output_packet.{field}: expected {want!r}, got {have!r} "
              f"({oracle})")
  return None  # all expected fields matched


def _check_counter_changes(
  expected: dict[str, int],
  actual: dict[str, int],
) -> str:
  """Compare expected vs actual counter deltas. Empty string = match."""
  diffs: list[str] = []
  for name, want in expected.items():
    got = actual.get(name, 0)
    if got != want:
      diffs.append(f"counter {name!r}: expected {want}, got {got}")
  if diffs:
    return "counter_changes mismatch: " + "; ".join(diffs)
  return ""


_COUNTER_TABLE_RE = re.compile(
  r"^//\s+(\d+)\t(.+)$", re.MULTILINE
)


def _parse_counter_table(c_source: str) -> dict[str, int]:
  """Parse the fwl_counter_table comment block from emitted C."""
  result: dict[str, int] = {}
  for match in _COUNTER_TABLE_RE.finditer(c_source):
    slot = int(match.group(1))
    name = match.group(2).strip()
    result[name] = slot
  return result


def _slot_deltas_to_named(
  slot_deltas: dict[int, int],
  counter_slots: dict[str, int],
) -> dict[str, int]:
  """Convert {slot: delta} to {name: delta}."""
  slot_to_name = {v: k for k, v in counter_slots.items()}
  return {
    slot_to_name[slot]: delta
    for slot, delta in slot_deltas.items()
    if slot in slot_to_name
  }


def _check_drops(expected: dict, events, stats, oracle: str) -> str:
  """Compare a packet's drop events and drop tally, each when asserted.

  Both are complete claims: `drop_events` is every record the packet
  wrote, every field of each; `drop_stats` every slot it moved.
  """
  if "drop_events" in expected:
    want = expected["drop_events"]
    got = [dataclasses.asdict(e) for e in events]
    if want != got:
      return f"{oracle}: drop_events {got}, expected {want}"
  if "drop_stats" in expected:
    want_s = {k: v for k, v in expected["drop_stats"].items() if v}
    if want_s != stats:
      return f"{oracle}: drop_stats {stats}, expected {want_s}"
  return ""


def _check_verdicts(expected: dict, got: dict, oracle: str) -> str:
  """Compare the verdict counter rows a packet moved, when asserted: a
  complete claim, every row it moved and each one's packets and bytes."""
  if "verdict_stats" not in expected:
    return ""
  want = expected["verdict_stats"]
  if want != got:
    return f"{oracle}: verdict_stats {got}, expected {want}"
  return ""


def _interp_verdicts(program, action, frame: bytes) -> dict:
  """The rows the interpreter says one packet moved: the verdict the
  block returned, one packet of the frame's length; {} for a zone that
  does not count."""
  if not interpreter.counts_verdicts(program):
    return {}
  return {interpreter.verdict_name(action):
          {"packets": 1, "bytes": len(frame)}}


def _bpf_drops(result, program) -> tuple[list, dict]:
  """A BPF run's drop events, their zone ids resolved through this
  compilation's own table, and its tally by slot name."""
  by_id = {
    f"0x{zid:08X}": name for name, zid in
    log_abi.zone_ids(emitter.emitting_zone_names(program)).items()
  }
  events = [dataclasses.replace(e, zone=by_id.get(e.zone, e.zone))
            for e in result.drop_events]
  # Every record names the compilation its rule index belongs to: the
  # policy id of the text this object was compiled from. A record that
  # names another is shown under it, so the comparison fails saying so.
  want = drop_abi.policy_id(program.source_sha256)
  for i, pid in enumerate(getattr(result, "drop_policy_ids", ())):
    if i < len(events) and pid != want:
      events[i] = dataclasses.replace(
        events[i], zone=f"{events[i].zone} (policy id 0x{pid:08X}, "
        f"compiled as 0x{want:08X})")
  stats = {drop_abi.STATS[k]: v for k, v in result.drop_deltas.items()
           if k < len(drop_abi.STATS)}
  return events, stats


def _check_flows(expected: dict, records, stats, oracle: str) -> str:
  """Compare a packet's flow records and flow tally, each when asserted.

  Both are complete claims, as `_check_drops`' are.
  """
  if "flow_records" in expected:
    want = expected["flow_records"]
    got = [dataclasses.asdict(e) for e in records]
    if want != got:
      return f"{oracle}: flow_records {got}, expected {want}"
  if "flow_stats" in expected:
    want_s = {k: v for k, v in expected["flow_stats"].items() if v}
    if want_s != stats:
      return f"{oracle}: flow_stats {stats}, expected {want_s}"
  return ""


def _bpf_flows(result, program) -> tuple[list, dict]:
  """A BPF run's flow records, their zone ids resolved through this
  compilation's own table and their policy ids held to it, and its
  tally by slot name."""
  by_id = {
    f"0x{zid:08X}": name for name, zid in
    log_abi.zone_ids(emitter.emitting_zone_names(program)).items()
  }
  records = [dataclasses.replace(e, zone=by_id.get(e.zone, e.zone))
             for e in getattr(result, "flow_records", ())]
  want = drop_abi.policy_id(program.source_sha256)
  for i, pid in enumerate(getattr(result, "flow_policy_ids", ())):
    if i < len(records) and pid != want:
      records[i] = dataclasses.replace(
        records[i], zone=f"{records[i].zone} (policy id 0x{pid:08X}, "
        f"compiled as 0x{want:08X})")
  stats = {flow_abi.STATS[k]: v
           for k, v in getattr(result, "flow_deltas", {}).items()
           if k < len(flow_abi.STATS)}
  return records, stats


def _check_log_events(
  expected: list[dict[str, Any]],
  actual: list[interpreter.LogEvent],
) -> str:
  """Compare expected vs actual log events. Empty string = match."""
  if not expected:
    return ""
  if len(expected) != len(actual):
    return (
      f"log_events count mismatch: expected {len(expected)}, "
      f"got {len(actual)}"
    )
  for i, (want, got) in enumerate(zip(expected, actual)):
    diff = _compare_log_event(i, want, got)
    if diff:
      return diff
  return ""


_LOG_FIELD_GETTERS = {
  "zone": lambda e: e.zone,
  "rule_index": lambda e: e.rule_index,
  "proto": lambda e: e.proto,
  "src_ip": lambda e: e.src_ip,
  "dst_ip": lambda e: e.dst_ip,
  "src_port": lambda e: e.src_port,
  "dst_port": lambda e: e.dst_port,
  "syn": lambda e: e.syn,
  "ack": lambda e: e.ack,
}


def _compare_log_event(
  idx: int,
  expected: dict[str, Any],
  actual: interpreter.LogEvent,
) -> str:
  """Compare one expected log event against an actual LogEvent."""
  for field_name, value in expected.items():
    getter = _LOG_FIELD_GETTERS.get(field_name)
    if getter is None:
      # An unknown field used to be skipped, which made a typo'd
      # assertion pass — the same shape of silence as an untagged
      # event. Name it instead.
      return (
        f"log_events[{idx}]: no such field {field_name!r} "
        f"(known: {', '.join(sorted(_LOG_FIELD_GETTERS))})"
      )
    actual_val = getter(actual)
    if actual_val != value:
      return (
        f"log_events[{idx}].{field_name}: "
        f"expected {value!r}, got {actual_val!r}"
      )
  return ""


def _encode_rl_key(per_field: str, raw_key: Any) -> bytes:
  """Pack a .pkt state bucket key into the BPF map's key bytes (u32 LE).

  The emitter casts both ip and port fields to __u32 before lookup
  (see emitter._emit_rate_limit_gate); IP fields use bpf_ntohl so
  src_ip in the BPF program is in host byte order. Match that here:
  pack as little-endian u32 with the high octet first in the
  dotted-quad value.
  """
  if per_field in ("src_ip", "dst_ip"):
    if isinstance(raw_key, int):
      value = raw_key
    else:
      parts = raw_key.split(".")
      value = 0
      for part in parts:
        value = (value << 8) | int(part)
  else:
    value = int(raw_key)
  return struct.pack("<I", value & 0xFFFFFFFF)


def _encode_rl_value_shared(count: int) -> bytes:
  """Pack a count into a `precision=exact` bucket's value.

  `struct fwl_rl_shared { struct bpf_spin_lock lock; __u32 count;
  __u64 ts; }`, 16 bytes. The kernel skips the lock's four bytes when
  userspace writes the value, so they are zero here; ts is now, as in
  the per-CPU form, so the window is open.
  """
  import time
  return struct.pack("<IIQ", 0, count, time.monotonic_ns())


def _encode_rl_value_per_cpu(count: int, nr_cpus: int) -> bytes:
  """Pack a count value into per-CPU buffer bytes for fwl_rl_state.

  Each per-CPU slot is `__u64 ts; __u32 count;` plus 4 bytes of
  trailing padding (16 bytes total). ts is set to the current
  monotonic ns so the sliding window doesn't immediately reset the
  count to 0.
  """
  import time
  now_ns = time.monotonic_ns()
  per_cpu_value = struct.pack("<QI4x", now_ns, count)
  return per_cpu_value * nr_cpus


def _build_geoip_map_init(
  program: ast.Program,
  geoip_data: dict[str, list[str]],
) -> dict[str, dict[bytes, bytes]]:
  """Translate .pkt geoip_data into LPM trie map entries per call site.

  Walks every `geoip(...)` call in `program`, looks up its codes in
  `geoip_data`, and produces a `{map_name: {key_bytes: value_bytes}}`
  layout matching the BPF runtime's expectations.

  v4 key layout: `struct { __u32 prefixlen; __u32 ip; }` — prefixlen
  in host byte order, ip in network byte order (matches the lookup
  helper's `bpf_htonl(ip)`). v6 key: `struct { __u32 prefixlen;
  __u8 ip[16]; }` — 16 bytes of network-order address.

  The map's value type is `__u8` so each entry's value is a single
  membership byte (1).
  """
  if not geoip_data:
    return {}
  result: dict[str, dict[bytes, bytes]] = {}
  seen: set[int] = set()
  geoip_nodes: list[ast.GeoIp] = []
  for rule in program.rules:
    geoip_nodes.extend(_walk_geoip_operands(rule.condition))
  if program.function is not None:
    geoip_nodes.extend(_walk_geoip_in_tier2(program.function.body))
  for node in geoip_nodes:
      if node.call_index in seen:
        continue
      seen.add(node.call_index)
      map_name = f"fwl_geoip_{node.call_index}"
      entries: dict[bytes, bytes] = {}
      for code in node.codes:
        for cidr in geoip_data.get(code, ()):
          net = ipaddress.ip_network(cidr, strict=False)
          if node.family == "ipv4":
            if not isinstance(net, ipaddress.IPv4Network):
              continue
            key = struct.pack(
              "<I", net.prefixlen
            ) + int(net.network_address).to_bytes(4, "big")
          else:
            if not isinstance(net, ipaddress.IPv6Network):
              continue
            key = struct.pack(
              "<I", net.prefixlen
            ) + int(net.network_address).to_bytes(16, "big")
          entries[key] = b"\x01"
      if entries:
        result[map_name] = entries
  return result


def _table_shapes(program: ast.Program) -> dict[str, tuple[str, bool]]:
  """Canonical table name -> (kind, carries a value), for every read."""
  return {
    ref.resolved: (ref.kind, ref.value)
    for ref in analyzer.table_refs(program)
  }


def _canonical_tables(
  program: ast.Program,
  table_data: dict[str, list[str]],
) -> dict[str, list[str]]:
  """A private copy of `table_data`, every entry in its canonical form.

  Canonical because that is what one kernel entry is: `fd` and the
  kernel hold `10.0.0.5/24` and `10.0.0.0/24` as the same trie node,
  so a later `table_del` of either spelling must remove it here too.
  A table no rule reads is copied as written; no oracle looks at it.
  """
  shapes = _table_shapes(program)
  out: dict[str, list[str]] = {}
  for name, texts in table_data.items():
    if name not in shapes:
      out[name] = list(texts)
      continue
    kind, valued = shapes[name]
    by_key: dict[str, str] = {}
    for t in texts:
      e = table_entries.parse(kind, valued, t)
      if e is not None:
        by_key[table_entries.key_text(kind, e.key)] = (
          table_entries.text(kind, e, valued)
        )
    out[name] = list(by_key.values())
  return out


def _del_key(kind: str, text) -> str | None:
  """The canonical key a `table_del` entry names, or None (other family).

  `del` names keys. A value on it is refused, as `fd` refuses it: an
  entry is removed by what it is keyed on, and a value that did not
  match what the table holds would have to mean something.
  """
  k, v = table_entries.split(str(text))
  if v is not None:
    raise table_entries.EntryError(
      f"table_del entry '{text}' carries a value; del takes keys"
    )
  key = table_entries.parse_key(kind, k)
  return None if key is None else table_entries.key_text(kind, key)


def _apply_table_ops(
  program: ast.Program, tables: dict[str, list[str]], step
) -> None:
  """Apply one step's table_add, then its table_del, to `tables`.

  The same semantics as `fd`'s verbs: adding a present entry changes
  nothing, adding a present KEY with a new value changes the value in
  place (the identity of a pod that was relabelled), and deleting an
  absent entry changes nothing.
  """
  shapes = _table_shapes(program)
  for name, texts in (step.table_add or {}).items():
    if name not in shapes:
      continue
    kind, valued = shapes[name]
    by_key = {}
    for t in tables.get(name, []):
      e = table_entries.parse(kind, valued, t)
      by_key[table_entries.key_text(kind, e.key)] = t
    for t in texts:
      e = table_entries.parse(kind, valued, t)
      if e is not None:
        by_key[table_entries.key_text(kind, e.key)] = (
          table_entries.text(kind, e, valued)
        )
    tables[name] = list(by_key.values())
  for name, texts in (step.table_del or {}).items():
    if name not in shapes or name not in tables:
      continue
    kind, valued = shapes[name]
    gone = {_del_key(kind, t) for t in texts}
    keep = []
    for t in tables[name]:
      e = table_entries.parse(kind, valued, t)
      if table_entries.key_text(kind, e.key) not in gone:
        keep.append(t)
    tables[name] = keep


def _read_tables(program: ast.Program):
  """(map name, kind, carries a value, canonical name), one per table."""
  seen: set[int] = set()
  for ref in analyzer.table_refs(program):
    if ref.table_id in seen:
      continue
    seen.add(ref.table_id)
    # Base name, not zone-qualified: the BPF oracle emits a single
    # object, and MapNames() with no zone gives the name that object
    # declares. It is also the SHARED name a bundle uses, since a
    # table is bundle-global.
    yield (emitter.MapNames().table(ref.table_id), ref.kind,
           ref.value, ref.resolved)


def _build_table_map_ops(program: ast.Program, step) -> tuple:
  """One step's table_add / table_del as map writes for the BPF oracle.

  Returns `(updates, deletes)`: `{map_name: {key: value}}` and
  `{map_name: [key, ...]}`, applied to the loaded object before the
  step's packet runs. Names resolve exactly as `_build_table_map_init`
  resolves them, so a step writes the map the program reads. An add of
  a present key is a BPF_ANY update, which changes the value in place:
  the datapath sees the old identity or the new one, never neither.
  """
  updates: dict[str, dict[bytes, bytes]] = {}
  deletes: dict[str, list[bytes]] = {}
  if not (step.table_add or step.table_del):
    return updates, deletes
  for map_name, kind, valued, name in _read_tables(program):
    for t in (step.table_add or {}).get(name, ()):
      e = table_entries.parse(kind, valued, t)
      if e is not None:
        updates.setdefault(map_name, {})[
          table_entries.key_bytes(kind, e.key)
        ] = table_entries.value_bytes(e)
    for t in (step.table_del or {}).get(name, ()):
      if _del_key(kind, t) is None:
        continue
      key = table_entries.parse_key(kind, table_entries.split(t)[0])
      deletes.setdefault(map_name, []).append(
        table_entries.key_bytes(kind, key)
      )
  return updates, deletes


def _merged_table_map_ops(programs: list, step) -> tuple:
  """`_build_table_map_ops` over every block a sequence runs: a step
  may write a table only one of them reads."""
  updates: dict[str, dict[bytes, bytes]] = {}
  deletes: dict[str, list[bytes]] = {}
  for program in programs:
    up, dl = _build_table_map_ops(program, step)
    for name, entries in up.items():
      updates.setdefault(name, {}).update(entries)
    for name, keys in dl.items():
      have = deletes.setdefault(name, [])
      have.extend(k for k in keys if k not in have)
  return updates, deletes


def own_cgroups(proc: str = "/proc/self/cgroup",
                root: str = "/sys/fs/cgroup") -> list[int]:
  """The cgroup v2 ids of this process's cgroup and its ancestors below
  the root of what it sees, level 1 first: the ids
  `bpf_skb_ancestor_cgroup_id` gives a `BPF_PROG_TEST_RUN` packet,
  whose socket the kernel makes in the running process's cgroup. Each
  is the inode number of the cgroup's directory. Empty where there is
  no cgroup v2 to read."""
  import os  # pylint: disable=import-outside-toplevel
  try:
    with open(proc, encoding="utf-8") as f:
      line = next((ln for ln in f if ln.startswith("0::")), None)
  except OSError:
    return []
  if line is None:
    return []
  parts = [p for p in line[3:].strip().split("/") if p]
  out = []
  for i in range(1, len(parts) + 1):
    try:
      out.append(os.stat(os.path.join(root, *parts[:i])).st_ino)
    except OSError:
      return []
  return out


# Ids the BPF oracle gives a case's cgroups that its socket is not in:
# none the kernel has handed out (they count up from 1).
_FOREIGN_CGROUP = 1 << 62


def cgroup_map(chain: tuple | None, own: list[int],
               ids) -> dict[int, int]:
  """How the BPF oracle writes a case's cgroup ids: {case id: id}. The
  socket of a `BPF_PROG_TEST_RUN` packet is in the running process's
  cgroup (`own`, level 1 first), so the case's `socket_cgroups` are
  matched to that chain from its leaf up: the socket's own cgroup is
  the process's, its parent the process's parent, and so on. Every
  other id of `ids` (one the case's tables name and its socket is not
  under, or every id where its packets have no socket) is given one no
  cgroup has. Raises ValueError where the chain is deeper than the
  process's."""
  chain = tuple(chain or ())
  if len(chain) > len(own):
    raise ValueError(
      f"socket_cgroups names {len(chain)} levels and this process's "
      f"cgroup is {len(own)} below the root")
  out = dict(zip(chain, own[len(own) - len(chain):]))
  for k, i in enumerate(sorted(set(ids) - set(out))):
    out[i] = _FOREIGN_CGROUP + k
  return out


def _bpf_cgroup_tables(program: ast.Program, case) -> dict:
  """The case's `table_data` as the BPF oracle seeds it: the entries of
  every cgroup table written in this process's own ids (`cgroup_map`),
  the rest as they are."""
  data = dict(case.table_data or {})
  kinds = {name: kind for _m, kind, _v, name in _read_tables(program)}
  cg = [n for n, k in kinds.items()
        if k == ast.TABLE_CGROUP_KIND and n in data]
  if not cg:
    return data
  ids = set()
  for n in cg:
    for t in data[n]:
      e = table_entries.parse(ast.TABLE_CGROUP_KIND, None, t)
      if e is not None:
        ids.add(e.key)
  m = cgroup_map(getattr(case, "socket_cgroups", None), own_cgroups(), ids)
  for n in cg:
    data[n] = [str(m[table_entries.parse(ast.TABLE_CGROUP_KIND, None,
                                         t).key]) for t in data[n]]
  return data


def _build_table_map_init(
  program: ast.Program,
  table_data: dict[str, list[str]],
) -> dict[str, dict[bytes, bytes]]:
  """Translate a .pkt `table_data` block into map entries.

  Walks every table reference in `program`, looks the CANONICAL table
  name up in `table_data`, and produces `{map_name: {key: value}}` for
  `fwl_tbl_<id>`, in the layouts `fd` writes (`table_entries`).

  A table absent from `table_data` gets no entries and therefore no
  map seed — the BPF map stays empty and every lookup misses, which is
  the same answer the interpreter gives. That agreement is what lets a
  vacuity check plant an empty table and expect the case to fail.

  Entries of the other family are skipped rather than refused, for the
  same reason as in the interpreter: the compiler already refuses a
  source file whose entries do not match the declared `kind`, so a
  mismatched seed can only come from a .pkt and both oracles must
  ignore it identically.
  """
  if not table_data:
    return {}
  result: dict[str, dict[bytes, bytes]] = {}
  for map_name, kind, valued, name in _read_tables(program):
    entries: dict[bytes, bytes] = {}
    for t in table_data.get(name, ()):
      e = table_entries.parse(kind, valued, t)
      if e is not None:
        entries[table_entries.key_bytes(kind, e.key)] = (
          table_entries.value_bytes(e)
        )
    if entries:
      result[map_name] = entries
  return result


def _walk_geoip_operands(node):
  """Yield every GeoIp node reachable from a Condition subtree."""
  if node is None:
    return
  if isinstance(node, ast.Comparison):
    if isinstance(node.operand, ast.GeoIp):
      yield node.operand
    return
  if isinstance(node, ast.NotOp):
    yield from _walk_geoip_operands(node.inner)
    return
  if isinstance(node, (ast.AndOp, ast.OrOp)):
    for child in node.operands:
      yield from _walk_geoip_operands(child)
    return


def _walk_geoip_in_tier2(stmts):
  """Yield every GeoIp node reachable from a Tier 2 statement block."""
  for s in stmts:
    if isinstance(s, ast.AssignStmt):
      yield from _walk_geoip_operands(s.rhs)
    elif isinstance(s, ast.IfStmt):
      yield from _walk_geoip_operands(s.cond)
      yield from _walk_geoip_in_tier2(s.body)
      for cond, body in s.elif_branches:
        yield from _walk_geoip_operands(cond)
        yield from _walk_geoip_in_tier2(body)
      if s.else_body is not None:
        yield from _walk_geoip_in_tier2(s.else_body)


def discover(directory: Path) -> list[Path]:
  """Find all .pkt files under `directory`, sorted; a .pkt file
  itself is the one case."""
  if directory.is_file():
    return [directory]
  return sorted(directory.rglob("*.pkt"))


def run_directory(directory: Path,
                  source_fw: str | None = None) -> list[CaseResult]:
  """Run every .pkt under `directory` and return per-case results.

  A .pkt may declare `expected.loads: false` to assert that the
  loader rejects it (PoC for a loader bug, kept as anti-regression
  once the bug is fixed). When `loads` is omitted it defaults to
  true and a load-time exception is reported as a runner error.

  `source_fw` is the policy every case without its own `source_fw:`
  runs against (`fwl test --source`).
  """
  import yaml as _yaml
  results = []
  for path in discover(directory):
    expects_load = _peek_expects_load(path, _yaml)
    try:
      case = pkt.load(path, source_fw=source_fw)
    except (ValueError, KeyError) as exc:
      results.append(_load_failure_result(path, exc, expects_load))
      continue
    if not expects_load:
      results.append(_unexpected_load_success_result(path, case))
      continue
    results.append(run_case(case))
  return results


def _peek_expects_load(path: Path, _yaml) -> bool:
  """Extract `expected.loads` from a .pkt without invoking pkt.load,
  so we can interpret a load-time exception as expected-vs-genuine."""
  try:
    doc = _yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return bool(doc.get("expected", {}).get("loads", True))
  except Exception:
    return True


def _load_failure_result(
  path: Path, exc: Exception, expects_load: bool,
) -> CaseResult:
  """Synthesize a CaseResult for a .pkt that errored during pkt.load."""
  stub = pkt.PktCase(
    name=path.stem,
    source_fw="",
    packet=pkt.Packet(raw=b"", fields={}),
    expected={},
    state={},
    path=path,
  )
  if expects_load:
    return CaseResult(
      case=stub,
      oracles=[OracleResult("loader", "error", f"{exc}")],
    )
  return CaseResult(
    case=stub,
    oracles=[
      OracleResult(
        "loader", "pass",
        f"load rejected as expected: {exc}",
      )
    ],
  )


def _unexpected_load_success_result(
  path: Path, case: pkt.PktCase,
) -> CaseResult:
  """Caller declared expected.loads=false but the loader accepted the
  file — the loader bug this PoC was guarding against has come back."""
  return CaseResult(
    case=case,
    oracles=[
      OracleResult(
        "loader", "fail",
        "expected load failure but pkt.load accepted the file — "
        "loader regression",
      )
    ],
  )


# What the spec oracle's `pass` means, said where it is printed: it
# checks that the case is complete, not that its expectation is right,
# so a bare `spec pass` above two failing oracles read as a vote for a
# wrong expectation.
SPEC_PASS_NOTE = "case well formed; the verdict is judged by the others"


def format_results(results: list[CaseResult]) -> str:
  """Pretty-print a list of CaseResult for terminal output."""
  lines = []
  passed = sum(1 for r in results if r.passed)
  for result in results:
    marker = "PASS" if result.passed else "FAIL"
    lines.append(f"{marker}  {result.case.path.name}  ({result.case.name})")
    for oracle in result.oracles:
      if oracle.status == "pass" and oracle.name == "spec":
        suffix = f"  [{oracle.detail or SPEC_PASS_NOTE}]"
      elif oracle.status == "pass":
        suffix = ""
      elif oracle.status == "skip":
        suffix = f"  [skip: {oracle.detail}]"
      else:
        suffix = f"  -- {oracle.detail}"
      lines.append(f"      {oracle.name:<11}  {oracle.status}{suffix}")
  lines.append("")
  lines.append(f"{passed}/{len(results)} cases passed")
  return "\n".join(lines)
