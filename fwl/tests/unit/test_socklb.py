"""Socket-level Services (`sockets = host`): corpus, model, vacuity.

`tests/corpus/36_socklb/*.sock` runs every case through the kernel --
real sockets in a cgroup created for the run, `fwl.sock_oracle` -- and
through the model (`fwl.socklb`), and holds both to each other and to
the case's own expectations. Without root the kernel half skips and the
model alone is held to the expectations.

Vacuity: each planted defect in the emitted socket object goes red in
the kernel oracle. Both paths: for a socket bound before it connects,
the backend the socket path gives it is the backend the per-packet
path (`@tc_ingress`, BPF_PROG_TEST_RUN) gives a packet with the same
5-tuple, over random backend sets; and removing a backend moves only
the sockets it had.
"""

from __future__ import annotations

import ipaddress
import os
import random
import struct
from pathlib import Path

import pytest

from fwl import analyzer
from fwl import bpf_runner
from fwl import emitter
from fwl import parser
from fwl import runner
from fwl import service_lb
from fwl import socklb
from fwl.errors import FwlException

CORPUS = Path(__file__).resolve().parent.parent / "corpus" / "36_socklb"
SOCK_CASES = sorted(CORPUS.glob("*.sock"))

TABLES = """
table services {
  kind = service
  max = 64
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}
"""

POLICY = TABLES + """
endpoints pods { services = services sockets = host source_check = off }

@tc_ingress(pods)
allow
"""

TABLES6 = """
table services6 {
  kind = service6
  max = 64
  backends = svc_backends6
  source = "/var/lib/f/tables/services6.txt"
  writable = true
}
table svc_backends6 {
  kind = backend6
  max = 256
  source = "/var/lib/f/tables/svc_backends6.txt"
  writable = true
}
"""

# Dual stack: the IPv4 programs and the IPv6 four.
POLICY6 = TABLES + TABLES6 + """
endpoints pods { services = services services6 = services6 sockets = host
                 source_check = off }

@tc_ingress(pods)
allow
"""

# Where the IPv6 half of a dual-stack socket object starts: an IPv6
# plant is made after it, so it cannot land in the IPv4 programs.
V6_MARK = "// IPv6 Services, as the zone"


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _kernel_or_skip() -> None:
  if os.geteuid() != 0 or not bpf_runner.can_build_netns():
    pytest.skip("the socket oracle needs root: a namespace and a cgroup")


def _ip(text: str) -> int:
  return int(ipaddress.IPv4Address(text))


# --- the corpus --------------------------------------------------------


@pytest.mark.parametrize("path", SOCK_CASES, ids=[p.stem for p in SOCK_CASES])
def test_sock_case_kernel_and_model(path: Path) -> None:
  """Kernel and model agree on every step and on the stats, and both
  meet the case's expectations."""
  _kernel_or_skip()
  result = socklb.run_case(socklb.load(path))
  assert not result.failures, "\n".join(result.failures)


def _synthetic_facts(case: socklb.Case) -> list:
  """Facts for the model without a kernel: one cookie per socket, the
  bound address as the hook sees it, an autobound port for a sendto."""
  cookies: dict[str, int] = {}
  bound: dict[str, tuple] = {}
  out = []
  for i, step in enumerate(case.steps):
    if step.op in ("table_add", "table_del"):
      out.append(None)
      continue
    name = step.socket or f"#{i}"
    cookie = cookies.setdefault(name, 4096 + i)
    if name not in bound:
      bound[name] = step.bind or (0, 0)
    src, sport = bound[name]
    if step.op == "sendto" and not sport:
      sport = 50000 + i
      bound[name] = (src, sport)
    out.append(socklb.SocketFacts(cookie=cookie, src=src, sport=sport,
                                  host=step.netns == "host"))
  return out


@pytest.mark.parametrize("path", SOCK_CASES, ids=[p.stem for p in SOCK_CASES])
def test_sock_case_model_meets_expectations(path: Path) -> None:
  """The model alone, with cookies of its own, meets every expectation
  that does not depend on which cookie a socket got."""
  case = socklb.load(path)
  program = _program(case.source_fw)
  zone = analyzer.socket_zone(program)
  kinds, slots, slots6 = socklb.zone_tables(program, zone)
  outs, stats = socklb.run_model(
    socklb.tables_from(case.table_data, kinds), slots, case.steps,
    _synthetic_facts(case), kinds, slots6)
  bad = []
  for i, (step, out) in enumerate(zip(case.steps, outs)):
    if out is not None:
      bad += [f"step {i}: {w}" for w in socklb.check_expect(step, out)]
  assert not bad, "\n".join(bad)
  want = case.expected.get("sock_stats")
  if want is not None and "selected" not in want:
    assert {k: v for k, v in stats.items() if v} == dict(want)


def test_corpus_loads_and_refuses_unknown_keys(tmp_path: Path) -> None:
  """A case with a key the format does not know is refused."""
  assert len(SOCK_CASES) >= 15
  for p in SOCK_CASES:
    socklb.load(p)
  bad = tmp_path / "bad.sock"
  bad.write_text("name: x\nsteps:\n  - {op: connect, proto: tcp, "
                 "dst: '10.0.0.1:1', expect: {backnd: any}}\n")
  with pytest.raises(ValueError, match="unknown expect keys"):
    socklb.load(bad)


# --- the model ---------------------------------------------------------


def test_model_bound_socket_is_the_per_packet_choice() -> None:
  """With the tuple known, the model's choice is `service_lb.select`'s
  for that tuple: the per-packet path's function."""
  t = socklb.Tables()
  t.apply("services", "service", ["10.96.0.10:80/tcp=7"], True)
  bs = [f"7/10.244.0.{i}:8080" for i in range(20, 25)]
  t.apply("svc_backends", "backend", bs, True)
  table = t.selection(7, 1021)
  rng = random.Random(7)
  for _ in range(200):
    src, sport = rng.randrange(1, 1 << 32), rng.randrange(1, 65536)
    m = socklb.Model(t, 1021)
    out = m.translate(socklb.SocketFacts(cookie=rng.randrange(1, 1 << 40),
                                         src=src, sport=sport),
                      6, (_ip("10.96.0.10"), 80), send=False)
    want = service_lb.select(table, src, _ip("10.96.0.10"), sport, 80, 6,
                             False)
    assert out.backend == (want.ip, want.port)


def test_model_unbound_sockets_spread_by_cookie() -> None:
  """An unbound socket's port is a stand-in from its cookie, so the
  node's sockets spread over the backends rather than all hashing the
  same empty tuple."""
  t = socklb.Tables()
  t.apply("services", "service", ["10.96.0.10:80/tcp=7"], True)
  t.apply("svc_backends", "backend",
          [f"7/10.244.0.{i}:8080" for i in (20, 21, 22)], True)
  m = socklb.Model(t, 1021)
  seen = {m.translate(socklb.SocketFacts(cookie=c), 6,
                      (_ip("10.96.0.10"), 80), False).backend
          for c in range(1, 61)}
  assert len(seen) == 3
  assert socklb.standin_port(12345) == socklb.standin_port(12345)


def test_model_removal_moves_only_its_sockets() -> None:
  """Removing backend N reselects only the sockets that had N; adding
  one moves no socket that already has a backend."""
  rng = random.Random(11)
  for _ in range(30):
    n = rng.randrange(2, 8)
    bs = [f"7/10.244.{rng.randrange(256)}.{i}:8080" for i in range(n)]
    t = socklb.Tables()
    t.apply("services", "service", ["10.96.0.10:53/udp=7"], True)
    t.apply("svc_backends", "backend", bs, True)
    m = socklb.Model(t, 1021)
    socks = [socklb.SocketFacts(cookie=c, src=_ip("10.0.0.1"),
                                sport=40000 + c) for c in range(40)]
    first = {s.cookie: m.translate(s, 17, (_ip("10.96.0.10"), 53),
                                   True).backend for s in socks}
    gone = rng.choice(bs)
    t.apply("svc_backends", "backend", [gone], False)
    gone_ep = socklb.parse_endpoint(gone.split("/", 1)[1])
    for s in socks:
      now = m.translate(s, 17, (_ip("10.96.0.10"), 53), True).backend
      if first[s.cookie] != gone_ep:
        assert now == first[s.cookie]
      else:
        assert now != gone_ep
    t.apply("svc_backends", "backend", ["7/10.244.255.255:8080"], True)
    before = {s.cookie: m.fwd[(s.cookie, _ip("10.96.0.10"), 53, 17)]
              for s in socks}
    for s in socks:
      m.translate(s, 17, (_ip("10.96.0.10"), 53), True)
      assert m.fwd[(s.cookie, _ip("10.96.0.10"), 53, 17)] == before[
        s.cookie]


# --- the compiler ------------------------------------------------------


def test_socket_object_only_with_sockets_host() -> None:
  """No `sockets = host`, no socket object and no extra maps."""
  without = _program(TABLES + "endpoints pods { services = services }\n"
                     "@tc_ingress(pods)\nallow\n")
  assert emitter.emit_socket_object(without) is None
  assert emitter.SOCK_SOURCE not in emitter.emit_bundle(without)
  assert emitter.SOCK_FWD_MAP not in emitter.persistent_map_names(without)
  with_ = _program(POLICY)
  files = emitter.emit_bundle(with_)
  assert emitter.SOCK_SOURCE in files
  names = emitter.persistent_map_names(with_)
  assert emitter.SOCK_FWD_MAP in names and emitter.SOCK_REV_MAP in names


def test_socket_object_shares_the_services_maps() -> None:
  """The socket object pins the per-packet translation's frontend,
  backend and selection maps under the same names, declared alike."""
  program = _program(POLICY)
  files = emitter.emit_bundle(program)
  sock = files[emitter.SOCK_SOURCE]
  tc = files["pods.tc_ingress.bpf.c"]
  zone = analyzer.socket_zone(program)
  for name in (emitter.MapNames().table(zone.services.table_id),
               emitter.MapNames().table(zone.backends.table_id),
               emitter.svc_lb_map(zone.services.table_id)):
    assert f"}} {name} SEC" in sock and f"}} {name} SEC" in tc
  # One selection function, the same text in both objects.
  start = tc.index("static __always_inline int fwl_svc_select(")
  body = tc[start:tc.index("\n}\n", start)]
  assert body in sock
  # The namespace cookie is the object's own, never pinned.
  cfg = sock[sock.index("} fwl_sock_cfg SEC") - 200:]
  assert "LIBBPF_PIN_BY_NAME" not in cfg.split("} fwl_sock_cfg SEC")[0]


def test_socket_object_compiles() -> None:
  """clang accepts it (the verifier is the kernel oracle's)."""
  try:
    bpf_runner.check_compiles(emitter.emit_socket_object(_program(POLICY)))
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))


@pytest.mark.parametrize("text, match", [
  ("endpoints pods { sockets = host }\n@tc_ingress(pods)\nallow\n",
   "no services"),
  ("endpoints pods { services = services sockets = all }\n"
   "@tc_ingress(pods)\nallow\n", "host or off"),
  ("endpoints pods { services = services sockets = host }\n"
   "endpoints up { services = services sockets = host "
   "source_check = off }\n@tc_ingress(pods)\nallow\n", "both have"),
])
def test_refusals(text: str, match: str) -> None:
  """What the language refuses, and that it says why."""
  with pytest.raises(FwlException, match=match):
    _program(TABLES + text)


def test_sockets_off_is_none() -> None:
  """`sockets = off` is the default, written out."""
  program = _program(TABLES + "endpoints pods { services = services "
                     "sockets = off }\n@tc_ingress(pods)\nallow\n")
  assert analyzer.socket_zone(program) is None


# --- vacuity: each planted defect goes red in the kernel --------------


def _sock_source() -> str:
  return emitter.emit_socket_object(_program(POLICY), pinned=False)


PLANTS = {
  "pods translated at the socket":
    ("if (!fwl_sock_in_host(ctx)) {", "if (0) {"),
  "recvmsg not given the frontend":
    ("int fwl_sock_recv4(struct bpf_sock_addr *ctx) {\n"
     "  fwl_sock_unxlate(ctx);",
     "int fwl_sock_recv4(struct bpf_sock_addr *ctx) {\n"),
  "getpeername not given the frontend":
    ("int fwl_sock_peer4(struct bpf_sock_addr *ctx) {\n"
     "  fwl_sock_unxlate(ctx);",
     "int fwl_sock_peer4(struct bpf_sock_addr *ctx) {\n"),
  "sendmsg not translated":
    ("return fwl_sock_xlate(ctx, ctx->msg_src_ip4, 1);", "return 1;"),
  "connect not translated":
    ("return fwl_sock_xlate(ctx, 0, 0);", "return 1;"),
  "no backend let through":
    ("fwl_sock_stat(FWL_SOCK_STAT_NO_BACKEND);\n      return 0;",
     "fwl_sock_stat(FWL_SOCK_STAT_NO_BACKEND);\n      return 1;"),
  "a socket's backend not remembered":
    ("if (fw && fw->number == number &&", "if (0 && fw &&"),
  "a dead remembered backend kept":
    ("      fwl_svc_alive(number, fw->ip, fw->port)) {\n"
     "    be.ip = fw->ip;",
     "      1) {\n    be.ip = fw->ip;"),
  "the bound port not hashed":
    ("    sport = sk->src_port;", "    sport = 0;"),
  "the bound address not hashed":
    ("    if (!saddr) saddr = sk->src_ip4;", ""),
  "the frontend hashed as the source":
    ("  f->saddr = saddr;", "  f->saddr = ctx->user_ip4;"),
}


# The same defects planted in the IPv6 programs (connect6, sendmsg6,
# recvmsg6, getpeername6), plus one in the IPv6 hash.
PLANTS6 = {
  "IPv6: pods translated at the socket":
    ("if (!fwl_sock_in_host(ctx)) {", "if (0) {"),
  "IPv6: recvmsg not given the frontend":
    ("int fwl_sock_recv6(struct bpf_sock_addr *ctx) {\n"
     "  fwl_sock6_unxlate(ctx);",
     "int fwl_sock_recv6(struct bpf_sock_addr *ctx) {\n"),
  "IPv6: getpeername not given the frontend":
    ("int fwl_sock_peer6(struct bpf_sock_addr *ctx) {\n"
     "  fwl_sock6_unxlate(ctx);",
     "int fwl_sock_peer6(struct bpf_sock_addr *ctx) {\n"),
  "IPv6: sendmsg not translated":
    ("return fwl_sock6_xlate(ctx, src, 1);", "return 1;"),
  "IPv6: connect not translated":
    ("return fwl_sock6_xlate(ctx, none, 0);", "return 1;"),
  "IPv6: no backend let through":
    ("fwl_sock_stat(FWL_SOCK_STAT_NO_BACKEND);\n      return 0;",
     "fwl_sock_stat(FWL_SOCK_STAT_NO_BACKEND);\n      return 1;"),
  "IPv6: a socket's backend not remembered":
    ("if (fw && fw->number == number &&", "if (0 && fw &&"),
  "IPv6: a dead remembered backend kept":
    ("      fwl_svc6_alive(number, fw->ip, fw->port)) {", "      1) {"),
  "IPv6: the bound port not hashed":
    ("    sport = sk->src_port;", "    sport = 0;"),
  "IPv6: the bound address not hashed":
    ("    if (!(src[0] | src[1] | src[2] | src[3])) {", "    if (0) {"),
  "IPv6: the frontend hashed as the source":
    ("  f->sport = bpf_htons((__u16)sport);",
     "  fwl_svc6_cpy(f->saddr, f->daddr);\n"
     "  f->sport = bpf_htons((__u16)sport);"),
  "IPv6: a word of the source not hashed":
    ("  h = fwl_svc_mix(h ^ bpf_ntohl(f->saddr[3]));\n", ""),
}


def _red_case(source: str, planted: str) -> str | None:
  """The first corpus case of the policy `source` compiles to that
  fails with `planted` for its socket object, or None."""
  ran = 0
  for path in SOCK_CASES:
    case = socklb.load(path)
    if _sock_source_of(case) != source:
      continue
    ran += 1
    if socklb.run_case(case, c_source=planted).failures:
      return path.stem
  assert ran, "no corpus case is written against this policy"
  return None


@pytest.mark.parametrize("what", sorted(PLANTS))
def test_planted_defect_goes_red(what: str) -> None:
  """Every planted defect fails at least one corpus case of the
  IPv4-only policy."""
  _kernel_or_skip()
  old, new = PLANTS[what]
  src = _sock_source()
  assert src.count(old) == 1, f"plant site for '{what}' moved"
  assert _red_case(src, src.replace(old, new)), (
    f"no corpus case notices '{what}'")


@pytest.mark.parametrize("what", sorted(PLANTS6))
def test_planted_defect_goes_red_ipv6(what: str) -> None:
  """Every defect planted in the IPv6 programs fails at least one
  corpus case of the dual-stack policy."""
  _kernel_or_skip()
  old, new = PLANTS6[what]
  src = emitter.emit_socket_object(_program(POLICY6), pinned=False)
  head, tail = src.split(V6_MARK, 1)
  assert tail.count(old) == 1, f"plant site for '{what}' moved"
  planted = head + V6_MARK + tail.replace(old, new)
  assert _red_case(src, planted), f"no corpus case notices '{what}'"


def _sock_source_of(case: socklb.Case) -> str:
  return emitter.emit_socket_object(_program(case.source_fw), pinned=False)


def test_planted_standin_removed_collapses_the_spread() -> None:
  """Without the cookie's stand-in every unbound socket hashes the same
  empty tuple: one backend for the whole node."""
  _kernel_or_skip()
  case = socklb.load(CORPUS / "pass_tcp_connect_reaches_a_backend.sock")
  case.steps = case.steps * 24
  case.expected = {}
  src = _sock_source()
  old = ("  if (!sport)\n"
         "    sport = fwl_svc_mix((__u32)cookie ^ (__u32)(cookie >> 32)) "
         "& 0xFFFFu;\n")
  assert src.count(old) == 1
  good = socklb.run_case(case, c_source=src)
  assert not good.failures, good.failures
  assert len({o.backend for o in good.kernel}) == 3
  bad = socklb.run_case(case, c_source=src.replace(old, ""))
  assert len({o.backend for o in bad.kernel}) == 1
  assert bad.failures


# --- both paths: the same 5-tuple, the same backend --------------------


def _syn(src: str, sport: int, dst: str, dport: int) -> bytes:
  """An Ethernet + IPv4 + TCP SYN, checksums left at zero."""
  ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0,
                   ipaddress.IPv4Address(src).packed,
                   ipaddress.IPv4Address(dst).packed)
  tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x02, 65535,
                    0, 0)
  return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + tcp


def _per_packet_backend(program, data, src, sport, vip, vport) -> str:
  """The backend `@tc_ingress` translates a SYN with this tuple to."""
  zp = runner._zone_program(program, "pods", "tc_ingress")
  c = emitter.emit(zp)
  maps = runner._build_table_map_init(program, data)
  maps.update(runner._service_lb_init(program, data))
  out = bpf_runner.run_full(c, _syn(src, sport, vip, vport), maps)
  pkt = out.output_packet
  dst = ipaddress.IPv4Address(pkt[30:34])
  port = struct.unpack("!H", pkt[36:38])[0]
  return f"{dst}:{port}"


def test_same_tuple_same_backend_on_both_paths() -> None:
  """For random backend sets, a socket bound to `src:sport` connecting
  to a frontend reaches the backend `@tc_ingress` gives a SYN with the
  same 5-tuple; after a backend is removed, again on both paths, and
  only the tuples it had moved."""
  _kernel_or_skip()
  program = _program(POLICY)
  rng = random.Random(36)
  for trial in range(3):
    n = rng.randrange(2, 6)
    rows = [f"7/10.244.{trial}.{10 + i}:8080" for i in range(n)]
    data = {"services": ["10.96.0.10:80/tcp=7"], "svc_backends": rows}
    ports = rng.sample(range(41000, 42000), 16)
    gone = rng.choice(rows)
    after = {"services": data["services"],
             "svc_backends": [r for r in rows if r != gone]}
    case = socklb.Case(
      path=Path(f"trial{trial}"), name="both paths", source_fw=POLICY,
      table_data=data, expected={},
      steps=[socklb.Step(op="connect", proto=6, bind=(_ip("10.0.0.1"), p),
                         dst=(_ip("10.96.0.10"), 80)) for p in ports]
      + [socklb.Step(op="table_del",
                     tables={"svc_backends": [gone]})]
      + [socklb.Step(op="connect", proto=6, bind=(_ip("10.0.0.1"), p),
                     dst=(_ip("10.96.0.10"), 80)) for p in ports])
    result = socklb.run_case(case)
    assert not result.failures, result.failures
    k = result.kernel
    before_sock = [socklb.endpoint_text(o.backend) for o in k[:16]]
    after_sock = [socklb.endpoint_text(o.backend) for o in k[17:]]
    for i, p in enumerate(ports):
      assert before_sock[i] == _per_packet_backend(
        program, data, "10.0.0.1", p, "10.96.0.10", 80), (trial, p)
      assert after_sock[i] == _per_packet_backend(
        program, after, "10.0.0.1", p, "10.96.0.10", 80), (trial, p)
      gone_ep = gone.split("/", 1)[1]
      if before_sock[i] != gone_ep:
        assert after_sock[i] == before_sock[i]


def _syn6(src: str, sport: int, dst: str, dport: int) -> bytes:
  """An Ethernet + IPv6 + TCP SYN, the checksum left at zero."""
  ip = (struct.pack("!IHBB", 0x60000000, 20, 6, 64)
        + ipaddress.IPv6Address(src).packed
        + ipaddress.IPv6Address(dst).packed)
  tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x02, 65535,
                    0, 0)
  return b"\x02" * 6 + b"\x04" * 6 + b"\x86\xdd" + ip + tcp


def _per_packet_backend6(program, data, src, sport, vip, vport) -> str:
  """The backend `@tc_ingress` translates an IPv6 SYN with this tuple
  to, in the `.sock` spelling."""
  zp = runner._zone_program(program, "pods", "tc_ingress")
  c = emitter.emit(zp)
  maps = runner._build_table_map_init(program, data)
  maps.update(runner._service_lb_init(program, data))
  out = bpf_runner.run_full(c, _syn6(src, sport, vip, vport), maps)
  pkt = out.output_packet
  dst = ipaddress.IPv6Address(pkt[38:54])
  port = struct.unpack("!H", pkt[56:58])[0]
  return f"[{dst}]:{port}"


def test_same_tuple_same_backend_on_both_paths_ipv6() -> None:
  """The IPv6 programs and the IPv6 per-packet translation choose
  alike: a socket bound to `[src]:sport` reaches the backend
  `@tc_ingress` gives an IPv6 SYN with the same 5-tuple, before and
  after a backend is removed, and only the removed backend's tuples
  move."""
  _kernel_or_skip()
  program = _program(POLICY6)
  rng = random.Random(66)
  vip = ipaddress.IPv6Address("fd00:96::10")
  me = ipaddress.IPv6Address("fd00::1")
  for trial in range(3):
    n = rng.randrange(2, 6)
    rows = [f"7/[fd00:244:{trial}::{10 + i:x}]:8080" for i in range(n)]
    data = {"services6": [f"[{vip}]:80/tcp=7"], "svc_backends6": rows}
    ports = rng.sample(range(41000, 42000), 12)
    gone = rng.choice(rows)
    after = {"services6": data["services6"],
             "svc_backends6": [r for r in rows if r != gone]}
    case = socklb.Case(
      path=Path(f"trial6-{trial}"), name="both paths", source_fw=POLICY6,
      table_data=data, expected={},
      steps=[socklb.Step(op="connect", proto=6, bind=(me, p), dst=(vip, 80))
             for p in ports]
      + [socklb.Step(op="table_del", tables={"svc_backends6": [gone]})]
      + [socklb.Step(op="connect", proto=6, bind=(me, p), dst=(vip, 80))
         for p in ports])
    result = socklb.run_case(case)
    assert not result.failures, result.failures
    k = result.kernel
    before_sock = [socklb.endpoint_text(o.backend) for o in k[:12]]
    after_sock = [socklb.endpoint_text(o.backend) for o in k[13:]]
    gone_ep = socklb.endpoint_text(
      socklb.parse_endpoint(gone.split("/", 1)[1]))
    for i, p in enumerate(ports):
      assert before_sock[i] == _per_packet_backend6(
        program, data, str(me), p, str(vip), 80), (trial, p)
      assert after_sock[i] == _per_packet_backend6(
        program, after, str(me), p, str(vip), 80), (trial, p)
      if before_sock[i] != gone_ep:
        assert after_sock[i] == before_sock[i]
