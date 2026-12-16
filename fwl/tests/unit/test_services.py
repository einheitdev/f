"""Services: ClusterIP translation at a pod's veth.

An endpoints zone with `services = <table>` translates a packet to a
Service frontend to one of its backends in its @tc_ingress program,
before the policy reads it, and translates the reply back in its
@tc_egress program after the policy has passed it. These tests hold the
language, the analyzer, the emitter, the manifest, the `.pkt` loader,
the selection definition (`fwl/service_lb.py`) and the interpreter's
model to that; then they plant each defect the `33_services` corpus
exists to catch and require the corpus to go red under the oracle the
defect is in.

An ICMP error from a backend about a translated flow is translated
back too, off the datagram it carries, so the client's socket takes it
with the frontend restored (`TestIcmpErrorsAreNotVacuous`).

The selection's property -- removing backend N moves only N's flows,
and adding one moves flows only to it -- is checked here over random
backend sets, because it is the reason the table is filled by
rendezvous hashing rather than Maglev's permutation.
"""
import ipaddress
import random
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, cli, emitter, interpreter
from fwl import parser, pkt, service_lb, table_entries
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_CORPUS = Path(__file__).resolve().parent.parent / "corpus"
_DIR = _CORPUS / "33_services"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

_TABLES = """\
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
endpoints pods { services = services }
"""


def _ip(text: str) -> int:
  return int(ipaddress.IPv4Address(text))


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _cases(*prefixes, hook=None):
  out = []
  for p in _CASES:
    if not p.name.startswith(prefixes):
      continue
    if hook is not None and pkt.load(p).hook != hook:
      continue
    out.append(p)
  return out


class TestTheSelection:
  """`service_lb`: the definition fd and both oracles share."""

  def test_golden_vectors(self):
    # The same numbers are pinned in tests/test_services.cc against
    # fd's C++; a change here is a change to what every running node
    # selects, and must change both.
    assert service_lb.mix32(0) == 0
    assert service_lb.mix32(1) == 0x514E28B7
    assert service_lb.score(0, _ip("10.244.0.20"), 8080) == 0x9439C91C
    assert service_lb.flow_hash(
      _ip("10.244.0.10"), _ip("10.96.0.10"), 40000, 80, 6,
      False) == 0xD58513C6
    assert service_lb.flow_hash(
      _ip("10.244.0.10"), _ip("10.96.0.10"), 40000, 80, 6,
      True) == service_lb.flow_hash(
        _ip("10.244.0.10"), _ip("10.96.0.10"), 1, 80, 6, True)
    table = service_lb.population(
      [service_lb.Backend(_ip("10.244.0.20"), 8080),
       service_lb.Backend(_ip("10.244.0.21"), 8080),
       service_lb.Backend(_ip("10.244.0.22"), 8080)], 7)
    assert [str(b) for b in table] == [
      "10.244.0.21:8080", "10.244.0.21:8080", "10.244.0.20:8080",
      "10.244.0.22:8080", "10.244.0.21:8080", "10.244.0.21:8080",
      "10.244.0.21:8080"]

  @staticmethod
  def _backends(rng, n):
    seen = set()
    while len(seen) < n:
      seen.add(service_lb.Backend(rng.randrange(1, 2**32),
                                  rng.randrange(1, 65536)))
    return sorted(seen)

  @staticmethod
  def _flows(rng, n):
    return [(rng.randrange(2**32), rng.randrange(2**32),
             rng.randrange(1, 65536), rng.randrange(1, 65536),
             rng.choice((6, 17))) for _ in range(n)]

  @pytest.mark.parametrize("seed", range(20))
  def test_removing_backend_n_moves_only_ns_flows(self, seed):
    rng = random.Random(seed)
    slots = rng.choice((7, 251, 1021))
    backends = self._backends(rng, rng.randrange(2, 12))
    gone = rng.choice(backends)
    left = [b for b in backends if b != gone]
    before = service_lb.population(backends, slots)
    after = service_lb.population(left, slots)
    for flow in self._flows(rng, 400):
      was = service_lb.select(before, *flow, False)
      now = service_lb.select(after, *flow, False)
      if was != gone:
        assert now == was, (flow, was, now)
      else:
        assert now in left

  @pytest.mark.parametrize("seed", range(20))
  def test_adding_a_backend_moves_flows_only_to_it(self, seed):
    rng = random.Random(1000 + seed)
    slots = rng.choice((7, 251, 1021))
    backends = self._backends(rng, rng.randrange(1, 12))
    new = self._backends(rng, 1)[0]
    before = service_lb.population(backends, slots)
    after = service_lb.population(backends + [new], slots)
    moved = 0
    for flow in self._flows(rng, 400):
      was = service_lb.select(before, *flow, False)
      now = service_lb.select(after, *flow, False)
      assert now in (was, new), (flow, was, now)
      moved += now != was
    # It is given a share, not nothing.
    assert moved > 0

  def test_the_table_is_shared_out(self):
    rng = random.Random(7)
    backends = self._backends(rng, 3)
    table = service_lb.population(backends, 1021)
    for b in backends:
      # Binomial around 340 slots: well inside 300..380.
      assert 300 <= table.count(b) <= 380

  def test_the_order_backends_arrive_in_does_not_matter(self):
    rng = random.Random(3)
    backends = self._backends(rng, 5)
    assert service_lb.population(backends, 251) == service_lb.population(
      list(reversed(backends)), 251)

  def test_affinity_keeps_a_client_on_one_backend(self):
    rng = random.Random(11)
    table = service_lb.population(self._backends(rng, 8), 1021)
    src, dst = _ip("10.244.0.10"), _ip("10.96.0.10")
    chosen = {service_lb.select(table, src, dst, sp, 80, 6, True)
              for sp in range(1024, 1124)}
    assert len(chosen) == 1
    spread = {service_lb.select(table, src, dst, sp, 80, 6, False)
              for sp in range(1024, 1124)}
    assert len(spread) > 4

  def test_no_backends_selects_nothing(self):
    assert service_lb.population([], 7) == []
    assert service_lb.select([], 1, 2, 3, 4, 6, False) is None

  def test_the_map_value_fd_writes(self):
    b = service_lb.Backend(_ip("10.244.0.20"), 8080)
    raw = service_lb.lb_value_bytes([b, b], 3, 1)
    assert len(raw) == 8 + 8 * 3
    assert raw[:8] == b"\x01\x00\x00\x00\x00\x00\x00\x00"
    assert raw[8:16] == bytes([10, 244, 0, 20, 0x1F, 0x90, 0, 0])
    assert raw[24:] == bytes(8)


class TestTheEntries:
  """The `service` and `backend` kinds in `table_entries`."""

  def test_a_frontend(self):
    e = table_entries.parse("service", True, "10.96.0.10:53/udp=7")
    assert e.key == (_ip("10.96.0.10"), 53, 17) and e.value == 7
    assert table_entries.text("service", e) == "10.96.0.10:53/udp=7"
    assert table_entries.key_bytes("service", e.key) == bytes(
      [10, 96, 0, 10, 0, 53, 17, 0])

  def test_affinity_is_bit_31(self):
    e = table_entries.parse("service", True, "10.96.0.10:80/tcp 7+affinity")
    assert e.value == 7 | service_lb.AFFINITY_FLAG
    assert table_entries.text("service", e) == "10.96.0.10:80/tcp=7+affinity"

  def test_a_backend(self):
    e = table_entries.parse("backend", False, "7/10.244.0.20:8080")
    assert e.key == (7, _ip("10.244.0.20"), 8080) and e.value is None
    assert table_entries.key_bytes("backend", e.key) == (
      b"\x07\x00\x00\x00" + bytes([10, 244, 0, 20, 0x1F, 0x90, 0, 0]))

  @pytest.mark.parametrize("kind,text,match", [
    ("service", "10.96.0.10:80/tcp", "no service number"),
    ("service", "10.96.0.10:80/sctp=1", "not tcp or udp"),
    ("service", "10.96.0.10/tcp=1", "not a Service frontend"),
    ("service", "10.96.0.10:0/tcp=1", "not a port"),
    ("service", "10.96.0.10:80/tcp=0", "outside 1.."),
    ("service", "10.96.0.10:80/tcp=16777216", "outside 1.."),
    ("service", "10.96.0.10:80/tcp=1+sticky", "not a service number"),
    ("backend", "0/10.244.0.20:80", "names no service"),
    ("backend", "7/10.244.0.20:80=1", "is a set"),
    ("backend", "7/10.244.0.20", "not a backend"),
    ("backend", "7/fd00::1:80", "not a backend"),
  ])
  def test_refusals(self, kind, text, match):
    with pytest.raises(table_entries.EntryError, match=match):
      table_entries.parse(kind, kind == "service", text)

  def test_a_del_names_a_frontend_by_its_key(self):
    assert table_entries.parse_key("service", "10.96.0.10:80/tcp") == (
      _ip("10.96.0.10"), 80, 6)


class TestTheLanguage:
  """Declarations and where they may be read."""

  def test_a_frontend_table_defaults_its_slots(self):
    program = _analyze(_TABLES + "@tc_ingress(pods)\nallow\n")
    svc = next(t for t in program.tables if t.name == "services")
    assert (svc.value, svc.backends, svc.slots) == (
      "service", "svc_backends", service_lb.DEFAULT_SLOTS)
    e = program.endpoints[0]
    assert (e.services.resolved, e.backends.resolved) == (
      "services", "svc_backends")
    assert e.services.kind == "service" and e.backends.kind == "backend"

  def test_a_services_zone_gets_both_hooks(self):
    program = _analyze(_TABLES + "@tc_ingress(pods)\nallow\n")
    hooks = sorted((zp.hook.kind, zp.implied) for zp in program.programs)
    assert hooks == [("tc_egress", True), ("tc_ingress", False)]

  def test_analyzing_twice_implies_once(self):
    program = parser.parse(_TABLES + "@tc_ingress(pods)\nallow\n")
    analyzer.analyze(program)
    analyzer.analyze(program)
    assert len(program.programs) == 2

  def test_the_tables_are_read_and_not_warned_about(self):
    program = _analyze(_TABLES + "@tc_ingress(pods)\nallow\n")
    assert not [w for w in program.warnings if "never matched" in
                w.message]

  @pytest.mark.parametrize("src,match", [
    (_TABLES + "@tc_ingress(pods)\ndrop if pkt.dst_ip in services\n",
     "kind = service"),
    ("endpoints pods { services = nope }\n@tc_ingress(pods)\nallow\n",
     "not a declared table"),
    ('table t {\n  kind = ipv4\n  max = 8\n  backends = x\n'
     '  source = "/x"\n}\n@xdp(eth0)\nallow\n', "only a Service frontend"),
  ])
  def test_refusals(self, src, match):
    with pytest.raises(FwlException, match=match):
      _analyze(src)


class TestTheEmitter:
  """Where the translation goes."""

  def _bundle(self, body):
    return emitter.emit_bundle(_analyze(_TABLES + body))

  def test_ingress_translates_after_the_source_check_before_the_prelude(
      self):
    src = self._bundle("@tc_ingress(pods)\nallow if pkt.proto == tcp\n"
                       "default drop\n")["pods.tc_ingress.bpf.c"]
    body = src[src.index("int fwl_tc_ingress("):]
    assert (body.index("fwl_ep_source_ok(ctx)")
            < body.index("fwl_svc_xlate(ctx)") < body.index("v4_ok"))
    assert "fwl_svc_out" not in src

  def test_every_egress_pass_goes_through_the_reverse(self):
    src = self._bundle(
      "@tc_egress(pods)\nallow if pkt.proto == udp\ndrop if pkt.proto == "
      "tcp\ndefault allow\n")["pods.tc_egress.bpf.c"]
    body = src[src.index("int fwl_tc_egress("):]
    assert body.count("return fwl_svc_out(ctx);") >= 2
    assert "fwl_svc_xlate" not in src

  def test_a_split_egress_pipeline_reverses_in_its_stages(self):
    program = _analyze(_TABLES + "@tc_egress(pods)\ndrop if pkt.proto == "
                       "udp\nallow\n")
    egress = fwl_runner._zone_program(program, None, ast.HOOK_TC_EGRESS)
    src = emitter.emit(egress, split=True)
    assert "return fwl_svc_out(ctx);" in src

  def test_the_maps_are_shared_and_classified(self):
    files = self._bundle("@tc_ingress(pods)\nallow\n")
    for name in ("fwl_svc_fwd", "fwl_svc_rev", "fwl_svc_stats",
                 "fwl_svclb_0", "fwl_tbl_0", "fwl_tbl_1"):
      assert f"}} {name} SEC" in files["pods.tc_ingress.bpf.c"], name
      assert f"}} {name} SEC" in files["pods.tc_egress.bpf.c"], name

  def test_the_flow_maps_survive_a_reload(self):
    program = _analyze(_TABLES + "@tc_ingress(pods)\nallow\n")
    names = emitter.persistent_map_names(program)
    assert {"fwl_svc_fwd", "fwl_svc_rev", "fwl_svclb_0"} <= set(names)
    assert "fwl_svc_stats" not in names

  def test_a_zone_without_services_carries_none_of_it(self):
    files = emitter.emit_bundle(_analyze(
      "endpoints pods\n@tc_ingress(pods)\nallow\n"))
    assert "fwl_svc" not in files["pods.tc_ingress.bpf.c"]

  def test_the_slot_names_are_read_off_the_source(self):
    src = self._bundle("@tc_ingress(pods)\nallow\n")["pods.tc_ingress.bpf.c"]
    assert emitter.service_stat_names(src) == {
      0: "translated", 1: "selected", 2: "no_backend", 3: "reversed",
      4: "hairpin", 5: "error", 6: "filtered", 7: "moved", 8: "clash"}


class TestTheManifest:
  """What fd is told about the tables and the selection map."""

  def test_the_frontend_row_names_its_backends_and_selection_map(self):
    program = _analyze(_TABLES + "@tc_ingress(pods)\nallow\n")
    tables = cli._manifest_tables(program)["tables"]
    svc = tables["services"]
    assert svc["kind"] == "service" and svc["value"] == "service"
    assert svc["backends"] == "svc_backends"
    assert svc["slots"] == service_lb.DEFAULT_SLOTS
    assert svc["lb_map"] == "fwl_svclb_0"
    assert svc["referenced"] is True
    assert tables["svc_backends"]["kind"] == "backend"
    assert tables["svc_backends"]["referenced"] is True
    assert "lb_map" not in tables["svc_backends"]


class TestTheModel:
  """`translate_service` / `reverse_service`, from the spec."""

  def _decl(self):
    program = _analyze(_TABLES + "@tc_ingress(pods)\nallow\n")
    return program.endpoints[0]

  def test_a_reply_is_reversed_only_by_its_own_entry(self):
    state = interpreter.ServiceState(rev={
      (_ip("10.244.0.20"), _ip("10.244.0.10"), 8080, 40000, 6):
        service_lb.Rev(_ip("10.96.0.10"), 80, False)})
    reply = {"src_ip": "10.244.0.20", "dst_ip": "10.244.0.10",
             "src_port": 8080, "dst_port": 40000, "proto": "tcp"}
    assert interpreter.reverse_service(reply, state) == {
      "src_ip": "10.96.0.10", "src_port": 80}
    other = dict(reply, dst_port=40001)
    assert interpreter.reverse_service(other, state) is None

  def test_a_vlan_frame_is_not_translated(self):
    out = interpreter.translate_service(
      {"src_ip": "10.244.0.10", "dst_ip": "10.96.0.10", "src_port": 1,
       "dst_port": 80, "proto": "tcp", "vlan_id": 5}, self._decl(),
      {"services": ["10.96.0.10:80/tcp=7"],
       "svc_backends": ["7/10.244.0.20:80"]}, 7,
      interpreter.ServiceState())
    assert out.action is None and not out.rewrite


class TestTheLoader:
  """`state.services`, `service_flows` and `service_stats`."""

  def _load(self, tmp_path, text):
    path = tmp_path / "case.pkt"
    path.write_text(text)
    return pkt.load(path)

  def test_a_seed(self, tmp_path):
    case = self._load(tmp_path, (
      "name: x\nsource_fw: |\n  endpoints pods\n  @tc_ingress(pods)\n"
      "  allow\nhook: tc_ingress\nstate:\n  services:\n    rev:\n"
      '      - {flow: "10.0.0.2:80 > 10.0.0.1:9 udp", frontend: '
      '"10.96.0.1:53"}\ntest_packet:\n  builder: tcp()\n'
      "expected:\n  bpf_action: allow\n"))
    fwd, rev = case.service_seed
    assert fwd == {}
    assert rev == {(_ip("10.0.0.2"), _ip("10.0.0.1"), 80, 9, 17):
                   service_lb.Rev(_ip("10.96.0.1"), 53, False)}

  @pytest.mark.parametrize("block,match", [
    ('    fwd:\n      - {flow: "nope", backend: "1.2.3.4:5", number: 1}\n',
     "not a flow"),
    ("    rev:\n      - {flow: \"1.1.1.1:1 > 2.2.2.2:2 tcp\"}\n",
     "needs flow and frontend"),
    ("    other: []\n", "fwd, rev, ports and aff"),
  ])
  def test_refusals(self, tmp_path, block, match):
    with pytest.raises(ValueError, match=match):
      self._load(tmp_path, (
        "name: x\nsource_fw: |\n  endpoints pods\n  @tc_ingress(pods)\n"
        "  allow\nhook: tc_ingress\nstate:\n  services:\n" + block
        + "test_packet:\n  builder: tcp()\nexpected:\n  bpf_action: allow\n"))


_TRANSLATING = [p for p in _cases("pass_selection_", "pass_udp_frontend",
                                  "pass_clusterip", "pass_declared_slots",
                                  "pass_affinity_")]
_REVERSING = _cases("pass_reply_is_translated", "pass_implied_egress",
                    "pass_tier2_egress", "pass_udp_reply",
                    "pass_reply_translated_back")
_JUDGED = _cases("pass_policy_")
_HAIRPIN = _cases("pass_hairpin_")
_STICKY = [_DIR / "seq_adding_a_backend_moves_no_established_flow.pkt",
           _DIR / "pass_flow_keeps_the_backend_it_was_given.pkt"]
_LIVENESS = [_DIR / "pass_flow_whose_backend_left_is_reselected.pkt",
             _DIR / "seq_removing_a_backend_moves_only_its_flows.pkt"]
# ICMP errors about a translated flow, given the frontend back, and
# those left alone.
_ERRORS = [_DIR / f"{s}.pkt" for s in (
  "pass_an_error_from_a_backend_reaches_the_client_from_the_frontend",
  "pass_port_unreachable_from_a_backend_reaches_the_client",
  "pass_an_error_from_a_router_is_given_the_frontend",
)]
_ERRORS_LEFT_ALONE = [_DIR / f"{s}.pkt" for s in (
  "pass_an_error_about_an_untranslated_flow_is_untouched",
  "pass_a_truncated_error_is_untouched",
  "pass_an_error_about_a_hairpin_is_untouched",
)]


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 45
    assert len(_TRANSLATING) >= 6
    assert len(_REVERSING) >= 5
    assert len(_cases("seq_")) >= 5
    assert len(_cases("fail_")) >= 8

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _TRANSLATING + _JUDGED + _HAIRPIN,
                           ids=lambda p: p.stem)
  def test_an_interpreter_that_translates_nothing_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "translate_service",
      lambda packet, *a: interpreter.ServiceOutcome(packet=packet))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _REVERSING, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_reverses_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "reverse_service", lambda *a: None)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _JUDGED, ids=lambda p: p.stem)
  def test_an_interpreter_judging_the_clusterip_goes_red(
      self, monkeypatch, path):
    # The translation done, but the policy handed the packet as the
    # client addressed it: what judging Services before the DNAT did.
    real = interpreter.translate_service

    def late(packet, *a):
      out = real(packet, *a)
      out.packet = packet
      return out
    monkeypatch.setattr(interpreter, "translate_service", late)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _STICKY, ids=lambda p: p.stem)
  def test_an_interpreter_that_forgets_flows_goes_red(
      self, monkeypatch, path):
    class Forgetful(interpreter.ServiceState):
      @property
      def fwd(self):
        return {}

      @fwd.setter
      def fwd(self, value):
        pass
    monkeypatch.setattr(interpreter, "ServiceState", Forgetful)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_a_selection_that_ignores_the_source_port_goes_red(
      self, monkeypatch):
    real = service_lb.select
    monkeypatch.setattr(
      service_lb, "select",
      lambda t, s, d, sp, dp, p, a: real(t, s, d, 0, dp, p, a))
    red = [p for p in _cases("pass_selection_")
           if _statuses(fwl_runner.run_case(pkt.load(p)))[
             "interpreter"] == "fail"]
    assert len(red) >= 2

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _TRANSLATING + _JUDGED,
                           ids=lambda p: p.stem)
  def test_an_object_without_the_translation_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "SVC_XLATE_CALL", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REVERSING, ids=lambda p: p.stem)
  def test_an_object_that_never_reverses_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_route_through_svc_out", lambda t: t)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,cut,paste", [
    # The source port left out of the flow hash.
    ("pass_selection_hashes_the_flow_to_backend_20",
     "__u32 sport = affinity ? 0 : bpf_ntohs(f->sport);",
     "__u32 sport = 0;"),
    # Affinity ignored.
    ("pass_affinity_ignores_source_port_40001",
     "__u32 sport = affinity ? 0 : bpf_ntohs(f->sport);",
     "__u32 sport = bpf_ntohs(f->sport);"),
    # A remembered backend used without asking whether it is live.
    ("pass_flow_whose_backend_left_is_reselected",
     "fwl_svc_alive(number, fw->ip, fw->port), tcp, now)",
     "1, tcp, now)"),
    # A remembered backend never used.
    ("pass_flow_keeps_the_backend_it_was_given",
     "  if (fw && fw->number == number &&", "  if (0 &&"),
    # The service number not checked against the remembered one.
    ("pass_remembered_backend_of_another_service_is_ignored",
     "  if (fw && fw->number == number &&",
     "  if (fw && (number = fw->number, 1) &&"),
    # No backend reads as "leave it alone".
    ("pass_frontend_with_no_backend_refuses_with_icmp",
     "  if (bpf_skb_load_bytes(ctx, FWL_SVC_IP_OFF, buf + 28, 28)) "
     "return XDP_DROP;",
     "  return FWL_CONTINUE;"),
    # The refusal sent as something other than an ICMP error.
    ("pass_udp_frontend_with_no_backend_refuses_with_icmp",
     "  buf[20] = 3;\n  buf[21] = 3;",
     "  buf[20] = 8;\n  buf[21] = 3;"),
    # The refusal carrying the packet's own header from the wrong place.
    ("pass_frontend_with_no_backend_refuses_with_icmp",
     "buf + 28, 28)) return XDP_DROP;",
     "buf + 28, 28)) return XDP_DROP; buf[28 + 22] ^= 1;"),
    # The hairpin's source left as the pod's own address.
    ("pass_hairpin_hands_the_packet_back_from_the_service",
     "    if (fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_SADDR, f.saddr, "
     "f.daddr,",
     "    if (fwl_svc_rewrite(ctx, proto, l4, FWL_SVC_SADDR, f.saddr, "
     "f.saddr,"),
    # The reply's port left as the backend's.
    ("pass_hairpin_reply_returns_from_the_frontend",
     "                        FWL_SVC_SPORT, f.sport, vport) ||",
     "                        FWL_SVC_SPORT, f.sport, f.sport) ||"),
  ])
  def test_a_broken_translation_fails_on_bpf(self, monkeypatch, stem, cut,
                                             paste):
    # The refusal is C as it is (`_SVC_REJECT`, put into the templates
    # whole); the templates are format strings, with braces doubled.
    if cut in emitter._SVC_REJECT:
      which, cut_t, paste_t = "_SVC_REJECT", cut, paste
    else:
      which = ("_SVC_HELPERS_TEMPLATE"
               if cut in emitter._SVC_HELPERS_TEMPLATE
               else "_SVC_XLATE_TEMPLATE")
      cut_t = cut.replace("{", "{{").replace("}", "}}")
      paste_t = paste.replace("{", "{{").replace("}", "}}")
    text = getattr(emitter, which)
    if "fwl_tbl_1" in cut_t:
      cut_t = cut_t.replace("fwl_tbl_1", "{be_map}")
    assert text.count(cut_t) == 1, (which, cut_t)
    monkeypatch.setattr(emitter, which, text.replace(cut_t, paste_t))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_object_that_rewrites_with_xdps_checksums_goes_red(
      self, monkeypatch):
    # The L4 checksum left alone for an address change: the frame
    # reaches the backend, which discards it. Caught by the oracle's
    # checksum recomputation, not by any field comparison.
    cut = ("    if (l4 && bpf_l4_csum_replace(ctx, csum_off, from_a, to_a,\n"
           "                                  mangled | BPF_F_PSEUDO_HDR |\n"
           "                                  sizeof(to_a)))\n"
           "      return -1;\n")
    text = emitter._SVC_HELPERS_TEMPLATE
    assert text.count(cut) == 1
    monkeypatch.setattr(emitter, "_SVC_HELPERS_TEMPLATE",
                        text.replace(cut, ""))
    path = _DIR / "pass_clusterip_translates_to_its_backend.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_selection_map_written_from_the_wrong_table_goes_red(
      self, monkeypatch):
    # The BPF oracle's seed of fd's derived map, built with a Maglev
    # style modulo fill instead of the rendezvous one: the program then
    # selects backends the interpreter, reading the definition, does
    # not.
    def modulo(backends, slots):
      bs = sorted(set(backends))
      return [bs[i % len(bs)] for i in range(slots)] if bs else []
    real_init = fwl_runner._service_lb_init

    def wrong(program, tables):
      real = service_lb.population
      service_lb.population = modulo
      try:
        return real_init(program, tables)
      finally:
        service_lb.population = real
    monkeypatch.setattr(fwl_runner, "_service_lb_init", wrong)
    red = 0
    for path in _cases("pass_selection_"):
      statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
      red += statuses["bpf"] == "fail"
    assert red >= 1


class TestIcmpErrorsAreNotVacuous:
  """Each part of the ICMP-error reverse, planted wrong, goes red."""

  def test_the_cases_exist(self):
    assert all(p.exists() for p in _ERRORS + _ERRORS_LEFT_ALONE)

  @pytest.mark.parametrize("path", _ERRORS, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_reverses_an_error_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_reverse_service_error",
                        lambda *a: None)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_that_reverses_a_hairpin_goes_red(
      self, monkeypatch):
    # Every reply tuple read as no hairpin's.
    real = interpreter._reverse_service_error

    def unflagged(packet, state):
      return real(packet, interpreter.ServiceState(
        fwd=state.fwd,
        rev={f: v._replace(hairpin=False)
             for f, v in state.rev.items()}))
    monkeypatch.setattr(interpreter, "_reverse_service_error", unflagged)
    path = _DIR / "pass_an_error_about_a_hairpin_is_untouched.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _ERRORS, ids=lambda p: p.stem)
  def test_an_object_that_never_reverses_an_error_goes_red(
      self, monkeypatch, path):
    self._plant(monkeypatch, "  if (!proto) return fwl_svc_err(ctx);",
                "  if (!proto) return XDP_PASS;")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,cut,paste", [
    # The embedded destination left as the backend: the client's stack
    # finds no socket for it.
    ("pass_an_error_from_a_backend_reaches_the_client_from_the_frontend",
     "        bpf_skb_store_bytes(ctx, FWL_SVC_IN_DADDR, &addr, sizeof(addr),\n"
     "                            0) ||\n", ""),
    # The embedded header's checksum left alone.
    ("pass_an_error_from_a_backend_reaches_the_client_from_the_frontend",
     "       (bpf_l3_csum_replace(ctx, FWL_SVC_IN_CSUM, be_ip, addr,\n"
     "                            sizeof(addr)) ||\n", "       ("),
    # The embedded port left as the backend's.
    ("pass_port_unreachable_from_a_backend_reaches_the_client",
     "        bpf_skb_store_bytes(ctx, FWL_SVC_IN_DPORT, &port, sizeof(port),\n"
     "                            0) ||\n", ""),
    # The ICMP checksum left alone for the embedded port.
    ("pass_port_unreachable_from_a_backend_reaches_the_client",
     "        bpf_l3_csum_replace(ctx, FWL_SVC_ICSUM, be_port, port,\n"
     "                            sizeof(port)) ||\n", ""),
    # The error's source left as whoever sent it.
    ("pass_an_error_from_a_router_is_given_the_frontend",
     "        bpf_skb_store_bytes(ctx, FWL_SVC_SADDR, &addr, sizeof(addr),\n"
     "                            0))) ||\n", "        0)) ||\n"),
    # The outer header's checksum left alone for its source.
    ("pass_an_error_from_a_router_is_given_the_frontend",
     "        bpf_l3_csum_replace(ctx, FWL_SVC_IP_CSUM, out_src, addr,\n"
     "                            sizeof(addr)) ||\n", ""),
    # A hairpin's reply tuple read as a reply's.
    ("pass_an_error_about_a_hairpin_is_untouched",
     "  if (!rv || (rv->flags & FWL_SVC_REV_HAIRPIN)) return XDP_PASS;\n"
     "  // An error is about a flow",
     "  if (!rv) return XDP_PASS;\n"
     "  // An error is about a flow"),
    # Fewer than the 8 embedded transport bytes accepted.
    ("pass_a_truncated_error_is_untouched",
     "  if (bpf_skb_load_bytes(ctx, FWL_SVC_IN_IP, &in, sizeof(in)))",
     "  if (bpf_skb_load_bytes(ctx, FWL_SVC_IN_IP, &in, 24))"),
  ])
  def test_a_broken_error_reverse_fails_on_bpf(self, monkeypatch, stem, cut,
                                               paste):
    self._plant(monkeypatch, cut, paste)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @staticmethod
  def _plant(monkeypatch, cut, paste):
    text = emitter._SVC_OUT_TEMPLATE
    assert text.count(cut) == 1, cut
    monkeypatch.setattr(emitter, "_SVC_OUT_TEMPLATE", text.replace(cut, paste))
