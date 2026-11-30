"""The tc (`__sk_buff`) target and the endpoints it serves (IV-A4).

The emitter writes one body of C for both hooks and retargets it for tc
(emitter `Target`, `_retarget`); the interpreter reads `pkt.endpoint`
from the case's `endpoint_ident`; the BPF oracle runs the object as
`sched_cls` and writes the identity into `fwl_endpoints` under the
loopback ifindex the kernel runs it on. These tests hold each of those
to what it claims, and then plant the defects the `30_tc` corpus exists
to catch and require it to go red.
"""
import dataclasses
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, cli, emitter, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException
from fwl.interpreter import XdpAction

_CORPUS_ROOT = Path(__file__).resolve().parent.parent / "corpus"
_TC = _CORPUS_ROOT / "30_tc"
_TC_CASES = sorted(_TC.glob("*.pkt"))
_SEQ_CASES = sorted(_TC.glob("seq_runtime_*.pkt"))

# Cases whose verdict depends on the identity the endpoint map holds:
# take the identity away and they must fail.
_IDENTITY_CASES = [_TC / f"{n}.pkt" for n in (
  "pass_api_endpoint_admits_frontend_on_80",
  "pass_endpoint_equals_a_literal",
  "pass_endpoint_in_a_literal_list",
  "pass_tier2_branches_on_the_endpoint",
  "pass_v6_flow_in_a_tc_program",
  "pass_split_pipeline_in_a_tc_program",
  "edge_known_endpoint_is_not_world",
  "edge_endpoint_is_read_for_a_v6_packet",
)]

# Cases that read the miss rule: an interface with no entry is world.
_MISS_CASES = [_TC / f"{n}.pkt" for n in (
  "edge_unattached_endpoint_reads_world",
  "edge_selector_holding_world_admits_an_unlabelled_endpoint",
)]

UNIT = (
  "zone up = [up0]\n"
  "endpoints pods\n"
  "table sel {\n kind = ident\n max = 8\n source = \"/s\"\n}\n"
  "@xdp(up)\n"
  "allow\n"
  "@tc_ingress(pods)\n"
  "allow if pkt.endpoint in sel and pkt.proto == tcp\n"
  "count seen\n"
  "default drop\n"
  "@tc_egress(pods)\n"
  "allow if pkt.endpoint == 7\n"
  "default drop\n"
)

def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))

def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}

def _code(src: str) -> str:
  """`src` with its `//` comments removed."""
  return emitter._COMMENT_RE.sub("", src)

class TestTheLanguage:
  """What the surface accepts and refuses."""

  def test_hooks_parse_with_their_kind(self):
    program = _analyze(UNIT)
    kinds = [(zp.zone_name, zp.hook.kind) for zp in program.programs]
    assert kinds == [("up", "xdp"), ("pods", "tc_ingress"),
                     ("pods", "tc_egress")]
    assert [e.name for e in program.endpoints] == ["pods"]
    assert [zp.unit_name for zp in program.programs] == [
      "up", "pods_tc_ingress", "pods_tc_egress"]

  def test_pkt_endpoint_is_an_identity_comparison(self):
    program = _analyze(UNIT)
    cmp = program.programs[2].rules[0].condition
    assert isinstance(cmp.lookup, ast.EndpointRef)
    assert cmp.field.name == ast.FIELD_ENDPOINT

  def test_endpoints_is_reserved_like_zone(self):
    with pytest.raises(FwlException):
      parser.parse("zone endpoints = [e0]\n@xdp(endpoints)\nallow\n")
    # ...but only the whole word.
    _analyze("zone endpoints_a = [e0]\n@xdp(endpoints_a)\nallow\n")

  @pytest.mark.parametrize("src, words", [
    ("zone lan = [l0]\n@tc_ingress(lan)\nallow\n", "fixed interface list"),
    ("endpoints pods\n@xdp(pods)\nallow\n", "@tc_ingress(pods)"),
    ("@xdp(eth0)\nallow if pkt.endpoint == 1\n", "has none"),
    ("endpoints pods\n@tc_egress(pods)\nmasquerade\nallow\n", "NAT"),
    ("zone up = [u0]\nendpoints pods\n@xdp(up)\nredirect to pods\n",
     "IV-A3"),
  ])
  def test_refusals_say_why(self, src, words):
    with pytest.raises(FwlException) as exc:
      _analyze(src)
    assert words in exc.value.error.message

  def test_a_redirect_reached_through_a_helper_is_refused(self):
    src = ("zone up = [u0]\nendpoints pods\n"
           "def out(pkt):\n  redirect to up\n"
           "@xdp(up)\nallow\n"
           "@tc_ingress(pods)\ndef f(pkt):\n  out(pkt)\n  allow\n")
    with pytest.raises(FwlException) as exc:
      _analyze(src)
    assert "redirect" in exc.value.error.message

class TestTheEmitter:
  """One body of C, two hooks."""

  def test_retargeting_is_the_identity_for_xdp(self):
    src = emitter.emit(_analyze("@xdp(eth0)\ndrop if pkt.proto == udp\n"))
    assert emitter._retarget(src, emitter.XDP_TARGET, "eth0") is src

  def test_no_xdp_object_carries_a_tc_token(self):
    # The XDP side of the change, over every XDP case in the corpus: the
    # emitter's tc vocabulary never reaches an XDP object. (When the
    # target was introduced, every corpus case's XDP C -- single object
    # and bundle -- was also compared byte for byte against the emitter
    # before it: 1275 cases, no difference.)
    seen = 0
    for path in sorted(_CORPUS_ROOT.rglob("*.pkt")):
      if path.parent == _TC:
        continue
      case = pkt.load(path)
      if case.hook != ast.HOOK_XDP:
        # A tc case outside 30_tc (31_endpoint_forward, IV-A3).
        continue
      try:
        program = _analyze(case.source_fw)
        one = fwl_runner._zone_program(program, case.ingress_zone)
        src = emitter.emit(one)
      except FwlException:
        continue
      for token in ("TC_ACT", "__sk_buff", "fwl_tc_", "SEC(\"tc\")",
                    emitter.ENDPOINT_MAP):
        assert token not in src, (path, token)
      seen += 1
    assert seen > 1000

  def test_a_tc_object_is_a_sched_cls_program(self):
    files = emitter.emit_bundle(_analyze(UNIT))
    assert set(files) == {"up.bpf.c", "pods.tc_ingress.bpf.c",
                          "pods.tc_egress.bpf.c", "fwl_shared.h"}
    for name, entry in (("pods.tc_ingress.bpf.c", "fwl_tc_ingress"),
                        ("pods.tc_egress.bpf.c", "fwl_tc_egress")):
      code = _code(files[name])
      assert 'SEC("tc")' in code
      assert f"int {entry}(struct __sk_buff *ctx)" in code
      assert "return TC_ACT_SHOT;" in code
      for token in emitter._XDP_ONLY_TOKENS:
        assert token not in code, (name, token)
      # The pull runs before the prelude takes a packet pointer.
      body = code[code.index(f"int {entry}("):]
      assert body.index("fwl_tc_linearize(ctx);") < body.index("ctx->data")

  def test_a_split_tc_program_is_stages_of_sched_cls(self):
    program = _analyze(UNIT)
    one = fwl_runner._zone_program(program, "pods", "tc_ingress")
    code = _code(emitter.emit(one, split=True))
    assert "int fwl_stage_0(struct __sk_buff *ctx)" in code
    assert code.count('SEC("tc")') >= 2
    stage0 = code[code.index("int fwl_stage_0("):]
    assert stage0.index("fwl_tc_linearize") < stage0.index("bpf_tail_call")

  def test_the_endpoint_map_is_one_pinned_map_for_both_hooks(self):
    files = emitter.emit_bundle(_analyze(UNIT))
    for name in ("pods.tc_ingress.bpf.c", "pods.tc_egress.bpf.c"):
      decls = {d.name: d for d in emitter._scan_map_decls(files[name])}
      assert decls[emitter.ENDPOINT_MAP].pinned, name
    # The private maps are named for the object, not for the zone.
    assert "fwl_counters_pods_tc_ingress" in files["pods.tc_ingress.bpf.c"]
    assert emitter.ENDPOINT_MAP not in files["up.bpf.c"]

  def test_no_endpoint_map_when_nothing_reads_it(self):
    src = emitter.emit(_analyze("endpoints pods\n@tc_ingress(pods)\nallow\n"))
    assert f"{emitter.ENDPOINT_MAP} SEC" not in src

  def test_an_xdp_only_token_in_a_tc_object_is_refused(self):
    with pytest.raises(FwlException) as exc:
      emitter._retarget(
        "int fwl_prog(struct xdp_md *ctx) {\n"
        "  return bpf_redirect_map(&m, 0, 0);\n}\n",
        emitter.TC_TARGETS[ast.HOOK_TC_INGRESS], "pods")
    assert "bpf_redirect_map" in exc.value.error.message

  def test_two_objects_qualifying_their_maps_alike_are_refused(self):
    src = ("zone pods_tc_ingress = [p0]\nendpoints pods\n"
           "@xdp(pods_tc_ingress)\ncount a\nallow\n"
           "@tc_ingress(pods)\ncount b\nallow\n")
    with pytest.raises(FwlException) as exc:
      emitter.emit_bundle(_analyze(src))
    assert "pods_tc_ingress" in exc.value.error.message

  def test_the_manifest_describes_the_endpoint_programs(self):
    program = _analyze(UNIT)
    meta = cli._manifest_endpoints(
      program, {"pods.tc_ingress": True, "pods.tc_egress": False})
    assert meta["zones"] == ["pods"]
    assert meta["map"] == emitter.ENDPOINT_MAP
    assert meta["max"] == emitter.ENDPOINT_MAP_MAX
    by_hook = {p["hook"]: p for p in meta["programs"]}
    assert by_hook["tc_ingress"]["program"] == "fwl_tc_ingress"
    assert by_hook["tc_ingress"]["object"] == "pods.tc_ingress.bpf.o"
    assert by_hook["tc_egress"]["object"] is None
    # Not under `programs`, which fd attaches at load.
    assert [z["name"] for z in cli._manifest_zones(program)] == ["up"]

  def test_a_unit_with_no_endpoints_has_no_block(self):
    assert cli._manifest_endpoints(
      _analyze("@xdp(eth0)\nallow\n"), {}) is None

class TestTheOracles:
  """The interpreter's read and the BPF runner's reading of a verdict."""

  def test_tc_verdicts(self):
    assert bpf_runner.tc_verdict(0) is XdpAction.PASS
    assert bpf_runner.tc_verdict(2) is XdpAction.DROP
    # TC_ACT_UNSPEC / TCX_NEXT is not a verdict.
    with pytest.raises(RuntimeError):
      bpf_runner.tc_verdict(-1)

  def test_a_case_names_its_hook_and_identity(self, tmp_path):
    path = tmp_path / "c.pkt"
    path.write_text(
      'name: "x"\nsource_fw: |\n  endpoints pods\n'
      "  @tc_ingress(pods)\n  allow\nhook: tc_ingress\n"
      "endpoint_ident: 5\ntest_packet:\n  builder: tcp(dst_port=80)\n"
      "expected:\n  bpf_action: allow\n")
    case = pkt.load(path)
    assert (case.hook, case.endpoint_ident) == ("tc_ingress", 5)

  @pytest.mark.parametrize("extra", [
    "hook: tc_sideways\n", "endpoint_ident: 0\n",
    "endpoint_ident: 4294967296\n", "endpoint_ident: frontend\n",
  ])
  def test_what_a_case_cannot_say(self, tmp_path, extra):
    path = tmp_path / "c.pkt"
    path.write_text(
      'name: "x"\nsource_fw: |\n  endpoints pods\n'
      "  @tc_ingress(pods)\n  allow\n" + extra +
      "test_packet:\n  builder: tcp(dst_port=80)\n"
      "expected:\n  bpf_action: allow\n")
    with pytest.raises(ValueError):
      pkt.load(path)

  def test_a_hook_the_unit_lacks_is_an_error_not_a_fallback(self):
    program = _analyze("endpoints pods\n@tc_ingress(pods)\nallow\n")
    with pytest.raises(ValueError):
      fwl_runner._zone_program(program, "pods", "tc_egress")

class TestTheCorpusIsNotVacuous:
  """Plant the defect: take what the case depends on away, require red."""

  def test_there_are_enough_cases(self):
    assert len(_TC_CASES) >= 40
    assert len(_SEQ_CASES) >= 4

  @pytest.mark.parametrize("path", _TC_CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  @pytest.mark.parametrize("path", _IDENTITY_CASES, ids=lambda p: p.stem)
  def test_without_the_endpoint_identity_every_case_fails(self, path):
    case = dataclasses.replace(pkt.load(path), endpoint_ident=None)
    statuses = _statuses(fwl_runner.run_case(case))
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

  @pytest.mark.parametrize("path", _SEQ_CASES, ids=lambda p: p.stem)
  def test_without_its_relabels_every_sequence_fails(self, path):
    case = pkt.load(path)
    steps = tuple(dataclasses.replace(s, endpoint_ident=None,
                                      table_add={}, table_del={})
                  for s in case.sequence)
    statuses = _statuses(fwl_runner.run_case(
      dataclasses.replace(case, sequence=steps)))
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

  def test_the_hook_cases_fail_on_the_other_hook(self):
    for stem, other in (("pass_ingress_hook_runs_the_ingress_block",
                         "tc_egress"),
                        ("pass_egress_hook_runs_the_egress_block",
                         "tc_ingress")):
      case = dataclasses.replace(pkt.load(_TC / f"{stem}.pkt"), hook=other)
      statuses = _statuses(fwl_runner.run_case(case))
      assert statuses["interpreter"] == "fail", (stem, statuses)
      assert statuses["bpf"] in ("fail", "skip"), (stem, statuses)

  @pytest.mark.parametrize("path", _MISS_CASES, ids=lambda p: p.stem)
  def test_a_different_miss_identity_fails_every_oracle(
    self, path, monkeypatch
  ):
    # The emitter's endpoint read and the interpreter's both take the
    # miss from ast.IDENT_MISS; moving it must be noticed by each.
    monkeypatch.setattr(ast, "IDENT_MISS", 0xFFFFFFFE)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

  @pytest.mark.skipif(
    not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF"
  )
  @pytest.mark.parametrize("path", _IDENTITY_CASES, ids=lambda p: p.stem)
  def test_an_identity_under_the_wrong_ifindex_fails_on_bpf(
    self, path, monkeypatch
  ):
    # The BPF oracle's own defect: the identity written where the
    # program does not look. Only BPF can see it, and it must.
    monkeypatch.setattr(bpf_runner, "TC_TEST_IFINDEX", 2)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] in ("fail", "error"), statuses

  @pytest.mark.skipif(
    not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF"
  )
  def test_a_tc_return_code_read_as_xdp_fails_on_bpf(self, monkeypatch):
    # Read with XDP's numbering, TC_ACT_OK (0) is XDP_ABORTED and
    # TC_ACT_SHOT (2) is XDP_PASS: a runner that forgot the program
    # type would report the wrong verdicts, and the corpus must see it.
    monkeypatch.setattr(bpf_runner, "BPF_PROG_TYPE_SCHED_CLS", -1)
    path = _TC / "pass_wrong_port_drops.pkt"
    result = fwl_runner.run_case(pkt.load(path))
    assert _statuses(result)["bpf"] in ("fail", "error"), result.oracles
