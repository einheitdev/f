"""Verdict counters: `stats = on` on a zone or an endpoints zone.

A zone that asks has each of its programs count the packets and bytes
of every verdict it returns, in a per-CPU array of its own. These tests
hold the language, the analyzer's refusals, the emitter (and that a
zone without the attribute emits exactly what it did), the layout on
both sides, the `.pkt` loader and the interpreter's model to that, and
then plant the defects the `55_verdict_stats` corpus exists to catch and
require it to go red.
"""
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, parser
from fwl import cli, pkt, verdict_abi
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "55_verdict_stats"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _bundle(src: str) -> dict[str, str]:
  return emitter.emit_bundle(_analyze(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _counting(path: Path) -> bool:
  """Whether the case asserts at least one row moved (any step)."""
  if path.name.startswith("fail_"):
    return False
  case = pkt.load(path)
  steps = [s.expected for s in case.sequence] if case.sequence else [
    case.expected]
  return any(e.get("verdict_stats") for e in steps)


_COUNTING = [p for p in _CASES if _counting(p)]

_POLICY = (
  "zone wan = [wan0] { stats = on }\n"
  "zone lan = [lan0]\n"
  "@xdp(wan)\n"
  "allow if pkt.proto == udp\n"
  "default drop\n"
  "@xdp(lan)\n"
  "redirect to wan\n"
)
_PODS = (
  "endpoints pods { stats = on source_check = off }\n"
  "@tc_ingress(pods)\ndrop if pkt.proto == udp\ndefault allow\n"
  "@tc_egress(pods)\ndefault allow\n"
)


class TestTheLanguage:
  """`stats = on | off`, on a zone and on an endpoints zone."""

  def test_it_is_off_by_default(self):
    program = parser.parse(
      "zone wan = [wan0]\nendpoints pods\n@xdp(wan)\nallow\n"
      "@tc_ingress(pods)\nallow\n")
    assert not program.zones[0].stats
    assert not program.endpoints[0].stats

  @pytest.mark.parametrize("value,want", [("on", True), ("off", False)])
  def test_on_and_off(self, value, want):
    program = parser.parse(
      f"zone wan = [wan0] {{ stats = {value} }}\n"
      f"endpoints pods {{ stats = {value} }}\n@xdp(wan)\nallow\n"
      "@tc_ingress(pods)\nallow\n")
    assert program.zones[0].stats is want
    assert program.endpoints[0].stats is want

  @pytest.mark.parametrize("decl,match", [
    ("zone wan = [wan0] { stats = 5 }\n@xdp(wan)\nallow\n",
     "zone 'wan': stats is on or off, not '5'"),
    ("endpoints pods { stats = all }\n@tc_ingress(pods)\nallow\n",
     "endpoints 'pods': stats is on or off, not 'all'")])
  def test_anything_else_is_refused(self, decl, match):
    with pytest.raises(FwlException, match=match):
      parser.parse(decl)

  def test_the_endpoints_message_names_it(self):
    with pytest.raises(FwlException, match="source_check, stats, tunnel"):
      parser.parse("endpoints pods { verdicts = on }\n"
                   "@tc_ingress(pods)\nallow\n")


class TestTheAnalyzer:
  """Where a program can count."""

  def test_a_zone_with_no_block_is_refused(self):
    with pytest.raises(FwlException,
                       match="zone 'wan' has stats and no @xdp block"):
      _analyze("zone wan = [wan0] { stats = on }\nzone lan = [lan0]\n"
               "@xdp(lan)\nredirect to wan\n")

  def test_a_tier2_block_counts(self):
    # A verdict needs no rule to name.
    _analyze("zone wan = [wan0] { stats = on }\n"
             "@xdp(wan)\ndef p(pkt):\n    drop\n")

  def test_a_handoff_zone_is_refused(self):
    with pytest.raises(FwlException, match="and stats"):
      _analyze("endpoints pods\nendpoints wg { handoff = pods stats = on }\n"
               "@tc_ingress(pods)\nallow\n")


class TestTheEmitter:
  """The program becomes its body and a program that counts."""

  def test_the_entry_runs_the_body_and_counts(self):
    src = _bundle(_POLICY)["wan.bpf.c"]
    assert ("static __always_inline int fwl_prog_body(struct xdp_md *ctx)"
            in src)
    tail = src[src.index('SEC("xdp")\nint fwl_prog('):]
    assert "int r = fwl_prog_body(ctx);" in tail
    assert "fwl_verdict_count(ctx, r);" in tail
    assert "return r;" in tail
    # One program in the object: the body is not a second one.
    assert src.count('SEC("xdp")') == 1

  def test_the_map_is_the_zones_own_and_pinned(self):
    files = _bundle(_POLICY)
    src = files["wan.bpf.c"]
    assert "} fwl_verdicts_wan SEC" in src
    block = src[:src.index("} fwl_verdicts_wan SEC")]
    assert "LIBBPF_PIN_BY_NAME" in block[block.rindex("struct {"):]
    assert "BPF_MAP_TYPE_PERCPU_ARRAY" in block[block.rindex("struct {"):]
    assert "fwl_verdicts_wan" not in emitter.shared_pinned_map_names(files)
    assert emitter.verdict_map_name(_analyze(_POLICY).programs[0]) == (
      "fwl_verdicts_wan")

  def test_only_the_asking_zone_counts(self):
    files = _bundle(_POLICY)
    assert "fwl_verdict" not in files["lan.bpf.c"]
    plain = _bundle(_POLICY.replace(" { stats = on }", ""))
    assert plain["lan.bpf.c"] == files["lan.bpf.c"]

  def test_without_the_attribute_nothing_is_emitted(self):
    plain = _POLICY.replace(" { stats = on }", "")
    off = _POLICY.replace("stats = on", "stats = off")
    a = _bundle(plain)
    assert a == _bundle(off)
    for text in a.values():
      assert "fwl_verdict" not in text and "FWL_VERDICT" not in text
      assert "_body(" not in text

  def test_the_length_is_the_frames_at_each_hook(self):
    xdp = _bundle(_POLICY)["wan.bpf.c"]
    assert "v->bytes += " + verdict_abi.LENGTH_XDP + ";" in xdp
    tc = _bundle(_PODS)["pods.tc_ingress.bpf.c"]
    assert "v->bytes += (__u64)ctx->len;" in tc

  def test_a_tc_object_counts_in_tc_words(self):
    files = _bundle(_PODS)
    for hook in ("tc_ingress", "tc_egress"):
      src = files[f"pods.{hook}.bpf.c"]
      assert f"}} fwl_verdicts_pods_{hook} SEC" in src
      assert f"int fwl_{hook}(struct __sk_buff *ctx)" in src
      assert "int r = fwl_prog_body(ctx);" in src
      count = src[src.index("void fwl_verdict_count("):]
      count = count[:count.index("\n}\n")]
      assert "r == TC_ACT_OK" in count and "r == TC_ACT_SHOT" in count
      assert "r == TC_ACT_REDIRECT" in count
      assert "XDP_" not in count
      assert "#define TC_ACT_REDIRECT 7" in src

  def test_every_stage_of_a_pipeline_is_wrapped(self):
    src = _bundle(
      "zone wan = [wan0] { stats = on }\n@xdp(wan)\n"
      "allow if pkt.proto == udp\nchain b\n"
      "drop if pkt.proto == tcp\ndefault allow\n")["wan.bpf.c"]
    stages = re.findall(r'SEC\("xdp"\)\nint (fwl_stage_\d+)\(', src)
    assert len(stages) >= 3
    for stage in stages:
      assert (f"static __always_inline int {stage}_body(struct xdp_md *ctx)"
              in src)
      assert f"int r = {stage}_body(ctx);" in src
    assert src.count("fwl_verdict_count(ctx, r);") == len(stages)

  def test_the_xdp_nodeport_object_does_not_count(self):
    program = _analyze(
      "endpoints pods { stats = on source_check = off }\n"
      "@tc_ingress(pods)\ndefault allow\n")
    src, _ = emitter._emit_zone_source(
      program.programs[0], pinned_shared=False,
      endpoints=program.endpoints, accel=True)
    assert "fwl_verdict" not in src

  def test_an_undeclared_zone_counts_nothing(self):
    program = _analyze("@xdp(eth0)\ndefault drop\n")
    assert not emitter.counts_verdicts(
      program.programs[0], program.endpoints, program.zones)
    assert "fwl_verdict" not in emitter.emit(program)


class TestTheLayout:
  """The C the datapath writes and the format consumers unpack."""

  def test_a_row_is_sixteen_bytes(self):
    assert verdict_abi.ROW_SIZE == 16
    assert struct.calcsize(verdict_abi.ROW_FORMAT) == 16

  def test_the_slots_are_the_names_in_order(self):
    decl = verdict_abi.c_decl("m")
    slots = dict(re.findall(r"#define FWL_VERDICT_(\w+)\s+(\d+)", decl))
    count = int(slots.pop("SLOTS"))
    assert count == len(verdict_abi.VERDICTS)
    assert [n.lower() for n, _ in sorted(
      slots.items(), key=lambda kv: int(kv[1]))] == list(
        verdict_abi.VERDICTS)

  def test_c_layout_matches_the_format(self):
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
      pytest.skip("no C compiler available")
    body = re.search(r"struct fwl_verdict_row \{(.*?)\n\};",
                     verdict_abi.c_decl("m"), re.S).group(1)
    source = (
      "#include <stddef.h>\ntypedef unsigned long long __u64;\n"
      f"struct fwl_verdict_row {{{body}\n}};\n"
      "_Static_assert(offsetof(struct fwl_verdict_row, packets) == 0, "
      '"packets");\n'
      "_Static_assert(offsetof(struct fwl_verdict_row, bytes) == 8, "
      '"bytes");\n'
      "_Static_assert(sizeof(struct fwl_verdict_row) == "
      f'{verdict_abi.ROW_SIZE}, "size");\n')
    with tempfile.TemporaryDirectory() as tmp:
      path = Path(tmp) / "abi.c"
      path.write_text(source, encoding="utf-8")
      result = subprocess.run(
        [cc, "-c", "-o", str(Path(tmp) / "abi.o"), str(path)],
        capture_output=True)
    assert result.returncode == 0, result.stderr.decode()

  def test_rows_are_summed_across_cpus_by_name(self):
    def cpus(*rows):
      return b"".join(struct.pack("<QQ", p, b) for p, b in rows)
    rows = verdict_abi.decode_rows([
      cpus((3, 300), (4, 6000)), cpus((1, 60), (0, 0)),
      cpus((0, 0), (0, 0)), cpus((0, 0), (2, 120))])
    assert rows == {
      "pass": {"packets": 7, "bytes": 6300},
      "drop": {"packets": 1, "bytes": 60},
      "redirect": {"packets": 0, "bytes": 0},
      "other": {"packets": 2, "bytes": 120}}
    assert verdict_abi.decode_rows([]) == {}

  def test_the_wrapper_names_the_entry(self):
    text = verdict_abi.wrapper("fwl_stage_2")
    assert "int fwl_stage_2(struct xdp_md *ctx)" in text
    assert "fwl_stage_2_body(ctx)" in text


class TestTheModel:
  """What the interpreter says a packet moved."""

  def test_a_verdict_is_named_by_what_was_returned(self):
    assert interpreter.verdict_name(interpreter.XdpAction.PASS) == "pass"
    assert interpreter.verdict_name(interpreter.XdpAction.DROP) == "drop"
    assert interpreter.verdict_name(
      interpreter.XdpAction.REDIRECT) == "redirect"
    assert interpreter.verdict_name(None) == "other"

  def test_only_a_counting_zone_counts(self):
    program = _analyze(_POLICY)
    wan = ast.Program(programs=[program.programs[0]], zones=program.zones)
    lan = ast.Program(programs=[program.programs[1]], zones=program.zones)
    assert interpreter.counts_verdicts(wan)
    assert not interpreter.counts_verdicts(lan)
    frame = bytes(60)
    assert fwl_runner._interp_verdicts(
      wan, interpreter.XdpAction.DROP, frame) == {
        "drop": {"packets": 1, "bytes": 60}}
    assert fwl_runner._interp_verdicts(
      lan, interpreter.XdpAction.DROP, frame) == {}

  def test_an_endpoints_zone_counts_on_both_hooks(self):
    program = _analyze(_PODS)
    for zp in program.programs:
      one = ast.Program(programs=[zp], endpoints=program.endpoints)
      assert interpreter.counts_verdicts(one)


class TestTheManifest:
  """What `fd` is told: only where a zone asks."""

  def test_the_zone_names_its_map_and_its_rate(self, tmp_path):
    src = ("zone wan = [wan0] { stats = on drop_events = 20 }\n"
           "zone lan = [lan0]\n@xdp(wan)\ndefault drop\n"
           "@xdp(lan)\nredirect to wan\n")
    programs = _manifest_programs(tmp_path, src)
    assert programs["wan"]["verdicts"] == "fwl_verdicts_wan"
    assert programs["wan"]["drop_events"] == 20
    assert "verdicts" not in programs["lan"]
    assert "drop_events" not in programs["lan"]

  def test_an_endpoints_program_names_its_map(self, tmp_path):
    manifest = _manifest(tmp_path, _PODS)
    progs = {p["hook"]: p for p in manifest["endpoints"]["programs"]}
    assert progs["tc_ingress"]["verdicts"] == "fwl_verdicts_pods_tc_ingress"
    assert progs["tc_egress"]["verdicts"] == "fwl_verdicts_pods_tc_egress"
    plain = _manifest(tmp_path, _PODS.replace("stats = on ", ""))
    assert all("verdicts" not in p for p in plain["endpoints"]["programs"])


def _manifest(tmp_path, src: str) -> dict:
  """The manifest `fwl compile --bundle` writes for `src`."""
  from click.testing import CliRunner
  path = tmp_path / "p.fw"
  path.write_text(src, encoding="utf-8")
  out = tmp_path / "bundle"
  if out.exists():
    shutil.rmtree(out)
  result = CliRunner().invoke(
    cli.main, ["compile", "--bundle", str(out), str(path)])
  assert result.exit_code == 0, result.output
  return json.loads((out / "manifest.json").read_text(encoding="utf-8"))


def _manifest_programs(tmp_path, src: str) -> dict:
  return {p["zone"]: p for p in _manifest(tmp_path, src)["programs"]}


class TestTheLoader:
  """`verdict_stats` in a `.pkt`."""

  _HEAD = ("name: x\nsource_fw: |\n  zone wan = [wan0] { stats = on }\n"
           "  zone lan = [lan0]\n"
           "  @xdp(wan)\n  default drop\ningress_zone: wan\n"
           "test_packet:\n  builder: tcp()\nexpected:\n  bpf_action: drop\n")

  def _load(self, tmp_path, text):
    path = tmp_path / "case.pkt"
    path.write_text(text, encoding="utf-8")
    return pkt.load(path)

  def test_it_loads(self, tmp_path):
    case = self._load(tmp_path, self._HEAD + (
      "  verdict_stats:\n    drop: {packets: 1, bytes: 54}\n"))
    assert case.expected["verdict_stats"] == {
      "drop": {"packets": 1, "bytes": 54}}

  @pytest.mark.parametrize("extra,match", [
    ("  verdict_stats: {dropped: {packets: 1, bytes: 1}}\n",
     "mapping of drop, other, pass, redirect"),
    ("  verdict_stats: [drop]\n", "mapping of"),
    ("  verdict_stats: {drop: 1}\n", "packets: n, bytes: n"),
    ("  verdict_stats: {drop: {packets: 1}}\n", "packets: n, bytes: n"),
  ])
  def test_refusals(self, tmp_path, extra, match):
    with pytest.raises(ValueError, match=match):
      self._load(tmp_path, self._HEAD + extra)

  def test_a_topology_case_may_carry_it(self, tmp_path):
    # The topology oracle reads the map: a redirect is only carried
    # out, and so only counted as one, in a network.
    text = self._HEAD.replace(
      "test_packet:",
      "topology:\n  ingress: wan0\n  interfaces:\n"
      '    wan0: {mac: "02:00:00:00:0a:01", addr: "192.0.2.1/24"}\n'
      '    lan0: {mac: "02:00:00:00:01:01", addr: "10.0.1.1/24"}\n'
      "test_packet:")
    case = self._load(tmp_path, text + "  verdict_stats: {}\n")
    assert case.topology is not None

  def test_not_where_the_oracle_does_not_read_the_map(self, tmp_path):
    text = ("name: x\nsource_fw: |\n  endpoints pods { stats = on }\n"
            "  @tc_ingress(pods)\n  default allow\nhook: tc_ingress\n"
            'endpoints:\n  - ifname: vfe\n    addr: "10.244.0.10"\n'
            '    mac: "02:00:00:00:01:02"\n'
            '    host_mac: "02:00:00:00:01:01"\n    ident: 1234\n'
            "test_packet:\n  builder: tcp()\nexpected:\n"
            "  bpf_action: allow\n  verdict_stats: {}\n")
    with pytest.raises(ValueError, match="not by the oracle a case with "
                                         "`endpoints`"):
      self._load(tmp_path, text)


class TestTheCorpusIsNotVacuous:
  """Plant the defect, require red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 23
    assert len(_COUNTING) >= 16

  def test_every_verdict_and_both_hooks_are_covered(self):
    rows: set[str] = set()
    hooks: set[str] = set()
    for path in _COUNTING:
      case = pkt.load(path)
      hooks.add(case.hook)
      steps = [s.expected for s in case.sequence] if case.sequence else [
        case.expected]
      for e in steps:
        rows |= set(e.get("verdict_stats", {}))
    assert {"pass", "drop", "redirect"} <= rows
    assert {ast.HOOK_XDP, ast.HOOK_TC_INGRESS, ast.HOOK_TC_EGRESS} <= hooks

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  @pytest.mark.parametrize("path", _COUNTING, ids=lambda p: p.stem)
  def test_an_interpreter_that_counts_nothing_goes_red(self, monkeypatch,
                                                       path):
    monkeypatch.setattr(interpreter, "counts_verdicts", lambda p: False)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _COUNTING, ids=lambda p: p.stem)
  def test_a_model_naming_another_verdict_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "verdict_name", lambda a: "other")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _COUNTING, ids=lambda p: p.stem)
  def test_an_object_that_counts_nothing_goes_red(self, monkeypatch, path):
    # The map and the helper are there; no program calls it.
    monkeypatch.setattr(emitter, "_count_verdicts", lambda programs: programs)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("cut,paste", [
    # Every verdict counted in the next row.
    ("  struct fwl_verdict_row *v",
     "  k = (k + 1) % FWL_VERDICT_SLOTS;\n  struct fwl_verdict_row *v"),
    # A packet counted twice.
    ("v->packets += 1;", "v->packets += 2;"),
    # The bytes one short.
    ("v->bytes += {length};", "v->bytes += {length} - 1;"),
    # Bytes never counted.
    ("    v->bytes += {length};\n", ""),
  ])
  @pytest.mark.parametrize("path", _COUNTING, ids=lambda p: p.stem)
  def test_a_broken_helper_goes_red(self, monkeypatch, cut, paste, path):
    assert verdict_abi.HELPER_TEMPLATE.count(cut) == 1, cut
    monkeypatch.setattr(verdict_abi, "HELPER_TEMPLATE",
                        verdict_abi.HELPER_TEMPLATE.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("word,stem", [
    # Pass and drop swapped.
    ("XDP_PASS", "pass_an_allowed_packet_is_counted_as_pass"),
    ("XDP_DROP", "pass_a_rule_drop_is_counted_as_drop"),
    # A redirect not known as one: counted as `other`.
    ("{redirect}", "pass_a_redirect_is_counted_as_redirect"),
  ])
  def test_a_verdict_read_as_another_goes_red(self, monkeypatch, word, stem):
    swap = {"XDP_PASS": "XDP_DROP", "XDP_DROP": "XDP_PASS",
            "{redirect}": "99"}
    cut = f"r == {word})"
    assert verdict_abi.HELPER_TEMPLATE.count(cut) == 1
    marked = verdict_abi.HELPER_TEMPLATE.replace(cut, "r == @@)")
    for old, new in swap.items():
      if old != word and old != "{redirect}":
        marked = marked.replace(f"r == {old})", f"r == {word})")
    marked = marked.replace("r == @@)", f"r == {swap[word]})")
    monkeypatch.setattr(verdict_abi, "HELPER_TEMPLATE", marked)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_pipeline_counting_at_every_stage_goes_red(self, monkeypatch):
    # A stage that hands on must not count: a tail call that is taken
    # never returns to the wrapper. Counting before the body does.
    monkeypatch.setattr(
      verdict_abi, "WRAPPER_TEMPLATE",
      verdict_abi.WRAPPER_TEMPLATE.replace(
        "  int r = {entry}_body(ctx);",
        "  fwl_verdict_count(ctx, XDP_DROP);\n"
        "  int r = {entry}_body(ctx);\n"
        "  if (r == XDP_DROP) return r;"))
    path = _DIR / "pass_a_split_block_counts_once.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses
