"""`rate_limit(..., precision=exact|per_cpu)` (FWL_V04_SPEC.md § 6.7).

`exact`, the default, keeps one count per bucket key for every CPU;
`per_cpu` one per CPU, so its budget is N per CPU that handles the
traffic. These tests hold the parser, the slot identity, the two
emitted forms, the interpreter's model of both (a CPU per sequence
step), the `.pkt` loader and the BPF oracle's step CPUs to that; then
run the `49_rate_limit_precision` corpus and plant the defects it
exists to catch, each of which must turn a case red in the oracle it
was planted in. Last, the race no sequence can stage: one program on
several CPUs at once, where an exact budget must be spent exactly.
"""
import os
import struct
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, parser
from fwl import pkt, rulemeta
from fwl import runner as fwl_runner
from fwl.errors import FwlException
from fwl.interpreter import XdpAction

_DIR = (Path(__file__).resolve().parent.parent / "corpus"
        / "49_rate_limit_precision")
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_FEW_CPUS = pytest.mark.skipif(
  len(os.sched_getaffinity(0)) < pkt.MAX_STEP_CPUS,
  reason=f"needs {pkt.MAX_STEP_CPUS} CPUs")


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _mod(src: str) -> ast.RateLimit:
  return _analyze(src).programs[0].rules[0].modifier


def _rule(option: str = "", n: int = 5) -> str:
  return (f"@xdp(e0)\ndrop limited by rate_limit({n}, per=src_ip"
          f"{option})\ndefault allow\n")


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _pkt(builder: str) -> dict:
  return pkt.build_packet(pkt.parse_builder(builder)).fields


P = 'udp(src_ip="10.0.0.1", dst_port=9)'


# --------------------------------------------------------------------
class TestTheLanguage:
  def test_exact_is_the_default_and_not_explicit(self):
    mod = _mod(_rule())
    assert mod.precision is ast.RlPrecision.EXACT
    assert mod.precision_explicit is False

  @pytest.mark.parametrize("value, want", [
    ("exact", ast.RlPrecision.EXACT),
    ("per_cpu", ast.RlPrecision.PER_CPU),
  ])
  def test_both_values(self, value, want):
    mod = _mod(_rule(f", precision={value}"))
    assert mod.precision is want
    assert mod.precision_explicit is True

  @pytest.mark.parametrize("options", [
    ", scope=global, precision=per_cpu",
    ", precision=per_cpu, scope=global",
  ])
  def test_either_order_with_scope(self, options):
    mod = _mod(_rule(options))
    assert mod.scope is ast.RlScope.GLOBAL
    assert mod.precision is ast.RlPrecision.PER_CPU

  @pytest.mark.parametrize("options, message", [
    (", precision=fast", "precision= must be exact or per_cpu, not 'fast'"),
    (", speed=exact", "takes per=, scope= and precision=, not 'speed='"),
    (", precision=exact, precision=per_cpu", "precision= given twice"),
    (", scope=zone, scope=global", "scope= given twice"),
  ])
  def test_refusals_name_what_is_accepted(self, options, message):
    with pytest.raises(FwlException, match=message):
      parser.parse(_rule(options))

  def test_none_of_the_words_is_reserved(self):
    p = _analyze("@xdp(e0)\ncount precision\ncount exact\n"
                 "count per_cpu\nallow\n")
    assert [r.counter_name for r in p.programs[0].rules][:3] == [
      "precision", "exact", "per_cpu"]

  @pytest.mark.parametrize("option, want", [
    ("", ast.RlPrecision.EXACT),
    (", precision=per_cpu", ast.RlPrecision.PER_CPU),
  ])
  def test_the_tier2_call_takes_it_too(self, option, want):
    p = _analyze(
      "@xdp(e0)\ndef f(pkt):\n  if pkt.src_ip in 0.0.0.0/0:\n"
      f"    if rate_limit(3, per=src_ip{option}):\n      drop\n  allow\n")
    (call,) = analyzer.rate_limit_calls_tier2(p.programs[0])
    assert call.precision is want

  def test_the_tier2_call_takes_no_scope(self):
    with pytest.raises(FwlException):
      parser.parse(
        "@xdp(e0)\ndef f(pkt):\n  if pkt.src_ip in 0.0.0.0/0:\n"
        "    if rate_limit(3, per=src_ip, scope=global):\n      drop\n"
        "  allow\n")


class TestSlots:
  _TWO = ("zone a = [e0]\nzone b = [e1]\n"
          "@xdp(a)\ndrop limited by rate_limit(5, per=src_ip, "
          "scope=global{a})\ndefault allow\n"
          "@xdp(b)\ndrop limited by rate_limit(5, per=src_ip, "
          "scope=global{b})\ndefault allow\n")

  def _slots(self, a, b):
    p = _analyze(self._TWO.format(a=a, b=b))
    return [zp.rules[0].modifier.global_slot for zp in p.programs]

  def test_written_out_exact_is_the_same_rule_as_the_default(self):
    assert self._slots("", ", precision=exact") == [0, 0]

  def test_different_precisions_are_different_rules(self):
    # They could not share one map: its type differs.
    assert self._slots("", ", precision=per_cpu") == [0, 1]


class TestTheEmitter:
  def test_exact_is_a_shared_hash_counted_under_its_lock(self):
    src = emitter.emit(_analyze(_rule()))
    assert "BPF_MAP_TYPE_HASH);" in src
    assert "__type(value, struct fwl_rl_shared);" in src
    assert "bpf_spin_lock(&st->lock);" in src
    assert "BPF_NOEXIST" in src

  def test_per_cpu_is_a_per_cpu_hash_counted_in_place(self):
    src = emitter.emit(_analyze(_rule(", precision=per_cpu")))
    assert "BPF_MAP_TYPE_PERCPU_HASH" in src
    assert "__type(value, struct fwl_rl_state);" in src
    assert "bpf_spin_lock(" not in src
    # The copy the lookup returned is this CPU's: written in place, and
    # bpf_map_update_elem (which takes the bucket's lock) only for a
    # key the map does not hold.
    assert "st->count = cur + 1;" in src

  def test_one_policy_may_hold_both(self):
    src = emitter.emit(_analyze(
      "@xdp(e0)\ndrop if pkt.proto == tcp "
      "limited by rate_limit(5, per=src_ip)\n"
      "log limited by rate_limit(1, per=dst_ip, precision=per_cpu)\n"
      "default allow\n"))
    assert src.count("bpf_spin_lock(&st->lock);") == 1
    assert "BPF_MAP_TYPE_PERCPU_HASH" in src
    bpf_runner.check_compiles(src)

  @pytest.mark.parametrize("option", ["", ", precision=per_cpu"])
  def test_every_form_compiles(self, option):
    for src in (
      _rule(option),
      "@xdp(e0)\ncount c limited by rate_limit(2, per=src_ip"
      f"{option})\ndefault allow\n",
      "@xdp(e0)\ndef f(pkt):\n  if pkt.src_ip in 0.0.0.0/0:\n"
      f"    if rate_limit(3, per=src_ip{option}):\n      drop\n  allow\n",
      "endpoints pods\n@tc_egress(pods)\ndrop if pkt.proto == tcp "
      f"limited by rate_limit(3, per=src_ip{option})\nallow\n",
    ):
      prog = _analyze(src)
      for name, c in emitter.emit_bundle(prog).items():
        if name.endswith(".bpf.c"):
          bpf_runner.check_compiles(c)

  def test_precision_does_not_change_the_comparison(self):
    for option in ("", ", precision=per_cpu"):
      assert "if (cur >= 7) {" in emitter.emit(_analyze(_rule(option, 7)))


class TestTheRenderers:
  def test_per_cpu_is_shown_and_exact_is_not(self):
    assert rulemeta.render_modifier(_mod(_rule())) == (
      "rate_limit(5, per=src_ip)")
    assert rulemeta.render_modifier(_mod(_rule(", precision=exact"))) == (
      "rate_limit(5, per=src_ip)")
    assert rulemeta.render_modifier(
      _mod(_rule(", scope=global, precision=per_cpu"))) == (
        "rate_limit(5, per=src_ip, scope=global, precision=per_cpu)")


# --------------------------------------------------------------------
class TestTheModel:
  def _run(self, option, cpus, n=2, state=None):
    prog = ast.Program(programs=[_analyze(_rule(option, n)).programs[0]])
    state = {} if state is None else state
    return [interpreter.evaluate_full(prog, _pkt(P), state, cpu=c).action
            for c in cpus]

  def test_exact_is_one_count_whatever_the_cpu(self):
    assert self._run("", [0, 1, 2, 3]) == [
      XdpAction.PASS, XdpAction.PASS, XdpAction.DROP, XdpAction.DROP]

  def test_per_cpu_is_a_count_per_cpu(self):
    assert self._run(", precision=per_cpu", [0, 1, 0, 1, 0, 2]) == [
      XdpAction.PASS, XdpAction.PASS, XdpAction.PASS, XdpAction.PASS,
      XdpAction.DROP, XdpAction.PASS]

  def test_per_cpu_on_one_cpu_is_exact(self):
    assert self._run(", precision=per_cpu", [3, 3, 3]) == self._run(
      "", [0, 1, 2])

  def test_a_per_cpu_seed_is_every_cpus(self):
    assert self._run(", precision=per_cpu", [1, 2], state={
      0: {"10.0.0.1": 2}}) == [XdpAction.DROP, XdpAction.DROP]

  def test_an_exact_seed_is_the_one_count(self):
    assert self._run("", [1, 2], n=3, state={0: {"10.0.0.1": 2}}) == [
      XdpAction.PASS, XdpAction.DROP]

  def test_a_full_per_cpu_map_counts_its_overflow(self):
    full = {k: 0 for k in range(interpreter.RATE_LIMIT_MAP_MAX_ENTRIES)}
    counters = {}
    state = {0: full}
    mod = _mod(_rule(", precision=per_cpu"))
    assert interpreter._rate_limit_allows(
      mod, 0, _pkt(P), state, counters) is False
    assert counters == {interpreter.RATE_LIMIT_OVERFLOW_COUNTER: 1}

  def test_the_cpu_does_not_outlive_its_evaluation(self):
    prog = ast.Program(programs=[_analyze(_rule()).programs[0]])
    interpreter.evaluate_full(prog, _pkt(P), {}, cpu=3)
    assert interpreter._CPU.get() == 0


class TestTheLoader:
  def _load(self, tmp_path, cpu):
    path = tmp_path / "c.pkt"
    path.write_text(
      'name: "x"\nsource_fw: |\n  @xdp(eth0)\n  default allow\n'
      "sequence:\n  - builder: tcp(dst_port=22, syn=true)\n"
      f"    cpu: {cpu}\n    expected: {{ bpf_action: allow }}\n")
    return pkt.load(path)

  def test_a_step_names_its_cpu(self, tmp_path):
    assert self._load(tmp_path, 3).sequence[0].cpu == 3

  @pytest.mark.parametrize("cpu", ["-1", "4", "true", "1.5", "one"])
  def test_refusals(self, tmp_path, cpu):
    with pytest.raises(ValueError, match="must be a CPU from 0 to 3"):
      self._load(tmp_path, cpu)


class TestTheBpfOracleSide:
  def test_step_cpus_are_counted_within_the_affinity(self, monkeypatch):
    monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {4, 9, 2})
    assert bpf_runner._step_cpus([0, 1, 2, 0]) == [2, 4, 9, 2]

  def test_no_step_cpus_means_none(self):
    assert bpf_runner._step_cpus(None) is None
    assert bpf_runner._step_cpus([0, 0]) is None

  def test_too_few_cpus_is_unavailable_not_a_failure(self, monkeypatch):
    monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {0, 1})
    with pytest.raises(bpf_runner.BpfUnavailable, match="3 CPUs"):
      bpf_runner._step_cpus([0, 2])

  def test_an_exact_seed_is_one_value(self):
    prog = _analyze(_rule())
    init = fwl_runner._build_map_init(prog.programs[0], {0: {"1.2.3.4": 7}})
    (value,) = init["fwl_rl_map_0"].values()
    assert len(value) == 16
    lock, count, ts = struct.unpack("<IIQ", value)
    assert (lock, count) == (0, 7) and ts > 0

  def test_a_per_cpu_seed_is_one_value_per_cpu(self):
    prog = _analyze(_rule(", precision=per_cpu"))
    init = fwl_runner._build_map_init(prog.programs[0], {0: {"1.2.3.4": 7}})
    (value,) = init["fwl_rl_map_0"].values()
    assert len(value) == 16 * bpf_runner.num_possible_cpus()


# --------------------------------------------------------------------
def _case(stem: str) -> pkt.PktCase:
  return pkt.load(_DIR / f"{stem}.pkt")


class TestTheCorpusIsNotVacuous:
  """Each defect, planted, turns a case red in the oracle it is in."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 12

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass"
    assert statuses.get("bpf", "skip") in ("pass", "skip")

  # The specification: expectations that read per_cpu as exact are
  # refused by both oracles, so the expectations are what decide.
  def test_a_spec_reading_per_cpu_as_exact_goes_red(self):
    case = _case("per_cpu_budget_splits_across_cpus")
    wrong = ["allow", "allow", "drop", "drop", "drop", "drop", "drop"]
    steps = [s.__class__(**{**s.__dict__, "expected": {"bpf_action": w}})
             for s, w in zip(case.sequence, wrong)]
    statuses = _statuses(fwl_runner.run_case(
      case.__class__(**{**case.__dict__, "sequence": steps})))
    assert statuses["interpreter"] == "fail"
    assert statuses.get("bpf") in ("fail", "skip")

  def test_a_loader_that_drops_the_cpu_goes_red(self, monkeypatch):
    monkeypatch.setattr(pkt, "_parse_step_cpu", lambda raw, where: 0)
    statuses = _statuses(fwl_runner.run_case(
      _case("per_cpu_budget_splits_across_cpus")))
    assert statuses["interpreter"] == "fail"

  # The interpreter.
  def test_a_model_counting_per_cpu_as_exact_goes_red(self, monkeypatch):
    real = interpreter._per_cpu_bucket_hit
    monkeypatch.setattr(
      interpreter, "_per_cpu_bucket_hit",
      lambda *a: real(*a[:-1], 0))
    statuses = _statuses(fwl_runner.run_case(
      _case("per_cpu_budget_splits_across_cpus")))
    assert statuses["interpreter"] == "fail"

  def test_a_model_counting_exact_per_cpu_goes_red(self, monkeypatch):
    real = interpreter._rate_limit_bucket_hit

    def per_cpu(**kw):
      return real(**{**kw, "precision": ast.RlPrecision.PER_CPU})

    monkeypatch.setattr(interpreter, "_rate_limit_bucket_hit", per_cpu)
    statuses = _statuses(fwl_runner.run_case(
      _case("exact_default_budget_spans_cpus")))
    assert statuses["interpreter"] == "fail"

  # The program, and the BPF oracle that runs it.
  @_SKIP_NO_BPF
  @_SKIP_FEW_CPUS
  def test_an_exact_bucket_kept_per_cpu_goes_red(self, monkeypatch):
    monkeypatch.setattr(emitter, "_rl_exact_count",
                        emitter._rl_per_cpu_count)
    monkeypatch.setattr(
      emitter, "_rl_value_type",
      lambda p: ("BPF_MAP_TYPE_PERCPU_HASH", "struct fwl_rl_state"))
    for stem in ("exact_default_budget_spans_cpus",
                 "tier2_exact_spans_cpus", "exact_side_effect_spans_cpus"):
      statuses = _statuses(fwl_runner.run_case(_case(stem)))
      assert statuses["bpf"] == "fail", stem

  @_SKIP_NO_BPF
  @_SKIP_FEW_CPUS
  def test_a_per_cpu_bucket_kept_exact_goes_red(self, monkeypatch):
    monkeypatch.setattr(emitter, "_rl_per_cpu_count",
                        emitter._rl_exact_count)
    monkeypatch.setattr(
      emitter, "_rl_value_type",
      lambda p: ("BPF_MAP_TYPE_HASH", "struct fwl_rl_shared"))
    statuses = _statuses(fwl_runner.run_case(
      _case("per_cpu_budget_splits_across_cpus")))
    assert statuses["bpf"] == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("template, stem", [
    # Its steps run on several CPUs: with fewer the BPF oracle skips the
    # case, so the mutant could not go red.
    pytest.param("RL_EXACT_TEMPLATE", "exact_default_budget_spans_cpus",
                 marks=_SKIP_FEW_CPUS),
    ("RL_PER_CPU_TEMPLATE", "per_cpu_one_cpu_climbs"),
  ])
  def test_a_bucket_that_never_climbs_goes_red(self, monkeypatch,
                                               template, stem):
    text = getattr(emitter, template)
    assert text.count("st->count = cur + 1;") == 1
    monkeypatch.setattr(emitter, template,
                        text.replace("st->count = cur + 1;",
                                     "st->count = cur;"))
    statuses = _statuses(fwl_runner.run_case(_case(stem)))
    assert statuses["bpf"] == "fail"

  @_SKIP_NO_BPF
  @_SKIP_FEW_CPUS
  def test_an_oracle_that_stays_on_one_cpu_goes_red(self, monkeypatch):
    # Proves the steps really ran on different CPUs: kept on one, the
    # per-CPU budget is spent as an exact one would be.
    monkeypatch.setattr(bpf_runner, "run_on_cpu", lambda cpu: None)
    statuses = _statuses(fwl_runner.run_case(
      _case("per_cpu_budget_splits_across_cpus")))
    assert statuses["bpf"] == "fail"


# --------------------------------------------------------------------
_RACE_CPUS = min(8, len(os.sched_getaffinity(0)))
_RACE_LIMIT = 200000
_RACE_REPEAT = 200000


def _race(option: str, c_patch=None) -> int:
  """Packets admitted when _RACE_CPUS CPUs run one program at once."""
  src = (f"@xdp(eth0)\ndrop if pkt.proto == udp "
         f"limited by rate_limit({_RACE_LIMIT}, per=src_ip{option})\n"
         "count admitted\ndefault allow\n")
  c = emitter.emit(_analyze(src))
  if c_patch:
    c = c_patch(c)
  frame = pkt.build_packet(pkt.parse_builder(P)).raw
  slots = fwl_runner._parse_counter_table(c)
  result = bpf_runner.run_parallel(c, frame, _RACE_CPUS, _RACE_REPEAT, {},
                                   len(slots))
  return sum(result.counter_totals.values())


@_SKIP_NO_BPF
@pytest.mark.skipif(_RACE_CPUS < 4, reason="needs 4 CPUs")
class TestCpusRacingOnOneBucket:
  """BPF_PROG_TEST_RUN on several CPUs at once (`run_parallel`)."""

  def test_an_exact_budget_is_spent_exactly(self):
    assert _race("") == _RACE_LIMIT

  def test_a_per_cpu_budget_is_spent_on_each_cpu(self):
    assert _race(", precision=per_cpu") == _RACE_LIMIT * _RACE_CPUS

  def test_without_the_lock_the_race_over_admits(self):
    # The planted defect: the same shared map, read and written with no
    # lock. Concurrent CPUs lose each other's updates and admit more.
    def unlocked(c):
      return (c.replace("bpf_spin_lock(&st->lock);", "")
              .replace("bpf_spin_unlock(&st->lock);", ""))
    assert _race("", unlocked) > _RACE_LIMIT
