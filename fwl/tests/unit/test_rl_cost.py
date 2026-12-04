"""Unit tests for fwl.tools.rl_cost, the `precision=` cost measurement.

The measurement itself needs CAP_BPF; everything around it -- the
policies it loads, the frames, the arithmetic and the table -- is
tested here, with the runner replaced.
"""
import pytest

from fwl import analyzer, ast, parser
from fwl.bpf_runner import ParallelResult
from fwl.tools import rl_cost


class TestPolicies:
  @pytest.mark.parametrize("kind, want", [
    ("floor", None),
    ("per_cpu", ast.RlPrecision.PER_CPU),
    ("exact", ast.RlPrecision.EXACT),
  ])
  def test_each_kind_differs_only_in_its_limiter(self, kind, want):
    prog = analyzer.analyze(parser.parse(rl_cost.policy_source(kind)))
    mods = [r.modifier for r in prog.programs[0].rules if r.modifier]
    assert [m.precision for m in mods] == ([want] if want else [])
    assert prog.programs[0].rules[-1].counter_name == "seen"

  def test_an_unknown_kind_is_refused(self):
    with pytest.raises(ValueError):
      rl_cost.policy_source("fast")


class TestPackets:
  def test_one_key_is_one_source(self):
    frames = rl_cost.packets("one_key", 4)
    assert len(frames) == 4 and len(set(frames)) == 1

  def test_own_key_is_a_source_per_cpu(self):
    # Bytes 26..29 of an Ethernet + IPv4 frame: the source address.
    frames = rl_cost.packets("own_key", 4)
    assert len({f[26:30] for f in frames}) == 4

  def test_an_unknown_shape_is_refused(self):
    with pytest.raises(ValueError):
      rl_cost.packets("two_keys", 2)


class TestArithmetic:
  def test_cpu_counts_fit_the_machine(self):
    assert rl_cost.cpu_counts(6, [16, 1, 4, 8, 2, 4]) == [1, 2, 4]

  def test_summary_is_the_median_round_of_cpu_means(self):
    samples = [{0: 10, 1: 30}, {0: 100, 1: 100}, {0: 40, 1: 40}]
    assert rl_cost.summarise(samples) == 40

  def test_mpps(self):
    assert rl_cost.mpps(40) == 25
    assert rl_cost.mpps(0) == 0

  def test_table_prices_each_limiter_against_its_floor(self):
    rows = [
      {"shape": "one_key", "cpus": 4, "kind": "floor", "ns": 10.0},
      {"shape": "one_key", "cpus": 4, "kind": "exact", "ns": 50.0},
    ]
    table = rl_cost.format_table(rows).splitlines()
    assert table[2] == "| one_key | 4 | floor | 10 | 100.00 | 400.0 |  |"
    assert table[3] == (
      "| one_key | 4 | exact | 50 | 20.00 | 80.0 | +40 ns |")


class TestMeasure:
  def test_every_configuration_is_run_each_round(self):
    calls = []

    def fake(c_source, frames, n, repeat):
      locked = "bpf_spin_lock(&st->lock)" in c_source
      calls.append((n, len(frames), repeat, locked))
      return ParallelResult(counter_totals={},
                            ns_per_run={i: 20 for i in range(n)})

    rows = rl_cost.measure(rl_cost.KINDS, ["own_key"], [1, 2], 7, 3,
                           run=fake)
    assert len(rows) == 6 and len(calls) == 18
    assert all(r["ns"] == 20 for r in rows)
    assert {(n, f, rep) for n, f, rep, _ in calls} == {(1, 1, 7), (2, 2, 7)}
    # Only the exact kind takes the lock.
    assert sum(lock for *_, lock in calls) == 6
