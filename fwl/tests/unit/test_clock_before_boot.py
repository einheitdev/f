"""The BPF oracle on a host younger than a case's ages.

The program's clock (`bpf_ktime_get_ns`, CLOCK_MONOTONIC) starts at
boot and cannot be moved, so the oracle ages an entry by moving its
timestamp back, which cannot go below 0. On a host up for less than a
day, `45_tuple_reuse`'s cases about a day's lifetime read their entries
younger than they say and failed. The BPF oracle now skips such a case
and says why (`bpf_runner.ClockBeforeBoot`); the specification and the
interpreter still decide it. The clock is faked here, so none of this
needs root or a young host.
"""
import pathlib
import time

import pytest

from fwl import bpf_runner, pkt, runner

_CORPUS = pathlib.Path(__file__).resolve().parent.parent / "corpus"
_EXPIRED = _CORPUS / "45_tuple_reuse" / (
  "pass_a_syn_on_an_expired_flow_is_chosen_afresh.pkt")
_A_DAY = _CORPUS / "45_tuple_reuse" / "seq_an_open_flow_lives_a_day.pkt"
_S = 10 ** 9


def _stamp(seen: int) -> bytes:
  return seen.to_bytes(8, "little") + b"rest"


def test_an_entry_is_aged_by_its_timestamp_alone():
  assert bpf_runner.aged_value(_stamp(100 * _S), 30 * _S) == _stamp(70 * _S)
  # To boot itself, and an unset timestamp, are written as they are.
  assert bpf_runner.aged_value(_stamp(30 * _S), 30 * _S) == _stamp(0)
  assert bpf_runner.aged_value(_stamp(0), 30 * _S) == _stamp(0)


def test_an_entry_aged_past_boot_is_refused_and_says_why():
  with pytest.raises(bpf_runner.ClockBeforeBoot) as exc:
    bpf_runner.aged_value(_stamp(3_000 * _S), 90_000 * _S,
                          now_ns=3_600 * _S)
  # The entry was 600 s old and was asked to be 90,000 s older.
  assert "ages an entry 90,600 s" in str(exc.value)
  assert "up 3,600 s" in str(exc.value)
  # The oracles take it as they take a missing privilege: a skip.
  assert isinstance(exc.value, bpf_runner.BpfUnavailable)


def test_a_seed_older_than_the_host_is_named():
  case = pkt.load(_EXPIRED)
  why = runner._seed_before_boot(case, now_ns=12 * 3_600 * _S)
  assert why is not None and "ages an entry 90,000 s" in why
  assert "up 43,200 s" in why
  assert runner._seed_before_boot(case, now_ns=2 * 86_400 * _S) is None
  # A case that seeds no age asks nothing of the clock.
  assert runner._seed_before_boot(pkt.load(_A_DAY), now_ns=_S) is None


def test_on_a_young_host_the_bpf_oracle_skips_and_the_rest_decide(
    monkeypatch):
  real = time.monotonic_ns
  monkeypatch.setattr(time, "monotonic_ns", lambda: 3_600 * _S)
  result = runner.run_case(pkt.load(_EXPIRED))
  monkeypatch.setattr(time, "monotonic_ns", real)
  by = {o.name: o for o in result.oracles}
  assert by["bpf"].status == "skip"
  assert "before boot" in by["bpf"].detail
  assert by["spec"].status == "pass"
  assert by["interpreter"].status == "pass"
