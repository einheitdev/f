"""A failing sequence step is named as a person counts it, in the
words the case was written in.

`kubectl f policy test` shows these messages beside the steps' own
names ("the fifth is dropped"), so a step is numbered from 1, and an
action is `allow`, `drop` or `redirect` -- what `expected.bpf_action`
says -- on an XDP hook and a tc hook alike, not XDP_PASS / XDP_DROP.
"""
import dataclasses
from pathlib import Path

import pytest

from fwl import pkt
from fwl import runner as fwl_runner

_CORPUS = Path(__file__).resolve().parent.parent / "corpus"
_CASE = sorted((_CORPUS / "27_tables").glob("seq_runtime_*.pkt"))[0]


def _flipped(case: pkt.PktCase, index: int) -> pkt.PktCase:
  """The case with step `index` (0-based) expecting the other action."""
  steps = list(case.sequence)
  step = steps[index]
  was = step.expected.get("bpf_action", "allow")
  want = "allow" if was == "drop" else "drop"
  steps[index] = dataclasses.replace(
    step, expected={**step.expected, "bpf_action": want})
  return dataclasses.replace(case, sequence=tuple(steps))


def _interp(case: pkt.PktCase):
  result = fwl_runner.run_case(case, bpf=False)
  return next(o for o in result.oracles if o.name == "interpreter")


def test_the_case_passes_as_written():
  assert _interp(pkt.load(_CASE)).status == "pass"


@pytest.mark.parametrize("index", [0, -1])
def test_a_failing_step_is_numbered_from_one(index):
  case = pkt.load(_CASE)
  index = index % len(case.sequence)
  step = case.sequence[index]
  got = _interp(_flipped(case, index))
  assert got.status == "fail"
  assert got.detail.startswith(f"step {index + 1} ({step.name}): expected ")
  assert "XDP_" not in got.detail
  was = step.expected.get("bpf_action", "allow")
  word = "allow" if was in ("allow", "pass", "none") else was
  assert got.detail.endswith(f"got {word}")


def test_the_actions_are_the_cases_words():
  assert fwl_runner._word(fwl_runner.interpreter.XdpAction.PASS) == "allow"
  assert fwl_runner._word(fwl_runner.interpreter.XdpAction.DROP) == "drop"
  assert (fwl_runner._word(fwl_runner.interpreter.XdpAction.REDIRECT)
          == "redirect")
