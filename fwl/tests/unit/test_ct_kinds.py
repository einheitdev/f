"""What fd's GC chooses a conntrack entry's idle timeout by: `opening`
(0x80) and `unreplied` (0x40) in the entry's `state` byte.

A TCP entry a SYN made is `opening` until the side that sent the SYN
sends a segment without one; a UDP entry a rule admitted is
`unreplied` until something comes back (FWL_V04_SPEC.md § Conntrack,
"The state byte"). fd gives an established TCP flow a day and an
opening one a minute, so a mark that is never cleared ends a session
after a minute, and one that is never set lets every SYN of a scan
hold a slot for a day. Both defects are planted here, in each oracle
separately, and the `56_ct_kinds` corpus is required to go red.
"""
from pathlib import Path

import pytest

from fwl import bpf_runner, emitter, interpreter, pkt
from fwl import runner as fwl_runner

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "56_ct_kinds"
_CASES = sorted(_DIR.glob("*.pkt"))
# The cases a rule's admission opens the flows of, and the NAT's.
_PROBE_CASES = [p for p in _CASES if "nat_anchor" not in p.stem]
_OPENING_CASES = [p for p in _PROBE_CASES if "udp" not in p.stem]
_UNREPLIED_CASES = [_DIR / "seq_udp_is_unreplied_until_it_is_answered.pkt",
                    _DIR / "seq_v6_opening_and_unreplied.pkt"]
_ANCHOR_CASE = _DIR / "seq_a_nat_anchor_opens_and_closes.pkt"

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

def _statuses(path) -> dict[str, str]:
  result = fwl_runner.run_case(pkt.load(path))
  return {o.name: o.status for o in result.oracles}

def _plant_c(monkeypatch, old: str, new: str) -> None:
  """Every object the runner emits, with `old` replaced by `new`."""
  real = emitter.emit

  def emit(*args, **kwargs):
    text = real(*args, **kwargs)
    assert old in text, f"nothing to plant in: {old!r}"
    return text.replace(old, new)
  monkeypatch.setattr(emitter, "emit", emit)

class TestTheCorpus:
  """Every case on every oracle."""

  def test_there_are_cases(self):
    assert len(_CASES) >= 5
    assert _ANCHOR_CASE in _CASES

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_the_case_passes(self, path):
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] in ("pass", "skip"), statuses

class TestAnInterpreterWithTheDefect:
  """The interpreter planted with each defect goes red."""

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_one_that_never_marks_opening(self, monkeypatch, path):
    if path.stem.startswith("seq_udp"):
      pytest.skip("no TCP flow in it")
    monkeypatch.setattr(interpreter, "CT_OPENING", 0)
    assert _statuses(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _UNREPLIED_CASES, ids=lambda p: p.stem)
  def test_one_that_never_marks_unreplied(self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "CT_UNREPLIED", 0)
    assert _statuses(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_one_with_the_two_marks_swapped(self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "CT_OPENING", 0x40)
    monkeypatch.setattr(interpreter, "CT_UNREPLIED", 0x80)
    assert _statuses(path)["interpreter"] == "fail"

  def test_one_whose_probe_never_ends_them(self, monkeypatch):
    # A probe that marks nothing: no end to `opening`, none to
    # `unreplied`. The case of a SYN nobody follows up cannot tell.
    real = interpreter.ConntrackTable.state_for
    monkeypatch.setattr(
      interpreter.ConntrackTable, "state_for",
      lambda self, packet, v6=False, hook=None, mark=False:
        real(self, packet, v6, hook))
    red = {p.stem for p in _PROBE_CASES
           if _statuses(p)["interpreter"] == "fail"}
    assert red == {p.stem for p in _PROBE_CASES} - {
      "seq_a_syn_nobody_follows_up_stays_opening"}

  def test_one_whose_reply_ends_opening(self, monkeypatch):
    # The defect a SYN flood needs: the other side's SYN-ACK taken
    # for the end of the handshake.
    real = interpreter.ConntrackTable.state_for

    def state_for(self, packet, v6=False, hook=None, mark=False):
      got = real(self, packet, v6, hook, mark)
      for key in self._fwd:
        if key[0] == "tcp" and key[3] == packet.get("dst_port"):
          self._fwd[key] &= ~interpreter.CT_OPENING
      return got
    monkeypatch.setattr(interpreter.ConntrackTable, "state_for",
                        state_for)
    assert _statuses(
      _DIR / "seq_a_syn_nobody_follows_up_stays_opening.pkt"
    )["interpreter"] == "fail"

  def test_an_anchor_made_like_an_admission(self, monkeypatch):
    # The NAT's anchor is never `unreplied`.
    monkeypatch.setattr(
      interpreter.ConntrackTable, "anchor",
      lambda self, packet, **kw: self.create(packet))
    assert _statuses(_ANCHOR_CASE)["interpreter"] == "fail"

  def test_an_anchor_that_is_only_made(self, monkeypatch):
    # What it was before: made `tracked` and never marked again.
    def anchor(self, packet, **kw):
      self.create(packet, marks=False)
    monkeypatch.setattr(interpreter.ConntrackTable, "anchor", anchor)
    assert _statuses(_ANCHOR_CASE)["interpreter"] == "fail"

@_SKIP_NO_BPF
class TestADatapathWithTheDefect:
  """The emitted program planted with each defect goes red."""

  @pytest.mark.parametrize("path", _OPENING_CASES, ids=lambda p: p.stem)
  def test_one_that_never_marks_opening(self, monkeypatch, path):
    _plant_c(monkeypatch, "ct_k_proto == IPPROTO_TCP ? 0x80",
             "ct_k_proto == IPPROTO_TCP ? 0x00")
    assert _statuses(path)["bpf"] == "fail"

  @pytest.mark.parametrize("path", _UNREPLIED_CASES, ids=lambda p: p.stem)
  def test_one_that_never_marks_unreplied(self, monkeypatch, path):
    _plant_c(monkeypatch, "ct_k_proto == IPPROTO_UDP ? 0x40",
             "ct_k_proto == IPPROTO_UDP ? 0x00")
    assert _statuses(path)["bpf"] == "fail"

  def test_one_whose_opener_never_ends_opening(self, monkeypatch):
    _plant_c(monkeypatch, "fwl_ct_unmark(_ct_v, 0x80);", ";")
    assert _statuses(
      _DIR / "seq_the_openers_next_segment_ends_opening.pkt"
    )["bpf"] == "fail"

  def test_one_whose_reply_ends_opening(self, monkeypatch):
    _plant_c(monkeypatch,
             "else if (proto == IPPROTO_TCP && !tcp_syn)\n"
             "            fwl_ct_unmark(_ct_v, 0x80);",
             "fwl_ct_unmark(_ct_v, 0x80);")
    assert _statuses(
      _DIR / "seq_a_syn_nobody_follows_up_stays_opening.pkt"
    )["bpf"] == "fail"

  def test_one_whose_reply_never_ends_unreplied(self, monkeypatch):
    _plant_c(monkeypatch, "fwl_ct_unmark(_ct_v, 0x40);", ";")
    assert _statuses(
      _DIR / "seq_udp_is_unreplied_until_it_is_answered.pkt"
    )["bpf"] == "fail"

  def test_a_v6_probe_that_marks_nothing(self, monkeypatch):
    real = emitter.emit

    def emit(*args, **kwargs):
      text = real(*args, **kwargs)
      assert "fwl_ct_unmark(_ct6_v, 0x80);" in text
      return (text.replace("fwl_ct_unmark(_ct6_v, 0x80);", ";")
              .replace("fwl_ct_unmark(_ct6_v, 0x40);", ";"))
    monkeypatch.setattr(emitter, "emit", emit)
    assert _statuses(
      _DIR / "seq_v6_opening_and_unreplied.pkt")["bpf"] == "fail"

  def test_an_anchor_that_is_never_opening(self, monkeypatch):
    _plant_c(monkeypatch, "(tcp_fl & 0x02)) ? 0x80 : 0", "0)) ? 0x80 : 0")
    assert _statuses(_ANCHOR_CASE)["bpf"] == "fail"

  def test_an_anchor_that_is_only_made(self, monkeypatch):
    _plant_c(
      monkeypatch,
      "fwl_ct_anchor_seen(_ct_ev, proto, tcp_fl);",
      ";")
    assert _statuses(_ANCHOR_CASE)["bpf"] == "fail"

class TestTheManifest:
  """A bundle says its datapath writes the marks."""

  def test_ct_marks_is_in_the_manifest(self):
    src = (Path(emitter.__file__).parent / "cli.py").read_text()
    assert '"ct_marks": 1,' in src
