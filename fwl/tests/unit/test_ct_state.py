"""The conntrack entry's `state` byte: one layout, held everywhere.

An entry is made `tracked` (0x01) and nothing else; a FIN marks its own
direction (`fin_forward` 0x10 from the side that opened the flow,
`fin_reverse` 0x20 from the other), a RST `reset` (0x04), and a
@tc_ingress block's entry is `undelivered` (0x08) until it is delivered
(FWL_V04_SPEC.md § Conntrack, "The state byte"). Through 0.11 the
opening side's FIN was 0x01 too, so every entry read half closed from
its first packet and the other side's FIN alone made fd's GC reap it as
closed.

These tests hold the emitter, the interpreter, the case format and
fd's header to one layout, and plant the defects the `52_ct_state`
corpus exists to catch, in each oracle separately, and require it to go
red.
"""
import re
from pathlib import Path

import pytest

from fwl import bpf_runner, emitter, interpreter, pkt
from fwl import runner as fwl_runner

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "52_ct_state"
_CASES = sorted(_DIR.glob("*.pkt"))
_HEADER = (Path(__file__).resolve().parents[3] / "include" / "f"
           / "conntrack_mgr.h")

# The cases a FIN marks (every one but the control).
_FIN_CASES = [p for p in _CASES if "dropped_flow" not in p.stem]
# The cases a RST marks.
_RST_CASES = [_DIR / "seq_a_reset_marks_and_keeps.pkt",
              _DIR / "seq_v6_fin_each_side.pkt"]
# The cases whose flows open through a @tc_ingress block.
_TC_CASES = [_DIR / "seq_undelivered_beside_the_fins.pkt",
             _DIR / "seq_a_reply_fin_marks_an_undelivered_flow.pkt"]

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

def _statuses(path) -> dict[str, str]:
  result = fwl_runner.run_case(pkt.load(path))
  return {o.name: o.status for o in result.oracles}

def _header_bits() -> dict[str, int]:
  text = _HEADER.read_text()
  return {m[1]: int(m[2], 16) for m in re.finditer(
    r"inline constexpr uint8_t (kConn\w+) = (0x[0-9a-fA-F]+);", text)}

def _plant_c(monkeypatch, old: str, new: str) -> None:
  """Every object the runner emits, with `old` replaced by `new`."""
  real = emitter.emit

  def emit(*args, **kwargs):
    return real(*args, **kwargs).replace(old, new)
  monkeypatch.setattr(emitter, "emit", emit)

class TestOneLayout:
  """The emitter, the interpreter, the case format and fd agree."""

  def test_the_header_says_what_the_emitter_says(self):
    bits = _header_bits()
    assert bits == {
      "kConnTracked": emitter.CT_TRACKED,
      "kConnRetiredFinReverse": emitter.CT_RETIRED_FIN_REVERSE,
      "kConnReset": emitter.CT_RESET,
      "kConnUndelivered": emitter.CT_UNDELIVERED,
      "kConnFinForward": emitter.CT_FIN_FORWARD,
      "kConnFinReverse": emitter.CT_FIN_REVERSE,
      "kConnUnreplied": emitter.CT_UNREPLIED,
      "kConnOpening": emitter.CT_OPENING,
    }

  def test_the_interpreter_and_the_cases_say_it_too(self):
    assert interpreter.CT_TRACKED == emitter.CT_TRACKED
    assert interpreter.CT_RESET == emitter.CT_RESET
    assert interpreter.CT_UNDELIVERED == emitter.CT_UNDELIVERED
    assert interpreter.CT_FIN_FORWARD == emitter.CT_FIN_FORWARD
    assert interpreter.CT_FIN_REVERSE == emitter.CT_FIN_REVERSE
    assert interpreter.CT_UNREPLIED == emitter.CT_UNREPLIED
    assert interpreter.CT_OPENING == emitter.CT_OPENING
    assert pkt.CT_STATE_BITS == {
      "tracked": emitter.CT_TRACKED, "reset": emitter.CT_RESET,
      "undelivered": emitter.CT_UNDELIVERED,
      "fin_forward": emitter.CT_FIN_FORWARD,
      "fin_reverse": emitter.CT_FIN_REVERSE,
      "unreplied": emitter.CT_UNREPLIED,
      "opening": emitter.CT_OPENING,
    }

  def test_no_two_bits_share_and_no_fin_is_the_tracked_bit(self):
    bits = [emitter.CT_TRACKED, emitter.CT_RETIRED_FIN_REVERSE,
            emitter.CT_RESET, emitter.CT_UNDELIVERED,
            emitter.CT_FIN_FORWARD, emitter.CT_FIN_REVERSE,
            emitter.CT_UNREPLIED, emitter.CT_OPENING]
    assert len(set(bits)) == len(bits)
    assert all(b & (b - 1) == 0 for b in bits)
    # The byte is full: a ninth mark needs a second byte of the pad.
    assert sum(bits) == 0xFF

  def test_every_writer_makes_an_entry_tracked_and_no_fin(self):
    # Every `struct fwl_conn_value` the emitter can write: an
    # admission, a NAT, the egress tracker. A FIN bit here is the bug.
    # Beside `tracked` an entry starts with what fd's GC chooses its
    # timeout by, where the writer knows it: `opening` or `unreplied`
    # from an admission, `opening` from the XDP NAT's anchor and from the
    # masquerade's (`fwl_masq_anchor`, both families), which, as the XDP
    # NAT's, then takes the packet's own marks.
    src = Path(emitter.__file__).read_text()
    made = re.findall(r"\.packets = 1,\s+\.state = ([^,\n]+),", src)
    assert made, "no writer found"
    assert set(made) == {"1", "{state}",
                         "fwl_ct_anchor_new(proto",
                         "fwl_masq_marks((fl & 0x02) ? 0x81 : 0x01"}
    kinds = ("(ct_k_proto == IPPROTO_TCP ? 0x80 : "
             "ct_k_proto == IPPROTO_UDP ? 0x40 : 0)")
    assert emitter._emit_ct_create().count(
      f".state = 1 | {kinds},") == 1
    assert f".state = 1 | 0x08 | {kinds}," in emitter._emit_ct_create(
      hook="tc_ingress")
    opening = ("__u8 state = 1 | ((proto == IPPROTO_TCP && "
               "(tcp_fl & 0x02)) ? 0x80 : 0);")
    assert opening in src

  def test_the_fin_marks_are_their_own_bits(self):
    src = Path(emitter.__file__).read_text()
    assert src.count("fwl_ct_mark(_ct_v, _ct_rev ? 0x20 : 0x10);") == 1
    assert src.count("fwl_ct_mark(_ct6_v, _ct6_rev ? 0x20 : 0x10);") == 1
    assert "? 0x02 : 0x01" not in src

class TestTheCaseFormat:
  """`expected.conntrack` and a seeded entry's `state`."""

  def test_names_and_integers(self):
    assert pkt._parse_ct_state(["tracked", "fin_reverse"], "x") == 0x21
    assert pkt._parse_ct_state(["tracked", 0x02], "x") == 0x03
    assert pkt._parse_ct_state(0x31, "x") == 0x31
    assert pkt.describe_ct_state(0x23) == "[tracked, fin_reverse, 0x02]"
    assert pkt.describe_ct_state(None) == "absent"

  @pytest.mark.parametrize("bad", ["fin", [True], [256], ["established"]])
  def test_an_unknown_bit_is_refused(self, bad):
    with pytest.raises(ValueError):
      pkt._parse_ct_state(bad, "x")

  def test_an_expected_entry_needs_a_state(self):
    with pytest.raises(ValueError, match="requires state"):
      pkt.parse_conntrack_expectation(
        [{"proto": "udp", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}],
        "x")

  def test_absent(self):
    want = pkt.parse_conntrack_expectation(
      [{"proto": "udp", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
        "state": "absent"}], "x")
    assert list(want.values()) == [None]

  def test_a_single_packet_case_cannot_assert_it(self, tmp_path):
    case = tmp_path / "one.pkt"
    case.write_text(
      'name: "x"\n'
      "source_fw: |\n  @xdp(eth0)\n  default allow\n"
      "test_packet:\n  builder: tcp()\n"
      "expected:\n  bpf_action: allow\n  conntrack: []\n")
    with pytest.raises(ValueError, match="sequence step"):
      pkt.load(case)

  def test_the_check_is_not_vacuous(self, tmp_path):
    # A case that expects what the datapath does NOT do fails in both
    # oracles: the comparison runs, on each.
    text = (_DIR / "seq_the_opener_closes_first.pkt").read_text()
    wrong = tmp_path / "wrong.pkt"
    wrong.write_text(text.replace(
      "state: [tracked, fin_forward] }", "state: [tracked] }", 1))
    statuses = _statuses(wrong)
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

class TestTheCorpus:
  """Every case, on every oracle; and red when either half is planted
  with a defect."""

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_the_case_passes(self, path):
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] in ("pass", "skip"), statuses

  @pytest.mark.parametrize("path", _FIN_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_that_marks_nothing_goes_red(self, monkeypatch,
                                                      path):
    real = interpreter.ConntrackTable.state_for
    monkeypatch.setattr(
      interpreter.ConntrackTable, "state_for",
      lambda self, packet, v6=False, hook=None, mark=False:
        real(self, packet, v6, hook))
    assert _statuses(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _FIN_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_with_the_old_layout_goes_red(self, monkeypatch,
                                                       path):
    # 0.11's layout: the opening side's FIN is the tracked bit.
    monkeypatch.setattr(interpreter, "CT_FIN_FORWARD", 0x01)
    monkeypatch.setattr(interpreter, "CT_FIN_REVERSE", 0x02)
    assert _statuses(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _FIN_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_with_the_directions_swapped_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "CT_FIN_FORWARD", 0x20)
    monkeypatch.setattr(interpreter, "CT_FIN_REVERSE", 0x10)
    assert _statuses(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_an_interpreter_that_makes_entries_bare_goes_red(
      self, monkeypatch, path):
    if "older_datapath" in path.stem:
      pytest.skip("its entries are seeded, not made")
    monkeypatch.setattr(interpreter, "CT_TRACKED", 0)
    assert _statuses(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _RST_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_blind_to_a_reset_goes_red(self, monkeypatch,
                                                    path):
    monkeypatch.setattr(interpreter, "CT_RESET", 0)
    assert _statuses(path)["interpreter"] == "fail"

  def test_an_interpreter_that_marks_an_undelivered_miss_goes_red(
      self, monkeypatch):
    # The forward key of an undelivered entry is a miss at @tc_egress:
    # a FIN there marks nothing.
    real = interpreter.ConntrackTable.state_for

    def state_for(self, packet, v6=False, hook=None, mark=False):
      if hook == "tc_egress":
        hook = None
      return real(self, packet, v6, hook, mark)
    monkeypatch.setattr(interpreter.ConntrackTable, "state_for", state_for)
    assert _statuses(_TC_CASES[0])["interpreter"] == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _FIN_CASES, ids=lambda p: p.stem)
  def test_a_datapath_with_the_old_layout_goes_red(self, monkeypatch,
                                                   path):
    _plant_c(monkeypatch, "? 0x20 : 0x10);", "? 0x02 : 0x01);")
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _FIN_CASES, ids=lambda p: p.stem)
  def test_a_datapath_with_the_directions_swapped_goes_red(
      self, monkeypatch, path):
    _plant_c(monkeypatch, "? 0x20 : 0x10);", "? 0x10 : 0x20);")
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_a_datapath_that_makes_entries_bare_goes_red(self, monkeypatch,
                                                       path):
    if "older_datapath" in path.stem:
      pytest.skip("its entries are seeded, not made")
    _plant_c(monkeypatch, ".packets = 1, .state = 1",
             ".packets = 1, .state = 0")
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _RST_CASES, ids=lambda p: p.stem)
  def test_a_datapath_blind_to_a_reset_goes_red(self, monkeypatch, path):
    _plant_c(monkeypatch, "0x04) fwl_ct_mark(v, 0x04);", "0x04);")
    _plant_c(monkeypatch, "_v, 0x04);", "_v, 0);")
    statuses = _statuses(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses
