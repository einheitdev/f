"""A flow to one of the box's own addresses is not held.

A rule by name is about forwarded connections, and the box's answers to
its own (the console on 443, SSH) never pass an XDP program, so the
park could never see the server acknowledge past a held flow's guard.
fwd writes the box's addresses into `l7_abi.LOCAL_MAPS`; the park reads
them (`fwl_l7_to_box`) and leaves such a flow to the rules after it,
every L7 rule false for it. The model (`l7_model.park(local=)`), the
interpreter (`_l7_to_box`, the case's `l7_local`) and the C are held
to the corpus cases `59_l7_sequences/seq_the_box_itself_is_not_held`
(@xdp) and `61_l7_endpoints/seq_pods_the_node_itself_is_not_held`
(@tc_ingress), and a defect planted in each oracle turns them red. The
BPF ones need CAP_BPF and skip without it: run them as root in network,
mount and pid namespaces of their own (CONTRIBUTING.md).
"""
import ipaddress
from pathlib import Path

import pytest

from fwl import analyzer, bpf_runner, emitter, interpreter, l7_abi
from fwl import l7_model, l7park, parser, pkt, runner

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"
_XDP = _CORPUS / "59_l7_sequences" / "seq_the_box_itself_is_not_held.pkt"
_TC = _CORPUS / "61_l7_endpoints" / "seq_pods_the_node_itself_is_not_held.pkt"

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def _oracle(name: str, case: Path) -> str:
  result = runner.run_case(pkt.load(case))
  return {o.name: o.status for o in result.oracles}[name]


def _detail(case: Path) -> dict:
  result = runner.run_case(pkt.load(case))
  return {o.name: (o.status, o.detail) for o in result.oracles}


class TestTheModel:
  def test_a_local_segment_is_not_held_and_leaves_the_entry_alone(self):
    seg = l7_model.Segment(flags=l7_model.SYN, seq=1000)
    out, entry = l7_model.park(None, seg, 1, 1, False, local=True)
    assert out == l7_model.Outcome(False, stat="local", local=True)
    assert entry is None

  def test_a_held_flows_entry_is_untouched_by_a_local_segment(self):
    held = l7_abi.CtValue(last_seen_ns=5, packets=1, state=0x81,
                          l7_state=l7_abi.L7_PENDING, l7_base=1001,
                          l7_rule=l7_abi.RULE_NONE)
    seg = l7_model.Segment(flags=l7_model.ACK, seq=1001, paylen=100)
    out, entry = l7_model.park(held, seg, 9, 9, False, local=True)
    assert out.local and not out.drop
    assert entry is held

  def test_a_fragment_is_dropped_before_the_address_is_read(self):
    seg = l7_model.Segment(flags=0, parsed=l7_model.FRAG)
    out, _ = l7_model.park(None, seg, 1, 1, False, local=True)
    assert out.drop and out.stat == "frag_drop"


class TestTheCase:
  def test_l7_local_is_parsed_in_order(self):
    case = pkt.load(_XDP)
    assert case.box_addrs == (ipaddress.ip_address("10.9.8.15"),
                              ipaddress.ip_address("127.0.0.1"),
                              ipaddress.ip_address("fd00::15"))

  def test_a_word_that_is_no_address_is_refused(self, tmp_path):
    bad = tmp_path / "bad.pkt"
    bad.write_text(_XDP.read_text().replace('"127.0.0.1"', '"console"'))
    with pytest.raises(ValueError, match="l7_local"):
      pkt.load(bad)

  def test_the_maps_hold_what_fwd_writes(self):
    got = runner.l7_local_entries((ipaddress.ip_address("10.9.8.15"),
                                   ipaddress.ip_address("fd00::15")))
    assert got == {
      "fwl_l7_local4": {bytes([10, 9, 8, 15]): b"\x01"},
      "fwl_l7_local6": {ipaddress.ip_address("fd00::15").packed: b"\x01"},
    }


class TestTheC:
  def _bundle(self) -> dict:
    case = pkt.load(_XDP)
    return emitter.emit_bundle(analyzer.analyze(parser.parse(case.source_fw)))

  def test_the_maps_are_pinned_in_every_object_with_a_park(self):
    parks = 0
    for name, src in self._bundle().items():
      if "fwl_l7_park(" not in src:
        continue
      parks += 1
      for m in l7_abi.LOCAL_MAPS:
        at = src.index(f"}} {m} SEC(\".maps\")")
        block = src[src.rindex("struct {", 0, at):at]
        assert "LIBBPF_PIN_BY_NAME" in block, (name, m)
    assert parks == 1

  def test_the_park_asks_before_it_touches_the_entry(self):
    body = l7park.HELPERS[l7park.HELPERS.index("int fwl_l7_park("):]
    assert body.index("fwl_l7_to_box(&p)") < body.index("fwl_l7_ct(&p, 0)")

  def test_a_local_segment_skips_the_dispatch(self):
    call = l7park.park_call("1", 7, False, [("0", "  return XDP_DROP;\n")],
                            "  return XDP_PASS;\n")
    assert "fwl_l7a != FWL_L7_GO && fwl_l7a != FWL_L7_LOCAL" in call
    inner = call[call.index("if (fwl_l7a == FWL_L7_GO) {"):]
    assert "switch (fwl_l7r)" in inner and "return XDP_PASS;" in inner

  def test_the_persistent_names_list_them(self):
    full = analyzer.analyze(parser.parse(pkt.load(_XDP).source_fw))
    names = emitter.persistent_map_names(full)
    for m in l7_abi.LOCAL_MAPS:
      assert m in names


class TestTheOracles:
  @pytest.mark.parametrize("case", [_XDP, _TC], ids=["xdp", "tc"])
  def test_the_interpreter_passes(self, case):
    assert _oracle("interpreter", case) == "pass"

  @pytest.mark.parametrize("case", [_XDP, _TC], ids=["xdp", "tc"])
  def test_the_interpreter_holding_every_flow_fails_it(self, case,
                                                       monkeypatch):
    monkeypatch.setattr(interpreter, "_l7_to_box", lambda key, env: False)
    assert _oracle("interpreter", case) == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("case", [_XDP, _TC], ids=["xdp", "tc"])
  def test_bpf_passes(self, case):
    assert _detail(case)["bpf"] == ("pass", "")

  @_SKIP_NO_BPF
  def test_a_park_that_never_asks_fails_it(self, monkeypatch):
    old = "if (fwl_l7_to_box(&p)) {"
    assert old in l7park.HELPERS
    monkeypatch.setattr(l7park, "HELPERS", l7park.HELPERS.replace(
      old, "if (0) {"))
    assert _oracle("bpf", _XDP) == "fail"

  @_SKIP_NO_BPF
  def test_a_park_that_reads_the_source_fails_it(self, monkeypatch):
    old = "&fwl_l7_local4, &p->daddr[0]"
    assert old in l7park.HELPERS
    monkeypatch.setattr(l7park, "HELPERS", l7park.HELPERS.replace(
      old, "&fwl_l7_local4, &p->saddr[0]"))
    assert _oracle("bpf", _XDP) == "fail"

  @_SKIP_NO_BPF
  def test_a_tc_park_that_never_asks_fails_it(self, monkeypatch):
    old = "if (fwl_l7_to_box(p)) {"
    assert old in l7park.TC_HELPERS
    monkeypatch.setattr(l7park, "TC_HELPERS", l7park.TC_HELPERS.replace(
      old, "if (0) {"))
    assert _oracle("bpf", _TC) == "fail"
