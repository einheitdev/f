"""Parse-through (LAYER7_PHASE1.md milestone 6), in the builders and
the oracles.

What `pkt.build_packet` decodes of a frame behind a second VLAN tag, an
802.1ad tag or IPv6 extension headers, as a block without a park reads
it and as a block with one does (`_deep`); that the interpreter reads a
block with a park the second way and nothing else so; and that each of
the corpus group `60_l7_parse`'s cases goes red in the oracle a defect
is planted in. The BPF ones need CAP_BPF and skip without it: run them
as root in a network namespace of their own. The BPF park itself is
held to the model segment by segment in `test_l7_park.py`.
"""
from pathlib import Path

import pytest

from fwl import bpf_runner, emitter, interpreter, parse_through, pkt
from fwl import runner

_CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "60_l7_parse"

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def _fields(text: str) -> dict:
  return pkt.build_packet(pkt.parse_builder(text)).fields


def _oracle(name: str, case: str) -> str:
  result = runner.run_case(pkt.load(_CORPUS / case))
  return {o.name: o.status for o in result.oracles}[name]


class TestTheBound:
  def test_the_builders_bound_is_the_emitters(self):
    """Stated twice on purpose (oracle independence); held equal."""
    assert pkt.EXT6_MAX == parse_through.EXT_MAX


class TestDecoded:
  def test_an_extension_header_hides_the_ports_from_a_block_without_a_park(
      self):
    f = _fields('tcp6(dst_port=443, ext="dst")')
    assert f["proto"] == "ipv6-opts"
    assert "dst_port" not in f
    assert f["_deep"]["proto"] == "tcp"
    assert f["_deep"]["dst_port"] == 443

  @pytest.mark.parametrize("ext,proto", [
    ("hbh", "ipv6-hopopt"), ("rt", "ipv6-route"), ("dst", "ipv6-opts")])
  def test_the_protocol_is_the_first_headers(self, ext, proto):
    assert _fields(f'udp6(ext="{ext}")')["proto"] == proto

  def test_five_headers_are_read_through_and_six_are_not(self):
    five = _fields('tcp6(dst_port=443, ext="hbh,dst,rt,dst,dst")')["_deep"]
    assert five["proto"] == "tcp" and five["dst_port"] == 443
    # Past the bound both read the same: no second reading is kept.
    six = _fields('tcp6(dst_port=443, ext="dst,dst,dst,dst,dst,dst")')
    assert "_deep" not in six
    assert six["proto"] == "ipv6-opts" and "dst_port" not in six

  def test_a_fragment_header_counts_toward_the_bound(self):
    f = _fields('tcp6(dst_port=443, frag_id=1, ext="dst,dst,dst,dst,dst")')
    assert f["_deep"]["proto"] == "ipv6-frag"

  def test_a_first_fragment_keeps_its_ports_and_says_it_is_one(self):
    deep = _fields('tcp6(dst_port=443, frag_id=1, ext="hbh")')["_deep"]
    assert deep["proto"] == "tcp" and deep["dst_port"] == 443
    assert deep["_frag_offset"] == 0 and deep["_frag_more"]

  def test_a_later_fragment_has_the_protocol_and_no_port(self):
    deep = _fields(
      'tcp6(dst_port=443, frag_id=1, frag_offset=24, ext="hbh")')["_deep"]
    assert deep["proto"] == "tcp" and "dst_port" not in deep

  def test_a_lone_fragment_header_reads_as_before_without_a_park(self):
    f = _fields("udp6(dst_port=53, frag_id=1)")
    assert f["proto"] == pkt.FRAG6_PROTO and "_frag_l4" in f

  def test_an_mld_report_is_icmp6_to_a_block_with_a_park(self):
    f = _fields("icmp6(type=143, hbh=true)")
    assert f["proto"] == pkt.HBH6_PROTO
    assert f["_deep"]["proto"] == "icmp6"
    assert f["_deep"]["icmp6_type"] == 143

  def test_8021ad_is_not_ip_without_a_park(self):
    f = _fields("tcp(dst_port=443, vlan_id=7, outer_tpid=0x88a8)")
    assert f == {"ether_type": 0x88A8, "_deep": f["_deep"]}
    assert f["_deep"]["vlan_id"] == 7 and f["_deep"]["dst_port"] == 443

  def test_qinq_reads_the_outer_tag(self):
    deep = _fields("tcp(vlan_id=7, vlan_priority=3, outer_tpid=0x88a8, "
                   "inner_vlan_id=9)")["_deep"]
    assert (deep["vlan_id"], deep["vlan_priority"]) == (7, 3)

  def test_a_frame_every_block_reads_alike_has_no_deep(self):
    assert "_deep" not in _fields("tcp6(dst_port=443, vlan_id=7)")
    assert "_deep" not in _fields("tcp(dst_port=443)")

  @pytest.mark.parametrize("text,match", [
    ('tcp6(ext="esp")', "ext names"),
    ('icmp6(hbh=true, ext="dst")', "hbh or ext"),
    ("tcp(outer_tpid=0x9100, vlan_id=1)", "outer_tpid"),
    ("tcp(outer_tpid=0x88a8)", "needs a tag"),
  ])
  def test_refusals(self, text, match):
    with pytest.raises(ValueError, match=match):
      _fields(text)

  def test_a_cut_frame_read_through_is_refused(self):
    with pytest.raises(ValueError, match="truncate_to"):
      pkt._build_from_spec('tcp6(ext="hbh")', 60)

  def test_the_bytes_are_what_a_receiver_reads(self):
    """Each header's next header names the one after it; the payload
    length counts them."""
    raw = pkt.build_packet(pkt.parse_builder(
      'tcp6(dst_port=443, frag_id=5, ext="hbh,rt")')).raw
    ip6 = raw[14:]
    assert ip6[6] == 0
    assert ip6[40] == 43 and ip6[48] == 44 and ip6[56] == 6
    assert int.from_bytes(ip6[4:6], "big") == len(ip6) - 40


class TestTheInterpreter:
  def test_a_block_without_a_park_reads_shallow(self):
    prog = interpreter_program(
      "@xdp(eth0)\ndrop if pkt.proto == tcp and pkt.dst_port == 22\n"
      "default allow\n")
    packet = _fields('tcp6(dst_port=22, syn=true, ext="hbh")')
    got = interpreter.evaluate_full(prog, packet)
    assert got.action is interpreter.XdpAction.PASS

  def test_lost(self):
    assert interpreter._l7_lost({"proto": "ipv6-opts"})
    assert interpreter._l7_lost({"proto": "tcp"})
    assert not interpreter._l7_lost({"proto": "tcp", "dst_port": 1})
    assert not interpreter._l7_lost({"proto": "tcp", "_frag_offset": 24})
    assert not interpreter._l7_lost({"proto": "udp"})


def interpreter_program(source: str):
  from fwl import analyzer, parser
  return analyzer.analyze(parser.parse(source)).programs[0]


# Each a defect in the interpreter, and the 60_l7_parse case it must
# turn red there.
def _no_deep_view(monkeypatch):
  real = pkt.build_packet

  def shallow(fields):
    out = real(fields)
    out.fields.pop("_deep", None)
    return out
  monkeypatch.setattr(pkt, "build_packet", shallow)


def _never_lost(monkeypatch):
  monkeypatch.setattr(interpreter, "_l7_lost", lambda packet: False)


def _no_first_fragment(monkeypatch):
  real = interpreter._l7_segment

  def seg(packet):
    return real({k: v for k, v in packet.items() if k != "_frag_more"})
  monkeypatch.setattr(interpreter, "_l7_segment", seg)


_INTERP_DEFECTS = {
  "no deep view": (_no_deep_view, [
    "seq_hop_by_hop_tls_is_held_and_denied.pkt",
    "seq_qinq_tls_is_held_and_denied.pkt",
    "seq_two_8021q_tags_over_ipv6_are_read_through.pkt"]),
  "nothing lost": (_never_lost, ["seq_a_chain_past_the_bound_is_dropped.pkt"]),
  "first fragments held": (_no_first_fragment,
                           ["seq_first_fragments_are_dropped.pkt"]),
}


class TestInterpreterVacuity:
  @pytest.mark.parametrize("defect", sorted(_INTERP_DEFECTS))
  def test_a_planted_defect_fails_it(self, defect, monkeypatch):
    plant, cases = _INTERP_DEFECTS[defect]
    for case in cases:
      assert _oracle("interpreter", case) == "pass", case
    plant(monkeypatch)
    for case in cases:
      assert _oracle("interpreter", case) == "fail", (defect, case)


def _shallow_prelude(monkeypatch):
  real = emitter._emit_parse_prelude

  def shallow(program, *a, **kw):
    kw["deep"] = False
    return real(program, *a, **kw)
  monkeypatch.setattr(emitter, "_emit_parse_prelude", shallow)


def _every_block_deep(monkeypatch):
  real = emitter._emit_parse_prelude

  def deep(program, *a, **kw):
    kw["deep"] = True
    return real(program, *a, **kw)
  monkeypatch.setattr(emitter, "_emit_parse_prelude", deep)


_BPF_DEFECTS = {
  "the prelude reads shallow": (_shallow_prelude, [
    "seq_hop_by_hop_tls_is_held_and_denied.pkt",
    "seq_qinq_tls_is_held_and_denied.pkt"]),
  "every block reads through": (_every_block_deep, [
    "allow_a_block_without_a_park_reads_the_fixed_header_only.pkt",
    "allow_a_block_without_a_park_passes_an_8021ad_frame.pkt"]),
}


@_SKIP_NO_BPF
class TestBpfVacuity:
  @pytest.mark.parametrize("defect", sorted(_BPF_DEFECTS))
  def test_a_planted_defect_fails_it(self, defect, monkeypatch):
    plant, cases = _BPF_DEFECTS[defect]
    for case in cases:
      assert _oracle("bpf", case) == "pass", case
    plant(monkeypatch)
    for case in cases:
      assert _oracle("bpf", case) == "fail", (defect, case)
