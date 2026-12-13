"""Parse-through, in the builders and the oracles.

Every prelude reads through an 802.1Q or 802.1ad tag and an 802.1Q tag
behind it, IPv4 options and the IPv6 extension-header chain
(FWL_V04_SPEC.md § Parse-through; LAYER7_PHASE1.md milestone 6 built it
for blocks with a Layer 7 park, and it now holds for every block), and
the XDP NAT finds the header it translates the same way. What
`pkt.build_packet` decodes of such frames; and that each of the corpus
groups `60_l7_parse`'s and `62_nat_parse_through`'s cases goes red in
the oracle a defect is planted in. The BPF ones need CAP_BPF and skip
without it: run them as root in a network namespace of their own. The
BPF park itself is held to the model segment by segment in
`test_l7_park.py`.
"""
from pathlib import Path

import pytest

from fwl import bpf_runner, emitter, interpreter, parse_through, pkt
from fwl import runner

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"
_PARSE = "60_l7_parse"
_NAT = "62_nat_parse_through"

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
  def test_the_ports_behind_an_extension_header_are_read(self):
    f = _fields('tcp6(dst_port=443, ext="dst")')
    assert f["proto"] == "tcp" and f["dst_port"] == 443
    assert f["_ext6"] == 1

  def test_five_headers_are_read_through_and_six_are_not(self):
    five = _fields('tcp6(dst_port=443, ext="hbh,dst,rt,dst,dst")')
    assert five["proto"] == "tcp" and five["dst_port"] == 443
    six = _fields('tcp6(dst_port=443, ext="dst,dst,dst,dst,dst,dst")')
    assert six["proto"] == "ipv6-opts" and "dst_port" not in six

  @pytest.mark.parametrize("ext,proto", [
    ("hbh", "ipv6-hopopt"), ("rt", "ipv6-route"), ("dst", "ipv6-opts")])
  def test_past_the_bound_the_protocol_is_where_the_walk_stopped(
      self, ext, proto):
    f = _fields(f'udp6(ext="dst,dst,dst,dst,dst,{ext}")')
    assert f["proto"] == proto

  def test_a_fragment_header_counts_toward_the_bound(self):
    f = _fields('tcp6(dst_port=443, frag_id=1, ext="dst,dst,dst,dst,dst")')
    assert f["proto"] == "ipv6-frag"

  def test_a_first_fragment_keeps_its_ports_and_says_it_is_one(self):
    f = _fields('tcp6(dst_port=443, frag_id=1, ext="hbh")')
    assert f["proto"] == "tcp" and f["dst_port"] == 443
    assert f["_frag_offset"] == 0 and f["_frag_more"]
    assert f["_ext6"] == 1

  def test_a_later_fragment_has_the_protocol_and_no_port(self):
    f = _fields('tcp6(dst_port=443, frag_id=1, frag_offset=24, ext="hbh")')
    assert f["proto"] == "tcp" and "dst_port" not in f

  def test_a_lone_fragment_header_is_no_extension_header(self):
    """The tc translations read a lone fragment header (`fwl_frag6`)."""
    f = _fields("udp6(dst_port=53, frag_id=1)")
    assert f["proto"] == "udp" and f["dst_port"] == 53
    assert "_frag_l4" in f and "_ext6" not in f

  def test_an_mld_report_is_icmp6(self):
    f = _fields("icmp6(type=143, hbh=true)")
    assert f["proto"] == "icmp6" and f["icmp6_type"] == 143

  def test_8021ad_is_ip(self):
    f = _fields("tcp(dst_port=443, vlan_id=7, outer_tpid=0x88a8)")
    assert f.get("ether_type", 0x0800) == 0x0800 and f["proto"] == "tcp"
    assert f["vlan_id"] == 7 and f["dst_port"] == 443

  def test_qinq_reads_the_outer_tag(self):
    f = _fields("tcp(vlan_id=7, vlan_priority=3, outer_tpid=0x88a8, "
                "inner_vlan_id=9)")
    assert (f["vlan_id"], f["vlan_priority"]) == (7, 3)
    assert f["proto"] == "tcp"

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


def interpreter_program(source: str):
  from fwl import analyzer, parser
  return analyzer.analyze(parser.parse(source)).programs[0]


class TestTheInterpreter:
  def test_a_block_without_a_park_reads_through(self):
    prog = interpreter_program(
      "@xdp(eth0)\ndrop if pkt.dst_ip6 in 2001:db8::/32 and "
      "pkt.proto == tcp and pkt.dst_port == 22\ndefault allow\n")
    packet = _fields(
      'tcp6(dst_ip="2001:db8::9", dst_port=22, syn=true, ext="hbh")')
    got = interpreter.evaluate_full(prog, packet)
    assert got.action is interpreter.XdpAction.DROP

  @pytest.mark.parametrize("text,ok", [
    ("tcp(vlan_id=7, outer_tpid=0x88a8, inner_vlan_id=9)", True),
    ("tcp(ihl=7)", True),
    ("tcp(ihl=4)", False),
    ("tcp6(dst_port=1)", False),
  ])
  def test_what_the_nat_reads(self, text, ok):
    assert interpreter._nat_can_parse(_fields(text)) is ok

  def test_lost(self):
    assert interpreter._l7_lost({"proto": "ipv6-opts"})
    assert interpreter._l7_lost({"proto": "tcp"})
    assert not interpreter._l7_lost({"proto": "tcp", "dst_port": 1})
    assert not interpreter._l7_lost({"proto": "tcp", "_frag_offset": 24})
    assert not interpreter._l7_lost({"proto": "udp"})


class TestRouting:
  """The routed forward of a redirect (`fwl_route_l2`)."""

  _SRC = ("zone lan = [eth0]\nzone wan = [eth1]\n@xdp(lan)\n"
          "redirect to wan if pkt.dst_ip6 in 2001:db8::/32\n"
          "default drop\n@xdp(wan)\ndefault drop\n")

  def _helper(self, name):
    from fwl import analyzer, parser
    src = emitter.emit_bundle(analyzer.analyze(parser.parse(self._SRC)))
    text = src["lan.bpf.c"]
    start = text.index(f"static __always_inline int {name}(")
    return text, text[start:text.index("\n}\n", start)]

  def test_ipv6_asks_the_fib_about_the_protocol_behind_the_chain(self):
    text, v6 = self._helper("fwl_route_l2_v6")
    assert "fwl_ip6_chain(ctx, sizeof(struct ethhdr))" in v6
    assert "fib.l4_protocol = (fwl_rch >> 16) & 0xFF;" in v6
    assert "ip6->nexthdr" not in v6
    # The walk is in the object, ahead of the helper that calls it.
    assert text.index("fwl_ip6_chain(struct xdp_md") < text.index(
      "static __always_inline int fwl_route_l2_v6(")

  def test_a_tagged_frame_is_bridged(self):
    """Its next hop is its VLAN's: routed untagged only."""
    _, v4 = self._helper("fwl_route_l2")
    bridge = ("if (eth->h_proto != bpf_htons(ETH_P_IP)) "
              "return FWL_ROUTE_BRIDGE;")
    assert bridge in v4


# Each a defect in the interpreter, and the cases it must turn red there.
def _no_chain_walk(monkeypatch):
  monkeypatch.setattr(pkt, "EXT6_MAX", 0)


def _never_lost(monkeypatch):
  monkeypatch.setattr(interpreter, "_l7_lost", lambda packet: False)


def _no_first_fragment(monkeypatch):
  real = interpreter._l7_segment

  def seg(packet):
    return real({k: v for k, v in packet.items() if k != "_frag_more"})
  monkeypatch.setattr(interpreter, "_l7_segment", seg)


def _nat_reads_shallow(monkeypatch):
  """The XDP NAT as it was: untagged or one tag, no options."""
  real = interpreter._nat_can_parse

  def shallow(packet):
    return (real(packet) and packet.get("_ihl", 5) == 5
            and "vlan_id" not in packet)
  monkeypatch.setattr(interpreter, "_nat_can_parse", shallow)


_INTERP_DEFECTS = {
  "no chain walk": (_no_chain_walk, [
    f"{_PARSE}/seq_hop_by_hop_tls_is_held_and_denied.pkt",
    f"{_PARSE}/drop_a_deny_list_matches_behind_a_hop_by_hop_header.pkt",
    f"{_PARSE}/allow_an_allow_list_reads_the_protocol_behind_an_extension_"
    "header.pkt"]),
  "nothing lost": (_never_lost, [
    f"{_PARSE}/seq_a_chain_past_the_bound_is_dropped.pkt"]),
  "first fragments held": (_no_first_fragment, [
    f"{_PARSE}/seq_first_fragments_are_dropped.pkt"]),
  "the NAT reads shallow": (_nat_reads_shallow, [
    f"{_NAT}/masquerade_behind_an_8021ad_tag_and_an_8021q_tag.pkt",
    f"{_NAT}/dnat_past_ip_options.pkt",
    f"{_NAT}/seq_masquerade_out_and_back_behind_two_tags.pkt"]),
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


def _patch(monkeypatch, obj, name, old, new):
  text = getattr(obj, name)
  assert old in text, (name, old)
  monkeypatch.setattr(obj, name, text.replace(old, new))


def _bpf_no_chain_walk(monkeypatch):
  _patch(monkeypatch, parse_through, "IP6_CHAIN",
         "i < FWL_IP6_EXT_MAX; i++", "i < 0; i++")


def _bpf_one_tag(monkeypatch):
  """Every prelude, the NAT and the park read one 802.1Q tag only."""
  _patch(monkeypatch, parse_through, "L3_OF",
         "l3_proto == bpf_htons(ETH_P_8021Q) ||\n"
         "      l3_proto == bpf_htons(FWL_ETH_P_8021AD)",
         "l3_proto == bpf_htons(ETH_P_8021Q)")
  _patch(monkeypatch, parse_through, "L3_OF",
         "    if (l3_proto == bpf_htons(ETH_P_8021Q)) {",
         "    if (0) {")


def _bpf_no_8021ad(monkeypatch):
  """The prelude of a block that reads no field misses 802.1ad."""
  monkeypatch.setattr(parse_through, "ETH_P_8021AD", 0x9999)


def _bpf_nat_one_tag(monkeypatch):
  """The NAT alone finds the header after one tag at most."""
  _patch(monkeypatch, emitter, "_NAT_HELPERS",
         "struct iphdr *ip = data + (l2 & 0x1F);",
         "struct iphdr *ip = data + ((l2 & 0x1F) > 14 ? 18 : 14);")


def _bpf_nat_no_options(monkeypatch):
  _patch(monkeypatch, emitter, "_NAT_HELPERS",
         "if (hl < sizeof(struct iphdr)) return 0;",
         "if (hl != sizeof(struct iphdr)) return 0;")


def _bpf_nat_csum_fixed_header(monkeypatch):
  """The header checksum recomputed over 20 bytes whatever the length."""
  _patch(monkeypatch, emitter, "_NAT_HELPERS",
         "  if (ip->ihl == 5) {\n    fwl_fix_ip_csum(ip);",
         "  if (1) {\n    fwl_fix_ip_csum(ip);")


def _bpf_nat_ports_at_20(monkeypatch):
  """The ports read 20 bytes into the header, past no options."""
  _patch(monkeypatch, emitter, "_NAT_HELPERS",
         "  void *p = (void *)ip + hl;",
         "  void *p = (void *)(ip + 1);")


_BPF_DEFECTS = {
  "no chain walk": (_bpf_no_chain_walk, [
    f"{_PARSE}/seq_hop_by_hop_tls_is_held_and_denied.pkt",
    f"{_PARSE}/drop_a_deny_list_matches_behind_a_hop_by_hop_header.pkt"]),
  "one tag": (_bpf_one_tag, [
    f"{_PARSE}/seq_qinq_tls_is_held_and_denied.pkt",
    f"{_NAT}/masquerade_behind_an_8021ad_tag_and_an_8021q_tag.pkt"]),
  "no 802.1ad without fields": (_bpf_no_8021ad, [
    f"{_PARSE}/drop_an_8021ad_frame_meets_the_rules.pkt"]),
  "the NAT reads one tag": (_bpf_nat_one_tag, [
    f"{_NAT}/masquerade_behind_an_8021ad_tag_and_an_8021q_tag.pkt",
    f"{_NAT}/snat_behind_two_8021q_tags.pkt",
    f"{_NAT}/denat_a_reply_behind_two_tags_with_ip_options.pkt"]),
  "the NAT reads no options": (_bpf_nat_no_options, [
    f"{_NAT}/dnat_past_ip_options.pkt",
    f"{_NAT}/masquerade_past_ip_options_behind_an_8021q_tag.pkt"]),
  "the NAT sums 20 bytes": (_bpf_nat_csum_fixed_header, [
    f"{_NAT}/dnat_past_ip_options.pkt",
    f"{_NAT}/masquerade_past_ip_options_behind_an_8021q_tag.pkt",
    "21_truncation/nat_ip_options_ihl_15_into_the_nat_helper.pkt"]),
  "the NAT reads ports at 20": (_bpf_nat_ports_at_20, [
    f"{_NAT}/dnat_past_ip_options.pkt",
    f"{_NAT}/seq_masquerade_out_and_back_behind_two_tags.pkt"]),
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
