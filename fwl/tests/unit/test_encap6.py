"""IPv6 over the tunnel: `tunnel6`, its key, its decapsulation, its stamp.

`endpoints overlay { tunnel = nodes tunnel6 = nodes6 }` carries a pod's
IPv6 packet across the same VXLAN device and the same IPv4 underlay as
its IPv4 one: the IPv6 node map (`cidr6`, `value = ipv4`) names the node
holding an IPv6 destination, the sender's identity is the VNI, and the
receiver checks the inner IPv6 source against the node the packet came
from before it stamps the identity. These tests hold the language, the
emitter and the model to FWL_V04_SPEC.md § Encapsulation, "IPv6", plant
each defect the `44_encap6` corpus exists to catch and require the
corpus to go red in the oracle the defect is in -- the BPF one on a real
VXLAN device in a network namespace (`fwl.tunnel_oracle`).
"""
import dataclasses
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, parser
from fwl import pkt, table_entries
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "44_encap6"
_CASES = sorted(_DIR.glob("*.pkt"))
_ENCAP4 = Path(__file__).resolve().parent.parent / "corpus" / "35_encap"

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs root to build the tunnel's namespaces")

_TABLES = """\
table nodes {
  kind = cidr4
  value = ipv4
  max = 64
  source = "/var/lib/f/tables/nodes.txt"
  writable = true
}
table nodes6 {
  kind = cidr6
  value = ipv4
  max = 64
  source = "/var/lib/f/tables/nodes6.txt"
  writable = true
}
table ipcache6 {
  kind = cidr6
  value = ident
  max = 64
  source = "/var/lib/f/tables/ipcache6.txt"
  writable = true
}
"""

_POLICY = _TABLES + """\
endpoints pods
endpoints overlay { tunnel = nodes tunnel6 = nodes6 }

@tc_ingress(overlay)
redirect to pods

@tc_egress(pods)
drop if ident(pkt.src_ip6, ipcache6, tunnel) == 400
allow
"""


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _load(stem):
  return pkt.load(_DIR / f"{stem}.pkt")


def _where(pred):
  return [p for p in _CASES if p.name.startswith("pass_") and pred(
    pkt.load(p))]


_ENCAPSULATED = _where(lambda c: c.expected.get("encap") not in (None,
                                                                 "none"))
_ENCAPSULATED6 = [p for p in _ENCAPSULATED if "ipv4" not in p.name]
_STAMPED6 = [p for p in _where(
  lambda c: c.tunnel_key is not None
  and c.expected.get("carried_ident") not in (None, "none"))
  if "ipv4" not in p.name]
_BAD_SOURCE = _where(
  lambda c: (c.expected.get("tunnel_stats") or {}).get("bad_source"))
_READS_STAMP = _where(lambda c: c.carried_ident is not None)


class TestTheLanguage:
  """The attribute, the value type on an IPv6 key, the carried read."""

  def test_the_attribute_parses_and_binds(self):
    p = _analyze(_POLICY)
    overlay = next(e for e in p.endpoints if e.name == "overlay")
    assert overlay.tunnel6.resolved == "nodes6"
    assert overlay.tunnel6.kind == "cidr6"
    assert overlay.tunnel6.value == "ipv4"
    assert overlay.is_tunnel and not overlay.source_check
    assert [r.resolved for r in overlay.tunnel_maps] == ["nodes", "nodes6"]

  def test_tunnel6_alone_is_a_tunnel_zone(self):
    p = _analyze(_POLICY.replace("tunnel = nodes tunnel6", "tunnel6"))
    overlay = next(e for e in p.endpoints if e.name == "overlay")
    assert overlay.tunnel is None and overlay.is_tunnel
    hooks = {(z.zone_name, z.hook.kind) for z in p.programs}
    assert ("overlay", "tc_egress") in hooks
    assert ("overlay", "tc_ingress") in hooks

  def test_the_ipv6_source_may_be_read_through_the_tunnel(self):
    p = _analyze(_POLICY)
    reads = [c for z in p.programs for c in analyzer.carried_reads(z)]
    assert len(reads) == 1
    assert reads[0].field.name == ast.FIELD_SRC_IP6

  def test_a_helper_may_not_read_the_ipv6_stamp(self):
    with pytest.raises(FwlException, match="helper def"):
      _analyze(_POLICY.replace(
        "@tc_ingress(overlay)\n",
        "def h(pkt):\n"
        "  if ident(pkt.src_ip6, ipcache6, tunnel) == 1:\n"
        "    drop\n\n@tc_ingress(overlay)\n"))

  def test_an_address_value_on_an_ipv6_key_is_four_bytes(self):
    e = table_entries.parse("cidr6", "ipv4",
                            "fd00:10:244:1::/64=172.18.0.3")
    assert e.value == 0xAC120003
    assert table_entries.value_bytes(e) == (0xAC120003).to_bytes(4, "little")
    assert table_entries.text("cidr6", e, "ipv4") == (
      "fd00:10:244:1::/64=172.18.0.3")

  def test_an_ipv6_value_is_not_an_ipv4_one(self):
    with pytest.raises(table_entries.EntryError):
      table_entries.parse("cidr6", "ipv4", "fd00::/64=fc00::3")

  def test_the_manifest_names_the_value_type(self, tmp_path):
    src = tmp_path / "p.fw"
    src.write_text(_POLICY)
    from fwl import cli
    with pytest.raises(SystemExit) as done:
      cli.main(["compile", str(src), "--bundle", str(tmp_path / "b")])
    assert done.value.code == 0
    import json
    m = json.loads((tmp_path / "b" / "manifest.json").read_text())
    assert m["tables"]["nodes6"]["value"] == "ipv4"
    assert m["tables"]["nodes6"]["kind"] == "cidr6"


class TestTheEmitter:
  """What a tunnel6 zone's objects carry, and what everyone else keeps."""

  def _src(self, zone, hook, policy=_POLICY):
    return emitter.emit(fwl_runner._zone_program(_analyze(policy), zone,
                                                 hook))

  def test_both_families_are_keyed(self):
    c = self._src("overlay", "tc_egress")
    assert "fwl_tun_node6(&ip6->daddr)" in c
    assert "fwl_tun_node(bpf_ntohl(ip->daddr))" in c
    assert c.count("bpf_skb_set_tunnel_key") == 1

  def test_both_families_are_decapsulated(self):
    c = self._src("overlay", "tc_ingress")
    assert "fwl_tun_node6(&ip6->saddr)" in c
    assert "fwl_tun_node(bpf_ntohl(ip->saddr))" in c

  def test_a_tunnel6_only_zone_has_no_ipv4_branch(self):
    policy = _POLICY.replace("tunnel = nodes tunnel6", "tunnel6")
    for hook in ("tc_egress", "tc_ingress"):
      c = self._src("overlay", hook, policy)
      fn = "fwl_tun_out(struct" if hook == "tc_egress" else (
        "fwl_tun_in(struct")
      body = c[c.index(fn):]
      body = body[:body.index("\n}\n")]
      assert "fwl_tun_node6(" in body
      assert "fwl_tun_node(" not in c
      assert "bpf_htons(ETH_P_IP))" not in body

  def test_the_pods_zone_reads_the_ipv6_stamp(self):
    c = self._src("pods", "tc_egress")
    assert "fwl_tun_carried(ctx" in c
    assert "bpf_skb_set_tunnel_key" not in c

  def test_an_ipv4_only_tunnel_zone_is_what_it_was(self):
    # The IPv4 corpus's objects are held byte for byte elsewhere; here,
    # that a zone without tunnel6 keeps the IPv4 templates verbatim.
    policy = _POLICY.replace(" tunnel6 = nodes6", "").replace(
      "ident(pkt.src_ip6, ipcache6, tunnel)", "pkt.endpoint")
    c = self._src("overlay", "tc_egress", policy)
    assert emitter._TUN_OUT_TEMPLATE.format(
      remote_node=ast.IDENT_REMOTE_NODE).split("\n")[3] in c
    assert "fwl_tun_node6" not in c and "ETH_P_IPV6)) {" not in c


class TestTheModel:
  """The interpreter's IPv6 steps, where the corpus cannot reach."""

  _DATA = {
    "nodes6": ["fd00:10:244::/64=172.18.0.2", "fc00::2/128=172.18.0.2",
               "fd00:10:244:1::/64=172.18.0.3", "fc00::3/128=172.18.0.3"],
  }

  def _decl(self, policy=_POLICY):
    return next(e for e in _analyze(policy).endpoints if e.is_tunnel)

  def test_no_key_is_refused(self):
    out = interpreter.decapsulate(
      {"src_ip6": "fd00:10:244:1::20", "dst_ip6": "fd00:10:244::10"},
      self._decl(), self._DATA, None)
    assert out.stat == "no_key"

  def test_the_key_names_the_ipv6_sender(self):
    out = interpreter.decapsulate(
      {"src_ip6": "fd00:10:244:1::20", "dst_ip6": "fd00:10:244::10"},
      self._decl(), self._DATA, {"remote": 0xAC120003, "ident": 300})
    assert (out.stat, out.ident) == ("decapsulated", 300)

  def test_a_tunnel_zone_without_tunnel6_refuses_ipv6(self):
    decl = self._decl(_POLICY.replace(" tunnel6 = nodes6", ""))
    out = interpreter.encapsulate(
      {"src_ip6": "fd00:10:244::10", "dst_ip6": "fd00:10:244:1::20"},
      decl, self._DATA, ())
    assert out.stat == "not_ip"

  def test_a_tagged_ipv6_frame_is_not_carried(self):
    out = interpreter.encapsulate(
      {"src_ip6": "fd00:10:244::10", "dst_ip6": "fd00:10:244:1::20",
       "vlan_id": 5}, self._decl(), self._DATA, ())
    assert out.stat == "not_ip"


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 35
    assert len(_ENCAPSULATED6) >= 8
    assert len(_STAMPED6) >= 4
    assert len(_BAD_SOURCE) >= 2
    assert len(_READS_STAMP) >= 2
    assert len([p for p in _CASES if p.name.startswith("fail_")]) >= 8

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _ENCAPSULATED6, ids=lambda p: p.stem)
  def test_an_interpreter_that_carries_ipv6_as_another_node_goes_red(
      self, monkeypatch, path):
    real = interpreter.tunnel_node

    def wrong(addr, decl, tables, family=4):
      # The IPv6 node map consulted as the IPv4 one: no node for IPv6.
      return real(addr, decl, tables, 4 if family == 6 else family)
    monkeypatch.setattr(interpreter, "tunnel_node", wrong)
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  def test_an_interpreter_that_carries_the_uplinks_host_goes_red(
      self, monkeypatch):
    # IPv6's identity rule: the uplink's record of the node's address
    # (host) is carried as remote-node, never as host.
    real = interpreter._local_endpoint6

    def trusting(addr, endpoints):
      ep = real(addr, endpoints)
      if ep is None or ep.ident != ast.IDENT_HOST:
        return ep
      return dataclasses.replace(ep, ident=7)
    monkeypatch.setattr(interpreter, "_local_endpoint6", trusting)
    path = _DIR / "pass_the_nodes_own_ipv6_is_carried_as_remote_node.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _STAMPED6, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_stamps_ipv6_goes_red(self, monkeypatch,
                                                          path):
    real = interpreter.decapsulate

    def unstamped(*a):
      out = real(*a)
      out.ident = None
      return out
    monkeypatch.setattr(interpreter, "decapsulate", unstamped)
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _BAD_SOURCE, ids=lambda p: p.stem)
  def test_an_interpreter_that_trusts_any_node_goes_red(self, monkeypatch,
                                                        path):
    monkeypatch.setattr(
      interpreter, "decapsulate",
      lambda packet, decl, tables, key: interpreter.TunnelOutcome(
        "decapsulated", None, key["remote"], key["ident"]))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _READS_STAMP, ids=lambda p: p.stem)
  def test_an_interpreter_that_ignores_the_ipv6_stamp_goes_red(
      self, monkeypatch, path):
    real = interpreter.evaluate_full

    def blind(*a, **k):
      k["carried_ident"] = None
      return real(*a, **k)
    monkeypatch.setattr(interpreter, "evaluate_full", blind)
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  # The emitted programs, on a real VXLAN device.

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("path", _ENCAPSULATED6, ids=lambda p: p.stem)
  def test_an_object_that_sets_no_key_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_route_through_tun_out", lambda t: t)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("path", _STAMPED6, ids=lambda p: p.stem)
  def test_an_object_that_never_decapsulates_goes_red(self, monkeypatch,
                                                      path):
    monkeypatch.setattr(emitter, "_TUN_IN_CALL", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # The VNI not the sender's identity.
    ("pass_a_pods_ipv6_to_another_nodes_pod_carries_its_identity",
     "_TUN_OUT46_TAIL", "  key.tunnel_id = id;\n", "  key.tunnel_id = 7;\n"),
    # The node's own IPv6 address carried as the uplink records it.
    ("pass_the_nodes_own_ipv6_is_carried_as_remote_node", "_TUN_OUT46_V6",
     "    if (ep && ep->ident != {host}u) {{", "    if (ep) {{"),
    # The node's own unrecorded IPv6 address not vouched for.
    ("pass_the_nodes_own_ipv6_unrecorded_is_remote_node", "_TUN_OUT46_V6",
     "    }} else if (snode) {{", "    }} else if (0) {{"),
    # The outer destination not the IPv6 destination's node.
    ("pass_the_longest_ipv6_prefix_names_the_node", "_TUN_OUT46_V6",
     "    node = fwl_tun_node6(&ip6->daddr);",
     "    node = 0xAC120003;"),
    # A loop to this very node let through.
    ("pass_an_ipv6_destination_on_this_node_is_not_looped",
     "_TUN_OUT46_TAIL",
     "  if (snode && snode == node) return fwl_tun_drop(FWL_TUN_STAT_LOCAL);",
     ""),
    # A stranger carried.
    ("pass_an_ipv6_stranger_is_not_carried", "_TUN_OUT46_V6",
     "      return fwl_tun_drop(FWL_TUN_STAT_NO_SOURCE);\n",
     "      id = 5;\n"),
    # IPv6 refused although the zone names tunnel6.
    ("pass_a_tunnel6_only_zone_carries_ipv6", "_TUN_OUT46_V6",
     "  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {{",
     "  if (0) {{"),
    # IPv4 carried by a zone that names no IPv4 node map.
    ("pass_ipv4_is_not_carried_by_a_tunnel6_only_zone", "_TUN_OUT46_TAIL",
     "  {{\n    return fwl_tun_drop(FWL_TUN_STAT_NOT_IP);\n  }}\n",
     "  {{\n    node = 0xAC120003; snode = 0; id = 300;\n  }}\n"),
    # A node believed about another node's IPv6 pods.
    ("pass_an_ipv6_source_another_node_holds_is_refused", "_TUN_IN46_TAIL",
     "  if (!snode || snode != key.remote_ipv4)\n"
     "    return fwl_tun_drop(FWL_TUN_STAT_BAD_SOURCE);\n", ""),
    # The IPv6 source checked against nothing.
    ("pass_an_ipv6_source_no_node_holds_is_refused", "_TUN_IN46_V6",
     "    snode = fwl_tun_node6(&ip6->saddr);\n",
     "    snode = key.remote_ipv4;\n"),
    # host accepted from the wire.
    ("pass_host_is_never_accepted_over_ipv6", "_TUN_IN46_TAIL",
     "id == {host}u || ", ""),
    # No stamp on an IPv6 packet.
    ("pass_a_decapsulated_ipv6_packet_is_delivered_with_its_identity",
     "_TUN_IN46_TAIL", "  ctx->mark = fwl_tun_mark(id);\n", ""),
    # The frame left as another host's: the stack drops it.
    ("pass_an_ipv6_packet_for_no_local_pod_goes_to_the_stack_stamped",
     "_TUN_IN46_TAIL",
     "  bpf_skb_change_type(ctx, 0 /* PACKET_HOST */);\n", ""),
  ])
  def test_a_broken_tunnel6_fails_on_bpf(self, monkeypatch, stem, which,
                                         cut, paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(_load(stem)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _READS_STAMP, ids=lambda p: p.stem)
  def test_an_object_whose_ipv6_read_ignores_the_stamp_goes_red(
      self, monkeypatch, path):
    cut = ("  if ((m & FWL_TUN_MARK_MASK) != FWL_TUN_MARK_MAGIC) return 0;"
           "\n")
    text = emitter._TUN_MARK_DECL
    assert text.count(cut) == 1
    monkeypatch.setattr(emitter, "_TUN_MARK_DECL",
                        text.replace(cut, "  return 0;\n"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses


def test_the_ipv4_corpus_is_untouched_by_tunnel6():
  """No case of 35_encap names tunnel6: its objects are IPv4's alone."""
  for path in sorted(_ENCAP4.glob("*.pkt")):
    assert "tunnel6" not in path.read_text()
