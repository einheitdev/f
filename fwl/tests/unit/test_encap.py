"""Encapsulation: a tunnel zone's key, its decapsulation, and the stamp.

`endpoints overlay { tunnel = nodes }` puts a zone's programs on a
collect_md VXLAN device: its @tc_egress gives every packet the stack
routes into the device a key (the node holding the destination, the
sender's identity as the VNI), and its @tc_ingress checks what the
device decapsulated and stamps the identity it carried on the skb, where
`ident(pkt.src_ip, t, tunnel)` reads it. These tests hold the language,
the emitter and the model to that (FWL_V04_SPEC.md § Encapsulation),
plant each defect the `35_encap` corpus exists to catch and require the
corpus to go red in the oracle the defect is in -- the BPF ones on a
real VXLAN device in a network namespace (`fwl.tunnel_oracle`), since
neither key exists under BPF_PROG_TEST_RUN.
"""
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, parser
from fwl import pkt, table_entries
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "35_encap"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs root to build the tunnel's namespaces")

_POLICY = """\
table nodes {
  kind = cidr4
  value = ipv4
  max = 64
  source = "/var/lib/f/tables/nodes.txt"
  writable = true
}
table ipcache {
  kind = cidr4
  value = ident
  max = 64
  source = "/var/lib/f/tables/ipcache.txt"
  writable = true
}
endpoints pods
endpoints overlay { tunnel = nodes }

@tc_ingress(overlay)
redirect to pods

@tc_egress(pods)
drop if ident(pkt.src_ip, ipcache, tunnel) == 400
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
_STAMPED = _where(lambda c: c.tunnel_key is not None
                  and c.expected.get("carried_ident") not in (None, "none"))
_BAD_SOURCE = _where(
  lambda c: (c.expected.get("tunnel_stats") or {}).get("bad_source"))
_READS_STAMP = _where(lambda c: c.carried_ident is not None)
_TO_STACK = [_DIR / f"{s}.pkt" for s in (
  "pass_a_packet_for_no_local_pod_goes_to_the_stack_stamped",
  "pass_an_expiring_ttl_goes_to_the_stack_stamped",
)]


class TestTheLanguage:
  """The zone attribute, the value type and the third argument."""

  def test_the_attribute_parses_and_binds(self):
    p = _analyze(_POLICY)
    overlay = next(e for e in p.endpoints if e.name == "overlay")
    assert overlay.tunnel.resolved == "nodes"
    assert overlay.tunnel.value == "ipv4"
    assert not overlay.source_check
    pods = next(e for e in p.endpoints if e.name == "pods")
    assert pods.tunnel is None and pods.source_check

  def test_a_tunnel_zone_gets_both_hooks(self):
    p = _analyze(_POLICY)
    hooks = {(z.zone_name, z.hook.kind) for z in p.programs}
    assert ("overlay", "tc_egress") in hooks
    assert ("overlay", "tc_ingress") in hooks

  def test_source_check_off_is_accepted(self):
    p = _analyze(_POLICY.replace("{ tunnel = nodes }",
                                 "{ tunnel = nodes source_check = off }"))
    assert analyzer.tunnel_zone(p, p.programs[0]) is not None

  def test_the_third_argument_is_carried(self):
    p = _analyze(_POLICY)
    reads = [c for z in p.programs for c in analyzer.carried_reads(z)]
    assert len(reads) == 1 and reads[0].carried

  def test_a_helper_may_not_read_the_stamp(self):
    with pytest.raises(FwlException, match="helper def"):
      _analyze(_POLICY.replace(
        "@tc_ingress(overlay)\n",
        "def h(pkt):\n"
        "  if ident(pkt.src_ip, ipcache, tunnel) == 1:\n"
        "    drop\n\n@tc_ingress(overlay)\n"))

  def test_an_address_value_is_four_bytes_host_order(self):
    e = table_entries.parse("cidr4", "ipv4", "10.244.1.0/24=172.18.0.3")
    assert e.value == 0xAC120003
    want = (0xAC120003).to_bytes(4, "little")
    assert table_entries.value_bytes(e) == want
    assert table_entries.text("cidr4", e, "ipv4") == (
      "10.244.1.0/24=172.18.0.3")

  def test_an_address_value_of_zero_is_refused(self):
    with pytest.raises(table_entries.EntryError, match="miss"):
      table_entries.parse("cidr4", "ipv4", "10.0.0.0/8=0.0.0.0")

  def test_an_identity_where_an_address_belongs_is_refused(self):
    with pytest.raises(table_entries.EntryError, match="IPv4"):
      table_entries.parse("cidr4", "ipv4", "10.0.0.0/8=7")


class TestTheEmitter:
  """What each object of a tunnel zone carries, and in what order."""

  def _src(self, zone, hook):
    p = fwl_runner._zone_program(_analyze(_POLICY), zone, hook)
    return emitter.emit(p)

  def test_ingress_decapsulates_before_the_rules(self):
    c = self._src("overlay", "tc_ingress")
    assert "bpf_skb_get_tunnel_key" in c
    body = c[c.index("int fwl_tc_ingress("):]
    assert body.index("fwl_tun_in(ctx)") < body.index("fwl_redirect_pods")

  def test_every_egress_pass_goes_through_the_key(self):
    c = self._src("overlay", "tc_egress")
    body = c[c.index("int fwl_tc_egress("):]
    assert "return TC_ACT_OK;" not in body
    assert "fwl_tun_out(ctx)" in body
    assert "bpf_skb_set_tunnel_key" in c

  def test_the_pods_zone_reads_the_stamp_and_sets_no_key(self):
    c = self._src("pods", "tc_egress")
    assert "fwl_tun_carried(ctx" in c
    assert "bpf_skb_set_tunnel_key" not in c
    assert "fwl_tun_stats" not in c

  def test_the_mark_encoding_matches(self):
    # The C and the oracles' encoder agree on every bit of the stamp.
    c = self._src("overlay", "tc_ingress")
    assert f"0x{emitter.TUN_MARK_MAGIC:08X}u" in c
    for ident in (2, 300, 0x123456, 0xFFFFFF):
      m = emitter.tunnel_mark(ident)
      assert m & emitter.TUN_MARK_MASK == emitter.TUN_MARK_MAGIC
      # kube-proxy's bits are left free.
      assert m & 0xF000 == 0
      assert fwl_runner._carried_of(m | 0x4000) == ident

  def test_the_stats_map_is_shared_and_classified(self):
    kind = emitter._map_kind("fwl_tun_stats")
    assert kind is not None and kind.scope == emitter.MapScope.SHARED

  def test_the_slot_names_are_read_off_the_source(self):
    names = emitter.tun_stat_names(self._src("overlay", "tc_egress"))
    assert names[0] == "encapsulated" and "bad_source" in names.values()

  def test_a_zone_without_a_tunnel_carries_none_of_it(self):
    p = _analyze("endpoints pods\n@tc_egress(pods)\nallow\n")
    c = emitter.emit(fwl_runner._zone_program(p, "pods", "tc_egress"))
    assert "fwl_tun" not in c

  def test_the_manifest_names_the_value_type(self, tmp_path):
    src = tmp_path / "p.fw"
    src.write_text(_POLICY)
    from fwl import cli
    with pytest.raises(SystemExit) as done:
      cli.main(["compile", str(src), "--bundle", str(tmp_path / "b")])
    assert done.value.code == 0
    import json
    m = json.loads((tmp_path / "b" / "manifest.json").read_text())
    assert m["tables"]["nodes"]["value"] == "ipv4"


class TestTheModel:
  """The interpreter's own steps, where the corpus cannot reach."""

  def _decl(self):
    p = _analyze(_POLICY)
    return next(e for e in p.endpoints if e.tunnel is not None)

  _TABLES = {"nodes": ["10.244.1.0/24=172.18.0.3", "172.18.0.3/32=172.18.0.3"]}

  def test_no_key_is_refused(self):
    # Unreachable on a real device, which always builds a key.
    out = interpreter.decapsulate(
      {"src_ip": "10.244.1.20", "dst_ip": "10.244.0.10"}, self._decl(),
      self._TABLES, None)
    assert out.stat == "no_key" and out.action == interpreter.XdpAction.DROP

  def test_the_key_names_the_sender(self):
    out = interpreter.decapsulate(
      {"src_ip": "10.244.1.20", "dst_ip": "10.244.0.10"}, self._decl(),
      self._TABLES, {"remote": 0xAC120003, "ident": 300})
    assert (out.stat, out.ident) == ("decapsulated", 300)


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 40
    assert len(_ENCAPSULATED) >= 8
    assert len(_STAMPED) >= 5
    assert len(_BAD_SOURCE) >= 2
    assert len(_READS_STAMP) >= 3
    assert len([p for p in _CASES if p.name.startswith("fail_")]) >= 8

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _ENCAPSULATED, ids=lambda p: p.stem)
  def test_an_interpreter_that_carries_host_goes_red(self, monkeypatch,
                                                     path):
    real = interpreter.encapsulate

    def wrong(*a):
      out = real(*a)
      out.ident = ast.IDENT_HOST
      return out
    monkeypatch.setattr(interpreter, "encapsulate", wrong)
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _STAMPED, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_stamps_goes_red(self, monkeypatch,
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
  def test_an_interpreter_that_ignores_the_stamp_goes_red(self, monkeypatch,
                                                          path):
    real = interpreter.evaluate_full

    def blind(*a, **k):
      k["carried_ident"] = None
      return real(*a, **k)
    monkeypatch.setattr(interpreter, "evaluate_full", blind)
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  # The emitted programs, on a real VXLAN device (or, for the stamp a
  # pod's policy reads, BPF_PROG_TEST_RUN with a mark).

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("path", _ENCAPSULATED, ids=lambda p: p.stem)
  def test_an_object_that_sets_no_key_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_route_through_tun_out", lambda t: t)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("path", _STAMPED, ids=lambda p: p.stem)
  def test_an_object_that_never_decapsulates_goes_red(self, monkeypatch,
                                                      path):
    monkeypatch.setattr(emitter, "_TUN_IN_CALL", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # The VNI not the sender's identity: what the receiver judges by.
    ("pass_a_pod_to_another_nodes_pod_carries_its_identity",
     "_TUN_OUT_TEMPLATE", "  key.tunnel_id = id;\n",
     "  key.tunnel_id = 7;\n"),
    # The node's own traffic carried as the uplink records it, host.
    ("pass_the_nodes_own_traffic_is_carried_as_remote_node",
     "_TUN_OUT_TEMPLATE", "  if (snode && snode == src) {{",
     "  if (0) {{"),
    # The outer destination not the destination's node.
    ("pass_the_longest_prefix_names_the_node", "_TUN_OUT_TEMPLATE",
     "  key.remote_ipv4 = node;\n", "  key.remote_ipv4 = 0xAC120003;\n"),
    # A loop to this very node let through.
    ("pass_a_destination_on_this_node_is_not_looped", "_TUN_OUT_TEMPLATE",
     "  if (snode && snode == node) return fwl_tun_drop(FWL_TUN_STAT_LOCAL);",
     ""),
    # A sender this node cannot vouch for carried as world.
    ("pass_a_strangers_packet_is_not_carried", "_TUN_OUT_TEMPLATE",
     "    if (!ep) return fwl_tun_drop(FWL_TUN_STAT_NO_SOURCE);\n"
     "    id = ep->ident;\n",
     "    id = ep ? ep->ident : 5;\n"),
    # A node believed about another node's pods.
    ("pass_a_source_another_node_holds_is_refused", "_TUN_IN_TEMPLATE",
     "  if (!snode || snode != key.remote_ipv4)\n"
     "    return fwl_tun_drop(FWL_TUN_STAT_BAD_SOURCE);\n", ""),
    # host accepted from the wire.
    ("pass_host_is_never_accepted_from_a_tunnel", "_TUN_IN_TEMPLATE",
     "id == {host}u || ", ""),
    # No stamp: the identity is lost at the device.
    ("pass_a_decapsulated_packet_is_delivered_with_its_identity",
     "_TUN_IN_TEMPLATE", "  ctx->mark = fwl_tun_mark(id);\n", ""),
    # The frame left as another host's: the stack drops it.
    ("pass_a_packet_for_no_local_pod_goes_to_the_stack_stamped",
     "_TUN_IN_TEMPLATE",
     "  bpf_skb_change_type(ctx, 0 /* PACKET_HOST */);\n", ""),
  ])
  def test_a_broken_tunnel_fails_on_bpf(self, monkeypatch, stem, which, cut,
                                        paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(_load(stem)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _READS_STAMP, ids=lambda p: p.stem)
  def test_an_object_that_ignores_the_stamp_goes_red(self, monkeypatch,
                                                     path):
    cut = ("  if ((m & FWL_TUN_MARK_MASK) != FWL_TUN_MARK_MAGIC) return 0;"
           "\n")
    text = emitter._TUN_MARK_DECL
    assert text.count(cut) == 1
    monkeypatch.setattr(emitter, "_TUN_MARK_DECL",
                        text.replace(cut, "  return 0;\n"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_oracle_that_stamps_nothing_goes_red(self, monkeypatch):
    # The BPF oracle's own seam: a mark it does not set reads as none.
    monkeypatch.setattr(emitter, "tunnel_mark", lambda ident: 0)
    path = _DIR / "pass_a_pods_policy_reads_the_carried_identity.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))["bpf"] == "fail"
