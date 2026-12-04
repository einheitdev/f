"""Forwarding to local endpoints by lookup (IV-A3).

`redirect to <endpoints zone>` in a `@tc_ingress` block delivers an
admitted packet to the local pod that owns its destination address, or
hands it to the stack. These tests hold the analyzer, the emitter, the
manifest, the `.pkt` loader and the interpreter's model to what they
claim, and then plant the defects the `31_endpoint_forward` corpus
exists to catch and require it to go red -- including the one only the
endpoint oracle, which watches which pod's veth the frame arrives on,
can see.
"""
import dataclasses
import ipaddress
import struct
from pathlib import Path

import pytest

from fwl import (
  analyzer, ast, bpf_runner, cli, emitter, endpoint_addrs,
  endpoint_oracle, interpreter, log_abi, parser, pkt,
)
from fwl import runner as fwl_runner
from fwl.errors import FwlException
from fwl.interpreter import XdpAction

_CORPUS = Path(__file__).resolve().parent.parent / "corpus"
_DIR = _CORPUS / "31_endpoint_forward"
_CASES = sorted(_DIR.glob("*.pkt"))

# Cases that deliver: with no endpoints known they must not.
_DELIVERY_CASES = [_DIR / f"{n}.pkt" for n in (
  "pass_delivers_to_the_destination_pod",
  "pass_delivers_to_the_last_pod_listed",
  "pass_delivery_into_a_policed_zone",
  "pass_delivery_into_another_zone",
  "pass_tier2_delivers",
  "pass_split_pipeline_delivers",
  "pass_v6_delivers_with_hop_limit_decremented",
  "pass_ttl_two_is_delivered_with_one",
  "pass_selector_admits_then_delivers",
)]

_UNIT = (
  "zone up = [up0]\n"
  "endpoints pods\n"
  "endpoints vms\n"
  "@xdp(up)\n"
  "allow\n"
  "@tc_ingress(pods)\n"
  "drop if pkt.proto == udp\n"
  "redirect to pods\n"
  "@tc_egress(pods)\n"
  "allow if pkt.proto == tcp\n"
  "default drop\n"
  "@tc_ingress(vms)\n"
  "redirect to vms if pkt.proto == tcp\n"
  "redirect to pods\n"
)

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs root to build the endpoint oracle's namespaces")


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _zone(program: ast.Program, zone: str, hook: str) -> ast.ZoneProgram:
  return next(zp for zp in program.programs
              if zp.zone_name == zone and zp.hook.kind == hook)


class TestTheLanguage:
  """Where `redirect to <endpoints zone>` may be written."""

  def test_tc_ingress_may_deliver(self):
    program = _analyze(_UNIT)
    assert analyzer.endpoint_deliveries(
      _zone(program, "pods", "tc_ingress")) == ["pods"]
    assert analyzer.endpoint_deliveries(
      _zone(program, "vms", "tc_ingress")) == ["vms", "pods"]
    assert analyzer.endpoint_deliveries(
      _zone(program, "pods", "tc_egress")) == []

  def test_the_declarations_carry_their_hooks(self):
    by_name = {e.name: e for e in _analyze(_UNIT).endpoints}
    assert by_name["pods"].hooks == ("tc_egress", "tc_ingress")
    assert by_name["pods"].polices_delivery
    assert by_name["vms"].hooks == ("tc_ingress",)
    assert not by_name["vms"].polices_delivery

  @pytest.mark.parametrize("src,needle", [
    # From XDP: the uplink -> pod path is the stack's in this version.
    ("zone up = [u0]\nendpoints pods\n@xdp(up)\nredirect to pods\n",
     "@tc_egress program"),
    # From tc_egress: the packet is already being delivered.
    ("endpoints pods\n@tc_egress(pods)\nredirect to pods\n",
     "ingress hook"),
    # A listed zone from tc: still the devmap's, which tc has not.
    ("zone up = [u0]\nendpoints pods\n@xdp(up)\nallow\n"
     "@tc_ingress(pods)\nredirect to up\n", "devmap"),
    # Tier 2 is checked the same way.
    ("endpoints pods\n@tc_egress(pods)\ndef f(pkt):\n  redirect to pods\n",
     "ingress hook"),
  ])
  def test_what_cannot_deliver_is_refused(self, src, needle):
    with pytest.raises(FwlException) as exc:
      _analyze(src)
    assert needle in exc.value.error.message

  def test_an_undeclared_zone_is_still_an_undeclared_zone(self):
    with pytest.raises(FwlException) as exc:
      _analyze("zone up = [u0]\nendpoints pods\n@xdp(up)\nallow\n"
               "@tc_ingress(pods)\nredirect to nowhere\n")
    assert "nowhere" in exc.value.error.message


class TestTheEmitter:
  """What a delivering object holds, and what nothing else does."""

  def _bundle(self):
    return emitter.emit_bundle(_analyze(_UNIT))

  def test_a_policed_zone_is_delivered_through_its_egress_hook(self):
    src = self._bundle()["pods.tc_ingress.bpf.c"]
    zid = log_abi.zone_id("pods")
    assert f"fwl_ep_deliver(ctx, 0x{zid:08X}u, 0)" in src

  def test_an_unpoliced_zone_is_delivered_into_the_pod(self):
    src = self._bundle()["vms.tc_ingress.bpf.c"]
    vid = log_abi.zone_id("vms")
    pid = log_abi.zone_id("pods")
    # vms has no @tc_egress: redirect_peer. pods has one: bpf_redirect.
    assert f"fwl_ep_deliver(ctx, 0x{vid:08X}u, 1)" in src
    assert f"fwl_ep_deliver(ctx, 0x{pid:08X}u, 0)" in src

  def test_the_address_maps_are_shared_and_pinned(self):
    files = self._bundle()
    for stem in ("pods.tc_ingress", "vms.tc_ingress"):
      src = files[f"{stem}.bpf.c"]
      for name in (emitter.EP_ADDR_MAP4, emitter.EP_ADDR_MAP6,
                   emitter.EP_STATS_MAP):
        assert f"}} {name} SEC" in src
      assert src.count("LIBBPF_PIN_BY_NAME") >= 3
    assert emitter.EP_ADDR_MAP4 in emitter.shared_pinned_map_names(files)

  def test_nothing_that_does_not_deliver_carries_them(self):
    files = self._bundle()
    for name in ("up.bpf.c", "pods.tc_egress.bpf.c"):
      assert "fwl_ep_" not in files[name]
      assert "bpf_redirect_peer" not in files[name]

  def test_the_xdp_object_is_unchanged_by_endpoints(self):
    with_ep = self._bundle()["up.bpf.c"]
    without = emitter.emit_bundle(_analyze(
      "zone up = [up0]\n@xdp(up)\nallow\n"))["up.bpf.c"]
    assert with_ep == without

  def test_a_delivery_creates_conntrack_state_like_an_allow(self):
    src = emitter.emit(_analyze(
      "endpoints pods\n@tc_ingress(pods)\n"
      "redirect to pods if conntrack(pkt).state == established\n"
      "redirect to pods if pkt.proto == tcp and pkt.dst_port == 80\n"
      "default drop\n"))
    body = src[src.index("int fwl_tc_ingress("):]
    assert body.count("bpf_map_update_elem(&conntrack") == 2

  def test_an_xdp_redirect_does_not(self):
    src = emitter.emit(_analyze(
      "zone a = [a0]\nzone b = [b0]\n@xdp(a)\n"
      "redirect to b if conntrack(pkt).state == established\n"
      "default drop\n"))
    body = src[src.index("int fwl_prog("):]
    assert "bpf_map_update_elem(&conntrack" not in body

  def test_the_stat_names_are_read_off_the_source(self):
    src = self._bundle()["pods.tc_ingress.bpf.c"]
    assert emitter.endpoint_stat_names(src) == {
      0: "delivered", 1: "miss", 2: "ttl", 3: "not_ip"}

  def test_the_manifest_names_the_address_maps(self):
    program = _analyze(_UNIT)
    meta = cli._manifest_endpoints(program, {})
    assert meta["addr_maps"] == {"v4": emitter.EP_ADDR_MAP4,
                                 "v6": emitter.EP_ADDR_MAP6,
                                 "stats": emitter.EP_STATS_MAP,
                                 "guard": emitter.EP_GUARD_MAP}
    assert meta["addr_max"] == emitter.EP_ADDR_MAP_MAX
    by = {(p["zone"], p["hook"]): p for p in meta["programs"]}
    assert by[("vms", "tc_ingress")]["delivers"] == ["vms", "pods"]
    assert by[("pods", "tc_egress")]["delivers"] == []

  def test_no_delivery_no_address_maps(self):
    # Neither delivery nor a source check: nothing reads an address.
    meta = cli._manifest_endpoints(_analyze(
      "endpoints pods { source_check = off }\n@tc_ingress(pods)\nallow\n"),
      {})
    assert meta["addr_maps"] is None
    assert meta["source_check"] == []

  def test_a_source_check_alone_names_the_maps_and_no_tally(self):
    meta = cli._manifest_endpoints(
      _analyze("endpoints pods\n@tc_ingress(pods)\nallow\n"), {})
    assert meta["addr_maps"] == {"v4": emitter.EP_ADDR_MAP4,
                                 "v6": emitter.EP_ADDR_MAP6,
                                 "stats": None,
                                 "guard": emitter.EP_GUARD_MAP}
    assert meta["source_check"] == ["pods"]


class TestTheEndpointTable:
  """The `.pkt` `endpoints:` block, and its encoding into the maps."""

  _ONE = [{"ifname": "vapi", "addrs": ["10.244.0.20", "fd00::20"],
           "mac": "02:00:00:00:02:02", "host_mac": "02:00:00:00:02:01",
           "ident": 2000}]

  def test_parse(self):
    (ep,) = endpoint_addrs.parse(self._ONE)
    assert ep.addrs == (ipaddress.ip_address("10.244.0.20"),
                        ipaddress.ip_address("fd00::20"))
    assert ep.zone is None
    (ep,) = endpoint_addrs.resolve_zones((ep,), "pods")
    assert ep.zone == "pods"

  @pytest.mark.parametrize("change", [
    {"ifname": "Bad Name"}, {"mac": "nope"}, {"ident": 0},
    {"addrs": ["10.0.0.1", "10.0.0.2"]}, {"addrs": []},
    {"addr": "10.0.0.1"}, {"colour": "blue"},
  ])
  def test_what_it_refuses(self, change):
    with pytest.raises(ValueError):
      endpoint_addrs.parse([{**self._ONE[0], **change}])

  def test_two_owners_of_one_address_are_refused(self):
    two = [self._ONE[0], {**self._ONE[0], "ifname": "vb",
                          "mac": "02:00:00:00:09:02",
                          "host_mac": "02:00:00:00:09:01"}]
    with pytest.raises(ValueError, match="already"):
      endpoint_addrs.parse(two)

  def test_the_value_is_the_emitted_struct(self):
    (ep,) = endpoint_addrs.resolve_zones(
      endpoint_addrs.parse(self._ONE), "pods")
    value = endpoint_addrs.encode_value(7, ep)
    # 24 bytes, as `struct fwl_ep_addr` and include/f/types.h say.
    assert len(value) == 24
    assert struct.unpack_from("<III", value) == (
      7, 2000, log_abi.zone_id("pods"))
    assert value[12:18] == bytes.fromhex("020000000202")
    assert value[18:24] == bytes.fromhex("020000000201")

  def test_the_keys_are_network_order(self):
    (ep,) = endpoint_addrs.parse(self._ONE)
    maps = endpoint_addrs.map_entries((ep,), lambda _: 9, "v4", "v6")
    assert list(maps["v4"]) == [bytes([10, 244, 0, 20])]
    assert list(maps["v6"]) == [ipaddress.ip_address("fd00::20").packed]


class TestTheInterpretersModel:
  """`interpreter.deliver_to_endpoint`, on its own."""

  _EPS = endpoint_addrs.resolve_zones(endpoint_addrs.parse([
    {"ifname": "va", "addr": "10.0.0.1", "mac": "02:00:00:00:00:a2",
     "host_mac": "02:00:00:00:00:a1", "ident": 1},
    {"ifname": "vb", "addr": "fd00::2", "mac": "02:00:00:00:00:b2",
     "host_mac": "02:00:00:00:00:b1", "ident": 2, "zone": "other"},
  ]), "pods")

  def test_a_hit_is_rewritten_as_a_router_would(self):
    out = interpreter.deliver_to_endpoint(
      {"dst_ip": "10.0.0.1", "ttl": 9}, self._EPS, "pods")
    assert out.action is XdpAction.REDIRECT
    assert out.delivered_to == "va"
    assert out.rewrite == {"eth_dst": "02:00:00:00:00:a2",
                           "eth_src": "02:00:00:00:00:a1", "ttl": 8}
    assert out.stats == {"delivered": 1}

  @pytest.mark.parametrize("packet,stat", [
    ({"dst_ip": "10.0.0.9"}, "miss"),
    ({"dst_ip": "10.0.0.1", "ttl": 1}, "ttl"),
    ({"dst_ip": "10.0.0.1", "vlan_id": 5}, "not_ip"),
    ({"ether_type": 0x0806}, "not_ip"),
    # vb's address, but vb is not a `pods` endpoint.
    ({"dst_ip6": "fd00::2"}, "miss"),
  ])
  def test_everything_else_is_the_stacks(self, packet, stat):
    out = interpreter.deliver_to_endpoint(packet, self._EPS, "pods")
    assert out.action is XdpAction.PASS
    assert out.delivered_to is None
    assert out.stats == {stat: 1}

  def test_v6_decrements_the_hop_limit(self):
    out = interpreter.deliver_to_endpoint(
      {"dst_ip6": "fd00::2"}, self._EPS, "other")
    assert out.rewrite["hop_limit"] == 63


class TestTheCaseFormat:
  """What an endpoints case may and may not say."""

  _HEAD = ('name: "x"\nsource_fw: |\n  endpoints pods\n'
           "  @tc_ingress(pods)\n  redirect to pods\n")
  _EPS = ("endpoints:\n  - {ifname: va, addr: \"10.0.0.1\", "
          "mac: \"02:00:00:00:00:a2\", host_mac: \"02:00:00:00:00:a1\", "
          "ident: 1}\n")

  def _load(self, tmp_path, text):
    path = tmp_path / "c.pkt"
    path.write_text(text)
    return pkt.load(path)

  def test_a_case_names_its_endpoints(self, tmp_path):
    case = self._load(tmp_path, self._HEAD + "hook: tc_ingress\n" + self._EPS
                      + "test_packet:\n  builder: tcp(dst_ip=\"10.0.0.1\")\n"
                      "expected:\n  bpf_action: redirect\n"
                      "  delivered_to: va\n")
    assert [e.ifname for e in case.endpoints] == ["va"]

  @pytest.mark.parametrize("hook,extra", [
    # Only a @tc_ingress block delivers.
    ("tc_egress", ""),
    ("xdp", ""),
  ])
  def test_an_endpoints_block_needs_a_tc_ingress_case(
    self, tmp_path, hook, extra
  ):
    with pytest.raises(ValueError, match="tc_ingress"):
      self._load(tmp_path, self._HEAD + f"hook: {hook}\n" + self._EPS
                 + "test_packet:\n  builder: tcp()\n"
                 "expected:\n  bpf_action: allow\n" + extra)

  @pytest.mark.parametrize("key", ["delivered_to: va", "endpoint_stats: {}"])
  def test_a_delivery_assertion_needs_endpoints(self, tmp_path, key):
    with pytest.raises(ValueError, match="endpoints"):
      self._load(tmp_path, self._HEAD + "hook: tc_ingress\n"
                 "test_packet:\n  builder: tcp()\n"
                 f"expected:\n  bpf_action: allow\n  {key}\n")

  def test_a_sequence_cannot_assert_the_tally(self, tmp_path):
    with pytest.raises(ValueError, match="single-packet"):
      self._load(tmp_path, self._HEAD + "hook: tc_ingress\n" + self._EPS
                 + "sequence:\n  - builder: tcp()\n    expected: "
                 "{bpf_action: allow, endpoint_stats: {}}\n")

  def test_ttl_and_hop_limit_are_builder_fields(self):
    assert pkt.build_packet(pkt.parse_builder(
      'tcp(dst_ip="10.0.0.1", ttl=3)')).raw[22] == 3
    assert pkt.build_packet(pkt.parse_builder(
      'udp6(dst_ip="fd00::1", hop_limit=2)')).raw[21] == 2

  def test_tc_act_redirect_is_a_redirect(self):
    assert bpf_runner.tc_verdict(7) is XdpAction.REDIRECT


class TestTheCorpusIsNotVacuous:
  """Plant the defect: take what the case depends on away, require red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 20
    assert len(list(_DIR.glob("seq_*.pkt"))) >= 3

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  @pytest.mark.parametrize("path", _DELIVERY_CASES, ids=lambda p: p.stem)
  def test_with_no_endpoints_nothing_is_delivered(self, path):
    case = dataclasses.replace(pkt.load(path), endpoints=())
    statuses = _statuses(fwl_runner.run_case(case))
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

  def test_without_a_delivery_model_the_interpreter_goes_red(
    self, monkeypatch
  ):
    # An interpreter that took the verdict for the delivery -- the
    # redirect, and nothing about where it went or what it looked like.
    monkeypatch.setattr(
      interpreter, "deliver_to_endpoint",
      lambda packet, eps, zone: interpreter.DeliveryOutcome(
        XdpAction.REDIRECT, delivered_to=None))
    for stem in ("pass_delivers_to_the_destination_pod",
                 "pass_non_endpoint_destination_goes_to_the_stack"):
      result = fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt"))
      assert _statuses(result)["interpreter"] == "fail", stem

  @_SKIP_NO_BPF
  def test_the_wrong_pods_interface_is_seen_only_by_the_endpoint_oracle(
    self, monkeypatch
  ):
    # The defect test-run cannot see: each endpoint's addresses filed
    # under the NEXT endpoint's ifindex, MACs untouched. The frame is
    # re-addressed to the right pod and handed to the wrong veth.
    monkeypatch.setattr(endpoint_oracle, "PLANT_IFINDEX_ROTATION", 1)
    path = _DIR / "pass_delivers_to_the_destination_pod.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,cut", [
    # The TTL left alone: the output frame says 64.
    ("pass_delivers_to_the_destination_pod", "    ip->ttl--;\n"),
    # The hop limit left alone.
    ("pass_v6_delivers_with_hop_limit_decremented",
     "    ip6->hop_limit--;\n"),
    # The MACs left alone: the pod's stack would discard the frame.
    ("pass_delivers_to_the_destination_pod",
     "  __builtin_memcpy(eth->h_dest, ep->mac, ETH_ALEN);\n"),
    # No zone check: a `pods` redirect delivers to a VM.
    ("pass_another_zones_endpoint_is_not_delivered",
     " || ep->zone != zone"),
    # The TTL guard gone: a dying packet is delivered.
    ("pass_ttl_one_goes_to_the_stack", "    if (ip->ttl <= 1) {\n"
     "      fwl_ep_stat(FWL_EP_STAT_TTL);\n      return TC_ACT_OK;\n"
     "    }\n"),
  ])
  def test_a_broken_delivery_fails_on_bpf(self, monkeypatch, stem, cut):
    assert cut in emitter._EP_HELPERS
    monkeypatch.setattr(emitter, "_EP_HELPERS",
                        emitter._EP_HELPERS.replace(cut, "", 1))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  def test_a_delivery_that_opens_no_flow_goes_red(self, monkeypatch):
    # The interpreter's half: a delivery that does not create state.
    path = _DIR / "seq_delivery_opens_a_conntrack_flow.pkt"
    real = interpreter.ConntrackTable.create

    def create_but_not_for_delivery(self, packet, v6=False, hook=None):
      # The delivered SYN is the only packet that may open the flow.
      if packet.get("syn"):
        return None
      return real(self, packet, v6, hook)

    monkeypatch.setattr(interpreter.ConntrackTable, "create",
                        create_but_not_for_delivery)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.skipif(
    not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
  def test_an_emitted_delivery_that_opens_no_flow_goes_red(
    self, monkeypatch
  ):
    # The emitter's half: no conntrack insert before the delivery.
    real = emitter._emit_rule

    def no_create(*args, **kwargs):
      kwargs["redirect_create"] = ""
      if len(args) > 6:
        args = args[:6]
      return real(*args, **kwargs)

    monkeypatch.setattr(emitter, "_emit_rule", no_create)
    path = _DIR / "seq_delivery_opens_a_conntrack_flow.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses
