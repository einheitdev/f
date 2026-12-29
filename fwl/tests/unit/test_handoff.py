"""Handoff: replies that arrive on an L3 device, handed to the uplink.

`endpoints wg { handoff = uplink }` puts a zone's one, fixed program on
an L3 device -- WireGuard -- where a packet has no Ethernet header. A
packet for the named zone's own address that the zone's reverse
translation holds a mapping for is given an Ethernet header addressed
to that zone's endpoint and redirected into its ingress; everything
else goes on to the stack. These tests hold the language, the emitter
and the model to that (FWL_V04_SPEC.md § Handoff), plant each defect
the `48_handoff` corpus exists to catch and require the corpus to go
red in the oracle the defect is in -- the BPF one on a real TUN device
in a network namespace (`fwl.handoff_oracle`), since BPF_PROG_TEST_RUN
reads every input as an Ethernet frame.
"""
import ipaddress
import json
import re
import struct
from pathlib import Path

import pytest

from fwl import analyzer, bpf_runner, emitter, endpoint_addrs, interpreter
from fwl import handoff_oracle, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "48_handoff"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs root to build the handoff oracle's namespace")

_TABLES = """\
table cluster {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}
table services {
  kind = service
  max = 64
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}
table services6 {
  kind = service6
  max = 64
  backends = svc_backends6
  source = "/var/lib/f/tables/services6.txt"
  writable = true
}
table svc_backends6 {
  kind = backend6
  max = 256
  source = "/var/lib/f/tables/svc_backends6.txt"
  writable = true
}
"""

_UPLINK = (
  "endpoints pods { services = services services6 = services6 }\n"
  "endpoints uplink { services = services services6 = services6 "
  "source_check = off masquerade = cluster snat_remote = on }\n")

_POLICY = (_TABLES + _UPLINK + "endpoints wg { handoff = uplink }\n\n"
           "@tc_ingress(uplink)\nallow\n")

_POLICY4 = _POLICY.replace(" services6 = services6", "")


def _analyze(src: str):
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _load(stem):
  return pkt.load(_DIR / f"{stem}.pkt")


def _where(pred):
  return [p for p in _CASES if p.name.startswith("pass_") and pred(
    pkt.load(p))]


_HANDED = _where(lambda c: c.expected.get("handed_to") not in (None,
                                                               "none"))
_LEFT = _where(lambda c: c.expected.get("handed_to") == "none")
_HANDED6 = [p for p in _HANDED if "ipv6" in p.name]
_HANDED4 = [p for p in _HANDED if p not in _HANDED6]


class TestTheLanguage:
  """The zone attribute, what it refuses, and the block it is given."""

  def test_the_attribute_parses(self):
    p = _analyze(_POLICY)
    wg = next(e for e in p.endpoints if e.name == "wg")
    assert wg.handoff == "uplink" and wg.is_handoff
    assert not wg.source_check
    assert analyzer.handoff_target(p, wg).name == "uplink"

  def test_the_zone_is_given_one_implied_ingress_block(self):
    p = _analyze(_POLICY)
    blocks = [z for z in p.programs if z.zone_name == "wg"]
    assert [(z.hook.kind, z.implied) for z in blocks] == [
      ("tc_ingress", True)]
    assert analyzer.handoff_zone(p, blocks[0]) is not None

  def test_analyzing_twice_gives_one_block(self):
    p = _analyze(_POLICY)
    analyzer.analyze(p)
    assert len([z for z in p.programs if z.zone_name == "wg"]) == 1

  def test_source_check_off_is_accepted(self):
    p = _analyze(_POLICY.replace("{ handoff = uplink }",
                                 "{ handoff = uplink source_check = off }"))
    assert not next(e for e in p.endpoints if e.name == "wg").source_check

  def test_other_zones_hand_nothing_off(self):
    p = _analyze(_POLICY)
    uplink = next(z for z in p.programs if z.zone_name == "uplink")
    assert analyzer.handoff_zone(p, uplink) is None

  @pytest.mark.parametrize("path", [p for p in _CASES
                                    if p.name.startswith("fail_")],
                           ids=lambda p: p.stem)
  def test_each_refusal_says_why(self, path):
    # The runner checks `compile_error_pattern` too; held here by the
    # analyzer alone, so a failure case cannot pass for a reason it was
    # not written for.
    case = pkt.load(path)
    with pytest.raises(FwlException) as err:
      _analyze(case.source_fw)
    # A Python regex, as the runner reads it.
    assert re.search(case.expected["compile_error_pattern"],
                     err.value.error.message), err.value.error.message

  def test_the_unknown_attribute_message_names_it(self):
    with pytest.raises(FwlException, match="handoff"):
      _analyze(_POLICY.replace("{ handoff = uplink }",
                               "{ handof = uplink }"))


class TestTheEmitter:
  """What the handoff zone's one object carries."""

  def _src(self, policy=_POLICY):
    p = fwl_runner._zone_program(_analyze(policy), "wg", "tc_ingress")
    return emitter.emit(p)

  def test_the_object_is_the_fixed_program(self):
    c = self._src()
    body = c[c.index("int fwl_tc_ingress("):]
    assert "fwl_handoff4(ctx)" in body and "fwl_handoff6(ctx)" in body
    assert "bpf_redirect(ifindex, BPF_F_INGRESS)" in c
    assert "bpf_skb_change_head(ctx, sizeof(eth), 0)" in c

  def test_the_zone_handed_to_is_named_by_its_id(self):
    from fwl import log_abi
    assert f"0x{log_abi.zone_id('uplink'):08X}u" in self._src()

  def test_ipv6_only_where_the_zone_handed_to_translates_it(self):
    c = self._src(_POLICY4)
    assert "fwl_handoff6" not in c and "fwl_nat6" not in c
    assert "fwl_handoff4" in c

  def test_the_stats_map_is_shared_and_classified(self):
    kind = emitter._map_kind(emitter.HANDOFF_STATS_MAP)
    assert kind is not None and kind.scope == emitter.MapScope.SHARED

  def test_the_slot_names_are_read_off_the_source(self):
    assert emitter.handoff_stat_names(self._src()) == {
      0: "handed", 1: "failed"}

  def test_the_bundle_shares_the_maps_it_reads(self):
    # `_check_bundle_pinned_maps` runs in emit_bundle: a declaration of
    # fwl_nat, fwl_nat6, fwl_frag or the address maps that differed
    # from the uplink's would fail the compile here.
    files = emitter.emit_bundle(_analyze(_POLICY))
    c = files["wg.tc_ingress.bpf.c"]
    for name in ("fwl_ep_addr4", "fwl_ep_addr6", "fwl_nat", "fwl_nat6",
                 "fwl_frag", "fwl_handoff_stats"):
      assert f"}} {name} SEC" in c, name
    assert "LIBBPF_PIN_BY_NAME" in c

  def test_the_other_objects_are_unchanged(self):
    without = emitter.emit_bundle(_analyze(
      _POLICY.replace("endpoints wg { handoff = uplink }\n", "")))
    with_wg = emitter.emit_bundle(_analyze(_POLICY))
    assert set(with_wg) - set(without) == {"wg.tc_ingress.bpf.c"}
    # The shared header lists every zone; every object is as it was.
    for name, text in without.items():
      if name.endswith(".bpf.c"):
        assert with_wg[name] == text, name

  def test_the_manifest_lists_the_program(self, tmp_path):
    src = tmp_path / "p.fw"
    src.write_text(_POLICY)
    from fwl import cli
    with pytest.raises(SystemExit) as done:
      cli.main(["compile", str(src), "--bundle", str(tmp_path / "b")])
    assert done.value.code == 0
    m = json.loads((tmp_path / "b" / "manifest.json").read_text())
    progs = [p for p in m["endpoints"]["programs"] if p["zone"] == "wg"]
    assert [(p["hook"], p["program"], p["source_check"]) for p in progs] == [
      ("tc_ingress", "fwl_tc_ingress", False)]
    assert "wg" in m["endpoints"]["zones"]
    assert "wg" not in m["endpoints"]["nat"]


class TestTheModel:
  """The interpreter's own step, where the corpus cannot reach."""

  def _run(self, packet, mappings, endpoints):
    p = fwl_runner._zone_program(_analyze(_POLICY), "wg", "tc_ingress")
    nat = interpreter.NatState(mappings=mappings)
    return interpreter.evaluate_full(p, packet, nat=nat,
                                     endpoints=endpoints)

  _EPS = endpoint_addrs.resolve_zones(endpoint_addrs.parse([
    {"ifname": "eth0", "addrs": ["172.18.0.3"], "mac": "02:00:00:00:00:03",
     "host_mac": "02:00:00:00:00:fe", "ident": 1, "zone": "uplink"}]),
    "wg")

  _REPLY = {"ether_type": 0x0800, "proto": "tcp", "src_ip": "10.244.1.20",
            "dst_ip": "172.18.0.3", "src_port": 8080, "dst_port": 61703}

  def test_no_nat_state_hands_nothing(self):
    p = fwl_runner._zone_program(_analyze(_POLICY), "wg", "tc_ingress")
    out = interpreter.evaluate_full(p, self._REPLY, endpoints=self._EPS)
    assert out.action == interpreter.XdpAction.PASS and not out.handed_to

  def test_a_tagged_frame_is_no_bare_packet(self):
    key = ("tcp", 0x0AF40114, 0xAC120003, 8080, 61703)
    out = self._run({**self._REPLY, "vlan_id": 5},
                    {key: ("dnat", 0xCB007105, 51000)}, self._EPS)
    assert out.action == interpreter.XdpAction.PASS

  def test_a_reply_is_handed_to_the_endpoints_interface(self):
    key = ("tcp", 0x0AF40114, 0xAC120003, 8080, 61703)
    out = self._run(self._REPLY, {key: ("dnat", 0xCB007105, 51000)},
                    self._EPS)
    assert out.handed_to == "eth0"
    assert out.output_packet == {"eth_dst": "02:00:00:00:00:fe",
                                 "eth_src": "02:00:00:00:00:03"}


def _ep_entries():
  return endpoint_addrs.resolve_zones(endpoint_addrs.parse([
    {"ifname": "eth0", "addrs": ["172.18.0.3"],
     "mac": "02:42:ac:12:00:03", "host_mac": "02:42:ac:12:00:fe",
     "ident": 1, "zone": "uplink"}]), "wg")


def _nat_seed(proto=6, sport=8080, dport=61703):
  key = (ipaddress.IPv4Address("10.244.1.20").packed
         + ipaddress.IPv4Address("172.18.0.3").packed
         + struct.pack("<HHB", sport, dport, proto) + b"\0" * 3)
  value = (struct.pack("<Q", 1) + ipaddress.IPv4Address(
    "203.0.113.5").packed + struct.pack("<HB", 51000, 2) + b"\0")
  return {"fwl_nat": {key: value}}


@_SKIP_NO_NETNS
class TestTheOracle:
  """The BPF oracle's own reading of the kernel, off the corpus."""

  def _c(self):
    p = fwl_runner._zone_program(_analyze(_POLICY), "wg", "tc_ingress")
    return emitter.emit(p)

  def _reply(self):
    return pkt._build_from_spec(
      'tcp(src_ip="10.244.1.20", dst_ip="172.18.0.3", src_port=8080, '
      'dst_port=61703, ack=true)', None).raw[14:]

  def test_a_bare_reply_is_handed(self):
    out = handoff_oracle.run(self._c(), self._reply(), _nat_seed(),
                             _ep_entries())
    assert out.handed == ["eth0"]
    assert out.action == interpreter.XdpAction.REDIRECT
    assert out.handoff_stats == {"handed": 1}
    assert out.output_packet[14:] == self._reply()

  def test_a_packet_longer_than_its_header_says_is_left(self):
    # Not a bare IP packet: whatever follows the datagram means the
    # program does not see one as WireGuard delivers it.
    out = handoff_oracle.run(self._c(), self._reply() + b"\0" * 6,
                             _nat_seed(), _ep_entries())
    assert out.handed == [] and out.action == interpreter.XdpAction.PASS

  def test_without_the_length_check_it_is_handed(self, monkeypatch):
    # The vacuity of the one above: the check is what keeps it.
    cut = "  if (bpf_ntohs(ip->tot_len) != ctx->len) return TC_ACT_OK;\n"
    text = emitter._HANDOFF_HELPERS_TEMPLATE
    assert text.count(cut) == 1
    monkeypatch.setattr(emitter, "_HANDOFF_HELPERS_TEMPLATE",
                        text.replace(cut, ""))
    out = handoff_oracle.run(self._c(), self._reply() + b"\0" * 6,
                             _nat_seed(), _ep_entries())
    assert out.handed == ["eth0"]

  def test_a_dropped_packet_reads_as_dropped(self, monkeypatch):
    # What tells a packet left to the stack from one dropped is the
    # stack's own input counter.
    cut = "  if (bpf_ntohs(ip->tot_len) != ctx->len) return TC_ACT_OK;\n"
    text = emitter._HANDOFF_HELPERS_TEMPLATE
    monkeypatch.setattr(emitter, "_HANDOFF_HELPERS_TEMPLATE",
                        text.replace(cut, "  return TC_ACT_SHOT;\n"))
    out = handoff_oracle.run(self._c(), self._reply(), {}, _ep_entries())
    assert out.action == interpreter.XdpAction.DROP


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 30
    assert len(_HANDED4) >= 6 and len(_HANDED6) >= 3
    assert len(_LEFT) >= 12
    assert len([p for p in _CASES if p.name.startswith("fail_")]) >= 8

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _HANDED, ids=lambda p: p.stem)
  def test_an_interpreter_that_hands_nothing_goes_red(self, monkeypatch,
                                                      path):
    monkeypatch.setattr(
      interpreter, "evaluate_handoff",
      lambda *a: interpreter.EvalResult(action=interpreter.XdpAction.PASS))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("stem", [
    "pass_a_pods_address_is_not_the_uplinks",
    "pass_an_ipv6_pods_address_is_not_the_uplinks",
  ])
  def test_an_interpreter_that_hands_any_endpoint_goes_red(
      self, monkeypatch, stem):
    monkeypatch.setattr(interpreter, "_local_endpoint",
                        _any_zone(interpreter._local_endpoint))
    monkeypatch.setattr(interpreter, "_local_endpoint6",
                        _any_zone(interpreter._local_endpoint6))
    assert _statuses(fwl_runner.run_case(_load(stem)))[
      "interpreter"] == "fail"

  def test_an_interpreter_that_takes_any_mapping_goes_red(self,
                                                          monkeypatch):
    real = interpreter.evaluate_handoff

    def any_kind(program, packet, decl, nat, endpoints, frags):
      if nat is not None:
        nat = interpreter.NatState(mappings={
          k: ("dnat",) + v[1:] for k, v in nat._reply.items()})
      return real(program, packet, decl, nat, endpoints, frags)
    monkeypatch.setattr(interpreter, "evaluate_handoff", any_kind)
    stem = "pass_a_mapping_that_restores_the_source_is_not_handed"
    assert _statuses(fwl_runner.run_case(_load(stem)))[
      "interpreter"] == "fail"

  def test_an_interpreter_that_reads_an_errors_own_key_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(interpreter, "_handoff_key4",
                        lambda packet, view, dst: (
                          view["proto"], interpreter._ipv4_to_int(
                            view["src_ip"]), dst, 0, 0))
    stem = "pass_an_icmp_error_is_not_read_by_its_own_key"
    assert _statuses(fwl_runner.run_case(_load(stem)))[
      "interpreter"] == "fail"

  # The emitted program, on a real TUN device.

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("path", _HANDED, ids=lambda p: p.stem)
  def test_an_object_that_hands_nothing_goes_red(self, monkeypatch, path):
    cut = "  return bpf_redirect(ifindex, BPF_F_INGRESS);\n"
    text = emitter._HANDOFF_HELPERS_TEMPLATE
    assert text.count(cut) == 1
    monkeypatch.setattr(emitter, "_HANDOFF_HELPERS_TEMPLATE",
                        text.replace(cut, "  return TC_ACT_OK;\n"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("path", _LEFT, ids=lambda p: p.stem)
  def test_an_object_that_drops_what_it_leaves_goes_red(self, monkeypatch,
                                                        path):
    for which in ("_HANDOFF_HELPERS_TEMPLATE", "_HANDOFF6_HELPERS_TEMPLATE",
                  "_HANDOFF_PROG_TEMPLATE"):
      text = getattr(emitter, which)
      monkeypatch.setattr(emitter, which, text.replace(
        "return TC_ACT_OK;", "return TC_ACT_SHOT;"))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_NETNS
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # Out of the interface rather than into it: its stack never sees it.
    ("pass_a_remote_backends_reply_is_handed_to_the_uplink",
     "_HANDOFF_HELPERS_TEMPLATE", "bpf_redirect(ifindex, BPF_F_INGRESS)",
     "bpf_redirect(ifindex, 0)"),
    # Addressed to another host: the interface's stack drops it.
    ("pass_a_remote_backends_reply_is_handed_to_the_uplink",
     "_HANDOFF_HELPERS_TEMPLATE",
     "__builtin_memcpy(eth.h_dest, ep->host_mac, ETH_ALEN);",
     "__builtin_memcpy(eth.h_dest, ep->mac, ETH_ALEN);"),
    # The wrong EtherType: the interface reads it as something else.
    ("pass_a_remote_backends_reply_is_handed_to_the_uplink",
     "_HANDOFF_HELPERS_TEMPLATE",
     "return fwl_handoff_to(ctx, ep, bpf_htons(ETH_P_IP));",
     "return fwl_handoff_to(ctx, ep, bpf_htons(ETH_P_IPV6));"),
    # Any endpoint's address, not the named zone's.
    ("pass_a_pods_address_is_not_the_uplinks", "_HANDOFF_HELPERS_TEMPLATE",
     "  if (!ep || ep->zone != 0x{zone_id:08X}u) return TC_ACT_OK;\n",
     "  if (!ep) return TC_ACT_OK;\n"),
    ("pass_an_ipv6_pods_address_is_not_the_uplinks",
     "_HANDOFF6_HELPERS_TEMPLATE",
     "  if (!ep || ep->zone != 0x{zone_id:08X}u) return TC_ACT_OK;\n",
     "  if (!ep) return TC_ACT_OK;\n"),
    # Any mapping, not one that gives the destination back.
    ("pass_a_mapping_that_restores_the_source_is_not_handed",
     "_HANDOFF_HELPERS_TEMPLATE",
     "  if (!v || v->nat_type != FWL_NAT_DNAT) return TC_ACT_OK;\n"
     "  return fwl_handoff_to(ctx, ep, bpf_htons(ETH_P_IP));",
     "  if (!v) return TC_ACT_OK;\n"
     "  return fwl_handoff_to(ctx, ep, bpf_htons(ETH_P_IP));"),
    # The ports read the wrong way round.
    ("pass_a_remote_backends_reply_is_handed_to_the_uplink",
     "_HANDOFF_HELPERS_TEMPLATE",
     "    k.src_port = bpf_ntohs(ports[0]);\n"
     "    k.dst_port = bpf_ntohs(ports[1]);\n",
     "    k.src_port = bpf_ntohs(ports[1]);\n"
     "    k.dst_port = bpf_ntohs(ports[0]);\n"),
    ("pass_an_ipv6_reply_is_handed", "_HANDOFF6_HELPERS_TEMPLATE",
     "    k.src_port = bpf_ntohs(ports[0]);\n"
     "    k.dst_port = bpf_ntohs(ports[1]);\n",
     "    k.src_port = bpf_ntohs(ports[1]);\n"
     "    k.dst_port = bpf_ntohs(ports[0]);\n"),
    # An error's datagram read the wrong way round.
    ("pass_an_icmp_error_about_a_nodeport_flow_is_handed",
     "_HANDOFF_HELPERS_TEMPLATE",
     "        k.src_port = bpf_ntohs(in.dport);\n"
     "        k.dst_port = bpf_ntohs(in.sport);\n",
     "        k.src_port = bpf_ntohs(in.sport);\n"
     "        k.dst_port = bpf_ntohs(in.dport);\n"),
    # An error about somebody else's datagram.
    ("pass_an_icmp_error_about_another_addresss_datagram_stays",
     "_HANDOFF_HELPERS_TEMPLATE",
     "      if (in.ip.saddr != daddr) return TC_ACT_OK;\n", ""),
    # Any ICMP with a ports-0 mapping, not an echo reply.
    ("pass_an_echo_request_stays", "_HANDOFF_HELPERS_TEMPLATE",
     "    }} else if (h.b[0] != 0) {{", "    }} else if (0) {{"),
    # IPv6 not handed at all.
    ("pass_an_ipv6_reply_is_handed", "_HANDOFF_PROG_TEMPLATE",
     "{v6}", ""),
  ])
  def test_a_broken_handoff_fails_on_bpf(self, monkeypatch, stem, which,
                                         cut, paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(_load(stem)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses


def _any_zone(real):
  """An endpoint lookup whose answer claims the zone handed to."""
  def lookup(addr, endpoints):
    e = real(addr, endpoints)
    if e is None:
      return None
    return endpoint_addrs.Endpoint(e.ifname, e.addrs, e.mac, e.host_mac,
                                   e.ident, "uplink")
  return lookup
