"""A redirect into a zone of several interfaces leaves the right one.

The defect (f-knowlege-base finding 2026-08-16-multi-iface-destination-
zone-redirect-only-uses-first-iface): the emitter looked up devmap slot
0 and redirected to slot 0, while the daemon fills slots 0..n-1. A route
out a zone's second interface read as `off_zone` and left through the
first, with the MACs it arrived with; a bridged frame only ever reached
the first. These tests pin each half of the fix where it lives — the
emitted C, the interpreter's forwarding model, the `.pkt` topology
format — and the corpus under tests/corpus/28_zone_egress runs both
oracles end to end, the BPF one inside a real network namespace.
"""
import ipaddress
import textwrap

import pytest
import yaml

from fwl import (analyzer, bpf_runner, emitter, interpreter, netns_oracle,
                 parser, pkt, runner)
from fwl import topology as topo
from fwl.errors import FwlException
from fwl.interpreter import XdpAction

WL = "zone wan = [wan0]\nzone lan = [lan0, lan1]\n"


def _emit(text):
  return emitter.emit(analyzer.analyze(parser.parse(text)))


def _redirect_fn(c, zone):
  """The body of `fwl_redirect_<zone>` in emitted C."""
  start = c.index(f"static __always_inline int fwl_redirect_{zone}(")
  return c[start:c.index("\n}\n", start)]


# --------------------------------------------------------------------
class TestEmittedRedirect:
  """The shape of the emitted redirect, read straight off the C."""

  def test_routed_frame_uses_the_slot_the_fib_chose(self):
    """The anti-check the finding asked for: never slot 0 by default."""
    fn = _redirect_fn(_emit(WL + "@xdp(wan)\nredirect to lan\n"), "lan")
    assert "bpf_redirect_map(&fwl_devmap_lan, _rs, 0)" in fn
    assert "bpf_redirect_map(&fwl_devmap_lan, 0, 0)" not in fn

  def test_membership_scans_every_declared_slot(self):
    """lan declares two interfaces, so the FIB egress is matched on 2."""
    fn = _redirect_fn(_emit(WL + "@xdp(wan)\nredirect to lan\n"), "lan")
    assert "fwl_route_l2(ctx, &fwl_devmap_lan, 2, &_rs)" in fn

  def test_bridged_frame_floods_a_multi_interface_zone(self):
    fn = _redirect_fn(_emit(WL + "@xdp(wan)\nredirect to lan\n"), "lan")
    assert ("bpf_redirect_map(&fwl_devmap_lan, 0, "
            "BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS)") in fn

  def test_single_interface_zone_keeps_its_exact_bridged_form(self):
    """No flags: a one-port hairpin must still go back out that port."""
    fn = _redirect_fn(_emit(WL + "@xdp(lan)\nredirect to wan\n"), "wan")
    assert "bpf_redirect_map(&fwl_devmap_wan, 0, 0)" in fn
    assert "BPF_F_BROADCAST" not in fn
    assert "fwl_route_l2(ctx, &fwl_devmap_wan, 1, &_rs)" in fn

  def test_no_neigh_record_matches_any_member(self):
    """The neighbour wish list is bounded by zone membership, not slot 0."""
    c = _emit(WL + "@xdp(wan)\nredirect to lan\n")
    assert "fib.ifindex == zone_ifindex" not in c
    assert "fwl_zone_slot(devmap, nslots, fib.ifindex) >= 0" in c

  def test_devmap_is_still_an_unpinned_array_devmap(self):
    """The daemon contract (slots 0..n-1) and the pin rules are unchanged."""
    c = _emit(WL + "@xdp(wan)\nredirect to lan\n")
    assert "__uint(type, BPF_MAP_TYPE_DEVMAP);" in c
    assert "__uint(max_entries, 64);\n} fwl_devmap_lan SEC(\".maps\");" in c
    assert emitter._DEVMAP_MAX_ENTRIES == 64

  def test_mutation_anchors_on_the_devmap_survive(self):
    """`devmap-pinned-again` (tests/system/hw/sweep_registry.py) plants
    its defect by text substitution in emitter.py; an anchor that no
    longer matches makes that mutant a silent no-op."""
    src = open(emitter.__file__, encoding="utf-8").read()
    assert '    r"fwl_devmap_\\w+", MapScope.PRIVATE,' in src
    assert ('  __uint(max_entries, 64);\n'
            '}} fwl_devmap_{z} SEC(".maps");') in src
    assert 'return f"fwl_redirect_{zone}(ctx)"' in src

  def test_bundle_emits_the_same_redirect(self):
    """`emit_bundle` passes the interface counts through as `emit` does."""
    prog = analyzer.analyze(parser.parse(
      WL + "@xdp(wan)\nredirect to lan\n@xdp(lan)\nredirect to wan\n"
    ))
    files = emitter.emit_bundle(prog)
    assert ("fwl_route_l2(ctx, &fwl_devmap_lan, 2, &_rs)"
            in files["wan.bpf.c"])
    assert ("fwl_route_l2(ctx, &fwl_devmap_wan, 1, &_rs)"
            in files["lan.bpf.c"])

  def test_more_interfaces_than_devmap_slots_is_a_compile_error(self):
    ifaces = ", ".join(f"p{i}" for i in range(65))
    src = f"zone wan = [wan0]\nzone lan = [{ifaces}]\n@xdp(wan)\n" \
          "redirect to lan\n"
    with pytest.raises(FwlException) as e:
      _emit(src)
    assert "at most 64" in e.value.error.message

  def test_sixty_four_interfaces_is_allowed(self):
    ifaces = ", ".join(f"p{i}" for i in range(64))
    c = _emit(f"zone wan = [wan0]\nzone lan = [{ifaces}]\n@xdp(wan)\n"
              "redirect to lan\n")
    assert "fwl_route_l2(ctx, &fwl_devmap_lan, 64, &_rs)" in c

  def test_redirect_into_a_multi_interface_zone_compiles(self):
    bpf_runner.check_compiles(_emit(WL + "@xdp(wan)\nredirect to lan\n"))

  def test_bridge_flags(self):
    assert emitter._bridge_flags(1) == "0"
    assert emitter._bridge_flags(0) == "0"
    assert "BPF_F_EXCLUDE_INGRESS" in emitter._bridge_flags(2)


# --------------------------------------------------------------------
def _net(**over):
  """wan0 + a two-interface lan, each with one resolved neighbour."""
  raw = {
    "ingress": "wan0",
    "interfaces": {
      "wan0": {"mac": "02:00:00:00:0a:01", "addr": "192.0.2.1/24"},
      "lan0": {"mac": "02:00:00:00:01:01", "addr": "10.0.1.1/24"},
      "lan1": {"mac": "02:00:00:00:02:01", "addr": "10.0.2.1/24"},
    },
    "neighbours": [
      {"iface": "lan0", "ip": "10.0.1.5", "mac": "02:00:00:00:01:05"},
      {"iface": "lan1", "ip": "10.0.2.5", "mac": "02:00:00:00:02:05"},
      {"iface": "lan1", "ip": "10.0.2.254", "mac": "02:00:00:00:02:fe"},
      {"iface": "wan0", "ip": "192.0.2.50", "mac": "02:00:00:00:0a:32"},
    ],
  }
  raw.update(over)
  return topo.parse(raw)


def _fwd(dst, net=None, members=("lan0", "lan1"), declared=2, **fields):
  packet = {"dst_ip": dst, "src_ip": "198.51.100.9", "ttl": 64, **fields}
  return interpreter.forward_redirect(
    packet, net or _net(), list(members), declared
  )


class TestForwardingModel:
  """`interpreter.forward_redirect`: § 6.3's table, row by row."""

  def test_route_out_the_second_interface(self):
    out = _fwd("10.0.2.5")
    assert out.action == XdpAction.REDIRECT
    assert out.egress == ("lan1",)
    assert out.stats == {"routed": 1}
    assert out.rewrite == {"eth_dst": "02:00:00:00:02:05",
                           "eth_src": "02:00:00:00:02:01", "ttl": 63}

  def test_route_out_the_first_interface(self):
    out = _fwd("10.0.1.5")
    assert out.egress == ("lan0",)
    assert out.rewrite["eth_src"] == "02:00:00:00:01:01"

  def test_via_route_addresses_the_gateway(self):
    net = _net(routes=[{"dst": "203.0.113.0/24", "via": "10.0.2.254"}])
    out = _fwd("203.0.113.7", net)
    assert out.egress == ("lan1",)
    assert out.rewrite["eth_dst"] == "02:00:00:00:02:fe"

  def test_longest_prefix_wins(self):
    net = _net(routes=[
      {"dst": "0.0.0.0/0", "via": "192.0.2.50"},
      {"dst": "203.0.113.0/24", "via": "10.0.2.254"},
    ])
    assert _fwd("203.0.113.7", net).egress == ("lan1",)
    assert _fwd("8.8.8.8", net).stats == {"off_zone": 1, "bridged": 1}

  def test_off_zone_floods_the_zone(self):
    out = _fwd("192.0.2.50")
    assert out.action == XdpAction.REDIRECT
    assert out.egress == ("lan0", "lan1")
    assert out.stats == {"off_zone": 1, "bridged": 1}
    assert out.rewrite == {}

  def test_ipv6_is_bridged(self):
    out = interpreter.forward_redirect(
      {"dst_ip6": "2001:db8::5"}, _net(), ["lan0", "lan1"], 2
    )
    assert out.egress == ("lan0", "lan1")
    assert out.stats == {"bridged": 1}

  def test_tagged_frame_is_bridged(self):
    assert _fwd("10.0.2.5", vlan_id=7).stats == {"bridged": 1}

  def test_bridged_hairpin_excludes_the_arrival_port(self):
    out = _fwd("192.0.2.50", _net(ingress="lan0"))
    assert out.egress == ("lan1",)

  def test_single_interface_zone_bridges_back_out_its_port(self):
    """A one-port hairpin is permitted (§ 6.3): no ingress exclusion."""
    out = _fwd("10.0.2.5", _net(ingress="wan0"), members=("wan0",),
               declared=1)
    assert out.egress == ("wan0",)
    assert out.stats == {"off_zone": 1, "bridged": 1}

  def test_a_declared_but_absent_interface_is_not_an_egress(self):
    out = _fwd("192.0.2.50", members=("lan1",), declared=2)
    assert out.egress == ("lan1",)

  def test_empty_zone_skips_the_fib(self):
    """Nothing known: forwarded unchanged without asking the FIB, and
    no blackhole/no-neigh outcome can fire."""
    net = _net(routes=[{"dst": "203.0.113.0/24", "type": "blackhole"}])
    out = _fwd("203.0.113.7", net, members=())
    assert out.action == XdpAction.REDIRECT
    assert out.egress == ()
    assert out.stats == {"bridged": 1}

  def test_no_neighbour_passes(self):
    out = _fwd("10.0.2.77")
    assert out.action == XdpAction.PASS
    assert out.egress == ()
    assert out.stats == {"no_neigh": 1}

  @pytest.mark.parametrize("kind", ["blackhole", "unreachable", "prohibit"])
  def test_droppable_route_types(self, kind):
    net = _net(routes=[{"dst": "203.0.113.0/24", "type": kind}])
    out = _fwd("203.0.113.7", net)
    assert out.action == XdpAction.DROP
    assert out.stats == {"no_route": 1}

  def test_forwarding_off_bridges(self):
    assert _fwd("10.0.2.5", _net(forwarding=False)).stats == {"bridged": 1}

  def test_no_route_bridges(self):
    assert _fwd("8.8.8.8").stats == {"bridged": 1}

  def test_local_address_bridges(self):
    assert _fwd("10.0.2.1").stats == {"bridged": 1}

  def test_ttl_one_passes(self):
    out = _fwd("10.0.2.5", ttl=1)
    assert out.action == XdpAction.PASS
    assert out.stats == {"ttl": 1}


# --------------------------------------------------------------------
class TestTopologyParse:
  """`topology.parse` refuses what would make the oracles disagree."""

  def test_round_trip(self):
    net = _net()
    assert net.ingress == "wan0"
    assert net.interface("lan1").addr == ipaddress.IPv4Interface(
      "10.0.2.1/24")
    assert net.interface("nope") is None
    assert net.forwarding is True

  def test_zone_members_keep_declared_order_and_skip_absent(self):
    net = _net()
    assert topo.zone_members(net, ("lan1", "gone", "lan0")) == [
      "lan1", "lan0"]

  @pytest.mark.parametrize("over, message", [
    ({"ingress": "eth9"}, "not an interface"),
    ({"interfaces": {}}, "at least one"),
    ({"interfaces": {"wan0": {"mac": "zz"}}}, "not a MAC"),
    ({"interfaces": {"averyveryverylongname": {"mac": "02:00:00:00:00:09"}},
      "ingress": "averyveryverylongname"}, "interface name"),
    ({"interfaces": {"wan0": {"mac": "02:00:00:00:00:09", "mtu": 9000}}},
     "unknown field"),
    ({"routes": [{"dst": "10.9.0.0/16", "via": "172.16.0.1"}]},
     "no connected network"),
    ({"routes": [{"dst": "10.9.0.0/16"}]}, "needs `via`"),
    ({"routes": [{"dst": "10.0.2.0/24", "via": "10.0.1.9"}]},
     "already routed"),
    ({"routes": [{"dst": "10.9.0.0/16", "type": "blackhole",
                  "via": "10.0.1.9"}]}, "no gateway"),
    ({"routes": [{"dst": "10.9.0.0/16", "type": "nat"}]}, "is not one of"),
    ({"neighbours": [{"iface": "eth9", "ip": "10.0.1.9",
                      "mac": "02:00:00:00:00:09"}]}, "not an interface"),
    ({"neighbours": [{"iface": "lan0", "ip": "10.0.1.9",
                      "mac": "02:00:00:00:01:01"}]}, "used twice"),
    ({"forwarding": "yes"}, "true or false"),
  ])
  def test_rejects(self, over, message):
    with pytest.raises(ValueError, match=message):
      _net(**over)


# --------------------------------------------------------------------
_CASE = """\
name: t
source_fw: |
  zone wan = [wan0]
  zone lan = [lan0, lan1]
  @xdp(wan)
  redirect to lan
ingress_zone: wan
{topology}test_packet:
  builder: tcp(dst_ip="10.0.2.5")
expected:
  bpf_action: redirect
{expected}"""

_TOPOLOGY = """\
topology:
  ingress: wan0
  interfaces:
    wan0: {mac: "02:00:00:00:0a:01", addr: "192.0.2.1/24"}
    lan1: {mac: "02:00:00:00:02:01", addr: "10.0.2.1/24"}
  neighbours:
    - {iface: lan1, ip: "10.0.2.5", mac: "02:00:00:00:02:05"}
"""


def _write(tmp_path, topology, expected):
  path = tmp_path / "case.pkt"
  path.write_text(_CASE.format(topology=topology, expected=expected))
  return path


class TestPktTopology:
  """The `.pkt` loader's rules for `topology:` and its assertions."""

  def test_topology_loads(self, tmp_path):
    case = pkt.load(_write(tmp_path, _TOPOLOGY, "  egress: [lan1]\n"))
    assert case.topology.interface("lan1").mac == "02:00:00:00:02:01"

  def test_egress_without_topology_is_refused(self, tmp_path):
    with pytest.raises(ValueError, match="requires a topology"):
      pkt.load(_write(tmp_path, "", "  egress: [lan1]\n"))

  def test_route_stats_without_topology_is_refused(self, tmp_path):
    with pytest.raises(ValueError, match="requires a topology"):
      pkt.load(_write(tmp_path, "", "  route_stats: {routed: 1}\n"))

  def test_log_events_with_topology_are_refused(self, tmp_path):
    with pytest.raises(ValueError, match="cannot assert log_events"):
      pkt.load(_write(tmp_path, _TOPOLOGY,
                      "  log_events:\n    - {rule_index: 0}\n"))

  def test_output_packet_accepts_header_fields(self, tmp_path):
    pkt.load(_write(tmp_path, _TOPOLOGY, textwrap.indent(textwrap.dedent(
      """\
      output_packet:
        eth_dst: "02:00:00:00:02:05"
        eth_src: "02:00:00:00:02:01"
        ttl: 63
      """), "  ")))

  def test_sequence_cannot_carry_a_topology(self, tmp_path):
    doc = {
      "name": "t", "source_fw": WL + "@xdp(wan)\nredirect to lan\n",
      "topology": yaml.safe_load(_TOPOLOGY)["topology"],
      "sequence": [{"builder": 'tcp(dst_ip="10.0.2.5")',
                    "expected": {"bpf_action": "redirect"}}],
    }
    path = tmp_path / "seq.pkt"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ValueError, match="cannot carry a topology"):
      pkt.load(path)

  def test_sequence_step_cannot_assert_egress(self, tmp_path):
    doc = {
      "name": "t", "source_fw": WL + "@xdp(wan)\nredirect to lan\n",
      "sequence": [{"builder": 'tcp(dst_ip="10.0.2.5")',
                    "expected": {"bpf_action": "redirect",
                                 "egress": ["lan1"]}}],
    }
    path = tmp_path / "seq.pkt"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ValueError, match="needs a topology"):
      pkt.load(path)

  def test_interpreter_oracle_checks_egress(self, tmp_path):
    """A wrong egress fails the interpreter oracle, not only BPF."""
    case = pkt.load(_write(tmp_path, _TOPOLOGY, "  egress: [wan0]\n"))
    result = runner._interpreter_oracle(case, XdpAction.REDIRECT)
    assert result.status == "fail"
    assert "egress" in result.detail

  def test_interpreter_oracle_checks_route_stats(self, tmp_path):
    case = pkt.load(_write(tmp_path, _TOPOLOGY,
                           "  route_stats: {bridged: 1}\n"))
    result = runner._interpreter_oracle(case, XdpAction.REDIRECT)
    assert result.status == "fail"
    assert "route_stats" in result.detail

  def test_interpreter_oracle_passes_a_correct_case(self, tmp_path):
    case = pkt.load(_write(tmp_path, _TOPOLOGY, textwrap.indent(
      "egress: [lan1]\nroute_stats: {routed: 1}\n"
      "output_packet: {eth_dst: '02:00:00:00:02:05', ttl: 63}\n", "  ")))
    result = runner._interpreter_oracle(case, XdpAction.REDIRECT)
    assert result.status == "pass", result.detail


# --------------------------------------------------------------------
class TestNetnsOracle:
  """The pieces of the netns oracle that do not need root."""

  def test_route_stat_names_come_from_the_emitted_defines(self):
    c = _emit(WL + "@xdp(wan)\nredirect to lan\n")
    names = netns_oracle.route_stat_names(c)
    assert names[0] == "routed"
    assert names[5] == "off_zone"
    assert "slots" not in names.values()

  def test_unprivileged_run_is_unavailable_not_failed(self, monkeypatch):
    # Container root: uid 0, but no CAP_SYS_ADMIN. Must skip, not fail.
    monkeypatch.setattr(bpf_runner, "can_build_netns", lambda: False)
    with pytest.raises(bpf_runner.BpfUnavailable):
      netns_oracle.run("", b"", {}, 0, _net(), {})

  def test_peer_mac_block_is_reserved(self, monkeypatch):
    monkeypatch.setattr(bpf_runner, "can_build_netns", lambda: True)
    net = _net(interfaces={"wan0": {"mac": "0a:fe:00:00:00:01"}},
               neighbours=[])
    with pytest.raises(ValueError, match="reserved"):
      netns_oracle.run("", b"", {}, 0, net, {})

  def test_decoded_output_packet_carries_the_header(self):
    raw = pkt.build_packet(pkt.parse_builder('tcp(dst_ip="10.0.2.5")')).raw
    out = runner._decode_output_packet(raw)
    assert out["eth_dst"] == "02:00:00:00:00:02"
    assert out["eth_src"] == "02:00:00:00:00:01"
    assert out["ttl"] == 64
