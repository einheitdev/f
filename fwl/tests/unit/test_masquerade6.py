"""IPv6 source NAT at an endpoints zone's tc hooks.

`masquerade6 = <cidr6 set>` gives a local pod's IPv6 packet to outside
the cluster the node's IPv6 address at the uplink's @tc_egress hook and
translates the reply -- and an ICMPv6 error about the flow -- back at
its @tc_ingress hook; `snat_remote = on` with `services6` sends an IPv6
NodePort flow on to another node's backend from the node's IPv6
address. These tests hold the language, the emitter, the manifest and
the interpreter to that, plant each defect the `39_masquerade6` corpus
exists to catch and require the corpus to go red under the oracle the
defect is in, run the round trip through the BPF maps themselves, and
send a translated packet through a real IPv6 FIB in a network namespace.
"""
import ipaddress
import json
import struct
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, cli, emitter, interpreter
from fwl import parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_CORPUS = Path(__file__).resolve().parent.parent / "corpus"
_DIR = _CORPUS / "39_masquerade6"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs CAP_SYS_ADMIN for a network namespace")

_NODE = "172.18.0.3"
_NODE6 = "fc00:f853:ccd:e793::3"
_POD6 = "fd00:10:244::10"
_OUT6 = "2001:db8:1::1"

_TABLES = """\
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
table cluster {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}
table cluster6 {
  kind = cidr6
  max = 256
  source = "/var/lib/f/tables/cluster6.txt"
  writable = true
}
endpoints pods { services = services services6 = services6 }
"""
_POLICY = _TABLES + """\
endpoints uplink { services = services services6 = services6 \
source_check = off masquerade = cluster masquerade6 = cluster6 \
snat_remote = on }

@tc_ingress(uplink)
allow
"""
# The phase 1 and 2 uplink: IPv4 translation only, the bytes it always
# was.
_POLICY4 = _TABLES.replace(
  " services6 = services6 }", " }") + """\
endpoints uplink { services = services source_check = off \
masquerade = cluster snat_remote = on }

@tc_ingress(uplink)
allow
"""


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _cases(*prefixes):
  return [p for p in _CASES if p.name.startswith(prefixes)]


def _named(*stems):
  return [_DIR / f"{s}.pkt" for s in stems]


def _expects(path, key, value) -> bool:
  case = pkt.load(path)
  return case.expected.get(key, {}).get(value, 0) > 0


_MASQUERADED = [p for p in _cases("pass_")
                if pkt.load(p).hook == "tc_egress"
                and pkt.load(p).packet.fields.get("ether_type") == 0x86DD
                and _expects(p, "masq_stats", "masqueraded")]
_LEFT_ALONE = _named(
  "pass_pod6_to_a_pod_on_another_node_is_not_masqueraded",
  "pass_pod6_to_the_service_range_is_not_masqueraded",
  "pass_pod6_to_a_node_is_not_masqueraded",
)
_NEVER = _named(
  "pass_pod6_to_link_local_is_not_masqueraded",
  "pass_pod6_to_multicast_is_not_masqueraded",
)
_REPLIES = _named(
  "pass_the_reply6_reaches_the_pod",
  "pass_a_udp6_reply_reaches_the_pod",
  "pass_an_echo_reply6_reaches_the_pod",
  "pass_the_rules_read_the_reply6_as_the_pod_will",
)
_ERRORS = _named(
  "pass_packet_too_big_reaches_the_pod",
  "pass_port_unreachable6_reaches_the_pod",
  "pass_an_error6_about_a_ping_reaches_the_pod",
)
_REMOTE = _named(
  "pass_nodeport6_to_a_remote_backend_is_translated_both_ways",
  "pass_udp_nodeport6_to_a_remote_backend_is_translated_both_ways",
  "pass_an_established_nodeport6_flow_keeps_its_port",
)


class TestTheLanguage:
  """The attribute and what the analyzer makes of it."""

  def test_the_attributes_parse(self):
    p = _analyze(_POLICY)
    uplink = next(e for e in p.endpoints if e.name == "uplink")
    assert uplink.masquerade6.resolved == "cluster6"
    assert uplink.masquerade6.kind == "cidr6"
    assert uplink.translates_addresses and uplink.translates6
    pods = next(e for e in p.endpoints if e.name == "pods")
    assert not pods.translates6

  def test_snat_remote_over_services6_translates_ipv6(self):
    # A NodePort's remote backend over IPv6 needs the IPv6 NAT even
    # with no IPv6 masquerade.
    p = _analyze(_POLICY.replace(" masquerade6 = cluster6", ""))
    uplink = next(e for e in p.endpoints if e.name == "uplink")
    assert uplink.masquerade6 is None and uplink.translates6

  def test_masquerade6_alone_gets_both_hooks(self):
    p = _analyze(
      "table c6 {\n  kind = cidr6\n  max = 4\n"
      '  source = "/x/c6.txt"\n  writable = true\n}\n'
      "endpoints up { source_check = off masquerade6 = c6 }\n"
      "@tc_egress(up)\nallow\n")
    assert {(z.zone_name, z.hook.kind) for z in p.programs} == {
      ("up", "tc_ingress"), ("up", "tc_egress")}

  def test_a_tunnel_zone_refuses_it(self):
    with pytest.raises(FwlException) as exc:
      _analyze(
        "table nodes {\n  kind = cidr4\n  value = ipv4\n  max = 4\n"
        '  source = "/x/n.txt"\n  writable = true\n}\n'
        "table c6 {\n  kind = cidr6\n  max = 4\n"
        '  source = "/x/c6.txt"\n  writable = true\n}\n'
        "endpoints overlay { tunnel = nodes masquerade6 = c6 }\n"
        "@tc_egress(overlay)\nallow\n")
    assert "masquerade6" in exc.value.error.message

  @pytest.mark.parametrize("path", _cases("fail_"), ids=lambda p: p.stem)
  def test_refusals_name_their_reason(self, path):
    case = pkt.load(path)
    with pytest.raises(FwlException) as exc:
      _analyze(case.source_fw)
    assert case.expected["compile_error_pattern"] in exc.value.error.message


class TestTheEmitter:
  """Where the IPv6 translation sits, and what an IPv4 zone keeps."""

  @staticmethod
  def _object(hook, src=_POLICY):
    p = _analyze(src)
    return emitter.emit(fwl_runner._zone_program(p, "uplink", hook))

  def test_ingress_translates_both_families_back_before_the_services(self):
    c = self._object("tc_ingress")
    body = c[c.index("int fwl_tc_ingress("):]
    assert (body.index("fwl_masq_in(ctx)") < body.index("fwl_masq6_in(ctx)")
            < body.index("fwl_svc_xlate(ctx)"))

  def test_egress_masquerades_both_families_after_the_reverse(self):
    c = self._object("tc_egress")
    zone_out = c[c.index("static __always_inline int fwl_zone_out("):]
    assert (zone_out.index("fwl_svc_out46(ctx)")
            < zone_out.index("fwl_masq_out(ctx)")
            < zone_out.index("fwl_masq6_out(ctx)"))

  def test_the_send_to_a_remote_covers_ipv6(self):
    c = self._object("tc_ingress")
    remote = c[c.index("static __always_inline int fwl_svc_remote("):]
    assert "return fwl_svc6_remote(ctx);" in remote
    assert "ctx->cb[0] = FWL_SVC_CB_REMOTE;" in c[
      c.index("int fwl_svc6_xlate("):]

  def test_the_maps_are_shared_and_classified(self):
    files = emitter.emit_bundle(_analyze(_POLICY))
    for name in ("uplink.tc_ingress.bpf.c", "uplink.tc_egress.bpf.c"):
      text = files[name]
      for m in ("fwl_nat6", "conntrack6", "fwl_ep_addr6"):
        assert f"}} {m} SEC" in text, (name, m)
      assert "fwl_nat6_cfg_uplink_" in text
    assert "fwl_nat6" in emitter.shared_pinned_map_names(files)

  def test_the_ipv6_mappings_and_their_anchor_survive_a_reload(self):
    names = emitter.persistent_map_names(_analyze(_POLICY))
    assert "fwl_nat6" in names and "conntrack6" in names

  def test_an_ipv4_uplink_carries_none_of_it(self):
    p = _analyze(_POLICY4)
    assert "fwl_nat6" not in emitter.persistent_map_names(p)
    for hook in ("tc_ingress", "tc_egress"):
      c = self._object(hook, _POLICY4)
      assert "nat6" not in c and "masq6" not in c and "conntrack6" not in c

  def test_the_ipv6_objects_compile(self):
    for hook in ("tc_ingress", "tc_egress"):
      bpf_runner.check_compiles(self._object(hook))

  def test_the_ipv6_layouts_are_the_daemons(self):
    # include/f/types.h FwlNat6Key / FwlNat6Value / FwlNat6Cfg.
    c = self._object("tc_egress")
    key = c[c.index("struct fwl_nat6_key {"):]
    assert key[:key.index("};")].count("__u32") == 2
    assert "__u8  pad[5];" in c[c.index("struct fwl_nat6_value {"):]


class TestTheManifest:
  """What `fd` is told: which slots take the zone's IPv6 address."""

  def test_the_ipv6_address_slots_are_named(self):
    m = cli._manifest_endpoints(_analyze(_POLICY), {})
    assert m["nat6"] == {"uplink": ["fwl_nat6_cfg_uplink_tc_egress",
                                    "fwl_nat6_cfg_uplink_tc_ingress"]}

  def test_an_ipv4_manifest_has_no_ipv6_key(self):
    assert "nat6" not in cli._manifest_endpoints(_analyze(_POLICY4), {})

  def test_a_bundle_carries_them(self, tmp_path):
    out = tmp_path / "bundle"
    cli._emit_bundle_dir(_analyze(_POLICY), out)
    doc = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert set(doc["endpoints"]["nat6"]["uplink"]) == {
      "fwl_nat6_cfg_uplink_tc_egress", "fwl_nat6_cfg_uplink_tc_ingress"}
    assert "fwl_nat6" in doc["persistent_maps"]


class TestTheModel:
  """The interpreter's IPv6 model, on its own terms."""

  def _endpoints(self):
    from fwl import endpoint_addrs as ep
    return ep.resolve_zones(ep.parse([
      {"ifname": "vpod", "addrs": ["10.244.0.10", _POD6],
       "mac": "02:00:00:00:01:02", "host_mac": "02:00:00:00:01:01",
       "ident": 256, "zone": "pods"},
      {"ifname": "eth0", "addrs": [_NODE, _NODE6],
       "mac": "02:42:ac:12:00:03", "host_mac": "02:42:ac:12:00:fe",
       "ident": 1, "zone": "uplink"},
    ]), "uplink")

  def test_the_translated_flow_is_tracked_in_conntrack6(self):
    p = fwl_runner._zone_program(_analyze(_POLICY), "uplink", "tc_egress")
    ct = interpreter.ConntrackTable()
    nat = interpreter.NatState(masq_ip6=ipaddress.IPv6Address(_NODE6))
    packet = pkt._build_from_spec(
      f'tcp6(src_ip="{_POD6}", dst_ip="{_OUT6}", src_port=40000, '
      'dst_port=443, syn=true)', None)
    res = interpreter.evaluate_full(
      p, packet.fields, conntrack=ct, nat=nat,
      table_data={"cluster6": ["fd00:10:244::/56"]},
      endpoints=self._endpoints())
    port = res.output_packet["src_port"]
    assert 61440 <= port <= 65535
    key = ("tcp", ipaddress.IPv6Address(_NODE6),
           ipaddress.IPv6Address(_OUT6), port, 443)
    assert key in ct._fwd

  def test_the_two_families_never_share_a_key(self):
    nat = interpreter.NatState()
    v4 = interpreter._claim_moved(
      nat, ("tcp", 1, 2, 443, 40000), ("dnat", 3, 40000), True)
    v6 = interpreter._claim_moved6(
      nat, ("tcp", ipaddress.IPv6Address(1), ipaddress.IPv6Address(2),
            443, 40000), ("dnat", ipaddress.IPv6Address(3), 40000), True)
    assert v4 is not None and v6 is not None and len(nat._reply) == 2

  def test_the_hash_reads_every_word(self):
    a = ipaddress.IPv6Address(_POD6)
    b = ipaddress.IPv6Address(_OUT6)
    base = interpreter._nat6_hash(a, b, 40000, 443)
    for shift in (0, 32, 64, 96):
      moved = ipaddress.IPv6Address(int(a) ^ (1 << shift))
      assert interpreter._nat6_hash(moved, b, 40000, 443) != base


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 40
    assert len(_MASQUERADED) >= 6
    assert len(_cases("fail_")) >= 3
    assert len(_cases("seq_")) >= 1

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _MASQUERADED, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_masquerades6_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "masquerade6_out",
      lambda work, *a: interpreter.MasqOutcome(packet=work))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _REPLIES + _ERRORS,
                           ids=lambda p: p.stem)
  def test_an_interpreter_that_never_translates6_back_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "translate_reply6",
      lambda packet, *a: interpreter.MasqOutcome(packet=packet))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _ERRORS, ids=lambda p: p.stem)
  def test_an_interpreter_that_leaves_errors_alone_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "_translate_error6",
      lambda packet, *a: interpreter.MasqOutcome(packet=packet))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _REMOTE, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_sends6_to_a_remote_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "send_to_remote6",
      lambda work, *a: interpreter.MasqOutcome(
        packet=work, action=interpreter.XdpAction.PASS))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _LEFT_ALONE + _NEVER,
                           ids=lambda p: p.stem)
  def test_an_interpreter_that_ignores_the_cluster_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_NEVER_MASQ6", ())
    real = interpreter.masquerade6_out
    monkeypatch.setattr(
      interpreter, "masquerade6_out",
      lambda work, decl, nat, eps, tables, ct: real(
        work, decl, nat, eps, {}, ct))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _MASQUERADED[:3], ids=lambda p: p.stem)
  def test_an_interpreter_that_keeps_the_port_goes_red(
      self, monkeypatch, path):
    def keep(nat, key, value, has_ports):
      nat._reply[key] = value
      return key[4]
    monkeypatch.setattr(interpreter, "_claim_moved6", keep)
    case = pkt.load(path)
    if case.packet.fields.get("proto") == "icmp6":
      pytest.skip("an echo has no port")
    assert _statuses(fwl_runner.run_case(case))["interpreter"] == "fail"

  def test_an_interpreter_hashing_like_ipv4_goes_red(self, monkeypatch):
    # The low word of each address only, as an IPv4 hash would read it.
    real = interpreter._nat6_hash
    monkeypatch.setattr(
      interpreter, "_nat6_hash",
      lambda a, b, p, q: real(int(a) & 0xFFFFFFFF, int(b) & 0xFFFFFFFF,
                              p, q))
    path = _DIR / "pass_pod6_to_the_outside_leaves_from_the_node.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REPLIES + _ERRORS,
                           ids=lambda p: p.stem)
  def test_an_object_that_never_translates6_back_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_MASQ6_IN_CALL", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _MASQUERADED, ids=lambda p: p.stem)
  def test_an_object_that_never_masquerades6_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_route_through_zone_out", lambda t: t)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REMOTE, ids=lambda p: p.stem)
  def test_an_object_that_never_marks_a_remote6_backend_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "SVC6_REMOTE_MARK", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REMOTE[:2], ids=lambda p: p.stem)
  def test_an_object_whose_ipv4_send_ignores_ipv6_goes_red(
      self, monkeypatch, path):
    # The IPv4 send's fall-through for a non-IPv4 packet left as it was.
    real = emitter._emit_masquerade

    def v4_only(*a, **k):
      decl, helpers = real(*a, **k)
      return decl, helpers.replace(
        "return fwl_svc6_remote(ctx);", "return XDP_PASS;")
    monkeypatch.setattr(emitter, "_emit_masquerade", v4_only)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_mark_that_reads_the_client_goes_red(self, monkeypatch):
    # The mark asking about the client instead of the backend: a backend
    # on this node reads as remote and is given the node's address.
    monkeypatch.setattr(emitter, "SVC6_REMOTE_MARK",
                        emitter.SVC6_REMOTE_MARK.replace(
                          "k6.addr, be.ip, 16", "k6.addr, f.saddr, 16"))
    path = _DIR / "pass_nodeport6_to_a_local_backend_is_not_snatted.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))["bpf"] == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,cut,paste", [
    # The uplink's own address masqueraded (the endpoint's zone ignored).
    ("pass_the_nodes_own_v6_traffic_is_not_masqueraded",
     "  if (!ep || ep->zone == 0x{zone_id:08X}u) return XDP_PASS;",
     "  if (!ep) return XDP_PASS;"),
    # Any source masqueraded, endpoint or not.
    ("pass_a_v6_source_no_endpoint_owns_is_not_masqueraded",
     "  if (!ep || ep->zone == 0x{zone_id:08X}u) return XDP_PASS;",
     "  if (ep && ep->zone == 0x{zone_id:08X}u) return XDP_PASS;"),
    # The cluster's own ranges masqueraded.
    ("pass_pod6_to_a_pod_on_another_node_is_not_masqueraded",
     "  if (fwl_tbl_{table_id}_v6(hi, lo)) return XDP_PASS;", ""),
    # A word of the destination dropped from the cluster lookup.
    ("pass_pod6_to_the_service_range_is_not_masqueraded",
     "  __u64 hi = ((__u64)d0 << 32) | bpf_ntohl(p.daddr[1]);",
     "  __u64 hi = (__u64)d0 << 32;"),
    # Link-local and multicast masqueraded.
    ("pass_pod6_to_link_local_is_not_masqueraded",
     "  if ((d0 & 0xFFC00000u) == 0xFE800000u || (d0 >> 24) == 0xFFu)\n"
     "    return XDP_PASS;\n", ""),
    ("pass_pod6_to_multicast_is_not_masqueraded",
     "  if ((d0 & 0xFFC00000u) == 0xFE800000u || (d0 >> 24) == 0xFFu)\n"
     "    return XDP_PASS;\n", ""),
    # Every ICMPv6 type masqueraded, not just an echo request.
    ("pass_an_echo_reply6_from_a_pod_is_not_masqueraded",
     "  if (proto == IPPROTO_ICMPV6 && p.icmp_type != 128) return XDP_PASS;",
     ""),
    # A refused claim translated anyway.
    ("pass_every_probe6_taken_is_refused_and_dropped",
     "  if (fwl_masq6_snat(ctx, &p, me)) return XDP_DROP;",
     "  fwl_masq6_snat(ctx, &p, me);"),
  ])
  def test_a_broken_masquerade6_fails_on_bpf(self, monkeypatch, stem, cut,
                                             paste):
    self._plant(monkeypatch, "_MASQ6_OUT_TEMPLATE", cut, paste)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # The port kept, as the XDP NAT prefers.
    ("pass_pod6_to_the_outside_leaves_from_the_node",
     "_MASQ6_HELPERS_TEMPLATE",
     "    __u16 cand = (__u16)(FWL_MASQ_PORT_BASE",
     "    __u16 cand = i == 0 ? rv->new_port : (__u16)(FWL_MASQ_PORT_BASE"),
    # The hash reading only the low word of each address.
    ("pass_pod6_to_the_outside_leaves_from_the_node",
     "_MASQ6_HELPERS_TEMPLATE",
     "  for (int i = 0; i < 4; i++) h = (h ^ bpf_ntohl(a[i])) * 16777619u;",
     "  h = (h ^ bpf_ntohl(a[3])) * 16777619u;"),
    # A later packet of a flow not recognised as its own: a new port.
    ("pass_a_later_packet6_keeps_its_port", "_MASQ6_HELPERS_TEMPLATE",
     "    if (fwl_nat6_same(cx, rv)) {{", "    if (0) {{"),
    # A second pod's ping given the first one's mapping.
    ("pass_a_second_pod_pinging6_the_same_address_is_refused",
     "_MASQ6_HELPERS_TEMPLATE",
     "    if (ex && fwl_nat6_same(ex, rv)) {{", "    if (ex) {{"),
    # The L4 checksum left alone for the address: TCP's and ICMPv6's
    # cover the pseudo-header. Only the checksum recomputation sees it.
    ("pass_pod6_to_the_outside_leaves_from_the_node",
     "_MASQ6_HELPERS_TEMPLATE",
     "    if (l4 && bpf_l4_csum_replace(ctx, csum_off, 0, (__u32)diff,\n"
     "                                  mangled | BPF_F_PSEUDO_HDR))\n"
     "      return -1;\n", ""),
    # ICMPv6's left alone as ICMPv4's would be, which covers no address.
    ("pass_ping6_from_a_pod_is_masqueraded_by_address",
     "_MASQ6_HELPERS_TEMPLATE",
     "    if (l4 && bpf_l4_csum_replace(ctx, csum_off, 0, (__u32)diff,\n",
     "    if (ports && bpf_l4_csum_replace(ctx, csum_off, 0, (__u32)diff,\n"),
    # An echo reply's mapping not read: the reply stays the node's.
    ("pass_an_echo_reply6_reaches_the_pod", "_MASQ6_IN_TEMPLATE",
     "    if (p.icmp_type != 129) return FWL_CONTINUE;",
     "    return FWL_CONTINUE;"),
    # An ICMPv6 error's embedded source left as the node's: the pod's
    # socket never matches it.
    ("pass_packet_too_big_reaches_the_pod", "_MASQ6_IN_TEMPLATE",
     "      bpf_skb_store_bytes(ctx, FWL_MASQ6_IN_SADDR, pod, 16, 0))",
     "      0)"),
    # Its embedded port left as the node's.
    ("pass_packet_too_big_reaches_the_pod", "_MASQ6_IN_TEMPLATE",
     "  if (in_nh != IPPROTO_ICMPV6 && in_ports[0] != pod_port) {{",
     "  if (0) {{"),
    # Its checksum left alone for the embedded address.
    ("pass_port_unreachable6_reaches_the_pod", "_MASQ6_IN_TEMPLATE",
     "  if (bpf_l4_csum_replace(ctx, FWL_MASQ6_ICSUM, 0, (__u32)diff, 0) ||",
     "  if ("),
    # An error whose mapping leads to no pod translated anyway.
    ("pass_an_error6_whose_mapping_is_no_pod_is_left_alone",
     "_MASQ6_IN_TEMPLATE",
     "  if (!bpf_map_lookup_elem(&fwl_ep_addr6, &ek)) return FWL_CONTINUE;",
     ""),
    # A remote backend's reply left to the stack.
    ("pass_a_remote_backends_reply6_is_sent_back", "_MASQ6_REPLY_FORWARD",
     "      return fwl_masq6_fib(ctx, FWL_MASQ_STAT_REPLY_FORWARDED);",
     "      ;"),
  ])
  def test_a_broken_translation6_fails_on_bpf(self, monkeypatch, stem,
                                              which, cut, paste):
    self._plant(monkeypatch, which, cut, paste)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_address_map_left_empty_goes_red(self, monkeypatch):
    monkeypatch.setattr(fwl_runner, "_endpoint_addr_map_init",
                        lambda *a, **k: {})
    path = _DIR / "pass_pod6_to_the_outside_leaves_from_the_node.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))["bpf"] == "fail"

  @staticmethod
  def _plant(monkeypatch, which, cut, paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))


def _nat6_key(proto, src, dst, sport, dport):
  return (ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed
          + struct.pack("<HHB", sport, dport, proto) + b"\0\0\0")


@_SKIP_NO_BPF
class TestTheRoundTripOnBpf:
  """The IPv6 mapping one hook writes, read by the other, through BPF.

  The egress object runs first; what it left in `fwl_nat6` is the seed
  of the ingress object's run on the reply (or an ICMPv6 error about the
  flow), byte for byte.
  """

  _ENDPOINTS = [
    (["10.244.0.10", _POD6], "pods"), ([_NODE, _NODE6], "uplink"),
  ]

  def _run(self, hook, builder, seed_nat6=None, tables=None, setup=None,
           seed_ct6=None):
    p = fwl_runner._zone_program(_analyze(_POLICY), "uplink", hook)
    c = emitter.emit(p)
    from fwl import endpoint_addrs as ep
    eps = ep.resolve_zones(ep.parse([
      {"ifname": f"e{i}", "addrs": a, "mac": f"02:00:00:00:00:{i:02x}",
       "host_mac": f"02:00:00:00:01:{i:02x}", "ident": 256 + i, "zone": z}
      for i, (a, z) in enumerate(self._ENDPOINTS)]), "uplink")
    case_tables = {"cluster": ["10.244.0.0/16"],
                   "cluster6": ["fd00:10:244::/56"], **(tables or {})}
    map_init = {}
    for name, entries in fwl_runner._build_table_map_init(
        p, case_tables).items():
      map_init[name] = entries
    map_init.update(fwl_runner._service_lb_init(p, case_tables))
    map_init.update(fwl_runner._endpoint_addr_map_init(c, eps))
    map_init["fwl_nat6_cfg"] = {struct.pack("<I", 0):
                                ipaddress.IPv6Address(_NODE6).packed}
    if seed_nat6:
      map_init["fwl_nat6"] = seed_nat6
    if seed_ct6:
      map_init["conntrack6"] = seed_ct6
    packet = pkt._build_from_spec(builder, None)
    return bpf_runner.run_full(c, packet.raw, map_init, 0, False,
                               netns_setup=setup), c

  @staticmethod
  def _fields(raw):
    return fwl_runner._decode_output_packet(raw)

  def test_a_masqueraded_flow_comes_back_to_its_pod(self):
    out, _ = self._run(
      "tc_egress", f'tcp6(src_ip="{_POD6}", dst_ip="{_OUT6}", '
      'src_port=40000, dst_port=443, syn=true)')
    sent = self._fields(out.output_packet)
    assert sent["src_ip6"] == _NODE6
    port = sent["src_port"]
    nat = out.nat_maps["fwl_nat6"]
    assert list(nat) == [_nat6_key(6, _OUT6, _NODE6, 443, port)]
    # The anchor fd's collector asks before it frees the mapping.
    ct = {k[:36] for k in out.nat_maps["conntrack6"]}
    assert (ipaddress.IPv6Address(_NODE6).packed
            + ipaddress.IPv6Address(_OUT6).packed
            + struct.pack("<HH", port, 443)) in ct
    back, _ = self._run(
      "tc_ingress", f'tcp6(src_ip="{_OUT6}", dst_ip="{_NODE6}", '
      f'src_port=443, dst_port={port}, syn=true, ack=true)', seed_nat6=nat)
    got = self._fields(back.output_packet)
    assert (got["dst_ip6"], got["dst_port"]) == (_POD6, 40000)
    assert fwl_runner._checksum_diag(back.output_packet) is None

  def test_the_anchor_is_marked_both_ways(self):
    # As IPv4's (test_masquerade.py): `opening`, open, the pod's FIN at
    # the egress object, the server's at the ingress one: closed.
    pod = (f'tcp6(src_ip="{_POD6}", dst_ip="{_OUT6}", src_port=40000, '
           'dst_port=443, {})')
    out, _ = self._run("tc_egress", pod.format("syn=true"))
    port = self._fields(out.output_packet)["src_port"]
    nat = out.nat_maps["fwl_nat6"]
    anchor = (ipaddress.IPv6Address(_NODE6).packed
              + ipaddress.IPv6Address(_OUT6).packed
              + struct.pack("<HHB", port, 443, 6) + b"\0\0\0")
    ct = out.nat_maps["conntrack6"]
    assert ct[anchor][16] == 0x81
    for flags, want in (("ack=true", 0x01), ("fin=true, ack=true", 0x11)):
      out, _ = self._run("tc_egress", pod.format(flags), seed_nat6=nat,
                         seed_ct6=ct)
      ct = out.nat_maps["conntrack6"]
      assert ct[anchor][16] == want, flags
    back, _ = self._run(
      "tc_ingress", f'tcp6(src_ip="{_OUT6}", dst_ip="{_NODE6}", '
      f'src_port=443, dst_port={port}, fin=true, ack=true)',
      seed_nat6=nat, seed_ct6=ct)
    assert back.nat_maps["conntrack6"][anchor][16] == 0x31
    got = self._fields(back.output_packet)
    assert (got["dst_ip6"], got["dst_port"]) == (_POD6, 40000)

  def test_packet_too_big_about_it_reaches_its_pod(self):
    out, _ = self._run(
      "tc_egress", f'tcp6(src_ip="{_POD6}", dst_ip="{_OUT6}", '
      'src_port=40000, dst_port=443, syn=true)')
    port = self._fields(out.output_packet)["src_port"]
    back, _ = self._run(
      "tc_ingress", f'icmp6err(src_ip="2001:db8:ff::1", '
      f'dst_ip="{_NODE6}", type=2, mtu=1400, inner_proto="tcp", '
      f'inner_src_ip="{_NODE6}", inner_dst_ip="{_OUT6}", '
      f'inner_src_port={port}, inner_dst_port=443)',
      seed_nat6=out.nat_maps["fwl_nat6"])
    got = self._fields(back.output_packet)
    assert got["dst_ip6"] == _POD6
    assert (got["inner_src_ip6"], got["inner_src_port"]) == (_POD6, 40000)
    assert fwl_runner._checksum_diag(back.output_packet) is None

  def test_a_ping_comes_back_to_its_pod(self):
    out, _ = self._run(
      "tc_egress", f'icmp6(src_ip="{_POD6}", dst_ip="{_OUT6}", type=128)')
    assert self._fields(out.output_packet)["src_ip6"] == _NODE6
    assert fwl_runner._checksum_diag(out.output_packet) is None
    back, _ = self._run(
      "tc_ingress", f'icmp6(src_ip="{_OUT6}", dst_ip="{_NODE6}", type=129)',
      seed_nat6=out.nat_maps["fwl_nat6"])
    assert self._fields(back.output_packet)["dst_ip6"] == _POD6
    assert fwl_runner._checksum_diag(back.output_packet) is None

  def test_a_nodeport_flow_sent_on_comes_back_to_its_client(self):
    tables = {"services6": [f"[{_NODE6}]:30080/tcp=7"],
              "svc_backends6": ["7/[fd00:10:244:1::20]:8080"]}
    out, _ = self._run(
      "tc_ingress", f'tcp6(src_ip="2001:db8::5", dst_ip="{_NODE6}", '
      'src_port=51000, dst_port=30080, syn=true)', tables=tables)
    sent = self._fields(out.output_packet)
    assert (sent["src_ip6"], sent["dst_ip6"], sent["dst_port"]) == (
      _NODE6, "fd00:10:244:1::20", 8080)
    port = sent["src_port"]
    back, _ = self._run(
      "tc_ingress", f'tcp6(src_ip="fd00:10:244:1::20", dst_ip="{_NODE6}", '
      f'src_port=8080, dst_port={port}, syn=true, ack=true)',
      seed_nat6=out.nat_maps["fwl_nat6"], tables=tables)
    got = self._fields(back.output_packet)
    assert (got["dst_ip6"], got["dst_port"]) == ("2001:db8::5", 51000)

  _TABLES = {"services6": [f"[{_NODE6}]:30080/tcp=7"],
             "svc_backends6": ["7/[fd00:10:244:1::20]:8080"]}

  @_SKIP_NO_NETNS
  def test_a_route_sends_it_on_as_a_router_would(self):
    # The oracles' world has no route; this one has: the backend's pod
    # range via a next hop on a dummy uplink, its MAC known.
    setup = [
      ["ip", "link", "set", "lo", "up"],
      ["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"],
      ["ip", "link", "add", "up0", "address", "02:42:ac:12:00:03",
       "type", "dummy"],
      ["ip", "link", "set", "up0", "up"],
      ["ip", "-6", "addr", "add", f"{_NODE6}/64", "dev", "up0", "nodad"],
      ["ip", "-6", "neigh", "replace", "fc00:f853:ccd:e793::4", "lladdr",
       "02:42:ac:12:00:04", "dev", "up0", "nud", "permanent"],
      ["ip", "-6", "route", "add", "fd00:10:244:1::/64", "via",
       "fc00:f853:ccd:e793::4"],
    ]
    out, c = self._run(
      "tc_ingress", f'tcp6(src_ip="2001:db8::5", dst_ip="{_NODE6}", '
      'src_port=51000, dst_port=30080, syn=true, hop_limit=64)',
      tables=self._TABLES, setup=setup)
    assert out.action == interpreter.XdpAction.REDIRECT
    raw = out.output_packet
    assert raw[0:6] == bytes.fromhex("0242ac120004")
    assert raw[6:12] == bytes.fromhex("0242ac120003")
    assert raw[14 + 7] == 63
    assert fwl_runner._checksum_diag(raw) is None
    assert fwl_runner._masq_named(c, out.masq_deltas) == {"forwarded": 1}

  @_SKIP_NO_NETNS
  def test_a_next_hop_with_no_neighbour_is_resolved_by_the_kernel(self):
    setup = [
      ["ip", "link", "set", "lo", "up"],
      ["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"],
      ["ip", "link", "add", "up0", "type", "dummy"],
      ["ip", "link", "set", "up0", "up"],
      ["ip", "-6", "addr", "add", f"{_NODE6}/64", "dev", "up0", "nodad"],
      ["ip", "-6", "route", "add", "fd00:10:244:1::/64", "via",
       "fc00:f853:ccd:e793::4"],
    ]
    out, c = self._run(
      "tc_ingress", f'tcp6(src_ip="2001:db8::5", dst_ip="{_NODE6}", '
      'src_port=51000, dst_port=30080, syn=true)',
      tables=self._TABLES, setup=setup)
    assert out.action == interpreter.XdpAction.REDIRECT
    assert fwl_runner._masq_named(c, out.masq_deltas) == {"forwarded": 1}

  @_SKIP_NO_NETNS
  def test_a_hop_limit_about_to_expire_is_left_to_the_stack(self):
    setup = [
      ["ip", "link", "set", "lo", "up"],
      ["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"],
      ["ip", "link", "add", "up0", "type", "dummy"],
      ["ip", "link", "set", "up0", "up"],
      ["ip", "-6", "addr", "add", f"{_NODE6}/64", "dev", "up0", "nodad"],
      ["ip", "-6", "route", "add", "fd00:10:244:1::/64", "via",
       "fc00:f853:ccd:e793::4"],
    ]
    out, c = self._run(
      "tc_ingress", f'tcp6(src_ip="2001:db8::5", dst_ip="{_NODE6}", '
      'src_port=51000, dst_port=30080, syn=true, hop_limit=1)',
      tables=self._TABLES, setup=setup)
    assert out.action == interpreter.XdpAction.PASS
    assert fwl_runner._masq_named(c, out.masq_deltas) == {"no_route": 1}
