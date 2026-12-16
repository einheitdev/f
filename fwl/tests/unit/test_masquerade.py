"""Masquerade and SNAT to a remote backend, at an endpoints zone's tc hooks.

An endpoints zone on the node's uplink with `masquerade = <table>` gives
a local pod's packet to outside the cluster the node's address at its
@tc_egress hook, and translates the reply back at its @tc_ingress hook;
with `snat_remote = on` a Service flow it translates to a backend on
another node is given the node's address as its source too, and sent on
by the FIB. These tests hold the language, the emitter, the manifest
and the interpreter to that, plant each defect the `34_masquerade`
corpus exists to catch and require the corpus to go red under the
oracle the defect is in, run the NAT round trip through the BPF maps
themselves, and send a translated packet through a real FIB in a
network namespace. An ICMP error about a translated flow -- above all
fragmentation needed, which is path-MTU discovery -- is translated back
off the datagram it carries, as `test_masquerade6.py` holds IPv6's.
"""
import dataclasses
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
_DIR = _CORPUS / "34_masquerade"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

_NODE = "172.18.0.3"

_POLICY = """\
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
table cluster {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}
endpoints pods { services = services }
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


# The cases a defect can show in, grouped by what they claim.
_MASQUERADED = [p for p in _cases("pass_")
                if pkt.load(p).hook == "tc_egress"
                and _expects(p, "masq_stats", "masqueraded")]
_LEFT_ALONE = _named(
  "pass_pod_to_a_pod_on_another_node_is_not_masqueraded",
  "pass_pod_to_the_service_range_is_not_masqueraded",
  "pass_pod_to_a_node_is_not_masqueraded",
)
_REPLIES = _named(
  "pass_the_reply_reaches_the_pod",
  "pass_a_udp_reply_reaches_the_pod",
  "pass_an_echo_reply_reaches_the_pod",
  "pass_the_rules_read_the_reply_as_the_pod_will",
  "pass_a_reply_whose_pod_is_local_goes_to_the_stack",
)
_REMOTE = _named(
  "pass_nodeport_to_a_remote_backend_is_translated_both_ways",
  "pass_udp_nodeport_to_a_remote_backend_is_translated_both_ways",
  "pass_an_established_nodeport_flow_keeps_its_port",
)
# ICMP errors about a translated flow, given back to the pod (or, in a
# `snat_remote` zone, sent back to a NodePort client), and those left
# alone.
_ERRORS = _named(
  "pass_frag_needed_about_a_tcp_flow_reaches_the_pod",
  "pass_frag_needed_about_a_udp_flow_reaches_the_pod",
  "pass_frag_needed_about_a_ping_reaches_the_pod",
  "pass_time_exceeded_reaches_the_pod",
  "pass_port_unreachable_reaches_the_pod",
  "pass_an_error_about_a_nodeport_flow_is_sent_back_to_its_client",
)
_ERRORS_LEFT_ALONE = _named(
  "pass_an_error_about_no_mapping_is_left_alone",
  "pass_a_truncated_error_is_left_alone",
  "pass_an_error_whose_mapping_is_no_pod_is_left_alone",
  "pass_an_error_about_another_address_is_left_alone",
  "pass_an_icmp_error_is_not_read_as_an_echo_reply",
)


class TestTheLanguage:
  """The zone attributes and what the analyzer makes of them."""

  def test_the_attributes_parse(self):
    p = _analyze(_POLICY)
    uplink = next(e for e in p.endpoints if e.name == "uplink")
    assert uplink.masquerade.resolved == "cluster"
    assert uplink.masquerade.kind == "cidr4"
    assert uplink.snat_remote
    assert uplink.translates_addresses
    pods = next(e for e in p.endpoints if e.name == "pods")
    assert not pods.translates_addresses

  def test_a_translating_zone_gets_both_hooks(self):
    p = _analyze(_POLICY)
    hooks = {(z.zone_name, z.hook.kind, z.implied) for z in p.programs}
    assert ("uplink", "tc_egress", True) in hooks
    assert ("uplink", "tc_ingress", False) in hooks

  def test_masquerade_alone_gets_both_hooks(self):
    p = _analyze(
      "table c {\n  kind = cidr4\n  max = 4\n"
      '  source = "/x/c.txt"\n  writable = true\n}\n'
      "endpoints up { source_check = off masquerade = c }\n"
      "@tc_egress(up)\nallow\n")
    assert {(z.zone_name, z.hook.kind) for z in p.programs} == {
      ("up", "tc_ingress"), ("up", "tc_egress")}

  def test_the_cluster_table_is_read_and_not_warned_about(self):
    p = _analyze(_POLICY)
    assert not [w for w in p.warnings if "cluster" in str(w)]

  def test_analyzing_twice_implies_once(self):
    p = _analyze(_POLICY)
    n = len(p.programs)
    analyzer.analyze(p)
    assert len(p.programs) == n

  @pytest.mark.parametrize("path", _cases("fail_"), ids=lambda p: p.stem)
  def test_refusals_name_their_reason(self, path):
    case = pkt.load(path)
    with pytest.raises(FwlException) as exc:
      _analyze(case.source_fw)
    assert case.expected["compile_error_pattern"] in exc.value.error.message


class TestTheEmitter:
  """Where the translation sits in each object, and what it shares."""

  @staticmethod
  def _object(hook, src=_POLICY):
    p = _analyze(src)
    return emitter.emit(fwl_runner._zone_program(p, "uplink", hook))

  def test_ingress_translates_replies_back_before_the_services(self):
    c = self._object("tc_ingress")
    body = c[c.index("int fwl_tc_ingress("):]
    assert body.index("fwl_masq_in(ctx)") < body.index("fwl_svc_xlate(ctx)")

  def test_every_ingress_pass_goes_through_the_send_to_a_remote(self):
    # The parse prelude's early outs (a frame too short to be IP) are
    # not; nothing they pass was translated.
    c = self._object("tc_ingress")
    body = c[c.index("int fwl_tc_ingress("):c.index('char _license')]
    returns = [ln.strip() for ln in body.splitlines()
               if ln.strip().startswith("return")]
    assert returns[-1] == "return fwl_svc_remote(ctx);"

  def test_every_egress_pass_goes_through_the_reverse_then_the_masquerade(
      self):
    c = self._object("tc_egress")
    body = c[c.index("int fwl_tc_egress("):c.index('char _license')]
    returns = [ln.strip() for ln in body.splitlines()
               if ln.strip().startswith("return")]
    assert returns[-1] == "return fwl_zone_out(ctx);"
    zone_out = c[c.index("static __always_inline int fwl_zone_out("):]
    assert zone_out.index("fwl_svc_out(ctx)") < zone_out.index(
      "fwl_masq_out(ctx)")

  def test_a_split_egress_pipeline_masquerades_in_its_stages(self):
    p = _analyze(_POLICY.replace("@tc_ingress(uplink)\nallow\n",
                                 "@tc_egress(uplink)\nallow\n"))
    zp = next(z for z in p.programs
              if z.zone_name == "uplink" and z.hook.kind == "tc_egress")
    c = emitter._emit_zone_source(
      zp, pinned_shared=False, split=True,
      tables=emitter.table_decls_by_name(p), endpoints=p.endpoints)
    assert "fwl_zone_out" in c
    bpf_runner.check_compiles(c)

  def test_the_maps_are_shared_and_classified(self):
    p = _analyze(_POLICY)
    files = emitter.emit_bundle(p)
    for name, text in files.items():
      if name.startswith("uplink."):
        for m in ("fwl_nat", "fwl_nat_stats", "fwl_masq_stats",
                  "conntrack", "fwl_ep_addr4"):
          assert f"}} {m} SEC" in text, (name, m)
        assert "fwl_nat_cfg_uplink" in text
    shared = emitter.shared_pinned_map_names(files)
    assert "fwl_masq_stats" in shared and "fwl_nat" in shared

  def test_the_reply_mappings_survive_a_reload(self):
    p = _analyze(_POLICY)
    assert "fwl_nat" in emitter.persistent_map_names(p)
    assert "conntrack" in emitter.persistent_map_names(p)

  def test_a_zone_without_translation_carries_none_of_it(self):
    p = _analyze(_POLICY)
    c = emitter.emit(fwl_runner._zone_program(p, "pods", "tc_egress"))
    assert "fwl_masq" not in c and "fwl_nat " not in c

  def test_the_slot_names_are_read_off_the_source(self):
    c = self._object("tc_egress")
    assert emitter.masq_stat_names(c) == {
      0: "masqueraded", 1: "forwarded", 2: "reply_forwarded",
      3: "no_route", 4: "no_address"}

  def test_the_port_range_is_above_the_ephemeral_range(self):
    # Linux's default ip_local_port_range is 32768-60999: the node's own
    # sockets never hold a port the masquerade hands out.
    assert interpreter._MASQ_PORT_BASE > 60999
    assert interpreter._MASQ_PORT_BASE + interpreter._MASQ_PORT_MASK == 65535
    c = self._object("tc_egress")
    assert f"#define FWL_MASQ_PORT_BASE {interpreter._MASQ_PORT_BASE}u" in c


class TestTheManifest:
  """What `fd` is told: which zone's address slot to write."""

  def test_the_zone_address_maps_are_named(self, tmp_path):
    p = _analyze(_POLICY)
    m = cli._manifest_endpoints(p, {})
    assert m["nat"] == {"uplink": ["fwl_nat_cfg_uplink_tc_egress",
                                   "fwl_nat_cfg_uplink_tc_ingress"]}
    # The address maps exist, so fd records the uplink's address.
    assert m["addr_maps"]["v4"] == emitter.EP_ADDR_MAP4

  def test_a_policy_without_translation_names_none(self):
    p = _analyze(_POLICY.replace(
      "endpoints uplink { services = services source_check = off "
      "masquerade = cluster snat_remote = on }",
      "endpoints uplink { services = services source_check = off }"))
    assert not any(e.translates_addresses for e in p.endpoints)
    assert cli._manifest_endpoints(p, {})["nat"] == {}

  def test_a_bundle_carries_them(self, tmp_path):
    out = tmp_path / "bundle"
    cli._emit_bundle_dir(_analyze(_POLICY), out)
    doc = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert set(doc["endpoints"]["nat"]["uplink"]) == {
      "fwl_nat_cfg_uplink_tc_egress", "fwl_nat_cfg_uplink_tc_ingress"}
    for obj in ("uplink.tc_ingress.bpf.c", "uplink.tc_egress.bpf.c"):
      assert "fwl_nat_cfg_uplink_" in (out / obj).read_text(
        encoding="utf-8")


class TestTheModel:
  """The interpreter's model, on its own terms."""

  def _endpoints(self):
    from fwl import endpoint_addrs as ep
    return ep.resolve_zones(ep.parse([
      {"ifname": "vpod", "addr": "10.244.0.10", "mac": "02:00:00:00:01:02",
       "host_mac": "02:00:00:00:01:01", "ident": 256, "zone": "pods"},
      {"ifname": "eth0", "addr": _NODE, "mac": "02:42:ac:12:00:03",
       "host_mac": "02:42:ac:12:00:fe", "ident": 1, "zone": "uplink"},
    ]), "uplink")

  def test_the_translated_flow_is_tracked(self):
    p = fwl_runner._zone_program(_analyze(_POLICY), "uplink", "tc_egress")
    ct = interpreter.ConntrackTable()
    nat = interpreter.NatState(masq_ip=int(ipaddress.IPv4Address(_NODE)))
    packet = pkt._build_from_spec(
      'tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", src_port=40000, '
      'dst_port=443, syn=true)', None)
    res = interpreter.evaluate_full(
      p, packet.fields, conntrack=ct, nat=nat,
      table_data={"cluster": ["10.244.0.0/16"]},
      endpoints=self._endpoints())
    port = res.output_packet["src_port"]
    assert 61440 <= port <= 65535
    reply = {"proto": "tcp", "src_ip": "1.1.1.1", "dst_ip": _NODE,
             "src_port": 443, "dst_port": port, "syn": True, "ack": True}
    assert ct.state_for(reply) == ast.CtState.ESTABLISHED

  def _through(self, hook, spec, ct, nat):
    """One packet through the uplink's `hook` program, in the model."""
    p = fwl_runner._zone_program(_analyze(_POLICY), "uplink", hook)
    packet = pkt._build_from_spec(spec, None)
    return interpreter.evaluate_full(
      p, packet.fields, conntrack=ct, nat=nat,
      table_data={"cluster": ["10.244.0.0/16"]},
      endpoints=self._endpoints())

  def test_the_anchor_is_marked_as_the_flow_runs(self):
    # The anchor reads `opening` from the pod's SYN, open from its ACK,
    # and closed once each end's FIN has passed: the collector then
    # frees the mapping and its port within a minute, not a day.
    ct = interpreter.ConntrackTable()
    nat = interpreter.NatState(masq_ip=int(ipaddress.IPv4Address(_NODE)))
    pod = ('tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", src_port=40000, '
           'dst_port=443, {})')
    res = self._through("tc_egress", pod.format("syn=true"), ct, nat)
    port = res.output_packet["src_port"]
    key = ("tcp", _ip(_NODE), _ip("1.1.1.1"), port, 443)
    assert ct.entries()[key] == (interpreter.CT_TRACKED
                                 | interpreter.CT_OPENING)
    self._through("tc_egress", pod.format("ack=true"), ct, nat)
    assert ct.entries()[key] == interpreter.CT_TRACKED
    self._through("tc_egress", pod.format("fin=true, ack=true"), ct, nat)
    assert ct.entries()[key] == (interpreter.CT_TRACKED
                                 | interpreter.CT_FIN_FORWARD)
    self._through(
      "tc_ingress", f'tcp(src_ip="1.1.1.1", dst_ip="{_NODE}", '
      f'src_port=443, dst_port={port}, fin=true, ack=true)', ct, nat)
    assert ct.entries()[key] == (interpreter.CT_TRACKED
                                 | interpreter.CT_FIN_FORWARD
                                 | interpreter.CT_FIN_REVERSE)

  def test_a_servers_reset_is_marked_on_the_anchor(self):
    ct = interpreter.ConntrackTable()
    nat = interpreter.NatState(masq_ip=int(ipaddress.IPv4Address(_NODE)))
    res = self._through(
      "tc_egress", 'tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", '
      'src_port=40000, dst_port=443, syn=true)', ct, nat)
    port = res.output_packet["src_port"]
    self._through(
      "tc_ingress", f'tcp(src_ip="1.1.1.1", dst_ip="{_NODE}", '
      f'src_port=443, dst_port={port}, rst=true)', ct, nat)
    key = ("tcp", _ip(_NODE), _ip("1.1.1.1"), port, 443)
    assert ct.entries()[key] & interpreter.CT_RESET

  def test_a_flow_past_eight_held_ports_is_not_refused(self):
    # The XDP NAT's 8 probes refused a flow whose 8 ports other flows
    # held, and every retransmission of its SYN the same way.
    nat = interpreter.NatState(masq_ip=1)
    cands = interpreter.masq_candidates(
      interpreter._nat_hash(7, 2, 40000, 443))
    assert interpreter._MASQ_ALLOC_TRIES == emitter.MASQ_ALLOC_TRIES == 64
    assert len(set(cands)) == len(cands)
    for i, port in enumerate(cands[:8]):
      nat._reply[("tcp", 2, 1, 443, port)] = ("dnat", 99, i)
    got = interpreter._claim_moved(
      nat, ("tcp", 2, 1, 443, 40000), ("dnat", 7, 40000), True)
    assert got == cands[8]
    # And a later packet of the flow finds the port it was given.
    assert interpreter._claim_moved(
      nat, ("tcp", 2, 1, 443, 40000), ("dnat", 7, 40000), True) == got
    # With all 64 held by others it is refused.
    full = interpreter.NatState(masq_ip=1)
    for i, port in enumerate(cands):
      full._reply[("tcp", 2, 1, 443, port)] = ("dnat", 99, i)
    assert interpreter._claim_moved(
      full, ("tcp", 2, 1, 443, 40000), ("dnat", 7, 40000), True) is None

  def test_a_flow_keeps_a_later_port_when_an_earlier_is_freed(self):
    # Freed by the collector while the flow ran: taking the first free
    # port at every packet moved the flow, and the server reset it.
    nat = interpreter.NatState(masq_ip=1)
    cands = interpreter.masq_candidates(
      interpreter._nat_hash(7, 2, 40000, 443))
    for i, port in enumerate(cands[:3]):
      nat._reply[("tcp", 2, 1, 443, port)] = ("dnat", 99, i)
    flow = (("tcp", 2, 1, 443, 40000), ("dnat", 7, 40000), True)
    assert interpreter._claim_moved(nat, *flow) == cands[3]
    del nat._reply[("tcp", 2, 1, 443, cands[0])]
    assert interpreter._claim_moved(nat, *flow) == cands[3]
    assert ("tcp", 2, 1, 443, cands[0]) not in nat._reply

  def test_a_syn_reopens_a_closed_anchor(self):
    # The pod reused its port before the collector took the old
    # connection's anchor: the new one starts `opening`, not closed.
    ct = interpreter.ConntrackTable()
    nat = interpreter.NatState(masq_ip=int(ipaddress.IPv4Address(_NODE)))
    pod = ('tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", src_port=40000, '
           'dst_port=443, {})')
    port = self._through("tc_egress", pod.format("syn=true"), ct,
                         nat).output_packet["src_port"]
    self._through("tc_egress", pod.format("rst=true"), ct, nat)
    key = ("tcp", _ip(_NODE), _ip("1.1.1.1"), port, 443)
    assert ct.entries()[key] & interpreter.CT_RESET
    self._through("tc_egress", pod.format("syn=true"), ct, nat)
    assert ct.entries()[key] == (interpreter.CT_TRACKED
                                 | interpreter.CT_OPENING)

  def test_two_flows_that_start_together_walk_apart(self):
    # One stride for every flow (the XDP NAT's) made each flow's ports a
    # stretch of one cycle, and held ports gathered in runs: a pod's
    # rapid connections were refused with three quarters of the range
    # free. Flows starting a port apart now share almost none.
    seen, pair = {}, None
    for sport in range(32768, 61000):
      h = interpreter._nat_hash(_ip("10.244.0.10"), _ip("192.0.2.7"),
                                sport, 443)
      first = seen.setdefault(h & 0xFFF, h)
      if first != h and ((first >> 16) - (h >> 16)) % 4096:
        pair = (first, h)
        break
    assert pair is not None
    a, b = (interpreter.masq_candidates(x) for x in pair)
    assert a[0] == b[0] and len(set(a) & set(b)) < 8, (a, b)

  def test_a_bench_run_is_not_refused_below_nine_tenths(self):
    # A pod's ports as Linux gives them to rapid connections to one
    # server (even steps), replayed: no flow refused while 3,600 of
    # 4,096 ports are held (the first is at 3,823); with one stride for
    # every flow, the first was refused at 3,041.
    nat = interpreter.NatState(masq_ip=1)
    pod, srv = _ip("10.244.0.10"), _ip("192.0.2.7")
    for n in range(3600):
      sport = 32768 + (2 * n) % 28232
      got = interpreter._claim_moved(
        nat, ("tcp", srv, 1, 443, sport), ("dnat", pod, sport), True)
      assert got is not None, n

  def test_a_refused_flow_installs_nothing(self):
    nat = interpreter.NatState(masq_ip=1)
    for i in range(8):
      nat._reply[("tcp", 2, 1, 443, 61440 + i)] = ("dnat", 99, i)
    before = dict(nat._reply)
    got = interpreter._claim_moved(
      nat, ("tcp", 2, 1, 443, 40000), ("dnat", 7, 40000), True)
    # Whatever the probes landed on, a refusal changes nothing; an
    # acceptance adds exactly one mapping.
    if got is None:
      assert nat._reply == before
    else:
      assert len(nat._reply) == len(before) + 1


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 40
    assert len(_MASQUERADED) >= 6
    assert len(_cases("fail_")) >= 6
    assert len(_cases("seq_")) >= 1

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _MASQUERADED, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_masquerades_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "masquerade_out",
      lambda work, *a: interpreter.MasqOutcome(packet=work))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _REPLIES, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_translates_back_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "translate_reply",
      lambda packet, *a: interpreter.MasqOutcome(packet=packet))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _REMOTE, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_sends_to_a_remote_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "send_to_remote",
      lambda work, *a: interpreter.MasqOutcome(
        packet=work, action=interpreter.XdpAction.PASS))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _MASQUERADED[:3], ids=lambda p: p.stem)
  def test_an_interpreter_that_keeps_the_port_goes_red(
      self, monkeypatch, path):
    # The XDP NAT's rule, the original port when free: what the node's
    # own sockets would collide with.
    def keep(nat, key, value, has_ports):
      nat._reply[key] = value
      return key[4]
    monkeypatch.setattr(interpreter, "_claim_moved", keep)
    case = pkt.load(path)
    if case.packet.fields.get("proto") == "icmp":
      pytest.skip("an echo has no port")
    assert _statuses(fwl_runner.run_case(case))["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _LEFT_ALONE, ids=lambda p: p.stem)
  def test_an_interpreter_that_ignores_the_cluster_goes_red(
      self, monkeypatch, path):
    real = interpreter.masquerade_out
    monkeypatch.setattr(
      interpreter, "masquerade_out",
      lambda work, decl, nat, eps, tables, ct: real(
        work, decl, nat, eps, {}, ct))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  def test_an_interpreter_that_masquerades_the_node_goes_red(
      self, monkeypatch):
    # Every source an endpoint's, the uplink's own included.
    real = interpreter._local_endpoint

    def any_owner(addr, endpoints):
      e = real(addr, endpoints)
      return None if e is None else type(e)(
        ifname=e.ifname, addrs=e.addrs, mac=e.mac, host_mac=e.host_mac,
        ident=e.ident, zone="pods")
    monkeypatch.setattr(interpreter, "_local_endpoint", any_owner)
    path = _DIR / "pass_the_nodes_own_traffic_is_not_masqueraded.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REPLIES, ids=lambda p: p.stem)
  def test_an_object_that_never_translates_back_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_MASQ_IN_CALL", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _MASQUERADED, ids=lambda p: p.stem)
  def test_an_object_that_never_masquerades_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_route_through_zone_out", lambda t: t)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REMOTE, ids=lambda p: p.stem)
  def test_an_object_that_never_sends_to_a_remote_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_route_through_svc_remote", lambda t: t)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _REMOTE[:2], ids=lambda p: p.stem)
  def test_an_object_that_never_marks_a_remote_backend_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "SVC_REMOTE_MARK", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,cut,paste", [
    # The uplink's own address masqueraded (the endpoint's zone ignored).
    ("pass_the_nodes_own_traffic_is_not_masqueraded",
     "  if (!ep || ep->zone == 0x{zone_id:08X}u) return XDP_PASS;",
     "  if (!ep) return XDP_PASS;"),
    # The cluster's own ranges masqueraded.
    ("pass_pod_to_a_pod_on_another_node_is_not_masqueraded",
     "  if (fwl_tbl_{table_id}_v4(bpf_ntohl(p.daddr))) return XDP_PASS;",
     ""),
    # Any source masqueraded, endpoint or not.
    ("pass_a_source_no_endpoint_owns_is_not_masqueraded",
     "  if (!ep || ep->zone == 0x{zone_id:08X}u) return XDP_PASS;",
     "  if (ep && ep->zone == 0x{zone_id:08X}u) return XDP_PASS;"),
    # Every ICMP type masqueraded, not just an echo request.
    ("pass_an_echo_reply_from_a_pod_is_not_masqueraded",
     "  if (proto == IPPROTO_ICMP && p.icmp_type != 8) return XDP_PASS;",
     ""),
  ])
  def test_a_broken_masquerade_fails_on_bpf(self, monkeypatch, stem, cut,
                                            paste):
    self._plant(monkeypatch, "_MASQ_OUT_TEMPLATE", cut, paste)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # An ICMP error read as the echo reply its ports-0 key matches.
    ("pass_an_icmp_error_is_not_read_as_an_echo_reply", "_MASQ_IN_TEMPLATE",
     "  if (proto == IPPROTO_ICMP) {{\n"
     "    if (FWL_ICMP_IS_ERROR(p.icmp_type)) return fwl_masq_err(ctx, &p);\n"
     "    if (p.icmp_type != 0) return FWL_CONTINUE;\n"
     "  }}\n",
     ""),
    # A remote backend's reply left to the stack.
    ("pass_a_remote_backends_reply_is_sent_back", "_MASQ_REPLY_FORWARD",
     "      return fwl_masq_fib(ctx, FWL_MASQ_STAT_REPLY_FORWARDED);",
     "      ;"),
    # The port kept, as the XDP NAT prefers.
    ("pass_pod_to_the_internet_leaves_from_the_node",
     "_MASQ_HELPERS_TEMPLATE",
     "    __u16 cand = (__u16)(FWL_MASQ_PORT_BASE",
     "    __u16 cand = i == 0 ? rv->new_port : (__u16)(FWL_MASQ_PORT_BASE"),
    # A later packet of a flow not recognised as its own: a new port.
    ("pass_a_later_packet_keeps_its_port", "_MASQ_HELPERS_TEMPLATE",
     "    if (cx->new_addr == rv->new_addr && cx->new_port == rv->new_port &&\n"
     "        cx->nat_type == rv->nat_type) {{",
     "    if (0) {{"),
    # The first free port taken before the flow's own is looked for: a
    # flow on a later port moved when an earlier one is freed.
    ("pass_a_flow_keeps_its_port_when_an_earlier_one_is_freed",
     "_MASQ_HELPERS_TEMPLATE",
     "      if (!free) free = cand;\n      continue;",
     "      free = cand;\n      break;"),
    # A refused claim translated anyway.
    ("pass_every_probe_taken_is_refused_and_dropped", "_MASQ_OUT_TEMPLATE",
     "  if (fwl_masq_snat(ctx, &p, me)) return XDP_DROP;",
     "  fwl_masq_snat(ctx, &p, me);"),
    # The L4 checksum left alone for the address: the receiver discards
    # it. Only the checksum recomputation sees it.
    ("pass_pod_to_the_internet_leaves_from_the_node",
     "_MASQ_HELPERS_TEMPLATE",
     "    if (ports && bpf_l4_csum_replace(ctx, csum_off, from_a, to_a,\n"
     "                                     mangled | BPF_F_PSEUDO_HDR |\n"
     "                                     sizeof(to_a)))\n"
     "      return -1;\n",
     ""),
  ])
  def test_a_broken_translation_fails_on_bpf(self, monkeypatch, stem, which,
                                             cut, paste):
    self._plant(monkeypatch, which, cut, paste)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_address_map_left_empty_goes_red(self, monkeypatch):
    # The BPF oracle not told who the local endpoints are: every
    # masquerade case reads its pod as nobody's.
    monkeypatch.setattr(fwl_runner, "_endpoint_addr_map_init",
                        lambda *a, **k: {})
    path = _DIR / "pass_pod_to_the_internet_leaves_from_the_node.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))["bpf"] == "fail"

  @staticmethod
  def _plant(monkeypatch, which, cut, paste):
    # `cut` is written as it appears in the template's source: doubled
    # braces in a format string, its placeholders as they are.
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))


class TestIcmpErrorsAreNotVacuous:
  """Each part of the ICMP-error translation, planted wrong, goes red."""

  def test_there_are_enough_cases(self):
    assert len(_ERRORS) == 6
    assert len(_ERRORS_LEFT_ALONE) == 5

  # The interpreter.

  @pytest.mark.parametrize("path", _ERRORS, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_translates_an_error_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "_translate_error",
      lambda packet, *a: interpreter.MasqOutcome(packet=packet))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  def test_an_interpreter_that_translates_for_no_pod_goes_red(
      self, monkeypatch):
    real = interpreter._translate_error

    def anyone(packet, decl, nat, endpoints):
      return real(packet, dataclasses.replace(decl, snat_remote=True),
                  nat, endpoints)
    monkeypatch.setattr(interpreter, "_translate_error", anyone)
    path = _DIR / "pass_an_error_whose_mapping_is_no_pod_is_left_alone.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  def test_an_interpreter_that_reads_the_outer_key_goes_red(
      self, monkeypatch):
    # The error's own ports-0 tuple consulted as an echo reply's.
    real = interpreter.translate_reply

    def outer(packet, decl, nat, endpoints, ct=None):
      return real({**packet, "icmp_type": 0}, decl, nat, endpoints, ct)
    monkeypatch.setattr(interpreter, "translate_reply", outer)
    path = _DIR / "pass_an_icmp_error_is_not_read_as_an_echo_reply.pkt"
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _ERRORS, ids=lambda p: p.stem)
  def test_an_object_that_never_translates_an_error_goes_red(
      self, monkeypatch, path):
    TestTheCorpusIsNotVacuous._plant(
      monkeypatch, "_MASQ_IN_TEMPLATE",
      "    if (FWL_ICMP_IS_ERROR(p.icmp_type)) return fwl_masq_err(ctx, &p);\n",
      "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # The outer destination left as the node: the pod never gets it.
    ("pass_frag_needed_about_a_tcp_flow_reaches_the_pod",
     "_MASQ_IN_TEMPLATE",
     "  if (fwl_masq_rewrite(ctx, IPPROTO_ICMP, p->l4, FWL_MASQ_DADDR, "
     "p->daddr,\n                       pod, 0, 0, 0))\n"
     "    return XDP_DROP;\n",
     ""),
    # The embedded source left as the node: the pod's stack discards it.
    ("pass_frag_needed_about_a_ping_reaches_the_pod", "_MASQ_IN_TEMPLATE",
     "      bpf_skb_store_bytes(ctx, FWL_MASQ_IN_SADDR, &pod, sizeof(pod), 0))",
     "      0)"),
    # The embedded header's checksum left alone: only the recomputation
    # sees it.
    ("pass_frag_needed_about_a_ping_reaches_the_pod", "_MASQ_IN_TEMPLATE",
     "  if (bpf_l3_csum_replace(ctx, FWL_MASQ_IN_CSUM, in_src, pod, "
     "sizeof(pod)) ||\n",
     "  if ("),
    # The embedded port left as the node's.
    ("pass_frag_needed_about_a_udp_flow_reaches_the_pod",
     "_MASQ_IN_TEMPLATE",
     "  if (in_sport != pod_port) {{", "  if (0) {{"),
    # The ICMP checksum left alone for the embedded port.
    ("pass_frag_needed_about_a_tcp_flow_reaches_the_pod",
     "_MASQ_IN_TEMPLATE",
     "    if (bpf_l3_csum_replace(ctx, FWL_MASQ_ICSUM, in_sport, pod_port,\n"
     "                            sizeof(pod_port)) ||\n",
     "    if ("),
    # An echo's error keyed on its identifier, not ports 0.
    ("pass_frag_needed_about_a_ping_reaches_the_pod", "_MASQ_IN_TEMPLATE",
     "  if (in_proto == IPPROTO_TCP || in_proto == IPPROTO_UDP) {{\n"
     "    in_sport = in.sport;",
     "  if (in_proto != 0) {{\n    in_sport = in.sport;"),
    # An error translated for a mapping to no pod of this node.
    ("pass_an_error_whose_mapping_is_no_pod_is_left_alone",
     "_MASQ_ERR_LOCAL_ONLY", "  if (!local) return FWL_CONTINUE;\n", ""),
    # A datagram from another address read as the node's.
    ("pass_an_error_about_another_address_is_left_alone",
     "_MASQ_IN_TEMPLATE",
     "  if (in_src != p->daddr) return FWL_CONTINUE;\n", ""),
    # Fewer than the 8 embedded transport bytes accepted.
    ("pass_a_truncated_error_is_left_alone", "_MASQ_IN_TEMPLATE",
     "  if (bpf_skb_load_bytes(ctx, FWL_MASQ_IN_IP, &in, sizeof(in)))",
     "  if (bpf_skb_load_bytes(ctx, FWL_MASQ_IN_IP, &in, 24))"),
    # A NodePort client's error left to the stack, not sent back.
    ("pass_an_error_about_a_nodeport_flow_is_sent_back_to_its_client",
     "_MASQ_ERR_FORWARD",
     "  if (!local) return fwl_masq_fib(ctx, FWL_MASQ_STAT_REPLY_FORWARDED);"
     "\n", ""),
  ])
  def test_a_broken_error_translation_fails_on_bpf(
      self, monkeypatch, stem, which, cut, paste):
    TestTheCorpusIsNotVacuous._plant(monkeypatch, which, cut, paste)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses


def _ip(text):
  return int(ipaddress.IPv4Address(text))


def _nat_key(proto, src, dst, sport, dport):
  return (struct.pack(">II", _ip(src), _ip(dst))
          + struct.pack("<HHB", sport, dport, proto) + b"\0\0\0")


@_SKIP_NO_BPF
class TestTheRoundTripOnBpf:
  """The mapping one hook writes, read by the other, through BPF maps.

  The egress object runs first; what it left in `fwl_nat` is the seed of
  the ingress object's run on the reply, byte for byte. A mapping the
  egress wrote in a shape the ingress does not read, or under a key the
  reply does not present, comes back untranslated.
  """

  _ENDPOINTS = [
    ("10.244.0.10", "pods"), (_NODE, "uplink"),
  ]

  def _run(self, hook, builder, seed_nat=None, tables=None, setup=None,
           seed_ct=None):
    p = fwl_runner._zone_program(_analyze(_POLICY), "uplink", hook)
    c = emitter.emit(p)
    from fwl import endpoint_addrs as ep
    eps = ep.resolve_zones(ep.parse([
      {"ifname": f"e{i}", "addr": a, "mac": f"02:00:00:00:00:{i:02x}",
       "host_mac": f"02:00:00:00:01:{i:02x}", "ident": 256 + i, "zone": z}
      for i, (a, z) in enumerate(self._ENDPOINTS)]), "uplink")
    case_tables = {"cluster": ["10.244.0.0/16", "172.18.0.0/24"],
                   **(tables or {})}
    map_init = {}
    for name, entries in fwl_runner._build_table_map_init(
        p, case_tables).items():
      map_init[name] = entries
    map_init.update(fwl_runner._service_lb_init(p, case_tables))
    map_init.update(fwl_runner._endpoint_addr_map_init(c, eps))
    map_init["fwl_nat_cfg"] = {struct.pack("<I", 0):
                               struct.pack(">I", _ip(_NODE))}
    if seed_nat:
      map_init["fwl_nat"] = seed_nat
    if seed_ct:
      map_init["conntrack"] = seed_ct
    packet = pkt._build_from_spec(builder, None)
    return bpf_runner.run_full(c, packet.raw, map_init, 0, False,
                               netns_setup=setup), c

  @staticmethod
  def _fields(raw):
    return fwl_runner._decode_output_packet(raw)

  def test_a_masqueraded_flow_comes_back_to_its_pod(self):
    out, _ = self._run(
      "tc_egress", 'tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", '
      'src_port=40000, dst_port=443, syn=true)')
    sent = self._fields(out.output_packet)
    assert sent["src_ip"] == _NODE
    port = sent["src_port"]
    nat = out.nat_maps["fwl_nat"]
    assert list(nat) == [_nat_key(6, "1.1.1.1", _NODE, 443, port)]
    # The anchor fd's collector asks before it frees the mapping.
    ct = {k[:12] for k in out.nat_maps["conntrack"]}
    assert (struct.pack(">II", _ip(_NODE), _ip("1.1.1.1"))
            + struct.pack("<HH", port, 443)) in ct
    back, _ = self._run(
      "tc_ingress", f'tcp(src_ip="1.1.1.1", dst_ip="{_NODE}", '
      f'src_port=443, dst_port={port}, syn=true, ack=true)', seed_nat=nat)
    got = self._fields(back.output_packet)
    assert (got["dst_ip"], got["dst_port"]) == ("10.244.0.10", 40000)
    assert fwl_runner._checksum_diag(back.output_packet) is None

  def test_the_anchor_is_marked_both_ways(self):
    # `opening` from the pod's SYN, open from its ACK, its FIN at the
    # egress object; the server's FIN, and a RST, at the ingress one,
    # on the anchor the egress object made: closed, so the collector
    # frees the mapping (a day, when nothing marked it).
    pod = ('tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", src_port=40000, '
           'dst_port=443, {})')
    out, _ = self._run("tc_egress", pod.format("syn=true"))
    port = self._fields(out.output_packet)["src_port"]
    nat = out.nat_maps["fwl_nat"]
    anchor = (struct.pack(">II", _ip(_NODE), _ip("1.1.1.1"))
              + struct.pack("<HHB", port, 443, 6) + b"\0\0\0")

    def state(ct):
      return ct[anchor][16]
    ct = out.nat_maps["conntrack"]
    assert state(ct) == 0x81
    for flags, want in (("ack=true", 0x01), ("fin=true, ack=true", 0x11)):
      out, _ = self._run("tc_egress", pod.format(flags), seed_nat=nat,
                         seed_ct=ct)
      assert self._fields(out.output_packet)["src_port"] == port
      ct = out.nat_maps["conntrack"]
      assert state(ct) == want, flags
    reply = (f'tcp(src_ip="1.1.1.1", dst_ip="{_NODE}", src_port=443, '
             f'dst_port={port}, {{}})')
    back, _ = self._run("tc_ingress", reply.format("fin=true, ack=true"),
                        seed_nat=nat, seed_ct=ct)
    assert state(back.nat_maps["conntrack"]) == 0x31
    got = self._fields(back.output_packet)
    assert (got["dst_ip"], got["dst_port"]) == ("10.244.0.10", 40000)
    # A plain reply marks nothing; a RST marks the reset.
    back, _ = self._run("tc_ingress", reply.format("ack=true"),
                        seed_nat=nat, seed_ct=out.nat_maps["conntrack"])
    assert state(back.nat_maps["conntrack"]) == 0x11
    back, _ = self._run("tc_ingress", reply.format("rst=true"),
                        seed_nat=nat, seed_ct=out.nat_maps["conntrack"])
    assert state(back.nat_maps["conntrack"]) == 0x15
    # The pod's SYN on the tuple again, the old anchor not yet taken: a
    # new connection, `opening` again, on the port it had.
    again, _ = self._run("tc_egress", pod.format("syn=true"), seed_nat=nat,
                         seed_ct=back.nat_maps["conntrack"])
    assert self._fields(again.output_packet)["src_port"] == port
    assert state(again.nat_maps["conntrack"]) == 0x81

  @pytest.mark.parametrize("proto,builder", [
    ("tcp", 'tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", src_port=40000, '
     'dst_port=443, syn=true)'),
    ("udp", 'udp(src_ip="10.244.0.10", dst_ip="1.1.1.1", src_port=40000, '
     'dst_port=443)'),
    ("icmp", 'icmp(src_ip="10.244.0.10", dst_ip="1.1.1.1", type=8)'),
  ])
  def test_frag_needed_about_a_masqueraded_flow_reaches_its_pod(
      self, proto, builder):
    # Path MTU behind the node: what the egress object claimed is what
    # a router's error carries, and the ingress object gives it back.
    out, _ = self._run("tc_egress", builder)
    sent = self._fields(out.output_packet)
    assert sent["src_ip"] == _NODE
    port = sent.get("src_port", 0) if proto != "icmp" else 0
    ports = (f", inner_src_port={port}, inner_dst_port=443"
             if proto != "icmp" else "")
    back, _ = self._run(
      "tc_ingress", f'icmperr(src_ip="198.51.100.1", dst_ip="{_NODE}", '
      f'type=3, code=4, mtu=1400, inner_proto="{proto}", '
      f'inner_src_ip="{_NODE}", inner_dst_ip="1.1.1.1"{ports})',
      seed_nat=out.nat_maps["fwl_nat"])
    got = self._fields(back.output_packet)
    assert (got["dst_ip"], got["inner_src_ip"]) == (
      "10.244.0.10", "10.244.0.10")
    if proto != "icmp":
      assert got["inner_src_port"] == 40000
    assert fwl_runner._checksum_diag(back.output_packet) is None

  def test_a_nodeport_flow_sent_on_comes_back_to_its_client(self):
    tables = {"services": [f"{_NODE}:30080/tcp=7"],
              "svc_backends": ["7/10.244.1.20:8080"]}
    out, _ = self._run(
      "tc_ingress", f'tcp(src_ip="203.0.113.5", dst_ip="{_NODE}", '
      'src_port=51000, dst_port=30080, syn=true)', tables=tables)
    sent = self._fields(out.output_packet)
    assert (sent["src_ip"], sent["dst_ip"], sent["dst_port"]) == (
      _NODE, "10.244.1.20", 8080)
    port = sent["src_port"]
    back, _ = self._run(
      "tc_ingress", f'tcp(src_ip="10.244.1.20", dst_ip="{_NODE}", '
      f'src_port=8080, dst_port={port}, syn=true, ack=true)',
      seed_nat=out.nat_maps["fwl_nat"], tables=tables)
    got = self._fields(back.output_packet)
    assert (got["dst_ip"], got["dst_port"]) == ("203.0.113.5", 51000)

  @pytest.mark.skipif(not bpf_runner.can_build_netns(),
                      reason="needs CAP_SYS_ADMIN for a network namespace")
  def test_a_route_sends_it_on_as_a_router_would(self):
    # The oracles' world has no route; this one has: the backend's pod
    # range via a next hop on a dummy uplink, its MAC known.
    setup = [
      ["ip", "link", "set", "lo", "up"],
      ["sysctl", "-qw", "net.ipv4.conf.all.forwarding=1"],
      ["sysctl", "-qw", "net.ipv4.conf.lo.forwarding=1"],
      ["ip", "link", "add", "up0", "address", "02:42:ac:12:00:03",
       "type", "dummy"],
      ["ip", "addr", "add", f"{_NODE}/24", "dev", "up0"],
      ["ip", "link", "set", "up0", "up"],
      ["ip", "neigh", "replace", "172.18.0.4", "lladdr",
       "02:42:ac:12:00:04", "dev", "up0", "nud", "permanent"],
      ["ip", "route", "add", "10.244.1.0/24", "via", "172.18.0.4"],
    ]
    tables = {"services": [f"{_NODE}:30080/tcp=7"],
              "svc_backends": ["7/10.244.1.20:8080"]}
    out, c = self._run(
      "tc_ingress", f'tcp(src_ip="203.0.113.5", dst_ip="{_NODE}", '
      'src_port=51000, dst_port=30080, syn=true, ttl=64)',
      tables=tables, setup=setup)
    assert out.action == interpreter.XdpAction.REDIRECT
    raw = out.output_packet
    assert raw[0:6] == bytes.fromhex("0242ac120004")
    assert raw[6:12] == bytes.fromhex("0242ac120003")
    assert raw[14 + 8] == 63
    assert fwl_runner._checksum_diag(raw) is None
    stats = fwl_runner._masq_named(c, out.masq_deltas)
    assert stats == {"forwarded": 1}

  @pytest.mark.skipif(not bpf_runner.can_build_netns(),
                      reason="needs CAP_SYS_ADMIN for a network namespace")
  def test_an_error_for_a_nodeport_client_is_sent_back_by_the_fib(self):
    # A remote backend's fragmentation needed about a NodePort flow this
    # node sent on: translated back to the client and routed out, as
    # the flow's reply is.
    setup = [
      ["ip", "link", "set", "lo", "up"],
      ["sysctl", "-qw", "net.ipv4.conf.all.forwarding=1"],
      ["sysctl", "-qw", "net.ipv4.conf.lo.forwarding=1"],
      ["ip", "link", "add", "up0", "address", "02:42:ac:12:00:03",
       "type", "dummy"],
      ["ip", "addr", "add", f"{_NODE}/24", "dev", "up0"],
      ["ip", "link", "set", "up0", "up"],
      ["ip", "neigh", "replace", "172.18.0.1", "lladdr",
       "02:42:ac:12:00:01", "dev", "up0", "nud", "permanent"],
      ["ip", "route", "add", "203.0.113.0/24", "via", "172.18.0.1"],
    ]
    # fwl_nat_value: stamp, the client (network order), its port, DNAT.
    seed = {_nat_key(6, "10.244.1.20", _NODE, 8080, 61703):
            struct.pack("<Q", 0) + struct.pack(">I", _ip("203.0.113.5"))
            + struct.pack("<HBB", 51000, 2, 0)}
    out, c = self._run(
      "tc_ingress", f'icmperr(src_ip="10.244.1.20", dst_ip="{_NODE}", '
      'type=3, code=4, mtu=1400, inner_proto="tcp", '
      f'inner_src_ip="{_NODE}", inner_dst_ip="10.244.1.20", '
      'inner_src_port=61703, inner_dst_port=8080, ttl=64)',
      seed_nat=seed, setup=setup)
    assert out.action == interpreter.XdpAction.REDIRECT
    raw = out.output_packet
    assert raw[0:6] == bytes.fromhex("0242ac120001")
    assert raw[14 + 8] == 63
    got = self._fields(raw)
    assert (got["dst_ip"], got["inner_src_ip"], got["inner_src_port"]) == (
      "203.0.113.5", "203.0.113.5", 51000)
    assert fwl_runner._checksum_diag(raw) is None
    assert fwl_runner._masq_named(c, out.masq_deltas) == {
      "reply_forwarded": 1}

  @pytest.mark.skipif(not bpf_runner.can_build_netns(),
                      reason="needs CAP_SYS_ADMIN for a network namespace")
  def test_a_next_hop_with_no_neighbour_is_resolved_by_the_kernel(self):
    setup = [
      ["ip", "link", "set", "lo", "up"],
      ["sysctl", "-qw", "net.ipv4.conf.all.forwarding=1"],
      ["sysctl", "-qw", "net.ipv4.conf.lo.forwarding=1"],
      ["ip", "link", "add", "up0", "type", "dummy"],
      ["ip", "addr", "add", f"{_NODE}/24", "dev", "up0"],
      ["ip", "link", "set", "up0", "up"],
      ["ip", "route", "add", "10.244.1.0/24", "via", "172.18.0.4"],
    ]
    tables = {"services": [f"{_NODE}:30080/tcp=7"],
              "svc_backends": ["7/10.244.1.20:8080"]}
    out, c = self._run(
      "tc_ingress", f'tcp(src_ip="203.0.113.5", dst_ip="{_NODE}", '
      'src_port=51000, dst_port=30080, syn=true)',
      tables=tables, setup=setup)
    # bpf_redirect_neigh: the kernel resolves the hop and writes the
    # MACs as it transmits, which a test run does not.
    assert out.action == interpreter.XdpAction.REDIRECT
    assert fwl_runner._masq_named(c, out.masq_deltas) == {"forwarded": 1}
