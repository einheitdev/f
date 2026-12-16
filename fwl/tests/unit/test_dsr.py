"""Direct server return: a NodePort flow answered by the backend's node.

`endpoints uplink { ... snat_remote = on dsr = <cidr4 set> }` sends a
Service flow for a backend in the set on with the client's own address,
its first packet carrying the frontend in an IPv4 option, and reads that
option on the backend's node, where the reply's reverse entry is written
and the option removed (FWL_V04_SPEC.md § Direct server return). These
tests hold the language, the emitter and the model to that, plant each
defect the `50_dsr` corpus exists to catch and require the corpus to go
red in the oracle the defect is in, and send the option through a real
FIB in a network namespace, which the oracles' world does not have.
"""
import dataclasses
import struct
from pathlib import Path

import pytest

from fwl import analyzer, bpf_runner, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "50_dsr"
_CASES = sorted(_DIR.glob("*.pkt"))
_NODE = "172.18.0.3"

_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs CAP_SYS_ADMIN for a network namespace")
_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner.can_build_netns(), reason="needs root for the BPF oracle")

_TABLES = """\
table cluster {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}
table dsr_peers {
  kind = cidr4
  max = 256
  source = "/var/lib/f/tables/dsr_peers.txt"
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
"""

_UPLINK = (
  "endpoints pods { services = services }\n"
  "endpoints uplink { services = services source_check = off "
  "masquerade = cluster snat_remote = on dsr = dsr_peers }\n")

_POLICY = _TABLES + _UPLINK + "\n@tc_ingress(uplink)\nallow\n"
_POLICY_SNAT = _POLICY.replace(" dsr = dsr_peers", "")


def _analyze(src: str):
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _load(stem):
  return pkt.load(_DIR / f"{stem}.pkt")


def _ip(text: str) -> int:
  a, b, c, d = (int(x) for x in text.split("."))
  return (a << 24) | (b << 16) | (c << 8) | d


def _named(pred):
  return [p for p in _CASES if p.name.startswith(("pass_", "seq_"))
          and pred(p.stem)]


# What each group of cases is about, by name: the option sent, read,
# refused; the replies given the frontend.
_SENT = _named(lambda s: (
  "carries" in s or "carried" in s or "still_sent" in s
  or "without_the_option" in s) and "nothing" not in s)
# Of those, the ones whose packet gains the option.
_SENT_OPT = [p for p in _SENT
             if (pkt.load(p).expected.get("output_packet") or {}).get("dsr")
             or p.stem.startswith("seq_")]
_ACCEPTED = _named(lambda s: "accepted" in s or s.startswith("seq_a_dsr")
                   or s.startswith("seq_udp"))
_REFUSED = _named(lambda s: "refused" in s)


def _uplink_c(policy=_POLICY, hook="tc_ingress"):
  return emitter.emit(fwl_runner._zone_program(_analyze(policy), "uplink",
                                               hook))


class TestTheLanguage:
  """The zone attribute and what it refuses."""

  def test_the_attribute_parses(self):
    unit = parser.parse(_POLICY)
    up = next(e for e in unit.endpoints if e.name == "uplink")
    assert up.dsr.name == "dsr_peers"
    pods = next(e for e in unit.endpoints if e.name == "pods")
    assert pods.dsr is None

  def test_the_table_is_bound(self):
    program = _analyze(_POLICY)
    up = next(e for e in program.endpoints if e.name == "uplink")
    assert up.dsr.resolved == "dsr_peers"
    assert up.dsr.table_id is not None

  def test_the_unknown_attribute_message_names_it(self):
    with pytest.raises(FwlException) as err:
      parser.parse("endpoints uplink { dsrr = x }\n@tc_ingress(uplink)\n"
                   "allow\n")
    assert "dsr" in str(err.value)

  @pytest.mark.parametrize("path", [p for p in _CASES
                                    if p.name.startswith("fail_")],
                           ids=lambda p: p.stem)
  def test_each_refusal_says_why(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.detail) for o in result.oracles]


class TestTheEmitter:
  """What a zone with `dsr` carries, and that nothing else changes."""

  def test_a_zone_without_dsr_carries_none_of_it(self):
    for hook in ("tc_ingress", "tc_egress"):
      c = _uplink_c(_POLICY_SNAT, hook)
      assert "fwl_dsr" not in c and "FWL_DSR" not in c
      assert "FWL_SVC_REV_DSR" not in c

  def test_the_pods_objects_are_unchanged_by_it(self):
    def pods(policy, hook):
      return emitter.emit(fwl_runner._zone_program(
        _analyze(policy), "pods", hook))
    for hook in ("tc_ingress", "tc_egress"):
      assert pods(_POLICY, hook) == pods(_POLICY_SNAT, hook)

  def test_only_the_ingress_object_reads_and_sends(self):
    ing = _uplink_c(_POLICY, "tc_ingress")
    egr = _uplink_c(_POLICY, "tc_egress")
    assert "fwl_dsr_in(ctx)" in ing and "fwl_dsr_send(ctx, &p)" in ing
    assert "fwl_dsr_in" not in egr and "fwl_dsr_send" not in egr

  def test_the_stats_map_is_shared_and_classified(self):
    kind = next(k for k in emitter._MAP_KINDS if k.base == r"fwl_dsr_stats")
    assert kind.scope == emitter.MapScope.SHARED
    assert kind.lifetime == emitter.MapLifetime.POLICY

  def test_the_slot_names_are_read_off_the_source(self):
    assert emitter.dsr_stat_names(_uplink_c()) == {
      0: "sent", 1: "option", 2: "snat", 3: "dropped", 4: "accepted",
      5: "refused"}

  def test_the_option_is_the_one_pkt_writes(self):
    c = _uplink_c()
    assert f"#define FWL_DSR_OPT_TYPE 0x{pkt.DSR_OPT_TYPE:02X}" in c
    assert f"#define FWL_DSR_OPT_LEN  {pkt.DSR_OPT_LEN}" in c

  def test_the_reverse_flag_is_the_one_the_oracles_read(self):
    from fwl import service_lb
    assert f"#define FWL_SVC_REV_DSR  {service_lb.REV_DSR}" in _uplink_c()

  def test_the_bundle_compiles(self, tmp_path):
    src = tmp_path / "p.fw"
    src.write_text(_POLICY + "\n@tc_egress(uplink)\nallow\n")
    from click.testing import CliRunner
    from fwl import cli
    out = CliRunner().invoke(cli.main, ["compile", "--bundle",
                                        str(tmp_path / "b"), str(src)])
    assert out.exit_code == 0, out.output
    assert (tmp_path / "b" / "uplink.tc_ingress.bpf.o").exists()


class TestThePktFormat:
  """The builder's option and the decoder's reading of it."""

  def test_the_builder_writes_the_option(self):
    p = pkt._build_from_spec(
      'tcp(src_ip="203.0.113.5", dst_ip="10.244.1.20", syn=true, '
      'dsr="172.18.0.3:30080")', None)
    ip = p.raw[14:]
    assert ip[0] == 0x47
    assert ip[20:28] == bytes([0x9E, 8]) + struct.pack(">H", 30080) + bytes(
      [172, 18, 0, 3])
    assert p.fields["_dsr"] == "172.18.0.3:30080"
    assert fwl_runner._checksum_diag(p.raw) is None

  def test_the_decoder_reads_it_back(self):
    p = pkt._build_from_spec(
      'udp(src_ip="203.0.113.5", dst_ip="10.244.1.20", '
      'dsr="198.51.100.7:53")', None)
    got = fwl_runner._decode_output_packet(p.raw)
    assert (got["ihl"], got["dsr"]) == (7, "198.51.100.7:53")

  def test_other_options_are_no_frontend(self):
    p = pkt._build_from_spec('tcp(ihl=7)', None)
    assert fwl_runner._decode_output_packet(p.raw)["dsr"] is None

  @pytest.mark.parametrize("bad", ['"172.18.0.3"', '"172.18.0.3:70000"',
                                   '"nope:80"'])
  def test_a_malformed_frontend_is_refused(self, bad):
    with pytest.raises(ValueError):
      pkt._build_from_spec(f"tcp(dsr={bad})", None)


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 30
    assert len(_SENT) >= 5 and len(_ACCEPTED) >= 5 and len(_REFUSED) >= 6
    assert len([p for p in _CASES if p.name.startswith("seq_")]) >= 5
    assert len([p for p in _CASES if p.name.startswith("fail_")]) >= 4

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _ACCEPTED + _REFUSED,
                           ids=lambda p: p.stem)
  def test_an_interpreter_that_reads_no_option_goes_red(self, monkeypatch,
                                                        path):
    monkeypatch.setattr(interpreter, "dsr_in", lambda *a, **k: None)
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("path", _SENT, ids=lambda p: p.stem)
  def test_an_interpreter_that_sends_nothing_directly_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "dsr_send", lambda *a, **k: (None, {}))
    assert _statuses(fwl_runner.run_case(pkt.load(path)))[
      "interpreter"] == "fail"

  @pytest.mark.parametrize("stem", [
    "pass_an_option_for_another_services_backend_is_refused",
    "pass_an_option_for_a_backend_on_another_node_is_refused",
  ])
  def test_an_interpreter_that_trusts_any_option_goes_red(
      self, monkeypatch, stem):
    monkeypatch.setattr(interpreter, "_local_endpoint",
                        lambda addr, eps: object())
    real = interpreter._svc_entries

    def every_backend(table_data, ref):
      out = real(table_data, ref)
      if ref is not None and ref.resolved == "svc_backends":
        return [dataclasses.replace(e, key=(7,) + tuple(e.key[1:]))
                for e in out]
      return out
    monkeypatch.setattr(interpreter, "_svc_entries", every_backend)
    assert _statuses(fwl_runner.run_case(_load(stem)))[
      "interpreter"] == "fail"

  def test_an_interpreter_whose_segments_refresh_nothing_goes_red(
      self, monkeypatch):
    real = interpreter._svc_direct
    monkeypatch.setattr(interpreter, "_svc_direct",
                        lambda state, flow, flags, dsr=False, *a, **k: real(
                          state, flow, flags, False, *a, **k))
    assert _statuses(fwl_runner.run_case(
      _load("seq_a_dsr_connection_from_syn_to_close")))[
        "interpreter"] == "fail"

  # The emitted program, under BPF_PROG_TEST_RUN.

  def _plant(self, monkeypatch, which, cut, paste, count=1):
    text = getattr(emitter, which)
    assert text.count(cut) == count, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))

  def _bpf_red(self, path):
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _SENT_OPT, ids=lambda p: p.stem)
  def test_a_send_that_adds_no_option_goes_red(self, monkeypatch, path):
    self._plant(monkeypatch, "_DSR_SEND_TEMPLATE",
                "fwl_dsr_push(ctx, vip, vport))", "0)")
    self._bpf_red(path)

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _SENT, ids=lambda p: p.stem)
  def test_a_send_that_translates_the_source_goes_red(self, monkeypatch,
                                                      path):
    # snat_remote's way for every flow: the option is not reached.
    self._plant(monkeypatch, "DSR_SEND_CALL",
                "fwl_dsr_send(ctx, &p)", "FWL_CONTINUE")
    self._bpf_red(path)

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # The frontend never stashed: the option names 0.0.0.0:0.
    ("pass_a_syn_to_a_remote_backend_carries_its_frontend",
     "SVC_DSR_MARK", "  ctx->cb[1] = f.daddr;\n", ""),
    # The port and the address the wrong way round.
    ("pass_a_loadbalancer_address_is_carried_as_the_frontend",
     "_DSR_SEND_TEMPLATE", "__builtin_memcpy(hdr + 22, &vport",
     "__builtin_memcpy(hdr + 26, &vport"),
    # The header's length left at 5: the option reads as payload.
    ("pass_a_syn_to_a_remote_backend_carries_its_frontend",
     "_DSR_SEND_TEMPLATE", "ip.ihl = 5 + FWL_DSR_OPT_LEN / 4;", ""),
    # The header's checksum not made again.
    ("pass_a_syn_to_a_remote_backend_carries_its_frontend",
     "_DSR_SEND_TEMPLATE", "__builtin_memcpy(hdr + 10, &c, sizeof(c));",
     ""),
    # A datagram's first fragment given the option.
    ("pass_a_udp_first_fragment_goes_the_snat_remote_way",
     "_DSR_SEND_TEMPLATE", "if (ip->frag_off & bpf_htons(0x3FFF)) {{",
     "if (0) {{"),
    # Every TCP segment given the option, not only a SYN.
    ("pass_a_later_segment_is_sent_on_without_the_option",
     "_DSR_SEND_TEMPLATE",
     "opt = fwl_svc_syn(fwl_svc_tcp_flags(ctx, p->proto, p->l4));",
     "opt = 1;"),
    # The set not asked: a backend outside it reached directly too.
    ("pass_a_backend_outside_the_set_keeps_snat_remote",
     "_DSR_SEND_TEMPLATE",
     "if (!fwl_tbl_{table_id}_v4(bpf_ntohl(p->daddr))) return FWL_CONTINUE;",
     ""),
  ])
  def test_a_send_defect_goes_red(self, monkeypatch, stem, which, cut,
                                  paste):
    self._plant(monkeypatch, which, cut, paste)
    self._bpf_red(_DIR / f"{stem}.pkt")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _ACCEPTED, ids=lambda p: p.stem)
  def test_a_receiver_that_reads_no_option_goes_red(self, monkeypatch,
                                                    path):
    self._plant(monkeypatch, "DSR_XLATE_CALL", "fwl_dsr_in(ctx);",
                "FWL_CONTINUE;")
    self._bpf_red(path)

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # The option read and left in place.
    ("pass_an_option_for_a_local_backend_is_accepted_and_removed",
     "_DSR_IN_TEMPLATE", "  if (fwl_dsr_pop(ctx)) {{",
     "  if (0) {{"),
    # The entry written without its flag.
    ("pass_an_option_for_a_local_backend_is_accepted_and_removed",
     "_DSR_IN_TEMPLATE", ".flags = FWL_SVC_REV_DSR,", ".flags = 0,"),
    # The frontend's port and address read the wrong way round.
    ("pass_an_option_naming_a_loadbalancer_address_is_accepted",
     "_DSR_IN_TEMPLATE", "__builtin_memcpy(&vport, opt + 2",
     "__builtin_memcpy(&vport, opt + 6"),
    # A backend of any Service accepted.
    ("pass_an_option_for_another_services_backend_is_refused",
     "_DSR_IN_TEMPLATE",
     "!fwl_svc_alive(number, f.daddr, f.dport) &&\n"
     "      !(live && proto == IPPROTO_TCP)", "0"),
    # A backend on any node accepted.
    ("pass_an_option_for_a_backend_on_another_node_is_refused",
     "_DSR_IN_TEMPLATE",
     "if (!bpf_map_lookup_elem(&fwl_ep_addr4, &f.daddr)) {{", "if (0) {{"),
    # Any address and port accepted as a frontend.
    ("pass_an_option_naming_no_frontend_is_refused",
     "_DSR_IN_TEMPLATE",
     "  if (!sv) {{\n    fwl_dsr_stat(FWL_DSR_STAT_REFUSED);",
     "  if (!sv) return FWL_CONTINUE;\n  if (0) {{\n    "
     "fwl_dsr_stat(FWL_DSR_STAT_REFUSED);"),
    # A fragment's option read.
    ("pass_an_option_on_a_fragment_is_refused",
     "_DSR_IN_TEMPLATE", "(ip->frag_off & bpf_htons(0x3FFF)) ||", ""),
    # A SYN that keeps what the entry held.
    ("pass_a_syn_begins_the_entry_again",
     "_DSR_IN_TEMPLATE",
     "have->flags == want.flags && !fwl_svc_syn(tcp) &&",
     "have->flags == want.flags &&"),
    # A live entry rewritten, losing what it showed.
    ("pass_a_live_entry_is_refreshed_not_rewritten",
     "_DSR_IN_TEMPLATE",
     "have->flags == want.flags && !fwl_svc_syn(tcp) &&",
     "0 &&"),
    # The client's segments refresh nothing: the entry never closes.
    ("seq_a_dsr_connection_from_syn_to_close",
     "SVC_DSR_DIRECT", "      if (fwl_svc_lives(f->proto, dl, dnow))\n",
     "      if (0)\n"),
  ])
  def test_a_receiver_defect_goes_red(self, monkeypatch, stem, which, cut,
                                      paste):
    self._plant(monkeypatch, which, cut, paste)
    self._bpf_red(_DIR / f"{stem}.pkt")


class TestOnARealFib:
  """The send through a namespace's FIB: what the oracles cannot show."""

  _ENDPOINTS = [("10.244.0.10", "pods"), (_NODE, "uplink")]
  _TABLES = {"cluster": ["10.244.0.0/16", "172.18.0.0/24"],
             "dsr_peers": ["10.244.1.0/24"],
             "services": [f"{_NODE}:30080/tcp=7", f"{_NODE}:30053/udp=8"],
             "svc_backends": ["7/10.244.1.20:8080", "8/10.244.1.20:5353"]}

  def _run(self, builder, setup, monkeypatch=None, plant=None):
    if plant is not None:
      which, cut, paste = plant
      monkeypatch.setattr(emitter, which,
                          getattr(emitter, which).replace(cut, paste))
    p = fwl_runner._zone_program(_analyze(_POLICY), "uplink", "tc_ingress")
    c = emitter.emit(p)
    from fwl import endpoint_addrs as ep
    eps = ep.resolve_zones(ep.parse([
      {"ifname": f"e{i}", "addr": a, "mac": f"02:00:00:00:00:{i:02x}",
       "host_mac": f"02:00:00:00:01:{i:02x}", "ident": 256 + i, "zone": z}
      for i, (a, z) in enumerate(self._ENDPOINTS)]), "uplink")
    map_init = dict(fwl_runner._build_table_map_init(p, self._TABLES))
    map_init.update(fwl_runner._service_lb_init(p, self._TABLES))
    map_init.update(fwl_runner._endpoint_addr_map_init(c, eps))
    map_init["fwl_nat_cfg"] = {struct.pack("<I", 0):
                               struct.pack(">I", _ip(_NODE))}
    packet = pkt._build_from_spec(builder, None)
    return bpf_runner.run_full(c, packet.raw, map_init, 0, False,
                               netns_setup=setup), c

  @staticmethod
  def _setup(mtu=1500):
    # The FIB judges a forwarded packet by the device's MTU (a route's
    # only when locked), as the kernel forwarding it would.
    return [
      ["ip", "link", "set", "lo", "up"],
      ["sysctl", "-qw", "net.ipv4.conf.all.forwarding=1"],
      ["sysctl", "-qw", "net.ipv4.conf.lo.forwarding=1"],
      ["ip", "link", "add", "up0", "address", "02:42:ac:12:00:03",
       "type", "dummy"],
      ["ip", "link", "set", "up0", "mtu", str(mtu)],
      ["ip", "addr", "add", f"{_NODE}/24", "dev", "up0"],
      ["ip", "link", "set", "up0", "up"],
      ["ip", "neigh", "replace", "172.18.0.4", "lladdr",
       "02:42:ac:12:00:04", "dev", "up0", "nud", "permanent"],
      ["ip", "route", "add", "10.244.1.0/24", "via", "172.18.0.4"],
    ]

  @_SKIP_NO_NETNS
  def test_a_syn_is_sent_on_as_a_router_would_with_its_option(self):
    out, c = self._run(
      f'tcp(src_ip="203.0.113.5", dst_ip="{_NODE}", src_port=51000, '
      'dst_port=30080, syn=true, ttl=64)', self._setup())
    assert out.action == interpreter.XdpAction.REDIRECT
    raw = out.output_packet
    assert raw[0:6] == bytes.fromhex("0242ac120004")
    assert raw[14 + 8] == 63
    got = fwl_runner._decode_output_packet(raw)
    assert (got["src_ip"], got["dst_ip"], got["dsr"]) == (
      "203.0.113.5", "10.244.1.20", f"{_NODE}:30080")
    assert fwl_runner._checksum_diag(raw) is None
    assert fwl_runner._masq_named(c, out.masq_deltas) == {"forwarded": 1}
    assert fwl_runner._dsr_named(c, out.dsr_deltas) == {"sent": 1,
                                                        "option": 1}

  @_SKIP_NO_NETNS
  def test_a_datagram_that_would_not_fit_goes_the_snat_remote_way(self):
    # 98 bytes fit an uplink of 100; with the option, 106 would not.
    payload = "ab" * 70
    out, c = self._run(
      f'udp(src_ip="203.0.113.5", dst_ip="{_NODE}", src_port=40000, '
      f'dst_port=30053, payload_hex="{payload}")', self._setup(mtu=100))
    assert out.action == interpreter.XdpAction.REDIRECT
    got = fwl_runner._decode_output_packet(out.output_packet)
    assert (got["src_ip"], got["ihl"], got["dsr"]) == (_NODE, 5, None)
    assert fwl_runner._checksum_diag(out.output_packet) is None
    assert fwl_runner._dsr_named(c, out.dsr_deltas) == {"snat": 1}

  @_SKIP_NO_NETNS
  def test_a_datagram_that_fits_carries_it(self):
    payload = "ab" * 60
    out, c = self._run(
      f'udp(src_ip="203.0.113.5", dst_ip="{_NODE}", src_port=40000, '
      f'dst_port=30053, payload_hex="{payload}")', self._setup(mtu=100))
    got = fwl_runner._decode_output_packet(out.output_packet)
    assert (got["src_ip"], got["dsr"]) == ("203.0.113.5", f"{_NODE}:30053")
    assert fwl_runner._checksum_diag(out.output_packet) is None
    assert fwl_runner._dsr_named(c, out.dsr_deltas) == {"sent": 1,
                                                        "option": 1}

  @_SKIP_NO_NETNS
  def test_a_syn_that_would_not_fit_is_dropped(self, monkeypatch):
    # No route takes an MTU below 68, which a SYN with the option never
    # exceeds; the judgement the FIB gives a SYN with data (Fast Open)
    # is planted.
    out, c = self._run(
      f'tcp(src_ip="203.0.113.5", dst_ip="{_NODE}", src_port=51000, '
      'dst_port=30080, syn=true)', self._setup(), monkeypatch,
      ("_DSR_SEND_TEMPLATE", "BPF_FIB_LKUP_RET_FRAG_NEEDED ? -1 : 0;",
       "BPF_FIB_LKUP_RET_FRAG_NEEDED ? -1 : -1;"))
    assert out.action == interpreter.XdpAction.DROP
    assert fwl_runner._dsr_named(c, out.dsr_deltas) == {"dropped": 1}
