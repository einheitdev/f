"""Per-endpoint anti-spoofing: the @tc_ingress source check.

A pod's frame must come from an address `fd` recorded for the veth it
arrives on (`fwl_ep_addr4`/`6`, written by `endpoint attach ... ip`),
or be dropped and counted before any rule runs. These tests hold the
language, the analyzer's implied block, the emitter, the manifest, the
`.pkt` loader and the interpreter's model to that, and then plant the
defects the `32_endpoint_source` corpus exists to catch and require it
to go red -- including the one only the endpoint oracle can see: a
check that asks whether an address is ANY pod's rather than this
veth's.
"""
import dataclasses
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, cli, emitter, interpreter
from fwl import parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_CORPUS = Path(__file__).resolve().parent.parent / "corpus"
_DIR = _CORPUS / "32_endpoint_source"
_CASES = sorted(_DIR.glob("*.pkt"))

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs root to build the endpoint oracle's namespaces")


def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))


def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}


def _expects_a_guard_drop(path: Path) -> bool:
  case = pkt.load(path) if not path.name.startswith("fail_") else None
  if case is None or case.sequence:
    return False
  return bool(case.expected.get("spoof_stats"))


_DROP_CASES = [p for p in _CASES if _expects_a_guard_drop(p)]
_PASS_CASES = [
  p for p in _CASES
  if not p.name.startswith(("fail_", "seq_")) and not _expects_a_guard_drop(p)
  and pkt.load(p).expected.get("bpf_action") in ("allow", "redirect")
]


class TestTheLanguage:
  """`endpoints <zone> { source_check = on | off }`."""

  def test_it_is_on_by_default(self):
    program = parser.parse("endpoints pods\n@tc_ingress(pods)\nallow\n")
    assert program.endpoints[0].source_check is True

  @pytest.mark.parametrize("value,want", [("on", True), ("off", False)])
  def test_on_and_off(self, value, want):
    program = parser.parse(
      f"endpoints pods {{ source_check = {value} }}\n"
      "@tc_ingress(pods)\nallow\n")
    assert program.endpoints[0].source_check is want

  @pytest.mark.parametrize("attrs,match", [
    ("{ spoofing = allowed }", "unknown attribute 'spoofing'"),
    ("{ source_check = loose }", "on or off"),
    ("{ source_check = on source_check = off }", "repeats"),
  ])
  def test_a_wrong_attribute_is_refused_by_name(self, attrs, match):
    with pytest.raises(FwlException, match=match):
      parser.parse(f"endpoints pods {attrs}\n@tc_ingress(pods)\nallow\n")


class TestTheImpliedBlock:
  """A zone with no @tc_ingress block of its own still checks."""

  def test_an_egress_only_zone_is_given_one(self):
    program = _analyze("endpoints pods\n@tc_egress(pods)\nallow\n")
    kinds = [(zp.hook.kind, zp.implied) for zp in program.programs]
    assert kinds == [("tc_egress", False), ("tc_ingress", True)]
    assert program.endpoints[0].hooks == ("tc_egress", "tc_ingress")

  def test_none_when_the_check_is_off(self):
    program = _analyze(
      "endpoints pods { source_check = off }\n@tc_egress(pods)\nallow\n")
    assert [zp.hook.kind for zp in program.programs] == ["tc_egress"]

  def test_none_when_the_policy_writes_one(self):
    program = _analyze("endpoints pods\n@tc_ingress(pods)\ndefault drop\n")
    assert [zp.implied for zp in program.programs] == [False]

  def test_analyzing_twice_adds_one(self):
    program = parser.parse("endpoints pods\n@tc_egress(pods)\nallow\n")
    analyzer.analyze(program)
    analyzer.analyze(program)
    assert sum(zp.implied for zp in program.programs) == 1

  def test_the_manifest_says_it_is_implied(self):
    meta = cli._manifest_endpoints(
      _analyze("endpoints pods\n@tc_egress(pods)\nallow\n"), {})
    by = {p["hook"]: p for p in meta["programs"]}
    assert by["tc_ingress"]["implied"] is True
    assert by["tc_ingress"]["source_check"] is True
    assert by["tc_egress"]["source_check"] is False


class TestTheEmitter:
  """Where the check goes, and where it does not."""

  def _bundle(self, src):
    return emitter.emit_bundle(_analyze(src))

  def test_the_check_runs_before_the_parse_prelude(self):
    src = self._bundle(
      "endpoints pods\n@tc_ingress(pods)\nallow if pkt.proto == tcp\n"
      "default drop\n")["pods.tc_ingress.bpf.c"]
    body = src[src.index("int fwl_tc_ingress("):]
    assert body.index("fwl_tc_linearize(ctx);") < body.index(
      "fwl_ep_source_ok(ctx)") < body.index("v4_ok")

  def test_only_on_the_ingress_hook(self):
    files = self._bundle(
      "endpoints pods\n@tc_ingress(pods)\nallow\n@tc_egress(pods)\nallow\n")
    assert "fwl_ep_source_ok(ctx)" in files["pods.tc_ingress.bpf.c"]
    assert "fwl_ep_source_ok" not in files["pods.tc_egress.bpf.c"]
    assert f"{emitter.EP_GUARD_MAP} SEC" not in files["pods.tc_egress.bpf.c"]

  def test_not_when_the_check_is_off(self):
    files = self._bundle(
      "endpoints pods { source_check = off }\n@tc_ingress(pods)\nallow\n")
    src = files["pods.tc_ingress.bpf.c"]
    assert "fwl_ep_source_ok" not in src
    assert f"{emitter.EP_ADDR_MAP4} SEC" not in src

  def test_delivery_and_the_check_share_one_declaration(self):
    src = self._bundle(
      "endpoints pods\n@tc_ingress(pods)\nredirect to pods\n")[
        "pods.tc_ingress.bpf.c"]
    assert src.count(f"}} {emitter.EP_ADDR_MAP4} SEC") == 1
    assert src.count("struct fwl_ep_addr {") == 1
    assert f"{emitter.EP_STATS_MAP} SEC" in src

  def test_a_split_pipeline_checks_in_its_first_stage(self):
    program = _analyze("endpoints pods\n@tc_ingress(pods)\n"
                       "drop if pkt.proto == udp\nallow\n")
    src = emitter.emit(program, split=True)
    stage0 = src[src.index("int fwl_stage_0("):]
    stage0 = stage0[:stage0.index("\n}\n")]
    assert "fwl_ep_source_ok(ctx)" in stage0
    assert src.count("if (!fwl_ep_source_ok(ctx))") == 1

  def test_the_slot_names_are_read_off_the_source(self):
    src = self._bundle("endpoints pods\n@tc_ingress(pods)\nallow\n")[
      "pods.tc_ingress.bpf.c"]
    assert emitter.guard_stat_names(src) == {
      0: "src4", 1: "src6", 2: "arp", 3: "l2"}

  def test_the_xdp_output_is_untouched(self):
    files = self._bundle(
      "zone up = [up0]\nendpoints pods\n@xdp(up)\nallow\n"
      "@tc_ingress(pods)\nallow\n")
    assert "fwl_ep_" not in files["up.bpf.c"]


class TestTheModel:
  """interpreter.check_endpoint_source, from the spec."""

  @pytest.mark.parametrize("fields,addrs,want", [
    ({"src_ip": "10.0.0.1"}, ("10.0.0.1",), None),
    ({"src_ip": "10.0.0.2"}, ("10.0.0.1",), "src4"),
    ({"src_ip": "10.0.0.1"}, None, "src4"),
    ({"src_ip": "10.0.0.1", "vlan_id": 5}, ("10.0.0.1",), "l2"),
    ({"src_ip6": "fd00::1", "dst_ip6": "fd00::2"}, ("fd00::1",), None),
    ({"src_ip6": "fd00::9", "dst_ip6": "fd00::2"}, ("fd00::1",), "src6"),
    ({"src_ip6": "fe80::1", "dst_ip6": "ff02::2"}, (), None),
    ({"src_ip6": "fe80::1", "dst_ip6": "fe80::9"}, (), None),
    ({"src_ip6": "fe80::1", "dst_ip6": "fd00::2"}, ("fd00::1",), "src6"),
    ({"src_ip6": "::", "dst_ip6": "ff02::1:ff00:1", "proto": "icmp6",
      "icmp6_type": 135}, (), None),
    ({"src_ip6": "::", "dst_ip6": "ff02::1:ff00:1", "proto": "icmp6",
      "icmp6_type": 143}, (), "src6"),
    ({"ether_type": 0x0806, "arp_spa": "10.0.0.1"}, ("10.0.0.1",), None),
    ({"ether_type": 0x0806, "arp_spa": "0.0.0.0"}, (), None),
    ({"ether_type": 0x0806, "arp_spa": "10.0.0.2"}, ("10.0.0.1",), "arp"),
    ({"ether_type": 0x0806}, ("10.0.0.1",), "arp"),
    ({"ether_type": 0x88cc}, ("10.0.0.1",), "l2"),
    ({}, ("10.0.0.1",), "l2"),
  ])
  def test_what_passes(self, fields, addrs, want):
    assert interpreter.check_endpoint_source(fields, addrs) == want

  def test_an_arp_body_decodes_its_sender(self):
    body = ("0001080006040002" "020000000102" "0af4000a"
            "000000000000" "0af40001")
    packet = pkt.build_packet(pkt.parse_builder(
      f'eth(ethertype=0x0806, payload_hex="{body}")'))
    assert packet.fields["arp_spa"] == "10.244.0.10"
    short = pkt.build_packet(pkt.parse_builder(
      'eth(ethertype=0x0806, payload_hex="0001080006040002")'))
    assert "arp_spa" not in short.fields


class TestTheLoader:
  """`endpoint_addrs`, `sender` and `spoof_stats` in a `.pkt`."""

  _HEAD = ('name: x\nsource_fw: |\n  endpoints pods\n'
           '  @tc_ingress(pods)\n  allow\n')
  _EPS = ('endpoints:\n  - ifname: vfe\n    addr: "10.244.0.10"\n'
          '    mac: "02:00:00:00:01:02"\n    host_mac: "02:00:00:00:01:01"\n'
          '    ident: 1234\n')
  _PKT = ('test_packet:\n  builder: tcp(src_ip="10.244.0.10")\n'
          'expected:\n  bpf_action: allow\n')

  def _load(self, tmp_path, text):
    path = tmp_path / "case.pkt"
    path.write_text(text)
    return pkt.load(path)

  def test_a_sender_lends_its_addresses(self, tmp_path):
    case = self._load(tmp_path, self._HEAD + "hook: tc_ingress\n"
                      "sender: vfe\n" + self._EPS + self._PKT)
    assert [str(a) for a in case.endpoint_addrs] == ["10.244.0.10"]
    assert case.sender == "vfe"
    # The identity is the case's to give, not the sender entry's.
    assert case.endpoint_ident is None

  @pytest.mark.parametrize("extra,match", [
    ('endpoint_addrs: ["10.0.0.1", "10.0.0.2"]\n', "one address per"),
    ('endpoint_addrs: ["nope"]\n', "not an address"),
    ("sender: vnope\n" + _EPS, "not one of the endpoints"),
    ('sender: vfe\nendpoint_addrs: ["10.0.0.1"]\n' + _EPS, "not both"),
    ('endpoint_addrs: ["10.244.0.10"]\n' + _EPS, "name it as the sender"),
  ])
  def test_refusals(self, tmp_path, extra, match):
    with pytest.raises(ValueError, match=match):
      self._load(tmp_path, self._HEAD + "hook: tc_ingress\n" + extra
                 + self._PKT)

  def test_an_xdp_case_has_no_endpoint(self, tmp_path):
    with pytest.raises(ValueError, match="tc case"):
      self._load(tmp_path, 'name: x\nsource_fw: |\n  @xdp(eth0)\n  allow\n'
                 'endpoint_addrs: ["10.0.0.1"]\n' + self._PKT)

  def test_the_tally_is_a_single_packet_ingress_assertion(self, tmp_path):
    with pytest.raises(ValueError, match="tc_ingress"):
      self._load(tmp_path, self._HEAD.replace("tc_ingress", "tc_egress")
                 + "hook: tc_egress\n" + self._PKT
                 + "  spoof_stats: {}\n")
    with pytest.raises(ValueError, match="single-packet"):
      self._load(tmp_path, self._HEAD + "hook: tc_ingress\nsequence:\n"
                 "  - builder: tcp()\n    expected: "
                 "{bpf_action: drop, spoof_stats: {src4: 1}}\n")


class TestTheCorpusIsNotVacuous:
  """Plant the defect: take the check away, require red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 25
    assert len(_DROP_CASES) >= 12
    assert len(_PASS_CASES) >= 8

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  @pytest.mark.parametrize("path", _DROP_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_without_the_check_goes_red(self, monkeypatch,
                                                     path):
    monkeypatch.setattr(interpreter, "check_endpoint_source",
                        lambda packet, addrs: None)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _DROP_CASES, ids=lambda p: p.stem)
  def test_an_object_without_the_check_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_EP_GUARD_CALL", "")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @pytest.mark.parametrize("path", _PASS_CASES, ids=lambda p: p.stem)
  def test_a_pass_needs_the_recorded_address(self, path):
    # Not a check that passes everything: with nothing recorded, every
    # genuine IP frame and ARP reply is a forgery. (A link-local or
    # unspecified source, and the check turned off, need no address.)
    case = pkt.load(path)
    f = case.packet.fields
    if ("source_check = off" in case.source_fw
        or f.get("arp_spa") == "0.0.0.0"
        or str(f.get("src_ip6", "")).startswith(("fe80:", "::"))):
      pytest.skip("passes without an address by design")
    case = dataclasses.replace(case, endpoint_addrs=(), sender=None,
                               endpoints=())
    statuses = _statuses(fwl_runner.run_case(case))
    assert statuses["interpreter"] == "fail", statuses
    assert statuses["bpf"] in ("fail", "skip"), statuses

  @_SKIP_NO_NETNS
  def test_any_pods_address_is_not_enough(self, monkeypatch):
    # The defect test-run on loopback cannot tell apart, and the reason
    # the endpoint oracle runs the case on a real veth: a check that
    # asks whether the source is SOME endpoint's. vfe sending as vapi
    # passes it.
    # One comparison per family.
    cut = " && ep->ifindex == ifindex"
    assert emitter._EP_GUARD_HELPERS.count(cut) == 2
    monkeypatch.setattr(emitter, "_EP_GUARD_HELPERS",
                        emitter._EP_GUARD_HELPERS.replace(cut, ""))
    path = _DIR / "pass_a_forged_sender_is_not_delivered.pkt"
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,cut,paste", [
    # Link-local passes whatever its destination.
    ("pass_v6_link_local_to_a_global_address_is_dropped",
     "      if (d6[0] == 0xff ||", "      if (1 || d6[0] == 0xff ||"),
    # The ARP probe forgotten: 0.0.0.0 is nobody's address.
    ("pass_arp_probe_passes", "if (spa == 0 || ", "if ("),
    # A tagged frame read as if it were not.
    ("pass_tagged_frame_is_dropped",
     "  if (eth->h_proto == bpf_htons(ETH_P_IP)) {",
     "  if (eth->h_proto == bpf_htons(0x8100)) return 1;\n"
     "  if (eth->h_proto == bpf_htons(ETH_P_IP)) {"),
  ])
  def test_a_broken_rule_fails_on_bpf(self, monkeypatch, stem, cut, paste):
    assert emitter._EP_GUARD_HELPERS.count(cut) == 1
    monkeypatch.setattr(emitter, "_EP_GUARD_HELPERS",
                        emitter._EP_GUARD_HELPERS.replace(cut, paste))
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DIR / f"{stem}.pkt")))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses


class TestAStepNamesItsSender:
  """A sequence step's `endpoint_addrs`: another pod's veth, one hook."""

  _CASE = _DIR / "seq_each_step_holds_its_own_pod_to_its_address.pkt"

  def test_it_passes_as_written(self):
    result = fwl_runner.run_case(pkt.load(self._CASE))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  def test_an_interpreter_that_keeps_the_first_addresses_goes_red(self):
    case = pkt.load(self._CASE)
    kept = dataclasses.replace(case, sequence=tuple(
      dataclasses.replace(s, endpoint_addrs=None) for s in case.sequence))
    # The spec still says what the steps' addresses mean; a model that
    # never changed them admits the second pod's forged frame.
    kept = dataclasses.replace(kept, sequence=tuple(
      dataclasses.replace(k, expected=s.expected)
      for k, s in zip(kept.sequence, case.sequence)))
    statuses = _statuses(fwl_runner.run_case(kept))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_an_object_whose_maps_keep_the_first_addresses_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(
      fwl_runner, "_source_step_ops",
      lambda c, p, case: [({}, {}) for _ in case.sequence])
    statuses = _statuses(fwl_runner.run_case(pkt.load(self._CASE)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  def test_a_step_with_two_addresses_of_a_family_is_refused(self, tmp_path):
    text = self._CASE.read_text().replace(
      '["10.244.0.11", "fd00:10:244::11"]', '["10.244.0.11", "10.0.0.1"]')
    path = tmp_path / "case.pkt"
    path.write_text(text)
    with pytest.raises(ValueError, match="one address per family"):
      pkt.load(path)
