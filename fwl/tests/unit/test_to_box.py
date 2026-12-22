"""`pkt.to_box`: the packet's destination is one of the box's own.

The language (FWL_V04_SPEC.md § pkt.to_box): a bool field, read with no
guard, at every hook, in Tier 1, Tier 2 and a shared helper, and refused
where f-l7 decides. The emitter declares the box's address maps
(`l7_abi.LOCAL_MAPS`, which fwd writes) in every object whose block
reads it, pinned in a bundle and kept across a reload, and the lookup;
the interpreter and the BPF oracle read the case's `box_addresses`. The
corpus is `corpus/68_to_box`; here are the walks it does not show, and
a defect planted in each oracle, which must turn its cases red. The BPF
ones need CAP_BPF and skip without it: run them as root in network,
mount and pid namespaces of their own (CONTRIBUTING.md).
"""
import ipaddress
import re
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, l7_abi
from fwl import parser, pkt, policy_upgrade, runner
from fwl import insn_budget as ib
from fwl.errors import FwlException

_CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "68_to_box"
_DATA = Path(__file__).resolve().parent / "data"
_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

_GATEWAY = """\
zone wan = [wan0]
zone lan = [lan0]
@xdp(lan)
allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22
masquerade
redirect to wan
@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
"""

def _analyze(src: str) -> ast.Program:
  return analyzer.analyze(parser.parse(src))

def _maps(src: str) -> set[str]:
  return set(re.findall(r"\}\s*(\w+)\s+SEC\(\"\.maps\"\)", src))

def _status(case: Path, oracle: str) -> str:
  result = runner.run_case(pkt.load(case))
  return {o.name: o.status for o in result.oracles}[oracle]

class TestTheLanguage:
  def test_it_is_a_bool_field(self):
    rule = _analyze("@xdp(lan)\nallow if pkt.to_box\n").rules[0]
    assert rule.condition == ast.BoolField(
      field=ast.FieldRef(name="pkt.to_box", span=rule.condition.span),
      span=rule.condition.span)

  def test_a_longer_word_is_not_it(self):
    with pytest.raises(FwlException):
      _analyze("@xdp(lan)\nallow if pkt.to_boxes\n")

  @pytest.mark.parametrize("src", [
    "@xdp(lan)\nallow if pkt.to_box\n",
    "@xdp(lan)\nallow if not pkt.to_box and pkt.proto == udp\n",
    "endpoints pods\n@tc_ingress(pods)\ndrop if pkt.to_box\n",
    "endpoints pods\n@tc_egress(pods)\ndrop if pkt.to_box\n",
    "@xdp(lan)\ndef f(pkt):\n  mine = pkt.to_box\n  if mine:\n"
    "    allow\n  drop\n",
    "def g(pkt):\n  if pkt.to_box:\n    allow\n"
    "@xdp(lan)\ndef f(pkt):\n  g(pkt)\n  drop\n",
  ], ids=["xdp", "not", "tc_ingress", "tc_egress", "tier2", "helper"])
  def test_it_is_read_without_a_guard_at_every_hook(self, src):
    _analyze(src)

  def test_after_the_first_rule_by_name_it_is_refused_with_why(self):
    src = ("zone lan = [lan0]\nzone wan = [wan0]\n@xdp(lan)\n"
           "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
           "allow if pkt.to_box\n"
           "drop if pkt.dst_port == 443 and tls.sni == \"b.example\"\n"
           "redirect to wan\n")
    with pytest.raises(FwlException) as exc:
      _analyze(src)
    assert "pkt.to_box in a rule after the first L7 rule: the park " \
      "holds no flow to the box's own addresses" in exc.value.error.message

  @pytest.mark.parametrize("where", ["above", "below"])
  def test_above_or_below_the_rules_by_name_it_is_read(self, where):
    """Above them the datapath reads it; below the last, it is read per
    flow (a flow's destination is one), as the datapath tail."""
    to_box = "allow if pkt.to_box and pkt.proto == tcp and " \
      "pkt.dst_port == 22\n"
    by_name = "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
    rules = to_box + by_name if where == "above" else by_name + to_box
    _analyze("zone lan = [lan0]\nzone wan = [wan0]\n@xdp(lan)\n" + rules
             + "redirect to wan\n")

class TestTheEmitter:
  def test_an_object_that_reads_it_declares_the_maps_and_the_lookup(self):
    src = emitter.emit(_analyze("@xdp(lan)\nallow if pkt.to_box\n"))
    assert set(l7_abi.LOCAL_MAPS) <= _maps(src)
    assert "fwl_to_box(v4_ok, dst_ip, v6_ok, dst_ip6_hi, dst_ip6_lo)" in src

  def test_an_object_that_does_not_declares_neither(self):
    src = emitter.emit(_analyze("@xdp(lan)\nallow if pkt.proto == tcp "
                                "and pkt.dst_port == 22\n"))
    assert not set(l7_abi.LOCAL_MAPS) & _maps(src)
    assert "fwl_to_box" not in src

  def test_a_helper_that_reads_it_gives_its_callers_object_the_maps(self):
    src = emitter.emit(_analyze(
      "def g(pkt):\n  if pkt.to_box:\n    allow\n"
      "@xdp(lan)\ndef f(pkt):\n  g(pkt)\n  drop\n"))
    assert set(l7_abi.LOCAL_MAPS) <= _maps(src)

  def test_in_a_bundle_they_are_pinned_and_kept_across_a_reload(self):
    program = _analyze(_GATEWAY)
    bundle = emitter.emit_bundle(program)
    lan = bundle["lan.bpf.c"]
    for m in l7_abi.LOCAL_MAPS:
      at = lan.index(f"}} {m} SEC(\".maps\")")
      assert "LIBBPF_PIN_BY_NAME" in lan[lan.rindex("struct {", 0, at):at]
      # The zone that does not read it has no copy.
      assert m not in _maps(bundle["wan.bpf.c"])
      assert m in emitter.persistent_map_names(program)

  def test_a_bundle_that_never_reads_it_does_not_name_them(self):
    program = _analyze(_GATEWAY.replace("pkt.to_box and ", ""))
    for m in l7_abi.LOCAL_MAPS:
      assert m not in emitter.persistent_map_names(program)

  def test_beside_a_park_they_are_declared_once(self):
    src = emitter.emit(_analyze(
      "zone lan = [lan0]\nzone wan = [wan0]\n@xdp(lan)\n"
      "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22\n"
      "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
      "redirect to wan\n"))
    for m in l7_abi.LOCAL_MAPS:
      assert src.count(f"}} {m} SEC(\".maps\")") == 1

  def test_it_does_not_make_a_block_parse_ipv6(self):
    """A block that names nothing of IPv6 still gives its IPv6 frames
    to the default: `pkt.to_box` reads IPv4 there."""
    program = _analyze("@xdp(lan)\nallow if pkt.to_box\ndefault drop\n")
    assert not emitter._is_v6_active(program.programs[0])

class TestTheInterpreter:
  def _eval(self, packet, **kw):
    program = _analyze("@xdp(lan)\nallow if pkt.to_box\n"
                       "drop if pkt.src_ip6 in ::/0\ndefault drop\n")
    return interpreter.evaluate_full(program, packet, **kw).action

  def test_the_box_is_what_it_is_given(self):
    box = frozenset({ipaddress.ip_address("10.0.0.1"),
                     ipaddress.ip_address("fd00::1")})
    allow = interpreter.XdpAction.PASS
    assert self._eval({"proto": "udp", "dst_ip": "10.0.0.1"}, box=box) \
      == allow
    assert self._eval({"proto": "udp", "dst_ip": "10.0.0.2"}, box=box) \
      != allow
    assert self._eval({"ether_type": 0x86DD, "proto": "udp",
                       "src_ip6": "fd00::9", "dst_ip6": "fd00::1"},
                      box=box) == allow

  def test_with_no_box_given_it_is_the_parks(self):
    env = interpreter.L7Env(local=frozenset(
      {ipaddress.ip_address("10.0.0.1")}))
    assert self._eval({"proto": "udp", "dst_ip": "10.0.0.1"}, l7=env) \
      == interpreter.XdpAction.PASS

  def test_with_neither_the_box_has_none(self):
    assert self._eval({"proto": "udp", "dst_ip": "10.0.0.1"}) \
      != interpreter.XdpAction.PASS

class TestTheCase:
  def test_box_addresses_and_l7_local_are_one_list(self, tmp_path):
    base = (_CORPUS / "pass_udp_dns_to_the_box.pkt").read_text()
    both = tmp_path / "both.pkt"
    both.write_text(base + 'l7_local: ["10.10.0.1"]\n')
    with pytest.raises(ValueError, match="give one"):
      pkt.load(both)

  def test_box_addresses_are_read_in_order(self):
    case = pkt.load(_CORPUS / "allow_management_to_the_boxs_lan_address.pkt")
    assert case.box_addrs == tuple(ipaddress.ip_address(a) for a in
                                   ("10.10.0.1", "203.0.113.7",
                                    "127.0.0.1"))

  def test_the_maps_are_seeded_only_where_an_object_declares_them(self):
    case = pkt.load(_CORPUS / "pass_udp_dns_to_the_box.pkt")
    reads = emitter.emit(_analyze(case.source_fw))
    other = emitter.emit(_analyze("@xdp(lan)\nallow\n"))
    assert set(runner._box_map_init(reads, case)) == set(l7_abi.LOCAL_MAPS)
    assert runner._box_map_init(other, case) == {}

_CASES = sorted(p for p in _CORPUS.glob("*.pkt")
                if not p.name.startswith("fail_"))
# The cases whose verdict turns on pkt.to_box being true for a packet
# to the box: a defect that reads it false (or of the source) fails them.
_TRUE_CASES = [_CORPUS / n for n in (
  "allow_management_to_the_boxs_lan_address.pkt",
  "allow_ipv6_to_the_box.pkt", "pass_udp_dns_to_the_box.pkt",
  "tc_ingress_to_the_node.pkt", "tier2_if_to_the_box.pkt",
  "helper_reads_to_the_box.pkt", "seq_beside_a_park_the_same_addresses.pkt",
)]
# The same, single packets: in the Layer 7 sequence a defect sends the
# SSH SYN to the redirect, which the bench cannot run (it is not
# `redirect` the step expects), so that case errs rather than fails.
_TRUE_PACKETS = [p for p in _TRUE_CASES if not p.name.startswith("seq_")]

class TestTheOracles:
  @pytest.mark.parametrize("case", _CASES, ids=lambda p: p.stem)
  def test_the_interpreter_passes(self, case):
    assert _status(case, "interpreter") == "pass"

  @pytest.mark.parametrize("case", _TRUE_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_finds_the_box_fails_them(
      self, case, monkeypatch):
    monkeypatch.setattr(interpreter, "_to_box", lambda packet: False)
    assert _status(case, "interpreter") == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("case", _CASES, ids=lambda p: p.stem)
  def test_bpf_passes(self, case):
    assert _status(case, "bpf") in ("pass", "skip")
    if "redirect_" not in case.name:
      assert _status(case, "bpf") == "pass"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("case", _TRUE_PACKETS, ids=lambda p: p.stem)
  def test_a_lookup_of_the_source_fails_them(self, case, monkeypatch):
    old = "__u32 k4 = bpf_htonl(d4);"
    assert old in emitter.TO_BOX_HELPER
    # The source address, as a helper reading the wrong field would.
    monkeypatch.setattr(emitter, "_TO_BOX_C", emitter._TO_BOX_C.replace(
      "dst_ip, ", "src_ip, ").replace("dst_ip6_hi, dst_ip6_lo",
                                      "src_ip6_hi, src_ip6_lo"))
    monkeypatch.setattr(emitter, "_bool_field_reads", lambda name: (
      {name} | ast.TO_BOX_READS | {ast.FIELD_SRC_IP, ast.FIELD_SRC_IP6}
      if name == ast.FIELD_TO_BOX else {name}))
    assert _status(case, "bpf") == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("case", _TRUE_PACKETS, ids=lambda p: p.stem)
  def test_maps_left_empty_fail_them(self, case, monkeypatch):
    """What a program attached before fwd's first write would read."""
    monkeypatch.setattr(runner, "_box_map_init", lambda *a: {})
    monkeypatch.setattr(runner, "l7_local_entries", lambda local: {})
    assert _status(case, "bpf") == "fail"

class TestThePipeline:
  @_SKIP_NO_BPF
  @pytest.mark.parametrize("dst,port", [("10.10.0.1", 22), ("10.10.0.1", 80),
                                        ("10.10.0.9", 80)])
  def test_split_and_single_agree(self, tmp_path, dst, port):
    text = (_CORPUS / "pipeline_split_across_stages.pkt").read_text()
    path = tmp_path / "c.pkt"
    path.write_text(text.replace(
      'dst_ip="10.10.0.1", dst_port=80', f'dst_ip="{dst}", dst_port={port}'))
    case = pkt.load(path)
    res = runner.pipeline_equivalence(case)
    assert res.status == "pass", res.detail

class TestTheVerifier:
  @_SKIP_NO_BPF
  def test_the_rewritten_0170_gateway_loads_well_inside_the_limits(
      self, tmp_path):
    """Two maps more than 0.17.0's LAN object, and a few hundred
    instructions: measured 31,239 before and 31,450 after on 6.12."""
    old = (_DATA / "firstboot_0170_gateway.fw").read_text()
    new, changes = policy_upgrade.rewrite_text(old)
    assert len(changes) == 2
    counts = {}
    for name, text in (("old", old), ("new", new)):
      src = emitter.emit_bundle(_analyze(text))["lan.bpf.c"]
      c = bpf_runner.compile_c(src, tmp_path / name)
      counts[name] = (len(_maps(src)),
                      ib.verified(c.obj_path)["fwl_prog"].insns)
    assert counts["new"][0] == counts["old"][0] + 2 <= 64
    assert counts["new"][1] < ib.LIMIT * ib.HEADROOM
