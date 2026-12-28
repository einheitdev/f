"""Zones of an L3 device: blocks of rules on packets with no link layer.

FWL_V04_SPEC.md § L3 devices. A WireGuard device's packets start at
their IP header. `endpoints wg { l3 = on }` (and a handoff zone that
writes blocks of its own) gives such a device blocks of rules, read
from the IP header, the park at its @tc_egress among them. These tests
hold the language to what it refuses there, the emitter to an object
that reads no Ethernet header (and the fixed handoff object to what it
was), the interpreter to the handoff and the park's RST, and, as root,
the oracle that runs such an object on a real L3 device (`l3_oracle`)
to seeing what an object at Ethernet's offsets gets wrong, and the link
guard to refusing every frame of f-l7's packet socket on such a device.
The cases themselves are corpus `71_l3_device`; a real WireGuard pair
is `test_l7_wg_box.py`.
"""
import dataclasses
import pathlib
import struct

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, l3_oracle
from fwl import l7_abi, l7_bench, l7_guard, parse_through, parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

_CORPUS = (pathlib.Path(__file__).resolve().parent.parent / "corpus"
           / "71_l3_device")
_ROOT = pytest.mark.skipif(
  not (bpf_runner._can_load_bpf() and bpf_runner.can_build_netns()),
  reason="needs root for BPF and network namespaces")

MARK = 0x10000000

L3 = """\
table blocked { kind = fqdn max = 16 source = "/var/lib/f/tables/b.txt" }
table pod_cg { kind = cgroup max = 16 source = "/var/lib/f/tables/cg.txt" }
endpoints pods
endpoints wg { l3 = on }

@tc_ingress(wg)
allow if pkt.to_box and conntrack(pkt).state != invalid
allow

@tc_egress(wg)
drop if pkt.cgroup in pod_cg and pkt.proto == tcp and pkt.dst_port == 25
drop if pkt.dst_port == 443 and tls.sni in blocked
allow
"""

HANDOFF = """\
table cluster {
  kind = cidr4 max = 16 source = "/var/lib/f/tables/c.txt" writable = true
}
table services {
  kind = service max = 16 backends = svc_backends
  source = "/var/lib/f/tables/s.txt" writable = true
}
table svc_backends {
  kind = backend max = 16 source = "/var/lib/f/tables/b.txt" writable = true
}
endpoints pods { services = services }
endpoints uplink {
  services = services source_check = off masquerade = cluster
  snat_remote = on
}
endpoints wg { handoff = uplink }

@tc_ingress(uplink)
allow
BLOCKS"""


# A block that drops TCP port 9.
PORT_9 = "drop if pkt.proto == tcp and pkt.dst_port == 9\nallow\n"


def _analyze(text: str) -> ast.Program:
  return analyzer.analyze(parser.parse(text))


def _emit(program: ast.Program, zone: str, hook: str) -> str:
  """One object of `program`, with the whole unit around it."""
  zps = sorted(program.programs,
               key=lambda zp: (zp.zone_name, zp.hook.kind) != (zone, hook))
  return emitter.emit(dataclasses.replace(program, programs=zps))


def _wg(program: ast.Program) -> ast.EndpointsDecl:
  return next(e for e in program.endpoints if e.name == "wg")


class TestTheLanguage:
  """What `l3 = on` is, and what an L3 device's zone refuses."""

  def test_l3_on_is_an_l3_zone_with_both_hooks(self):
    p = _analyze(L3.replace("@tc_ingress(wg)\nallow if pkt.to_box and "
                            "conntrack(pkt).state != invalid\nallow\n", ""))
    e = _wg(p)
    assert e.is_l3 and e.l3_rules and not e.source_check
    hooks = {zp.hook.kind for zp in p.programs if zp.zone_name == "wg"}
    assert hooks == {ast.HOOK_TC_INGRESS, ast.HOOK_TC_EGRESS}

  def test_a_handoff_zone_with_no_block_keeps_its_fixed_program(self):
    p = _analyze(HANDOFF.replace("BLOCKS", ""))
    e = _wg(p)
    assert e.is_l3 and not e.l3_rules
    zps = [zp for zp in p.programs if zp.zone_name == "wg"]
    assert len(zps) == 1 and zps[0].implied
    assert analyzer.handoff_zone(p, zps[0]) is e
    assert analyzer.l3_zone(p, zps[0]) is None

  def test_a_handoff_zone_with_a_block_is_an_l3_zone_of_rules(self):
    p = _analyze(HANDOFF.replace("BLOCKS", "\n@tc_egress(wg)\nallow\n"))
    e = _wg(p)
    assert e.l3_rules
    zps = [zp for zp in p.programs if zp.zone_name == "wg"]
    assert {zp.hook.kind for zp in zps} == {ast.HOOK_TC_INGRESS,
                                            ast.HOOK_TC_EGRESS}
    assert all(analyzer.handoff_zone(p, zp) is None for zp in zps)
    assert all(analyzer.l3_zone(p, zp) is e for zp in zps)
    # Analyzed again, as a program may be: the same.
    analyzer.analyze(p)
    assert len([zp for zp in p.programs if zp.zone_name == "wg"]) == 2

  @pytest.mark.parametrize("attrs,block,pattern", [
    ("l3 = on", "@tc_egress(wg)\ndrop if pkt.vlan_id == 3\nallow\n",
     "no link-layer header"),
    ("l3 = on", "@tc_egress(wg)\nreject if pkt.proto == tcp\nallow\n",
     "builds or sends a frame"),
    ("l3 = on", "@tc_ingress(wg)\nredirect to pods\n",
     "builds or sends a frame"),
    ("l3 = on", '@tc_ingress(wg)\ndrop if pkt.dst_port == 443 and '
     'tls.sni == "a.example"\nallow\n', "is an L3 device's"),
    ("l3 = on drop_events = on", "@tc_egress(wg)\nallow\n",
     "it has drop_events"),
    ("l3 = on stats = on", "@tc_egress(wg)\nallow\n", "it has stats"),
    ("l3 = on source_check = on", "@tc_egress(wg)\nallow\n",
     "source_check = on"),
    ("l3 = on", "@tc_egress(wg)\ndef firewall(pkt):\n"
     "  if pkt.proto == tcp:\n    drop\n  allow\n",
     "is a `def` body"),
  ])
  def test_what_it_refuses(self, attrs, block, pattern):
    text = f"endpoints pods\nendpoints wg {{ {attrs} }}\n\n{block}"
    with pytest.raises(FwlException, match=pattern):
      _analyze(text)

  @pytest.mark.parametrize("path", sorted(_CORPUS.glob("fail_*.pkt")),
                           ids=lambda p: p.stem)
  def test_each_refusal_of_the_corpus_says_why(self, path):
    # The runner checks `compile_error_pattern` too; held here by the
    # analyzer alone.
    case = pkt.load(path)
    with pytest.raises(FwlException) as err:
      _analyze(case.source_fw)
    assert case.expected["compile_error_pattern"] in err.value.error.message

  def test_a_handoff_zone_is_never_l3_off(self):
    with pytest.raises(FwlException, match="and l3 = off"):
      _analyze(HANDOFF.replace("endpoints wg { handoff = uplink }",
                               "endpoints wg { handoff = uplink l3 = off }")
               .replace("BLOCKS", ""))


class TestTheObjects:
  """What the emitter writes for an L3 device's zone."""

  def test_the_parse_reads_the_packets_protocol_from_its_start(self):
    p = _analyze(L3)
    for hook in ("tc_ingress", "tc_egress"):
      src = _emit(p, "wg", hook)
      assert "return (__u64)(__u16)ctx->protocol << 16;" in src
      assert "__u16 fwl_dev_proto = (__u16)ctx->protocol;" in src
      live = emitter._strip_unused_static(src)
      assert emitter._L3_LEFT.search(live) is None, hook

  def test_the_same_block_on_an_ethernet_device_reads_its_header(self):
    p = _analyze(L3.replace("{ l3 = on }", "{ source_check = off }"))
    src = _emit(p, "wg", "tc_egress")
    assert emitter._L3_LEFT.search(src) is not None
    assert "ctx->protocol << 16" not in src

  def test_an_ethernet_read_left_is_a_compile_error(self):
    with pytest.raises(FwlException, match="still reads an Ethernet"):
      emitter._l3_rewrite(
        "SEC(\"tc\")\nint f(struct __sk_buff *ctx) {\n"
        "  struct ethhdr e;\n  return 0;\n}\n", "wg")

  def test_what_clang_leaves_out_is_what_nothing_live_calls(self):
    def fn(name, body=""):
      return (f"static __always_inline int {name}(int x) {{\n{body}"
              f"  return x;\n}}\n")
    src = (fn("a", "  b(x);\n") + fn("b") + fn("dead", "  c(x);\n")
           + fn("c") + fn("loop1", "  loop2(x);\n")
           + fn("loop2", "  loop1(x);\n")
           + "SEC(\"tc\")\nint prog(int x) {\n  return a(x);\n}\n")
    out = emitter._strip_unused_static(src)
    for name in ("a", "b"):
      assert f" {name}(int x)" in out
    for name in ("dead", "c", "loop1", "loop2"):
      assert f" {name}(int x)" not in out
    assert "int prog(int x)" in out

  def test_its_park_records_no_link_and_resets_by_ip_packets(self):
    src = _emit(_analyze(L3), "wg", "tc_egress")
    assert "bpf_map_delete_elem(&fwl_l7_hop, &s->hop_key);" in src
    assert "p->l3_off != 0 ||" in src
    assert "bpf_clone_redirect(ctx, ctx->ifindex, BPF_F_INGRESS)" in src
    assert "load_bytes(ctx, 0, macs" not in emitter._strip_unused_static(src)

  def test_its_ingress_lets_fs_rst_by_before_the_check(self):
    src = _emit(_analyze(L3), "wg", "tc_ingress")
    main = src[src.index("int fwl_tc_ingress("):]
    assert (main.index("fwl_l3_own_rst(ctx)")
            < main.index("fwl_l7_reply(ctx)"))
    # Without a park at its @tc_egress, nothing of the kind.
    plain = _analyze(L3.replace(
      "drop if pkt.dst_port == 443 and tls.sni in blocked\n", ""))
    assert "fwl_l3_own_rst" not in _emit(plain, "wg", "tc_ingress")

  def test_the_fixed_handoff_object_is_what_it_was(self):
    p = _analyze(HANDOFF.replace("BLOCKS", ""))
    zp = next(z for z in p.programs if z.zone_name == "wg")
    src = emitter.emit(dataclasses.replace(p, programs=[zp] + [
      z for z in p.programs if z is not zp]))
    e = _wg(p)
    target = analyzer.handoff_target(p, e)
    assert src == emitter._emit_handoff_source(
      zp, e, target, False, emitter.MapNames(None))
    assert "fwl_handoff(ctx)" not in src
    assert "fwl_handoff_stat(FWL_HANDOFF_STAT_FAILED);\n    return " \
      "TC_ACT_OK;" in src

  def test_with_blocks_the_handoff_comes_first(self):
    p = _analyze(HANDOFF.replace(
      "BLOCKS", "\n@tc_ingress(wg)\n" + PORT_9))
    src = _emit(p, "wg", "tc_ingress")
    main = src[src.index("int fwl_tc_ingress("):]
    assert main.index("fwl_handoff(ctx)") < main.index("void *data")
    # A reply that cannot be handed is no packet of the rules'.
    assert "fwl_handoff_stat(FWL_HANDOFF_STAT_FAILED);\n    return " \
      "TC_ACT_SHOT;" in src
    assert "ctx->protocol << 16" in src

  def test_the_l3_walk_is_asked_for(self):
    text = "x = fwl_l3_of(ctx);"
    assert parse_through.L3_OF_L3 in parse_through.helpers_for(text, True)
    assert parse_through.L3_OF in parse_through.helpers_for(text)


class TestTheInterpreter:
  """The model of an L3 device's zone: the handoff before the rules, and
  f's RST let by at the ingress."""

  def test_what_is_not_handed_meets_the_rules(self):
    full = _analyze(HANDOFF.replace(
      "BLOCKS", "\n@tc_ingress(wg)\n" + PORT_9))
    prog = fwl_runner._zone_program(full, "wg", "tc_ingress")
    packet = {"proto": "tcp", "src_ip": "10.244.1.20",
              "dst_ip": "172.18.0.3", "src_port": 40000, "dst_port": 9,
              "syn": True}
    r = interpreter.evaluate_full(prog, packet)
    assert r.action == interpreter.XdpAction.DROP
    packet["dst_port"] = 10
    r = interpreter.evaluate_full(prog, packet)
    assert r.action == interpreter.XdpAction.PASS

  @pytest.mark.parametrize("what,packet,passed", [
    ("f's RST", {"proto": "tcp", "rst": True}, True),
    ("a data segment", {"proto": "tcp", "ack": True, "psh": True}, False),
    ("a datagram", {"proto": "udp"}, False),
    ("an RST with options", {"proto": "tcp", "rst": True, "_ihl": 6},
     False),
  ])
  def test_the_ingress_lets_only_fs_marked_rst_by(self, what, packet,
                                                  passed):
    full = _analyze(L3.replace(
      "allow if pkt.to_box and conntrack(pkt).state != invalid\nallow\n",
      "drop\n"))
    prog = fwl_runner._zone_program(full, "wg", "tc_ingress")
    pkt_ = dict(packet, src_ip="10.244.1.10", dst_ip="172.18.0.2",
                src_port=443, dst_port=40000)
    for marked in (True, False):
      env = interpreter.L7Env(fresh=False, marked=marked,
                              tc_out_holders=frozenset({"wg"}))
      r = interpreter.evaluate_full(prog, dict(pkt_), l7=env)
      want = passed and marked
      assert (r.action == interpreter.XdpAction.PASS) == want, (what,
                                                                marked)


@_ROOT
class TestOnTheDevice:
  """The oracle that runs an L3 device's objects on a TUN device, held
  to what an object at Ethernet's offsets, or a run that is not on a
  device, gets wrong."""

  CASE = _CORPUS / "seq_a_pods_packets_by_its_cgroup.pkt"

  def _bpf(self, case):
    result = fwl_runner.run_case(case)
    return next(o for o in result.oracles if o.name == "bpf")

  def test_the_case_passes_on_the_device(self):
    assert self._bpf(pkt.load(self.CASE)).status == "pass"

  def test_planted_an_object_at_ethernets_offsets_fails(self, monkeypatch):
    monkeypatch.setattr(emitter, "_l3_rewrite", lambda src, zone: src)
    monkeypatch.setattr(parse_through, "L3_OF_L3", parse_through.L3_OF)
    assert self._bpf(pkt.load(self.CASE)).status == "fail"

  def test_planted_a_test_run_does_not_see_its_packets(self, monkeypatch):
    # BPF_PROG_TEST_RUN gives the object an Ethernet frame: the L3
    # object reads its header as IP and decides nothing it should.
    real = bpf_runner.run_sequence

    def run_sequence(*args, l3_hooks=None, **kw):
      del l3_hooks
      return real(*args, **kw)
    monkeypatch.setattr(bpf_runner, "run_sequence", run_sequence)
    assert self._bpf(pkt.load(self.CASE)).status == "fail"

  def test_planted_a_park_that_lets_no_rst_in_fails(self, monkeypatch):
    case = pkt.load(_CORPUS / "seq_box_flow_reset_while_f_l7_is_gone.pkt")
    monkeypatch.setattr(emitter, "_L3_RST_CALL", "")
    status = self._bpf(case)
    assert status.status == "fail"
    assert "the stack took 0 in" in status.detail

  def test_the_link_guard_refuses_a_frame_on_the_device(self):
    """The park records no link on an L3 device: a frame of f-l7's
    packet socket (both of its bits) there is refused, whatever it is;
    the same packet unmarked is none of the guard's business."""
    out = bpf_runner.in_private_netns(_guard_child, (), [])
    assert out["frame"] == (False, 1), out
    assert out["plain"] == (True, 0), out


def _guard_child():
  link = 0x20000000
  zone = _emit(_analyze(L3), "wg", "tc_egress")
  with l7_bench.L7Bench(zone) as b, l3_oracle.Device() as dev:
    guard_fd = b.load_onto(emitter.emit_l7_guard(pinned=False),
                           l7_guard.PROGRAM)
    for slot, value in ((l7_abi.CFG_MARK, MARK),
                        (l7_abi.CFG_LINK_MARK, link)):
      b.map_put(l7_abi.CFG_MAP, struct.pack("<I", slot),
                struct.pack("<Q", value))
    dev.attach(b._lib, guard_fd, "tc_egress")
    # The flow is held: only a link is missing, which no park records
    # on an L3 device.
    b.ct_put("172.18.0.2", "10.244.1.10", 40000, 443, l7_abi.CtValue(
      l7_state=l7_abi.L7_PENDING, l7_base=1))
    packet = l7_bench.frame("172.18.0.2", "10.244.1.10", 40000, 443,
                            seq=2, flags="PA", payload=b"x" * 40)[14:]
    out = {}
    for name, mark in (("frame", MARK | link), ("plain", 0)):
      before = b.stats()["link_refused"]
      got = dev.run(packet, "tc_egress", mark=mark)
      out[name] = (bool(got.output), b.stats()["link_refused"] - before)
    return out
