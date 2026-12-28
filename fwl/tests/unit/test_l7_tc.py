"""The Layer 7 park at an endpoints zone's @tc_ingress (milestone 5).

`LAYER7_PHASE1.md` § 5, `LAYER7_REDESIGN.md` § 2.1 and § 8. A pod's
flows are held at its veth, in the zone's @tc_ingress object, after the
Services translation and before anything the uplink's @tc_egress does
(the masquerade), and f-l7 re-injects into the node's output path. What
this holds:

- the emitted C, read as text: where the park sits, that a tc park
  carries the GSO size and needs no companion, and that every
  @tc_egress object of a bundle that holds flows skips its policy for a
  packet with f-l7's mark and still translates it, with the
  server-facing check in the holding zone's own @tc_egress;
- the BPF with BPF_PROG_TEST_RUN, segment by segment against
  `l7_model.py` (the skb's mark, ingress interface and GSO size set in
  its context);
- on veths in namespaces of their own (`l7_companion_bench.
  TcParkBench`), what only the kernel does: a client stack's TSO
  segment copied in part with its GSO size and dropped whole, both
  fail-closed RSTs sent from the park through a @tc_egress policy that
  would drop them unmarked, and a Fast Open SYN stripped where it
  stands;
- planted defects, each caught.

The BPF and namespace parts need root; run them as root in network,
mount and pid namespaces of their own with a private bpffs
(CONTRIBUTING.md, "Tests that need root").
"""
import dataclasses
import re
import socket
import struct
import time

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter, l7_abi
from fwl import l7_bench
from fwl import l7_model, l7park, log_abi, parser, pkt
from fwl import l7_companion_bench as cb
from fwl import runner as fwl_runner
from fwl.interpreter import XdpAction

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs CAP_SYS_ADMIN and CAP_NET_ADMIN for its namespaces")

MARK = 0x10000000
HELLO = b"\x16\x03\x01" + bytes(range(200))

SERVICES = """\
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
  max = 64
  source = "/var/lib/f/tables/cluster.txt"
  writable = true
}
"""

# A node: pods held at their veths, an uplink that masquerades.
NODE = SERVICES + """\
endpoints pods { services = services }
endpoints uplink { source_check = off masquerade = cluster }

@tc_ingress(pods)
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
allow

@tc_egress(pods)
allow

@tc_ingress(uplink)
allow

@tc_egress(uplink)
drop if pkt.proto == tcp and pkt.dst_port == 443
allow
"""

PODS = """\
endpoints pods {{ source_check = off{attrs} }}

@tc_ingress(pods)
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
allow

@tc_egress(pods)
{egress}"""


def _analyze(text: str) -> ast.Program:
  return analyzer.analyze(parser.parse(text))


def _emit(program: ast.Program, zone: str, hook: str) -> str:
  """One object of `program` as `emitter.emit` writes it (unpinned),
  with the whole unit around it: which zones hold flows decides what a
  @tc_egress object carries."""
  zps = sorted(program.programs,
               key=lambda zp: (zp.zone_name, zp.hook.kind) != (zone, hook))
  return emitter.emit(dataclasses.replace(program, programs=zps))


def _pods(egress: str = "allow\n", attrs: str = "") -> ast.Program:
  return _analyze(PODS.format(egress=egress, attrs=attrs))


def _bypass_tag() -> int:
  """The fail mode the pods' park is called with where they bypass: the
  bypass entry's tag (`interpreter._l7_fail`), which the model writes
  beside RULE_BYPASS as the park does."""
  zp = next(z for z in _pods(attrs=" l7_unavailable = bypass").programs
            if z.zone_name == "pods" and z.hook.kind == "tc_ingress")
  return interpreter._l7_fail(zp)


def _body(src: str, entry: str) -> str:
  at = src.find(f"int fwl_prog{l7park.BODY_SUFFIX}(")
  return src[at if at >= 0 else src.index(f"int {entry}("):
             src.index('char _license')]


# --- The C, as text ------------------------------------------------------


class TestWhereItGoes:
  def test_after_the_source_check_and_the_services_translation(self):
    body = _body(_emit(_analyze(NODE), "pods", "tc_ingress"),
                 "fwl_tc_ingress")
    guard = body.index("fwl_ep_source_ok(ctx)")
    xlate = body.index("fwl_svc_xlate(ctx)")
    wire = body.index("fwl_l7_wire(ctx)")
    park = body.index("fwl_l7_park(ctx")
    assert guard < xlate < wire < park

  def test_the_entry_hands_its_verdict_to_the_strip(self):
    src = _emit(_pods(), "pods", "tc_ingress")
    assert ("int fwl_tc_ingress(struct __sk_buff *ctx) {\n"
            "  return fwl_l7_after(ctx, fwl_prog_l7(ctx));") in src

  def test_the_copy_carries_the_gso_size(self):
    src = _emit(_pods(), "pods", "tc_ingress")
    assert "s->ev.gso_size = (__u16)ctx->gso_size;" in src
    assert "bpf_skb_load_bytes(ctx, p->l3_off, s->data, len)" in src

  def test_nothing_of_xdp_is_left(self):
    src = emitter._COMMENT_RE.sub("", _emit(_pods(), "pods", "tc_ingress"))
    for gone in ("fwl_l7_tag", "fwl_l7_rst_tx", "fwl_l7_note", "XDP_TX",
                 "bpf_xdp_"):
      assert gone not in src, gone

  def test_the_resets_and_the_strip_are_the_companions_code(self):
    src = _emit(_pods(), "pods", "tc_ingress")
    for fn in ("fwl_l7_tc_cut", "fwl_l7_tc_rst", "fwl_l7_tc_to_server",
               "fwl_l7_tc_mark", "fwl_l7_tc_sum"):
      assert f" {fn}(" in src, fn
    assert "fwl_l7_tc_find" not in src

  def test_the_parks_structs_are_in_the_scratch(self):
    """An endpoints zone's @tc_ingress is the agent's widest program,
    at the verifier's 512 bytes with no park (agent/tests/
    test_stack_budget.py): what the park parses, the keys it looks up,
    the entry it makes and the FIB's parameters live in the per-CPU
    scratch, not on the stack."""
    src = emitter._COMMENT_RE.sub("", _emit(_pods(), "pods", "tc_ingress"))
    for on_stack in ("struct fwl_l7_pkt p = {};",
                     "struct bpf_fib_lookup fib = {};",
                     "struct fwl_conn_key k = {", "struct fwl_conn_key6 k6 = {",
                     "struct fwl_conn_value nv = {",
                     "struct fwl_l7_seg g = {};", "__u8 macs[12];\n  if"):
      assert on_stack not in src, on_stack
    for slot in ("fwl_l7_pkt_slot()", "fwl_l7_fib_slot()",
                 "fwl_l7_seg_slot()", "fwl_l7_macs_slot()", "&s->k6"):
      assert slot in src, slot

  def test_the_zone_id_and_the_fail_mode(self):
    src = _emit(_pods(attrs=" l7_unavailable = bypass"), "pods",
                "tc_ingress")
    zid = log_abi.zone_id("pods")
    # The fail mode is the bypass entry's tag (non-zero: bypass), which
    # the park writes beside FWL_L7_RULE_BYPASS.
    m = re.search(rf"fwl_l7_park\(ctx, 0x{zid:08X}u, 0x([0-9A-F]{{4}}), 0, 0, "
                  r"&fwl_l7r\)", src)
    assert m and int(m.group(1), 16) != 0
    assert (f"case FWL_L7_LABEL(FWL_L7_RULE_BYPASS, 0x{m.group(1)}):"
            in src)


class TestTheEgress:
  def test_the_holding_zones_skips_and_checks_replies(self):
    body = _body(_emit(_pods(), "pods", "tc_egress"), "fwl_tc_egress")
    skip = body.index("if (fwl_l7_marked(ctx)) return TC_ACT_OK;")
    reply = body.index("if (fwl_l7_reply(ctx)) return TC_ACT_SHOT;")
    prelude = body.index("void *data = ")
    assert skip < reply < prelude

  def test_the_services_reverse_still_runs_for_a_marked_packet(self):
    body = _body(_emit(_analyze(NODE), "pods", "tc_egress"),
                 "fwl_tc_egress")
    assert "if (fwl_l7_marked(ctx)) return fwl_svc_out(ctx);" in body

  def test_the_uplinks_masquerade_still_runs_for_a_marked_packet(self):
    body = _body(_emit(_analyze(NODE), "uplink", "tc_egress"),
                 "fwl_tc_egress")
    assert "if (fwl_l7_marked(ctx)) return fwl_zone_out(ctx);" in body
    # The uplink holds nothing: no server-facing check there.
    assert "fwl_l7_reply" not in body
    assert body.index("fwl_l7_marked") < body.index("dst_port == 443")

  def test_the_mark_is_read_from_the_cfg_map(self):
    src = _emit(_analyze(NODE), "uplink", "tc_egress")
    decls = {d.name: d for d in emitter._scan_map_decls(src)}
    assert l7_abi.CFG_MAP in decls
    assert l7_abi.RING_MAPS[0] not in decls
    assert "fwl_ctx_mark(ctx) & (__u32)*m" in src

  def test_an_xdp_parks_bundle_skips_too(self):
    p = _analyze(
      "zone lan = [lan0]\nendpoints pods { source_check = off }\n"
      "@xdp(lan)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\nallow\n'
      "@tc_egress(pods)\ndrop\n")
    body = _body(_emit(p, "pods", "tc_egress"), "fwl_tc_egress")
    assert "if (fwl_l7_marked(ctx)) return TC_ACT_OK;" in body
    assert "fwl_l7_reply" not in body

  def test_ingress_objects_of_other_zones_are_untouched(self):
    src = _emit(_analyze(NODE), "uplink", "tc_ingress")
    assert "fwl_l7" not in src

  def test_a_bundle_without_a_park_has_none_of_it(self):
    p = _analyze(NODE.replace(
      'drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"\n',
      ""))
    for name, src in emitter.emit_bundle(p).items():
      assert "fwl_l7" not in src, name


class TestTheBundle:
  def test_no_companion_and_the_manifest_says_where(self):
    p = _analyze(NODE)
    files = emitter.emit_bundle(p)
    assert not [n for n in files if ".l7tc." in n]
    meta = l7park.manifest(p)
    assert meta["zones"] == {"pods": {
      "zone_id": log_abi.zone_id("pods"), "fail": "closed",
      "hook": "tc_ingress"}}
    assert meta["companions"] == {}

  def test_an_xdp_park_beside_it_keeps_its_companion(self):
    p = _analyze(
      "zone lan = [lan0]\nendpoints pods { source_check = off }\n"
      "@xdp(lan)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\nallow\n'
      "@tc_ingress(pods)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "b.example"\nallow\n')
    files = emitter.emit_bundle(p)
    assert "lan.l7tc.bpf.c" in files and "pods.l7tc.bpf.c" not in files
    assert set(l7park.manifest(p)["companions"]) == {"lan"}

  def test_the_implied_egress_object_is_in_the_bundle(self):
    files = emitter.emit_bundle(_analyze(
      "endpoints pods\n@tc_ingress(pods)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    assert "fwl_l7_reply(ctx)" in files["pods.tc_egress.bpf.c"]

  def test_the_ruleset_reads_the_endpoints_declaration(self):
    from fwl import l7ruleset
    p = _analyze(PODS.format(egress="allow\n",
                             attrs=" l7_names = all l7_unavailable = bypass"))
    zone = l7ruleset.ruleset(p, PODS)["zones"]["pods"]
    assert (zone["names"], zone["fail"]) == ("all", "bypass")


class TestRefusals:
  def test_a_park_on_a_tc_egress_block_holds_the_boxs_own(self):
    # Only a packet with a socket is held, and what the park drops is
    # consumed (a redirect to no interface), not shot.
    p = _pods()
    zp = next(z for z in p.programs if z.hook.kind == "tc_egress")
    park = next(z for z in p.programs if z.l7_park).l7_park
    src = emitter.emit(dataclasses.replace(
      p, programs=[dataclasses.replace(zp, l7_park=park)]))
    assert "fwl_l7_own(ctx) && (" in src
    assert "fwl_l7a == TC_ACT_SHOT ? fwl_l7_consume() : fwl_l7a" in src
    assert "return bpf_redirect(0, 0);" in src
    assert "FWL_L7_FLAG_LOCAL" in src


class TestTheModel:
  def test_fail_closed_resets_from_the_park_itself(self):
    e = l7_abi.CtValue(state=0x01, l7_state=l7_abi.L7_PENDING, l7_base=2,
                       l7_rule=l7_abi.RULE_NONE)
    seg = l7_model.Segment(flags=0x18, seq=2, paylen=10)
    out, _ = l7_model.park(e, seg, 10 ** 12, 0, False, tc=True)
    assert (out.drop, out.up, out.tx, out.stat) == (
      True, None, False, "unavailable_drop")
    out, _ = l7_model.park(e, seg, 10 ** 12, 0, False)
    assert out.up == l7_abi.META_RESET

  def test_a_fast_open_syn_is_marked_alike(self):
    seg = l7_model.Segment(flags=0x02, seq=1, paylen=10)
    out, _ = l7_model.park(None, seg, 10 ** 12, 10 ** 12, False, tc=True)
    assert out.up == l7_abi.META_STRIP and not out.drop


# --- BPF, segment by segment -----------------------------------------------

C4, S4 = "10.244.0.10", "198.51.100.7"
C6, S6 = "fd00:244::10", "2001:db8:2::7"
IFINDEX = 7


class TcFlow:
  """One TCP flow through a pod's two objects, each segment held to the
  model: obj 0 the @tc_ingress (what the pod sends), obj 1 the
  @tc_egress (what reaches it)."""

  def __init__(self, bench, client, server, cport, sport, *,
               fail_open=False):
    self.b = bench
    self.client, self.server = client, server
    self.cport, self.sport = cport, sport
    self.key = (client, server, cport, sport)
    self.fail_open = fail_open
    self.heartbeat = 0

  def beat(self) -> None:
    self.heartbeat = l7_bench.now_ns()
    self.b.heartbeat(self.heartbeat)

  def _step(self, frame, seg, side, *, gso=0, mark=0, **want):
    before = self.b.ct(*self.key)
    stats0 = self.b.stats()
    action, out, _ = self.b.run_skb(
      frame, 0 if side == "fwd" else 1, ingress_ifindex=IFINDEX,
      gso_size=gso, gso_segs=2 if gso else 0, mark=mark)
    after = self.b.ct(*self.key)
    events = self.b.events()
    delta = {k: v - stats0[k] for k, v in self.b.stats().items()
             if v != stats0[k]}
    if side == "fwd":
      outcome, model = l7_model.park(before, seg, l7_bench.now_ns(),
                                     self.heartbeat, self.fail_open,
                                     tc=True)
    else:
      outcome, model = l7_model.reply(before, seg, l7_bench.now_ns())
    assert (action == XdpAction.DROP) == outcome.drop, (side, seg, action)
    assert [e.kind for e in events] == (
      [outcome.copy] if outcome.copy is not None else []), events
    more = {"tfo_strip": 1} if outcome.up == l7_abi.META_STRIP else {}
    assert delta == (({outcome.stat: 1} if outcome.stat else {}) | more), (
      delta)
    strip = dict(last_seen_ns=0, packets=0)
    norm = (lambda v: dataclasses.replace(v, **strip) if v else v)
    assert norm(after) == norm(model), (after, model)
    for field, value in want.items():
      got = {"action": action, "stat": outcome.stat}[field]
      assert got == value, (field, got)
    return action, out, events, after

  def send(self, flags, seq=0, ack=0, payload=b"", gso=0, **kw):
    frame = l7_bench.frame(self.client, self.server, self.cport, self.sport,
                           seq=seq, ack=ack, flags=flags, payload=payload)
    seg = _seg(flags, seq, ack, payload)
    return self._step(frame, seg, "fwd", gso=gso, **kw)

  def reply(self, flags, seq=0, ack=0, payload=b"", **kw):
    frame = l7_bench.frame(self.server, self.client, self.sport, self.cport,
                           seq=seq, ack=ack, flags=flags, payload=payload)
    return self._step(frame, _seg(flags, seq, ack, payload), "reply", **kw)

  def verdict(self, state, guard=0, rule=0):
    assert self.b.verdict(*self.key, state, guard=guard, rule=rule)


def _seg(flags, seq=0, ack=0, payload=b""):
  bits = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}
  fl = 0
  for ch in flags:
    fl |= bits[ch]
  return l7_model.Segment(flags=fl, seq=seq, ack_seq=ack,
                          paylen=len(payload))


def _pair_bench(program: ast.Program) -> l7_bench.L7Bench:
  return l7_bench.L7Bench([_emit(program, "pods", "tc_ingress"),
                           _emit(program, "pods", "tc_egress")])


@pytest.fixture
def pods():
  with _pair_bench(_pods()) as b:
    yield b


@pytest.fixture
def pods_open():
  with _pair_bench(_pods(attrs=" l7_unavailable = bypass")) as b:
    yield b


def _with_tot_len(frame: bytes, tot_len: int) -> bytes:
  """An IPv4 frame claiming `tot_len`: more than it holds, as the copy
  sees a GRO skb whose bytes it cannot all take."""
  return frame[:16] + struct.pack("!H", tot_len) + frame[18:]


@_SKIP_NO_BPF
class TestHold:
  @pytest.mark.parametrize("client,server", [(C4, S4), (C6, S6)])
  def test_a_syn_pends_and_data_is_copied_and_dropped(self, pods, client,
                                                      server):
    f = TcFlow(pods, client, server, 40000, 443)
    f.beat()
    f.send("S", seq=999, action=XdpAction.PASS, stat="syn")
    f.reply("SA", seq=5000, ack=1000, action=XdpAction.PASS)
    f.send("A", seq=1000, ack=5001, stat="pending_pass")
    _, _, events, entry = f.send("PA", seq=1000, ack=5001, payload=HELLO,
                                 action=XdpAction.DROP, stat="copy")
    assert entry.l7_state == l7_abi.L7_PENDING
    ev = events[0]
    assert ev.key == l7_abi.Tuple(ev.family, client, server, 40000, 443)
    assert ev.wire == ev.key
    assert (ev.base_seq, ev.ifindex, ev.gso_size, ev.flags) == (
      1000, IFINDEX, 0, 0)
    assert ev.zone_id == log_abi.zone_id("pods")
    assert ev.data.endswith(HELLO)

  def test_a_gso_skb_carries_its_gso_size(self, pods):
    f = TcFlow(pods, C4, S4, 40001, 443)
    f.beat()
    f.send("S", seq=1)
    data = HELLO * 12
    _, _, events, _ = f.send("PA", seq=2, payload=data, gso=1000,
                             action=XdpAction.DROP, stat="copy")
    ev = events[0]
    assert (ev.gso_size, ev.flags, ev.pkt_len) == (1000, 0, 40 + len(data))
    assert ev.data.endswith(data)

  def test_a_gro_skb_is_copied_in_part_and_dropped_whole(self, pods):
    """What the copy cannot hold of it is not in the copy; the segment
    is dropped all the same, and the client sends the rest again."""
    f = TcFlow(pods, C4, S4, 40002, 443)
    f.beat()
    f.send("S", seq=1)
    frame = l7_bench.frame(C4, S4, 40002, 443, seq=2, flags="PA",
                           payload=HELLO)
    whole = 40 + 40000
    frame = _with_tot_len(frame, whole)
    act, _, _ = pods.run_skb(frame, ingress_ifindex=IFINDEX,
                             gso_size=1448, gso_segs=28)
    ev = pods.events()[0]
    assert act == XdpAction.DROP
    assert (ev.flags, ev.pkt_len, ev.gso_size) == (
      l7_abi.FLAG_TRUNCATED, whole, 1448)
    assert ev.data == frame[14:] and len(ev.data) < whole

  def test_allow_passes_and_deny_drops_both_ways(self, pods):
    a = TcFlow(pods, C4, S4, 40003, 443)
    d = TcFlow(pods, C4, S4, 40004, 443)
    a.beat()
    d.heartbeat = a.heartbeat
    for f in (a, d):
      f.send("S", seq=1)
      f.send("PA", seq=2, payload=HELLO)
    a.verdict(l7_abi.L7_ALLOW, rule=1)
    d.verdict(l7_abi.L7_DENY, rule=0)
    a.send("PA", seq=2 + len(HELLO), payload=b"x", action=XdpAction.PASS,
           stat="decided")
    a.reply("PA", seq=1, ack=3, payload=b"y", action=XdpAction.PASS)
    d.send("PA", seq=2, payload=HELLO, action=XdpAction.DROP,
           stat="deny_drop")
    # The server's segment, at the pod's own veth's egress.
    d.reply("A", seq=1, ack=2, action=XdpAction.DROP,
            stat="reply_deny_drop")

  def test_the_guard_and_the_servers_ack_at_the_egress(self, pods):
    f = TcFlow(pods, C4, S4, 40005, 443)
    f.beat()
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=HELLO)
    f.verdict(l7_abi.L7_ALLOW, guard=len(HELLO), rule=1)
    _, _, events, _ = f.send("PA", seq=2, payload=HELLO,
                             action=XdpAction.DROP, stat="guard_copy")
    assert events[0].kind == l7_abi.KIND_GUARD
    f.reply("A", seq=9, ack=2 + len(HELLO), stat="guard_clear")
    f.send("PA", seq=2, payload=HELLO, action=XdpAction.PASS,
           stat="decided")

  def test_stale_bypass_allows_uninspected(self, pods_open):
    f = TcFlow(pods_open, C4, S4, 40006, 443, fail_open=_bypass_tag())
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=HELLO, action=XdpAction.PASS,
           stat="unavailable_bypass")

  def test_a_fast_open_syn_is_stripped_where_it_stands(self, pods):
    """The rules allow it: it leaves as a plain SYN, its checksum
    right, and its flow pends from its first data byte."""
    f = TcFlow(pods, C4, S4, 40007, 443)
    f.beat()
    act, out, _, e = f.send("S", seq=1, payload=HELLO,
                            action=XdpAction.PASS, stat="syn")
    assert (e.l7_state, e.l7_base) == (l7_abi.L7_PENDING, 2)
    got = cb.decode(out)
    assert got.payload == b"" and got.flags == 0x02
    assert got.tcp_csum_ok and got.ip_csum_ok
    assert got.ip_len == 40

  def test_a_fast_open_syn_the_rules_drop_stays_dropped(self):
    src = PODS.format(egress="allow\n", attrs="").replace(
      "allow\n\n@tc_egress", "drop\n\n@tc_egress")
    with _pair_bench(_analyze(src)) as b:
      b.heartbeat(l7_bench.now_ns())
      act, _, _ = b.run_skb(l7_bench.frame(C4, S4, 40008, 443, seq=1,
                                           flags="S", payload=HELLO))
      assert act == XdpAction.DROP
      assert b.stats()["tfo_strip"] == 0 and b.stats()["tfo_drop"] == 0

  def test_an_unheld_port_is_not_touched(self, pods):
    pods.heartbeat(l7_bench.now_ns())
    act, _, _ = pods.run_skb(l7_bench.frame(C4, S4, 40009, 22, seq=1,
                                            flags="PA", payload=b"ssh"))
    assert act == XdpAction.PASS
    assert pods.events() == [] and pods.ct(C4, S4, 40009, 22) is None


# --- QUIC at the pods' park -------------------------------------------------

# A QUIC v1 Initial's first bytes (long header, type 0), and a short
# header packet.
INITIAL = b"\xc0\x00\x00\x00\x01" + bytes(1195)
SHORT = b"\x40" + bytes(60)
UDP = 17


class UdpFlow:
  """One UDP flow through a pod's two objects, each datagram held to the
  model (`l7_model.park_udp`), as `TcFlow` holds TCP's."""

  def __init__(self, bench, client, server, cport, sport, *,
               fail_open=False):
    self.b = bench
    self.key = (client, server, cport, sport)
    self.fail_open = fail_open
    self.heartbeat = 0

  def beat(self) -> None:
    self.heartbeat = l7_bench.now_ns()
    self.b.heartbeat(self.heartbeat)

  def _step(self, frame, payload, side):
    before = self.b.ct(*self.key, proto=UDP)
    stats0 = self.b.stats()
    action, _, _ = self.b.run_skb(frame, 0 if side == "fwd" else 1,
                                  ingress_ifindex=IFINDEX)
    after = self.b.ct(*self.key, proto=UDP)
    events = self.b.events()
    delta = {k: v - stats0[k] for k, v in self.b.stats().items()
             if v != stats0[k]}
    seg = l7_model.Segment(flags=0, paylen=len(payload),
                           parsed=l7_model.UDP,
                           quic=l7_model.quic_guarded(payload))
    if side == "fwd":
      outcome, model = l7_model.park(before, seg, l7_bench.now_ns(),
                                     self.heartbeat, self.fail_open,
                                     tc=True)
    else:
      outcome, model = l7_model.reply(before, seg, l7_bench.now_ns())
    assert (action == XdpAction.DROP) == outcome.drop, (side, action)
    assert [e.kind for e in events] == (
      [outcome.copy] if outcome.copy is not None else []), events
    want = {k: 1 for k in (outcome.stat, outcome.also) if k}
    assert delta == want, (delta, want)
    strip = dict(last_seen_ns=0, packets=0, l7_base=0)
    norm = (lambda v: dataclasses.replace(v, **strip) if v else v)
    assert norm(after) == norm(model), (after, model)
    return action, events, after, outcome.stat

  def send(self, payload):
    c, s, cp, sp = self.key
    return self._step(l7_bench.datagram(c, s, cp, sp, payload), payload,
                      "fwd")

  def reply(self, payload):
    c, s, cp, sp = self.key
    return self._step(l7_bench.datagram(s, c, sp, cp, payload), payload,
                      "reply")

  def verdict(self, state, rule=0):
    assert self.b.verdict(*self.key, state, rule=rule, proto=UDP)


@_SKIP_NO_BPF
class TestQuic:
  """A rule on tls.* naming no protocol holds QUIC in the pods'
  @tc_ingress as at a gateway (FWL_V04_SPEC.md § Layer 7, "QUIC"); a
  held datagram is copied and dropped at once, and f-l7 sends it on by
  the raw socket."""

  def test_the_hold_reads_udp_and_the_code_is_in(self):
    files = emitter.emit_bundle(_pods())
    for name in ("pods.tc_ingress.bpf.c", "pods.tc_egress.bpf.c"):
      assert "#define FWL_L7_UDP 1" in files[name], name
    src = files["pods.tc_ingress.bpf.c"]
    udp = src[src.index("static __always_inline int fwl_l7_park_udp("):]
    udp = udp[:udp.index("\n}\n")]
    assert "fwl_l7_copy(" in udp and "fwl_l7_quic_guarded(" in udp
    # Its first bytes are read into the scratch, not onto the stack.
    g = src[src.index("static __always_inline int fwl_l7_quic_guarded("):]
    g = g[:g.index("\n}\n")]
    assert "fwl_l7_quic_slot()" in g and "__u8 b[" not in g

  def test_a_rule_for_tcp_alone_holds_no_udp(self):
    files = emitter.emit_bundle(_analyze(PODS.format(
      egress="allow\n", attrs="").replace(
        "drop if pkt.dst_port == 443", "drop if pkt.proto == tcp and "
        "pkt.dst_port == 443")))
    assert "#define FWL_L7_UDP 0" in files["pods.tc_ingress.bpf.c"]

  @pytest.mark.parametrize("client,server", [(C4, S4), (C6, S6)])
  def test_held_then_allowed_and_guarded(self, pods, client, server):
    f = UdpFlow(pods, client, server, 41000, 443)
    f.beat()
    act, events, e, stat = f.send(INITIAL)
    assert (act, stat, e.l7_state) == (XdpAction.DROP, "copy",
                                       l7_abi.L7_PENDING)
    ev = events[0]
    assert (ev.proto, ev.ifindex, ev.kind) == (UDP, IFINDEX,
                                               l7_abi.KIND_PENDING)
    assert ev.data.endswith(INITIAL)
    f.verdict(l7_abi.L7_ALLOW, rule=1)
    assert f.send(SHORT)[0] == XdpAction.PASS
    assert f.reply(SHORT)[0] == XdpAction.PASS
    act, events, _, stat = f.send(INITIAL)
    assert (act, stat, events[0].kind) == (XdpAction.DROP, "guard_copy",
                                           l7_abi.KIND_GUARD)

  def test_denied_both_ways(self, pods):
    f = UdpFlow(pods, C4, S4, 41001, 443)
    f.beat()
    f.send(INITIAL)
    f.verdict(l7_abi.L7_DENY)
    assert f.send(SHORT)[3] == "deny_drop"
    # The server's datagram, at the pod's own veth's egress.
    assert f.reply(SHORT)[3] == "reply_deny_drop"

  def test_the_copies_are_capped(self, pods):
    f = UdpFlow(pods, C4, S4, 41002, 443)
    f.beat()
    for _ in range(l7_abi.COPIES_UDP):
      f.send(INITIAL)
    assert f.send(INITIAL)[3] == "copy_cap"

  def test_f_l7_gone_closed_and_bypass(self, pods, pods_open):
    f = UdpFlow(pods, C4, S4, 41003, 443)
    assert f.send(INITIAL)[3] == "unavailable_drop"
    g = UdpFlow(pods_open, C4, S4, 41004, 443, fail_open=_bypass_tag())
    act, _, e, stat = g.send(INITIAL)
    assert (act, stat, e.l7_rule) == (XdpAction.PASS, "unavailable_bypass",
                                      l7_abi.RULE_BYPASS)

  def test_another_port_is_not_touched(self, pods):
    pods.heartbeat(l7_bench.now_ns())
    act, _, _ = pods.run_skb(l7_bench.datagram(C4, S4, 41005, 53, SHORT))
    assert act == XdpAction.PASS
    assert pods.events() == [] and pods.ct(C4, S4, 41005, 53, UDP) is None


# --- The mark at @tc_egress ------------------------------------------------


def _mark(bench) -> None:
  bench.map_put(l7_abi.CFG_MAP, struct.pack("<I", l7_abi.CFG_MARK),
                struct.pack("<Q", MARK))


@_SKIP_NO_BPF
class TestTheMark:
  def test_a_marked_packet_skips_the_policy(self):
    p = _pods(egress="drop\n")
    with l7_bench.L7Bench(_emit(p, "pods", "tc_egress")) as b:
      frame = l7_bench.frame(S4, C4, 443, 40100, seq=5, flags="R")
      assert b.run_skb(frame)[0] == XdpAction.DROP
      # fwd has written no mark yet: nothing is f-l7's.
      assert b.run_skb(frame, mark=MARK)[0] == XdpAction.DROP
      _mark(b)
      assert b.run_skb(frame, mark=MARK)[0] == XdpAction.PASS
      assert b.run_skb(frame, mark=MARK | 0x5)[0] == XdpAction.PASS
      assert b.run_skb(frame, mark=0x5)[0] == XdpAction.DROP

  def test_the_masquerade_still_translates_it(self, tmp_path):
    """The uplink's @tc_egress drops tcp/443 by policy; f-l7's
    re-injected segment from a pod skips that and still leaves with the
    node's address, as a forwarded one does."""
    case = _uplink_case(tmp_path)
    full = _analyze(case.source_fw)
    src = _emit(full, "uplink", "tc_egress")
    zp = fwl_runner._zone_program(full, "uplink", "tc_egress")
    map_init, _, _ = fwl_runner._bpf_map_init(zp, case, src)
    frame = l7_bench.frame("10.244.0.10", "1.1.1.1", 40000, 443, seq=2,
                           flags="PA", payload=HELLO)
    with l7_bench.L7Bench(src) as b:
      for name, entries in map_init.items():
        for k, v in entries.items():
          b.map_put(name, k, v)
      _mark(b)
      assert b.run_skb(frame)[0] == XdpAction.DROP
      act, out, mark = b.run_skb(frame, mark=MARK)
      assert act == XdpAction.PASS and mark == MARK
      got = cb.decode(out)
      assert got.src == "172.18.0.3" and got.dst == "1.1.1.1"
      assert got.sport >= 61440 and got.payload == HELLO
      assert got.ip_csum_ok and got.tcp_csum_ok


_TUNNEL = """\
table nodes {
  kind = cidr4
  value = ipv4
  max = 16
  source = "/var/lib/f/tables/nodes.txt"
  writable = true
}
endpoints pods
endpoints overlay { tunnel = nodes }

@tc_ingress(overlay)
redirect to pods

@tc_egress(overlay)
{egress}
"""


class TestTheTunnel:
  """The park at a tunnel zone's @tc_egress (the box's own connections
  to other nodes' pods), and what its device's @tc_ingress then lets
  by: the fail-closed RST to the box's socket, put into the device's
  ingress with f-l7's mark and no key."""

  HOLDS = 'drop if pkt.dst_port == 443 and tls.sni == "a.example"\nallow\n'

  def test_the_park_sits_before_the_key(self):
    p = _analyze(_TUNNEL.replace("{egress}", self.HOLDS))
    src = _emit(p, "overlay", "tc_egress")
    assert "fwl_l7_own(ctx) && (" in src
    assert "fwl_l7a == TC_ACT_SHOT ? fwl_l7_consume() : fwl_l7a" in src
    # f-l7's own packets are given their key, never judged, and lose
    # the link guard's bit first.
    assert ("if (fwl_l7_marked(ctx)) {\n    fwl_tun_unlink(ctx);\n"
            "    return fwl_tun_out(ctx);\n  }") in src

  def test_the_ingress_lets_its_own_rst_by_before_the_checks(self):
    p = _analyze(_TUNNEL.replace("{egress}", self.HOLDS))
    body = _emit(p, "overlay", "tc_ingress")
    main = body[body.index("int fwl_tc_ingress("):]
    assert main.index("fwl_tun_own_rst(ctx)") < main.index("fwl_tun_in(ctx)")

  def test_without_a_park_the_ingress_is_as_it_was(self):
    p = _analyze(_TUNNEL.replace("{egress}", "allow\n"))
    assert "fwl_tun_own_rst" not in _emit(p, "overlay", "tc_ingress")

  @_SKIP_NO_BPF
  def test_a_frame_of_f_l7s_leaves_without_the_guards_bit(self):
    """The device's envelope keeps the mark: with the link guard's bit
    on it, the guard at the uplink would take the envelope for one of
    f-l7's frames and refuse it (`no_link`)."""
    link = 0x20000000
    p = _analyze(_TUNNEL.replace("{egress}", self.HOLDS))
    src = _emit(p, "overlay", "tc_egress")
    node = re.search(r"return (fwl_tbl_\d+)_ident_v4\(addr\);", src)
    with l7_bench.L7Bench(src) as b:
      for prefix, plen, addr in (("172.18.0.2", 32, "172.18.0.2"),
                                 ("10.244.1.0", 24, "172.18.0.3")):
        b.map_put(node.group(1),
                  struct.pack("<I", plen) + socket.inet_aton(prefix),
                  struct.pack("<I", struct.unpack(
                    "!I", socket.inet_aton(addr))[0]))
      _mark(b)
      b.map_put(l7_abi.CFG_MAP, struct.pack("<I", l7_abi.CFG_LINK_MARK),
                struct.pack("<Q", link))
      frame = l7_bench.frame("172.18.0.2", "10.244.1.10", 40000, 443,
                             seq=2, flags="PA", payload=HELLO)
      act, _, mark = b.run_skb(frame, mark=MARK | link)
      assert act == XdpAction.PASS and mark == MARK
      # Unmarked, the same segment of a flow never seen is held.
      act, _, mark = b.run_skb(frame, mark=link)
      assert mark == link

  @_SKIP_NO_BPF
  def test_only_a_marked_packet_with_no_key_goes_on(self):
    p = _analyze(_TUNNEL.replace("{egress}", self.HOLDS))
    with l7_bench.L7Bench(_emit(p, "overlay", "tc_ingress")) as b:
      rst = l7_bench.frame(S4, C4, 443, 40100, seq=5, flags="R")
      # A packet of the device's has a key; one without is refused,
      # marked or not, until fwd has written f-l7's mark.
      assert b.run_skb(rst)[0] == XdpAction.DROP
      assert b.run_skb(rst, mark=MARK)[0] == XdpAction.DROP
      _mark(b)
      assert b.run_skb(rst)[0] == XdpAction.DROP
      assert b.run_skb(rst, mark=0x5)[0] == XdpAction.DROP
      act, _, mark = b.run_skb(rst, mark=MARK)
      assert act == XdpAction.PASS and mark == MARK

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("what,frame", [
    ("a data segment", lambda: l7_bench.frame(
      S4, C4, 443, 40100, seq=5, flags="PA", payload=b"x" * 40)),
    ("an ACK", lambda: l7_bench.frame(S4, C4, 443, 40100, seq=5,
                                      flags="A")),
    ("a SYN", lambda: l7_bench.frame(S4, C4, 443, 40100, seq=5,
                                     flags="S")),
    ("a datagram", lambda: l7_bench.datagram(S4, C4, 443, 40100,
                                             b"x" * 20)),
    ("an IPv6 data segment", lambda: l7_bench.frame(
      S6, C6, 443, 40100, seq=5, flags="PA", payload=b"x" * 40)),
  ])
  def test_only_a_tcp_rst_with_the_mark_goes_on(self, what, frame):
    """What the park puts into the device's ingress is a TCP RST and
    nothing else: anything else with f-l7's mark and no key is refused
    as it always was (`no_key`)."""
    p = _analyze(_TUNNEL.replace("{egress}", self.HOLDS))
    with l7_bench.L7Bench(_emit(p, "overlay", "tc_ingress")) as b:
      _mark(b)
      act, _, _ = b.run_skb(frame(), mark=MARK)
      assert act == XdpAction.DROP, what
      rst6 = l7_bench.frame(S6, C6, 443, 40100, seq=5, flags="R")
      assert b.run_skb(rst6, mark=MARK)[0] == XdpAction.PASS
      assert b.run_skb(rst6)[0] == XdpAction.DROP


_UPLINK_CASE = """\
name: "the uplink's masquerade, for the mark"
source_fw: |
  table cluster {
    kind = cidr4
    max = 256
    source = "/var/lib/f/tables/cluster.txt"
    writable = true
  }

  endpoints pods { source_check = off }
  endpoints uplink { source_check = off masquerade = cluster }

  @tc_ingress(pods)
  drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
  allow

  @tc_egress(uplink)
  drop if pkt.proto == tcp and pkt.dst_port == 443
  allow

hook: tc_egress
ingress_zone: uplink
endpoints:
  - ifname: vpod
    addr: "10.244.0.10"
    mac: "02:00:00:00:01:02"
    host_mac: "02:00:00:00:01:01"
    ident: 256
    zone: pods
  - ifname: eth0
    addr: "172.18.0.3"
    mac: "02:42:ac:12:00:03"
    host_mac: "02:42:ac:12:00:fe"
    ident: 1
    zone: uplink
table_data:
  cluster: ["10.244.0.0/16"]
state:
  nat:
    masq_ip: "172.18.0.3"
test_packet:
  builder: >-
    tcp(src_ip="10.244.0.10", dst_ip="1.1.1.1", src_port=40000,
    dst_port=443, ack=true)
expected:
  bpf_action: drop
"""


def _uplink_case(tmp_path):
  path = tmp_path / "uplink.pkt"
  path.write_text(_UPLINK_CASE, encoding="utf-8")
  return pkt.load(path)


# --- On veths ------------------------------------------------------------

# The netns tests' policy: what reaches the pod on tcp/40300 from 443 is
# dropped by its @tc_egress policy, so a RST the park sends it arrives
# only because it carries the mark.
NETNS_EGRESS = ("drop if pkt.proto == tcp and pkt.src_port == 443 and "
                "pkt.dst_port == 40300\nallow\n")


def _tc_bench(egress: str = NETNS_EGRESS) -> cb.TcParkBench:
  p = _pods(egress=egress)
  return cb.TcParkBench(_emit(p, "pods", "tc_ingress"),
                        _emit(p, "pods", "tc_egress"))


def _gso_case(bench) -> tuple[list, int]:
  """The client's own stack connects to the server's tcp/443 through the
  park and writes 20,000 bytes at once: the copies, and the MSS the
  client cut its segments to."""
  def listen():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((cb.SERVER4, 443))
    s.listen(4)
    return s
  srv = bench.server.enter(listen)

  def connect():
    s = socket.socket()
    s.settimeout(3)
    s.connect((cb.SERVER4, 443))
    return s
  bench.park.heartbeat(l7_bench.now_ns())
  cli = bench.client.enter(connect)
  try:
    mss = cli.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    bench.park.events()
    bench.park.heartbeat(l7_bench.now_ns())
    cli.send(b"\x16" * 20000)
    deadline = time.monotonic() + 2
    events = []
    while time.monotonic() < deadline and not events:
      bench.settle()
      events = bench.park.events()
    return events, mss
  finally:
    cli.close()
    srv.close()


def _reset_case(bench, family: int = 4):
  """Fail closed: a pending flow's data while f-l7 is gone. What
  reached the server and the client."""
  c, s = ((cb.CLIENT4, cb.SERVER4) if family == 4 else
          (cb.CLIENT6, cb.SERVER6))
  _mark(bench.park)
  bench.drain()
  bench.send(l7_bench.frame(c, s, 40300, 443, seq=1000, flags="S"))
  bench.drain()
  bench.send(l7_bench.frame(c, s, 40300, 443, seq=1001, ack=5001,
                            flags="PA", payload=HELLO))
  return bench.captured("srv"), bench.captured("cli")


@_SKIP_NO_NETNS
class TestOnVeths:
  def test_a_tso_segment_carries_its_gso_size(self):
    """The client's own stack writes 20,000 bytes at once: what crosses
    its veth is TSO segments of several MSS each (Linux cuts them to
    half the window the server offered), each one copy with the MSS as
    its GSO size, and dropped whole. A segment larger than a copy holds
    is TestHold's GRO case."""
    with _tc_bench() as b:
      events, mss = _gso_case(b)
      assert events, "no copy"
      ev = events[0]
      assert ev.gso_size == mss, (ev.gso_size, mss)
      assert ev.pkt_len > 2 * mss and len(ev.data) == ev.pkt_len
      assert ev.ifindex == b.lan and ev.egress_ifindex == b.wan

  @pytest.mark.parametrize("family", [4, 6])
  def test_both_resets_through_a_policy_that_drops_them_unmarked(
      self, family):
    c, s = ((cb.CLIENT4, cb.SERVER4) if family == 4 else
            (cb.CLIENT6, cb.SERVER6))
    with _tc_bench() as b:
      at_srv, at_cli = _reset_case(b, family)
      stats = b.park.stats()
    assert [g.payload for g in at_srv if g.payload] == []
    srv = [g for g in at_srv if g.flags & 0x04]
    cli = [g for g in at_cli if g.flags & 0x04]
    assert len(srv) == 1 and len(cli) == 1, (at_srv, at_cli)
    srv, cli = srv[0], cli[0]
    assert (srv.src, srv.dst, srv.sport, srv.dport) == (c, s, 40300, 443)
    assert (srv.seq, srv.flags) == (1001, 0x04)
    assert (srv.eth_src, srv.eth_dst) == (cb.MAC_WAN, cb.MAC_SRV)
    assert (cli.src, cli.dst, cli.sport, cli.dport) == (s, c, 443, 40300)
    assert (cli.seq, cli.flags) == (5001, 0x04)
    assert (cli.eth_src, cli.eth_dst) == (cb.MAC_LAN, cb.MAC_CLI)
    for g in (srv, cli):
      assert (g.ttl, g.window, g.options) == (64, 0, b"")
      assert g.ip_csum_ok and g.tcp_csum_ok, g
    assert (stats["unavailable_drop"], stats["tc_rst_server"],
            stats["tc_rst_client"], stats["tc_fail"]) == (1, 1, 1, 0)

  def test_a_fast_open_syn_from_a_clients_stack(self):
    with _tc_bench() as b:
      b.client_sysctl("net/ipv4/tcp_fastopen", "1")
      b.drain()
      s = b.fast_open(4, 443, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
      try:
        syns = [g for g in b.captured("srv") if g.flags & 0x02]
      finally:
        s.close()
      assert syns, "no SYN reached the server"
      assert syns[0].payload == b"" and syns[0].tcp_csum_ok, syns[0]
      assert b.park.stats()["tfo_strip"] >= 1


# --- Planted defects --------------------------------------------------------


def _no_skip(monkeypatch):
  monkeypatch.setattr(l7park, "EGRESS_SKIP", "")


def _no_gso(monkeypatch):
  monkeypatch.setattr(l7park, "TC_HELPERS", l7park.TC_HELPERS.replace(
    "(__u16)ctx->gso_size", "0"))


def _no_client_rst(monkeypatch):
  monkeypatch.setattr(l7park, "TC_HELPERS", l7park.TC_HELPERS.replace(
    "bpf_clone_redirect(ctx, ctx->ifindex, 0)", "0"))


def _no_mark_on_resets(monkeypatch):
  monkeypatch.setattr(l7park, "TC_HELPERS", l7park.TC_HELPERS.replace(
    "  fwl_l7_tc_mark(ctx);\n", ""))


def _no_strip(monkeypatch):
  assert "if (fwl_l7_tc_cut(ctx, g, g->doff))" in l7park.TC_HELPERS
  monkeypatch.setattr(l7park, "TC_HELPERS", l7park.TC_HELPERS.replace(
    "if (fwl_l7_tc_cut(ctx, g, g->doff))", "if (0)"))


def _no_egress_reply(monkeypatch):
  monkeypatch.setattr(l7park, "EGRESS_REPLY", "")


def _check_skip():
  TestTheMark().test_a_marked_packet_skips_the_policy()


def _check_gso():
  with _tc_bench() as b:
    events, mss = _gso_case(b)
    assert events and events[0].gso_size == mss


def _check_resets():
  TestOnVeths().test_both_resets_through_a_policy_that_drops_them_unmarked(4)


def _check_strip():
  with _pair_bench(_pods()) as b:
    b.heartbeat(l7_bench.now_ns())
    _, out, _ = b.run_skb(l7_bench.frame(C4, S4, 40500, 443, seq=1,
                                         flags="S", payload=HELLO))
    assert cb.decode(out).payload == b""


def _check_reply():
  with _pair_bench(_pods()) as b:
    f = TcFlow(b, C4, S4, 40501, 443)
    f.beat()
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=HELLO)
    f.verdict(l7_abi.L7_DENY)
    f.reply("A", seq=1, ack=2, action=XdpAction.DROP)


_DEFECTS = [
  (_no_skip, _check_skip, False),
  (_no_gso, _check_gso, True),
  (_no_client_rst, _check_resets, True),
  (_no_mark_on_resets, _check_resets, True),
  (_no_strip, _check_strip, False),
  (_no_egress_reply, _check_reply, False),
]


@_SKIP_NO_BPF
class TestVacuity:
  @pytest.mark.parametrize("defect,check,netns", _DEFECTS,
                           ids=lambda d: getattr(d, "__name__", ""))
  def test_the_check_passes_as_built(self, defect, check, netns):
    if netns and not bpf_runner.can_build_netns():
      pytest.skip("needs its namespaces")
    check()

  @pytest.mark.parametrize("defect,check,netns", _DEFECTS,
                           ids=lambda d: getattr(d, "__name__", ""))
  def test_a_planted_defect_fails_it(self, defect, check, netns,
                                     monkeypatch):
    if netns and not bpf_runner.can_build_netns():
      pytest.skip("needs its namespaces")
    defect(monkeypatch)
    with pytest.raises(AssertionError):
      check()
