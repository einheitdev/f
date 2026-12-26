"""The Layer 7 park in an `@xdp` program (LAYER7_PHASE1.md milestone 1).

Three parts. What the emitter writes, read as text: where the park
sits among a block's rules and rewrites, what every other object of the
bundle carries, which maps, the manifest; and that a unit without a park
emits none of it. Then the state machine of `l7_model.py` on its own.
Then the BPF, loaded and run segment by segment with BPF_PROG_TEST_RUN
(`l7_bench.py` standing in for f-l7), each step held to the model: the
verdict, the copies, the tally and the conntrack entry after it. Those
need CAP_BPF and skip without it; run them as root in a network
namespace of their own (`sudo unshare -n`): BPF_PROG_TEST_RUN touches
no interface.
"""
import dataclasses
import ipaddress
import json
import mmap
import os
import random
import struct
import threading

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, l7_abi, l7_bench
from fwl import l7_model, l7_relabel, l7park, log_abi, parser
from fwl import parse_through as pt
from fwl.interpreter import XdpAction

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

HOLD = "pkt.proto == tcp and pkt.dst_port in [80, 443]"


def _cond(text: str) -> ast.Condition:
  prog = analyzer.analyze(parser.parse(f"@xdp(x)\nallow if {text}\n"))
  return prog.programs[0].rules[0].condition


def with_park(source: str, zone: str, position: int, hold: str = HOLD,
              fail_open: bool = False, first: str | None = None):
  """`source` analysed, with a park in `zone`'s block at `position`.
  `first` names the block `emitter.emit` should emit (its first)."""
  prog = analyzer.analyze(parser.parse(source))
  park = ast.L7Park(position=position, hold=_cond(hold),
                    fail_open=fail_open)
  zps = [dataclasses.replace(zp, l7_park=park) if zp.zone_name == zone
         else zp for zp in prog.programs]
  if first is not None:
    zps.sort(key=lambda zp: zp.zone_name != first)
  return dataclasses.replace(prog, programs=zps)


GATEWAY = """\
zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
drop if pkt.src_ip in [10.9.0.0/16]
masquerade
allow if pkt.proto == tcp and pkt.dst_port == 22
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""


def _main(src: str) -> str:
  """The entry program's body: in a block with a park, the function
  `l7park.wrap` made of it."""
  wrapped = src.find(f"int fwl_prog{l7park.BODY_SUFFIX}(struct xdp_md")
  return src[wrapped if wrapped >= 0 else src.index('SEC("xdp")'):]


class TestWhereItGoes:
  def test_after_the_rewrite_and_before_the_rule_it_precedes(self):
    files = emitter.emit_bundle(with_park(GATEWAY, "lan", 2))
    body = _main(files["lan.bpf.c"])
    masq = body.index("fwl_masquerade(ctx)")
    park = body.index("fwl_l7_park(ctx")
    ssh = body.index("dst_port == 22)")
    assert masq < park < ssh

  def test_the_wire_tuple_and_the_reply_check_come_before_the_denat(self):
    body = _main(emitter.emit_bundle(with_park(GATEWAY, "lan", 2))
                 ["lan.bpf.c"])
    denat = body.index("fwl_nat_denat(ctx);")
    assert body.index("fwl_l7_wire(ctx)") < denat
    assert body.index("fwl_l7_reply(ctx)") < denat

  def test_every_other_xdp_object_checks_replies(self):
    body = _main(emitter.emit_bundle(with_park(GATEWAY, "lan", 2))
                 ["wan.bpf.c"])
    assert "int fwl_l7q = fwl_l7_reply(ctx);" in body
    assert "fwl_l7_park(ctx" not in body
    assert body.index("fwl_l7_reply(ctx)") < body.index("fwl_nat_denat")

  def test_at_the_end_of_the_block(self):
    src = emitter.emit(with_park(
      "@xdp(lan)\nallow if pkt.proto == tcp and pkt.dst_port == 22\n",
      "lan", 1))
    body = _main(src)
    assert body.index("dst_port == 22") < body.index("fwl_l7_park(ctx")

  def test_the_zone_id_and_the_fail_mode_are_compiled_in(self):
    src = emitter.emit(with_park("@xdp(lan)\nallow\n", "lan", 0,
                                 fail_open=True))
    zid = log_abi.zone_id("lan")
    assert f"fwl_l7_park(ctx, 0x{zid:08X}u, 1, 0, 0, &fwl_l7r)" in src

  def test_a_block_with_a_park_parses_ipv6(self):
    """Its hold predicate must see an IPv6 flow to hold it."""
    src = emitter.emit(with_park("@xdp(lan)\nallow\n", "lan", 0))
    assert "is_v6_frame = 1" in src
    assert "ip6->nexthdr" in src or "nexthdr" in _main(src)


class TestWhatAUnitWithoutAParkGets:
  def test_nothing(self):
    """Every object of a unit without a park is what it was: no map, no
    helper and no call of the park in it."""
    prog = analyzer.analyze(parser.parse(GATEWAY))
    for name, src in emitter.emit_bundle(prog).items():
      assert "fwl_l7" not in src, name
    assert emitter.persistent_map_names(prog) == tuple(
      n for n in emitter.persistent_map_names(prog)
      if not n.startswith("fwl_l7"))
    assert l7park.manifest(prog) is None


class TestTheMaps:
  def test_shared_maps_are_pinned_and_the_scratch_is_not(self):
    files = emitter.emit_bundle(with_park(GATEWAY, "lan", 2))
    for name in ("lan.bpf.c", "wan.bpf.c"):
      decls = {d.name: d for d in emitter._scan_map_decls(files[name])}
      for ring in l7_abi.RING_MAPS:
        assert decls[ring].pinned
      assert decls[l7_abi.CFG_MAP].pinned
      assert decls[l7_abi.STATS_MAP].pinned
      assert not decls[l7_abi.SCRATCH_MAP].pinned
      assert decls["conntrack"].pinned and decls["conntrack6"].pinned

  def test_the_rings_and_the_heartbeat_outlive_a_reload(self):
    """f-l7 holds their descriptors (LAYER7_PHASE1.md finding 8)."""
    names = emitter.persistent_map_names(with_park(GATEWAY, "lan", 2))
    for ring in l7_abi.RING_MAPS:
      assert ring in names
    assert l7_abi.CFG_MAP in names
    assert "conntrack6" in names
    assert l7_abi.STATS_MAP not in names

  def test_the_manifest_section(self):
    prog = with_park(GATEWAY, "lan", 2, fail_open=True)
    meta = l7park.manifest(prog)
    assert meta["abi"] == l7_abi.VERSION
    assert meta["rings"] == list(l7_abi.RING_MAPS)
    assert meta["zones"] == {"lan": {
      "zone_id": log_abi.zone_id("lan"),
      "fail": "bypass"}}
    json.dumps(meta)


class TestTheBundleDirectory:
  def test_the_manifest_says_which_zones_hold(self, tmp_path):
    """What `fwl compile --bundle` writes for a unit with a park: the
    `l7` section, the persistent maps fwd may carry, and objects that
    compile; and none of it for a unit without."""
    from fwl import cli
    cli._emit_bundle_dir(with_park(GATEWAY, "lan", 2), tmp_path / "with")
    m = json.loads((tmp_path / "with" / "manifest.json").read_text())
    assert m["l7"]["zones"] == {"lan": {"zone_id": log_abi.zone_id("lan"),
                                        "fail": "closed"}}
    assert set(l7_abi.RING_MAPS) <= set(m["persistent_maps"])
    if bpf_runner.shutil.which("clang"):
      assert (tmp_path / "with" / "lan.bpf.o").exists()
      assert (tmp_path / "with" / "wan.bpf.o").exists()
    cli._emit_bundle_dir(analyzer.analyze(parser.parse(GATEWAY)),
                         tmp_path / "without")
    m = json.loads((tmp_path / "without" / "manifest.json").read_text())
    assert "l7" not in m
    assert not set(l7_abi.RING_MAPS) & set(m["persistent_maps"])


class TestRefusals:
  def test_a_def_body(self):
    src = "@xdp(lan)\ndef f(pkt):\n  allow\n"
    prog = analyzer.analyze(parser.parse(src))
    zp = dataclasses.replace(prog.programs[0],
                             l7_park=ast.L7Park(0, _cond(HOLD)))
    with pytest.raises(Exception, match="not a `def` body"):
      emitter.emit(dataclasses.replace(prog, programs=[zp]))

  def test_a_split_pipeline(self):
    with pytest.raises(Exception, match="split pipeline"):
      emitter.emit(with_park("@xdp(lan)\nallow\n", "lan", 0), split=True)

  def test_a_position_past_the_rules(self):
    with pytest.raises(Exception, match="rule 2 of 1"):
      emitter.emit(with_park("@xdp(lan)\nallow\n", "lan", 2))


class TestTheModel:
  """`l7_model` on its own, at the edges the BPF tests rely on."""

  def test_sequence_arithmetic_wraps(self):
    assert l7_model._sub32(5, 0xFFFFFFFE) == 7
    assert l7_model._sub32(0xFFFFFFFE, 5) == -7

  def test_a_heartbeat_never_written_is_stale(self):
    assert l7_model.stale(10**12, 0)
    assert not l7_model.stale(10**12, 10**12 - 999_999_999)
    assert l7_model.stale(10**12, 10**12 - 1_000_000_001)

  def test_marks_as_an_anchor_makes_them(self):
    assert l7_model.marks(0x81, l7_model.ACK) == 0x01
    assert l7_model.marks(0x81, l7_model.SYN) == 0x81
    assert l7_model.marks(0x01, l7_model.FIN | l7_model.ACK) == 0x11
    assert l7_model.marks(0x01, l7_model.RST) == 0x05

  def test_a_syn_makes_a_pending_entry(self):
    out, e = l7_model.park(None, l7_model.Segment(l7_model.SYN, seq=99),
                           5, 5, False)
    assert out == l7_model.Outcome(False, stat="syn")
    assert (e.l7_state, e.l7_base, e.state) == (l7_abi.L7_PENDING, 100,
                                                0x81)

  def test_an_orphan_is_an_entry_this_segment_made_without_syn(self):
    """`orphaned`: one packet counted and not `opening`. An entry from
    before the park has counted more, or its SYN made it (`opening`
    until the opener's next segment, which counts a second), or it was
    written whole (no packets counted, as a test seeds one)."""
    v = l7_abi.CtValue
    assert l7_model.orphaned(v(packets=1, state=0x01))
    assert l7_model.orphaned(v(packets=1, state=0x11))
    assert not l7_model.orphaned(v(packets=1, state=0x81))
    assert not l7_model.orphaned(v(packets=2, state=0x01))
    assert not l7_model.orphaned(v(packets=0, state=0x01))
    # The rewrite before the park said so (`fwl_l7_anchor_said`): an
    # orphan whatever the entry reads by the time the park reads it.
    for packets, state in ((1, 0x01), (2, 0x01), (1, 0x81), (7, 0x81)):
      assert l7_model.orphaned(v(packets=packets, state=state), True)
    out, e = l7_model.park(v(packets=2, state=0x81),
                           l7_model.Segment(l7_model.ACK, seq=7, paylen=5),
                           5, 5, False, anchored=True)
    assert out == l7_model.Outcome(True, stat="orphan")
    assert e.l7_state == l7_abi.L7_DENY

  def test_the_interpreter_tells_the_park_what_the_nat_found(self):
    """The interpreter's conntrack says what the XDP NAT tells the park
    (`ConntrackTable.anchored`): the anchor a segment without SYN made,
    or found as one other such segment left it; not one a SYN made, nor
    one that has counted more, nor a tc masquerade's."""
    from fwl import interpreter
    ct = interpreter.ConntrackTable()
    pkt = {"proto": "tcp", "src_ip": 1, "dst_ip": 2, "src_port": 3,
           "dst_port": 4}
    key = ("tcp", 1, 2, 3, 4)
    ct.anchor(dict(pkt, ack=True), tells=True)
    assert ct.anchored == key
    ct.anchor(dict(pkt, ack=True), tells=True)
    assert ct.anchored == key
    ct.anchor(dict(pkt, ack=True), tells=True)
    assert ct.anchored is None
    other = dict(pkt, src_port=5)
    ct.anchor(dict(other, syn=True), tells=True)
    assert ct.anchored is None
    ct.anchor(dict(other, ack=True), tells=True)
    assert ct.anchored is None
    ct.anchor(dict(pkt, src_port=6, ack=True))
    assert ct.anchored is None

  def test_an_orphan_is_dropped_and_refused(self):
    seg = l7_model.Segment(l7_model.ACK, seq=7, paylen=5)
    out, e = l7_model.park(l7_abi.CtValue(packets=1, state=0x01), seg,
                           5, 5, False)
    assert out == l7_model.Outcome(True, stat="orphan")
    assert (e.l7_state, e.l7_rule) == (l7_abi.L7_DENY, l7_abi.RULE_NONE)
    # Counted once more, it is the denied flow it was made.
    out, _ = l7_model.park(dataclasses.replace(e, packets=2), seg, 5, 5,
                           False)
    assert out == l7_model.Outcome(True, stat="deny_drop")
    # Not an orphan: untracked, as before.
    out, _ = l7_model.park(l7_abi.CtValue(packets=2, state=0x01), seg, 5,
                           5, False)
    assert out == l7_model.Outcome(False, stat="untracked")

  def test_the_base_wraps(self):
    _, e = l7_model.park(None, l7_model.Segment(l7_model.SYN,
                                                seq=0xFFFFFFFF), 5, 5,
                         False)
    assert e.l7_base == 0


# --- The BPF, against the model ------------------------------------------

C4, S4 = "10.0.0.2", "198.51.100.7"
C6, S6 = "2001:db8:1::2", "2001:db8:2::7"


def _seg(flags: str, seq: int = 0, ack: int = 0, payload: bytes = b"",
         parsed: str = l7_model.TCP) -> l7_model.Segment:
  bits = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}
  fl = 0
  for ch in flags:
    fl |= bits[ch]
  return l7_model.Segment(flags=fl, seq=seq, ack_seq=ack,
                          paylen=len(payload), parsed=parsed)


class Flow:
  """One TCP flow through a bench, each segment held to the model.

  `key` is the flow's conntrack key as the park writes it (client to
  server, after the block's rewrites); `cli` and `srv` are the two ends
  as the frames carry them on the client's side and the server's.
  """

  def __init__(self, bench, client, server, cport, sport, *, key=None,
               reply_from=None, fail_open=False, fwd_obj=0, reply_obj=0,
               frame_kw=None):
    self.b = bench
    # What else every frame of the flow carries (`l7_bench.frame`'s
    # tags and extension headers), both ways.
    self.frame_kw = frame_kw or {}
    self.client, self.server = client, server
    self.cport, self.sport = cport, sport
    self.key = key or (client, server, cport, sport)
    # Where a reply comes from and goes to, as it arrives at the box.
    self.reply_from = reply_from or (server, client, sport, cport)
    self.fail_open = fail_open
    self.fwd_obj, self.reply_obj = fwd_obj, reply_obj
    self.heartbeat = 0

  def beat(self, ns: int | None = None) -> None:
    """f-l7 says it is there (now, or `ns`)."""
    self.heartbeat = l7_bench_now() if ns is None else ns
    self.b.heartbeat(self.heartbeat)

  def _step(self, frame, seg, side, obj, **want):
    before = self.b.ct(*self.key)
    stats0 = self.b.stats()
    action, out = self.b.run(frame, obj)
    after = self.b.ct(*self.key)
    events = self.b.events()
    delta = {k: v - stats0[k] for k, v in self.b.stats().items()
             if v != stats0[k]}
    now = l7_bench_now()
    if side == "fwd":
      outcome, model = l7_model.park(before, seg, now, self.heartbeat,
                                     self.fail_open)
    else:
      outcome, model = l7_model.reply(before, seg, now)
    # Milestone 7: a segment passed up to the tc companion leaves with
    # its tag (and moves a second slot); a client's RST goes back.
    more = {}
    if outcome.up is not None:
      assert action == XdpAction.PASS, (side, seg, outcome)
      assert self.b.meta is not None and self.b.meta.kind == outcome.up, (
        self.b.meta, outcome)
      more = {UP_STAT[outcome.up]: 1}
    elif outcome.tx:
      assert action == XdpAction.TX, (side, seg, outcome)
      more = {"reset_tx": 1}
    else:
      assert (action == XdpAction.DROP) == outcome.drop, (side, seg,
                                                          outcome)
      assert self.b.meta is None, self.b.meta
    assert [e.kind for e in events] == (
      [outcome.copy] if outcome.copy is not None else []), events
    assert delta == (({outcome.stat: 1} if outcome.stat else {}) | more), (
      delta)
    # The NAT anchor counts packets and stamps the time beside the park.
    strip = dict(last_seen_ns=0, packets=0)
    norm = (lambda v: dataclasses.replace(v, **strip) if v else v)
    assert norm(after) == norm(model), (after, model)
    for field, value in want.items():
      got = {"action": action, "stat": outcome.stat}[field]
      assert got == value, (field, got)
    return action, out, events, after

  def send(self, flags, seq=0, ack=0, payload=b"", **kw):
    """A segment from the client."""
    frame = l7_bench.frame(self.client, self.server, self.cport, self.sport,
                           seq=seq, ack=ack, flags=flags, payload=payload,
                           **self.frame_kw)
    plain = not (self.frame_kw.get("ip_options") or self.frame_kw.get("ext"))
    seg = dataclasses.replace(_seg(flags, seq, ack, payload), plain=plain)
    return self._step(frame, seg, "fwd", self.fwd_obj, **kw)

  def reply(self, flags, seq=0, ack=0, payload=b"", **kw):
    """A segment from the server, as it arrives at the box."""
    s, d, sp, dp = self.reply_from
    frame = l7_bench.frame(s, d, sp, dp, seq=seq, ack=ack, flags=flags,
                           payload=payload, **self.frame_kw)
    return self._step(frame, _seg(flags, seq, ack, payload), "reply",
                      self.reply_obj, **kw)

  def verdict(self, state, guard=0, rule=0):
    assert self.b.verdict(*self.key, state, guard=guard, rule=rule)


def l7_bench_now():
  return l7_bench.now_ns()


# The second slot a segment passed up moves, by its tag.
UP_STAT = {l7_abi.META_STRIP: "tfo_strip", l7_abi.META_RESET: "reset_up"}

ROUTED = "@xdp(lan)\nallow\n"


@pytest.fixture
def routed():
  with l7_bench.L7Bench(emitter.emit(with_park(ROUTED, "lan", 0))) as b:
    yield b


@pytest.fixture
def routed_open():
  with l7_bench.L7Bench(emitter.emit(
      with_park(ROUTED, "lan", 0, fail_open=True))) as b:
    yield b


HELLO = b"\x16\x03\x01" + bytes(range(200))


@_SKIP_NO_BPF
class TestHold:
  @pytest.mark.parametrize("client,server", [(C4, S4), (C6, S6)])
  def test_a_syn_pends_and_data_is_copied_and_held(self, routed, client,
                                                   server):
    f = Flow(routed, client, server, 40000, 443)
    f.beat()
    f.send("S", seq=999, action=XdpAction.PASS, stat="syn")
    f.reply("SA", seq=5000, ack=1000, action=XdpAction.PASS)
    f.send("A", seq=1000, ack=5001, stat="pending_pass")
    _, _, events, entry = f.send("PA", seq=1000, ack=5001, payload=HELLO,
                                 action=XdpAction.DROP, stat="copy")
    assert entry.l7_state == l7_abi.L7_PENDING and entry.l7_copies == 1
    ev = events[0]
    assert ev.family == (4 if client == C4 else 6)
    assert ev.key == l7_abi.Tuple(ev.family, client, server, 40000, 443)
    assert ev.wire == ev.key
    assert ev.base_seq == 1000
    l3 = l7_bench.frame(client, server, 40000, 443, seq=1000, ack=5001,
                        flags="PA", payload=HELLO)[14:]
    assert ev.data == l3[:ev.pkt_len]
    assert ev.l4_off == (20 if ev.family == 4 else 40)
    assert ev.data.endswith(HELLO)
    assert ev.zone_id == log_abi.zone_id("lan")

  def test_padding_is_not_data(self, routed):
    """A short segment is padded to 60 bytes on a wire; the copy holds
    the packet and the park reads its length from the IP header."""
    f = Flow(routed, C4, S4, 40000, 80)
    f.beat()
    f.send("S", seq=1)
    _, _, events, _ = f.send("PA", seq=2, payload=b"GET", stat="copy")
    assert events[0].pkt_len == 43 and events[0].data.endswith(b"GET")

  def test_fin_and_rst_pass_while_pending(self, routed):
    f = Flow(routed, C4, S4, 40001, 443)
    f.beat()
    f.send("S", seq=1)
    f.send("FA", seq=2, action=XdpAction.PASS, stat="pending_pass")
    f.send("RA", seq=2, action=XdpAction.PASS, stat="pending_pass")

  def test_the_copy_cap(self, routed):
    f = Flow(routed, C4, S4, 40002, 443)
    f.beat()
    f.send("S", seq=1)
    for i in range(l7_abi.COPIES_PENDING):
      f.send("PA", seq=2, payload=HELLO, stat="copy")
    f.send("PA", seq=2, payload=HELLO, action=XdpAction.DROP,
           stat="copy_cap")

  def test_allow_passes_and_deny_drops_both_ways(self, routed):
    a = Flow(routed, C4, S4, 40003, 443)
    d = Flow(routed, C4, S4, 40004, 443)
    a.beat()
    d.heartbeat = a.heartbeat
    for f in (a, d):
      f.send("S", seq=1)
      f.send("PA", seq=2, payload=HELLO)
    a.verdict(l7_abi.L7_ALLOW)
    d.verdict(l7_abi.L7_DENY, rule=1)
    a.send("PA", seq=2 + len(HELLO), payload=b"x", action=XdpAction.PASS,
           stat="decided")
    a.reply("PA", seq=1, ack=3, payload=b"y", action=XdpAction.PASS)
    d.send("PA", seq=2, payload=HELLO, action=XdpAction.DROP,
           stat="deny_drop")
    d.reply("A", seq=1, ack=2, action=XdpAction.DROP,
            stat="reply_deny_drop")

  def test_a_flow_with_no_entry(self, routed):
    """Data with no entry is an orphan (evicted, or from before the
    park): dropped. A pure ACK passes."""
    f = Flow(routed, C4, S4, 40005, 443)
    f.beat()
    f.send("PA", seq=2, payload=b"x", action=XdpAction.DROP, stat="orphan")
    f.send("A", seq=2, action=XdpAction.PASS)

  def test_an_entry_from_before_the_park_passes(self, routed):
    """A flow conntrack tracked before the park was loaded was never
    held: it is not cut at a reload."""
    routed.ct_put(C4, S4, 40006, 443, l7_abi.CtValue(state=0x01))
    f = Flow(routed, C4, S4, 40006, 443)
    f.beat()
    f.send("PA", seq=2, payload=b"x", action=XdpAction.PASS,
           stat="untracked")

  @pytest.mark.parametrize("client,server", [(C4, S4), (C6, S6)])
  def test_a_fast_open_syn_goes_up_to_be_stripped(self, routed, client,
                                                  server):
    """A SYN with data pends as any SYN, and the rules' forward of it
    (here `allow`, to the stack) goes up to the tc companion with the
    tag to strip it, its IP length field poisoned until the companion
    puts it back (LAYER7_REDESIGN.md § 2.11)."""
    f = Flow(routed, client, server, 40007, 443)
    f.beat()
    _, out, _, e = f.send("S", seq=1, payload=HELLO,
                          action=XdpAction.PASS, stat="syn")
    assert (e.l7_state, e.l7_base) == (l7_abi.L7_PENDING, 2)
    m = routed.meta
    sent = l7_bench.frame(client, server, 40007, 443, seq=1, flags="S",
                          payload=HELLO)
    v4 = client == C4
    want = (4, 20, 0) if v4 else (6, 40, 0)
    assert (m.family, m.l4_off, m.ifindex) == want
    lo = 16 if v4 else 18
    assert m.l3_len == int.from_bytes(sent[lo:lo + 2], "big")
    assert out[lo:lo + 2] == b"\xff\xff"
    assert out[:lo] + out[lo + 2:] == sent[:lo] + sent[lo + 2:]
    # The client's plain SYN, a second later, is the same SYN to it.
    f.send("S", seq=1, action=XdpAction.PASS, stat="syn")
    assert routed.meta is None


@_SKIP_NO_BPF
class TestSynOnAnEntry:
  def test_an_allowed_flows_own_syn_again_is_not_repended(self, routed):
    """A retransmission of the allowed connection's SYN (its ISN, no
    FIN or RST seen) is that connection's: it passes, still allowed."""
    f = Flow(routed, C4, S4, 40010, 443)
    f.beat()
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=HELLO, stat="copy")
    f.verdict(l7_abi.L7_ALLOW)
    f.send("S", seq=1, stat="syn_live", action=XdpAction.PASS)
    assert routed.ct(*f.key).l7_state == l7_abi.L7_ALLOW

  def test_its_isn_on_an_entry_that_reads_opening_is_held(self, routed):
    """`opening` on an allowed entry is a reset of its marks
    (`v->state = 0x81`), never the allowed connection: its hello ended
    it. A SYN with the allowed connection's ISN there is a new
    connection, held. Written late through a recycled element, that
    reset would otherwise clear a closed connection's close marks."""
    f = Flow(routed, C4, S4, 40019, 443)
    f.beat()
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=HELLO, stat="copy")
    f.verdict(l7_abi.L7_ALLOW)
    f.send("FA", seq=2 + len(HELLO))
    e = routed.ct(*f.key)
    routed.ct_put(*f.key, dataclasses.replace(e, state=0x81))
    _, _, _, e = f.send("S", seq=1, stat="syn_reheld",
                        action=XdpAction.PASS)
    assert e.l7_state == l7_abi.L7_PENDING

  def test_the_park_never_replaces_or_deletes_an_entry(self):
    """The park writes entries in place and makes new ones; it never
    puts one whole over another (BPF_EXIST) nor deletes one: either
    hands the element it took out to the next update that needs one,
    for any key, and another CPU's stores through a pointer to it would
    land in that key's entry (`fwl_l7_ct_claim`)."""
    for text in (l7park.HELPERS, l7park.TC_HELPERS):
      for map_name in ("conntrack", "conntrack6"):
        assert f"bpf_map_delete_elem(&{map_name}" not in text
      assert "BPF_EXIST)" not in text

  def test_another_isn_on_a_live_allowed_flow_is_held(self, routed):
    """A SYN with a new ISN on an allowed entry no FIN closed (a close
    mark lost) is a new connection: held from its SYN, its hello copied
    to f-l7 and dropped, never forwarded by the old verdict."""
    f = Flow(routed, C4, S4, 40016, 443)
    f.beat()
    f.send("S", seq=1)
    f.verdict(l7_abi.L7_ALLOW)
    _, _, _, e = f.send("S", seq=77777, stat="syn_reheld",
                        action=XdpAction.PASS)
    assert (e.l7_state, e.l7_base, e.state) == (l7_abi.L7_PENDING, 77778,
                                                0x81)
    _, _, events, _ = f.send("PA", seq=77778, payload=HELLO,
                             action=XdpAction.DROP, stat="copy")
    assert [ev.kind for ev in events] == [l7_abi.KIND_PENDING]

  @pytest.mark.parametrize("flags", ["FA", "RA"])
  def test_its_isn_after_a_fin_or_rst_is_held_too(self, routed, flags):
    """The ISN again after the client's FIN or RST is no retransmission
    of the SYN: a new connection, held."""
    f = Flow(routed, C4, S4, 40017 if flags == "FA" else 40018, 443)
    f.beat()
    f.send("S", seq=1)
    f.verdict(l7_abi.L7_ALLOW)
    f.send(flags, seq=500)
    _, _, _, e = f.send("S", seq=1, stat="syn_reheld" if flags == "FA"
                        else "syn", action=XdpAction.PASS)
    assert e.l7_state == l7_abi.L7_PENDING

  def test_a_closed_allowed_flow_is(self, routed):
    f = Flow(routed, C4, S4, 40011, 443)
    f.beat()
    f.send("S", seq=1)
    f.verdict(l7_abi.L7_ALLOW)
    f.send("FA", seq=2)
    f.reply("FA", seq=9, ack=3)
    _, _, _, e = f.send("S", seq=50000, stat="syn")
    assert (e.l7_state, e.l7_base, e.state) == (l7_abi.L7_PENDING, 50001,
                                                0x81)

  def test_a_denied_flow_is(self, routed):
    f = Flow(routed, C4, S4, 40012, 443)
    f.beat()
    f.send("S", seq=1)
    f.verdict(l7_abi.L7_DENY)
    f.send("S", seq=9, stat="syn")

  def test_a_retransmitted_syn_keeps_it_pending(self, routed):
    f = Flow(routed, C4, S4, 40013, 443)
    f.beat()
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=b"x")
    _, _, _, e = f.send("S", seq=1, stat="syn")
    assert e.l7_copies == 0 and e.l7_base == 2

  def test_a_new_connection_forgets_a_released_head(self, routed):
    """f-l7 writes what it released into the entry, for an f-l7 that
    starts after it; the datapath copies on as before, and the next
    connection on the tuple starts with nothing released."""
    f = Flow(routed, C4, S4, 40014, 443)
    f.beat()
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=b"x" * 40)
    e = routed.ct(*f.key)
    routed.ct_put(*f.key, dataclasses.replace(e, l7_released=40))
    _, _, events, e = f.send("PA", seq=42, payload=b"y" * 10, stat="copy")
    assert len(events) == 1 and e.l7_released == 40
    f.send("FA", seq=52)
    f.reply("FA", seq=9, ack=53)
    _, _, _, e = f.send("S", seq=70000, stat="syn")
    assert (e.l7_state, e.l7_base, e.l7_released) == (l7_abi.L7_PENDING,
                                                      70001, 0)


# The hello of a connection naming a refused site, as the second
# connection on a tuple sends it.
REFUSED = b"\x16\x03\x01" + b"refused-name" * 16


@_SKIP_NO_BPF
class TestAVerdictAndANewConnection:
  """f-l7 decides a held connection while its client, having given it
  up, opens another from the same port: the new connection's SYN makes
  the entry PENDING again with its own base. A verdict read before that
  SYN and written after it would be the new connection's, which was
  never read. f-l7 takes the entry out of the map, decides on what it
  took, and puts an entry back only where there is none
  (`l7_bench.write_verdict`, as `WriteVerdict` in src/l7_abi.cc); the
  park writes a SYN's new state whole under the same lock
  (`fwl_l7_ct_put`). Each test is one order of the two."""

  ISN2 = 1000 + len(HELLO) + 5000

  def _held(self, b, port):
    """A connection held from ISN 999, its hello copied to f-l7, and
    then given up by its client (a RST)."""
    f = Flow(b, C4, S4, port, 443)
    f.beat()
    f.send("S", seq=999, stat="syn")
    f.reply("SA", seq=5000, ack=1000)
    f.send("A", seq=1000, ack=5001, stat="pending_pass")
    f.send("PA", seq=1000, ack=5001, payload=HELLO, action=XdpAction.DROP,
           stat="copy")
    f.send("RA", seq=1000 + len(HELLO), ack=5001, stat="pending_pass")
    return f

  def _second_is_held(self, f):
    """The new connection's handshake and its hello, naming a refused
    site: held from its own base and copied to f-l7, never passed."""
    f.reply("SA", seq=7000, ack=self.ISN2 + 1)
    f.send("A", seq=self.ISN2 + 1, ack=7001, stat="pending_pass")
    _, _, events, e = f.send("PA", seq=self.ISN2 + 1, ack=7001,
                             payload=REFUSED, action=XdpAction.DROP,
                             stat="copy")
    assert (e.l7_state, e.l7_base) == (l7_abi.L7_PENDING, self.ISN2 + 1)
    assert [ev.base_seq for ev in events] == [self.ISN2 + 1]

  def _allow(self, b, f, **kw):
    return b.write_verdict(*f.key, base=1000, state=l7_abi.L7_ALLOW,
                           guard=len(HELLO), **kw)

  def test_read_then_written_back_the_verdict_was_the_new_ones(self,
                                                               routed):
    """The hazard, with the write of 0.18.2 (read, check, write back
    with BPF_EXIST): the new connection's SYN between the read and the
    write. The entry reads allowed from the held connection's base, the
    new connection's SYN-ACK ends the guard, and its hello naming a
    refused site goes on unread, as `decided`."""
    f = self._held(routed, 40100)
    read = routed.ct(*f.key)
    f.send("S", seq=self.ISN2, stat="syn")
    routed.ct_put(*f.key, dataclasses.replace(
      read, l7_state=l7_abi.L7_ALLOW, l7_guard=len(HELLO), l7_copies=0,
      l7_rule=0))
    f.reply("SA", seq=7000, ack=self.ISN2 + 1, stat="guard_clear")
    f.send("A", seq=self.ISN2 + 1, ack=7001, stat="decided")
    _, _, events, _ = f.send("PA", seq=self.ISN2 + 1, ack=7001,
                             payload=REFUSED, action=XdpAction.PASS,
                             stat="decided")
    assert not events

  def test_the_syn_before_the_entry_is_taken(self, routed):
    """Taken after the SYN, the entry is the new connection's: not
    decided, put back as it was."""
    f = self._held(routed, 40101)
    got = self._allow(routed, f, before=lambda: f.send(
      "S", seq=self.ISN2, stat="syn"))
    assert got == "gone"
    self._second_is_held(f)

  def test_the_syn_while_the_entry_is_out(self, routed):
    """No entry at the SYN: the park makes one, and f-l7 cannot put its
    own back over it."""
    f = self._held(routed, 40102)
    got = self._allow(routed, f, between=lambda: f.send(
      "S", seq=self.ISN2, stat="syn"))
    assert got == "gone"
    self._second_is_held(f)

  def test_the_syn_after_the_verdict_is_written(self, routed):
    f = self._held(routed, 40103)
    assert self._allow(routed, f) == "written"
    assert routed.ct(*f.key).l7_state == l7_abi.L7_ALLOW
    # The held connection's RST was marked before the verdict.
    f.send("S", seq=self.ISN2, stat="syn")
    self._second_is_held(f)

  def test_an_entry_taken_with_no_l7_state_goes_back_refused(self,
                                                             routed):
    """The entry went, and a rewrite's anchor with no L7 state took its
    place, before f-l7 took it (the park had yet to meet it and refuse
    it, `fwl_l7_orphaned`): put back refused, never as it was, so that
    the park's refusal, written meanwhile into the entry f-l7 had out,
    is not undone."""
    f = self._held(routed, 40104)
    got = self._allow(routed, f, before=lambda: routed.ct_put(
      *f.key, l7_abi.CtValue(packets=1, state=0x01, l7_rule=0)))
    assert got == "gone"
    e = routed.ct(*f.key)
    assert (e.l7_state, e.l7_rule) == (l7_abi.L7_DENY, l7_abi.RULE_NONE)
    f.send("PA", seq=1000, ack=5001, payload=HELLO, action=XdpAction.DROP,
           stat="deny_drop")

  def test_a_held_flows_segment_while_the_entry_is_out(self):
    """Behind a masquerade the held flow's own segment, met while f-l7
    has the entry out, makes an anchor the park refuses as an orphan
    (dropped, never passed). f-l7 takes that out again and puts the
    verdict in its place: the flow keeps its connection, and the
    dropped segment comes again. (The churn bench on 6.6 lost one
    allowed connection in 1.9 million so before.)"""
    import socket
    with l7_bench.L7Bench(emitter.emit(with_park(MASQ, "lan", 1))) as b:
      b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                socket.inet_aton(WAN4))
      key = (WAN4, S4, 40106, 443)
      f = Flow(b, C4, S4, 40106, 443, key=key,
               reply_from=(S4, WAN4, 443, 40106))
      f.beat()
      f.send("S", seq=999, stat="syn")
      f.send("PA", seq=1000, payload=HELLO, stat="copy")

      def segment():
        got, _ = b.run(l7_bench.frame(C4, S4, 40106, 443, seq=1000,
                                      ack=5001, flags="PA",
                                      payload=HELLO))
        assert got == XdpAction.DROP
        assert l7_bench.gap_orphan(b.ct(*key))

      got = b.write_verdict(*key, base=1000, state=l7_abi.L7_ALLOW,
                            guard=len(HELLO), between=segment)
      assert got == "written"
      e = b.ct(*key)
      assert (e.l7_state, e.l7_base) == (l7_abi.L7_ALLOW, 1000)
      # Its retransmission: the guard's, copied to f-l7.
      f.send("PA", seq=1000, payload=HELLO, action=XdpAction.DROP,
             stat="guard_copy")

  def test_a_verdict_for_an_entry_another_base_holds_is_not_taken(
      self, routed):
    """The first read already says the entry is another connection's:
    left alone, never taken out."""
    f = self._held(routed, 40105)
    f.send("S", seq=self.ISN2, stat="syn")
    before = routed.ct(*f.key)
    assert self._allow(routed, f) == "gone"
    assert routed.ct(*f.key) == before


@_SKIP_NO_BPF
class TestARelabelAndANewConnection:
  """After a handoff f-l7 gives every allowed flow whose rule a reload
  moved the label of the entry that forwards its way now, or fails it
  closed (`SweepDecided`, src/l7/decided.cc). Through 64bec477 it read
  the entry, read it again and wrote it back whole: a new connection's
  SYN on the tuple between the second read and the write made the entry
  PENDING from its own base and passed (its stores and the park's ask
  of the entry, `fwl_l7_ct_claim`, all before the write), and the write
  put the old connection's ALLOW back over it. Now the relabel program
  (`l7_relabel.py`) changes the label in place, only while the entry is
  allowed by the label f-l7 read."""

  ISN2 = 90000

  def _allowed(self, b, port):
    f = Flow(b, C4, S4, port, 443)
    f.beat()
    f.send("S", seq=999, stat="syn")
    f.send("A", seq=1000, ack=5001, stat="pending_pass")
    f.send("PA", seq=1000, ack=5001, payload=HELLO, stat="copy")
    assert b.write_verdict(*f.key, base=1000, state=l7_abi.L7_ALLOW,
                           rule=0, tag=5) == "written"
    return f

  def _new_connection(self, f):
    f.send("S", seq=self.ISN2 - 1, stat="syn_reheld")
    e = f.b.ct(*f.key)
    assert (e.l7_state, e.l7_base) == (l7_abi.L7_PENDING, self.ISN2)

  def test_written_whole_the_new_connection_kept_the_old_verdict(self,
                                                                 routed):
    f = self._allowed(routed, 40100)
    assert routed.ct(*f.key).l7_rule == 0
    now = routed.ct(*f.key)
    self._new_connection(f)
    routed.ct_put(*f.key, dataclasses.replace(now, l7_rule=1,
                                              l7_released=9))
    e = routed.ct(*f.key)
    assert (e.l7_state, e.l7_base) == (l7_abi.L7_ALLOW, 1000)
    _, _, events, _ = f.send("PA", seq=self.ISN2, ack=7001,
                             payload=REFUSED, action=XdpAction.PASS,
                             stat="decided")
    assert not events

  def test_relabelled_in_place_the_new_connection_is_held(self, routed):
    f = self._allowed(routed, 40101)
    assert routed.ct(*f.key).l7_rule == 0
    self._new_connection(f)
    assert routed.relabel(*f.key, rule=0, tag=5, to_rule=1,
                          to_tag=9) == l7_relabel.CHANGED
    assert routed.relabel(*f.key, rule=0, tag=5,
                          deny=True) == l7_relabel.CHANGED
    e = routed.ct(*f.key)
    assert (e.l7_state, e.l7_base, e.l7_rule) == (
      l7_abi.L7_PENDING, self.ISN2, l7_abi.RULE_NONE)
    _, _, events, _ = f.send("PA", seq=self.ISN2, ack=7001,
                             payload=REFUSED, action=XdpAction.DROP,
                             stat="copy")
    assert [ev.base_seq for ev in events] == [self.ISN2]

  def test_a_syn_after_the_relabel_is_held(self, routed):
    f = self._allowed(routed, 40102)
    assert routed.relabel(*f.key, rule=0, tag=5, to_rule=1,
                          to_tag=9) == l7_relabel.WRITTEN
    self._new_connection(f)

  def test_only_the_label_changes(self, routed):
    """Moved: `l7_rule` and the tag beside it, nothing else of the
    entry. Failed closed: DENY, the guard and the tag 0, the rule kept.
    An entry allowed by another label, or another state, is left as it
    is; none is GONE; a short request BAD. IPv6 by its own program."""
    v = l7_abi.CtValue(last_seen_ns=123, packets=77, l7_base=4242,
                       state=0x11, l7_state=l7_abi.L7_ALLOW, l7_guard=300,
                       l7_copies=4, l7_rule=2, l7_released=0x1234)
    k = (C4, S4, 40103, 443)
    routed.ct_put(*k, v)
    assert routed.relabel(*k, rule=2, tag=0x1234, to_rule=7,
                          to_tag=0xBEEF) == l7_relabel.WRITTEN
    assert routed.ct(*k) == dataclasses.replace(v, l7_rule=7,
                                                l7_released=0xBEEF)
    for rule, tag in ((7, 0x1234), (2, 0xBEEF), (6, 0xBEEF)):
      assert routed.relabel(*k, rule=rule, tag=tag,
                            deny=True) == l7_relabel.CHANGED
    assert routed.relabel(*k, rule=7, tag=0xBEEF,
                          deny=True) == l7_relabel.WRITTEN
    assert routed.ct(*k) == dataclasses.replace(
      v, l7_state=l7_abi.L7_DENY, l7_guard=0, l7_rule=7, l7_released=0)
    assert routed.relabel(*k, rule=7, tag=0,
                          deny=True) == l7_relabel.CHANGED
    for state in (l7_abi.L7_PENDING, l7_abi.L7_NONE, l7_abi.L7_TERMINATE):
      routed.ct_put(*k, dataclasses.replace(v, l7_state=state))
      assert routed.relabel(*k, rule=2, tag=0x1234, to_rule=7,
                            to_tag=1) == l7_relabel.CHANGED
    assert routed.relabel(C4, S4, 40104, 443, rule=2,
                          tag=0x1234) == l7_relabel.GONE
    k6 = (C6, S6, 40105, 443)
    routed.ct_put(*k6, v)
    assert routed.relabel(*k6, rule=2, tag=0x1234, to_rule=3,
                          to_tag=4) == l7_relabel.WRITTEN
    assert routed.ct(*k6) == dataclasses.replace(v, l7_rule=3,
                                                 l7_released=4)
    assert l7_bench._test_run_xdp(routed._relabel["4"],
                                  bytes(20))[0] == l7_relabel.BAD


def _two_cpus() -> tuple[int, int] | None:
  """Two CPUs this process may run on, or None."""
  cpus = sorted(os.sched_getaffinity(0))
  return (cpus[0], cpus[-1]) if len(cpus) >= 2 else None


@_SKIP_NO_BPF
@pytest.mark.skipif(_two_cpus() is None, reason="needs two CPUs")
class TestMarksAcrossCpus:
  """The close marks of one flow are written from both ends at once:
  the client's segments on the CPU that sends them, the server's on
  the one that receives them. A mark one CPU sets must not be undone
  by another CPU's write of the byte it read before."""

  def test_a_servers_fin_is_not_lost_to_the_clients_segments(self, routed):
    a, b = _two_cpus()
    f = Flow(routed, C4, S4, 40015, 443)
    allowed = l7_abi.CtValue(state=0x01, l7_state=l7_abi.L7_ALLOW,
                             l7_base=2, l7_rule=0)
    ack = l7_bench.frame(C4, S4, 40015, 443, seq=200, ack=9, flags="A")
    fin = l7_bench.frame(S4, C4, 443, 40015, seq=9, ack=200, flags="FA")
    stop = threading.Event()

    def client():
      os.sched_setaffinity(0, {a})
      while not stop.is_set():
        routed.run_many(ack, 20000)

    t = threading.Thread(target=client)
    os.sched_setaffinity(0, {b})
    t.start()
    lost = 0
    try:
      for _ in range(3000):
        routed.ct_put(*f.key, allowed)
        routed.run(fin, 0)
        if not routed.ct(*f.key).state & 0x20:
          lost += 1
    finally:
      stop.set()
      t.join()
      os.sched_setaffinity(0, set(range(os.cpu_count() or 1)))
    assert lost == 0, f"{lost} of 3000 server FINs lost"


@_SKIP_NO_BPF
@pytest.mark.skipif(_two_cpus() is None, reason="needs two CPUs")
class TestVerdictsAcrossCpus:
  """f-l7's verdict write in one process on one CPU, new connections'
  SYNs on the tuple on another, each as fast as it goes: a SYN that the
  park lets on is never left with an older connection's verdict in its
  entry. A process each (forked, sharing the maps): threads would take
  turns under the interpreter's lock."""

  def test_a_new_connection_never_keeps_an_older_verdict(self, routed):
    a, b = _two_cpus()
    key = (C4, S4, 40160, 443)
    routed.heartbeat(l7_bench_now())
    # Shared with the child: [0] set to stop it, [1] what it wrote.
    shared = mmap.mmap(-1, 16)
    child = os.fork()
    if child == 0:
      # f-l7: decide whatever connection the entry holds, again and
      # again, until told to stop.
      os.sched_setaffinity(0, {b})
      written = 0
      try:
        while not shared[0]:
          e = routed.ct(*key)
          if e is not None and routed.write_verdict(
              *key, base=e.l7_base, state=l7_abi.L7_ALLOW,
              guard=len(HELLO)) == "written":
            written += 1
      finally:
        shared[8:16] = struct.pack("<Q", written)
        os._exit(0)
    os.sched_setaffinity(0, {a})
    kept = raced = 0
    rounds = 300000
    try:
      for i in range(rounds):
        isn = (1000 + 7919 * i) & 0xFFFFFFFF
        syn = l7_bench.frame(C4, S4, 40160, 443, seq=isn, flags="S")
        got, _ = routed.run(syn)
        if got != XdpAction.PASS:
          raced += 1
          continue
        e = routed.ct(*key)
        if (e is not None and e.l7_state == l7_abi.L7_ALLOW and
            e.l7_base != (isn + 1) & 0xFFFFFFFF):
          kept += 1
    finally:
      shared[0] = 1
      os.waitpid(child, 0)
      written = struct.unpack("<Q", shared[8:16])[0]
      os.sched_setaffinity(0, set(range(os.cpu_count() or 1)))
    print(f"{rounds} SYNs, {raced} raced, {kept} kept an older verdict, "
          f"{written} verdicts written")
    assert routed.stats()["syn_raced"] == raced
    assert kept == 0, (
      f"{kept} of {rounds} new connections kept an older verdict")


# A pause in a program, for an interleaving made on purpose: armed (0),
# the program says it is there (1) and waits until it is let go (2).
_PAUSE_C = r"""
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} fwl_t_flag SEC(".maps");

static long fwl_t_wait(__u64 i, void *c) {
  __u32 z = 0;
  __u64 *f = bpf_map_lookup_elem(&fwl_t_flag, &z);
  return !f || *(volatile __u64 *)f == 2;
}

static __always_inline void fwl_t_pause(void) {
  __u32 z = 0;
  __u64 *f = bpf_map_lookup_elem(&fwl_t_flag, &z);
  if (!f || *(volatile __u64 *)f != 0) return;
  *(volatile __u64 *)f = 1;
  bpf_loop(1 << 23, fwl_t_wait, 0, 0);
}

"""


def _paused_at(src: str, at: str) -> str:
  """`src` with a pause (`_PAUSE_C`) just before the line `at`."""
  assert src.count(at) == 1, at
  head = "static __always_inline int fwl_l7_parse("
  src = src.replace(at, "  fwl_t_pause();\n" + at)
  return src.replace(head, _PAUSE_C + head, 1)


# Just after the server-facing check looks the flow's entry up.
_REPLY_LOOKED_UP = "  if (!v || v->l7_state == FWL_L7_NONE) return 0;\n"
# Just before it ends a guard, the entry looked up again.
_REPLY_SWAP = "  __u64 ended = was & ~((__u64)0xFFFF << FWL_L7_W_GUARD);\n"
# Just after the swap, before the entry is looked up a third time.
_REPLY_SWAPPED = "  if (fwl_l7_ct(p, 1) == v) {\n"


@_SKIP_NO_BPF
@pytest.mark.skipif(_two_cpus() is None, reason="needs two CPUs")
class TestAGuardAndAnElementGivenOn:
  """The server-facing check ends an allowed flow's guard through the
  pointer its lookup gave it. A replace of an entry from user space (a
  reload's remap, the collector's delete and the next entry made) hands
  the element it took out to the next entry made on that CPU, without
  waiting for this program: here the check is paused after its lookup
  of C1's entry, and C1 and then C2 are written whole on another CPU,
  so C2's entry is in the element the check holds. Through 64bec477 it
  ended C2's guard, which another hello was allowed by: C2's client
  could then send other bytes in place of the decided ones."""

  K1 = (C4, S4, 40090, 443)
  K2 = (C4, S4, 40091, 443)

  def _race(self, src, guard2=len(HELLO), write=None):
    a, other = _two_cpus()
    with l7_bench.L7Bench(src) as b:
      b.heartbeat(l7_bench_now())
      flag = struct.pack("<I", 0)
      b.map_put("fwl_t_flag", flag, struct.pack("<Q", 9))
      e1 = l7_abi.CtValue(state=0x01, l7_state=l7_abi.L7_ALLOW,
                          l7_base=5000, l7_guard=len(HELLO), l7_rule=0)
      e2 = dataclasses.replace(e1, l7_base=4000, l7_guard=guard2)
      b.ct_put(*self.K1, e1)
      b.ct_put(*self.K2, e2)
      # Past both guards' ends.
      ack = l7_bench.frame(S4, C4, 443, self.K1[2], seq=9,
                           ack=5000 + len(HELLO), flags="A")
      b.map_put("fwl_t_flag", flag, struct.pack("<Q", 0))
      got = {}

      def server():
        os.sched_setaffinity(0, {a})
        got["action"] = b.run(ack)[0]

      t = threading.Thread(target=server)
      os.sched_setaffinity(0, {other})
      t.start()
      try:
        for _ in range(500000):
          if struct.unpack("<Q", b._lookup("fwl_t_flag", flag, 8))[0] == 1:
            break
        else:
          pytest.fail("the check never reached its pause")
        if write is None:
          b.ct_put(*self.K1, e1)
          b.ct_put(*self.K2, e2)
        else:
          write(b)
        b.map_put("fwl_t_flag", flag, struct.pack("<Q", 2))
      finally:
        t.join()
        os.sched_setaffinity(0, set(range(os.cpu_count() or 1)))
      assert got["action"] == XdpAction.PASS
      c1, c2 = b.ct(*self.K1), b.ct(*self.K2)
      cleared = b.stats()["guard_clear"]
      # The next acknowledgment, unpaused, ends C1's own guard.
      b.run(ack)
      assert b.ct(*self.K1).l7_guard == 0
      return c1, c2, cleared

  def test_a_relabel_gives_no_element_on(self):
    """f-l7's relabel after a reload (`l7_relabel.py`) changes both
    entries in place: the check's pointer is still C1's, and it ends
    C1's guard and nothing of C2's."""
    src = _paused_at(emitter.emit(with_park(ROUTED, "lan", 0)),
                     _REPLY_LOOKED_UP)

    def relabel(b):
      for k in (self.K1, self.K2):
        assert b.relabel(*k, rule=0, tag=0, to_rule=1,
                         to_tag=3) == l7_relabel.WRITTEN

    c1, c2, cleared = self._race(src, write=relabel)
    assert (c1.l7_guard, c1.l7_rule, c1.l7_released) == (0, 1, 3)
    assert (c2.l7_guard, c2.l7_rule, c2.l7_released) == (len(HELLO), 1, 3)
    assert cleared == 1

  def test_the_element_given_on_before_the_check_reads_it(self):
    src = _paused_at(emitter.emit(with_park(ROUTED, "lan", 0)),
                     _REPLY_LOOKED_UP)
    c1, c2, cleared = self._race(src)
    assert c2.l7_guard == len(HELLO), "C2's guard ended by C1's server"
    assert c1.l7_guard == len(HELLO) and cleared == 0

  @pytest.mark.parametrize("at", ["swap", "swapped"])
  def test_given_on_after_the_second_lookup(self, at):
    """The element changes hands after the check has looked the entry
    up again, before the swap or just after it. The swap ends C2's
    guard only where C2's 64 bits from `state` on are C1's to the bit
    (the same marks, guard length, copies, rule and tag), and then the
    third lookup finds C1's entry elsewhere and puts the guard back."""
    src = _paused_at(emitter.emit(with_park(ROUTED, "lan", 0)),
                     {"swap": _REPLY_SWAP, "swapped": _REPLY_SWAPPED}[at])
    for guard2 in (len(HELLO) + 1, len(HELLO)):
      c1, c2, cleared = self._race(src, guard2=guard2)
      assert (c1.l7_guard, c2.l7_guard, cleared) == (
        len(HELLO), guard2, 0), guard2


@_SKIP_NO_BPF
class TestGuard:
  def _allowed(self, bench, cport, guard=len(HELLO), seq=1):
    f = Flow(bench, C4, S4, cport, 443)
    f.beat()
    f.send("S", seq=seq)
    f.send("PA", seq=seq + 1, payload=HELLO)
    f.verdict(l7_abi.L7_ALLOW, guard=guard)
    return f

  def test_an_overlap_is_copied_and_dropped(self, routed):
    f = self._allowed(routed, 40020)
    _, _, events, _ = f.send("PA", seq=2, payload=b"evil" * 10,
                             action=XdpAction.DROP, stat="guard_copy")
    assert events[0].kind == l7_abi.KIND_GUARD
    # Reaching in from after the start.
    f.send("PA", seq=2 + len(HELLO) - 1, payload=b"zz",
           action=XdpAction.DROP, stat="guard_copy")
    # Past the guard: plain forwarding.
    f.send("PA", seq=2 + len(HELLO), payload=b"ok", action=XdpAction.PASS,
           stat="decided")

  def test_the_servers_ack_ends_it(self, routed):
    f = self._allowed(routed, 40021)
    f.reply("A", seq=7, ack=2 + len(HELLO) - 1)
    assert routed.ct(*f.key).l7_guard == len(HELLO)
    f.reply("A", seq=7, ack=2 + len(HELLO), stat="guard_clear")
    f.send("PA", seq=2, payload=b"late", action=XdpAction.PASS,
           stat="decided")

  def test_a_segment_wholly_before_the_base_is_not_copied(self, routed):
    f = self._allowed(routed, 40022)
    f.send("PA", seq=0xFFFFFF00, payload=b"x" * 16, action=XdpAction.DROP,
           stat="guard_drop")

  def test_the_guard_cap(self, routed):
    f = self._allowed(routed, 40023)
    for _ in range(l7_abi.COPIES_MAX):
      f.send("PA", seq=2, payload=b"x", stat="guard_copy")
    f.send("PA", seq=2, payload=b"x", action=XdpAction.DROP,
           stat="guard_drop")

  def test_it_holds_across_the_sequence_wrap(self, routed):
    """ISN near 2^32: the base wraps to 0, and the guard's range and the
    server's ACK are compared modulo 2^32."""
    f = self._allowed(routed, 40024, seq=0xFFFFFFF0)
    assert routed.ct(*f.key).l7_base == 0xFFFFFFF1
    f.send("PA", seq=0xFFFFFFF1 + 5, payload=b"x", stat="guard_copy")
    end = (0xFFFFFFF1 + len(HELLO)) & 0xFFFFFFFF
    f.send("PA", seq=end, payload=b"x", stat="decided")
    f.reply("A", seq=1, ack=end, stat="guard_clear")

  @pytest.mark.parametrize("bench", ["routed", "routed_open"])
  def test_a_stale_heartbeat_ends_it_in_either_mode(self, bench, request):
    b = request.getfixturevalue(bench)
    f = self._allowed(b, 40025)
    f.fail_open = bench == "routed_open"
    f.beat(l7_bench_now() - 5_000_000_000)
    f.send("PA", seq=2, payload=b"x", action=XdpAction.PASS,
           stat="guard_stale")
    assert b.ct(*f.key).l7_guard == 0


@_SKIP_NO_BPF
class TestHeartbeat:
  def test_never_written_closed_resets_both_sides(self, routed):
    """Closed: the segment goes no further, and goes up to the tc
    companion for a RST to each side: the server's at the client's
    first data byte, the client's from the tuple it sent to."""
    f = Flow(routed, C4, S4, 40030, 443)
    f.send("S", seq=1)
    f.send("PA", seq=2, ack=7001, payload=HELLO, action=XdpAction.PASS,
           stat="unavailable_drop")
    assert routed.events() == []
    m = routed.meta
    assert (m.kind, m.base, m.family) == (l7_abi.META_RESET, 2, 4)
    assert (m.wire_saddr, m.wire_daddr, m.wire_sport, m.wire_dport) == (
      C4, S4, 40030, 443)

  def test_stale_bypass_allows_uninspected(self, routed_open):
    f = Flow(routed_open, C4, S4, 40031, 443, fail_open=True)
    f.beat(l7_bench_now() - 2_000_000_000)
    f.send("S", seq=1)
    _, _, _, e = f.send("PA", seq=2, payload=HELLO, action=XdpAction.PASS,
                        stat="unavailable_bypass")
    assert (e.l7_state, e.l7_rule) == (l7_abi.L7_ALLOW, l7_abi.RULE_BYPASS)
    f.send("PA", seq=2 + len(HELLO), payload=b"x", stat="decided")

  def test_back_again_it_holds_at_once(self, routed):
    f = Flow(routed, C4, S4, 40032, 443)
    f.beat(l7_bench_now() - 3_000_000_000)
    f.send("S", seq=1)
    f.send("PA", seq=2, payload=HELLO, stat="unavailable_drop")
    f.beat()
    f.send("PA", seq=2, payload=HELLO, stat="copy")


@_SKIP_NO_BPF
class TestParse:
  def _held(self, bench, frame, stat, action=XdpAction.DROP):
    s0 = bench.stats()
    got, _ = bench.run(frame)
    delta = {k: v - s0[k] for k, v in bench.stats().items() if v != s0[k]}
    assert got == action
    assert delta == {stat: 1}, delta
    return bench.events()

  def test_a_vlan_tagged_flow(self, routed):
    routed.heartbeat(l7_bench_now())
    fr = l7_bench.frame(C4, S4, 40040, 443, flags="S", seq=1, vlan=20)
    self._held(routed, fr, "syn", XdpAction.PASS)
    fr = l7_bench.frame(C4, S4, 40040, 443, flags="PA", seq=2,
                        payload=HELLO, vlan=20)
    events = self._held(routed, fr, "copy")
    assert events[0].data.endswith(HELLO)

  def test_ipv4_options(self, routed):
    routed.heartbeat(l7_bench_now())
    opts = b"\x01\x01\x01\x00"
    fr = l7_bench.frame(C4, S4, 40041, 443, flags="S", seq=1,
                        ip_options=opts)
    self._held(routed, fr, "syn", XdpAction.PASS)
    fr = l7_bench.frame(C4, S4, 40041, 443, flags="PA", seq=2,
                        payload=HELLO, ip_options=opts)
    events = self._held(routed, fr, "copy")
    assert events[0].l4_off == 24
    assert routed.ct(C4, S4, 40041, 443).l7_base == 2

  def test_a_first_fragment_is_dropped(self, routed):
    fr = l7_bench.frame(C4, S4, 40042, 443, flags="PA", seq=2,
                        payload=HELLO, more_fragments=True)
    self._held(routed, fr, "frag_drop")

  def test_a_malformed_segment_is_dropped(self, routed):
    fr = l7_bench.frame(C4, S4, 40043, 443, flags="PA", seq=2,
                        payload=b"x", doff_words=15)
    self._held(routed, fr, "malformed")

  def test_a_port_it_does_not_hold_is_not_touched(self, routed):
    s0 = routed.stats()
    got, _ = routed.run(l7_bench.frame(C4, S4, 40044, 22, flags="S"))
    assert got == XdpAction.PASS
    assert routed.stats() == s0
    assert routed.ct(C4, S4, 40044, 22) is None


# --- Parse-through (milestone 6): what the park and the prelude read past

# Frames the park must read through to hold their flow: (name, family,
# `l7_bench.frame` arguments, the TCP header's offset from the IP header).
THROUGH = [
  ("802.1ad", 4, dict(vlan=100, outer_tpid=0x88A8), 20),
  ("802.1ad+802.1Q", 4, dict(vlan=100, outer_tpid=0x88A8,
                             inner_vlan=20), 20),
  ("802.1Q+802.1Q", 6, dict(vlan=100, inner_vlan=20), 40),
  ("hop-by-hop", 6, dict(ext=("hbh",)), 48),
  ("destination options", 6, dict(ext=("dst",)), 48),
  ("routing", 6, dict(ext=("rt",)), 48),
  ("the whole recommended chain", 6,
   dict(ext=("hbh", "dst", "rt", "dst", "dst")), 80),
  ("an atomic fragment", 6, dict(ext=("hbh", "frag"), frag6=(0, False)), 56),
  ("QinQ and a chain", 6, dict(vlan=7, outer_tpid=0x88A8, inner_vlan=8,
                               ext=("hbh", "dst")), 56),
]


def _through(bench, family, kw, l4_off, cport=44000):
  """One flow behind `kw`'s headers: held, copied with the TCP header
  where it is, allowed, then a second flow denied with its reply dropped
  behind the same headers; every step held to the model."""
  client, server = (C4, S4) if family == 4 else (C6, S6)
  f = Flow(bench, client, server, cport, 443, frame_kw=kw)
  f.beat()
  f.send("S", seq=1, stat="syn", action=XdpAction.PASS)
  _, _, events, _ = f.send("PA", seq=2, payload=HELLO, stat="copy")
  assert events[0].l4_off == l4_off, events[0]
  assert events[0].data.endswith(HELLO)
  f.verdict(l7_abi.L7_ALLOW)
  f.send("PA", seq=2 + len(HELLO), payload=b"more", stat="decided")
  d = Flow(bench, client, server, cport + 1, 443, frame_kw=kw)
  d.heartbeat = f.heartbeat
  d.send("S", seq=1, stat="syn")
  d.verdict(l7_abi.L7_DENY)
  d.reply("SA", seq=9, ack=2, stat="reply_deny_drop")


def _dropped(bench, fr, stat):
  """`fr` dropped, counted once in `stat`, and no entry or copy made."""
  s0 = bench.stats()
  got, _ = bench.run(fr)
  delta = {k: v - s0[k] for k, v in bench.stats().items() if v != s0[k]}
  assert got == XdpAction.DROP
  assert delta == {stat: 1}, delta
  assert bench.events() == []


def _udp6(ext=()) -> bytes:
  """A UDP datagram to port 443 behind IPv6 extension headers."""
  a, b = (ipaddress.ip_address(x) for x in (C6, S6))
  nh, hdrs = l7_bench.ext6(ext, 17)
  udp = struct.pack("!HHHH", 5000, 443, 12, 0) + b"quic"
  ip6 = struct.pack("!IHBB16s16s", 0x60000000, len(hdrs) + len(udp), nh,
                    64, a.packed, b.packed)
  return (b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x86\xdd" + ip6 + hdrs
          + udp)


class TestParseThroughText:
  def test_a_block_with_a_park_reads_through(self):
    full = emitter.emit(with_park(ROUTED, "lan", 0))
    src = _main(full)
    assert "fwl_l3_of(ctx)" in src
    assert "fwl_ip6_chain(ctx, " in src
    assert f"#define FWL_IP6_EXT_MAX {pt.EXT_MAX}\n" in full
    # The drop comes before the hold predicate is read.
    assert src.index("if (fwl_l4_lost(ctx)) {") < src.index(
      "fwl_l7_park(ctx")

  def test_the_park_reads_through_in_every_object_of_its_bundle(self):
    """The reply check reads a reply behind the same headers."""
    prog = with_park(GATEWAY, "lan", 2)
    xdp = {n: s for n, s in emitter.emit_bundle(prog).items()
           if 'SEC("xdp")' in s and "fwl_l7_reply" in s}
    assert sorted(xdp) == ["lan.bpf.c", "wan.bpf.c"]
    for name, src in xdp.items():
      helpers = src[:src.index('SEC("xdp")')]
      assert "FWL_ETH_P_8021AD" in helpers, name
      assert "fwl_ip6_chain(ctx, (__u32)(l3 - data))" in helpers, name

  def test_a_block_without_a_park_reads_through_and_drops_nothing(self):
    """Every prelude reads through (FWL_V04_SPEC.md § Parse-through);
    only a park drops what it cannot reach (the wan block here)."""
    prog = with_park(GATEWAY, "lan", 2)
    wan = _main(emitter.emit_bundle(prog)["wan.bpf.c"])
    prelude = wan[:wan.index("fwl_l7_reply")]
    assert "fwl_l3_of(ctx)" in prelude
    assert "fwl_l4_lost(ctx)" not in wan


@_SKIP_NO_BPF
class TestParseThrough:
  @pytest.mark.parametrize("name,family,kw,l4_off", THROUGH,
                           ids=[t[0] for t in THROUGH])
  def test_held_through(self, routed, name, family, kw, l4_off):
    _through(routed, family, kw, l4_off)

  def test_a_chain_past_the_bound_is_dropped_and_counted(self, routed):
    """Six headers: the TCP header is out of reach, so whether the flow
    is held cannot be read; dropped, whatever its port."""
    for port in (443, 22):
      fr = l7_bench.frame(C6, S6, 44100, port, flags="S", seq=1,
                          ext=("dst",) * (pt.EXT_MAX + 1))
      _dropped(routed, fr, "unreachable")
    assert routed.ct(C6, S6, 44100, 443) is None

  @pytest.mark.parametrize("kw", [
    dict(ext=("hbh", "dst"), cut=14 + 40 + 12),
    dict(ext=("hbh",), cut=14 + 40 + 8 + 10),
  ], ids=["inside the chain", "inside the TCP header"])
  def test_a_chain_cut_short_is_dropped(self, routed, kw):
    fr = l7_bench.frame(C6, S6, 44101, 443, flags="S", seq=1, **kw)
    _dropped(routed, fr, "unreachable")

  def test_an_ipv4_tcp_header_cut_short_is_dropped(self, routed):
    fr = l7_bench.frame(C4, S4, 44102, 443, flags="S", seq=1,
                        ip_options=b"\x01" * 40, cut=14 + 60 + 10)
    _dropped(routed, fr, "unreachable")

  @pytest.mark.parametrize("ext", [("frag",), ("hbh", "dst", "frag")],
                           ids=["alone", "behind two headers"])
  def test_an_ipv6_first_fragment_is_dropped(self, routed, ext):
    """As an IPv4 first fragment is: the box does not reassemble."""
    routed.heartbeat(l7_bench_now())
    fr = l7_bench.frame(C6, S6, 44103, 443, flags="PA", seq=2,
                        payload=HELLO, ext=ext, frag6=(0, True))
    _dropped(routed, fr, "frag_drop")

  @pytest.mark.parametrize("family", [4, 6])
  def test_a_later_fragment_is_not_held(self, routed, family):
    """It carries no TCP header: nothing to hold it by, and its datagram
    cannot be put together without the first fragment, which is
    dropped."""
    if family == 4:
      fr = l7_bench.frame(C4, S4, 44104, 443, flags="PA", payload=HELLO,
                          frag_offset=3)
    else:
      fr = l7_bench.frame(C6, S6, 44104, 443, flags="PA", payload=HELLO,
                          ext=("hbh", "frag"), frag6=(24, False))
    s0 = routed.stats()
    got, _ = routed.run(fr)
    assert got == XdpAction.PASS
    assert routed.stats() == s0

  def test_udp_behind_a_chain_is_neither_held_nor_lost(self, routed):
    for ext in ((), ("hbh", "dst")):
      s0 = routed.stats()
      got, _ = routed.run(_udp6(ext))
      assert got == XdpAction.PASS
      assert routed.stats() == s0


def _shallow_prelude(monkeypatch):
  """The prelude as it read before parse-through: the IPv6 fixed header
  only, and a second tag not IP."""
  real = emitter._emit_parse_prelude

  def shallow(program, *a, **kw):
    text = real(program, *a, **kw)
    for old, new in (
        ("fwl_ip6_chain(ctx, (__u32)((void *)ip6 - data))",
         "(((__u64)ip6->nexthdr << 16) | 40)"),
        ("__u64 fwl_l2 = fwl_l3_of(ctx);",
         "__u64 fwl_l2 = fwl_l3_of(ctx);\n"
         "    if ((fwl_l2 & 0x1F) > 18) fwl_l2 = 0;")):
      assert old in text, old
      text = text.replace(old, new)
    return text
  monkeypatch.setattr(emitter, "_emit_parse_prelude", shallow)
  # The park's drop reads the flag the shallow prelude does not declare.
  real_call = l7park.park_call
  monkeypatch.setattr(
    l7park, "park_call",
    lambda *a, **kw: real_call(*a, **kw).replace(
      "if (fwl_l4_lost(ctx)) {", "if (0) {"))


def _park_reads_no_chain(monkeypatch):
  old = "__u64 ch = fwl_ip6_chain(ctx, (__u32)(l3 - data));"
  assert old in l7park.HELPERS
  monkeypatch.setattr(l7park, "HELPERS", l7park.HELPERS.replace(
    old, "__u64 ch = ((__u64)ip6->nexthdr << 16) | 40;"))


def _walk_stops_at_a_fragment_header(monkeypatch):
  old = "if (h[3] & 1) flags |= FWL_IP6_CHAIN_MORE;\n      off += 8;"
  assert old in pt.IP6_CHAIN
  monkeypatch.setattr(pt, "IP6_CHAIN", pt.IP6_CHAIN.replace(
    old, "if (h[3] & 1) flags |= FWL_IP6_CHAIN_MORE;\n      break;"))


def _walk_reads_one_header(monkeypatch):
  old = "#define FWL_IP6_EXT_MAX 5\n"
  assert old in pt.DEFINES
  monkeypatch.setattr(pt, "DEFINES", pt.DEFINES.replace(
    old, "#define FWL_IP6_EXT_MAX 1\n"))


def _reads_one_tag(monkeypatch):
  old = ("    if (l3_proto == bpf_htons(ETH_P_8021Q)) {\n"
         "      struct fwl_vlanhdr *vi")
  assert old in pt.L3_OF
  monkeypatch.setattr(pt, "L3_OF", pt.L3_OF.replace(
    old, "    if (0) {\n      struct fwl_vlanhdr *vi"))


# Each a way the evasion could come back; `_through` must notice every
# one on the frames it names.
_PARSE_DEFECTS = {
  "the prelude reads the fixed header only": (
    _shallow_prelude, ("hop-by-hop", "802.1ad+802.1Q")),
  "the park reads the fixed header only": (
    _park_reads_no_chain, ("hop-by-hop", "the whole recommended chain")),
  "the parse reads one tag": (_reads_one_tag, ("802.1Q+802.1Q",)),
  "the walk stops at a fragment header": (
    _walk_stops_at_a_fragment_header, ("an atomic fragment",)),
  "the walk reads one header": (
    _walk_reads_one_header, ("the whole recommended chain",
                             "QinQ and a chain")),
}


@_SKIP_NO_BPF
class TestParseThroughVacuity:
  @pytest.mark.parametrize("defect", sorted(_PARSE_DEFECTS))
  def test_a_planted_defect_fails_it(self, defect, monkeypatch):
    plant, frames = _PARSE_DEFECTS[defect]
    plant(monkeypatch)
    with l7_bench.L7Bench(emitter.emit(with_park(ROUTED, "lan", 0))) as b:
      for name, family, kw, l4_off in THROUGH:
        if name not in frames:
          continue
        with pytest.raises(AssertionError):
          _through(b, family, kw, l4_off, cport=45000 + 10 * len(name))

  def test_the_lost_drop_is_what_drops_a_long_chain(self, monkeypatch):
    """Without it, the segment past the bound reaches the rules."""
    real_call = l7park.park_call
    monkeypatch.setattr(
      l7park, "park_call",
      lambda *a, **kw: real_call(*a, **kw).replace(
        "if (fwl_l4_lost(ctx)) {", "if (0) {"))
    with l7_bench.L7Bench(emitter.emit(with_park(ROUTED, "lan", 0))) as b:
      fr = l7_bench.frame(C6, S6, 44200, 443, flags="S", seq=1,
                          ext=("dst",) * (pt.EXT_MAX + 1))
      got, _ = b.run(fr)
      assert got == XdpAction.PASS


# --- Translations: the park keys and copies what the rewrite left -------

WAN4 = "203.0.113.1"

MASQ = """\
@xdp(lan)
masquerade
allow
"""

def _be32(addr: str) -> int:
  """An IPv4 address as the C reads a __be32 of it on this machine."""
  return struct.unpack("=I", ipaddress.IPv4Address(addr).packed)[0]


def _write_before_park(src: str, key, stores: str) -> str:
  """`src` with `stores` (C, through `fwl_t_v`) made on the conntrack
  entry `key` (client, server, ports, after the rewrites) just before
  the park reads it: what another CPU may write on the entry in that
  moment, injected into the program at that point."""
  c, s, cp, sp = key
  at = "    int fwl_l7a = fwl_l7_park("
  assert src.count(at) == 1
  inject = (
    "    {\n"
    "      struct fwl_conn_key fwl_t_k = {\n"
    f"        .src_addr = 0x{_be32(c):08x}u, .dst_addr = 0x{_be32(s):08x}u,\n"
    f"        .src_port = {cp}, .dst_port = {sp}, .proto = 6,\n"
    "      };\n"
    "      struct fwl_conn_value *fwl_t_v =\n"
    "          bpf_map_lookup_elem(&conntrack, &fwl_t_k);\n"
    f"      if (fwl_t_v) {{ {stores} }}\n"
    "    }\n")
  return src.replace(at, inject + at)


PORT_FORWARD = """\
@xdp(wan)
dnat to 10.0.0.5:8443 if pkt.proto == tcp and pkt.dst_port == 443
allow
"""


@_SKIP_NO_BPF
class TestTranslations:
  def test_masquerade(self):
    with l7_bench.L7Bench(emitter.emit(with_park(MASQ, "lan", 1))) as b:
      import socket
      import struct
      b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                socket.inet_aton(WAN4))
      # The routing view: the masqueraded source, the client's port
      # (free, so kept). The reply arrives addressed to it.
      f = Flow(b, C4, S4, 40050, 443, key=(WAN4, S4, 40050, 443),
               reply_from=(S4, WAN4, 443, 40050))
      f.beat()
      _, out, _, e = f.send("S", seq=1, stat="syn")
      assert out[26:30] == socket.inet_aton(WAN4)
      assert e.l7_state == l7_abi.L7_PENDING
      assert b.ct(C4, S4, 40050, 443) is None
      _, _, events, _ = f.send("PA", seq=2, payload=HELLO, stat="copy")
      ev = events[0]
      assert ev.key == l7_abi.Tuple(4, WAN4, S4, 40050, 443)
      assert ev.wire == l7_abi.Tuple(4, C4, S4, 40050, 443)
      # The copy is the translated packet: its source is the box's.
      assert ev.data[12:16] == socket.inet_aton(WAN4)
      f.verdict(l7_abi.L7_DENY)
      # A reply is checked on its tuple as it arrives, before de-NAT.
      f.reply("A", seq=9, ack=2, action=XdpAction.DROP,
              stat="reply_deny_drop")

  @pytest.mark.parametrize("first", ["PA", "A"])
  def test_masquerade_a_held_flow_whose_entry_went(self, first):
    """A held flow's entry deleted (the collector's sweep): its next
    segment makes the masquerade's anchor again, with no L7 state,
    before the park meets it. That is an orphan, dropped, and the
    entry is refused from then on: the segments after it, which the
    anchor counts, are never passed unread as `untracked` (0.18.1
    passed them all). A new SYN on the tuple is held again."""
    import socket
    import struct
    with l7_bench.L7Bench(emitter.emit(with_park(MASQ, "lan", 1))) as b:
      b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                socket.inet_aton(WAN4))
      key = (WAN4, S4, 40051, 443)
      f = Flow(b, C4, S4, 40051, 443, key=key,
               reply_from=(S4, WAN4, 443, 40051))
      f.beat()
      f.send("S", seq=1, stat="syn")
      f.send("PA", seq=2, payload=HELLO, stat="copy")
      assert b.ct(*key).l7_state == l7_abi.L7_PENDING
      assert b.ct_delete(*key)

      def run(flags, payload=b""):
        s0 = b.stats()
        got, _ = b.run(l7_bench.frame(C4, S4, 40051, 443, seq=2, ack=9,
                                      flags=flags, payload=payload))
        moved = {k: v - s0[k] for k, v in b.stats().items() if v != s0[k]}
        return got, moved, b.ct(*key)

      got, moved, e = run(first, HELLO if first == "PA" else b"")
      assert (got, moved) == (XdpAction.DROP, {"orphan": 1})
      assert (e.l7_state, e.l7_rule, e.packets) == (
        l7_abi.L7_DENY, l7_abi.RULE_NONE, 1)
      # The model agrees, on the entry as the park met it.
      out, model = l7_model.park(
        dataclasses.replace(e, l7_state=l7_abi.L7_NONE, l7_rule=0),
        _seg(first, 2, 9, HELLO if first == "PA" else b""),
        l7_bench_now(), f.heartbeat, False)
      assert (out.drop, out.stat, model.l7_state) == (
        True, "orphan", l7_abi.L7_DENY)
      got, moved, e = run("PA", HELLO)
      assert (got, moved) == (XdpAction.DROP, {"deny_drop": 1})
      assert e.packets == 2 and not b.events()
      f.send("S", seq=500, stat="syn")
      assert b.ct(*key).l7_base == 501

  @pytest.mark.parametrize("state", [
    "pending", "rebased", "allow_guarded", "allow", "deny"])
  @pytest.mark.parametrize("masq", [False, True])
  def test_an_entry_deleted_in_any_state_passes_nothing_unread(
      self, state, masq):
    """`fwd`'s collector deletes an entry it read as idle a moment
    before (`SweepConntrackMap`: read again, then deleted, with the
    datapath free to use the entry in between). Whatever the entry was
    by then, the flow's next segments are never passed unread: with no
    entry its data is an orphan, and behind a masquerade the anchor its
    segment makes again is one (`fwl_l7_orphaned`). An allowed flow is
    lost so, never let through. A SYN after it is held again."""
    import socket
    import struct
    port = 40060 + (["pending", "rebased", "allow_guarded", "allow",
                     "deny"].index(state)) + (10 if masq else 0)
    src = with_park(MASQ, "lan", 1) if masq else with_park(ROUTED, "lan", 0)
    with l7_bench.L7Bench(emitter.emit(src)) as b:
      if masq:
        b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                  socket.inet_aton(WAN4))
        f = Flow(b, C4, S4, port, 443, key=(WAN4, S4, port, 443),
                 reply_from=(S4, WAN4, 443, port))
      else:
        f = Flow(b, C4, S4, port, 443)
      f.beat()
      f.send("S", seq=999, stat="syn")
      f.send("A", seq=1000, ack=5001, stat="pending_pass")
      f.send("PA", seq=1000, ack=5001, payload=HELLO, stat="copy")
      seq = 1000
      if state == "rebased":
        f.send("S", seq=69999, stat="syn")
        seq = 70000
      elif state.startswith("allow"):
        f.verdict(l7_abi.L7_ALLOW, guard=len(HELLO))
        seq += len(HELLO)
        if state == "allow":
          f.reply("A", seq=5001, ack=seq, stat="guard_clear")
      elif state == "deny":
        f.verdict(l7_abi.L7_DENY)
      assert b.ct_delete(*f.key)
      for flags, payload in (("PA", REFUSED), ("A", b""), ("PA", REFUSED)):
        s0 = b.stats()
        got, _ = b.run(l7_bench.frame(C4, S4, port, 443, seq=seq,
                                      ack=5001, flags=flags,
                                      payload=payload))
        moved = {k: v - s0[k] for k, v in b.stats().items() if v != s0[k]}
        assert not b.events()
        if payload or masq:
          assert got == XdpAction.DROP, (flags, moved)
        assert "untracked" not in moved and "decided" not in moved
      f.send("S", seq=90000, stat="syn")
      assert b.ct(*f.key).l7_base == 90001

  @pytest.mark.parametrize("late", ["count", "opening", "both"])
  def test_an_anchor_written_on_before_the_park_reads_it(self, late):
    """A lost flow's segment behind a masquerade makes the flow's anchor
    again, and between the rewrite and the park something else writes
    on it (injected here before the park's call, as it can land on
    another CPU in that moment): another segment's count, or a store
    made late through a pointer to an element the map has since given
    this anchor (`packets += 1`, or a reset of the marks, `v->state =
    0x81`, which sets `opening`). Read off the anchor, that made it a
    flow from before the park, passed unread as `untracked`. The
    rewrite tells the park instead that its own segment made it
    (`fwl_l7_anchored`): an orphan, dropped and refused."""
    import socket
    port = 40070 + ["count", "opening", "both"].index(late)
    stores = {"count": "fwl_t_v->packets += 1;",
              "opening": "fwl_t_v->state = 0x81;",
              "both": "fwl_t_v->packets += 1; fwl_t_v->state = 0x81;"}
    src = _write_before_park(emitter.emit(with_park(MASQ, "lan", 1)),
                             (WAN4, S4, port, 443), stores[late])
    with l7_bench.L7Bench(src) as b:
      b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                socket.inet_aton(WAN4))
      b.heartbeat(l7_bench_now())
      key = (WAN4, S4, port, 443)
      for flags, payload in (("PA", HELLO), ("A", b"")):
        assert b.ct(*key) is None
        s0 = b.stats()
        got, _ = b.run(l7_bench.frame(C4, S4, port, 443, seq=2, ack=9,
                                      flags=flags, payload=payload))
        moved = {k: v - s0[k] for k, v in b.stats().items() if v != s0[k]}
        assert (got, moved) == (XdpAction.DROP, {"orphan": 1}), flags
        e = b.ct(*key)
        assert (e.l7_state, e.l7_rule) == (l7_abi.L7_DENY,
                                           l7_abi.RULE_NONE)
        assert e.packets == (2 if late != "opening" else 1)
        assert not b.events()
        assert b.ct_delete(*key)

  def test_an_anchor_another_cpu_made_a_moment_before(self):
    """Two segments of one lost flow behind a masquerade on two CPUs at
    once: one makes the anchor and has yet to reach the park when the
    other's rewrite finds it (put here as that rewrite left it: one
    packet, no SYN's `opening`, no L7 state). The second segment's own
    rewrite says it found an orphan's anchor (`fwl_ct_anchor_lone`), and
    the park refuses it: read off the anchor, its two packets made it a
    flow from before the park, passed unread as `untracked`. An anchor
    that has counted more, or that a SYN made, is one from before the
    park and goes on."""
    import socket
    with l7_bench.L7Bench(emitter.emit(with_park(MASQ, "lan", 1))) as b:
      b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                socket.inet_aton(WAN4))
      b.heartbeat(l7_bench_now())
      for port, packets, state, want in (
          (40080, 1, 0x01, (XdpAction.DROP, {"orphan": 1})),
          (40081, 2, 0x01, (XdpAction.PASS, {"untracked": 1})),
          (40082, 1, 0x81, (XdpAction.PASS, {"untracked": 1}))):
        key = (WAN4, S4, port, 443)
        b.ct_put(*key, l7_abi.CtValue(last_seen_ns=l7_bench_now(),
                                      packets=packets, state=state,
                                      l7_rule=0))
        s0 = b.stats()
        got, _ = b.run(l7_bench.frame(C4, S4, port, 443, seq=2, ack=9,
                                      flags="PA", payload=HELLO))
        moved = {k: v - s0[k] for k, v in b.stats().items() if v != s0[k]}
        assert (got, moved) == want, (port, packets, state)
        e = b.ct(*key)
        assert e.packets == packets + 1
        assert e.l7_state == (l7_abi.L7_DENY if want[0] == XdpAction.DROP
                              else l7_abi.L7_NONE)

  def test_port_forward(self):
    src = emitter.emit(with_park(PORT_FORWARD, "wan", 1,
                                 hold="pkt.proto == tcp and "
                                      "pkt.dst_port == 443"))
    with l7_bench.L7Bench(src) as b:
      client = "192.0.2.10"
      f = Flow(b, client, WAN4, 50000, 443,
               key=(client, "10.0.0.5", 50000, 8443),
               reply_from=("10.0.0.5", client, 8443, 50000))
      f.beat()
      f.send("S", seq=1, stat="syn")
      _, _, events, _ = f.send("PA", seq=2, payload=HELLO, stat="copy")
      ev = events[0]
      assert ev.key == l7_abi.Tuple(4, client, "10.0.0.5", 50000, 8443)
      assert ev.wire == l7_abi.Tuple(4, client, WAN4, 50000, 443)
      f.verdict(l7_abi.L7_ALLOW, guard=len(HELLO))
      f.reply("A", seq=9, ack=2 + len(HELLO), stat="guard_clear")


@_SKIP_NO_BPF
class TestTwoObjects:
  def test_the_reply_check_runs_in_the_other_zone(self):
    """The client's zone holds; the server's zone, with no park of its
    own, checks the replies against the same entries."""
    unit = "zone lan = [lan0]\nzone wan = [wan0]\n" \
           "@xdp(lan)\nallow\n@xdp(wan)\nallow\n"
    lan = emitter.emit(with_park(unit, "lan", 0, first="lan"))
    wan = emitter.emit(with_park(unit, "lan", 0, first="wan"))
    assert "fwl_l7_park(ctx" not in _main(wan)
    with l7_bench.L7Bench([lan, wan]) as b:
      f = Flow(b, C4, S4, 40060, 443, fwd_obj=0, reply_obj=1)
      f.beat()
      f.send("S", seq=1)
      f.send("PA", seq=2, payload=HELLO, stat="copy")
      f.verdict(l7_abi.L7_ALLOW, guard=len(HELLO))
      f.reply("A", seq=1, ack=2 + len(HELLO), stat="guard_clear")
      f.verdict(l7_abi.L7_DENY)
      f.reply("A", seq=1, ack=2, action=XdpAction.DROP,
              stat="reply_deny_drop")


@_SKIP_NO_BPF
class TestCapacity:
  def test_a_full_table_refuses_the_syn(self, routed):
    """No entry, no hold: a flow that cannot be tracked must not reach
    its data, which would pass undecided. The SYN is dropped."""
    import struct
    for i in range(65536):
      routed.map_put("conntrack", struct.pack("<IIHHB3x", i, 1, 1, 1, 6),
                     l7_abi.CtValue(state=1).pack())
    routed.heartbeat(l7_bench_now())
    s0 = routed.stats()
    got, _ = routed.run(l7_bench.frame(C4, S4, 40070, 443, flags="S"))
    assert got == XdpAction.DROP
    assert routed.stats()["ct_full"] == s0["ct_full"] + 1
    assert routed.ct(C4, S4, 40070, 443) is None

  def test_a_full_ring_is_counted(self, routed):
    payload = b"x" * 1400
    full = 0
    # Four rings of 4 MiB, a flow to each by its hash: about 170 flows
    # of 64 copies fill one.
    for port in range(41000, 41400):
      routed.heartbeat(l7_bench_now())
      routed.run(l7_bench.frame(C4, S4, port, 443, flags="S", seq=1))
      for _ in range(l7_abi.COPIES_PENDING):
        routed.run(l7_bench.frame(C4, S4, port, 443, flags="PA", seq=2,
                                  payload=payload))
      full = routed.stats()["ring_full"]
      if full:
        break
    assert full > 0
    assert len(routed.events()) > 0


@_SKIP_NO_BPF
class TestRandomSequences:
  """Random segments and f-l7 actions on a handful of flows, the BPF
  held to the model at every step. What a list of cases cannot think
  of, a few thousand steps may."""

  @pytest.mark.parametrize("seed", range(6))
  def test_against_the_model(self, seed, request):
    rng = random.Random(seed)
    bench = request.getfixturevalue("routed_open" if seed % 2
                                    else "routed")
    flows = [Flow(bench, C4, S4, 42000 + i, rng.choice([80, 443]),
                  fail_open=bool(seed % 2))
             for i in range(3)]
    flows += [Flow(bench, C6, S6, 42100 + i, 443, fail_open=bool(seed % 2))
              for i in range(2)]
    hb = l7_bench_now()
    for f in flows:
      f.heartbeat = hb
    bench.heartbeat(hb)
    for _ in range(300):
      f = rng.choice(flows)
      isn = rng.choice([1, 0xFFFFFFF0, 77777])
      base = (isn + 1) & 0xFFFFFFFF
      roll = rng.random()
      if roll < 0.08:
        f.send("S", seq=isn)
      elif roll < 0.5:
        off = rng.choice([-50, 0, 0, 10, 100, 300, 500])
        n = rng.choice([0, 1, 40, 200])
        flags = rng.choice(["PA", "A", "FA", "RA"])
        f.send(flags, seq=(base + off) & 0xFFFFFFFF, payload=b"q" * n)
      elif roll < 0.7:
        ack = (base + rng.choice([0, 100, 200, 400])) & 0xFFFFFFFF
        f.reply(rng.choice(["A", "PA", "FA"]), seq=5, ack=ack,
                payload=b"r" * rng.choice([0, 10]))
      elif roll < 0.85:
        if bench.ct(*f.key) is not None:
          f.verdict(rng.choice([l7_abi.L7_ALLOW, l7_abi.L7_DENY]),
                    guard=rng.choice([0, 200, 400]))
      else:
        hb = rng.choice([l7_bench_now(), l7_bench_now() - 3_000_000_000])
        bench.heartbeat(hb)
        for g in flows:
          g.heartbeat = hb


def _lifecycle(bench) -> None:
  """One flow allowed, guarded and cleared; one denied; one held while
  f-l7 is gone, reset; one opened by Fast Open; each step held to the
  model."""
  a = Flow(bench, C4, S4, 43000, 443)
  a.beat()
  a.send("S", seq=1)
  a.send("PA", seq=2, payload=HELLO)
  a.verdict(l7_abi.L7_ALLOW, guard=len(HELLO))
  a.send("PA", seq=2, payload=b"evil")
  a.reply("A", seq=1, ack=2 + len(HELLO))
  a.send("PA", seq=2, payload=b"late")
  d = Flow(bench, C4, S4, 43001, 443)
  d.heartbeat = a.heartbeat
  d.send("S", seq=1)
  d.verdict(l7_abi.L7_DENY)
  d.send("PA", seq=2, payload=HELLO)
  d.reply("A", seq=1, ack=2)
  g = Flow(bench, C4, S4, 43002, 443)
  g.beat(l7_bench_now() - 2_000_000_000)
  g.send("S", seq=1)
  g.send("PA", seq=2, payload=HELLO)
  # The server's RST goes at the client's first data byte.
  assert bench.meta.base == 2, bench.meta
  t = Flow(bench, C4, S4, 43003, 443)
  t.beat()
  t.send("S", seq=1, payload=HELLO)


# Each a defect the park could have; the lifecycle must notice every one.
_DEFECTS = {
  "guard ignored": ("if (off >= (__s32)v->l7_guard) {", "if (1) {"),
  "guard never cleared": (
    "  __u64 ended = was & ~((__u64)0xFFFF << FWL_L7_W_GUARD);",
    "  __u64 ended = was;"),
  "heartbeat read backwards": (
    "return (__s64)(now - *hb) > (__s64)FWL_L7_HEARTBEAT_STALE_NS;",
    "return (__s64)(now - *hb) < (__s64)FWL_L7_HEARTBEAT_STALE_NS;"),
  "no entry made at the SYN": ("long made = fwl_l7_ct_make(&p, now);",
                               "long made = -1;"),
  "a denied flow passes": (
    "    fwl_l7_bump(FWL_L7_ST_DENY_DROP);\n    return XDP_DROP;",
    "    fwl_l7_bump(FWL_L7_ST_DENY_DROP);\n    return FWL_L7_GO;"),
  # Milestone 7's.
  "a Fast Open SYN goes on with its data": (
    "    if (p.paylen) fwl_l7_mark_tfo();\n", ""),
  "f-l7 gone, the clients wait": (
    "    return fwl_l7_reset(ctx, &p, v->l7_base);",
    "    return XDP_DROP;"),
  "the server's RST at the wrong byte": (
    "fwl_l7_tag(ctx, p, FWL_L7_META_RESET, 0, base)",
    "fwl_l7_tag(ctx, p, FWL_L7_META_RESET, 0, base + 1)"),
  "replies of a denied flow pass": (
    "    fwl_l7_bump(FWL_L7_ST_REPLY_DENY_DROP);\n    return 1;",
    "    fwl_l7_bump(FWL_L7_ST_REPLY_DENY_DROP);\n    return 0;"),
  "the reply check on the forward key": ("fwl_l7_ct(&p, 1)",
                                         "fwl_l7_ct(&p, 0)"),
}


@_SKIP_NO_BPF
class TestVacuity:
  def test_the_lifecycle_passes_as_built(self):
    with l7_bench.L7Bench(emitter.emit(with_park(ROUTED, "lan", 0))) as b:
      _lifecycle(b)

  @pytest.mark.parametrize("defect", sorted(_DEFECTS))
  def test_a_planted_defect_fails_it(self, defect, monkeypatch):
    old, new = _DEFECTS[defect]
    assert old in l7park.HELPERS, defect
    monkeypatch.setattr(l7park, "HELPERS", l7park.HELPERS.replace(old, new))
    with l7_bench.L7Bench(emitter.emit(with_park(ROUTED, "lan", 0))) as b:
      with pytest.raises(AssertionError):
        _lifecycle(b)
