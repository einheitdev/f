"""The seal: f-l7's frame into a generic-XDP port's ingress, let by once.

`LAYER7_REDESIGN.md` § 2.6. For a held flow the kernel forwards, the
link guard turns f-l7's frame into the ingress of the port the flow
came in by (`bpf_redirect` with BPF_F_INGRESS), so the kernel routes it
by its input interface. Native XDP never runs on such a frame. Generic
XDP does (a redirect into ingress goes through `netif_rx` and
`__netif_receive_skb_core`, which runs it, and on the CPU RPS picks, so
nothing per CPU can say whose frame it is), and its park would hold
the bytes again. So into a port fwd wrote as generic
(`l7_abi.INJECT_GENERIC`) the guard appends the seal (`l7_abi.SEAL_MAP`,
16 random bytes only fwd and the datapath read) after the IP packet,
and the zone's program lets a frame ending in it by, the seal cut off
(`l7park.SEALED_HELPER`), before its rules, rewrites and park. A host
on the LAN sending the very same frame cannot know the seal: its copy,
with no trailer, a guessed one, the seal a bit off or out of place, is
held as any other.

Text first: the map, the wrapper's call, none of it in a tc object.
Then the guard and the zone program with BPF_PROG_TEST_RUN, on maps
shared as a bundle's pins make them (root: CAP_BPF; skipped without).
"""
import os
import socket
import struct

import pytest

from fwl import bpf_runner, emitter, l7_abi, l7_bench, l7_guard, l7park
from fwl import l7_companion_bench as cb
from fwl.interpreter import XdpAction
from tests.unit.test_l7_companion import MASQ, REDIRECT, ROUTED, with_park
from tests.unit.test_l7_tc import _pods

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not (bpf_runner._can_load_bpf() and bpf_runner.can_build_netns()),
  reason="needs CAP_BPF, CAP_SYS_ADMIN and CAP_NET_ADMIN")

MARK = 0x10000000
LINK = 0x20000000
INTO = 7
C4, S4 = "10.0.0.2", "198.51.100.7"
C6, S6 = "2001:db8:1::2", "2001:db8:2::7"
HELLO = b"\x16\x03\x01" + bytes(range(200))
SEAL = bytes(range(0xA0, 0xB0))
# BPF_PROG_TEST_RUN runs a tc program on loopback.
LO = 1


class TestTheText:
  def test_the_map_is_shared_kept_and_an_xdp_objects_alone(self):
    kind = emitter._map_kind(l7_abi.SEAL_MAP)
    assert kind.scope is emitter.MapScope.SHARED
    assert kind.lifetime is emitter.MapLifetime.FLOW
    prog = with_park(REDIRECT, "lan", 0)
    assert l7_abi.SEAL_MAP in emitter.persistent_map_names(prog)
    files = emitter.emit_bundle(prog)
    pinned = emitter._maybe_pin(l7park.SEAL_DECL, True)
    assert pinned in files["lan.bpf.c"]
    assert pinned in files[l7_guard.SOURCE]
    assert l7_abi.SEAL_SIZE == 16
    # The current seal and the one it replaced.
    assert "__uint(max_entries, 2);" in l7park.SEAL_DECL
    assert (l7_abi.SEAL_CURRENT, l7_abi.SEAL_PREVIOUS) == (0, 1)

  def test_every_entry_lets_a_sealed_frame_by_first(self):
    src = emitter.emit(with_park(REDIRECT, "lan", 0))
    entry = src[src.index('SEC("xdp")\nint '):]
    entry = entry[:entry.index("\n}\n")]
    lines = entry.splitlines()
    assert lines[2] == "  if (fwl_l7_sealed(ctx)) return XDP_PASS;"
    assert "fwl_l7_after" in lines[3]
    helper = src[src.index("static __always_inline int fwl_l7_sealed("):]
    helper = helper[:helper.index("\n}\n")]
    assert "len != 14 + ip + FWL_L7_SEAL_SIZE" in helper
    assert "bpf_xdp_adjust_tail(ctx, -FWL_L7_SEAL_SIZE)" in helper
    assert "fwl_l7_seal_is(&t, FWL_L7_SEAL_CURRENT)" in helper
    assert "fwl_l7_seal_is(&t, FWL_L7_SEAL_PREVIOUS)" in helper

  def test_an_endpoints_zones_tc_park_has_none(self):
    files = emitter.emit_bundle(_pods())
    src = next(v for k, v in files.items()
               if k.endswith(".bpf.c") and "fwl_l7_park(" in v
               and 'SEC("tc")' in v)
    assert f"}} {l7_abi.SEAL_MAP} SEC" not in src
    assert "fwl_l7_sealed" not in src


@pytest.fixture
def bench():
  """A LAN zone with a park whose rules hand its flows to the kernel,
  the link guard on its maps, the marks fwd writes, f-l7 there, and the
  port (lo) written as generic with a seal."""
  zone = emitter.emit(with_park(ROUTED, "lan", 0))
  with l7_bench.L7Bench(zone) as b:
    b.guard_fd = b.load_onto(emitter.emit_l7_guard(pinned=False),
                             l7_guard.PROGRAM)
    for slot, value in ((l7_abi.CFG_MARK, MARK),
                        (l7_abi.CFG_LINK_MARK, LINK)):
      b.map_put(l7_abi.CFG_MAP, struct.pack("<I", slot),
                struct.pack("<Q", value))
    b.heartbeat(l7_bench.now_ns())
    b.generic(LO)
    b.seal(SEAL)
    yield b


def _pending(b, c=C4, s=S4, cport=40000):
  """A flow the park holds, its handshake through the zone, recorded as
  the LAN port's ingress (as the park records a flow the rules hand
  the kernel); the client's data segment."""
  b.run(l7_bench.frame(c, s, cport, 443, seq=1, flags="S"))
  b.run(l7_bench.frame(c, s, cport, 443, seq=2, ack=9, flags="A"))
  fam = 4 if ":" not in c else 6
  seg = l7_bench.frame(c, s, cport, 443, seq=2, ack=9, flags="PA",
                       payload=HELLO)
  b.map_put(l7_abi.HOP_MAP, l7_abi.tuple_key(fam, c, s, cport, 443),
            l7_abi.Hop(LO | l7_abi.HOP_INGRESS, seg[:6], seg[6:12]).pack())
  return seg


def _guard(b, frame):
  """The guard's verdict on f-l7's frame, and the frame it left."""
  rc, out, _ = l7_bench._test_run_skb(b.guard_fd, frame, mark=MARK | LINK)
  return rc, out


def _held(b, frame):
  """Whether the zone held `frame` (copied to f-l7, dropped)."""
  copies = b.stats()["copy"]
  act, _ = b.run(frame)
  return act == XdpAction.DROP and b.stats()["copy"] == copies + 1


@_SKIP_NO_BPF
class TestTheGuardsFrame:
  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_goes_up_once_untouched_without_the_seal(self, bench, c, s):
    seg = _pending(bench, c, s)
    rc, out = _guard(bench, seg)
    assert rc == INTO and out == seg + SEAL
    act, up = bench.run(out)
    assert act == XdpAction.PASS and up == seg
    st = bench.stats()
    assert st["sealed"] == 1 and st["copy"] == 0

  def test_its_padding_gives_way_to_the_seal(self, bench):
    """A frame padded past its IP packet (a short one on a wire): the
    seal goes where the packet ends."""
    seg = _pending(bench)
    rc, out = _guard(bench, seg + bytes(6))
    assert rc == INTO and out == seg + SEAL
    assert bench.run(out) == (XdpAction.PASS, seg)

  def test_on_a_native_port_it_goes_unsealed(self, bench):
    bench.native(LO)
    seg = _pending(bench)
    assert _guard(bench, seg) == (INTO, seg)

  def test_shorter_than_its_ip_header_says_it_is_refused(self, bench):
    seg = _pending(bench)
    assert _guard(bench, seg[:-10])[0] == 2
    assert bench.stats()["link_refused"] == 1

  def test_no_seal_no_entry(self, bench):
    bench.seal(bytes(l7_abi.SEAL_SIZE))
    seg = _pending(bench)
    assert _guard(bench, seg)[0] == 2

  def test_a_mode_fwd_does_not_write_is_refused(self, bench):
    bench.map_put(l7_abi.INJECT_MAP, struct.pack("<I", LO), b"\x03")
    seg = _pending(bench)
    assert _guard(bench, seg)[0] == 2


@_SKIP_NO_BPF
class TestAHostsCopy:
  """What a LAN host can send: the frame f-l7 sent, byte for byte, with
  anything after it but the seal. Each is held and copied to f-l7, as
  the client's own segment is."""

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_the_same_frame_is_held(self, bench, c, s):
    seg = _pending(bench, c, s)
    assert _held(bench, seg)
    assert bench.stats()["sealed"] == 0

  @pytest.mark.parametrize("name,tail", [
    ("a guessed seal", os.urandom(16)),
    ("the seal a bit off", SEAL[:15] + bytes([SEAL[15] ^ 1])),
    ("all zero", bytes(16)),
    ("the seal and a byte more", SEAL + b"\0"),
    ("the seal but its last byte", SEAL[:15]),
    ("the seal behind padding", bytes(6) + SEAL),
  ])
  def test_with_anything_but_the_seal_where_it_goes(
      self, bench, name, tail):
    seg = _pending(bench)
    assert _held(bench, seg + tail), name
    assert bench.stats()["sealed"] == 0

  def test_the_seal_inside_the_ip_packet_is_data(self, bench):
    """The seal as the segment's last 16 bytes: the IP packet ends where
    the frame does, so there is no trailer to read."""
    bench.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S"))
    bench.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9, flags="A"))
    seg = l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9, flags="PA",
                         payload=HELLO + SEAL)
    assert _held(bench, seg)

  def test_no_seal_written_lets_nothing_by(self, bench):
    bench.seal(bytes(16))
    seg = _pending(bench)
    assert _held(bench, seg + bytes(16))


NEW = bytes(range(0xC0, 0xD0))


@_SKIP_NO_BPF
class TestARotation:
  """fwd draws a new seal (at its start, and every ten minutes): the
  previous one into slot 1, the new one into slot 0, and slot 1 cleared
  two seconds later (`SealRotation`, `src/l7_local.cc`). The guard
  seals with slot 0; the zone's program takes either, so a frame sealed
  just before the draw and still queued goes up, and once slot 1 is
  cleared that seal is worth nothing."""

  def test_the_guard_seals_with_the_new_one(self, bench):
    bench.seal(SEAL, l7_abi.SEAL_PREVIOUS)
    bench.seal(NEW)
    seg = _pending(bench)
    assert _guard(bench, seg) == (INTO, seg + NEW)

  def test_a_frame_sealed_before_the_draw_goes_up(self, bench):
    seg = _pending(bench)
    _, queued = _guard(bench, seg)
    assert queued == seg + SEAL
    bench.seal(SEAL, l7_abi.SEAL_PREVIOUS)
    bench.seal(NEW)
    assert bench.run(queued) == (XdpAction.PASS, seg)
    assert bench.run(seg + NEW) == (XdpAction.PASS, seg)
    assert bench.stats()["sealed"] == 2

  def test_once_cleared_the_old_seal_is_a_hosts_guess(self, bench):
    bench.seal(SEAL, l7_abi.SEAL_PREVIOUS)
    bench.seal(NEW)
    bench.seal(bytes(l7_abi.SEAL_SIZE), l7_abi.SEAL_PREVIOUS)
    seg = _pending(bench)
    assert _held(bench, seg + SEAL)
    assert bench.stats()["sealed"] == 0

  def test_a_previous_seal_alone_seals_nothing_new(self, bench):
    """No current seal: the guard refuses, though the previous one
    still lets by what it sealed."""
    bench.seal(SEAL, l7_abi.SEAL_PREVIOUS)
    bench.seal(bytes(l7_abi.SEAL_SIZE))
    seg = _pending(bench)
    assert _guard(bench, seg)[0] == 2
    assert bench.run(seg + SEAL) == (XdpAction.PASS, seg)


@_SKIP_NO_NETNS
class TestOnARealPort:
  """The kernel's own path, on a gateway in namespaces of its own: the
  zone's program on `lan` in generic (or native) XDP, the guard at its
  egress, the box forwarding what XDP passes. f-l7's frame, sent on
  `lan` with both marks, enters `lan` and is forwarded to the server,
  the seal off and the TTL one less; the client sending the very same
  frame, with or without a guessed trailer, is held."""

  @pytest.mark.parametrize("mode", ["generic", "native"])
  @pytest.mark.parametrize("family", [4, 6])
  def test_f_l7s_frame_is_forwarded_and_a_hosts_copy_held(
      self, mode, family):
    src = emitter.emit(with_park(ROUTED, "lan", 0))
    c, s = ((cb.CLIENT4, cb.SERVER4) if family == 4 else
            (cb.CLIENT6, cb.SERVER6))
    with cb.CompanionBench(src, None, mode=mode) as b:
      p = b.park
      for slot, value in ((l7_abi.CFG_MARK, MARK),
                          (l7_abi.CFG_LINK_MARK, LINK)):
        p.map_put(l7_abi.CFG_MAP, struct.pack("<I", slot),
                  struct.pack("<Q", value))
      p.heartbeat(l7_bench.now_ns())
      (p.generic if mode == "generic" else p.native)(b.lan)
      p.seal(SEAL)
      b.attach_egress(emitter.emit_l7_guard(pinned=False),
                      l7_guard.PROGRAM)
      b.send(l7_bench.frame(c, s, 40000, 443, seq=1, flags="S"))
      b.send(l7_bench.frame(c, s, 40000, 443, seq=2, ack=9, flags="A"))
      b.settle()
      hop = p.hop(c, s, 40000, 443)
      assert hop is not None and hop.ifindex == b.lan | l7_abi.HOP_INGRESS
      seg = l7_bench.frame(c, s, 40000, 443, seq=2, ack=9, flags="PA",
                           payload=HELLO)
      b.drain()
      b.send(seg)
      assert not [x for x in b.captured("srv") if x.payload]
      assert p.stats()["copy"] == 1
      assert p.verdict(c, s, 40000, 443, l7_abi.L7_ALLOW, guard=len(HELLO))
      # f-l7 sends the client's frame on the port it came in by.
      b.send_from_box(seg, MARK | LINK)
      got = [x for x in b.captured("srv") if x.payload]
      assert len(got) == 1, got
      assert got[0].payload == HELLO and got[0].ttl == 63
      assert len(got[0].raw) == 14 + got[0].ip_len
      assert got[0].tcp_csum_ok
      st = p.stats()
      assert st["sealed"] == (1 if mode == "generic" else 0)
      assert st["link_refused"] == 0 and st["copy"] == 1
      # The client sends that very frame: bare, and with a guess where
      # the seal goes. Each is the guard's to copy, and none reaches the
      # server.
      guarded = st["guard_copy"]
      # f-l7 is still there: a stale heartbeat would end the guard.
      p.heartbeat(l7_bench.now_ns())
      b.send(seg)
      b.send(seg + os.urandom(l7_abi.SEAL_SIZE))
      b.settle()
      assert not [x for x in b.captured("srv") if x.payload]
      st = p.stats()
      assert st["guard_copy"] == guarded + 2 and st["sealed"] == (
        1 if mode == "generic" else 0)


@_SKIP_NO_BPF
class TestBeforeTheRules:
  def test_a_sealed_frame_meets_no_rewrite(self):
    """The guard's frame is the one the park copied, after the block's
    rewrites: let by, it is not translated again. A frame without the
    seal is, as every frame of the zone."""
    zone = emitter.emit(with_park(MASQ, "lan", 1))
    with l7_bench.L7Bench(zone) as b:
      b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                socket.inet_aton("192.0.2.1"))
      b.map_put("fwl_devmap_wan", struct.pack("<I", 0),
                struct.pack("<I", LO))
      b.seal(SEAL)
      seg = l7_bench.frame(C4, S4, 40000, 22, seq=2, ack=9, flags="PA",
                           payload=HELLO)
      assert b.run(seg + SEAL) == (XdpAction.PASS, seg)
      act, out = b.run(seg)
      assert act == XdpAction.REDIRECT
      assert out[26:30] == socket.inet_aton("192.0.2.1")

  def test_to_the_stack_too(self):
    zone = emitter.emit(with_park(ROUTED, "lan", 0))
    with l7_bench.L7Bench(zone) as b:
      b.seal(SEAL)
      seg = l7_bench.frame(C6, S6, 40000, 443, seq=2, ack=9, flags="PA",
                           payload=HELLO)
      assert b.run(seg + SEAL) == (XdpAction.PASS, seg)
      assert b.stats()["sealed"] == 1
