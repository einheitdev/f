"""The link guard (`l7_guard.py`): what may leave by f-l7's packet socket.

Text first: the object a bundle carries where a zone's XDP program
records links, its maps the zone objects' own, its manifest entry, and
none where no XDP park records links. Then the program with
BPF_PROG_TEST_RUN beside a zone object whose maps it shares, as a
bundle's pins make them one: a frame without both marks goes on
untouched (TCX_NEXT); a frame with them goes on only as a held flow's
TCP segment on its recorded link with its MACs, and anything else is
dropped (TC_ACT_SHOT), counted (`link_refused`) and kept as the last
refusal (root: CAP_BPF; skipped without).
"""
import struct

import pytest

from fwl import bpf_runner, emitter, l7_abi, l7_bench, l7_guard, l7park
from tests.unit.test_l7_companion import REDIRECT, with_park
from tests.unit.test_l7_tc import _pods

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

MARK = 0x10000000
LINK = 0x20000000
NEXT, SHOT = -1, 2
C4, S4 = "10.0.0.2", "198.51.100.7"
C6, S6 = "2001:db8:1::2", "2001:db8:2::7"
# l7_bench.frame's MACs: what the record must name.
DMAC = b"\x02\0\0\0\0\x02"
SMAC = b"\x02\0\0\0\0\x01"
# BPF_PROG_TEST_RUN runs a tc program on loopback.
LO = 1


class TestTheBundle:
  def test_an_xdp_park_brings_the_guard(self):
    prog = with_park(REDIRECT, "lan", 0)
    files = emitter.emit_bundle(prog)
    src = files[l7_guard.SOURCE]
    assert 'SEC("tcx/egress")' in src
    for decl in (l7park.CFG_DECL, l7park.STATS_DECL, l7park.HOP_DECL):
      assert emitter._maybe_pin(decl, True) in src
    assert emitter._maybe_pin(emitter._CONNTRACK_DECL, True) in src
    assert l7park.manifest(prog)["link_guard"] == {
      "source": l7_guard.SOURCE, "object": l7_guard.OBJECT,
      "program": l7_guard.PROGRAM}

  def test_an_endpoints_zones_park_brings_none(self):
    prog = _pods()
    assert l7_guard.SOURCE not in emitter.emit_bundle(prog)
    assert "link_guard" not in l7park.manifest(prog)

  def test_the_abi(self):
    assert l7_abi.REFUSAL_SIZE == 72
    assert l7_abi.STATS[-1] == "link_refused"
    d = l7_abi.c_defines()
    assert f"#define FWL_L7_CFG_LINK_MARK {l7_abi.CFG_LINK_MARK}" in d
    for value, name in l7_abi.REFUSAL_REASONS.items():
      assert f"#define FWL_L7_REFUSE_{name.upper()} {value}" in d


@pytest.fixture
def guard():
  zone = emitter.emit(with_park(REDIRECT, "lan", 0))
  with l7_bench.L7Bench(zone) as b:
    b.guard_fd = b.load_onto(emitter.emit_l7_guard(pinned=False),
                             l7_guard.PROGRAM)
    for slot, value in ((l7_abi.CFG_MARK, MARK),
                        (l7_abi.CFG_LINK_MARK, LINK)):
      b.map_put(l7_abi.CFG_MAP, struct.pack("<I", slot),
                struct.pack("<Q", value))
    yield b


def _run(b, frame, mark=MARK | LINK):
  rc, _, _ = l7_bench._test_run_skb(b.guard_fd, frame, mark=mark)
  return rc


def _refused(b):
  return b.stats()["link_refused"]


def _last(b):
  raw = b._lookup(l7_abi.REFUSAL_MAP, struct.pack("<I", 0),
                  l7_abi.REFUSAL_SIZE)
  return l7_abi.Refusal.unpack(raw)


def _hold(b, c=C4, s=S4, cport=40000, sport=443, state=l7_abi.L7_PENDING,
          ifindex=LO, dmac=DMAC, smac=SMAC):
  b.ct_put(c, s, cport, sport, l7_abi.CtValue(
    last_seen_ns=1, packets=1, l7_base=2, state=1, l7_state=state,
    l7_rule=l7_abi.RULE_NONE))
  fam = 4 if ":" not in c else 6
  b.map_put(l7_abi.HOP_MAP, l7_abi.tuple_key(fam, c, s, cport, sport),
            l7_abi.Hop(ifindex, dmac, smac).pack())


def _seg(c=C4, s=S4, cport=40000, sport=443, flags="PA", **kw):
  return l7_bench.frame(c, s, cport, sport, seq=2, ack=9, flags=flags,
                        payload=b"x" * 40, **kw)


@_SKIP_NO_BPF
class TestTheGuard:
  def test_a_frame_without_both_marks_is_not_its_business(self, guard):
    arp = DMAC + SMAC + b"\x08\x06" + bytes(28)
    assert _run(guard, arp, mark=0) == NEXT
    # The raw sockets' frames carry the first bit alone.
    assert _run(guard, arp, mark=MARK) == NEXT
    assert _run(guard, arp, mark=LINK) == NEXT
    assert _refused(guard) == 0

  def test_no_link_mark_written_checks_nothing(self, guard):
    guard.map_put(l7_abi.CFG_MAP, struct.pack("<I", l7_abi.CFG_LINK_MARK),
                  struct.pack("<Q", 0))
    assert _run(guard, DMAC + SMAC + b"\x08\x06" + bytes(28)) == NEXT

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_a_held_flows_segment_on_its_link_goes_on(self, guard, c, s):
    _hold(guard, c, s)
    assert _run(guard, _seg(c, s)) == NEXT
    _hold(guard, c, s, state=l7_abi.L7_ALLOW)
    assert _run(guard, _seg(c, s)) == NEXT
    assert _refused(guard) == 0

  def test_a_denied_flows_rst_goes_on_and_nothing_else_of_it(self, guard):
    _hold(guard, state=l7_abi.L7_DENY)
    assert _run(guard, _seg(flags="R")) == NEXT
    assert _run(guard, _seg(flags="PA")) == SHOT
    assert _last(guard).reason == "not_held"

  @pytest.mark.parametrize("name,frame,reason", [
    ("arp", DMAC + SMAC + b"\x08\x06" + bytes(28), "not_ip"),
    ("tagged", _seg(vlan=7), "not_ip"),
    ("broadcast", b"\xff" * 6 + _seg()[6:], "group_destination"),
    ("multicast", b"\x01\x00\x5e\0\0\x01" + _seg()[6:], "group_destination"),
    ("fragment", _seg(more_fragments=True), "not_tcp"),
    ("options6", _seg(C6, S6, ext=("hbh",)), "not_tcp"),
  ])
  def test_what_is_not_a_tcp_segment_to_one_host(
      self, guard, name, frame, reason):
    _hold(guard)
    _hold(guard, C6, S6)
    assert _run(guard, frame) == SHOT, name
    assert _refused(guard) == 1
    assert _last(guard).reason == reason

  def test_a_tuple_nobody_holds(self, guard):
    assert _run(guard, _seg(cport=55555)) == SHOT
    r = _last(guard)
    assert (r.reason, r.saddr, r.daddr, r.sport, r.dport, r.family) == (
      "no_link", C4, S4, 55555, 443, 4)
    assert (r.ifindex, r.ethertype, r.dmac, r.smac) == (
      LO, 0x0800, DMAC, SMAC)

  def test_another_port_than_the_flows(self, guard):
    _hold(guard, ifindex=7)
    assert _run(guard, _seg()) == SHOT
    assert _last(guard).reason == "no_link"

  @pytest.mark.parametrize("frame", [
    DMAC + b"\x02\xde\xad\xbe\xef\x01" + _seg()[12:],
    b"\x02\xde\xad\xbe\xef\x02" + SMAC + _seg()[12:],
  ])
  def test_other_macs_than_the_links(self, guard, frame):
    _hold(guard)
    assert _run(guard, frame) == SHOT
    assert _last(guard).reason == "other_macs"

  def test_a_link_on_record_without_a_held_entry(self, guard):
    _hold(guard, state=l7_abi.L7_NONE)
    assert _run(guard, _seg()) == SHOT
    assert _last(guard).reason == "not_held"

  def test_each_refusal_counts(self, guard):
    for i in range(5):
      _run(guard, _seg(cport=50000 + i))
    assert _refused(guard) == 5
