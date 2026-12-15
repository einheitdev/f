"""The link guard (`l7_guard.py`): what may leave by f-l7's packet socket.

Text first: the object a bundle carries where a zone's XDP program
records links, its maps the zone objects' own, its manifest entry, and
none where no XDP park records links. Then the program with
BPF_PROG_TEST_RUN beside a zone object whose maps it shares, as a
bundle's pins make them one: a frame without both marks goes on
untouched (TCX_NEXT); a frame with them goes on only as a held flow's
TCP segment on its recorded link with its MACs, and anything else is
dropped (TC_ACT_SHOT), counted (`link_refused`) and kept as the last
refusal. A held QUIC flow's datagram goes on as a TCP segment does, by
its UDP entry. A frame of a flow the kernel forwards (a record flagged
`HOP_INGRESS`) is turned into the port's ingress (TC_ACT_REDIRECT, the
link bit off its mark) where fwd wrote the port, sealed where it runs
generic XDP, and refused elsewhere (root: CAP_BPF; skipped without).
"""
import socket
import struct

import pytest

from fwl import bpf_runner, emitter, l7_abi, l7_bench, l7_guard, l7park
from tests.unit.test_l7_companion import REDIRECT, with_park
from fwl import analyzer, parser
from tests.unit.test_l7_tc import NODE, _emit, _pods

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

MARK = 0x10000000
LINK = 0x20000000
NEXT, SHOT, INTO = -1, 2, 7
C4, S4 = "10.0.0.2", "198.51.100.7"
C6, S6 = "2001:db8:1::2", "2001:db8:2::7"
# l7_bench.frame's MACs: what the record must name.
DMAC = b"\x02\0\0\0\0\x02"
SMAC = b"\x02\0\0\0\0\x01"
# BPF_PROG_TEST_RUN runs a tc program on loopback.
LO = 1
SEAL = bytes(range(0xA0, 0xB0))


class TestTheBundle:
  def test_an_xdp_park_brings_the_guard(self):
    prog = with_park(REDIRECT, "lan", 0)
    files = emitter.emit_bundle(prog)
    src = files[l7_guard.SOURCE]
    assert 'SEC("tcx/egress")' in src
    for decl in (l7park.CFG_DECL, l7park.STATS_DECL, l7park.HOP_DECL,
                 l7park.INJECT_DECL, l7park.SEAL_DECL):
      assert emitter._maybe_pin(decl, True) in src
    assert emitter._maybe_pin(emitter._CONNTRACK_DECL, True) in src
    assert l7park.manifest(prog)["link_guard"] == {
      "source": l7_guard.SOURCE, "object": l7_guard.OBJECT,
      "program": l7_guard.PROGRAM}

  def test_an_endpoints_zone_that_checks_no_source_brings_none(self):
    prog = _pods()
    assert l7_guard.SOURCE not in emitter.emit_bundle(prog)
    assert "link_guard" not in l7park.manifest(prog)

  def test_one_that_checks_sources_brings_it_with_the_address_maps(self):
    """A node's pods (fwl's default): the guard reads the address maps
    the source check reads, to admit a pod's veth."""
    prog = analyzer.analyze(parser.parse(NODE))
    src = emitter.emit_bundle(prog)[l7_guard.SOURCE]
    assert "#define FWL_L7_GUARD_EP 1" in src
    assert emitter._maybe_pin(emitter._EP_ADDR_DECL, True) in src
    assert "link_guard" in l7park.manifest(prog)
    # A gateway's has neither.
    gw = emitter.emit_bundle(with_park(REDIRECT, "lan", 0))[l7_guard.SOURCE]
    assert "FWL_L7_GUARD_EP 1" not in gw and "fwl_ep_addr4 SEC" not in gw

  def test_the_abi(self):
    assert l7_abi.REFUSAL_SIZE == 72
    # fwd's link guard counts this slot (`kStatLinkRefused`).
    assert l7_abi.STATS[31] == "link_refused"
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


def _run_mark(b, frame, mark=MARK | LINK):
  """The verdict and the mark the frame left with."""
  rc, _, out = l7_bench._test_run_skb(b.guard_fd, frame, mark=mark)
  return rc, out


def _refused(b):
  return b.stats()["link_refused"]


def _last(b):
  raw = b._lookup(l7_abi.REFUSAL_MAP, struct.pack("<I", 0),
                  l7_abi.REFUSAL_SIZE)
  return l7_abi.Refusal.unpack(raw)


def _hold(b, c=C4, s=S4, cport=40000, sport=443, state=l7_abi.L7_PENDING,
          ifindex=LO, dmac=DMAC, smac=SMAC, proto=6):
  b.ct_put(c, s, cport, sport, l7_abi.CtValue(
    last_seen_ns=1, packets=1, l7_base=2, state=1, l7_state=state,
    l7_rule=l7_abi.RULE_NONE), proto)
  fam = 4 if ":" not in c else 6
  b.map_put(l7_abi.HOP_MAP, l7_abi.tuple_key(fam, c, s, cport, sport),
            l7_abi.Hop(ifindex, dmac, smac).pack())


def _seg(c=C4, s=S4, cport=40000, sport=443, flags="PA", **kw):
  return l7_bench.frame(c, s, cport, sport, seq=2, ack=9, flags=flags,
                        payload=b"x" * 40, **kw)


UDP = 17


def _dg(c=C4, s=S4, cport=40000, sport=443, **kw):
  """A held QUIC flow's datagram, as f-l7 sends it."""
  return l7_bench.datagram(c, s, cport, sport, b"\xc0" + bytes(1199), **kw)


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


@_SKIP_NO_BPF
class TestIntoThePort:
  """A flow the kernel forwards: f-l7's frame is the client's, on the
  port it came in by, and enters that port."""

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_on_a_native_port_it_enters_without_the_link_bit(
      self, guard, c, s):
    guard.native(LO)
    _hold(guard, c, s, ifindex=LO | l7_abi.HOP_INGRESS)
    # BPF_PROG_TEST_RUN returns the redirect without making it.
    assert _run_mark(guard, _seg(c, s)) == (INTO, MARK)
    _hold(guard, c, s, state=l7_abi.L7_ALLOW,
          ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run_mark(guard, _seg(c, s)) == (INTO, MARK)
    assert _refused(guard) == 0

  def test_a_denied_flows_rst_enters_and_nothing_else(self, guard):
    guard.native(LO)
    _hold(guard, state=l7_abi.L7_DENY, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(guard, _seg(flags="R")) == INTO
    assert _run(guard, _seg(flags="PA")) == SHOT
    assert _last(guard).reason == "not_held"

  def test_on_a_port_fwd_did_not_write_it_is_refused(self, guard):
    _hold(guard, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(guard, _seg()) == SHOT
    assert _last(guard).reason == "no_inject"
    assert _refused(guard) == 1

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_on_a_generic_port_it_enters_sealed(self, guard, c, s):
    """Generic XDP runs on a frame that enters by a redirect: the seal
    after its IP packet is what the zone's program lets it by for
    (test_l7_seal.py)."""
    guard.generic(LO)
    guard.seal(SEAL)
    _hold(guard, c, s, ifindex=LO | l7_abi.HOP_INGRESS)
    seg = _seg(c, s)
    rc, out, mark = l7_bench._test_run_skb(guard.guard_fd, seg,
                                           mark=MARK | LINK)
    assert (rc, mark) == (INTO, MARK) and out == seg + SEAL
    assert _refused(guard) == 0

  def test_on_a_generic_port_without_a_seal_it_is_refused(self, guard):
    guard.generic(LO)
    _hold(guard, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(guard, _seg()) == SHOT
    assert _last(guard).reason == "no_inject"

  def test_the_record_still_names_the_port_and_the_macs(self, guard):
    guard.native(LO)
    guard.native(7)
    _hold(guard, ifindex=7 | l7_abi.HOP_INGRESS)
    assert _run(guard, _seg()) == SHOT
    assert _last(guard).reason == "no_link"
    _hold(guard, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(guard, DMAC + b"\x02\xde\xad\xbe\xef\x01" +
                _seg()[12:]) == SHOT
    assert _last(guard).reason == "other_macs"

  def test_a_flow_nobody_holds_does_not_enter(self, guard):
    guard.native(LO)
    _hold(guard, state=l7_abi.L7_NONE, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(guard, _seg()) == SHOT
    assert _last(guard).reason == "not_held"

  def test_a_forwarded_flows_record_on_a_native_port_goes_on(self, guard):
    """A record without the flag is a link to leave by, as before."""
    guard.native(LO)
    _hold(guard)
    assert _run_mark(guard, _seg()) == (NEXT, MARK | LINK)


@pytest.fixture
def veth_guard():
  """The guard beside a node's pods @tc_ingress, on the address maps
  its source check reads."""
  zone = _emit(analyzer.analyze(parser.parse(NODE)), "pods", "tc_ingress")
  with l7_bench.L7Bench(zone) as b:
    b.guard_fd = b.load_onto(
      emitter.emit_l7_guard(pinned=False, endpoints=True), l7_guard.PROGRAM)
    for slot, value in ((l7_abi.CFG_MARK, MARK),
                        (l7_abi.CFG_LINK_MARK, LINK)):
      b.map_put(l7_abi.CFG_MAP, struct.pack("<I", slot),
                struct.pack("<Q", value))
    yield b


def _pod(b, addr, ifindex=LO):
  """`addr` a pod's, behind the veth `ifindex`, as fwd writes it."""
  value = struct.pack("<III6s6s", ifindex, 1234, 0, SMAC, DMAC)
  if ":" in addr:
    b.map_put("fwl_ep_addr6", socket.inet_pton(socket.AF_INET6, addr),
              value)
  else:
    b.map_put("fwl_ep_addr4", socket.inet_aton(addr), value)


@_SKIP_NO_BPF
class TestIntoAPodsVeth:
  """An endpoints zone's flow: f-l7's frame is the pod's, on the pod's
  veth, and enters it, where the address map puts the pod."""

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_the_pods_own_veth_takes_it_without_the_link_bit(
      self, veth_guard, c, s):
    _pod(veth_guard, c)
    _hold(veth_guard, c, s, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run_mark(veth_guard, _seg(c, s)) == (INTO, MARK)
    _hold(veth_guard, c, s, state=l7_abi.L7_ALLOW,
          ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run_mark(veth_guard, _seg(c, s)) == (INTO, MARK)
    # A held QUIC flow's datagram, by its UDP entry.
    _hold(veth_guard, c, s, ifindex=LO | l7_abi.HOP_INGRESS, proto=UDP)
    assert _run_mark(veth_guard, _dg(c, s)) == (INTO, MARK)
    assert _refused(veth_guard) == 0

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_not_where_the_source_is_no_pod_behind_it(self, veth_guard, c, s):
    _hold(veth_guard, c, s, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(veth_guard, _seg(c, s)) == SHOT
    assert _last(veth_guard).reason == "no_inject"
    # The pod is behind another veth.
    _pod(veth_guard, c, ifindex=7)
    assert _run(veth_guard, _seg(c, s)) == SHOT
    assert _last(veth_guard).reason == "no_inject"
    assert _refused(veth_guard) == 2

  def test_the_strict_checks_stand(self, veth_guard):
    """The record's port and MACs, a held flow, as anywhere."""
    _pod(veth_guard, C4)
    _hold(veth_guard, ifindex=7 | l7_abi.HOP_INGRESS)
    assert _run(veth_guard, _seg()) == SHOT
    assert _last(veth_guard).reason == "no_link"
    _hold(veth_guard, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(veth_guard, DMAC + b"\x02\xde\xad\xbe\xef\x01" +
                _seg()[12:]) == SHOT
    assert _last(veth_guard).reason == "other_macs"
    _hold(veth_guard, state=l7_abi.L7_NONE, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(veth_guard, _seg()) == SHOT
    assert _last(veth_guard).reason == "not_held"
    _hold(veth_guard, state=l7_abi.L7_DENY, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run(veth_guard, _seg(flags="PA")) == SHOT
    assert _run(veth_guard, _seg(flags="R")) == INTO

  def test_a_zone_port_is_still_admitted_by_its_mode(self, veth_guard):
    veth_guard.native(LO)
    _hold(veth_guard, ifindex=LO | l7_abi.HOP_INGRESS)
    assert _run_mark(veth_guard, _seg()) == (INTO, MARK)


@_SKIP_NO_BPF
class TestQuic:
  """A held QUIC flow's datagrams, as strictly as a TCP flow's segments:
  its own UDP entry held, its link, its MACs."""

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_a_held_flows_datagram_on_its_link_goes_on(self, guard, c, s):
    _hold(guard, c, s, proto=UDP)
    assert _run(guard, _dg(c, s)) == NEXT
    _hold(guard, c, s, state=l7_abi.L7_ALLOW, proto=UDP)
    assert _run(guard, _dg(c, s)) == NEXT
    assert _refused(guard) == 0

  def test_by_the_udp_entry_not_the_tcp_one(self, guard):
    """The link record is the tuple's; the entry is the protocol's."""
    _hold(guard)
    assert _run(guard, _dg()) == SHOT
    assert _last(guard).reason == "not_held"
    _hold(guard, proto=UDP)
    _hold(guard, state=l7_abi.L7_NONE)
    assert _run(guard, _seg()) == SHOT
    assert _last(guard).reason == "not_held"

  def test_nothing_of_a_denied_flow(self, guard):
    """QUIC has no reset a box could send: no datagram of a denied
    flow is f-l7's to send."""
    _hold(guard, state=l7_abi.L7_DENY, proto=UDP)
    assert _run(guard, _dg()) == SHOT
    assert _last(guard).reason == "not_held"

  @pytest.mark.parametrize("name,frame,reason", [
    ("tagged", _dg(vlan=7), "not_ip"),
    ("broadcast", b"\xff" * 6 + _dg()[6:], "group_destination"),
    ("other source", DMAC + b"\x02\xde\xad\xbe\xef\x01" + _dg()[12:],
     "other_macs"),
    ("another tuple", _dg(cport=55555), "no_link"),
  ])
  def test_what_is_refused(self, guard, name, frame, reason):
    _hold(guard, proto=UDP)
    assert _run(guard, frame) == SHOT, name
    assert _last(guard).reason == reason

  def test_a_fragment(self, guard):
    _hold(guard, proto=UDP)
    frame = bytearray(_dg())
    # More fragments, in the IPv4 header's flags.
    frame[20] |= 0x20
    assert _run(guard, bytes(frame)) == SHOT
    assert _last(guard).reason == "not_tcp"

  def test_into_a_native_port(self, guard):
    guard.native(LO)
    _hold(guard, ifindex=LO | l7_abi.HOP_INGRESS, proto=UDP)
    assert _run_mark(guard, _dg()) == (INTO, MARK)
    _hold(guard, ifindex=LO | l7_abi.HOP_INGRESS, proto=UDP,
          state=l7_abi.L7_DENY)
    assert _run(guard, _dg()) == SHOT


@_SKIP_NO_BPF
class TestTheTerminatePin:
  """`proxy to`: a TCP socket's segment with `l7.mark` alone is a
  terminated connection's leg, and goes on only on a TERMINATE tuple."""

  def _term(self, b, c=C4, s=S4, cport=40000, sport=443):
    b.ct_put(c, s, cport, sport, l7_abi.CtValue(
      last_seen_ns=1, packets=1, l7_base=2, state=1,
      l7_state=l7_abi.L7_TERMINATE, l7_rule=l7_abi.RULE_NONE))

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_a_leg_of_a_terminated_flow_goes_on_either_way(self, guard, c, s):
    self._term(guard, c, s)
    # The onward leg, from the client's address to the destination.
    assert _run(guard, _seg(c, s), mark=MARK) == NEXT
    # The client leg, from the destination the client asked for.
    assert _run(guard, _seg(s, c, 443, 40000), mark=MARK) == NEXT
    assert _refused(guard) == 0
    # The box sending on it keeps the entry.
    assert guard.ct(c, s, 40000, 443).last_seen_ns > 1

  @pytest.mark.parametrize("c,s", [(C4, S4), (C6, S6)])
  def test_a_leg_pointed_elsewhere_is_refused(self, guard, c, s):
    # A handed socket disconnected and connected to another destination
    # from the client's address: no TERMINATE entry on its tuple.
    self._term(guard, c, s)
    assert _run(guard, _seg(c, s, sport=22), mark=MARK) == SHOT
    r = _last(guard)
    assert (r.reason, r.saddr, r.daddr, r.sport, r.dport) == (
      "not_terminated", c, s, 40000, 22)
    assert _refused(guard) == 1

  def test_a_held_flows_entry_is_not_a_terminated_one(self, guard):
    _hold(guard, state=l7_abi.L7_ALLOW)
    assert _run(guard, _seg(), mark=MARK) == SHOT
    assert _last(guard).reason == "not_terminated"

  def test_without_a_packet_socket_the_pin_stands(self, guard):
    guard.map_put(l7_abi.CFG_MAP, struct.pack("<I", l7_abi.CFG_LINK_MARK),
                  struct.pack("<Q", 0))
    assert _run(guard, _seg(), mark=MARK) == SHOT
    self._term(guard)
    assert _run(guard, _seg(), mark=MARK) == NEXT

  def test_what_is_no_tcp_segment_is_not_its_business(self, guard):
    assert _run(guard, _dg(), mark=MARK) == NEXT
    assert _run(guard, _seg(), mark=0) == NEXT
    assert _refused(guard) == 0
