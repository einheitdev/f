"""The link a held flow's segments leave by (`l7_abi.HOP_MAP`).

`LAYER7_REDESIGN.md` § 2.6. f-l7's raw sockets send through the box's
output path, whose route lookup has no input interface: a policy rule
that selects by it (`ip rule iif lan0 lookup 100`) matches the
forwarded segments of a flow and not the bytes f-l7 sends for it. So
the client-facing XDP program records, for each segment of a held flow
it lets through and the rules redirect to one port, that port and the
MACs the segment left with (`fwl_l7_hop`), and f-l7 sends the flow's
bytes as frames on that link. A segment the rules pass to the kernel's
forwarding records the port it came in by, flagged `HOP_INGRESS`, with
the MACs it arrived with, where fwd wrote that port (`fwl_l7_inject`,
native or generic XDP): the link guard turns f-l7's frame into that
port's ingress (sealed where generic XDP would meet it again,
test_l7_seal.py), and the kernel forwards it as it forwarded the
flow's own. Anything else (a pass on a port fwd did not write, a
flood, a tagged frame) takes the record out, and f-l7 sends by the raw
socket.

Text first: the map, its sharing and lifetime, where the park marks a
segment and where the wrapper records it, and nothing of it in an
endpoints zone's tc park. Then the BPF with BPF_PROG_TEST_RUN, in a
network namespace of its own where the FIB has a route by an input
interface rule and a next hop whose MAC it knows (root: CAP_BPF,
CAP_SYS_ADMIN, CAP_NET_ADMIN; skipped without).
"""
import socket
import struct

import pytest

from fwl import bpf_runner, emitter, l7_abi, l7_bench, l7park
from fwl.interpreter import XdpAction
from tests.unit.test_l7_companion import FLOOD, REDIRECT, ROUTED, with_park
from tests.unit.test_l7_tc import NODE, _analyze, _pods


def _node():
  """A node whose pods' zone checks sources (fwl's default)."""
  return _analyze(NODE)

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not (bpf_runner._can_load_bpf() and bpf_runner.can_build_netns()),
  reason="needs CAP_BPF, CAP_SYS_ADMIN and CAP_NET_ADMIN")

C4, S4 = "10.0.0.2", "198.51.100.7"
C6, S6 = "2001:db8:1::2", "2001:db8:2::7"
HELLO = b"\x16\x03\x01" + bytes(range(200))


def _src(text=REDIRECT, zone="lan", position=0) -> str:
  return emitter.emit(with_park(text, zone, position))


class TestTheMap:
  def test_shared_pinned_and_kept_across_a_reload(self):
    kind = emitter._map_kind(l7_abi.HOP_MAP)
    assert kind.scope is emitter.MapScope.SHARED
    assert kind.lifetime is emitter.MapLifetime.FLOW
    files = emitter.emit_bundle(with_park(REDIRECT, "lan", 0))
    assert emitter._maybe_pin(l7park.HOP_DECL, True) in files["lan.bpf.c"]
    names = emitter.persistent_map_names(with_park(REDIRECT, "lan", 0))
    assert l7_abi.HOP_MAP in names

  def test_a_bundle_without_a_park_has_none(self):
    from fwl import analyzer, parser  # pylint: disable=import-outside-toplevel
    prog = analyzer.analyze(parser.parse(REDIRECT))
    assert l7_abi.HOP_MAP not in emitter.persistent_map_names(prog)
    assert l7_abi.HOP_MAP not in emitter.emit(prog)

  def test_keyed_by_the_events_tuple_valued_as_the_abi_says(self):
    src = _src()
    decl = src[src.index("BPF_MAP_TYPE_LRU_HASH);\n  __uint(max_entries, "
                         f"{l7_abi.HOP_MAX});"):]
    decl = decl[:decl.index(f"{l7_abi.HOP_MAP} SEC")]
    assert "__type(key, struct fwl_l7_tuple);" in decl
    assert "__type(value, struct fwl_l7_hop);" in decl
    assert l7_abi.HOP_SIZE == 16
    assert l7_abi.HOP_OFFSETS == {"ifindex": 0, "dmac": 4, "smac": 10}
    key = l7_abi.tuple_key(4, C4, S4, 40000, 443)
    assert len(key) == l7_abi.TUPLE_SIZE == 40
    assert key[:4] == socket.inet_aton(C4) and key[16:20] == (
      socket.inet_aton(S4))
    assert struct.unpack_from("<HHB", key, 32) == (40000, 443, 4)
    hop = l7_abi.Hop(7, b"\x02" * 6, b"\x04" * 6)
    assert l7_abi.Hop.unpack(hop.pack()) == hop
    with pytest.raises(l7_abi.L7AbiError):
      l7_abi.Hop.unpack(b"\0" * 15)

  def test_an_ingress_record_is_flagged_in_its_ifindex(self):
    """The flag keeps the value's 16 bytes: the pinned map keeps its
    shape across a reload."""
    hop = l7_abi.Hop(7 | l7_abi.HOP_INGRESS, b"\x02" * 6, b"\x04" * 6)
    assert hop.ingress and hop.port == 7
    assert not l7_abi.Hop(7, b"\x02" * 6, b"\x04" * 6).ingress
    assert l7_abi.Hop.unpack(hop.pack()) == hop
    assert len(hop.pack()) == 16
    assert (f"#define FWL_L7_HOP_INGRESS 0x{l7_abi.HOP_INGRESS:08X}u"
            in l7_abi.c_defines())

  def test_the_zone_ports_shared_pinned_and_kept(self):
    kind = emitter._map_kind(l7_abi.INJECT_MAP)
    assert kind.scope is emitter.MapScope.SHARED
    assert kind.lifetime is emitter.MapLifetime.FLOW
    prog = with_park(REDIRECT, "lan", 0)
    files = emitter.emit_bundle(prog)
    assert emitter._maybe_pin(l7park.INJECT_DECL, True) in files[
      "lan.bpf.c"]
    assert l7_abi.INJECT_MAP in emitter.persistent_map_names(prog)
    decl = l7park.INJECT_DECL
    assert "BPF_MAP_TYPE_HASH" in decl and "__type(key, __u32);" in decl
    assert f"__uint(max_entries, {l7_abi.INJECT_MAX});" in decl


class TestWhereItIsWritten:
  def test_the_park_marks_what_it_lets_through_of_a_held_flow(self):
    src = _src()
    park = src[src.index("static __always_inline int fwl_l7_park("):]
    park = park[:park.index("\n}\n")]
    # A pending flow's ACK, and a guarded flow's segments past the
    # guard or without data; not the SYN, which a spoofed flood sends
    # by the thousand.
    assert park.count("fwl_l7_want_hop(ctx, &p);") == 3
    syn = park[park.index("// A SYN."):park.index("if (!v) {\n    // Evicted")]
    assert "fwl_l7_want_hop" not in syn
    pend = park[park.index("if (!p.paylen) {\n    fwl_l7_want_hop"):]
    assert pend.index("fwl_l7_want_hop") < pend.index("return FWL_L7_GO;")

  def test_nothing_dropped_is_marked(self):
    """A held copy is dropped, and so is a guarded one: were either
    marked, the drop would take the flow's record out just when f-l7
    needs it."""
    src = _src()
    park = src[src.index("static __always_inline int fwl_l7_park("):]
    park = park[:park.index("\n}\n")]
    for block in park.split("return XDP_DROP;")[:-1]:
      tail = block[block.rfind("return "):] if "return " in block else block
      assert "fwl_l7_want_hop" not in tail.split("\n", 1)[-1]

  def test_the_wrapper_records_a_redirect_to_one_port(self):
    src = _src()
    hop_of = src[src.index("static __always_inline void fwl_l7_hop_of("):]
    hop_of = hop_of[:hop_of.index("\n}\n")]
    assert "act == XDP_REDIRECT" in hop_of
    assert "ifindex != 0xFFFFFFFFu" in hop_of
    assert "eth->h_proto == bpf_htons(ETH_P_IP)" in hop_of
    assert "bpf_map_update_elem(&fwl_l7_hop" in hop_of
    assert "bpf_map_delete_elem(&fwl_l7_hop" in hop_of
    # A pass to the stack: the port it came in by, where fwd wrote it.
    passed = hop_of[hop_of.index("act == XDP_PASS"):]
    assert "bpf_map_lookup_elem(&fwl_l7_inject, &in)" in passed
    assert "in | FWL_L7_HOP_INGRESS" in passed
    after = src[src.index("static __always_inline int fwl_l7_after("):]
    assert "if (s->hop) fwl_l7_hop_of(ctx, s, act);" in after
    note = src[src.index("static __always_inline void fwl_l7_note("):]
    assert "if (!s || !(s->tfo || s->hop)) return;" in note

  def test_an_endpoints_zone_that_checks_no_source_records_nothing(self):
    files = emitter.emit_bundle(_pods())
    src = next(v for k, v in files.items()
               if k.endswith(".bpf.c") and "fwl_l7_park(" in v
               and 'SEC("tc")' in v)
    assert "fwl_l7_hop_of" not in src
    # Nor does it declare the native ports: only an @xdp park reads
    # them, and the program is at the verifier's 64 maps without.
    assert l7_abi.INJECT_MAP not in src
    want = src[src.index("static __always_inline void fwl_l7_want_hop("):]
    want = want[:want.index("\n}\n")]
    assert "bpf_map" not in want
    assert "fwl_l7_injected" not in src
    assert not l7park.records_links(_pods())

  def test_an_endpoints_zone_that_checks_sources_records_the_way_in(self):
    """The pod's veth, flagged, with the MACs the segment arrived with,
    where the address map puts the source behind that veth; written at
    once, whatever the rules then do. The entry lets f-l7's frame by on
    its mark. No map more than the source check's: the native ports
    are still not declared."""
    prog = _node()
    assert l7park.records_links(prog) and l7park.tc_links(prog)
    src = emitter.emit_bundle(prog)["pods.tc_ingress.bpf.c"]
    assert "fwl_l7_hop_of" not in src
    assert f"{l7_abi.INJECT_MAP} SEC" not in src
    want = src[src.index("static __always_inline void fwl_l7_want_hop("):]
    want = want[:want.index("\n}\n")]
    assert "bpf_map_lookup_elem(&fwl_ep_addr4, &p->saddr[0])" in want
    assert "bpf_map_lookup_elem(&fwl_ep_addr6, p->saddr)" in want
    assert "ep->ifindex != in" in want
    assert "bpf_skb_load_bytes(ctx, 0, s->hop_val.dmac, 12)" in want
    assert "s->hop_val.ifindex = in | FWL_L7_HOP_INGRESS;" in want
    assert "bpf_map_update_elem(&fwl_l7_hop" in want
    assert "bpf_map_delete_elem(&fwl_l7_hop" in want
    assert ("  if (fwl_l7_injected(ctx)) return TC_ACT_OK;\n"
            "  return fwl_l7_after(ctx, fwl_prog_l7(ctx));") in src
    inj = src[src.index("static __always_inline int fwl_l7_injected("):]
    inj = inj[:inj.index("\n}\n")]
    assert "if (!mark) return 0;" in inj
    assert "FWL_L7_CFG_MARK" in inj and "FWL_L7_ST_SEALED" in inj

  def test_an_endpoints_zones_held_datagram_records_it_too(self):
    """A QUIC flow has no handshake: its held datagram's copy records
    the way in, pending or guarded."""
    udp = l7park.TC_HELPERS_LINK[
      l7park.TC_HELPERS_LINK.index(
        "static __always_inline int fwl_l7_park_udp("):]
    udp = udp[:udp.index("\n}\n")]
    assert udp.count("fwl_l7_want_hop(ctx, p);\n") == 2
    for copy in udp.split("fwl_l7_copy(")[1:]:
      assert "FWL_L7_KIND" in copy
    before = udp.split("fwl_l7_copy(")
    for part in before[:-1]:
      assert part.rstrip().endswith("fwl_l7_want_hop(ctx, p);")


# --- The BPF, in a namespace of its own ---------------------------------

# The box: lo is where BPF_PROG_TEST_RUN says a frame came in, d0 the
# uplink the main table routes the server's network by, d1 the one an
# input-interface rule picks for what comes in on lo.
NEXT_HOP_0 = "02:aa:00:00:00:01"
NEXT_HOP_1 = "02:aa:00:00:00:02"
SETUP = [
  ["ip", "link", "set", "lo", "up"],
  ["sysctl", "-qw", "net.ipv4.ip_forward=1"],
  ["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"],
  ["ip", "link", "add", "d0", "address", "02:bb:00:00:00:01", "type",
   "dummy"],
  ["ip", "link", "add", "d1", "address", "02:bb:00:00:00:02", "type",
   "dummy"],
  ["ip", "link", "set", "d0", "up"],
  ["ip", "link", "set", "d1", "up"],
  ["ip", "addr", "add", "192.0.2.1/24", "dev", "d0"],
  ["ip", "addr", "add", "203.0.113.1/24", "dev", "d1"],
  ["ip", "-6", "addr", "add", "2001:db8:f0::1/64", "dev", "d1", "nodad"],
  ["ip", "neigh", "replace", "192.0.2.9", "lladdr", NEXT_HOP_0, "dev",
   "d0", "nud", "permanent"],
  ["ip", "neigh", "replace", "203.0.113.9", "lladdr", NEXT_HOP_1, "dev",
   "d1", "nud", "permanent"],
  ["ip", "-6", "neigh", "replace", "2001:db8:f0::9", "lladdr", NEXT_HOP_1,
   "dev", "d1", "nud", "permanent"],
  ["ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.9", "dev",
   "d0"],
  ["ip", "route", "add", "default", "via", "203.0.113.9", "dev", "d1",
   "table", "100"],
  ["ip", "-6", "route", "add", "default", "via", "2001:db8:f0::9", "dev",
   "d1", "table", "100"],
  ["ip", "rule", "add", "iif", "lo", "lookup", "100", "pref", "100"],
  ["ip", "-6", "rule", "add", "iif", "lo", "lookup", "100", "pref", "100"],
]

TWO_UPLINKS = """\
zone lan = [lan]
zone wan = [d0, d1]

@xdp(lan)
redirect to wan
"""


def _mac(text: str) -> bytes:
  return bytes(int(x, 16) for x in text.split(":"))


def _in_netns(fn):
  return bpf_runner.in_private_netns(fn, (), SETUP)


def _uplinks(b) -> None:
  """The wan zone's devmap as fwd fills it: d0, d1."""
  for slot, dev in enumerate(("d0", "d1")):
    b.map_put("fwl_devmap_wan", struct.pack("<I", slot),
              struct.pack("<I", socket.if_nametoindex(dev)))


def _hop(b, c, s, cport, sport=443):
  h = b.hop(c, s, cport, sport)
  return None if h is None else (h.ifindex, h.dmac.hex(":"), h.smac.hex(":"))


@_SKIP_NO_NETNS
class TestRecorded:
  @pytest.mark.parametrize("client,server", [(C4, S4), (C6, S6)])
  def test_a_routed_ack_records_the_iif_rules_link(self, client, server):
    """The main table sends the server's network out of d0; the rule
    for what comes in on lo sends it out of d1, and that is the link
    the handshake's ACK left by, with the next hop's MAC the FIB gave.
    The SYN records nothing: a spoofed flood would churn the map."""
    def run():
      with l7_bench.L7Bench(_src(TWO_UPLINKS)) as b:
        _uplinks(b)
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(client, server, 40000, 443, seq=1, flags="S"))
        after_syn = _hop(b, client, server, 40000)
        act, out = b.run(l7_bench.frame(client, server, 40000, 443, seq=2,
                                        ack=9, flags="A"))
        return (after_syn, act, out[:12].hex(),
                _hop(b, client, server, 40000), socket.if_nametoindex("d1"))
    after_syn, act, macs, hop, d1 = _in_netns(run)
    assert after_syn is None
    assert act == XdpAction.REDIRECT
    assert hop == (d1, NEXT_HOP_1, "02:bb:00:00:00:02")
    # What was recorded is what the frame left with.
    assert macs == (_mac(NEXT_HOP_1) + _mac("02:bb:00:00:00:02")).hex()

  def test_a_pending_flows_ack_writes_it_again_and_its_data_does_not(self):
    def run():
      with l7_bench.L7Bench(_src(TWO_UPLINKS)) as b:
        _uplinks(b)
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S"))
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9, flags="A"))
        first = _hop(b, C4, S4, 40000)
        key = l7_abi.tuple_key(4, C4, S4, 40000, 443)
        b._lib.bpf_map_delete_elem(b._map_fd(l7_abi.HOP_MAP), key)
        gone = _hop(b, C4, S4, 40000)
        act, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9,
                                      flags="A"))
        again = _hop(b, C4, S4, 40000)
        hold, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9,
                                       flags="PA", payload=HELLO))
        return first, gone, act, again, hold, _hop(b, C4, S4, 40000)
    first, gone, act, again, hold, after = _in_netns(run)
    assert first is not None and gone is None
    assert act == XdpAction.REDIRECT and again == first
    # The held copy is dropped, and the record stays for f-l7's send.
    assert hold == XdpAction.DROP and after == first

  def test_a_guarded_copy_leaves_the_record(self):
    def run():
      with l7_bench.L7Bench(_src(TWO_UPLINKS)) as b:
        _uplinks(b)
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S"))
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9, flags="A"))
        b.verdict(C4, S4, 40000, 443, l7_abi.L7_ALLOW, guard=len(HELLO))
        first = _hop(b, C4, S4, 40000)
        act, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9,
                                      flags="PA", payload=HELLO))
        return first, act, _hop(b, C4, S4, 40000)
    first, act, after = _in_netns(run)
    assert first is not None
    assert act == XdpAction.DROP and after == first

  def test_a_flow_handed_to_the_stack_on_a_port_not_written_has_none(
      self):
    """The rules pass the segments up and the port is not one fwd
    wrote: nothing says what a frame turned into its ingress would
    meet, so f-l7 sends through the output path, as before."""
    def run():
      with l7_bench.L7Bench(_src(ROUTED)) as b:
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S"))
        act, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9,
                                      flags="A"))
        return act, _hop(b, C4, S4, 40000)
    assert _in_netns(run) == (XdpAction.PASS, None)

  @pytest.mark.parametrize("mode", ["native", "generic"])
  @pytest.mark.parametrize("client,server", [(C4, S4), (C6, S6)])
  def test_a_flow_handed_to_the_stack_records_its_way_in(self, client,
                                                         server, mode):
    """The port it came in by runs XDP of fwd's, native or generic: the
    record is that port, flagged, with the MACs the segment arrived
    with (the box's as destination, the client's as source), for
    f-l7's frame to enter it as the segment did. The SYN records
    nothing; a redirect of a later segment replaces it, and a pass
    after that brings it back."""
    def run():
      with l7_bench.L7Bench(_src(ROUTED)) as b:
        getattr(b, mode)(1)
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(client, server, 40000, 443, seq=1, flags="S"))
        after_syn = _hop(b, client, server, 40000)
        ack = l7_bench.frame(client, server, 40000, 443, seq=2, ack=9,
                             flags="A")
        act, _ = b.run(ack)
        return after_syn, act, _hop(b, client, server, 40000), ack[:12]
    after_syn, act, hop, macs = _in_netns(run)
    assert after_syn is None and act == XdpAction.PASS
    assert hop == (1 | l7_abi.HOP_INGRESS, macs[:6].hex(":"),
                   macs[6:12].hex(":"))

  def test_a_guarded_flow_handed_to_the_stack_keeps_its_way_in(self):
    def run():
      with l7_bench.L7Bench(_src(ROUTED)) as b:
        b.native(1)
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S"))
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9, flags="A"))
        b.verdict(C4, S4, 40000, 443, l7_abi.L7_ALLOW, guard=len(HELLO))
        first = _hop(b, C4, S4, 40000)
        held, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9,
                                       flags="PA", payload=HELLO))
        after = _hop(b, C4, S4, 40000)
        past, _ = b.run(l7_bench.frame(C4, S4, 40000, 443,
                                       seq=2 + len(HELLO), ack=9,
                                       flags="PA", payload=b"x" * 10))
        return first, held, after, past, _hop(b, C4, S4, 40000)
    first, held, after, past, last = _in_netns(run)
    assert first is not None and first[0] & l7_abi.HOP_INGRESS
    assert held == XdpAction.DROP and after == first
    assert past == XdpAction.PASS and last == first

  def test_a_flood_has_none(self):
    def run():
      with l7_bench.L7Bench(_src(FLOOD)) as b:
        b.map_put("fwl_devmap_wan", struct.pack("<I", 0),
                  struct.pack("<I", socket.if_nametoindex("d0")))
        # A destination no table routes: bridged, flooded to the zone.
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(C4, "100.64.0.1", 40000, 443, seq=1, flags="S"))
        act, _ = b.run(l7_bench.frame(C4, "100.64.0.1", 40000, 443, seq=2,
                                      ack=9, flags="A"))
        return act, _hop(b, C4, "100.64.0.1", 40000)
    act, hop = _in_netns(run)
    assert hop is None

  def test_a_tagged_frame_has_none_and_takes_an_old_one_out(self):
    """A tagged frame is bridged with its tag (`fwl_route_l2`); a frame
    without it on that link would be on another segment."""
    def run():
      with l7_bench.L7Bench(_src(TWO_UPLINKS)) as b:
        _uplinks(b)
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S"))
        b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=9, flags="A"))
        first = _hop(b, C4, S4, 40000)
        act, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=3, ack=9,
                                      flags="A", vlan=7))
        return first, act, _hop(b, C4, S4, 40000)
    first, act, after = _in_netns(run)
    assert first is not None
    assert act == XdpAction.REDIRECT and after is None

  def test_a_flow_not_held_is_not_recorded(self):
    def run():
      with l7_bench.L7Bench(_src(TWO_UPLINKS)) as b:
        _uplinks(b)
        b.run(l7_bench.frame(C4, S4, 40000, 22, seq=1, flags="S"))
        act, _ = b.run(l7_bench.frame(C4, S4, 40000, 22, seq=2, ack=9,
                                      flags="A"))
        return act, _hop(b, C4, S4, 40000, 22)
    assert _in_netns(run) == (XdpAction.REDIRECT, None)


# --- An endpoints zone: the pod's veth, the way in -------------------------

# BPF_PROG_TEST_RUN runs a tc program on loopback: the device the pods'
# @tc_ingress runs on, for the source check and the record alike.
VETH = 1
PODC4, PODC6 = "10.244.0.10", "fd00:244::10"
L7_MARK = 0x2000


def _veth_bench():
  """The node's pods @tc_ingress (its zone checks sources), the pod's
  addresses behind the veth, f-l7's mark written, f-l7 alive."""
  from tests.unit.test_l7_tc import _emit  # noqa: PLC0415
  b = l7_bench.L7Bench(_emit(_node(), "pods", "tc_ingress"))
  value = struct.pack("<III6s6s", VETH, 1234, 0, b"\x02" * 6, b"\x04" * 6)
  b.map_put("fwl_ep_addr4", socket.inet_aton(PODC4), value)
  b.map_put("fwl_ep_addr6", socket.inet_pton(socket.AF_INET6, PODC6), value)
  b.map_put(l7_abi.CFG_MAP, struct.pack("<I", l7_abi.CFG_MARK),
            struct.pack("<Q", L7_MARK))
  b.heartbeat(l7_bench.now_ns())
  return b


@_SKIP_NO_BPF
class TestRecordedAtAVeth:
  @pytest.mark.parametrize("client,server", [(PODC4, S4), (PODC6, S6)])
  def test_the_ack_records_the_veth_flagged_with_its_macs(self, client,
                                                          server):
    """What f-l7's frame is to look like: the pod's own segment entering
    the pod's veth. The SYN records nothing."""
    with _veth_bench() as b:
      b.run_skb(l7_bench.frame(client, server, 40000, 443, seq=1,
                               flags="S"))
      after_syn = _hop(b, client, server, 40000)
      ack = l7_bench.frame(client, server, 40000, 443, seq=2, ack=9,
                           flags="A")
      act, _, _ = b.run_skb(ack)
      hop = _hop(b, client, server, 40000)
    assert after_syn is None and act == XdpAction.PASS
    assert hop == (VETH | l7_abi.HOP_INGRESS, ack[:6].hex(":"),
                   ack[6:12].hex(":"))

  def test_a_held_copy_leaves_the_record(self):
    with _veth_bench() as b:
      b.run_skb(l7_bench.frame(PODC4, S4, 40000, 443, seq=1, flags="S"))
      b.run_skb(l7_bench.frame(PODC4, S4, 40000, 443, seq=2, ack=9,
                               flags="A"))
      first = _hop(b, PODC4, S4, 40000)
      act, _, _ = b.run_skb(l7_bench.frame(PODC4, S4, 40000, 443, seq=2,
                                           ack=9, flags="PA",
                                           payload=HELLO))
      after = _hop(b, PODC4, S4, 40000)
    assert first is not None
    assert act == XdpAction.DROP and after == first

  @pytest.mark.parametrize("client,server", [(PODC4, S4), (PODC6, S6)])
  def test_f_l7s_frame_is_let_by_untouched(self, client, server):
    """The same held bytes, as the guard turns f-l7's frame into the
    veth's ingress: with f-l7's mark it goes to the node's stack as it
    is (counted `sealed`), no copy, no state changed; without it, it is
    the pod's and held. Another mark is not f-l7's."""
    with _veth_bench() as b:
      b.run_skb(l7_bench.frame(client, server, 40000, 443, seq=1,
                               flags="S"))
      data = l7_bench.frame(client, server, 40000, 443, seq=2, ack=9,
                            flags="PA", payload=HELLO)
      before = b.ct(client, server, 40000, 443)
      stats0 = b.stats()
      act, out, mark = b.run_skb(data, mark=L7_MARK)
      events = b.events()
      after = b.ct(client, server, 40000, 443)
      sealed = b.stats()["sealed"] - stats0["sealed"]
      other, _, _ = b.run_skb(data, mark=0x4000)
      held, _, _ = b.run_skb(data)
    assert (act, out, mark) == (XdpAction.PASS, data, L7_MARK)
    assert events == [] and sealed == 1
    assert after == before
    assert other == XdpAction.DROP and held == XdpAction.DROP


# --- QUIC: a held datagram's link -----------------------------------------

# A QUIC v1 Initial's first bytes (long header, type 0): a datagram the
# park guards after an ALLOW. A short header (0x40) passes.
INITIAL = b"\xc0\x00\x00\x00\x01" + bytes(1195)
SHORT = b"\x40" + bytes(60)
UDP = 17


def _quic(text=TWO_UPLINKS, position=0):
  """`text` with a park in the lan block that holds UDP/443 (and TCP):
  what a rule on tls.* naming no protocol holds."""
  import dataclasses  # pylint: disable=import-outside-toplevel
  from tests.unit.test_l7_companion import _cond
  prog = with_park(text, "lan", position)
  hold = _cond("(pkt.proto == tcp or pkt.proto == udp) and "
               "pkt.dst_port in [443]")
  zps = [dataclasses.replace(zp, l7_park=dataclasses.replace(
           zp.l7_park, hold=hold))
         if zp.l7_park is not None else zp for zp in prog.programs]
  return emitter.emit(dataclasses.replace(prog, programs=zps))


class TestQuicText:
  def test_a_held_datagram_goes_through_the_rules_and_is_dropped_after(
      self):
    """There is no handshake of a QUIC flow to learn its link from: the
    held datagram itself goes through the rules (`fwl_l7_hold`), and
    the wrapper records where they sent it, then puts the copy in its
    ring, then drops it."""
    src = _quic()
    assert "#define FWL_L7_UDP 1" in src
    udp = src[src.index("static __always_inline int fwl_l7_park_udp("):]
    udp = udp[:udp.index("\n}\n")]
    assert udp.count("return fwl_l7_hold(") == 2
    assert "fwl_l7_copy(" not in udp
    hold = src[src.index("static __always_inline int fwl_l7_hold("):]
    hold = hold[:hold.index("\n}\n")]
    assert "fwl_l7_want_hop(ctx, p);" in hold and "s->held = len;" in hold
    assert "bpf_ringbuf_output" not in hold
    after = src[src.index("static __always_inline int fwl_l7_after("):]
    after = after[:after.index("\n}\n")]
    # The link first, then the copy, then the drop.
    assert (after.index("fwl_l7_hop_of(ctx, s, act)")
            < after.index("fwl_l7_emit(s, len);")
            < after.index("return XDP_DROP;"))

  def test_an_endpoints_zones_park_has_none_of_it(self):
    files = emitter.emit_bundle(_pods())
    src = next(v for k, v in files.items()
               if k.endswith(".bpf.c") and "fwl_l7_park(" in v
               and 'SEC("tc")' in v)
    for name in ("fwl_l7_hold(", "fwl_l7_fill(", "fwl_l7_emit("):
      assert name not in src


@_SKIP_NO_NETNS
class TestQuicRecorded:
  @pytest.mark.parametrize("client,server", [(C4, S4), (C6, S6)])
  def test_a_pending_datagram_records_the_iif_rules_link(self, client,
                                                         server):
    """The flow's first datagram is held: dropped, its copy in the
    ring, and the link the rules sent it by (the iif rule's uplink, the
    next hop's MAC) on record for f-l7's send."""
    def run():
      with l7_bench.L7Bench(_quic()) as b:
        _uplinks(b)
        b.heartbeat(l7_bench.now_ns())
        act, _ = b.run(l7_bench.datagram(client, server, 40000, 443,
                                         INITIAL))
        evs = b.events()
        e = b.ct(client, server, 40000, 443, UDP)
        return (act, [(ev.kind, ev.proto) for ev in evs],
                e.l7_state if e else None, _hop(b, client, server, 40000),
                socket.if_nametoindex("d1"))
    act, evs, state, hop, d1 = _in_netns(run)
    assert act == XdpAction.DROP
    assert evs == [(l7_abi.KIND_PENDING, UDP)]
    assert state == l7_abi.L7_PENDING
    assert hop == (d1, NEXT_HOP_1, "02:bb:00:00:00:02")

  def test_a_guarded_initial_records_it_and_a_decided_datagram_does_not(
      self):
    """After the ALLOW a short header passes with no map write (the
    guard of a QUIC flow never ends, and a write per packet would be
    the fast path's cost); an Initial is held, by the decided rule's
    action, and its link written again."""
    def run():
      with l7_bench.L7Bench(_quic()) as b:
        _uplinks(b)
        b.heartbeat(l7_bench.now_ns())
        b.run(l7_bench.datagram(C4, S4, 40000, 443, INITIAL))
        b.events()
        b.verdict(C4, S4, 40000, 443, l7_abi.L7_ALLOW, proto=UDP)
        key = l7_abi.tuple_key(4, C4, S4, 40000, 443)
        b._lib.bpf_map_delete_elem(b._map_fd(l7_abi.HOP_MAP), key)
        short, _ = b.run(l7_bench.datagram(C4, S4, 40000, 443, SHORT))
        after_short = _hop(b, C4, S4, 40000)
        guarded, _ = b.run(l7_bench.datagram(C4, S4, 40000, 443, INITIAL))
        return (short, after_short, guarded, _hop(b, C4, S4, 40000),
                [ev.kind for ev in b.events()])
    short, after_short, guarded, hop, kinds = _in_netns(run)
    assert short == XdpAction.REDIRECT and after_short is None
    assert guarded == XdpAction.DROP and hop is not None
    assert kinds == [l7_abi.KIND_GUARD]

  def test_handed_to_the_stack_it_records_its_way_in(self):
    def run():
      with l7_bench.L7Bench(_quic(ROUTED)) as b:
        b.native(1)
        b.heartbeat(l7_bench.now_ns())
        frame = l7_bench.datagram(C4, S4, 40000, 443, INITIAL)
        act, _ = b.run(frame)
        return act, _hop(b, C4, S4, 40000), frame[:12], len(b.events())
    act, hop, macs, n = _in_netns(run)
    assert act == XdpAction.DROP and n == 1
    assert hop == (1 | l7_abi.HOP_INGRESS, macs[:6].hex(":"),
                   macs[6:12].hex(":"))

  def test_dropped_by_the_rules_it_has_no_link_and_still_goes_to_f_l7(
      self):
    """The rules drop it (here every packet): the record is taken out,
    and the copy goes to f-l7 all the same, which decides the flow as
    the policy says."""
    def run():
      with l7_bench.L7Bench(_quic("zone lan = [lan]\n@xdp(lan)\ndrop\n")) \
          as b:
        b.heartbeat(l7_bench.now_ns())
        act, _ = b.run(l7_bench.datagram(C4, S4, 40000, 443, INITIAL))
        return act, _hop(b, C4, S4, 40000), len(b.events())
    assert _in_netns(run) == (XdpAction.DROP, None, 1)

  def test_past_the_copies_nothing_goes_through_the_rules(self):
    def run():
      with l7_bench.L7Bench(_quic()) as b:
        _uplinks(b)
        b.heartbeat(l7_bench.now_ns())
        for _ in range(l7_abi.COPIES_UDP):
          b.run(l7_bench.datagram(C4, S4, 40000, 443, INITIAL))
        key = l7_abi.tuple_key(4, C4, S4, 40000, 443)
        b._lib.bpf_map_delete_elem(b._map_fd(l7_abi.HOP_MAP), key)
        n = len(b.events())
        act, _ = b.run(l7_bench.datagram(C4, S4, 40000, 443, INITIAL))
        return n, act, _hop(b, C4, S4, 40000), len(b.events())
    assert _in_netns(run) == (l7_abi.COPIES_UDP, XdpAction.DROP, None, 0)
