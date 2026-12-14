"""What leaves the box for f-l7 (LAYER7_PHASE1.md milestone 4).

Two things the datapath adds for f-l7's sends. The park asks the FIB,
for every copy, which interface forwarding would leave by, and puts it
in the copy event (`egress_ifindex`): f-l7 sends the flow's segments
out of it with IP_PKTINFO, so a box with policy routes sends them where
it would have forwarded them. And the egress tracker, the one `@tc`
program of a gateway bundle (v0.4 § 6.9), skips a packet carrying the
mark fwd sets on f-l7's raw sockets: those packets have a socket, so
without the mark the tracker would take every re-injected segment for a
flow the box itself started.

Text first, then the BPF (root, in a network namespace of its own:
BPF_PROG_TEST_RUN touches no interface).
"""
import ctypes
import struct

import pytest

from fwl import analyzer, bpf_runner, emitter, l7_abi, l7_bench, parser
from tests.unit.test_l7_park import GATEWAY, with_park

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

MARK = 0x10000000


def _tracker(prog) -> str:
  return emitter.emit_bundle(prog)[emitter.EGRESS_TRACKER_SOURCE]


class TestTheEgressInterface:
  def test_the_copy_asks_the_fib(self):
    src = emitter.emit_bundle(with_park(GATEWAY, "lan", 2))["lan.bpf.c"]
    # The copy is built by `fwl_l7_fill`, at once or for a held
    # datagram after the rules (`fwl_l7_hold`).
    fill = src[src.index("static __always_inline __u32 fwl_l7_fill"):]
    assert "s->ev.egress_ifindex = fwl_l7_egress(ctx, p);" in fill
    copy = src[src.index("static __always_inline void fwl_l7_copy"):]
    assert "fwl_l7_fill(ctx, p, base, kind, zone_id, ifindex, tail)" in copy
    egress = src[src.index("fwl_l7_egress(struct xdp_md *ctx"):]
    egress = egress[:egress.index("\n}\n")]
    # As forwarding asks: from the interface the packet came in on.
    assert "fib.ifindex = ctx->ingress_ifindex;" in egress
    assert "bpf_fib_lookup(ctx, &fib, sizeof(fib), 0)" in egress
    assert "BPF_FIB_LKUP_RET_NO_NEIGH" in egress


class TestTheTrackerSkipsTheMark:
  def test_a_bundle_with_a_park_reads_the_mark(self):
    src = _tracker(with_park(GATEWAY, "lan", 2))
    assert f"#define FWL_L7_CFG_MARK {l7_abi.CFG_MARK}" in src
    assert "fwl_l7_cfg SEC(\".maps\")" in src
    body = src[src.index("int fwl_egress_ct"):]
    # After the socket test, before anything is parsed or written.
    assert (body.index("skb->sk == NULL") < body.index("FWL_L7_CFG_MARK")
            < body.index("skb->data;"))
    assert "(skb->mark & (__u32)*m) == (__u32)*m" in body

  def test_the_cfg_map_is_the_parks(self):
    """Pinned by name with the zone objects' declaration, byte for byte,
    or the tracker would read a map nobody writes."""
    files = emitter.emit_bundle(with_park(GATEWAY, "lan", 2))
    want = emitter._maybe_pin(emitter.l7park.CFG_DECL, True)
    assert want in files[emitter.EGRESS_TRACKER_SOURCE]
    assert want in files["lan.bpf.c"]

  def test_a_bundle_without_a_park_is_unchanged(self):
    prog = analyzer.analyze(parser.parse(GATEWAY))
    src = _tracker(prog)
    assert "fwl_l7" not in src
    assert "L7_MARK_CHECK" not in src
    assert src == emitter.emit_egress_tracker()


def _syn(src="203.0.113.1", dst="198.51.100.9", sport=61000, dport=443):
  return l7_bench.frame(src, dst, sport, dport, seq=100, flags="S")


@_SKIP_NO_BPF
class TestTheTrackerBpf:
  """The tracker loaded beside the park's object, sharing conntrack and
  the cfg map as a bundle's pins make them one."""

  @pytest.fixture
  def bench(self):
    files = emitter.emit_bundle(with_park(GATEWAY, "lan", 2, first="lan"))
    # Unpinned: the objects share their maps by descriptor here, and a
    # pin would land in the bpffs of whoever runs the test.
    zone = emitter.emit(with_park(GATEWAY, "lan", 2, first="lan"))
    tracker = files[emitter.EGRESS_TRACKER_SOURCE].replace(
        "\n  __uint(pinning, LIBBPF_PIN_BY_NAME);", "")
    with l7_bench.L7Bench([zone]) as b:
      compiled = bpf_runner.compile_c(tracker)
      lib = b._lib
      obj = bpf_runner._open_onto(lib, compiled.obj_path, b._objs[0],
                                  l7_bench.SHARED_MAPS)
      try:
        prog = lib.bpf_object__find_program_by_name(obj, b"fwl_egress_ct")
        assert prog
        b.tracker_fd = lib.bpf_program__fd(prog)
        yield b
      finally:
        lib.bpf_object__close(obj)
        compiled.cleanup()

  def _mark(self, bench, value):
    key = struct.pack("<I", l7_abi.CFG_MARK)
    assert bench._update(l7_abi.CFG_MAP, key,
                         struct.pack("<Q", value)) == 0, ctypes.get_errno()

  def test_a_marked_segment_is_not_tracked(self, bench):
    self._mark(bench, MARK)
    bpf_runner.bpf_prog_test_run_mark(bench.tracker_fd, _syn(), MARK)
    assert bench.ct("203.0.113.1", "198.51.100.9", 61000, 443) is None

  def test_other_bits_beside_the_mark_do_not_matter(self, bench):
    self._mark(bench, MARK)
    bpf_runner.bpf_prog_test_run_mark(bench.tracker_fd, _syn(), MARK | 0x5)
    assert bench.ct("203.0.113.1", "198.51.100.9", 61000, 443) is None

  def test_the_boxs_own_flow_is_tracked(self, bench):
    """The control: the same segment without the mark is the box's."""
    self._mark(bench, MARK)
    bpf_runner.bpf_prog_test_run_mark(bench.tracker_fd, _syn(), 0x5)
    assert bench.ct("203.0.113.1", "198.51.100.9", 61000, 443) is not None

  def test_no_mark_written_skips_nothing(self, bench):
    """Until fwd writes the mark, nothing reads as f-l7's."""
    bpf_runner.bpf_prog_test_run_mark(bench.tracker_fd, _syn(), MARK)
    assert bench.ct("203.0.113.1", "198.51.100.9", 61000, 443) is not None

  def test_a_marked_segment_does_not_refresh(self, bench):
    self._mark(bench, MARK)
    v = l7_abi.CtValue(last_seen_ns=5, packets=1, l7_base=0, state=1,
                       l7_state=0, l7_guard=0, l7_copies=0, l7_rule=0xFF)
    bench.ct_put("203.0.113.1", "198.51.100.9", 61000, 443, v)
    bpf_runner.bpf_prog_test_run_mark(bench.tracker_fd, _syn(), MARK)
    after = bench.ct("203.0.113.1", "198.51.100.9", 61000, 443)
    assert (after.last_seen_ns, after.packets) == (5, 1)
    bpf_runner.bpf_prog_test_run_mark(bench.tracker_fd, _syn(), 0)
    after = bench.ct("203.0.113.1", "198.51.100.9", 61000, 443)
    assert after.packets == 2
