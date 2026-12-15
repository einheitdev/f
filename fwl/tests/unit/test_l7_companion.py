"""The Layer 7 park's tc ingress companion (LAYER7_PHASE1.md milestone 7).

Four parts. What the emitter writes, read as text: the companion's
object and its place in the bundle and the manifest, the park's
redirect notes and the wrapper around its entry, and nothing of it in
a unit without a park. The tag's layout against its C. The XDP half
with BPF_PROG_TEST_RUN: where a Fast Open SYN's forward is handed over,
and the client's RST sent back by XDP_TX where the companion is not
used. Then both halves on real interfaces (`l7_companion_bench`):
the strip's checksums in both families, from raw frames and from a
client's own stack (CHECKSUM_PARTIAL), to the stack and by redirect;
the two RSTs' tuples and sequence numbers, through a masquerade too;
a tagged segment with no companion dropped; and planted defects, each
of which must turn a case red. The BPF parts need root and skip
without it; run them as root in namespaces of their own (`sudo unshare
-n -m` with a private bpffs).
"""
import ctypes
import dataclasses
import json
import socket
import struct

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, l7_abi, l7_bench
from fwl import l7_companion, l7park, parser
from fwl import l7_companion_bench as cb
from fwl.interpreter import XdpAction

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")
_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs CAP_SYS_ADMIN and CAP_NET_ADMIN for its namespaces")

HOLD = "pkt.proto == tcp and pkt.dst_port in [80, 443]"


def _cond(text: str) -> ast.Condition:
  prog = analyzer.analyze(parser.parse(f"@xdp(x)\nallow if {text}\n"))
  return prog.programs[0].rules[0].condition


def with_park(source: str, zone: str, position: int,
              fail_open: bool = False) -> ast.Program:
  """`source` analysed, with a park in `zone`'s block at `position`."""
  prog = analyzer.analyze(parser.parse(source))
  park = ast.L7Park(position=position, hold=_cond(HOLD),
                    fail_open=fail_open)
  zps = [dataclasses.replace(zp, l7_park=park) if zp.zone_name == zone
         else zp for zp in prog.programs]
  return dataclasses.replace(prog, programs=zps)


# To the stack: the client's port and the server's are the box's
# veths, so the kernel forwards what XDP passes.
ROUTED = "@xdp(lan)\nallow\n"
REDIRECT = """\
zone lan = [lan]
zone wan = [wan]

@xdp(lan)
redirect to wan
"""
MASQ = """\
zone lan = [lan]
zone wan = [wan]

@xdp(lan)
masquerade
redirect to wan
"""
FLOOD = """\
zone lan = [lan]
zone wan = [wan0, wan1]

@xdp(lan)
redirect to wan
"""
GATEWAY = MASQ + """
@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""

HELLO = b"\x16\x03\x01" + bytes(range(256)) * 3
# A Fast Open SYN's data: odd, and longer than two of the companion's
# chunks (`l7_companion.CHUNK`), within a 1,500-byte MTU.
TFO_DATA = (b"\x16\x03\x01" + bytes(range(256)) * 6)[:1301]
# MSS 1460, SACK permitted, timestamps, a NOP, window scale 7: what a
# Linux SYN carries.
SYN_OPTIONS = (b"\x02\x04\x05\xb4\x04\x02\x08\x0a\x00\x00\x00\x01\x00\x00"
               b"\x00\x00\x01\x03\x03\x07")


def _main(src: str) -> str:
  return src[src.find("int fwl_prog" + l7park.BODY_SUFFIX):]


# --- What the emitter writes ---------------------------------------------


class TestTheSource:
  def test_the_companion_is_a_tc_program_on_the_parks_maps(self):
    src = emitter.emit_l7_companion("lan")
    assert 'SEC("tc")\nint fwl_l7_tc(struct __sk_buff *skb)' in src
    decls = {d.name: d for d in emitter._scan_map_decls(src)}
    assert decls[l7_abi.CFG_MAP].pinned and decls[l7_abi.STATS_MAP].pinned
    assert not decls[l7_abi.TC_SCRATCH_MAP].pinned
    assert set(decls) == {l7_abi.CFG_MAP, l7_abi.STATS_MAP,
                          l7_abi.TC_SCRATCH_MAP}
    for helper in ("bpf_skb_change_tail", "bpf_l4_csum_replace",
                   "BPF_F_PSEUDO_HDR", "bpf_clone_redirect",
                   "bpf_fib_lookup"):
      assert helper in src, helper

  def test_unpinned_for_a_single_object(self):
    src = emitter.emit_l7_companion("lan", pinned=False)
    assert "LIBBPF_PIN_BY_NAME" not in src

  def test_the_park_notes_its_redirects_and_is_wrapped(self):
    src = emitter.emit(with_park(REDIRECT, "lan", 0))
    note = src.index("fwl_l7_note(&fwl_devmap_wan, _rs, 0);")
    assert note < src.index("return bpf_redirect_map(&fwl_devmap_wan, _rs,")
    assert "fwl_l7_note(&fwl_devmap_wan, 0, 0);" in src
    assert ("int fwl_prog(struct xdp_md *ctx) {\n"
            "  if (fwl_l7_sealed(ctx)) return XDP_PASS;\n"
            "  return fwl_l7_after(ctx, fwl_prog_l7(ctx));\n}") in src

  def test_the_flood_is_noted_as_one(self):
    src = emitter.emit(with_park(FLOOD, "lan", 0))
    assert ("fwl_l7_note(&fwl_devmap_wan, 0, BPF_F_BROADCAST | "
            "BPF_F_EXCLUDE_INGRESS);") in src

  def test_an_object_without_a_park_is_not_wrapped(self):
    files = emitter.emit_bundle(with_park(GATEWAY, "lan", 1))
    wan = files["wan.bpf.c"]
    assert "return fwl_l7_after(ctx, fwl_prog" not in wan
    assert "fwl_l7_note(&" not in wan

  def test_a_reject_is_answered_before_the_wrapper_looks(self):
    """The counter and a reject see the SYN as it arrived; the wrapper
    is outermost."""
    src = emitter.emit(with_park(
      "@xdp(lan)\nreject if pkt.proto == tcp and pkt.dst_port == 81\n"
      "allow\n", "lan", 0))
    assert src.index("fwl_prog_rj(struct xdp_md") < src.index(
      "int fwl_prog_l7(struct xdp_md")
    assert "int r = fwl_prog_rj(ctx);" in src


class TestTheBundle:
  def test_one_companion_per_holding_zone(self):
    files = emitter.emit_bundle(with_park(GATEWAY, "lan", 1))
    assert l7_companion.source_name("lan") in files
    assert l7_companion.source_name("wan") not in files

  def test_none_without_a_park(self):
    files = emitter.emit_bundle(
      analyzer.analyze(parser.parse(GATEWAY)))
    assert not any(n.endswith(".l7tc.bpf.c") for n in files)

  def test_the_manifest_names_it(self, tmp_path):
    from fwl import cli
    cli._emit_bundle_dir(with_park(GATEWAY, "lan", 1), tmp_path)
    m = json.loads((tmp_path / "manifest.json").read_text())
    comp = m["l7"]["companions"]
    assert set(comp) == {"lan"}
    assert comp["lan"]["program"] == "fwl_l7_tc"
    assert comp["lan"]["source"] == "lan.l7tc.bpf.c"
    if bpf_runner.shutil.which("clang"):
      assert comp["lan"]["object"] == "lan.l7tc.bpf.o"
      assert (tmp_path / "lan.l7tc.bpf.o").exists()


class TestTheTag:
  def test_its_layout_is_the_c_structs(self):
    class Meta(ctypes.Structure):
      _fields_ = [("magic", ctypes.c_uint32), ("kind", ctypes.c_uint8),
                  ("family", ctypes.c_uint8), ("l3_len", ctypes.c_uint16),
                  ("l4_off", ctypes.c_uint16), ("pad", ctypes.c_uint16),
                  ("ifindex", ctypes.c_uint32), ("base", ctypes.c_uint32),
                  ("wire_saddr", ctypes.c_uint32),
                  ("wire_daddr", ctypes.c_uint32),
                  ("wire_sport", ctypes.c_uint16),
                  ("wire_dport", ctypes.c_uint16)]
    # The C struct names the same fields in the same order.
    body = l7_abi.C_STRUCTS.split("struct fwl_l7_meta {")[1].split("};")[0]
    assert [line.split()[-1].rstrip(";") for line in body.split("\n")
            if line.strip()] == [f for f, _ in Meta._fields_]
    assert ctypes.sizeof(Meta) == l7_abi.META_SIZE == 32
    for name, off in l7_abi.META_OFFSETS.items():
      assert getattr(Meta, name).offset == off, name

  def test_it_decodes(self):
    raw = struct.pack(l7_abi.META_FORMAT, l7_abi.META_MAGIC,
                      l7_abi.META_RESET, 4, 0x2800, 20, 0, 0, 77,
                      socket.inet_aton("10.0.0.2"),
                      socket.inet_aton("198.51.100.7"), 0x409C, 0xBB01)
    m = l7_abi.decode_meta(raw)
    assert (m.kind, m.l3_len, m.base) == (l7_abi.META_RESET, 40, 77)
    assert (m.wire_saddr, m.wire_daddr, m.wire_sport, m.wire_dport) == (
      "10.0.0.2", "198.51.100.7", 40000, 443)
    with pytest.raises(l7_abi.L7AbiError):
      l7_abi.decode_meta(raw[:31])
    with pytest.raises(l7_abi.L7AbiError):
      l7_abi.decode_meta(b"\0" * 32)

  def test_the_c_names_its_constants(self):
    d = l7_abi.c_defines()
    assert f"#define FWL_L7_META_MAGIC 0x{l7_abi.META_MAGIC:08X}u" in d
    assert "#define FWL_L7_META_POISON 0xFFFF" in d


# --- The XDP half, by BPF_PROG_TEST_RUN ----------------------------------

C4, S4 = "10.0.0.2", "198.51.100.7"
C6, S6 = "2001:db8:1::2", "2001:db8:2::7"


@_SKIP_NO_BPF
class TestTheHandOver:
  def test_a_redirected_fast_open_syn_names_its_port(self):
    """`redirect to wan` with nothing routed: the bridged forward's
    port (devmap slot 0) goes into the tag, for the companion's
    bpf_redirect."""
    with l7_bench.L7Bench(emitter.emit(with_park(REDIRECT, "lan", 0))) as b:
      b.map_put("fwl_devmap_wan", struct.pack("<I", 0), struct.pack("<I", 1))
      s0 = b.stats()
      act, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S",
                                    payload=HELLO))
      assert act == XdpAction.PASS
      assert (b.meta.kind, b.meta.ifindex) == (l7_abi.META_STRIP, 1)
      assert b.stats()["tfo_strip"] == s0["tfo_strip"] + 1
      # A plain SYN is redirected as it always was.
      act, _ = b.run(l7_bench.frame(C4, S4, 40001, 443, seq=1, flags="S"))
      assert act == XdpAction.REDIRECT and b.meta is None

  def test_a_flood_cannot_be_handed_over(self):
    """A bridged frame into a zone of two ports is flooded; the
    companion sends to one port, so the SYN is dropped and the client
    sends a plain one."""
    with l7_bench.L7Bench(emitter.emit(with_park(FLOOD, "lan", 0))) as b:
      b.map_put("fwl_devmap_wan", struct.pack("<I", 0), struct.pack("<I", 1))
      s0 = b.stats()
      act, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S",
                                    payload=HELLO))
      assert act == XdpAction.DROP and b.meta is None
      assert b.stats()["tfo_drop"] == s0["tfo_drop"] + 1

  def test_a_dropped_fast_open_syn_stays_dropped(self):
    src = emitter.emit(with_park(
      "@xdp(lan)\ndrop if pkt.src_ip in [10.0.0.0/24]\nallow\n", "lan", 1))
    with l7_bench.L7Bench(src) as b:
      act, _ = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S",
                                    payload=HELLO))
      assert act == XdpAction.DROP and b.meta is None

  @pytest.mark.parametrize("kw,family", [
    ({"ip_options": b"\x01\x01\x01\x00"}, 4),
    ({"ext": ("hbh",)}, 6),
    ({"ext": ("hbh",), "vlan": 7}, 6),
  ])
  def test_a_shape_the_companion_does_not_rewrite(self, kw, family):
    """IPv4 options or IPv6 extension headers: the client's RST goes
    back from XDP (XDP_TX), built as f-l7 builds it, every header
    fresh, any tag kept."""
    c, s = (C4, S4) if family == 4 else (C6, S6)
    with l7_bench.L7Bench(emitter.emit(with_park(ROUTED, "lan", 0))) as b:
      b.run(l7_bench.frame(c, s, 40000, 443, seq=1, flags="S", **kw))
      act, out = b.run(l7_bench.frame(c, s, 40000, 443, seq=2, ack=9001,
                                      flags="PA", payload=HELLO, **kw))
      assert act == XdpAction.TX and b.meta is None
      if "vlan" in kw:
        assert out[12:16] == struct.pack("!HH", 0x8100, 7)
        out = out[:12] + out[16:]
      got = cb.decode(out)
      assert (got.eth_dst, got.eth_src) == ("02:00:00:00:00:01",
                                            "02:00:00:00:00:02")
      assert (got.src, got.dst, got.sport, got.dport) == (s, c, 443, 40000)
      assert (got.seq, got.ack, got.flags, got.window) == (9001, 0, 0x04, 0)
      assert (got.ttl, got.options, got.payload) == (64, b"", b"")
      assert got.ip_csum_ok and got.tcp_csum_ok
      assert b.stats()["reset_tx"] == 1

  def test_the_tx_rst_comes_from_the_tuple_the_client_sent_to(self):
    with l7_bench.L7Bench(emitter.emit(with_park(MASQ, "lan", 1))) as b:
      b.map_put("fwl_nat_cfg", struct.pack("<I", 0),
                socket.inet_aton(cb.BOX_WAN4))
      b.map_put("fwl_devmap_wan", struct.pack("<I", 0), struct.pack("<I", 1))
      opts = {"ip_options": b"\x01\x01\x01\x00"}
      b.run(l7_bench.frame(C4, S4, 40000, 443, seq=1, flags="S", **opts))
      act, out = b.run(l7_bench.frame(C4, S4, 40000, 443, seq=2, ack=7,
                                      flags="PA", payload=HELLO, **opts))
      assert act == XdpAction.TX
      got = cb.decode(out)
      assert (got.src, got.dst, got.sport, got.dport) == (S4, C4, 443, 40000)
      assert got.seq == 7 and got.tcp_csum_ok and got.ip_csum_ok


# --- Both halves, on real interfaces --------------------------------------


def _bench(policy, position=0, *, mode="native", companion=True,
           masq=None):
  src = emitter.emit(with_park(policy, "lan", position))
  tc = emitter.emit_l7_companion("lan", pinned=False) if companion else None
  return cb.CompanionBench(src, tc, mode=mode, masq_addr=masq)


def _ends(family):
  return ((cb.CLIENT4, cb.SERVER4) if family == 4 else
          (cb.CLIENT6, cb.SERVER6))


def _tfo_syn(family, cport, seq=1000, payload=TFO_DATA):
  c, s = _ends(family)
  frame = l7_bench.frame(c, s, cport, 443, seq=seq, flags="S",
                         payload=payload, doff_words=10)
  # `frame` writes zero options for doff 10: put a SYN's in, checksum
  # and all.
  l3 = 14 + (20 if family == 4 else 40)
  frame = frame[:l3 + 20] + SYN_OPTIONS + frame[l3 + 40:]
  return _fix_tcp_csum(frame, family)


def _fix_tcp_csum(frame, family):
  l3 = 14
  if family == 4:
    ip_len = struct.unpack("!H", frame[l3 + 2:l3 + 4])[0]
    seg = frame[l3 + 20:l3 + ip_len]
    pseudo = frame[l3 + 12:l3 + 20] + struct.pack("!BBH", 0, 6, len(seg))
    start = l3 + 20
  else:
    plen = struct.unpack("!H", frame[l3 + 4:l3 + 6])[0]
    seg = frame[l3 + 40:l3 + 40 + plen]
    pseudo = frame[l3 + 8:l3 + 40] + struct.pack("!IxxxB", len(seg), 6)
    start = l3 + 40
  seg = seg[:16] + b"\0\0" + seg[18:]
  ck = (~cb._sum16(pseudo + seg)) & 0xFFFF
  return (frame[:start] + seg[:16] + struct.pack("!H", ck) + seg[18:]
          + frame[start + len(seg):])


def _syn_at(segs, cport):
  return [g for g in segs if g.flags & 0x02 and g.sport == cport]


def _strip_case(policy, family, mode, *, cport=40100, ttl=63):
  """A Fast Open SYN from a raw frame: at the server, the SYN with its
  options, no data, lengths and checksums right."""
  with _bench(policy, mode=mode) as b:
    b.drain()
    b.send(_tfo_syn(family, cport))
    syns = _syn_at(b.captured("srv"), cport)
    assert len(syns) == 1, syns
    g = syns[0]
    assert (g.payload, g.options, g.seq) == (b"", SYN_OPTIONS, 1000)
    assert g.ip_len == (20 if family == 4 else 40) + 40
    assert g.ip_csum_ok and g.tcp_csum_ok, g
    assert g.ttl == ttl
    st = b.park.stats()
    assert (st["tfo_strip"], st["tc_strip"], st["tc_fail"]) == (1, 1, 0), st
    return g


def _reset_case(policy, family, mode, *, position=0, masq=None,
                cport=40200):
  """A pending flow's data with f-l7 gone: a RST at the server from
  the tuple as routed, at the client's first data byte; a RST at the
  client from the tuple it sent to, at what it acknowledged."""
  c, s = _ends(family)
  with _bench(policy, position, mode=mode, masq=masq) as b:
    b.drain()
    b.send(l7_bench.frame(c, s, cport, 443, seq=1000, flags="S"))
    b.captured("srv")
    b.send(l7_bench.frame(c, s, cport, 443, seq=1001, ack=5001, flags="PA",
                          payload=HELLO))
    # RST alone: the server's own stack answers the handshake's SYN with
    # RST and ACK, as nothing listens there.
    at_srv = [g for g in b.captured("srv") if g.flags == 0x04]
    at_cli = [g for g in b.captured("cli") if g.flags == 0x04]
    return b.park.stats(), at_srv, at_cli


@_SKIP_NO_NETNS
class TestTheStrip:
  @pytest.mark.parametrize("mode", ["native", "generic"])
  @pytest.mark.parametrize("family", [4, 6])
  def test_to_the_stack(self, family, mode):
    _strip_case(ROUTED, family, mode)

  @pytest.mark.parametrize("mode", ["native", "generic"])
  def test_by_the_redirect(self, mode):
    """XDP routed it (MACs, TTL); the companion sends it where XDP
    would have, after the strip."""
    g = _strip_case(REDIRECT, 4, mode)
    assert (g.eth_src, g.eth_dst) == (cb.MAC_WAN, cb.MAC_SRV)

  def test_through_a_masquerade(self):
    with _bench(MASQ, 1, masq=cb.BOX_WAN4) as b:
      b.drain()
      b.send(_tfo_syn(4, 40150))
      syns = [g for g in b.captured("srv") if g.flags & 0x02]
      assert len(syns) == 1 and syns[0].src == cb.BOX_WAN4
      assert syns[0].payload == b"" and syns[0].tcp_csum_ok
      assert syns[0].ip_csum_ok

  @pytest.mark.parametrize("family", [4, 6])
  def test_from_a_clients_own_stack(self, family):
    """The client's TCP leaves the checksum to the device: the SYN
    arrives CHECKSUM_PARTIAL, and must leave with a sum the box's port
    completes right."""
    with _bench(ROUTED) as b:
      b.client_sysctl("net/ipv4/tcp_fastopen", "1")
      b.drain()
      s = b.fast_open(family, 443, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
      try:
        syns = [g for g in b.captured("srv") if g.flags & 0x02]
      finally:
        s.close()
      assert syns, "no SYN reached the server"
      assert syns[0].payload == b"", syns[0]
      assert syns[0].tcp_csum_ok and syns[0].ip_csum_ok, syns[0]
      assert b.park.stats()["tc_strip"] >= 1

  def test_without_a_companion_the_stack_drops_it(self):
    """The tag nobody answered: the poisoned length makes the stack
    drop the SYN instead of forwarding its data unseen."""
    with _bench(ROUTED, companion=False) as b:
      b.drain()
      b.send(_tfo_syn(4, 40160))
      assert not _syn_at(b.captured("srv"), 40160)
      b.send(l7_bench.frame(cb.CLIENT4, cb.SERVER4, 40161, 443, seq=1,
                            flags="S"))
      assert _syn_at(b.captured("srv"), 40161), "the control SYN"

  def test_untagged_segments_pass_untouched(self):
    with _bench(ROUTED) as b:
      b.park.heartbeat(l7_bench.now_ns())
      b.drain()
      b.send(l7_bench.frame(cb.CLIENT4, cb.SERVER4, 40170, 22, seq=1,
                            flags="PA", payload=b"ssh"))
      got = b.captured("srv")
      assert [g.payload for g in got] == [b"ssh"]
      assert b.park.stats()["tc_fail"] == 0


@_SKIP_NO_NETNS
class TestTheResets:
  @pytest.mark.parametrize("mode", ["native", "generic"])
  @pytest.mark.parametrize("family", [4, 6])
  def test_both_sides_at_exact_sequence_numbers(self, family, mode):
    c, s = _ends(family)
    stats, at_srv, at_cli = _reset_case(ROUTED, family, mode)
    assert len(at_srv) == 1 and len(at_cli) == 1, (at_srv, at_cli)
    srv, cli = at_srv[0], at_cli[0]
    assert (srv.src, srv.dst, srv.sport, srv.dport) == (c, s, 40200, 443)
    assert (srv.seq, srv.ack, srv.flags) == (1001, 0, 0x04)
    assert (srv.eth_src, srv.eth_dst) == (cb.MAC_WAN, cb.MAC_SRV)
    assert (cli.src, cli.dst, cli.sport, cli.dport) == (s, c, 443, 40200)
    assert (cli.seq, cli.ack, cli.flags) == (5001, 0, 0x04)
    assert (cli.eth_src, cli.eth_dst) == (cb.MAC_LAN, cb.MAC_CLI)
    for g in (srv, cli):
      assert (g.ttl, g.window, g.options, g.payload) == (64, 0, b"", b"")
      assert g.ip_csum_ok and g.tcp_csum_ok, g
    assert (stats["reset_up"], stats["tc_rst_server"],
            stats["tc_rst_client"], stats["tc_fail"]) == (1, 1, 1, 0)

  def test_through_a_masquerade(self):
    """The server's RST from the masqueraded tuple, the client's from
    the one it sent to."""
    stats, at_srv, at_cli = _reset_case(MASQ, 4, "native", position=1,
                                        masq=cb.BOX_WAN4, cport=40210)
    assert len(at_srv) == 1 and len(at_cli) == 1, (at_srv, at_cli)
    assert (at_srv[0].src, at_srv[0].dst, at_srv[0].seq) == (
      cb.BOX_WAN4, cb.SERVER4, 1001)
    assert at_srv[0].tcp_csum_ok and at_srv[0].ip_csum_ok
    cli = at_cli[0]
    assert (cli.src, cli.dst, cli.sport, cli.dport, cli.seq) == (
      cb.SERVER4, cb.CLIENT4, 443, 40210, 5001)
    assert cli.tcp_csum_ok and cli.ip_csum_ok

  def test_without_a_companion_nothing_answers_and_nothing_passes(self):
    with _bench(ROUTED, companion=False) as b:
      b.drain()
      b.send(l7_bench.frame(cb.CLIENT4, cb.SERVER4, 40220, 443, seq=1000,
                            flags="S"))
      b.captured("srv")
      b.send(l7_bench.frame(cb.CLIENT4, cb.SERVER4, 40220, 443, seq=1001,
                            ack=5001, flags="PA", payload=HELLO))
      at_srv = b.captured("srv")
      at_cli = [g for g in b.captured("cli") if g.flags == 0x04]
    assert at_srv == [] and at_cli == []


# --- Planted defects --------------------------------------------------------

_DEFECTS = {
  "the pseudo-header keeps the old length": (
    "if (bpf_l4_csum_replace(skb, csum, bpf_htons(g->tcp_len),\n"
    "                            bpf_htons(keep), BPF_F_PSEUDO_HDR | 2))",
    "if (0)"),
  "IPv6's pseudo-header keeps the old length": (
    "if (bpf_l4_csum_replace(skb, csum, bpf_htonl(g->tcp_len),\n"
    "                            bpf_htonl(keep), BPF_F_PSEUDO_HDR | 4))",
    "if (0)"),
  "the data stays on the SYN": (
    "if (fwl_l7_tc_cut(skb, &g, g.doff)) {",
    "if (fwl_l7_tc_cut(skb, &g, g.tcp_len)) {"),
  "the strip ignores the redirect": (
    "  if (!m.ifindex) return FWL_TC_ACT_OK;", "  return FWL_TC_ACT_OK;"),
  "the server's RST a byte late": (
    "bpf_htonl(m->base), b) == 0)", "bpf_htonl(m->base + 1), b) == 0)"),
  "the client's RST from the routed tuple": (
    "  if (m->wire_saddr || m->wire_daddr) {", "  if (0) {"),
  "no RST to the client": (
    "  if (bpf_clone_redirect(skb, skb->ifindex, 0)) return -1;",
    "  return -1;"),
}


def _defect_cases():
  _strip_case(ROUTED, 6, "native")
  _strip_case(REDIRECT, 4, "native")
  stats, at_srv, at_cli = _reset_case(ROUTED, 4, "native")
  assert at_srv[0].seq == 1001 and len(at_cli) == 1, (at_srv, at_cli)
  stats, at_srv, at_cli = _reset_case(MASQ, 4, "native", position=1,
                                      masq=cb.BOX_WAN4, cport=40210)
  assert len(at_cli) == 1 and at_cli[0].src == cb.SERVER4, at_cli
  assert at_cli[0].dst == cb.CLIENT4


@_SKIP_NO_NETNS
class TestVacuity:
  def test_the_cases_pass_as_built(self):
    _defect_cases()

  @pytest.mark.parametrize("defect", sorted(_DEFECTS))
  def test_a_planted_defect_fails_them(self, defect, monkeypatch):
    old, new = _DEFECTS[defect]
    assert old in l7_companion.PROGRAM_C, defect
    monkeypatch.setattr(l7_companion, "PROGRAM_C",
                        l7_companion.PROGRAM_C.replace(old, new))
    with pytest.raises(AssertionError):
      _defect_cases()
