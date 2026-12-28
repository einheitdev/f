"""The box's own connection into the tunnel, failed closed on real devices.

A tunnel zone's @tc_egress holds the box's own connections to other
nodes' pods (FWL_V04_SPEC.md § "The box's own connections: the park at
`@tc_egress`"). With f-l7 gone the park resets both ends of a held
flow: the server's RST out of the device, where it meets the device's
@tc_egress again and is given its key (it carries f-l7's mark), and the
box's socket's into the device's ingress, where it has no key and the
tunnel zone's @tc_ingress would refuse it (`no_key`) but for
`fwl_tun_own_rst`. `BPF_PROG_TEST_RUN` shows neither: its skb has no
device to re-enter and no key to lack. So in network namespaces of its
own this builds a node with a collect_md VXLAN device over an underlay
veth to a peer, which owns the other node's address and the pod's,
attaches the zone's two objects to the device (tcx), connects from the
node to the pod's server and writes a hello, and reads what each end
saw:

  * the node's socket is reset at once, and the server's accepted
    connection too, which never reads a byte of the hello;
  * the park counted both RSTs and the device refused nothing;
  * planted: the @tc_ingress object of a zone that holds nothing (no
    `fwl_tun_own_rst`) refuses the RST as `no_key`, and the node's
    socket is left waiting;
  * a frame from the peer whose outer packet this node's underlay gave
    f-l7's mark (kept through the decapsulation, in one namespace) is
    not taken for f's RST: it has its key, and a spoofed inner source
    is still refused (`bad_source`); planted, a check of the mark
    alone lets it by uncounted.

Needs root (CONTRIBUTING.md, "Tests that need root").
"""
import ctypes
import json
import os
import re
import select
import socket
import struct
import time

import pytest

from fwl import analyzer, bpf_runner, emitter, l7_abi, parser
from fwl import l7_bench
from fwl import l7_companion_bench as cb

_SKIP = pytest.mark.skipif(
  not (bpf_runner._can_load_bpf() and bpf_runner.can_build_netns()),
  reason="needs root for BPF and network namespaces")

MARK = 0x10000000
NODE, PEER = "10.255.255.1", "10.255.255.2"
POD = "10.244.1.10"
MAC, PEER_MAC = "0a:fe:00:00:03:00", "0a:fe:00:00:03:01"
_BPF_TCX_INGRESS, _BPF_TCX_EGRESS = 46, 47

POLICY = """\
table nodes {
  kind = cidr4
  value = ipv4
  max = 16
  source = "/var/lib/f/tables/nodes.txt"
  writable = true
}
table blocked { kind = fqdn max = 16 source = "/var/lib/f/tables/b.txt" }
endpoints pods
endpoints overlay { tunnel = nodes }

@tc_ingress(overlay)
redirect to pods

@tc_egress(overlay)
EGRESS
"""

HOLDS = "drop if pkt.dst_port == 443 and tls.sni in blocked\nallow\n"

# The node map: this node's pods and address, and the peer's.
NODES = {"10.244.0.0/24": NODE, f"{NODE}/32": NODE,
         "10.244.1.0/24": PEER, f"{PEER}/32": PEER}


def _objects(egress):
  """The overlay zone's (@tc_egress, @tc_ingress) C."""
  program = analyzer.analyze(parser.parse(POLICY.replace("EGRESS", egress)))
  files = emitter.emit_bundle(program)
  return (files["overlay.tc_egress.bpf.c"],
          files["overlay.tc_ingress.bpf.c"])


def _nodes_key_value(prefix, addr):
  net, plen = prefix.split("/")
  key = struct.pack("<I", int(plen)) + socket.inet_aton(net)
  return key, struct.pack("<I", struct.unpack("!I", socket.inet_aton(
    addr))[0])


def _build(peer):
  """The node's underlay and VXLAN device, and the peer's."""
  cb._sh("ip", "link", "set", "lo", "up")
  cb._sh("ip", "link", "add", "u0", "type", "veth", "peer", "name", "u1",
         "netns", str(peer.pid))
  cb._sh("ip", "addr", "add", f"{NODE}/24", "dev", "u0")
  cb._sh("ip", "link", "set", "u0", "up")
  cb._sh("ip", "link", "add", "vx0", "address", MAC, "type", "vxlan",
         "external", "dstport", "8472", "nolearning")
  cb._sh("ip", "link", "set", "vx0", "arp", "off", "up")
  cb._sh("ip", "route", "add", "10.244.1.0/24", "dev", "vx0", "src", NODE)
  # The peer's device is no tunnel zone, which would take any inner
  # frame as its own: the frame is addressed to it.
  cb._sh("ip", "neigh", "replace", POD, "lladdr", PEER_MAC, "dev", "vx0")

  def inside():
    cb._sh("ip", "link", "set", "lo", "up")
    cb._sh("ip", "addr", "add", f"{PEER}/24", "dev", "u1")
    cb._sh("ip", "link", "set", "u1", "up")
    cb._sh("ip", "addr", "add", f"{POD}/32", "dev", "lo")
    # The node's own packets carry remote-node (2) as their identity.
    cb._sh("ip", "link", "add", "vx1", "address", PEER_MAC, "type", "vxlan",
           "id", "2", "local", PEER, "dstport", "8472", "nolearning")
    cb._sh("ip", "link", "set", "vx1", "up")
    for k in ("all", "default", "u1", "vx1", "lo"):
      cb._sysctl(f"net/ipv4/conf/{k}/rp_filter", "0")
  peer.enter(inside)
  for k in ("all", "default", "u0", "vx0", "lo"):
    cb._sysctl(f"net/ipv4/conf/{k}/rp_filter", "0")
  return socket.if_nametoindex("vx0")


def _child(egress_src, ingress_src):
  """Runs in a network namespace of its own; the outcome as a dict."""
  peer = cb.Peer()
  try:
    ifindex = _build(peer)
    out = {}
    with l7_bench.L7Bench([egress_src, ingress_src]) as b:
      lib = b._lib
      lib.bpf_prog_attach_opts.restype = ctypes.c_int
      lib.bpf_prog_attach_opts.argtypes = [ctypes.c_int, ctypes.c_int,
                                           ctypes.c_int, ctypes.c_void_p]
      for prefix, addr in NODES.items():
        k, v = _nodes_key_value(prefix, addr)
        b.map_put(_node_map(egress_src), k, v)
      if b.has_map(l7_abi.CFG_MAP):
        b.map_put(l7_abi.CFG_MAP, struct.pack("<I", l7_abi.CFG_MARK),
                  struct.pack("<Q", MARK))
      for obj, how in ((0, _BPF_TCX_EGRESS), (1, _BPF_TCX_INGRESS)):
        if lib.bpf_prog_attach_opts(b.prog_fd(obj), ifindex, how, None):
          raise OSError(ctypes.get_errno(), "tcx attach")
      srv = peer.enter(lambda: _listen())
      cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      cli.settimeout(3)
      try:
        cli.connect((POD, 443))
      except OSError as exc:
        raise OSError(f"connect: {exc}; tun {_tun_stats(b, egress_src)} "
                      f"egress {_tun_stats(b, egress_src, 0)} "
                      f"l7 {dict((k, v) for k, v in b.stats().items() if v)}"
                      ) from exc
      conn = peer.enter(lambda: srv.accept()[0])
      conn.setblocking(False)
      cli.sendall(b"\x16\x03\x01" + bytes(200))
      t0 = time.monotonic()
      out["client"] = _outcome(cli, 2.0)
      out["client_s"] = round(time.monotonic() - t0, 3)
      out["server"] = _outcome(conn, 1.0)
      out["stats"] = {k: v for k, v in b.stats().items() if v}
      out["tun"] = _tun_stats(b, egress_src)
      cli.close()
      conn.close()
      srv.close()
    return out
  finally:
    peer.close()


def _node_map(src):
  """The name of the node map in the emitted C: the table the tunnel's
  node lookup reads."""
  m = re.search(r"return (fwl_tbl_\d+)_ident_v4\(addr\);", src)
  if m is None:
    raise KeyError("no node map")
  return m.group(1)


def _tun_stats(b, src, obj=1):
  """The tunnel's stats the zone's object `obj` (the ingress, 1) holds."""
  names = emitter.tun_stat_names(src)
  slots = bpf_runner.read_percpu_slots(b._lib, b._objs[obj],
                                       b"fwl_tun_stats")
  return {names[k]: v for k, v in slots.items() if v and k in names}


def _listen():
  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((POD, 443))
  s.listen(4)
  return s


def _outcome(s, wait):
  """`reset`, `closed`, `data:<n>` or `waiting` after `wait` seconds."""
  s.setblocking(False)
  end = time.monotonic() + wait
  while time.monotonic() < end:
    select.select([s], [], [], 0.05)
    try:
      got = s.recv(65536)
    except BlockingIOError:
      continue
    except ConnectionResetError:
      return "reset"
    return f"data:{len(got)}" if got else "closed"
  return "waiting"


def _run(egress_src, ingress_src):
  r, w = os.pipe()
  pid = os.fork()
  if pid == 0:
    os.close(r)
    try:
      os.unshare(os.CLONE_NEWNET)
      res = {"ok": _child(egress_src, ingress_src)}
    except BaseException as exc:  # noqa: BLE001 - reported to the parent
      res = {"error": f"{type(exc).__name__}: {exc}"}
    os.write(w, json.dumps(res).encode())
    os._exit(0)
  os.close(w)
  data = b""
  while chunk := os.read(r, 65536):
    data += chunk
  os.close(r)
  os.waitpid(pid, 0)
  res = json.loads(data)
  assert "error" not in res, res["error"]
  return res["ok"]


@_SKIP
def test_both_ends_are_reset_through_the_tunnel():
  egress, ingress = _objects(HOLDS)
  out = _run(egress, ingress)
  assert out["client"] == "reset", out
  assert out["client_s"] < 1.0, out
  assert out["server"] == "reset", out
  assert "no_key" not in out["tun"], out
  assert out["stats"].get("tc_rst_server") == 1, out
  assert out["stats"].get("tc_rst_client") == 1, out


@_SKIP
def test_planted_an_ingress_that_lets_no_rst_by_leaves_the_socket():
  egress, _ = _objects(HOLDS)
  _, plain = _objects("allow\n")
  out = _run(egress, plain)
  assert out["client"] == "waiting", out
  assert out["tun"].get("no_key", 0) >= 1, out
  assert out["server"] == "reset", out


# What `fwl_tun_own_rst` must not let by: a frame from another node
# whose outer packet was given f-l7's mark on this node's underlay (a
# tc program, a netfilter rule) before the device decapsulated it. The
# device keeps the mark on the inner packet in the same namespace, so
# at the tunnel zone's @tc_ingress it carries f-l7's mark; it also has
# the key the decapsulation gave it, and so meets the source check
# (`fwl_tun_in`) as any other frame does.
_MARKER = f"""\
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("tc")
int fwl_tc_ingress(struct __sk_buff *ctx) {{
  ctx->mark = {MARK:#x};
  return 0;
}}

char _license[] SEC("license") = "GPL";
"""

# An address of this node's pod range, which no other node speaks for,
# and one of the peer's.
SPOOFED = "10.244.0.99"
LEGIT = "10.244.1.11"
_KEY_CHECK = "return bpf_skb_get_tunnel_key(ctx, &key, sizeof(key), 0) != 0;"


def _spoof_child(egress_src, ingress_src):
  """Runs in a network namespace of its own: the peer sends a datagram
  through its VXLAN device from its own pod's address, then one from an
  address of this node's pod range, every underlay frame here given
  f-l7's mark; the tunnel's stats after each."""
  peer = cb.Peer()
  try:
    ifindex = _build(peer)

    def inside():
      # The peer's device sends to this node, from both addresses.
      cb._sh("ip", "link", "del", "vx1")
      cb._sh("ip", "link", "add", "vx1", "address", PEER_MAC, "type",
             "vxlan", "id", "2", "local", PEER, "remote", NODE,
             "dstport", "8472", "nolearning")
      cb._sh("ip", "link", "set", "vx1", "up")
      for a in (SPOOFED, LEGIT):
        cb._sh("ip", "addr", "add", f"{a}/32", "dev", "lo")
      cb._sh("ip", "route", "add", "10.244.0.0/24", "dev", "vx1")
      cb._sh("ip", "neigh", "replace", "10.244.0.5", "lladdr", MAC, "dev",
             "vx1")
    peer.enter(inside)
    out = {}
    with l7_bench.L7Bench([egress_src, ingress_src, _MARKER]) as b:
      lib = b._lib
      lib.bpf_prog_attach_opts.restype = ctypes.c_int
      lib.bpf_prog_attach_opts.argtypes = [ctypes.c_int, ctypes.c_int,
                                           ctypes.c_int, ctypes.c_void_p]
      for prefix, addr in NODES.items():
        k, v = _nodes_key_value(prefix, addr)
        b.map_put(_node_map(egress_src), k, v)
      if b.has_map(l7_abi.CFG_MAP):
        b.map_put(l7_abi.CFG_MAP, struct.pack("<I", l7_abi.CFG_MARK),
                  struct.pack("<Q", MARK))
      for obj, dev, how in ((0, ifindex, _BPF_TCX_EGRESS),
                            (1, ifindex, _BPF_TCX_INGRESS),
                            (2, socket.if_nametoindex("u0"),
                             _BPF_TCX_INGRESS)):
        if lib.bpf_prog_attach_opts(b.prog_fd(obj), dev, how, None):
          raise OSError(ctypes.get_errno(), "tcx attach")
      for name, src in (("legit", LEGIT), ("spoofed", SPOOFED)):
        before = _tun_stats(b, egress_src)

        def send(src=src):
          s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
          s.bind((src, 0))
          s.sendto(b"x" * 32, ("10.244.0.5", 9))
          s.close()
        peer.enter(send)
        time.sleep(0.3)
        after = _tun_stats(b, egress_src)
        out[name] = {k: v - before.get(k, 0) for k, v in after.items()
                     if v != before.get(k, 0)}
    return out
  finally:
    peer.close()


def _run_spoof(egress_src, ingress_src):
  r, w = os.pipe()
  pid = os.fork()
  if pid == 0:
    os.close(r)
    try:
      os.unshare(os.CLONE_NEWNET)
      res = {"ok": _spoof_child(egress_src, ingress_src)}
    except BaseException as exc:  # noqa: BLE001 - reported to the parent
      res = {"error": f"{type(exc).__name__}: {exc}"}
    os.write(w, json.dumps(res).encode())
    os._exit(0)
  os.close(w)
  data = b""
  while chunk := os.read(r, 65536):
    data += chunk
  os.close(r)
  os.waitpid(pid, 0)
  res = json.loads(data)
  assert "error" not in res, res["error"]
  return res["ok"]


@_SKIP
def test_a_frame_marked_on_the_underlay_still_meets_the_source_check():
  egress, ingress = _objects(HOLDS)
  assert _KEY_CHECK in ingress
  out = _run_spoof(egress, ingress)
  # (The peer device's own IPv6 frames count as not_ip, and this node's
  # ICMP answer to the legitimate datagram as encapsulated.)
  assert out["legit"].get("decapsulated") == 1, out
  assert "bad_source" not in out["legit"], out
  assert out["spoofed"].get("bad_source") == 1, out
  assert "decapsulated" not in out["spoofed"], out


# What `fwl_tun_own_rst` asks besides the key: f-l7's mark on a TCP RST.
_RST_CHECK = "if (!fwl_l7_own_mark(ctx) || !fwl_l7_rst_seg(ctx)) return 0;"


@_SKIP
def test_without_the_key_check_a_marked_datagram_is_still_no_rst():
  # The marked frames from the underlay are datagrams: even planted
  # without the key check, only a TCP RST is taken for f's own.
  egress, ingress = _objects(HOLDS)
  out = _run_spoof(egress, ingress.replace(_KEY_CHECK, "return 1;"))
  assert out["legit"].get("decapsulated") == 1, out
  assert out["spoofed"].get("bad_source") == 1, out


@_SKIP
def test_planted_an_own_rst_check_of_the_mark_alone_lets_it_by():
  # The mark does reach the device's @tc_ingress: a check that read the
  # mark alone would let the spoofed frame by, unchecked and uncounted.
  egress, ingress = _objects(HOLDS)
  assert _RST_CHECK in ingress
  planted = ingress.replace(_RST_CHECK, "if (!fwl_l7_own_mark(ctx)) "
                            "return 0;").replace(_KEY_CHECK, "return 1;")
  out = _run_spoof(egress, planted)
  for name in ("legit", "spoofed"):
    assert "decapsulated" not in out[name], out
    assert "bad_source" not in out[name], out
