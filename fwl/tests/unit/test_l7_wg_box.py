"""The box's own connection into WireGuard, failed closed on real devices.

An L3 device's zone (FWL_V04_SPEC.md § L3 devices) holds the box's own
connections to other nodes' pods at its @tc_egress, as a tunnel's does:
on a Kubernetes node with `encryption: wireguard` they are routed into
the WireGuard device with their socket, and its packets have no
Ethernet header. With f-l7 gone the park resets both ends of a held
flow: the server's RST out of the device, where it meets the device's
@tc_egress again (it carries f-l7's mark) and is encrypted, and the box's
socket's into the device's ingress, where the zone's @tc_ingress lets
f's RST by (`fwl_l3_own_rst`) before its rules. `BPF_PROG_TEST_RUN`
shows none of it: its skb starts with an Ethernet header and has no
device to re-enter. So in network namespaces of its own this builds a
node with a WireGuard device peered over an underlay veth with a peer,
which owns the pod's address and answers the node through its own
WireGuard device, attaches the zone's two objects to the node's device
(tcx), connects from the node to the pod's server and writes a hello,
and reads what each end saw, both families:

  * a port the park does not hold is answered through WireGuard;
  * with f-l7 gone, the node's socket is reset at once, and the
    server's accepted connection too, which never reads a byte;
  * the park counted both RSTs;
  * planted: with an ingress that drops every TCP RST and no
    `fwl_l3_own_rst`, the RST to the node's socket is dropped and the
    socket is left waiting; with it, the same ingress lets f's RST by;
  * planted: the park's Ethernet reset (the tunnel's and the uplink's)
    on this device sends no RST at all, and the socket waits.

Needs root, the wireguard module and `wg` (CONTRIBUTING.md, "Tests that
need root").
"""
import ctypes
import json
import os
import select
import shutil
import socket
import subprocess
import time

import pytest

from fwl import analyzer, bpf_runner, emitter, l7park, parser
from fwl import l7_bench
from fwl import l7_companion_bench as cb

_SKIP = pytest.mark.skipif(
  not (bpf_runner._can_load_bpf() and bpf_runner.can_build_netns()
       and shutil.which("wg")),
  reason="needs root for BPF and network namespaces, and wg")

MARK = 0x10000000
NODE, PEER = "10.255.255.1", "10.255.255.2"
NODE6 = "fd00:255::1"
POD, POD6 = "10.244.1.10", "fd00:10:244:1::a"
PORT = 51871
_BPF_TCX_INGRESS, _BPF_TCX_EGRESS = 46, 47

POLICY = """\
table blocked { kind = fqdn max = 16 source = "/var/lib/f/tables/b.txt" }
endpoints pods
endpoints wg { l3 = on }

@tc_ingress(wg)
INGRESS

@tc_egress(wg)
drop if pkt.dst_port == 443 and tls.sni in blocked
allow
"""

# What the agent writes there: the box's own connections tracked as
# they arrive, the rest allowed.
# An ingress that drops every TCP RST: the server's own, and any of
# f's it does not let by first.
NO_RST = "drop if pkt.proto == tcp and pkt.tcp.rst\nallow\n"
TRACK = ("allow if (pkt.dst_ip6 in [::/0] or not pkt.dst_ip6 in [::/0]) "
         "and pkt.to_box and conntrack(pkt).state != invalid\nallow\n")


def _objects(ingress=TRACK):
  """The wg zone's (@tc_egress, @tc_ingress) C."""
  program = analyzer.analyze(parser.parse(
    POLICY.replace("INGRESS", ingress)))
  files = emitter.emit_bundle(program)
  return files["wg.tc_egress.bpf.c"], files["wg.tc_ingress.bpf.c"]


def _keys():
  """A private key and its public half, by `wg`."""
  priv = subprocess.run(["wg", "genkey"], capture_output=True, text=True,
                        check=True).stdout.strip()
  pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True,
                       text=True, check=True).stdout.strip()
  return priv, pub


def _wg(dev, priv, peer_pub, endpoint, allowed):
  """WireGuard device `dev` with key `priv`, listening on PORT, with one
  peer."""
  cb._sh("ip", "link", "add", dev, "type", "wireguard")
  path = f"/run/fwl-wg-{os.getpid()}-{dev}.key"
  fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
  try:
    os.write(fd, priv.encode() + b"\n")
  finally:
    os.close(fd)
  try:
    args = ["wg", "set", dev, "private-key", path, "listen-port",
            str(PORT), "peer", peer_pub, "allowed-ips", ",".join(allowed)]
    if endpoint:
      args += ["endpoint", endpoint]
    cb._sh(*args)
  finally:
    os.unlink(path)
  cb._sh("ip", "link", "set", dev, "up")


def _build(peer):
  """The node's underlay and WireGuard device, and the peer's."""
  node_priv, node_pub = _keys()
  peer_priv, peer_pub = _keys()
  cb._sh("ip", "link", "set", "lo", "up")
  cb._sh("ip", "link", "add", "u0", "type", "veth", "peer", "name", "u1",
         "netns", str(peer.pid))
  cb._sh("ip", "addr", "add", f"{NODE}/24", "dev", "u0")
  cb._sh("ip", "addr", "add", f"{NODE6}/64", "dev", "u0", "nodad")
  cb._sh("ip", "link", "set", "u0", "up")
  _wg("wg0", node_priv, peer_pub, f"{PEER}:{PORT}",
      ["10.244.1.0/24", "fd00:10:244:1::/64"])
  cb._sh("ip", "route", "add", "10.244.1.0/24", "dev", "wg0", "src", NODE)
  cb._sh("ip", "-6", "route", "add", "fd00:10:244:1::/64", "dev", "wg0",
         "src", NODE6)

  def inside():
    cb._sh("ip", "link", "set", "lo", "up")
    cb._sh("ip", "addr", "add", f"{PEER}/24", "dev", "u1")
    cb._sh("ip", "link", "set", "u1", "up")
    cb._sh("ip", "addr", "add", f"{POD}/32", "dev", "lo")
    cb._sh("ip", "addr", "add", f"{POD6}/128", "dev", "lo")
    _wg("wg1", peer_priv, node_pub, f"{NODE}:{PORT}",
        [f"{NODE}/32", f"{NODE6}/128"])
    # The pod answers the node through WireGuard, as a node's pods do
    # (the agent's routing table for them); the peer's own WireGuard
    # packets to the node keep the underlay.
    for fam, src, dst in (("-4", POD, NODE), ("-6", POD6, NODE6)):
      cb._sh("ip", fam, "rule", "add", "from", src, "table", "100")
      cb._sh("ip", fam, "route", "add", dst, "dev", "wg1", "table", "100")
  peer.enter(inside)
  return socket.if_nametoindex("wg0")


def _listen(family, port):
  s = socket.socket(family, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((POD if family == socket.AF_INET else POD6, port))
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


def _connect(peer, family, port):
  """(client, server's accepted socket) of one connection to the pod."""
  srv = peer.enter(lambda: _listen(family, port))
  cli = socket.socket(family, socket.SOCK_STREAM)
  cli.settimeout(3)
  cli.connect((POD if family == socket.AF_INET else POD6, port))
  conn = peer.enter(lambda: srv.accept()[0])
  srv.close()
  conn.setblocking(False)
  return cli, conn


def _child(egress_src, ingress_src, family):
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
      b.l7_mark(MARK)
      for obj, how in ((0, _BPF_TCX_EGRESS), (1, _BPF_TCX_INGRESS)):
        if lib.bpf_prog_attach_opts(b.prog_fd(obj), ifindex, how, None):
          raise OSError(ctypes.get_errno(), "tcx attach")
      # A port the park does not hold: answered through WireGuard.
      cli, conn = _connect(peer, family, 8080)
      cli.sendall(b"ping")
      out["plain_server"] = _outcome(conn, 1.0)
      conn.sendall(b"pong!")
      out["plain_client"] = _outcome(cli, 1.0)
      cli.close()
      conn.close()
      # A held one, f-l7 gone (its heartbeat was never written).
      cli, conn = _connect(peer, family, 443)
      cli.sendall(b"\x16\x03\x01" + bytes(200))
      t0 = time.monotonic()
      out["client"] = _outcome(cli, 2.0)
      out["client_s"] = round(time.monotonic() - t0, 3)
      out["server"] = _outcome(conn, 1.0)
      out["stats"] = {k: v for k, v in b.stats().items() if v}
      cli.close()
      conn.close()
    return out
  finally:
    peer.close()


def _run(egress_src, ingress_src, family=socket.AF_INET):
  r, w = os.pipe()
  pid = os.fork()
  if pid == 0:
    os.close(r)
    try:
      # A bpffs of its own too: the bundle's maps pin by name, and a run
      # must not find the last one's tally and flows there.
      os.unshare(os.CLONE_NEWNET | os.CLONE_NEWNS)
      cb._sh("mount", "--make-rprivate", "/")
      cb._sh("mount", "-t", "bpf", "bpf", "/sys/fs/bpf")
      res = {"ok": _child(egress_src, ingress_src, family)}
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


_FAMILIES = pytest.mark.parametrize(
  "family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"])


@_SKIP
@_FAMILIES
def test_both_ends_are_reset_through_wireguard(family):
  egress, ingress = _objects()
  out = _run(egress, ingress, family)
  assert out["plain_server"] == "data:4", out
  assert out["plain_client"] == "data:5", out
  assert out["client"] == "reset", out
  assert out["client_s"] < 1.0, out
  assert out["server"] == "reset", out
  assert out["stats"].get("tc_rst_server") == 1, out
  assert out["stats"].get("tc_rst_client") == 1, out


@_SKIP
@_FAMILIES
def test_its_ingress_lets_its_own_rst_by_before_its_rules(family):
  # The ingress drops every RST: f's still reaches the node's socket.
  egress, ingress = _objects(NO_RST)
  assert "fwl_l3_own_rst(ctx)" in ingress
  out = _run(egress, ingress, family)
  assert out["client"] == "reset", out
  assert out["server"] == "reset", out


@_SKIP
def test_planted_an_ingress_that_lets_no_rst_by_leaves_the_socket():
  egress, ingress = _objects(NO_RST)
  planted = ingress.replace(
    "  if (fwl_l3_own_rst(ctx)) return TC_ACT_OK;\n", "")
  assert planted != ingress
  out = _run(egress, planted)
  assert out["client"] == "waiting", out
  assert out["server"] == "reset", out


@_SKIP
def test_planted_the_ethernet_reset_sends_no_rst(monkeypatch):
  # The reset the uplink's and the tunnel's parks use reads MACs at the
  # start of the packet and refuses a segment whose IP header is not 14
  # bytes in: on an L3 device it consumes the hello and resets nothing.
  park = l7park._pkt_struct(l7park._swap_functions(
    l7park.HELPERS, dict(
      l7park._TC_SWAP, fwl_l7_want_hop=l7park._TC_L3_WANT_HOP,
      fwl_l7_egress=l7park._TC_OUT_EGRESS, fwl_l7_copy=l7park._TC_OUT_COPY,
      fwl_l7_reset=l7park._TC_SEG + "\n" + l7park._TC_OUT_RESET)))[1]
  monkeypatch.setattr(l7park, "TC_HELPERS_OUT_L3", l7park._in_scratch(
    l7park._TC_COMMON + park + "\n" + l7park.OUT_HELPER))
  egress, ingress = _objects()
  assert "p->l3_off != 14" in egress
  out = _run(egress, ingress)
  assert out["client"] == "waiting", out
  assert "tc_rst_client" not in out["stats"], out
  assert "tc_rst_server" not in out["stats"], out


# What `fwl_l3_own_rst` rests on: nothing that arrives by WireGuard
# carries f-l7's mark. The outer packet of a frame from the peer is given
# it on this node's underlay (a tc program, as a netfilter rule could);
# the device clears the mark of what it decrypts, so the decrypted packet
# meets the zone's @tc_ingress unmarked, and an RST from the peer is
# judged by the rules like any other packet.
_MARKER = f"""\
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, __u64);
}} fwl_seen SEC(".maps");

SEC("tc")
int fwl_mark_all(struct __sk_buff *ctx) {{
  ctx->mark = {MARK:#x};
  return -1;
}}

// Slot 0: packets seen; slot 1: those with f-l7's mark.
SEC("tc")
int fwl_see(struct __sk_buff *ctx) {{
  __u32 k = 0;
  __u64 *n = bpf_map_lookup_elem(&fwl_seen, &k);
  if (n) *n += 1;
  k = 1;
  n = bpf_map_lookup_elem(&fwl_seen, &k);
  if (n && (ctx->mark & {MARK:#x}) == {MARK:#x}) *n += 1;
  return -1;
}}

char _license[] SEC("license") = "GPL";
"""


def _seen(lib, obj):
  fd = lib.bpf_map__fd(lib.bpf_object__find_map_by_name(obj, b"fwl_seen"))
  out = []
  for k in (0, 1):
    key = (ctypes.c_ubyte * 4).from_buffer_copy(k.to_bytes(4, "little"))
    val = (ctypes.c_ubyte * 8)()
    lib.bpf_map_lookup_elem(fd, key, val)
    out.append(int.from_bytes(bytes(val), "little"))
  return out


def _mark_child(egress_src, ingress_src):
  peer = cb.Peer()
  try:
    ifindex = _build(peer)
    with l7_bench.L7Bench([egress_src, ingress_src]) as b, \
        bpf_runner.compile_c(_MARKER) as marker:
      lib = b._lib
      lib.bpf_prog_attach_opts.restype = ctypes.c_int
      lib.bpf_prog_attach_opts.argtypes = [ctypes.c_int, ctypes.c_int,
                                           ctypes.c_int, ctypes.c_void_p]
      b.l7_mark(MARK)
      obj = lib.bpf_object__open_file(str(marker.obj_path).encode(), None)
      if not obj or lib.bpf_object__load(obj) != 0:
        raise OSError(ctypes.get_errno(), "marker load")

      def fd(name):
        return lib.bpf_program__fd(
          lib.bpf_object__find_program_by_name(obj, name))
      u0 = socket.if_nametoindex("u0")
      # On the device: the observer before the zone's program.
      for prog, dev, how in ((fd(b"fwl_mark_all"), u0, _BPF_TCX_INGRESS),
                             (fd(b"fwl_see"), ifindex, _BPF_TCX_INGRESS),
                             (b.prog_fd(1), ifindex, _BPF_TCX_INGRESS),
                             (b.prog_fd(0), ifindex, _BPF_TCX_EGRESS)):
        if lib.bpf_prog_attach_opts(prog, dev, how, None):
          raise OSError(ctypes.get_errno(), "tcx attach")
      before = dict((k, v) for k, v in b.stats().items() if v)

      def send():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((POD, 0))
        for _ in range(3):
          s.sendto(b"x" * 32, (NODE, 9))
        s.close()
      peer.enter(send)
      time.sleep(0.3)
      seen, marked = _seen(lib, obj)
      lib.bpf_object__close(obj)
      return {"seen": seen, "marked": marked, "stats": before}
  finally:
    peer.close()


@_SKIP
def test_wireguard_clears_the_mark_of_what_it_decrypts():
  egress, ingress = _objects(NO_RST)
  r, w = os.pipe()
  pid = os.fork()
  if pid == 0:
    os.close(r)
    try:
      os.unshare(os.CLONE_NEWNET | os.CLONE_NEWNS)
      cb._sh("mount", "--make-rprivate", "/")
      cb._sh("mount", "-t", "bpf", "bpf", "/sys/fs/bpf")
      res = {"ok": _mark_child(egress, ingress)}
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
  out = res["ok"]
  assert out["seen"] >= 3, out
  assert out["marked"] == 0, out
