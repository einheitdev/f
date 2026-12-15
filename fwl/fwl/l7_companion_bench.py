"""A bench for the park's tc companion: real interfaces, real stacks.

`LAYER7_PHASE1.md` milestone 7. BPF_PROG_TEST_RUN can run neither half
of the hand-over: a `sched_cls` test run has no XDP metadata, and the
companion's answers leave by `bpf_redirect` and `bpf_clone_redirect`,
which a test run does not follow. So this builds a gateway in network
namespaces of its own and lets the kernel do it:

  client 10.0.0.2 fd00:a::2 --cli==lan-- box --wan==srv-- server
                                                    203.0.113.2 fd00:b::2

The box is a fresh namespace the calling thread enters for the bench's
life (and leaves at `close`); the client and the server are namespaces
held by children. The zone's XDP object runs on `lan` (native or
generic) and the companion on `lan`'s clsact ingress, sharing their
maps as a bundle's pins make them one (`l7_bench.L7Bench`). Frames are
sent from a packet socket on `cli`, or by the client's own TCP stack,
and what reaches `srv` and comes back to `cli` is captured whole.

The box's ports compute checksums in software (`tx off`), so a frame
the companion left CHECKSUM_PARTIAL is captured with the sum the device
would have written, and every capture can be checked byte for byte.

Needs root (CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_BPF); touches no
namespace but its own.
"""
from __future__ import annotations

import ctypes
import dataclasses
import ipaddress
import os
import select
import socket
import struct
import subprocess
import time

from fwl import bpf_runner
from fwl import l7_bench

CLIENT4, BOX_LAN4 = "10.0.0.2", "10.0.0.1"
SERVER4, BOX_WAN4 = "203.0.113.2", "203.0.113.1"
CLIENT6, BOX_LAN6 = "fd00:a::2", "fd00:a::1"
SERVER6, BOX_WAN6 = "fd00:b::2", "fd00:b::1"
# `l7_bench.frame` sends from ...:01 to ...:02: the client's port and
# the box's.
MAC_CLI, MAC_LAN = "02:00:00:00:00:01", "02:00:00:00:00:02"
MAC_WAN, MAC_SRV = "02:00:00:00:00:03", "02:00:00:00:00:04"

_ETH_P_ALL = 3
_PACKET_OUTGOING = 4
_XDP_FLAGS_SKB_MODE = 1 << 1
_XDP_FLAGS_DRV_MODE = 1 << 2
_BPF_TC_INGRESS = 1
# Linux's TCP_FASTOPEN_NO_COOKIE: data in the SYN without a cookie.
_TCP_FASTOPEN_NO_COOKIE = 34
_MSG_FASTOPEN = 0x20000000
_QUIET_S = 0.25

_XDP_PASS_C = """\
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
SEC("xdp")
int fwl_prog(struct xdp_md *ctx) { return XDP_PASS; }
char _license[] SEC("license") = "GPL";
"""


class _TcHook(ctypes.Structure):
  """libbpf's `struct bpf_tc_hook`."""
  _fields_ = [("sz", ctypes.c_size_t), ("ifindex", ctypes.c_int),
              ("attach_point", ctypes.c_int), ("parent", ctypes.c_uint32),
              ("pad", ctypes.c_uint32)]


class _TcOpts(ctypes.Structure):
  """libbpf's `struct bpf_tc_opts`."""
  _fields_ = [("sz", ctypes.c_size_t), ("prog_fd", ctypes.c_int),
              ("flags", ctypes.c_uint32), ("prog_id", ctypes.c_uint32),
              ("handle", ctypes.c_uint32), ("priority", ctypes.c_uint32),
              ("pad", ctypes.c_uint32)]


def _sh(*args: str) -> None:
  proc = subprocess.run(args, capture_output=True, check=False)
  if proc.returncode != 0:
    raise RuntimeError(f"{' '.join(args)}: "
                       f"{proc.stderr.decode('utf-8', 'replace').strip()}")


def _sysctl(path: str, value: str) -> None:
  with open(f"/proc/sys/{path}", "w", encoding="ascii") as f:
    f.write(value)


class Peer:
  """A network namespace held open by a child that does nothing; the
  bench reaches into it with setns(2)."""

  def __init__(self):
    ready_r, ready_w = os.pipe()
    hold_r, hold_w = os.pipe()
    pid = os.fork()
    if pid == 0:
      keep = sorted((ready_w, hold_r))
      os.closerange(0, keep[0])
      os.closerange(keep[0] + 1, keep[1])
      os.closerange(keep[1] + 1, 65536)
      os.unshare(os.CLONE_NEWNET)
      os.write(ready_w, b"x")
      os.read(hold_r, 1)
      os._exit(0)
    os.close(ready_w)
    os.close(hold_r)
    os.read(ready_r, 1)
    os.close(ready_r)
    self.pid = pid
    self._hold = hold_w

  def enter(self, fn):
    """`fn()` run inside this namespace. The holder is named by a
    pidfd, never by /proc/<pid>: in a pid namespace of its own with the
    host's /proc still mounted, that path is a host process, and its
    namespace the host's."""
    own = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    target = os.pidfd_open(self.pid)
    try:
      os.setns(target, os.CLONE_NEWNET)
      try:
        return fn()
      finally:
        os.setns(own, os.CLONE_NEWNET)
    finally:
      os.close(own)
      os.close(target)

  def close(self):
    """Lets the holder exit, which ends the namespace."""
    os.close(self._hold)
    os.waitpid(self.pid, 0)


@dataclasses.dataclass
class Seg:
  """A captured TCP segment, decoded, with its checksums judged."""
  eth_dst: str
  eth_src: str
  family: int
  src: str
  dst: str
  sport: int
  dport: int
  seq: int
  ack: int
  flags: int
  window: int
  ttl: int
  options: bytes
  payload: bytes
  ip_len: int
  ip_csum_ok: bool
  tcp_csum_ok: bool
  # The frame as captured.
  raw: bytes = b""


def _sum16(data: bytes) -> int:
  if len(data) % 2:
    data += b"\0"
  total = sum(struct.unpack(f"!{len(data) // 2}H", data))
  while total >> 16:
    total = (total & 0xFFFF) + (total >> 16)
  return total


def _mac(raw: bytes) -> str:
  return ":".join(f"{b:02x}" for b in raw)


def decode(frame: bytes) -> Seg | None:
  """A frame's TCP segment, or None for anything else. Lengths come
  from the IP header, as a receiver reads them; checksums are judged
  as a receiver judges them."""
  if len(frame) < 14:
    return None
  ethertype = struct.unpack("!H", frame[12:14])[0]
  l3 = frame[14:]
  if ethertype == 0x0800 and len(l3) >= 20 and l3[9] == 6:
    ihl = (l3[0] & 0x0F) * 4
    ip_len = struct.unpack("!H", l3[2:4])[0]
    seg = l3[ihl:ip_len]
    a, b = l3[12:16], l3[16:20]
    pseudo = a + b + struct.pack("!BBH", 0, 6, len(seg))
    family, ttl, ip_ok = 4, l3[8], _sum16(l3[:ihl]) == 0xFFFF
  elif ethertype == 0x86DD and len(l3) >= 40 and l3[6] == 6:
    ip_len = 40 + struct.unpack("!H", l3[4:6])[0]
    seg = l3[40:ip_len]
    a, b = l3[8:24], l3[24:40]
    pseudo = a + b + struct.pack("!IxxxB", len(seg), 6)
    family, ttl, ip_ok = 6, l3[7], True
  else:
    return None
  if len(seg) < 20:
    return None
  doff = (seg[12] >> 4) * 4
  sport, dport, seq, ack = struct.unpack("!HHII", seg[:12])
  return Seg(
    eth_dst=_mac(frame[:6]), eth_src=_mac(frame[6:12]), family=family,
    src=str(ipaddress.ip_address(a)), dst=str(ipaddress.ip_address(b)),
    sport=sport, dport=dport, seq=seq, ack=ack, flags=seg[13],
    window=struct.unpack("!H", seg[14:16])[0], ttl=ttl,
    options=bytes(seg[20:doff]), payload=bytes(seg[doff:]), ip_len=ip_len,
    ip_csum_ok=ip_ok, tcp_csum_ok=_sum16(pseudo + seg) == 0xFFFF,
    raw=bytes(frame))


class CompanionBench:
  """The zone's XDP object and its companion on a gateway's LAN port.

  `xdp_source` is the zone's C as `emitter.emit` writes it, and
  `tc_source` the companion's (`emitter.emit_l7_companion(...,
  pinned=False)`), or None to run the park with no companion at all.
  `mode` is how XDP runs on the port: "native" or "generic".
  `masq_addr` writes the zone's masquerade address, for a block that
  masquerades.
  """

  def __init__(self, xdp_source: str, tc_source: str | None, *,
               mode: str = "native", masq_addr: str | None = None):
    self.xdp_source = xdp_source
    self.tc_source = tc_source
    self.mode = mode
    self.masq_addr = masq_addr
    self.park: l7_bench.L7Bench | None = None
    self.client: Peer | None = None
    self.server: Peer | None = None
    self._home: int | None = None
    self._socks: dict[str, socket.socket] = {}
    self._lib = None
    self.lan = self.wan = 0

  def __enter__(self) -> "CompanionBench":
    self._home = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    os.unshare(os.CLONE_NEWNET)
    try:
      self._build()
    except BaseException:
      self.close()
      raise
    return self

  def __exit__(self, *exc) -> None:
    self.close()

  # --- building ----------------------------------------------------------

  def _build(self) -> None:
    _sh("ip", "link", "set", "lo", "up")
    _sysctl("net/ipv4/ip_forward", "1")
    _sysctl("net/ipv6/conf/all/forwarding", "1")
    self.client = Peer()
    self.server = Peer()
    with bpf_runner.compile_c(_XDP_PASS_C) as xpass:
      for peer, here, there, mac_here, mac_there, a4, b4, a6, b6 in (
          (self.client, "lan", "cli", MAC_LAN, MAC_CLI, BOX_LAN4, CLIENT4,
           BOX_LAN6, CLIENT6),
          (self.server, "wan", "srv", MAC_WAN, MAC_SRV, BOX_WAN4, SERVER4,
           BOX_WAN6, SERVER6)):
        _sh("ip", "link", "add", here, "address", mac_here, "type", "veth",
            "peer", "name", there, "address", mac_there, "netns",
            str(peer.pid))
        _sh("ip", "addr", "add", f"{a4}/24", "dev", here)
        _sh("ip", "addr", "add", f"{a6}/64", "dev", here, "nodad")
        _sh("ip", "link", "set", here, "up")
        _sh("ethtool", "-K", here, "tx", "off")
        _sh("ip", "neigh", "replace", b4, "lladdr", mac_there, "dev", here)
        _sh("ip", "neigh", "replace", b6, "lladdr", mac_there, "dev", here)
        obj = str(xpass.obj_path)

        def inside(there=there, a4=a4, b4=b4, a6=a6, b6=b6,
                   mac_here=mac_here):
          _sh("ip", "link", "set", "lo", "up")
          _sh("ip", "addr", "add", f"{b4}/24", "dev", there)
          _sh("ip", "addr", "add", f"{b6}/64", "dev", there, "nodad")
          _sh("ip", "link", "set", there, "up")
          _sh("ip", "route", "add", "default", "via", a4)
          _sh("ip", "-6", "route", "add", "default", "via", a6)
          _sh("ip", "neigh", "replace", a4, "lladdr", mac_here, "dev",
              there)
          _sh("ip", "neigh", "replace", a6, "lladdr", mac_here, "dev",
              there)
          # A redirect or XDP_TX into a veth arrives only where the
          # peer runs XDP of its own.
          _sh("ip", "link", "set", there, "xdpdrv", "obj", obj, "sec",
              "xdp")
          s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                            socket.htons(_ETH_P_ALL))
          s.bind((there, _ETH_P_ALL))
          s.setblocking(False)
          return s

        self._socks[there] = peer.enter(inside)
    self.lan = socket.if_nametoindex("lan")
    self.wan = socket.if_nametoindex("wan")
    self._attach()

  def _attach(self) -> None:
    """The zone's XDP object on `lan`, and its companion beside it."""
    self.park = l7_bench.L7Bench(self.xdp_source)
    self._lib = self.park._lib
    if self.park.has_map("fwl_devmap_wan"):
      self.park.map_put("fwl_devmap_wan", struct.pack("<I", 0),
                        struct.pack("<I", self.wan))
    if self.masq_addr is not None:
      # A bundle's object names it for its zone; `emit`'s does not.
      name = next(n for n in ("fwl_nat_cfg_lan", "fwl_nat_cfg")
                  if self.park.has_map(n))
      self.park.map_put(name, struct.pack("<I", 0),
                        socket.inet_aton(self.masq_addr))
    self._lib.bpf_xdp_attach.argtypes = [
      ctypes.c_int, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p]
    flags = (_XDP_FLAGS_DRV_MODE if self.mode == "native"
             else _XDP_FLAGS_SKB_MODE)
    if self._lib.bpf_xdp_attach(self.lan, self.park.prog_fd(), flags,
                                None) != 0:
      raise OSError(ctypes.get_errno(), f"XDP attach ({self.mode})")
    if self.tc_source is not None:
      tc_fd = self.park.load_onto(self.tc_source, "fwl_l7_tc")
      hook = _TcHook(sz=ctypes.sizeof(_TcHook), ifindex=self.lan,
                     attach_point=_BPF_TC_INGRESS)
      self._lib.bpf_tc_hook_create(ctypes.byref(hook))
      opts = _TcOpts(sz=ctypes.sizeof(_TcOpts), prog_fd=tc_fd, handle=1,
                     priority=1)
      if self._lib.bpf_tc_attach(ctypes.byref(hook), ctypes.byref(opts)):
        raise OSError(ctypes.get_errno(), "tc attach")

  def attach_egress(self, source: str, program: str) -> int:
    """Another object (C source) on the park's maps, its `program` on
    `lan`'s clsact egress, as fwd puts the link guard on every port;
    returns the program's descriptor."""
    fd = self.park.load_onto(source, program)
    hook = _TcHook(sz=ctypes.sizeof(_TcHook), ifindex=self.lan,
                   attach_point=_BPF_TC_EGRESS)
    self._lib.bpf_tc_hook_create(ctypes.byref(hook))
    opts = _TcOpts(sz=ctypes.sizeof(_TcOpts), prog_fd=fd, handle=1,
                   priority=1)
    if self._lib.bpf_tc_attach(ctypes.byref(hook), ctypes.byref(opts)):
      raise OSError(ctypes.get_errno(), "tc attach (egress)")
    return fd

  def send_from_box(self, frame: bytes, mark: int) -> None:
    """`frame` sent on `lan` by a packet socket of the box with `mark`,
    as f-l7 sends on the one fwd hands it."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    try:
      s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
      s.sendto(frame, ("lan", 0))
    finally:
      s.close()

  def close(self) -> None:
    """Everything down, and the thread back in its own namespace."""
    for s in self._socks.values():
      s.close()
    self._socks = {}
    if self.park is not None:
      self.park.close()
      self.park = None
    for peer in (self.client, self.server):
      if peer is not None:
        peer.close()
    self.client = self.server = None
    if self._home is not None:
      os.setns(self._home, os.CLONE_NEWNET)
      os.close(self._home)
      self._home = None

  # --- traffic -------------------------------------------------------------

  def send(self, frame: bytes) -> None:
    """`frame` from the client's port onto the LAN."""
    self._socks["cli"].send(frame)

  def captured(self, port: str, quiet: float = _QUIET_S) -> list[Seg]:
    """The TCP segments that arrived at `port` ("cli" or "srv") since
    the last call, until the line is quiet."""
    s = self._socks[port]
    out = []
    while True:
      ready, _, _ = select.select([s], [], [], quiet)
      if not ready:
        return out
      frame, addr = s.recvfrom(65535)
      if addr[2] == _PACKET_OUTGOING:
        continue
      seg = decode(frame)
      if seg is not None:
        out.append(seg)

  def drain(self) -> None:
    """Forgets what has arrived."""
    for port in self._socks:
      self.captured(port, quiet=0.05)

  def fast_open(self, family: int, port: int, data: bytes) -> socket.socket:
    """The client's stack opens a connection to the server with `data`
    in its SYN (Fast Open without a cookie), as a TCP socket does: its
    checksum left to the device (CHECKSUM_PARTIAL). Returns the socket,
    for the caller to close."""
    def inside():
      s = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6,
                        socket.SOCK_STREAM)
      s.setsockopt(socket.IPPROTO_TCP, _TCP_FASTOPEN_NO_COOKIE, 1)
      s.setblocking(False)
      dst = SERVER4 if family == 4 else SERVER6
      try:
        s.sendto(data, _MSG_FASTOPEN, (dst, port))
      except BlockingIOError:
        pass
      return s
    return self.client.enter(inside)

  def client_sysctl(self, path: str, value: str) -> None:
    """A sysctl of the client's namespace."""
    self.client.enter(lambda: _sysctl(path, value))

  def settle(self) -> None:
    """Lets a frame in flight arrive."""
    time.sleep(0.05)


_BPF_TC_EGRESS = 2


class TcParkBench(CompanionBench):
  """An endpoints zone's two objects on `lan`, as fwd attaches them to a
  pod's veth (milestone 5): the @tc_ingress object, with the park, on
  its clsact ingress (what the client sends) and the @tc_egress object
  on its clsact egress (what reaches the client). The client is the
  pod; the box routes it to the server as a node routes a pod's
  traffic. No XDP and no companion: the park strips and resets itself.
  `xdp_source` is the @tc_ingress C and `tc_source` the @tc_egress C,
  each as `emitter.emit` writes it."""

  def _attach(self) -> None:
    self.park = l7_bench.L7Bench([self.xdp_source, self.tc_source])
    self._lib = self.park._lib
    for obj, point in ((0, _BPF_TC_INGRESS), (1, _BPF_TC_EGRESS)):
      hook = _TcHook(sz=ctypes.sizeof(_TcHook), ifindex=self.lan,
                     attach_point=point)
      self._lib.bpf_tc_hook_create(ctypes.byref(hook))
      opts = _TcOpts(sz=ctypes.sizeof(_TcOpts),
                     prog_fd=self.park.prog_fd(obj), handle=1, priority=1)
      if self._lib.bpf_tc_attach(ctypes.byref(hook), ctypes.byref(opts)):
        raise OSError(ctypes.get_errno(), "tc attach")
