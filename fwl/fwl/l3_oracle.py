"""BPF oracle for the blocks of an L3 device's zone (FWL_V04_SPEC.md § L3
devices).

A zone whose endpoint is an L3 device (`l3 = on`; a handoff zone with
blocks of its own) runs on packets that start at their IP header, as
WireGuard's do. `BPF_PROG_TEST_RUN` cannot show a tc program such a
packet: it reads every test input as an Ethernet frame and gives the
program an skb that starts with one. An object that read its packets
at Ethernet's offsets would pass every case run that way.

So the object runs on a real L3 device: a TUN device (`IFF_TUN |
IFF_NO_PI`, ARPHRD_NONE, the kind WireGuard is), in the network
namespace of the process that makes it, which must be a private one
(`bpf_runner.in_private_netns`). Its programs are attached to the
device's tcx hooks, as `fd` attaches them, and each packet is the case
frame's IP datagram:

  * at `tc_egress`, sent on the device by a packet socket (the packet
    has that socket, in this process's cgroup, as a node socket's
    packet has its own), where it meets the egress program and, passed,
    the TUN driver, which hands it to the device's file descriptor: the
    verdict is whether the case's packet came out there, and what came
    out is the output packet;
  * at `tc_ingress`, written to the device's file descriptor, which the
    kernel receives as the device's own, where it meets the ingress
    program and, passed, the stack's IP input: the verdict is whether
    the namespace's input counter moved.

Either way the oracle also reports every other packet the device sent
(the park's RST to the server, out of the device) and how many the
stack took in besides (the park's RST to the box's socket, into the
device's ingress), so a case's RSTs are seen sent, not only counted.

Needs root and Linux 6.6 (tcx); without them `Device` raises
`bpf_runner.BpfUnavailable`.
"""
from __future__ import annotations

import ctypes
import dataclasses
import errno
import fcntl
import os
import select
import socket
import struct
import subprocess
import time
from pathlib import Path

from . import bpf_runner

# <linux/if_tun.h>.
_TUNSETIFF = 0x400454CA
_IFF_TUN = 0x0001
_IFF_NO_PI = 0x1000
# tcx, from <linux/bpf.h> enum bpf_attach_type.
TCX_INGRESS = 46
TCX_EGRESS = 47
_SO_MARK = 36
_ETH_P_IP = 0x0800
_ETH_P_IPV6 = 0x86DD
# The device the programs run on.
DEVICE = "fwll3"
# How long the oracle waits for a packet the device may still send, and
# for the stack to take in what the egress program put into its ingress.
_QUIET_S = 0.05


@dataclasses.dataclass
class Outcome:
  """What the kernel did with one packet on the device."""
  action: bpf_runner.XdpAction
  # The case's packet as it left the device (egress), or b"".
  output: bytes
  # Every other packet the device sent while it ran.
  sent: list
  # IP packets the stack took in besides the case's own.
  taken_in: int


def ip_packet(frame: bytes) -> bytes:
  """The IP datagram of an untagged Ethernet frame. Raises ValueError for
  anything else: an L3 device carries no link-layer header, tag or not."""
  if len(frame) < 34 or frame[12:14] not in (b"\x08\x00", b"\x86\xdd"):
    raise ValueError("an L3 device's packet is the IP datagram of an "
                     "untagged IPv4 or IPv6 frame")
  return frame[14:]


def _sh(*args: str) -> None:
  proc = subprocess.run(args, capture_output=True, check=False)
  if proc.returncode != 0:
    raise RuntimeError(f"{' '.join(args)}: "
                       f"{proc.stderr.decode('utf-8', 'replace').strip()}")


def _ip_in_receives() -> int:
  """The namespace's IPv4 and IPv6 input counters, summed."""
  total = 0
  lines = Path("/proc/net/snmp").read_text().splitlines()
  heads = [ln.split() for ln in lines if ln.startswith("Ip:")]
  if len(heads) >= 2:
    total += int(heads[1][heads[0].index("InReceives")])
  for ln in Path("/proc/net/snmp6").read_text().splitlines():
    name, _, value = ln.partition(" ")
    if name == "Ip6InReceives":
      total += int(value.strip())
  return total


def flow_of(packet: bytes) -> tuple | None:
  """(version, source, destination, protocol, ports, TCP flags) of an IP
  packet with no options or extension headers, enough to tell the
  case's packet from the RSTs the park sends of its flow; None for any
  other."""
  if not packet:
    return None
  version = packet[0] >> 4
  if version == 4 and len(packet) >= 20:
    hl = (packet[0] & 0x0F) * 4
    src, dst, proto, l4 = packet[12:16], packet[16:20], packet[9], hl
  elif version == 6 and len(packet) >= 40:
    src, dst, proto, l4 = packet[8:24], packet[24:40], packet[6], 40
  else:
    return None
  ports = packet[l4:l4 + 4]
  flags = packet[l4 + 13] if proto == 6 and len(packet) > l4 + 13 else 0
  return (version, src, dst, proto, ports, flags)


class Device:
  """The L3 device of the namespace this process is in, with the
  programs attached to it. Use as a context manager, in a private
  network namespace."""

  def __init__(self, name: str = DEVICE):
    if not bpf_runner.can_build_netns():
      raise bpf_runner.BpfUnavailable(
        "an L3 device's case needs CAP_NET_ADMIN to make a TUN device")
    self.name = name
    base = Path("/proc/sys/net/ipv6/conf/default")
    # IPv6 on the device, which the stack's IPv6 input needs, and never
    # a packet of its own: no DAD, no router solicitation.
    (base / "disable_ipv6").write_text("0")
    (base / "dad_transmits").write_text("0")
    (base / "router_solicitations").write_text("0")
    self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    try:
      fcntl.ioctl(self.fd, _TUNSETIFF,
                  struct.pack("16sH", name.encode(), _IFF_TUN | _IFF_NO_PI))
      _sh("ip", "link", "set", "lo", "up")
      _sh("ip", "link", "set", name, "multicast", "off", "up")
    except BaseException:
      os.close(self.fd)
      raise
    self.ifindex = socket.if_nametoindex(name)
    self.links: list[int] = []

  def __enter__(self) -> "Device":
    return self

  def __exit__(self, *exc) -> None:
    self.close()

  def close(self) -> None:
    """Remove the device (closing its descriptor does)."""
    if self.fd >= 0:
      os.close(self.fd)
      self.fd = -1

  def attach(self, libbpf, prog_fd: int, hook: str) -> None:
    """Attach `prog_fd` at the device's tcx hook `hook` (`tc_ingress` or
    `tc_egress`)."""
    how = TCX_INGRESS if hook == "tc_ingress" else TCX_EGRESS
    if libbpf.bpf_prog_attach_opts(prog_fd, self.ifindex, how, None) != 0:
      raise OSError(ctypes.get_errno(),
                    "tcx attach to the TUN device failed (Linux 6.6+)")

  def _drain(self) -> list[bytes]:
    out = []
    while True:
      try:
        out.append(os.read(self.fd, 65535))
      except BlockingIOError:
        return out

  def _collect(self, want: tuple | None) -> tuple[bytes, list[bytes]]:
    """(the case's packet, the others) the device sends until quiet."""
    mine, others = b"", []
    deadline = time.monotonic() + _QUIET_S
    while True:
      left = deadline - time.monotonic()
      ready, _, _ = select.select([self.fd], [], [], max(left, 0))
      if not ready:
        return mine, others
      for p in self._drain():
        if not mine and want is not None and flow_of(p) == want:
          mine = p
        else:
          others.append(p)
      deadline = time.monotonic() + _QUIET_S

  def run(self, packet: bytes, hook: str, mark: int = 0) -> Outcome:
    """Run the bare IP `packet` through the device's `hook`. `mark`: the
    mark an egress packet's socket gives it (SO_MARK)."""
    self._drain()
    before = _ip_in_receives()
    if hook == "tc_egress":
      proto = _ETH_P_IPV6 if packet[0] >> 4 == 6 else _ETH_P_IP
      s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                        socket.htons(proto))
      try:
        if mark:
          s.setsockopt(socket.SOL_SOCKET, _SO_MARK, mark)
        s.bind((self.name, proto))
        try:
          s.sendto(packet, (self.name, proto))
        except OSError as exc:
          # A packet the egress program drops is NET_XMIT_DROP to the
          # socket, which a packet socket reports as ENOBUFS.
          if exc.errno != errno.ENOBUFS:
            raise
        mine, others = self._collect(flow_of(packet))
      finally:
        s.close()
      taken = _ip_in_receives() - before
      action = (bpf_runner.XdpAction.PASS if mine
                else bpf_runner.XdpAction.DROP)
      return Outcome(action, mine, others, taken)
    os.write(self.fd, packet)
    _mine, others = self._collect(None)
    taken = _ip_in_receives() - before
    action = (bpf_runner.XdpAction.PASS if taken
              else bpf_runner.XdpAction.DROP)
    return Outcome(action, b"", others, max(taken - 1, 0))
