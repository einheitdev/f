"""BPF oracle for a handoff zone's case (FWL_V04_SPEC.md § Handoff).

A handoff zone's program runs at the tc ingress of an L3 device -- the
node's WireGuard device -- where a packet has no Ethernet header: the
skb's data starts at the IP header. `BPF_PROG_TEST_RUN` cannot show a
tc program such a packet: it reads every test input as an Ethernet
frame. Nor would it show where a redirect went, or whether the frame
reached the other interface's stack as its own.

So in a child process in a fresh network namespace (the node) this
module:

  1. makes a TUN device (`IFF_TUN | IFF_NO_PI`): an L3 device of the
     kind WireGuard is (ARPHRD_NONE), whose ingress takes a bare IP
     packet written to its file descriptor;
  2. builds one veth pair per `endpoints:` entry, the node's side named
     and addressed as the case says, with a packet socket on it;
  3. loads the compiled object, fills the maps as `fd` does (the
     endpoint addresses under the ifindexes the kernel gave the veths),
     and attaches the program to the TUN device's ingress (tcx);
  4. writes the case's packet -- the IP datagram of the case's frame,
     without its Ethernet header -- into the TUN device and reports
     which endpoint interfaces received a frame (as the kernel tags an
     incoming frame: addressed to the interface itself, or to another
     host), the frame they received, the `fwl_handoff_stats` slots the
     program moved, and whether the packet went on to the stack where
     it arrived: the namespace's IP input counter moved and no endpoint
     received it.

The verdict reported is therefore what the kernel did. Needs root;
without it `run` raises `bpf_runner.BpfUnavailable` and the oracle
skips.
"""
from __future__ import annotations
import ctypes
import fcntl
import ipaddress
import json
import os
import select
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import bpf_runner
from . import emitter
from . import endpoint_addrs as ep_addrs
from .netns_oracle import NetnsError


_ETH_P_ALL = 0x0003
# The packet types a packet socket reports (<linux/if_packet.h>): to
# this interface, or to another host. Broadcast and multicast frames
# are no packet the program handed over.
_PACKET_HOST = 0
_PACKET_OTHERHOST = 3
# tcx, from <linux/bpf.h> enum bpf_attach_type.
_BPF_TCX_INGRESS = 46
# <linux/if_tun.h>.
_TUNSETIFF = 0x400454CA
_IFF_TUN = 0x0001
_IFF_NO_PI = 0x1000
# The L3 device the program runs on.
_DEVICE = "fwlh0"
# How long the capture waits for one more frame after the last one.
_CAPTURE_QUIET_S = 0.3


@dataclass
class HandoffResult:
  """What the kernel did with the packet the TUN device received."""
  action: bpf_runner.XdpAction
  # The frame an endpoint interface received, or b"" for none.
  output_packet: bytes
  # Endpoint interfaces that received the frame addressed to themselves.
  handed: list[str]
  # Endpoint interfaces that received it addressed to another host: a
  # frame their stack drops.
  other_host: list[str]
  # `fwl_handoff_stats` slots the packet moved, by lower-case name.
  handoff_stats: dict[str, int]
  counter_deltas: dict[int, int]
  log_events: list


def run(c_source: str, packet: bytes,
        map_init: dict[str, dict[bytes, bytes]],
        endpoints: tuple) -> HandoffResult:
  """Run `c_source` on an L3 device against the bare IP `packet`.

  `map_init` must not hold the endpoint address maps: their values need
  the ifindexes the namespace hands out, so the child writes them.
  Raises BpfUnavailable when not root, NetnsError when the child fails.
  """
  if not bpf_runner.can_build_netns():
    raise bpf_runner.BpfUnavailable(
      "a handoff case needs CAP_SYS_ADMIN and CAP_NET_ADMIN to build its "
      "network namespace")
  with bpf_runner.compile_c(c_source) as prog:
    request = {
      "obj": str(prog.obj_path),
      "packet": packet.hex(),
      "map_init": {
        name: {k.hex(): v.hex() for k, v in entries.items()}
        for name, entries in map_init.items()
      },
      "stat_names": emitter.handoff_stat_names(c_source),
      "endpoints": [
        {"ifname": e.ifname, "addrs": [str(a) for a in e.addrs],
         "mac": e.mac, "host_mac": e.host_mac, "ident": e.ident,
         "zone": e.zone}
        for e in endpoints
      ],
    }
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    proc = subprocess.run(
      [sys.executable, "-m", "fwl.handoff_oracle"],
      input=json.dumps(request).encode(), capture_output=True, env=env,
      preexec_fn=lambda: os.unshare(os.CLONE_NEWNET), timeout=60,
      check=False,
    )
  if proc.returncode != 0:
    raise NetnsError(
      "handoff oracle failed: " + proc.stderr.decode("utf-8", "replace"))
  out = json.loads(proc.stdout)
  return HandoffResult(
    action=bpf_runner.XdpAction(out["action"]),
    output_packet=bytes.fromhex(out["output_packet"]),
    handed=out["handed"],
    other_host=out["other_host"],
    handoff_stats=out["handoff_stats"],
    counter_deltas={},
    log_events=[],
  )


# --- the child: everything below runs inside the node namespace ------


def _sh(*args: str) -> None:
  """Run an `ip` command; a failure is the case's endpoints being wrong."""
  proc = subprocess.run(args, capture_output=True, check=False)
  if proc.returncode != 0:
    raise RuntimeError(f"{' '.join(args)}: "
                       f"{proc.stderr.decode('utf-8', 'replace').strip()}")


def _ipv6_default(on: bool) -> None:
  """Whether interfaces made from here have IPv6: the veths have none,
  so nothing of theirs reaches the input counter; the TUN device has it,
  so an IPv6 packet the program passes does. Never chatty: no DAD, no
  router solicitation."""
  base = Path("/proc/sys/net/ipv6/conf/default")
  (base / "disable_ipv6").write_text("0" if on else "1")
  (base / "dad_transmits").write_text("0")
  (base / "router_solicitations").write_text("0")


def _tun() -> int:
  """The L3 device, up; its file descriptor (closing it removes it)."""
  fd = os.open("/dev/net/tun", os.O_RDWR)
  ifr = struct.pack("16sH", _DEVICE.encode(), _IFF_TUN | _IFF_NO_PI)
  fcntl.ioctl(fd, _TUNSETIFF, ifr)
  _sh("ip", "link", "set", _DEVICE, "up")
  return fd


def _veth(name: str, mac: str, peer: str) -> socket.socket:
  """A veth whose node side is `name` with `mac`, both ends up here;
  a packet socket on `name`."""
  _sh("ip", "link", "add", name, "address", mac, "type", "veth", "peer",
      "name", peer)
  _sh("ip", "link", "set", name, "up")
  _sh("ip", "link", "set", peer, "up")
  s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                    socket.htons(_ETH_P_ALL))
  s.bind((name, _ETH_P_ALL))
  s.setblocking(False)
  return s


def _ip_in_receives() -> int:
  """The namespace's IPv4 and IPv6 input counters, summed: what the
  stack's IP input took in, on any interface."""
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


def _capture(
    socks: dict[str, socket.socket]) -> list[tuple[str, int, bytes]]:
  """(interface, packet type, frame) of every frame an endpoint
  interface received, until the line is quiet."""
  got = []
  by_fd = {s.fileno(): name for name, s in socks.items()}
  while socks:
    ready, _, _ = select.select(list(socks.values()), [], [],
                                _CAPTURE_QUIET_S)
    if not ready:
      break
    for s in ready:
      frame, addr = s.recvfrom(65535)
      if addr[2] in (_PACKET_HOST, _PACKET_OTHERHOST):
        got.append((by_fd[s.fileno()], addr[2], frame))
  return got


def _child(request: dict[str, Any]) -> dict[str, Any]:
  """Build the node, attach, write the packet, report."""
  _ipv6_default(False)
  _sh("ip", "link", "set", "lo", "up")
  endpoints = tuple(
    ep_addrs.Endpoint(
      ifname=e["ifname"],
      addrs=tuple(ipaddress.ip_address(a) for a in e["addrs"]),
      mac=e["mac"], host_mac=e["host_mac"], ident=e["ident"],
      zone=e["zone"])
    for e in request["endpoints"]
  )
  socks: dict[str, socket.socket] = {}
  tun = None
  try:
    for k, ep in enumerate(endpoints):
      socks[ep.ifname] = _veth(ep.ifname, ep.host_mac, f"fwlq{k}")
    _ipv6_default(True)
    tun = _tun()
    return _run_in_node(request, endpoints, socks, tun)
  finally:
    for s in socks.values():
      s.close()
    if tun is not None:
      os.close(tun)


def _run_in_node(request, endpoints, socks, tun) -> dict[str, Any]:
  """Load, seed, attach, write, capture."""
  libbpf = bpf_runner._open_libbpf()
  obj = libbpf.bpf_object__open_file(request["obj"].encode(), None)
  if not obj or libbpf.bpf_object__load(obj) != 0:
    raise OSError(ctypes.get_errno(), "bpf_object__load failed")
  try:
    for name, entries in request["map_init"].items():
      # The case's state may seed maps of the zone it hands to (its
      # address slot) that this object does not declare.
      if not libbpf.bpf_object__find_map_by_name(obj, name.encode()):
        continue
      bpf_runner._populate_map(libbpf, obj, name, {
        bytes.fromhex(k): bytes.fromhex(v) for k, v in entries.items()
      })
    for name, entries in ep_addrs.map_entries(
        endpoints, socket.if_nametoindex, emitter.EP_ADDR_MAP4,
        emitter.EP_ADDR_MAP6).items():
      if libbpf.bpf_object__find_map_by_name(obj, name.encode()):
        bpf_runner._populate_map(libbpf, obj, name, entries)
    prog_fd, _prog_type = bpf_runner._resolve_entry_prog(libbpf, obj)
    names = {int(k): v for k, v in request["stat_names"].items()}
    before = bpf_runner.read_percpu_slots(
      libbpf, obj, emitter.HANDOFF_STATS_MAP.encode())
    rc = libbpf.bpf_prog_attach_opts(
      prog_fd, socket.if_nametoindex(_DEVICE), _BPF_TCX_INGRESS, None)
    if rc != 0:
      raise OSError(ctypes.get_errno(),
                    "tcx attach to the TUN device failed (Linux 6.6+)")
    received = _ip_in_receives()
    os.write(tun, bytes.fromhex(request["packet"]))
    frames = _capture(socks)
    received = _ip_in_receives() - received
    after = bpf_runner.read_percpu_slots(
      libbpf, obj, emitter.HANDOFF_STATS_MAP.encode())
    stats = {names.get(k, str(k)): v - before.get(k, 0)
             for k, v in after.items() if v - before.get(k, 0)}
    handed = sorted({n for n, kind, _ in frames if kind == _PACKET_HOST})
    other = sorted({n for n, kind, _ in frames if kind != _PACKET_HOST})
    if frames:
      action = bpf_runner.XdpAction.REDIRECT
    elif received:
      action = bpf_runner.XdpAction.PASS
    else:
      action = bpf_runner.XdpAction.DROP
    return {
      "action": action.value,
      "output_packet": frames[0][2].hex() if frames else "",
      "handed": handed,
      "other_host": other,
      "handoff_stats": stats,
    }
  finally:
    libbpf.bpf_object__close(obj)


def main() -> int:
  """Child entry point: a JSON request on stdin, a JSON result on stdout."""
  request = json.loads(sys.stdin.buffer.read())
  json.dump(_child(request), sys.stdout)
  return 0


if __name__ == "__main__":
  sys.exit(main())
