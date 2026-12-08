"""BPF oracle for a `.pkt` case with a `topology:` (v0.4 § 6.3).

`BPF_PROG_RUN` on its own cannot say where a redirected frame goes. It
runs in the caller's network namespace, so `bpf_fib_lookup` answers
from whatever routing table the test host happens to have; the devmap
is empty, because a devmap entry must name a real device; and the
redirect is never executed, so no frame leaves anywhere. That is why
every redirect case used to skip this oracle, and why a redirect that
always left through the zone's FIRST interface passed all of them.

This module closes that gap for cases that describe their network. In
a child process in a fresh network namespace it:

  1. builds the box: one veth pair per `topology.interfaces` entry,
     named and addressed as the case says, plus its routes, its
     neighbours (permanent), and `ip_forward`;
  2. loads the compiled object and fills each `fwl_devmap_<zone>` the
     way `fd` does — the zone's interfaces this box has, in declared
     order, slots 0..n-1;
  3. runs the program once with `ingress_ifindex` set, which yields the
     verdict, the rewritten frame and the counters; and
  4. for an XDP_REDIRECT, runs it again with
     `BPF_F_TEST_XDP_LIVE_FRAMES`, which makes the kernel EXECUTE the
     redirect, and reads which veth peers the frame arrived on.

The egress reported is therefore what the kernel transmitted, not what
the program computed. Needs root (namespace, links, BPF); without it
`run` raises `bpf_runner.BpfUnavailable` and the oracle skips.
"""
from __future__ import annotations
import ctypes
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import bpf_runner
from . import topology as topo


# The receive side of each veth pair. Its MAC is drawn from a block the
# parse never hands out to a case (`_PEER_MAC_PREFIX`), so a frame that
# arrives addressed to a peer is one this module addressed.
_PEER_MAC_PREFIX = "0a:fe:00:00:00:"
_ETH_P_ALL = 0x0003
_BPF_F_TEST_XDP_LIVE_FRAMES = 1 << 1
# How long the capture waits for one more frame after the last one. The
# live run flushes the redirect before it returns; what is left is the
# veth peer's NAPI poll, which is microseconds.
_CAPTURE_QUIET_S = 0.3

_XDP_PASS_SRC = """\
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// On a veth PEER, an XDP program is what enables the NAPI path that
// ndo_xdp_xmit delivers into; without one a redirected frame is dropped
// before the peer sees it.
SEC("xdp")
int xdp_pass(struct xdp_md *ctx) {
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
"""

_ROUTE_STAT_RE = re.compile(r"#define FWL_ROUTE_STAT_(\w+)\s+(\d+)")


class NetnsError(Exception):
  """The child failed: the case's network could not be built, or the run
  did something the oracle cannot report.

  Deliberately not a RuntimeError. The BPF oracle reads a RuntimeError
  from an ordinary redirect run as "the devmap was empty, nothing to
  observe" and SKIPS; a topology case exists to observe exactly that,
  so its failure must fail.
  """


@dataclass
class NetnsResult:
  """What the kernel did with the frame, inside the case's network."""
  action: bpf_runner.XdpAction
  output_packet: bytes
  counter_deltas: dict[int, int]
  # `fwl_route_stats` slots that moved, by lower-case name.
  route_stats: dict[str, int]
  # Interfaces the live run transmitted the frame on, in topology order.
  egress: list[str]
  # The verdict counter rows the first run moved (`bpf_runner.
  # read_verdicts`), by verdict; {} for an object that counts none.
  verdict_deltas: dict[str, dict[str, int]] = field(default_factory=dict)
  # The ring buffer is not read in the namespace; `pkt` refuses a
  # topology case that asserts log events, so this stays empty.
  log_events: list = field(default_factory=list)


def route_stat_names(c_source: str) -> dict[int, str]:
  """Slot -> name for `fwl_route_stats`, read off the emitted #defines.

  Read from the source rather than restated here, so the oracle cannot
  disagree with the program about which slot is which. `SLOTS` is the
  array length, not a slot.
  """
  return {
    int(n): name.lower() for name, n in _ROUTE_STAT_RE.findall(c_source)
    if name != "SLOTS"
  }


def _encode_topology(net: topo.Topology) -> dict[str, Any]:
  """The topology as JSON for the child process."""
  return {
    "ingress": net.ingress,
    "forwarding": net.forwarding,
    "interfaces": [
      {"name": i.name, "mac": i.mac,
       "addr": str(i.addr) if i.addr is not None else None}
      for i in net.interfaces
    ],
    "routes": [
      {"dst": str(r.dst), "via": str(r.via) if r.via else None,
       "kind": r.kind}
      for r in net.routes
    ],
    "neighbours": [
      {"iface": n.iface, "ip": str(n.ip), "mac": n.mac}
      for n in net.neighbours
    ],
  }


def run(
  c_source: str,
  packet: bytes,
  map_init: dict[str, dict[bytes, bytes]],
  n_counter_slots: int,
  net: topo.Topology,
  devmaps: dict[str, list[str]],
) -> NetnsResult:
  """Run `c_source` against `packet` inside `net`. See the module doc.

  `devmaps` maps each devmap name the object declares to the interface
  names that fill it, slot by slot. Raises BpfUnavailable when not
  root, NetnsError when the child fails (its stderr is the message),
  and subprocess.CalledProcessError when clang does.
  """
  if not bpf_runner.can_build_netns():
    raise bpf_runner.BpfUnavailable(
      "a topology case needs CAP_SYS_ADMIN and CAP_NET_ADMIN to build "
      "its network namespace (uid 0 in an unprivileged container has "
      "neither)"
    )
  for i in net.interfaces:
    if i.mac.startswith(_PEER_MAC_PREFIX):
      raise ValueError(f"interface {i.name}: MAC {i.mac} is in the block "
                       f"reserved for the oracle's veth peers")
  with bpf_runner.compile_c(c_source) as prog, \
       bpf_runner.compile_c(_XDP_PASS_SRC) as xdp_pass:
    request = {
      "obj": str(prog.obj_path),
      "pass_obj": str(xdp_pass.obj_path),
      "packet": packet.hex(),
      "map_init": {
        name: {k.hex(): v.hex() for k, v in entries.items()}
        for name, entries in map_init.items()
      },
      "devmaps": devmaps,
      "n_counter_slots": n_counter_slots,
      "route_stat_names": route_stat_names(c_source),
      "topology": _encode_topology(net),
    }
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    proc = subprocess.run(
      [sys.executable, "-m", "fwl.netns_oracle"],
      input=json.dumps(request).encode(), capture_output=True, env=env,
      preexec_fn=lambda: os.unshare(os.CLONE_NEWNET), timeout=60,
      check=False,
    )
  if proc.returncode != 0:
    raise NetnsError(
      "netns oracle failed: " + proc.stderr.decode("utf-8", "replace")
    )
  out = json.loads(proc.stdout)
  return NetnsResult(
    action=bpf_runner.XdpAction(out["action"]),
    output_packet=bytes.fromhex(out["output_packet"]),
    counter_deltas={int(k): v for k, v in out["counter_deltas"].items()},
    route_stats=out["route_stats"],
    egress=out["egress"],
    verdict_deltas=out.get("verdicts", {}),
  )


# --- the child: everything below runs inside the new namespace -------


def _sh(*args: str) -> None:
  """Run an `ip` command; a failure is the case's topology being wrong."""
  proc = subprocess.run(args, capture_output=True, check=False)
  if proc.returncode != 0:
    raise RuntimeError(f"{' '.join(args)}: "
                       f"{proc.stderr.decode('utf-8', 'replace').strip()}")


def _sysctl(path: str, value: str) -> None:
  """Write a per-namespace sysctl (/proc/sys/net is the caller's netns)."""
  Path("/proc/sys", path).write_text(value, encoding="ascii")


def _build(net: dict[str, Any]) -> dict[str, str]:
  """Create the box. Returns interface name -> its veth peer's name."""
  # Nothing but the frame under test may reach a capture: no IPv6
  # DAD/RS chatter from links coming up.
  _sysctl("net/ipv6/conf/default/disable_ipv6", "1")
  _sysctl("net/ipv6/conf/all/disable_ipv6", "1")
  _sh("ip", "link", "set", "lo", "up")
  peers: dict[str, str] = {}
  for k, i in enumerate(net["interfaces"]):
    peer = f"fwlp{k}"
    peers[i["name"]] = peer
    _sh("ip", "link", "add", i["name"], "address", i["mac"], "type", "veth",
        "peer", "name", peer, "address", f"{_PEER_MAC_PREFIX}{k:02x}")
    if i["addr"]:
      _sh("ip", "addr", "add", i["addr"], "dev", i["name"])
    _sh("ip", "link", "set", peer, "up")
    _sh("ip", "link", "set", i["name"], "up")
  for r in net["routes"]:
    if r["kind"] == "unicast":
      _sh("ip", "route", "add", r["dst"], "via", r["via"])
    else:
      _sh("ip", "route", "add", r["kind"], r["dst"])
  for n in net["neighbours"]:
    _sh("ip", "neigh", "replace", n["ip"], "lladdr", n["mac"], "dev",
        n["iface"], "nud", "permanent")
  # `all` propagates to every existing device; the peers are then
  # turned back off so that nothing a peer receives is forwarded by
  # this namespace's own stack into another capture.
  _sysctl("net/ipv4/conf/all/forwarding", "1" if net["forwarding"] else "0")
  for peer in peers.values():
    _sysctl(f"net/ipv4/conf/{peer}/forwarding", "0")
  return peers


class _XdpMd(ctypes.Structure):
  """`struct xdp_md` as BPF_PROG_RUN's ctx_in."""
  _fields_ = [
    ("data", ctypes.c_uint32),
    ("data_end", ctypes.c_uint32),
    ("data_meta", ctypes.c_uint32),
    ("ingress_ifindex", ctypes.c_uint32),
    ("rx_queue_index", ctypes.c_uint32),
    ("egress_ifindex", ctypes.c_uint32),
  ]


def _test_run(prog_fd: int, packet: bytes, ingress_ifindex: int,
              live: bool) -> tuple[int, bytes]:
  """BPF_PROG_TEST_RUN arriving on `ingress_ifindex`.

  Returns (retval, frame as the program left it). A live run returns
  no frame: the kernel forbids data_out there, because the frame has
  been handed to the redirect (or the stack) instead.
  """
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * max(len(packet) + 256, 1500))()
  md = _XdpMd(data=0, data_end=len(packet), data_meta=0,
              ingress_ifindex=ingress_ifindex, rx_queue_index=0,
              egress_ifindex=0)
  attr = bpf_runner._BpfAttrTestRun(
    prog_fd=prog_fd, retval=0,
    data_size_in=len(packet),
    data_size_out=0 if live else len(data_out),
    data_in=ctypes.addressof(data_in),
    data_out=0 if live else ctypes.addressof(data_out),
    repeat=1, duration=0,
    ctx_size_in=ctypes.sizeof(md), ctx_size_out=0,
    ctx_in=ctypes.addressof(md), ctx_out=0,
    flags=_BPF_F_TEST_XDP_LIVE_FRAMES if live else 0,
    cpu=0, batch_size=0,
  )
  rc = libc.syscall(bpf_runner._NR_BPF, bpf_runner._BPF_PROG_TEST_RUN,
                    ctypes.byref(attr), ctypes.sizeof(attr))
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN (live={live}): "
                       f"{os.strerror(err)}")
  return attr.retval, (b"" if live else bytes(data_out[:attr.data_size_out]))


def _percpu_array_totals(libbpf, obj, name: bytes, slots: int) -> dict:
  """Sum each slot of a per-CPU u64 array across CPUs; {} if absent."""
  bpf_map = libbpf.bpf_object__find_map_by_name(obj, name)
  if not bpf_map:
    return {}
  fd = libbpf.bpf_map__fd(bpf_map)
  nr_cpus = bpf_runner.num_possible_cpus()
  totals: dict[int, int] = {}
  for slot in range(slots):
    key = ctypes.c_uint32(slot)
    buf = (ctypes.c_ubyte * (8 * nr_cpus))()
    if libbpf.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) != 0:
      continue
    total = sum(struct.unpack_from(f"<{nr_cpus}Q", bytes(buf)))
    if total:
      totals[slot] = total
  return totals


def _attach_pass(libbpf, pass_obj: str, ifindexes: list[int]) -> Any:
  """Load the no-op XDP program and attach it to every peer."""
  libbpf.bpf_xdp_attach.restype = ctypes.c_int
  libbpf.bpf_xdp_attach.argtypes = [ctypes.c_int, ctypes.c_int,
                                    ctypes.c_uint32, ctypes.c_void_p]
  obj = libbpf.bpf_object__open_file(pass_obj.encode(), None)
  if not obj or libbpf.bpf_object__load(obj) != 0:
    raise OSError(ctypes.get_errno(), "loading xdp_pass failed")
  prog = libbpf.bpf_object__find_program_by_name(obj, b"xdp_pass")
  fd = libbpf.bpf_program__fd(prog)
  for ifindex in ifindexes:
    if libbpf.bpf_xdp_attach(ifindex, fd, 0, None) != 0:
      raise OSError(ctypes.get_errno(), f"xdp attach to {ifindex} failed")
  return obj


def _capture(socks: dict[str, socket.socket], want: bytes) -> list[str]:
  """Interfaces whose peer received exactly `want`, until the line is quiet.

  Matching the whole frame, not "some frame arrived", is the point: a
  frame that left the right port with the wrong MACs is not an egress
  through that port in any sense the next hop would accept.
  """
  got: set[str] = set()
  by_fd = {s.fileno(): name for name, s in socks.items()}
  while True:
    ready, _, _ = select.select(list(socks.values()), [], [],
                                _CAPTURE_QUIET_S)
    if not ready:
      break
    for s in ready:
      frame = s.recv(65535)
      if frame == want:
        got.add(by_fd[s.fileno()])
  return sorted(got)


def _child(request: dict[str, Any]) -> dict[str, Any]:
  """Build the network, run the program twice, report. See module doc."""
  net = request["topology"]
  peers = _build(net)
  libbpf = bpf_runner._open_libbpf()
  pass_obj = _attach_pass(libbpf, request["pass_obj"],
                          [socket.if_nametoindex(p) for p in peers.values()])
  obj = libbpf.bpf_object__open_file(request["obj"].encode(), None)
  if not obj or libbpf.bpf_object__load(obj) != 0:
    raise OSError(ctypes.get_errno(), "bpf_object__load failed")
  try:
    for name, entries in request["map_init"].items():
      bpf_runner._populate_map(libbpf, obj, name, {
        bytes.fromhex(k): bytes.fromhex(v) for k, v in entries.items()
      })
    for name, members in request["devmaps"].items():
      bpf_runner._populate_map(libbpf, obj, name, {
        struct.pack("<I", slot): struct.pack("<I", socket.if_nametoindex(m))
        for slot, m in enumerate(members)
      })
    prog_fd, _prog_type = bpf_runner._resolve_entry_prog(libbpf, obj)
    packet = bytes.fromhex(request["packet"])
    ingress = socket.if_nametoindex(net["ingress"])

    retval, out = _test_run(prog_fd, packet, ingress, live=False)
    counters = bpf_runner._read_counter_totals(
      libbpf, obj, request["n_counter_slots"]
    ) if request["n_counter_slots"] else {}
    names = {int(k): v for k, v in request["route_stat_names"].items()}
    stats = {
      names[slot]: n for slot, n in _percpu_array_totals(
        libbpf, obj, b"fwl_route_stats", len(names)
      ).items()
    }
    # Read before the live run below, which runs the program again.
    verdicts = {
      name: row for name, row in bpf_runner.read_verdicts(
        libbpf, obj).items() if any(row.values())
    }
    action = {1: "XDP_DROP", 2: "XDP_PASS", 3: "XDP_TX",
              4: "XDP_REDIRECT"}.get(retval)
    if action is None:
      raise RuntimeError(f"unexpected XDP retval {retval}")

    egress: list[str] = []
    if action == "XDP_REDIRECT":
      socks: dict[str, socket.socket] = {}
      for iface, peer in peers.items():
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                          socket.htons(_ETH_P_ALL))
        s.bind((peer, _ETH_P_ALL))
        s.setblocking(False)
        socks[iface] = s
      _test_run(prog_fd, packet, ingress, live=True)
      found = set(_capture(socks, out))
      egress = [i["name"] for i in net["interfaces"] if i["name"] in found]
      for s in socks.values():
        s.close()
    return {
      "action": action,
      "output_packet": out.hex(),
      "counter_deltas": {str(k): v for k, v in counters.items()},
      "route_stats": stats,
      "egress": egress,
      "verdicts": verdicts,
    }
  finally:
    libbpf.bpf_object__close(obj)
    libbpf.bpf_object__close(pass_obj)


def main() -> int:
  """Child entry point: a JSON request on stdin, a JSON result on stdout."""
  request = json.loads(sys.stdin.buffer.read())
  json.dump(_child(request), sys.stdout)
  return 0


if __name__ == "__main__":
  sys.exit(main())
