"""BPF oracle for a `.pkt` case with `endpoints:` (IV-A3).

`BPF_PROG_RUN` can say that a tc program redirected a frame and show
the frame it rewrote, but not where the frame went: the redirect is
never executed, and `bpf_redirect_peer` names an interface by ifindex,
which the test run does not report. A delivery that picked the wrong
pod's interface, with the right pod's MACs, would pass every check that
reads only the frame.

This module closes that gap. In a child process in a fresh network
namespace (the node) it:

  1. builds one veth pair per `endpoints:` entry -- the node's side
     named and addressed as the case says, the pod's side in a network
     namespace of its own, as a pod's is -- plus a sender pod the
     program under test polices;
  2. loads the compiled object and fills the endpoint maps the way
     `fd` does: the sender's identity under its interface, each
     endpoint's addresses under the ifindex the kernel gave its veth;
  3. runs the program once under BPF_PROG_TEST_RUN, which yields the
     verdict, the rewritten frame, and the `fwl_ep_stats` it moved; and
  4. attaches the program to the ingress of the sender's veth (tcx),
     sends the case's frame from inside the sender pod, and reports
     which endpoint pods the frame -- exactly as step 3 rewrote it --
     arrived in.

The delivery reported is therefore what the kernel did, not what the
program computed. Needs root; without it `run` raises
`bpf_runner.BpfUnavailable` and the oracle skips.
"""
from __future__ import annotations
import ctypes
import ipaddress
import json
import os
import select
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import bpf_runner
from . import emitter
from . import endpoint_addrs as ep_addrs
from .netns_oracle import NetnsError


_ETH_P_ALL = 0x0003
_PACKET_OUTGOING = 4
# tcx, from <linux/bpf.h> enum bpf_attach_type.
_BPF_TCX_INGRESS = 46
# How long the capture waits for one more frame after the last one.
_CAPTURE_QUIET_S = 0.3
# The sender pod: the endpoint the program under test runs for. Its
# MACs come from a block `endpoint_addrs` cases never use.
_SENDER = "fwls0"
_SENDER_PEER = "fwlsp"
_SENDER_MAC = "0a:fe:00:00:01:00"
_SENDER_PEER_MAC = "0a:fe:00:00:01:01"
# A planted defect, for the vacuity test only: file each endpoint's
# addresses under the ifindex of the endpoint this many places after it
# in the case, MACs untouched. The child does the filing, so the seam
# has to travel in the request; 0 is the oracle as it is.
PLANT_IFINDEX_ROTATION = 0


@dataclass
class EndpointResult:
  """What the kernel did with the frame, among the case's endpoints."""
  action: bpf_runner.XdpAction
  output_packet: bytes
  counter_deltas: dict[int, int]
  # `fwl_ep_stats` slots the test run moved, by lower-case name.
  endpoint_stats: dict[str, int]
  # Endpoint interfaces whose pod received the frame, in case order.
  delivered: list[str]
  # `fwl_ep_guard` slots the test run moved (slot -> delta): what the
  # source check dropped. Empty for an object without it.
  guard_deltas: dict[int, int] = field(default_factory=dict)
  # The ring buffer is not read in the namespace; `pkt` refuses an
  # endpoints case that asserts log events, so this stays empty.
  log_events: list = field(default_factory=list)


def run(
  c_source: str,
  packet: bytes,
  map_init: dict[str, dict[bytes, bytes]],
  n_counter_slots: int,
  endpoints: tuple,
  endpoint_ident: int | None,
  sender: str | None = None,
  sender_addrs: tuple = (),
) -> EndpointResult:
  """Run `c_source` against `packet` among `endpoints`. See module doc.

  `map_init` must not hold the endpoint maps: their keys and values
  need the ifindexes the namespace hands out, so the child writes them.
  `sender` names the endpoint the program runs for, whose veth it is
  attached to and whose pod sends the frame; without one the oracle
  builds a pod of its own, recorded with `sender_addrs`. Either way the
  running endpoint's addresses are what its source check reads.
  Raises BpfUnavailable when not root, NetnsError when the child fails.
  """
  if not bpf_runner.can_build_netns():
    raise bpf_runner.BpfUnavailable(
      "an endpoints case needs CAP_SYS_ADMIN and CAP_NET_ADMIN to build "
      "its network namespaces"
    )
  for ep in endpoints:
    if ep.mac.startswith("0a:fe:") or ep.host_mac.startswith("0a:fe:"):
      raise ValueError(f"endpoint {ep.ifname}: MACs 0a:fe:* are the "
                       f"oracle's own")
  with bpf_runner.compile_c(c_source) as prog:
    request = {
      "obj": str(prog.obj_path),
      "packet": packet.hex(),
      "map_init": {
        name: {k.hex(): v.hex() for k, v in entries.items()}
        for name, entries in map_init.items()
      },
      "n_counter_slots": n_counter_slots,
      "stat_names": emitter.endpoint_stat_names(c_source),
      "reads_ident": f"{emitter.ENDPOINT_MAP} SEC" in c_source,
      "endpoint_ident": endpoint_ident,
      "rotate": PLANT_IFINDEX_ROTATION,
      "sender": sender,
      "sender_addrs": [str(a) for a in sender_addrs],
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
      [sys.executable, "-m", "fwl.endpoint_oracle"],
      input=json.dumps(request).encode(), capture_output=True, env=env,
      preexec_fn=lambda: os.unshare(os.CLONE_NEWNET), timeout=60,
      check=False,
    )
  if proc.returncode != 0:
    raise NetnsError(
      "endpoint oracle failed: " + proc.stderr.decode("utf-8", "replace")
    )
  out = json.loads(proc.stdout)
  return EndpointResult(
    action=bpf_runner.XdpAction(out["action"]),
    output_packet=bytes.fromhex(out["output_packet"]),
    counter_deltas={int(k): v for k, v in out["counter_deltas"].items()},
    endpoint_stats=out["endpoint_stats"],
    delivered=out["delivered"],
    guard_deltas={int(k): v for k, v in out["guard_deltas"].items()},
  )


# --- the child: everything below runs inside the node namespace ------


def _sh(*args: str) -> None:
  """Run an `ip` command; a failure is the case's endpoints being wrong."""
  proc = subprocess.run(args, capture_output=True, check=False)
  if proc.returncode != 0:
    raise RuntimeError(f"{' '.join(args)}: "
                       f"{proc.stderr.decode('utf-8', 'replace').strip()}")


def _quiet_ipv6() -> None:
  """No DAD or RS chatter: nothing but the frame under test is sent."""
  for key in ("default", "all"):
    Path(f"/proc/sys/net/ipv6/conf/{key}/disable_ipv6").write_text("1")


class _Pod:
  """A network namespace held open by a child that does nothing.

  The node reaches into it with setns(2) to configure its interface
  and to open its packet socket; a socket stays in the namespace it was
  made in after the caller leaves. The holder exits when the oracle
  does, which takes the namespace and its veth with it.
  """

  def __init__(self):
    ready_r, ready_w = os.pipe()
    hold_r, hold_w = os.pipe()
    pid = os.fork()
    if pid == 0:
      # Nothing inherited may stay open here: another pod's hold pipe
      # would keep that pod's holder alive past its close, and the
      # oracle's stdout would keep the caller reading.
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
    # The holder is named by a pidfd, never by /proc/<pid>: in a pid
    # namespace of its own with the host's /proc still mounted, that
    # path is the host's process of the same number, and setns(2) on
    # its ns/net enters the host's network namespace. The child cannot
    # be reaped before close(), so the pid is still the holder's here.
    self._pidfd = os.pidfd_open(pid)
    self._hold = hold_w

  def enter(self, fn):
    """Run `fn()` inside this namespace and return its result.

    setns(2) on a pidfd needs Linux 5.8. It moves the calling thread
    only, so the way back is the thread's own namespace.
    """
    own = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    try:
      os.setns(self._pidfd, os.CLONE_NEWNET)
      try:
        return fn()
      finally:
        os.setns(own, os.CLONE_NEWNET)
    finally:
      os.close(own)

  def close(self):
    """Let the holder exit, and reap it."""
    os.close(self._hold)
    os.waitpid(self.pid, 0)
    os.close(self._pidfd)


def _veth_into(pod: _Pod, host: str, host_mac: str, peer: str,
               peer_mac: str) -> socket.socket:
  """A veth with `host` on the node and `peer` in `pod`, both up.

  Returns a packet socket on `peer`, opened inside the pod.
  """
  _sh("ip", "link", "add", host, "address", host_mac, "type", "veth",
      "peer", "name", peer, "address", peer_mac, "netns", str(pod.pid))
  _sh("ip", "link", "set", host, "up")

  def inside():
    _quiet_ipv6()
    _sh("ip", "link", "set", "lo", "up")
    _sh("ip", "link", "set", peer, "up")
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                      socket.htons(_ETH_P_ALL))
    s.bind((peer, _ETH_P_ALL))
    s.setblocking(False)
    return s

  return pod.enter(inside)


def _capture(socks: dict[str, socket.socket], want: bytes) -> list[str]:
  """Endpoints whose pod received exactly `want`, until the line is quiet.

  The whole frame, not "some frame arrived": a frame delivered into the
  right pod with the wrong MACs is dropped by that pod's stack.
  """
  got: set[str] = set()
  by_fd = {s.fileno(): name for name, s in socks.items()}
  while True:
    ready, _, _ = select.select(list(socks.values()), [], [],
                                _CAPTURE_QUIET_S)
    if not ready:
      break
    for s in ready:
      frame, addr = s.recvfrom(65535)
      if addr[2] != _PACKET_OUTGOING and frame == want:
        got.add(by_fd[s.fileno()])
  return sorted(got)


def _stat_totals(libbpf, obj, names: dict[int, str]) -> dict[str, int]:
  """`fwl_ep_stats`, summed across CPUs, by name; {} without the map."""
  bpf_map = libbpf.bpf_object__find_map_by_name(obj, b"fwl_ep_stats")
  if not bpf_map:
    return {}
  fd = libbpf.bpf_map__fd(bpf_map)
  nr_cpus = bpf_runner.num_possible_cpus()
  out: dict[str, int] = {}
  for slot, name in names.items():
    key = ctypes.c_uint32(slot)
    buf = (ctypes.c_ubyte * (8 * nr_cpus))()
    if libbpf.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) == 0:
      out[name] = sum(struct.unpack_from(f"<{nr_cpus}Q", bytes(buf)))
  return out


def _child(request: dict[str, Any]) -> dict[str, Any]:
  """Build the node and its pods, run the program twice, report."""
  _quiet_ipv6()
  _sh("ip", "link", "set", "lo", "up")
  endpoints = tuple(
    ep_addrs.Endpoint(
      ifname=e["ifname"],
      addrs=tuple(ipaddress.ip_address(a) for a in e["addrs"]),
      mac=e["mac"], host_mac=e["host_mac"], ident=e["ident"],
      zone=e["zone"])
    for e in request["endpoints"]
  )
  pods: list[_Pod] = []
  socks: dict[str, socket.socket] = {}
  try:
    for k, ep in enumerate(endpoints):
      pod = _Pod()
      pods.append(pod)
      socks[ep.ifname] = _veth_into(pod, ep.ifname, ep.host_mac,
                                    f"fwlq{k}", ep.mac)
    if request.get("sender"):
      # The program runs on one of the case's own endpoints.
      send_sock = socks[request["sender"]]
    else:
      sender = _Pod()
      pods.append(sender)
      send_sock = _veth_into(sender, _SENDER, _SENDER_MAC, _SENDER_PEER,
                             _SENDER_PEER_MAC)
    return _run_in_node(request, endpoints, socks, send_sock)
  finally:
    for s in socks.values():
      s.close()
    for pod in pods:
      pod.close()


def _run_in_node(request, endpoints, socks, send_sock) -> dict[str, Any]:
  """Load, seed, test-run, attach, send, capture."""
  libbpf = bpf_runner._open_libbpf()
  obj = libbpf.bpf_object__open_file(request["obj"].encode(), None)
  if not obj or libbpf.bpf_object__load(obj) != 0:
    raise OSError(ctypes.get_errno(), "bpf_object__load failed")
  try:
    for name, entries in request["map_init"].items():
      bpf_runner._populate_map(libbpf, obj, name, {
        bytes.fromhex(k): bytes.fromhex(v) for k, v in entries.items()
      })
    sender_name = request.get("sender") or _SENDER
    sender_ifindex = socket.if_nametoindex(sender_name)
    ident = request["endpoint_ident"]
    if request["reads_ident"] and ident is not None:
      # Under the test run the program sees loopback; attached, the
      # sender's veth. Both are this endpoint.
      bpf_runner._populate_map(libbpf, obj, emitter.ENDPOINT_MAP, {
        struct.pack("<I", i): struct.pack("<I", ident)
        for i in (bpf_runner.TC_TEST_IFINDEX, sender_ifindex)
      })
    names_in_order = [e.ifname for e in endpoints]
    rot = request.get("rotate", 0)

    def ifindex_of(name: str) -> int:
      at = (names_in_order.index(name) + rot) % len(names_in_order)
      return socket.if_nametoindex(names_in_order[at])

    for name, entries in ep_addrs.map_entries(
        endpoints, ifindex_of, emitter.EP_ADDR_MAP4,
        emitter.EP_ADDR_MAP6).items():
      if libbpf.bpf_object__find_map_by_name(obj, name.encode()):
        bpf_runner._populate_map(libbpf, obj, name, entries)
    # The endpoint the program runs for, as its source check sees it:
    # one of the case's, or the oracle's own pod with `sender_addrs`.
    if request.get("sender"):
      running = next(e for e in endpoints if e.ifname == request["sender"])
    else:
      running = ep_addrs.Endpoint(
        ifname=_SENDER,
        addrs=tuple(ipaddress.ip_address(a)
                    for a in request.get("sender_addrs", ())),
        mac=_SENDER_PEER_MAC, host_mac=_SENDER_MAC, ident=ident or 1,
        zone=endpoints[0].zone if endpoints else "")

    def file_running(ifindex: int) -> None:
      if not running.addrs:
        return
      for name, entries in ep_addrs.map_entries(
          (running,), lambda _n: ifindex, emitter.EP_ADDR_MAP4,
          emitter.EP_ADDR_MAP6).items():
        if libbpf.bpf_object__find_map_by_name(obj, name.encode()):
          bpf_runner._populate_map(libbpf, obj, name, entries)

    # Under the test run the program sees loopback, attached the veth:
    # the running endpoint's addresses are filed under each in turn.
    file_running(bpf_runner.TC_TEST_ADDR_IFINDEX)
    prog_fd, prog_type = bpf_runner._resolve_entry_prog(libbpf, obj)
    packet = bytes.fromhex(request["packet"])

    names = {int(k): v for k, v in request["stat_names"].items()}
    guard_before = bpf_runner.read_percpu_slots(libbpf, obj, b"fwl_ep_guard")
    before = _stat_totals(libbpf, obj, names)
    pre_counters = bpf_runner._read_counter_totals(
      libbpf, obj, request["n_counter_slots"]
    ) if request["n_counter_slots"] else {}
    action, out = bpf_runner._bpf_prog_test_run_out(prog_fd, packet,
                                                    prog_type)
    after = _stat_totals(libbpf, obj, names)
    guard_after = bpf_runner.read_percpu_slots(libbpf, obj, b"fwl_ep_guard")
    guard = {k: v - guard_before.get(k, 0) for k, v in guard_after.items()
             if v - guard_before.get(k, 0)}
    stats = {n: after[n] - before.get(n, 0) for n in after
             if after[n] - before.get(n, 0)}
    counters = bpf_runner._read_counter_totals(
      libbpf, obj, request["n_counter_slots"]
    ) if request["n_counter_slots"] else {}
    deltas = {s: counters[s] - pre_counters.get(s, 0) for s in counters
              if counters[s] - pre_counters.get(s, 0)}

    file_running(sender_ifindex)
    rc = libbpf.bpf_prog_attach_opts(prog_fd, sender_ifindex,
                                     _BPF_TCX_INGRESS, None)
    if rc != 0:
      raise OSError(ctypes.get_errno(),
                    "tcx attach to the sender's veth failed (Linux 6.6+)")
    send_sock.send(packet)
    delivered_set = set(_capture(socks, out))
    delivered = [e.ifname for e in endpoints if e.ifname in delivered_set]
    return {
      "action": action.value,
      "output_packet": out.hex(),
      "counter_deltas": {str(k): v for k, v in deltas.items()},
      "endpoint_stats": stats,
      "delivered": delivered,
      "guard_deltas": {str(k): v for k, v in guard.items()},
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
