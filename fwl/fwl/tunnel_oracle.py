"""BPF oracle for a `.pkt` case of a tunnel zone (§ Encapsulation).

A tunnel zone's programs drive a collect_md tunnel device with
`bpf_skb_set_tunnel_key` and `bpf_skb_get_tunnel_key`, and neither key
exists under BPF_PROG_TEST_RUN: the test run's skb has no tunnel
metadata to read, and the key the program sets is never seen, because
nothing encapsulates. A program that set the wrong VNI, or none, would
pass every check that reads the verdict and the stats.

This module runs the object on a real VXLAN device instead. In a child
process in a fresh network namespace (the node) it builds:

  * `fwlvx0`, a collect_md VXLAN device (`external`, UDP 8472, ARP off),
    the device a tunnel zone's endpoint is;
  * an underlay veth to a second namespace, the peer, which owns every
    node address the case's node map names, so a packet the node sends
    to any of them arrives there;
  * one veth per `endpoints:` entry with the pod's side in a namespace
    of its own, as `endpoint_oracle` does, for a decapsulated packet to
    be delivered to.

Then, for `hook: tc_egress` (encapsulation), it runs the program once
under BPF_PROG_TEST_RUN for the verdict and the stats, attaches it to
the device's egress (tcx), writes the case's frame onto the device with
a packet socket -- the frame meets the program, then the VXLAN driver --
and reports what the peer received on UDP 8472: the outer destination
(IP_PKTINFO) and the VNI. That is the key, as the kernel used it.

For `hook: tc_ingress` (decapsulation) it attaches the program to the
device's ingress, and the peer sends the case's frame inside a VXLAN
header with the case's `tunnel.ident` as its VNI, from `tunnel.remote`.
The kernel decapsulates and runs the program with the key it built.
The oracle reports the `fwl_tun_stats` and `fwl_ep_stats` it moved, the
pod the frame was delivered to (seen there, as the pod received it),
and the stamp: the mark of the frame as the pod's veth's egress hook
sees it (a tiny observer program), or, for a frame passed to the stack,
as a raw socket on the node receives it (SO_RCVMARK) -- every inner
destination is an address of the node's, so the stack delivers it.

Needs root; without it `run` raises `bpf_runner.BpfUnavailable`.
"""
from __future__ import annotations

import ctypes
import errno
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
from . import endpoint_oracle as epo
from .netns_oracle import NetnsError

VXLAN_PORT = 8472
_DEV = "fwlvx0"
_DEV_MAC = "0a:fe:00:00:02:00"
_UNDER = "fwlu0"
_UNDER_PEER = "fwlu1"
_NODE_ADDR = "10.255.255.1"
_PEER_ADDR = "10.255.255.2"
_DUMMY = "fwld0"
# tcx, from <linux/bpf.h> enum bpf_attach_type.
_BPF_TCX_INGRESS = 46
_BPF_TCX_EGRESS = 47
# <asm-generic/socket.h>: SO_RCVMARK (Linux 5.19) asks for the mark of
# every received packet as an SO_MARK control message.
_SO_RCVMARK = 75
_SO_MARK = 36
_QUIET_S = 0.4

# Records the mark of every frame the egress hook of a pod's veth sees:
# where a delivered frame is still on the node, and still stamped.
_OBSERVER_C = """\
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct fwl_obs_v { __u32 seen; __u32 mark; };

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct fwl_obs_v);
} fwl_obs SEC(".maps");

SEC("tc")
int fwl_obs_mark(struct __sk_buff *skb) {
  __u32 k = 0;
  struct fwl_obs_v *v = bpf_map_lookup_elem(&fwl_obs, &k);
  if (v) {
    v->seen += 1;
    v->mark = skb->mark;
  }
  return 0;
}

char _license[] SEC("license") = "GPL";
"""


@dataclass
class TunnelResult:
  """What the kernel did with the frame on a real tunnel device."""
  action: bpf_runner.XdpAction
  output_packet: bytes
  counter_deltas: dict[int, int]
  # `fwl_tun_stats` slots moved, by lower-case name.
  tunnel_stats: dict[str, int]
  # The key the device encapsulated with: {"remote": int, "ident": int},
  # or None when nothing left the node.
  encap: dict | None = None
  # The mark the frame carried after the program, or None when it was
  # seen nowhere a mark can be read.
  mark: int | None = None
  # Decapsulation: the endpoints the frame was delivered to, and the
  # `fwl_ep_stats` slots moved.
  delivered: list = field(default_factory=list)
  endpoint_stats: dict[str, int] = field(default_factory=dict)
  log_events: list = field(default_factory=list)


def run(c_source: str, packet: bytes, map_init: dict, n_counter_slots: int,
        hook: str, endpoints: tuple, tunnel_key: dict | None,
        endpoint_ident: int | None, node_addrs: tuple) -> TunnelResult:
  """Run a tunnel zone's object against `packet` on a real device.

  `node_addrs` are the node addresses the node map holds (the values):
  the peer owns them all. `map_init` must not hold the endpoint maps of
  a decapsulation case: they need the ifindexes the namespace gives
  out, so the child writes them.
  """
  if not bpf_runner.can_build_netns():
    raise bpf_runner.BpfUnavailable(
      "a tunnel case needs CAP_SYS_ADMIN and CAP_NET_ADMIN to build its "
      "network namespaces")
  with bpf_runner.compile_c(c_source) as prog, \
      bpf_runner.compile_c(_OBSERVER_C) as obs:
    request = {
      "obj": str(prog.obj_path),
      "observer": str(obs.obj_path),
      "packet": packet.hex(),
      "map_init": {
        name: {k.hex(): v.hex() for k, v in entries.items()}
        for name, entries in map_init.items()
      },
      "n_counter_slots": n_counter_slots,
      "tun_names": emitter.tun_stat_names(c_source),
      "ep_names": emitter.endpoint_stat_names(c_source),
      "reads_ident": f"{emitter.ENDPOINT_MAP} SEC" in c_source,
      "endpoint_ident": endpoint_ident,
      "hook": hook,
      "tunnel": tunnel_key,
      # The peer sends from the key's remote, whatever the node map says.
      "node_addrs": [str(ipaddress.IPv4Address(a)) for a in sorted(
        set(node_addrs) | ({tunnel_key["remote"]} if tunnel_key else set())
      )],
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
      [sys.executable, "-m", "fwl.tunnel_oracle"],
      input=json.dumps(request).encode(), capture_output=True, env=env,
      preexec_fn=lambda: os.unshare(os.CLONE_NEWNET), timeout=60,
      check=False,
    )
  if proc.returncode != 0:
    raise NetnsError(
      "tunnel oracle failed: " + proc.stderr.decode("utf-8", "replace"))
  out = json.loads(proc.stdout)
  return TunnelResult(
    action=bpf_runner.XdpAction(out["action"]),
    output_packet=bytes.fromhex(out["output_packet"]),
    counter_deltas={int(k): v for k, v in out["counter_deltas"].items()},
    tunnel_stats=out["tunnel_stats"],
    encap=out["encap"],
    mark=out["mark"],
    delivered=out["delivered"],
    endpoint_stats=out["endpoint_stats"],
  )


# --- the child: everything below runs inside the node namespace ------


def _named_stats(libbpf, obj, map_name: bytes, names: dict) -> dict:
  slots = bpf_runner.read_percpu_slots(libbpf, obj, map_name)
  return {names[k]: v for k, v in slots.items() if k in names}


def _delta(after: dict, before: dict) -> dict:
  return {k: v - before.get(k, 0) for k, v in after.items()
          if v - before.get(k, 0)}


def _attach(libbpf, prog_fd: int, ifindex: int, how: int) -> None:
  if libbpf.bpf_prog_attach_opts(prog_fd, ifindex, how, None) != 0:
    raise OSError(ctypes.get_errno(), "tcx attach failed (Linux 6.6+)")


def _build_underlay(peer: epo._Pod, node_addrs: list) -> None:
  """The node's underlay to the peer, which owns every node address."""
  epo._sh("ip", "link", "add", _UNDER, "type", "veth", "peer", "name",
          _UNDER_PEER, "netns", str(peer.pid))
  epo._sh("ip", "addr", "add", f"{_NODE_ADDR}/24", "dev", _UNDER)
  epo._sh("ip", "link", "set", _UNDER, "up")
  epo._sh("ip", "route", "add", "default", "via", _PEER_ADDR)

  def inside():
    epo._quiet_ipv6()
    epo._sh("ip", "link", "set", "lo", "up")
    epo._sh("ip", "addr", "add", f"{_PEER_ADDR}/24", "dev", _UNDER_PEER)
    for a in node_addrs:
      epo._sh("ip", "addr", "add", f"{a}/32", "dev", "lo")
    epo._sh("ip", "link", "set", _UNDER_PEER, "up")
  peer.enter(inside)


def _build_device() -> int:
  epo._sh("ip", "link", "add", _DEV, "address", _DEV_MAC, "type", "vxlan",
          "external", "dstport", str(VXLAN_PORT), "nolearning")
  epo._sh("ip", "link", "set", _DEV, "arp", "off", "up")
  return socket.if_nametoindex(_DEV)


def _sysctl(key: str, value: str) -> None:
  Path("/proc/sys/" + key.replace(".", "/")).write_text(value)


def _encap(request, libbpf, obj, prog_fd, peer, packet) -> dict:
  """Attach at egress, write the frame onto the device, read the peer."""
  dev = socket.if_nametoindex(_DEV)
  _attach(libbpf, prog_fd, dev, _BPF_TCX_EGRESS)

  def listen():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
    s.bind(("0.0.0.0", VXLAN_PORT))
    s.setblocking(False)
    return s
  rx = peer.enter(listen)
  try:
    tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    tx.bind((_DEV, 0))
    try:
      tx.send(packet)
    except OSError as exc:
      # The egress hook dropped it: dev_queue_xmit's NET_XMIT_DROP.
      if exc.errno != errno.ENOBUFS:
        raise
    tx.close()
    got = None
    while True:
      ready, _, _ = select.select([rx], [], [], _QUIET_S)
      if not ready:
        break
      data, anc, _flags, _addr = rx.recvmsg(65535, 256)
      dst = None
      for level, kind, raw in anc:
        if level == socket.IPPROTO_IP and kind == socket.IP_PKTINFO:
          # struct in_pktinfo { int ifindex; in_addr spec_dst; addr; }
          dst = socket.inet_ntoa(raw[8:12])
      if len(data) < 8 or data[0] != 0x08:
        continue
      vni = int.from_bytes(data[4:7], "big")
      got = {"remote": int(ipaddress.IPv4Address(dst)), "ident": vni,
             "inner": data[8:].hex()}
    return got
  finally:
    rx.close()


def _inner_destination(packet: bytes) -> tuple:
  """(family, destination, protocol) of an untagged inner frame, or
  (None, None, None) for anything else."""
  if len(packet) >= 34 and packet[12:14] == b"\x08\x00":
    return 4, socket.inet_ntoa(packet[30:34]), packet[23]
  if len(packet) >= 54 and packet[12:14] == b"\x86\xdd":
    return 6, socket.inet_ntop(socket.AF_INET6, packet[38:54]), packet[20]
  return None, None, None


def _enable_ipv6(dev: str) -> None:
  """IPv6 on `dev` alone, with no address of its own and no DAD."""
  for key, value in (("addr_gen_mode", "1"), ("accept_dad", "0"),
                     ("disable_ipv6", "0")):
    _sysctl(f"net.ipv6.conf.{dev}.{key}", value)


def _decap(request, libbpf, obj, prog_fd, peer, packet, socks,
           observers) -> tuple[dict | None, bytes | None, list]:
  """Attach at ingress, send the frame in VXLAN from the peer, observe.

  Returns (where the stamp was read and what it was, the frame a pod
  received, the pods that received it).
  """
  dev = socket.if_nametoindex(_DEV)
  _attach(libbpf, prog_fd, dev, _BPF_TCX_INGRESS)
  key = request["tunnel"]
  # Whatever reaches the stack is for an address of this node's.
  family, inner_dst, proto = _inner_destination(packet)
  raw = None
  if family == 4 and proto in (1, 6, 17):
    epo._sh("ip", "link", "add", _DUMMY, "type", "dummy")
    epo._sh("ip", "addr", "add", f"{inner_dst}/32", "dev", _DUMMY)
    epo._sh("ip", "link", "set", _DUMMY, "up")
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
  elif family == 6 and proto in (6, 17, 58):
    # IPv6 is off in the node (no DAD or RS chatter); the device the
    # packet arrives on and the one holding its destination need it.
    epo._sh("ip", "link", "add", _DUMMY, "type", "dummy")
    for dev in (_DEV, _DUMMY):
      _enable_ipv6(dev)
    epo._sh("ip", "-6", "addr", "add", f"{inner_dst}/128", "dev", _DUMMY,
            "nodad")
    epo._sh("ip", "link", "set", _DUMMY, "up")
    raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, proto)
  if raw is not None:
    raw.setsockopt(socket.SOL_SOCKET, _SO_RCVMARK, 1)
    raw.setblocking(False)
  remote = (str(ipaddress.IPv4Address(key["remote"]))
            if key is not None else _PEER_ADDR)
  vni = key["ident"] if key is not None else 0
  datagram = (bytes([0x08, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\0"
              + packet)

  def send():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((remote, 0))
    s.sendto(datagram, (_NODE_ADDR, VXLAN_PORT))
    s.close()
  peer.enter(send)
  stack_mark = None
  pod_frames: dict[str, bytes] = {}
  wait = list(socks.values()) + ([raw] if raw is not None else [])
  by_fd = {s.fileno(): name for name, s in socks.items()}
  while True:
    ready, _, _ = select.select(wait, [], [], _QUIET_S)
    if not ready:
      break
    for s in ready:
      if s is raw:
        _data, anc, _flags, _addr = raw.recvmsg(65535, 256)
        for level, kind, val in anc:
          if level == socket.SOL_SOCKET and kind == _SO_MARK:
            stack_mark = struct.unpack("=I", val[:4])[0]
        if stack_mark is None:
          stack_mark = 0
      else:
        frame, addr = s.recvfrom(65535)
        if addr[2] != 4:
          pod_frames.setdefault(by_fd[s.fileno()], frame)
  if raw is not None:
    raw.close()
  seen = None
  if stack_mark is not None:
    seen = {"where": "stack", "mark": stack_mark}
  for name, (o_obj, o_map) in observers.items():
    if name not in pod_frames:
      continue
    buf = (ctypes.c_ubyte * 8)()
    k = ctypes.c_uint32(0)
    fd = libbpf.bpf_map__fd(o_map)
    if libbpf.bpf_map_lookup_elem(fd, ctypes.byref(k), buf) == 0:
      n, mark = struct.unpack("=II", bytes(buf))
      if n:
        seen = {"where": name, "mark": mark}
  delivered = sorted(pod_frames)
  frame = pod_frames[delivered[0]] if delivered else None
  return seen, frame, delivered


def _child(request: dict[str, Any]) -> dict[str, Any]:
  epo._quiet_ipv6()
  epo._sh("ip", "link", "set", "lo", "up")
  for key in ("all", "default"):
    _sysctl(f"net.ipv4.conf.{key}.rp_filter", "0")
  _sysctl("net.ipv4.ip_forward", "0")
  endpoints = tuple(
    ep_addrs.Endpoint(
      ifname=e["ifname"],
      addrs=tuple(ipaddress.ip_address(a) for a in e["addrs"]),
      mac=e["mac"], host_mac=e["host_mac"], ident=e["ident"],
      zone=e["zone"])
    for e in request["endpoints"])
  peer = epo._Pod()
  pods: list = [peer]
  socks: dict[str, socket.socket] = {}
  try:
    _build_underlay(peer, request["node_addrs"])
    dev = _build_device()
    _sysctl(f"net.ipv4.conf.{_DEV}.rp_filter", "0")
    decap = request["hook"] == "tc_ingress"
    if decap:
      for k, ep in enumerate(endpoints):
        pod = epo._Pod()
        pods.append(pod)
        socks[ep.ifname] = epo._veth_into(pod, ep.ifname, ep.host_mac,
                                          f"fwlq{k}", ep.mac)
    return _run_in_node(request, endpoints, peer, dev, socks, decap)
  finally:
    for s in socks.values():
      s.close()
    for pod in pods:
      pod.close()


def _run_in_node(request, endpoints, peer, dev, socks, decap):
  libbpf = bpf_runner._open_libbpf()
  obj = libbpf.bpf_object__open_file(request["obj"].encode(), None)
  if not obj or libbpf.bpf_object__load(obj) != 0:
    raise OSError(ctypes.get_errno(), "bpf_object__load failed")
  observers = {}
  try:
    for name, entries in request["map_init"].items():
      bpf_runner._populate_map(libbpf, obj, name, {
        bytes.fromhex(k): bytes.fromhex(v) for k, v in entries.items()})
    ident = request["endpoint_ident"]
    if request["reads_ident"] and ident is not None:
      bpf_runner._populate_map(libbpf, obj, emitter.ENDPOINT_MAP, {
        struct.pack("<I", i): struct.pack("<I", ident)
        for i in (bpf_runner.TC_TEST_IFINDEX, dev)})
    if decap:
      for name, entries in ep_addrs.map_entries(
          endpoints, socket.if_nametoindex, emitter.EP_ADDR_MAP4,
          emitter.EP_ADDR_MAP6).items():
        if libbpf.bpf_object__find_map_by_name(obj, name.encode()):
          bpf_runner._populate_map(libbpf, obj, name, entries)
    prog_fd, prog_type = bpf_runner._resolve_entry_prog(libbpf, obj)
    packet = bytes.fromhex(request["packet"])
    tun_names = {int(k): v for k, v in request["tun_names"].items()}
    ep_names = {int(k): v for k, v in request["ep_names"].items()}
    n = request["n_counter_slots"]
    counters0 = bpf_runner._read_counter_totals(libbpf, obj, n) if n else {}
    tun0 = _named_stats(libbpf, obj, b"fwl_tun_stats", tun_names)
    ep0 = _named_stats(libbpf, obj, b"fwl_ep_stats", ep_names)
    encap = None
    mark = None
    delivered: list = []
    out = packet
    if decap:
      for e in endpoints:
        o = libbpf.bpf_object__open_file(request["observer"].encode(), None)
        if not o or libbpf.bpf_object__load(o) != 0:
          raise OSError(ctypes.get_errno(), "observer load failed")
        p = libbpf.bpf_object__find_program_by_name(o, b"fwl_obs_mark")
        _attach(libbpf, libbpf.bpf_program__fd(p),
                socket.if_nametoindex(e.ifname), _BPF_TCX_EGRESS)
        observers[e.ifname] = (
          o, libbpf.bpf_object__find_map_by_name(o, b"fwl_obs"))
      seen, frame, delivered = _decap(
        request, libbpf, obj, prog_fd, peer, packet, socks,
        observers)
      if frame is not None:
        out = frame
      if seen is not None:
        mark = seen["mark"]
      ep1 = _named_stats(libbpf, obj, b"fwl_ep_stats", ep_names)
      if delivered:
        action = bpf_runner.XdpAction.REDIRECT
      elif seen is not None:
        action = bpf_runner.XdpAction.PASS
      else:
        action = bpf_runner.XdpAction.DROP
    else:
      action, out = bpf_runner._bpf_prog_test_run_out(
        prog_fd, packet, prog_type)
      tun_run = _named_stats(libbpf, obj, b"fwl_tun_stats", tun_names)
      counters_run = (bpf_runner._read_counter_totals(libbpf, obj, n)
                      if n else {})
      got = _encap(request, libbpf, obj, prog_fd, peer, packet)
      if got is not None:
        encap = {"remote": got["remote"], "ident": got["ident"]}
        if bytes.fromhex(got["inner"]) != packet:
          raise RuntimeError("the frame left the tunnel changed: "
                             f"{got['inner']}")
      ep1 = ep0
    tun1 = (_named_stats(libbpf, obj, b"fwl_tun_stats", tun_names)
            if decap else tun_run)
    counters1 = (counters_run if not decap else
                 (bpf_runner._read_counter_totals(libbpf, obj, n)
                  if n else {}))
    return {
      "action": action.value,
      "output_packet": out.hex(),
      "counter_deltas": {str(k): v for k, v in
                         _delta(counters1, counters0).items()},
      "tunnel_stats": _delta(tun1, tun0),
      "endpoint_stats": _delta(ep1, ep0),
      "encap": encap,
      "mark": mark,
      "delivered": delivered,
    }
  finally:
    for o, _m in observers.values():
      libbpf.bpf_object__close(o)
    libbpf.bpf_object__close(obj)


def main() -> int:
  """Child entry point: a JSON request on stdin, a JSON result on stdout."""
  request = json.loads(sys.stdin.buffer.read())
  json.dump(_child(request), sys.stdout)
  return 0


if __name__ == "__main__":
  sys.exit(main())
