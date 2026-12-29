"""The XDP NodePort oracle: XDP then tc is tc (FWL_V04_SPEC.md § XDP
NodePort, "What the oracles prove").

A zone's XDP object (`fwl/fwl/accel.py`) takes a packet only when the
FIB answers its send with a neighbour on the interface the packet came
in on. The oracles' world has no route, so there it takes nothing, and
a comparison there would hold only that it passes everything untouched.
This oracle builds the world where it does take: a private network
namespace whose uplink, `xa0` (one end of a veth pair), has a default
route through a gateway with a permanent neighbour entry, and forwarding
on. In it each case runs twice, on objects loaded fresh and seeded the
same way:

  * tc: the zone's @tc_ingress object on `xa0`; a packet it redirects
    (every send leaves by `xa0` here) then meets the zone's @tc_egress
    object, as the kernel's redirect to the egress of the same device
    does;
  * XDP: the zone's XDP object on `xa0` (its maps the @tc_ingress
    object's own), then -- on XDP_PASS -- the tc chain above on the
    frame the XDP object left.

They must agree, step by step: the verdict (XDP_TX is the send, as
TC_ACT_REDIRECT is), the frame, the Services flow maps, `fwl_nat`,
conntrack, every tally (Services, masquerade, DSR, drop and flow
records) and the zone's rule counters. `expected.xdp`, where a case
states it, is what the XDP object itself must have done: `tx` (sent),
`pass` or `drop` -- which is what makes a case fail when the object
takes nothing at all, and when it takes a packet whose work then does
not end in a send (`fallback`, which no case expects: the tc objects'
second pass over such a packet often agrees, and the oracle does not
rest on that).
"""

from __future__ import annotations

import contextlib
import ctypes
import dataclasses
import re
import socket
import struct
from pathlib import Path

from . import bpf_runner
from . import emitter
from .interpreter import XdpAction

UPLINK = "xa0"
PEER = "xa1"
UPLINK_MAC = "02:00:00:00:0a:00"
GATEWAY = "100.127.255.2"
GATEWAY_MAC = "02:00:00:00:0a:fe"
# The world the XDP object takes packets in. Run inside the namespace
# `bpf_runner.in_private_netns` makes, so nothing of it is the host's.
SETUP = [
  ["ip", "link", "set", "lo", "up"],
  ["ip", "link", "add", UPLINK, "type", "veth", "peer", "name", PEER],
  ["ip", "link", "set", UPLINK, "address", UPLINK_MAC],
  ["ip", "link", "set", PEER, "up"],
  ["ip", "link", "set", UPLINK, "up"],
  ["ip", "addr", "add", "100.127.255.1/30", "dev", UPLINK],
  ["ip", "neigh", "replace", GATEWAY, "lladdr", GATEWAY_MAC, "dev",
   UPLINK, "nud", "permanent"],
  ["ip", "route", "add", "default", "via", GATEWAY, "dev", UPLINK],
  ["sysctl", "-qw", "net.ipv4.ip_forward=1"],
  ["sysctl", "-qw", "net.ipv4.conf.all.forwarding=1"],
]

# XDP return codes.
XDP_DROP = 1
XDP_PASS = 2
XDP_TX = 3
XDP_REDIRECT = 4
_XDP_WORD = {XDP_DROP: "drop", XDP_PASS: "pass", XDP_TX: "tx",
             XDP_REDIRECT: "redirect"}

# `struct xdp_md`: data, data_end, data_meta, ingress_ifindex,
# rx_queue_index, egress_ifindex.
_XDP_MD = "<6I"
# `struct __sk_buff` up to and including `ifindex` (offset 40); the
# kernel takes a shorter context and zero-fills the rest.
_SKB_IFINDEX_OFF = 40
_SKB_CTX_IN = 44

# `fwl_xdp_stats`' slot for a packet taken and then not sent.
_FALLBACK_SLOT = 4

_FLOW_MAPS = (b"fwl_svc_fwd", b"fwl_svc_rev", b"fwl_svc6_fwd",
              b"fwl_svc6_rev", b"fwl_svc_aff", b"fwl_svc6_aff",
              b"fwl_svc_life", b"fwl_svc6_life", b"fwl_svc_port",
              b"fwl_svc6_port")
_STATS = (b"fwl_svc_stats", b"fwl_masq_stats", b"fwl_dsr_stats",
          b"fwl_nat_stats", b"fwl_drop_stats", b"fwl_flow_stats")
_TABLES = (b"fwl_nat", b"conntrack", b"fwl_nat6", b"conntrack6")


@dataclasses.dataclass
class Step:
  """One step's outcome in one chain."""
  action: XdpAction
  # What the XDP object did ("tx", "pass", "drop", "redirect"); None in
  # the tc chain.
  xdp: str | None
  output_packet: bytes
  stats: dict
  counters: dict
  flows: dict
  tables: dict
  xdp_stats: dict


def _run(prog_fd: int, prog_type: int, packet: bytes,
         ifindex: int) -> tuple[int, bytes]:
  """BPF_PROG_TEST_RUN on interface `ifindex`: the raw return code and
  the frame the program left."""
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * (len(packet) + 512))()
  if prog_type == bpf_runner.BPF_PROG_TYPE_XDP:
    raw = struct.pack(_XDP_MD, 0, len(packet), 0, ifindex, 0, 0)
  else:
    buf = bytearray(_SKB_CTX_IN)
    struct.pack_into("<I", buf, _SKB_IFINDEX_OFF, ifindex)
    raw = bytes(buf)
  ctx_in = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
  attr = bpf_runner._BpfAttrTestRun(
    prog_fd=prog_fd, retval=0, data_size_in=len(packet),
    data_size_out=len(data_out), data_in=ctypes.addressof(data_in),
    data_out=ctypes.addressof(data_out), repeat=1, duration=0,
    ctx_size_in=len(raw), ctx_size_out=0,
    ctx_in=ctypes.addressof(ctx_in), ctx_out=0, flags=0, cpu=0,
    batch_size=0)
  rc = libc.syscall(bpf_runner._NR_BPF, bpf_runner._BPF_PROG_TEST_RUN,
                    ctypes.byref(attr), ctypes.sizeof(attr))
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN failed: errno={err}")
  return (ctypes.c_int32(attr.retval).value,
          bytes(data_out[:attr.data_size_out]))


def _declared(src: str) -> set[str]:
  """The maps a source declares."""
  return set(re.findall(r"\}\s*(\w+)\s+SEC\(\"\.maps\"\)", src))


def _rekey_endpoint(map_init: dict, ifindex: int) -> dict:
  """`map_init` with the endpoint identity written under `ifindex`
  rather than the loopback's, where the oracles' runs have it."""
  out = dict(map_init)
  for name in list(out):
    if name == "fwl_endpoints" or name.startswith("fwl_endpoints_"):
      out[name] = {
        (struct.pack("<I", ifindex)
         if k == struct.pack("<I", bpf_runner.TC_TEST_IFINDEX) else k): v
        for k, v in out[name].items()}
  return out


def _chain(libbpf, sources: list[Path], src_text: list[str], packets,
           map_init, step_map_ops, ifindex: int, xdp: bool,
           egress_steps: frozenset = frozenset()) -> list[Step]:
  """Load the zone's objects fresh and run every step through the tc
  chain, or the XDP chain when `xdp`. A step in `egress_steps` is a
  packet leaving by the uplink: the @tc_egress object alone, in both."""
  ingress_src, egress_src, accel_src = src_text
  objs = []
  try:
    ing = bpf_runner._open_onto(libbpf, sources[0], None, frozenset())
    objs.append(ing)
    shared_eg = frozenset(
      n for n in _declared(ingress_src) & _declared(egress_src)
      if (k := emitter._map_kind(n)) is not None
      and k.scope == emitter.MapScope.SHARED)
    eg = bpf_runner._open_onto(libbpf, sources[1], ing, shared_eg)
    objs.append(eg)
    acc = None
    if xdp:
      acc = bpf_runner._open_onto(
        libbpf, sources[2], ing,
        frozenset(_declared(accel_src) & _declared(ingress_src)))
      objs.append(acc)

    def has(o, name):
      return bool(libbpf.bpf_object__find_map_by_name(o, name.encode()))

    for name, entries in map_init.items():
      holder = ing if has(ing, name) else eg if has(eg, name) else None
      if holder is not None:
        bpf_runner._populate_map(libbpf, holder, name, entries)
    for name, entries in map_init.items():
      if name not in shared_eg and has(eg, name) and has(ing, name):
        bpf_runner._populate_map(libbpf, eg, name, entries)
    ing_fd, ing_type = bpf_runner._resolve_entry_prog(libbpf, ing)
    eg_fd, eg_type = bpf_runner._resolve_entry_prog(libbpf, eg)
    if acc is not None:
      acc_fd, _ = bpf_runner._resolve_entry_prog(libbpf, acc)

    def holder(name):
      return bpf_runner._holder(libbpf, ing, objs, name)

    def stats():
      return {n.decode(): bpf_runner.read_percpu_slots(libbpf, holder(
        n.decode()), n) for n in _STATS}

    prev = stats()
    prev_xa = (bpf_runner.read_percpu_slots(libbpf, acc, b"fwl_xdp_stats")
               if acc is not None else {})
    prev_cnt = bpf_runner._read_counter_totals(libbpf, ing, 64)
    out = []
    for i, packet in enumerate(packets):
      ops = step_map_ops[i] if step_map_ops and i < len(step_map_ops) \
          else None
      if ops:
        updates, deletes = ops[:2]
        for name, ns in (ops[2] if len(ops) > 2 else {}).items():
          bpf_runner.age_map(libbpf, holder(name), name, ns)
        for name, entries in updates.items():
          bpf_runner._populate_map(libbpf, holder(name), name, entries)
        for name, keys in deletes.items():
          bpf_runner._delete_from_map(libbpf, holder(name), name, keys)
      word = None
      frame = packet
      action = None
      if i in egress_steps:
        rc, frame = _run(eg_fd, eg_type, frame, ifindex)
        action = bpf_runner.tc_verdict(rc)
      elif acc is not None:
        rc, frame = _run(acc_fd, bpf_runner.BPF_PROG_TYPE_XDP, packet,
                         ifindex)
        word = _XDP_WORD.get(rc)
        if word is None:
          raise RuntimeError(f"unexpected XDP retval {rc}")
        if rc == XDP_DROP:
          action = XdpAction.DROP
        elif rc in (XDP_TX, XDP_REDIRECT):
          action = XdpAction.REDIRECT
      if action is None:
        rc, frame = _run(ing_fd, ing_type, frame, ifindex)
        action = bpf_runner.tc_verdict(rc)
        if action == XdpAction.REDIRECT:
          rc, frame = _run(eg_fd, eg_type, frame, ifindex)
          if bpf_runner.tc_verdict(rc) == XdpAction.DROP:
            action = XdpAction.DROP
      now = stats()
      deltas = {m: {k: v - prev[m].get(k, 0) for k, v in now[m].items()
                    if v - prev[m].get(k, 0)} for m in now}
      prev = now
      xa = {}
      if acc is not None:
        cur = bpf_runner.read_percpu_slots(libbpf, acc, b"fwl_xdp_stats")
        xa = {k: v - prev_xa.get(k, 0) for k, v in cur.items()
              if v - prev_xa.get(k, 0)}
        prev_xa = cur
        # Taken, and then not sent: the look let through a packet whose
        # work did not end in a send. Never what a case expects, even
        # where the tc objects' second pass happens to agree.
        if word == "pass" and xa.get(_FALLBACK_SLOT):
          word = "fallback"
      cnt = bpf_runner._read_counter_totals(libbpf, ing, 64)
      cdelta = {k: cnt.get(k, 0) - prev_cnt.get(k, 0)
                for k in set(cnt) | set(prev_cnt)
                if cnt.get(k, 0) - prev_cnt.get(k, 0)}
      prev_cnt = cnt
      flows = {}
      for name in _FLOW_MAPS:
        d = bpf_runner.dump_map(libbpf, holder(name.decode()), name)
        if d is not None:
          flows[name.decode()] = d
      tables = {}
      for name in _TABLES:
        d = bpf_runner.dump_map(libbpf, holder(name.decode()), name)
        if d is not None:
          tables[name.decode()] = d
      out.append(Step(action=action, xdp=word, output_packet=frame,
                      stats=deltas, counters=cdelta, flows=flows,
                      tables=tables, xdp_stats=xa))
    return out
  finally:
    for o in reversed(objs):
      libbpf.bpf_object__close(o)


def _both(paths, sources, packets, map_init, step_map_ops, egress_steps):
  """In the namespace SETUP built: (tc chain, XDP chain)."""
  libbpf = bpf_runner._open_libbpf()
  ifindex = socket.if_nametoindex(UPLINK)
  seeds = _rekey_endpoint(map_init, ifindex)
  tc = _chain(libbpf, paths, sources, packets, seeds, step_map_ops,
              ifindex, False, egress_steps)
  xdp = _chain(libbpf, paths, sources, packets, seeds, step_map_ops,
               ifindex, True, egress_steps)
  return tc, xdp


def run(ingress_src: str, egress_src: str, accel_src: str,
        packets: list[bytes], map_init: dict,
        step_map_ops: list | None = None,
        egress_steps: frozenset = frozenset(),
        sockets: tuple = (),
        ) -> tuple[list[Step], list[Step]]:
  """Compile the zone's three objects and run `packets` through the tc
  chain and the XDP chain in the routed namespace; both chains' steps.
  The steps numbered (from 0) in `egress_steps` leave by the uplink and
  run its @tc_egress object alone, in both chains. `sockets` are the
  case's `node_sockets`, made in the namespace.

  Raises BpfUnavailable without the privilege to load BPF."""
  if not bpf_runner._can_load_bpf() or not bpf_runner.can_build_netns():
    raise bpf_runner.BpfUnavailable(
      "the XDP NodePort oracle needs BPF and a network namespace")
  sources = [ingress_src, egress_src, accel_src]
  with contextlib.ExitStack() as stack, bpf_runner.pinned_to_one_cpu():
    paths = [stack.enter_context(bpf_runner.compile_c(s)).obj_path
             for s in sources]
    return bpf_runner.in_private_netns(
      _both, (paths, sources, packets, map_init, step_map_ops,
              frozenset(egress_steps)), SETUP, sockets)


def compare(tc: list[Step], xdp: list[Step], decode) -> str | None:
  """The first difference between the chains, or None. `decode` turns
  a step's raw flow and table dumps into the views the oracles compare
  (`runner._accel_view`): a timestamp is only ever compared as what it
  means -- live, its state -- never as a number of nanoseconds."""
  for i, (a, b) in enumerate(zip(tc, xdp), 1):
    if a.action != b.action:
      return (f"step {i}: tc {a.action.value}, XDP then tc "
              f"{b.action.value} (the XDP object: {b.xdp})")
    if a.output_packet != b.output_packet:
      return (f"step {i}: the frames differ (the XDP object: {b.xdp}):\n"
              f"  tc:  {a.output_packet[:80].hex()}\n"
              f"  XDP: {b.output_packet[:80].hex()}")
    if a.stats != b.stats:
      return f"step {i}: tallies tc {a.stats} XDP then tc {b.stats}"
    if a.counters != b.counters:
      return (f"step {i}: rule counters tc {a.counters} XDP then tc "
              f"{b.counters}")
    va, vb = decode(a), decode(b)
    if va != vb:
      return f"step {i}: maps tc {va} XDP then tc {vb}"
  return None


def took(step: Step) -> str:
  """What the XDP object did with a step's packet, in `expected.xdp`'s
  words."""
  return step.xdp or "pass"
