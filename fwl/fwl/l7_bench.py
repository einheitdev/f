"""A bench for the Layer 7 park: one loaded object and an f-l7 stand-in.

`LAYER7_PHASE1.md` milestone 1. f-l7 itself is milestone 4; until then
this is what drives the park's BPF from the other side. It loads one
`@xdp` object, runs frames through it with `BPF_PROG_TEST_RUN`, drains
the copy rings, reads and writes conntrack entries (a verdict, a guard),
writes the heartbeat, and reads the park's tally. `fwl/tests/unit/
test_l7_park.py` drives it packet by packet against `l7_model.py`.

`frame` builds the TCP segments the tests send, with real checksums,
802.1Q and 802.1ad tags, IPv4 options, IPv6 extension headers and
fragments of both families.

Needs CAP_BPF; the tests run it as root in a network namespace of its
own, never against the host's interfaces (BPF_PROG_TEST_RUN touches
none).
"""
from __future__ import annotations

import ctypes
import dataclasses
import errno
import ipaddress
import struct
import time

from fwl import bpf_runner
from fwl import l7_abi
from fwl.interpreter import XdpAction

_BPF_NOEXIST = 1
_BPF_EXIST = 2

# The XDP actions, by the value a program returns.
_XDP_ACTIONS = {1: XdpAction.DROP, 2: XdpAction.PASS, 3: XdpAction.TX,
                4: XdpAction.REDIRECT}


class _XdpMd(ctypes.Structure):
  """`struct xdp_md` as BPF_PROG_TEST_RUN's ctx_in and ctx_out."""
  _fields_ = [
    ("data", ctypes.c_uint32),
    ("data_end", ctypes.c_uint32),
    ("data_meta", ctypes.c_uint32),
    ("ingress_ifindex", ctypes.c_uint32),
    ("rx_queue_index", ctypes.c_uint32),
    ("egress_ifindex", ctypes.c_uint32),
  ]


def _test_run_xdp(prog_fd: int, packet: bytes,
                  repeat: int = 1) -> tuple[int, bytes, int]:
  """BPF_PROG_TEST_RUN of an XDP program: its return value, what it
  left from its metadata on, and how many bytes of that are metadata
  (`ctx_out.data`: the run's output starts at `data_meta`). `repeat`
  runs it so many times over in the one call, on this thread's CPU."""
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * max(len(packet) + 256, 1500))()
  md_in = _XdpMd(data=0, data_end=len(packet))
  md_out = _XdpMd()
  attr = bpf_runner._BpfAttrTestRun(
    prog_fd=prog_fd, retval=0, data_size_in=len(packet),
    data_size_out=len(data_out), data_in=ctypes.addressof(data_in),
    data_out=ctypes.addressof(data_out), repeat=repeat, duration=0,
    ctx_size_in=ctypes.sizeof(md_in), ctx_size_out=ctypes.sizeof(md_out),
    ctx_in=ctypes.addressof(md_in), ctx_out=ctypes.addressof(md_out),
    flags=0, cpu=0, batch_size=0)
  rc = libc.syscall(bpf_runner._NR_BPF, bpf_runner._BPF_PROG_TEST_RUN,
                    ctypes.byref(attr), ctypes.sizeof(attr))
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN failed: errno={err}")
  return attr.retval, bytes(data_out[:attr.data_size_out]), md_out.data


# `struct __sk_buff` (<linux/bpf.h>), the fields BPF_PROG_TEST_RUN takes
# from ctx_in for a `sched_cls` run (`convert___skb_to_skb`): every
# other byte must be zero.
_SKB_MARK = 8
_SKB_INGRESS_IFINDEX = 36
_SKB_GSO_SEGS = 164
_SKB_GSO_SIZE = 176
_SKB_CTX_IN = 184
_SKB_CTX_OUT = 512


def _test_run_skb(prog_fd: int, packet: bytes, *, mark: int = 0,
                  ingress_ifindex: int = 0, gso_size: int = 0,
                  gso_segs: int = 0) -> tuple[int, bytes, int]:
  """BPF_PROG_TEST_RUN of a tc program on an skb with these context
  fields: its return value, the frame it left and the mark it left.
  `gso_size` makes the skb a GSO one, as a veth hands a pod's TSO
  segment or GRO a merged one to the host's tc ingress."""
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * max(len(packet) + 256, 1500))()
  ctx_in = (ctypes.c_ubyte * _SKB_CTX_IN)()
  struct.pack_into("<I", ctx_in, _SKB_MARK, mark & 0xFFFFFFFF)
  struct.pack_into("<I", ctx_in, _SKB_INGRESS_IFINDEX, ingress_ifindex)
  struct.pack_into("<I", ctx_in, _SKB_GSO_SEGS, gso_segs)
  struct.pack_into("<I", ctx_in, _SKB_GSO_SIZE, gso_size)
  ctx_out = (ctypes.c_ubyte * _SKB_CTX_OUT)()
  attr = bpf_runner._BpfAttrTestRun(
    prog_fd=prog_fd, retval=0, data_size_in=len(packet),
    data_size_out=len(data_out), data_in=ctypes.addressof(data_in),
    data_out=ctypes.addressof(data_out), repeat=1, duration=0,
    ctx_size_in=_SKB_CTX_IN, ctx_size_out=_SKB_CTX_OUT,
    ctx_in=ctypes.addressof(ctx_in), ctx_out=ctypes.addressof(ctx_out),
    flags=0, cpu=0, batch_size=0)
  rc = libc.syscall(bpf_runner._NR_BPF, bpf_runner._BPF_PROG_TEST_RUN,
                    ctypes.byref(attr), ctypes.sizeof(attr))
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN failed: errno={err}")
  (mark_out,) = struct.unpack_from("<I", bytes(ctx_out), _SKB_MARK)
  return (ctypes.c_int32(attr.retval).value,
          bytes(data_out[:attr.data_size_out]), mark_out)


def now_ns() -> int:
  """CLOCK_MONOTONIC in nanoseconds: the clock `bpf_ktime_get_ns` reads."""
  return time.monotonic_ns()


def _csum(data: bytes) -> int:
  if len(data) % 2:
    data += b"\0"
  total = sum(struct.unpack(f"!{len(data) // 2}H", data))
  while total >> 16:
    total = (total & 0xFFFF) + (total >> 16)
  return ~total & 0xFFFF


# The IPv6 extension headers `frame` writes, by name: next header
# value and the eight bytes after it (a PadN option filling the header;
# a routing header of experimental type 253 with no segments left,
# which a receiver passes over).
_EXT6 = {
  "hbh": (0, bytes([0, 1, 4, 0, 0, 0, 0])),
  "dst": (60, bytes([0, 1, 4, 0, 0, 0, 0])),
  "rt": (43, bytes([0, 253, 0, 0, 0, 0, 0])),
}


def ext6(names, nh: int, frag: tuple[int, bool] | None = None,
         ident: int = 0x1234) -> tuple[int, bytes]:
  """IPv6 extension headers in front of a header `nh`: the first one's
  number and their bytes. `names` are `_EXT6` keys, each 8 bytes; a
  name "frag" is a fragment header with `frag` (offset in bytes, M)."""
  out = b""
  for name in reversed(list(names)):
    if name == "frag":
      off, more = frag or (0, False)
      out = struct.pack("!BBHI", nh, 0, off | int(more), ident) + out
      nh = 44
    else:
      num, body = _EXT6[name]
      out = bytes([nh]) + body + out
      nh = num
  return nh, out


def frame(src: str, dst: str, sport: int, dport: int, *, seq: int = 0,
          ack: int = 0, flags: str = "A", payload: bytes = b"",
          vlan: int | None = None, ip_options: bytes = b"",
          more_fragments: bool = False, frag_offset: int = 0,
          doff_words: int | None = None, outer_tpid: int = 0x8100,
          inner_vlan: int | None = None, ext: tuple = (),
          frag6: tuple[int, bool] | None = None,
          cut: int | None = None) -> bytes:
  """An Ethernet frame carrying one TCP segment, checksums right.

  `flags` is a string of S, A, F, R, P. `src` and `dst` decide the
  family. `doff_words` overrides the TCP header length, to make a
  malformed segment. `vlan` tags the frame with `outer_tpid` (0x88A8
  for 802.1ad), and `inner_vlan` puts an 802.1Q tag behind it (QinQ).
  `ext` names IPv6 extension headers (`ext6`) ahead of the segment, a
  "frag" among them `frag6`'s fragment header (offset in bytes, M; the
  segment is then the fragment's data as it is). `cut` keeps only the
  frame's first `cut` bytes.
  """
  bits = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}
  fl = 0
  for ch in flags:
    fl |= bits[ch]
  a, b = ipaddress.ip_address(src), ipaddress.ip_address(dst)
  doff = doff_words if doff_words is not None else 5
  tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF,
                    ack & 0xFFFFFFFF, doff << 4, fl, 65535, 0, 0)
  seg = tcp + payload
  if a.version == 4:
    pseudo = a.packed + b.packed + struct.pack("!BBH", 0, 6, len(seg))
  else:
    pseudo = a.packed + b.packed + struct.pack("!IxxxB", len(seg), 6)
  ck = _csum(pseudo + seg)
  seg = seg[:16] + struct.pack("!H", ck) + seg[18:]
  if a.version == 4:
    if len(ip_options) % 4:
      raise ValueError("IPv4 options are a multiple of 4 bytes")
    ihl = 5 + len(ip_options) // 4
    frag = (0x2000 if more_fragments else 0) | (frag_offset & 0x1FFF)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(seg),
                      0x1234, frag, 64, 6, 0, a.packed, b.packed)
    hdr += ip_options
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    l3, ethertype = hdr + seg, 0x0800
  else:
    nh, hdrs = ext6(ext, 6, frag6)
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(hdrs) + len(seg), nh,
                      64, a.packed, b.packed)
    l3, ethertype = hdr + hdrs + seg, 0x86DD
  eth = b"\x02\0\0\0\0\x02" + b"\x02\0\0\0\0\x01"
  if vlan is not None:
    eth += struct.pack("!HH", outer_tpid, vlan)
  if inner_vlan is not None:
    eth += struct.pack("!HH", 0x8100, inner_vlan)
  eth += struct.pack("!H", ethertype)
  out = eth + l3
  if cut is not None:
    return out[:cut]
  # A wire's minimum frame, padded as a NIC pads it: padding is not
  # data, which is what the park must read lengths from the header for.
  if len(out) < 60:
    out += b"\0" * (60 - len(out))
  return out


def datagram(src: str, dst: str, sport: int, dport: int,
             payload: bytes = b"", *, vlan: int | None = None) -> bytes:
  """An Ethernet frame carrying one UDP datagram, checksums right, with
  `frame`'s MACs. `src` and `dst` decide the family."""
  a, b = ipaddress.ip_address(src), ipaddress.ip_address(dst)
  udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
  if a.version == 4:
    pseudo = a.packed + b.packed + struct.pack("!BBH", 0, 17, len(udp))
  else:
    pseudo = a.packed + b.packed + struct.pack("!IxxxB", len(udp), 17)
  ck = _csum(pseudo + udp) or 0xFFFF
  udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
  if a.version == 4:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0x1234, 0,
                      64, 17, 0, a.packed, b.packed)
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    l3, ethertype = hdr + udp, 0x0800
  else:
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(udp), 17, 64,
                      a.packed, b.packed)
    l3, ethertype = hdr + udp, 0x86DD
  eth = b"\x02\0\0\0\0\x02" + b"\x02\0\0\0\0\x01"
  if vlan is not None:
    eth += struct.pack("!HH", 0x8100, vlan)
  out = eth + struct.pack("!H", ethertype) + l3
  if len(out) < 60:
    out += b"\0" * (60 - len(out))
  return out


def ct_key(src: str, dst: str, sport: int, dport: int,
           proto: int = 6) -> tuple[str, bytes]:
  """The conntrack map and key of a flow (client to server), TCP unless
  `proto` says UDP (17)."""
  a, b = ipaddress.ip_address(src), ipaddress.ip_address(dst)
  if a.version == 4:
    return "conntrack", struct.pack("<4s4sHHB3x", a.packed, b.packed,
                                    sport, dport, proto)
  return "conntrack6", struct.pack("<16s16sHHB3x", a.packed, b.packed,
                                   sport, dport, proto)


# The maps a bundle's pins make one across its objects.
SHARED_MAPS = frozenset(
  ("conntrack", "conntrack6", "fwl_nat", "fwl_nat_stats",
   l7_abi.CFG_MAP, l7_abi.STATS_MAP, l7_abi.HOP_MAP, l7_abi.INJECT_MAP,
   l7_abi.SEAL_MAP, "fwl_ep_addr4", "fwl_ep_addr6")
  + l7_abi.RING_MAPS)

_SAMPLE_FN = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                              ctypes.c_size_t)


def decidable(v: l7_abi.CtValue, base: int) -> bool:
  """`Decidable` (include/f/l7_abi.h): the entry is still the connection
  held from `base`, and open to a verdict."""
  return v.l7_base == base and v.l7_state in (l7_abi.L7_PENDING,
                                              l7_abi.L7_ALLOW)


def gap_orphan(v: l7_abi.CtValue) -> bool:
  """`GapOrphan` (include/f/l7_abi.h): a rewrite's anchor a segment
  without SYN made, which the park refused as an orphan."""
  return (v.l7_state == l7_abi.L7_DENY and v.l7_rule == l7_abi.RULE_NONE
          and v.l7_base == 0 and not v.state & 0x80)


def put_back(v: l7_abi.CtValue) -> l7_abi.CtValue:
  """`PutBack` (src/l7_abi.cc): what f-l7 puts back of an entry it took
  out and may not decide. As it was, but one with no L7 state is
  refused (an orphan)."""
  if v.l7_state != l7_abi.L7_NONE:
    return v
  return dataclasses.replace(v, l7_state=l7_abi.L7_DENY,
                             l7_rule=l7_abi.RULE_NONE)


class L7Bench:
  """Loaded `@xdp` objects sharing their maps, and f-l7's side of them.

  `sources` are the C of one or more zone objects, as `emitter.emit`
  writes each; the first one's maps (conntrack, the NAT table, the
  rings, the heartbeat, the tally) are every later one's, as a bundle's
  pins make them one. `run(packet, obj)` runs a frame through object
  `obj`: a gateway's LAN program is one, its WAN program another.

  `l3_hooks`, the hook of each object of an L3 device's zone
  (FWL_V04_SPEC.md § L3 devices): the objects are attached to a TUN
  device (`l3_oracle.Device`) and `run` sends a frame's IP datagram
  through the kernel there, which `BPF_PROG_TEST_RUN` cannot show a tc
  program; the device's other packets and what its stack took in are
  in `self.l3` after each run. The process must be in a private
  network namespace of its own (`bpf_runner.in_private_netns`).
  """

  def __init__(self, sources: str | list[str],
               l3_hooks: list[str] | None = None):
    if isinstance(sources, str):
      sources = [sources]
    self._device = None
    self._l3_hooks = l3_hooks
    # The last L3 run's outcome (`l3_oracle.Outcome`), or None.
    self.l3 = None
    self._lib = bpf_runner._open_libbpf()
    lib = self._lib
    lib.ring_buffer__add.restype = ctypes.c_int
    lib.ring_buffer__add.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                     ctypes.c_void_p, ctypes.c_void_p]
    self._compiled = []
    self._objs = []
    self._progs = []
    self._rb = None
    try:
      for src in sources:
        compiled = bpf_runner.compile_c(src)
        self._compiled.append(compiled)
        obj = bpf_runner._open_onto(
          lib, compiled.obj_path, self._objs[0] if self._objs else None,
          SHARED_MAPS)
        self._objs.append(obj)
        self._progs.append(bpf_runner._resolve_entry_prog(lib, obj))
      if l3_hooks:
        # pylint: disable=import-outside-toplevel
        from fwl import l3_oracle
        self._device = l3_oracle.Device()
        for (fd, _t), hook in zip(self._progs, l3_hooks):
          self._device.attach(lib, fd, hook)
    except BaseException:
      self.close()
      raise
    self._raw: list[bytes] = []
    # The tag the last run left in front of the frame (`run`).
    self.meta: l7_abi.Meta | None = None

    @_SAMPLE_FN
    def sample(_ctx, data, size):
      self._raw.append(ctypes.string_at(data, size))
      return 0

    self._sample = sample
    for name in l7_abi.RING_MAPS:
      # An object of a bundle that holds flows but copies none (a
      # @tc_egress object, milestone 5) declares no ring.
      if not self.has_map(name):
        continue
      fd = self._map_fd(name)
      if self._rb is None:
        self._rb = lib.ring_buffer__new(fd, sample, None, None)
        if not self._rb:
          raise OSError(ctypes.get_errno(), "ring_buffer__new failed")
      elif lib.ring_buffer__add(self._rb, fd, sample, None) != 0:
        raise OSError(ctypes.get_errno(), "ring_buffer__add failed")

  def close(self) -> None:
    """Free the ring consumer, the objects and their compiled files."""
    if getattr(self, "_device", None) is not None:
      self._device.close()
      self._device = None
    if self._rb:
      self._lib.ring_buffer__free(self._rb)
      self._rb = None
    for obj in reversed(self._objs):
      self._lib.bpf_object__close(obj)
    self._objs = []
    for compiled in self._compiled:
      compiled.cleanup()
    self._compiled = []

  def __enter__(self) -> "L7Bench":
    return self

  def __exit__(self, *exc) -> None:
    self.close()

  def _map_fd(self, name: str) -> int:
    for obj in self._objs:
      m = self._lib.bpf_object__find_map_by_name(obj, name.encode())
      if m:
        return self._lib.bpf_map__fd(m)
    raise KeyError(f"no map {name!r} in the objects")

  def run_many(self, packet: bytes, repeat: int, obj: int = 0) -> int:
    """`packet` through object `obj` `repeat` times in one test run, on
    the calling thread's CPU, its maps shared with every other run (a
    second thread on another CPU races it). The last run's return
    value; nothing else is read."""
    return _test_run_xdp(self._progs[obj][0], packet, repeat)[0]

  def run(self, packet: bytes, obj: int = 0) -> tuple[XdpAction, bytes]:
    """Object `obj`'s verdict on `packet`, and the packet as it left;
    the tag the run left in front of it, for the tc companion, in
    `self.meta` (None for none)."""
    fd, prog_type = self._progs[obj]
    if self._device is not None:
      # pylint: disable=import-outside-toplevel
      from fwl import l3_oracle
      self.meta = None
      self.l3 = self._device.run(l3_oracle.ip_packet(packet),
                                 self._l3_hooks[obj])
      out = packet[:14] + self.l3.output if self.l3.output else b""
      return self.l3.action, out
    if prog_type != bpf_runner.BPF_PROG_TYPE_XDP:
      self.meta = None
      return bpf_runner._bpf_prog_test_run_out(fd, packet, prog_type)
    retval, out, metalen = _test_run_xdp(fd, packet)
    self.meta = l7_abi.decode_meta(out[:metalen]) if metalen else None
    if retval not in _XDP_ACTIONS:
      raise RuntimeError(f"unexpected XDP retval {retval}")
    return _XDP_ACTIONS[retval], out[metalen:]

  def run_skb(self, packet: bytes, obj: int = 0, *, mark: int = 0,
              ingress_ifindex: int = 0, gso_size: int = 0,
              gso_segs: int = 0) -> tuple[XdpAction, bytes, int]:
    """Object `obj`'s (a tc program's) verdict on `packet` as an skb
    with these context fields, the frame as it left, and its mark."""
    fd, prog_type = self._progs[obj]
    if prog_type == bpf_runner.BPF_PROG_TYPE_XDP:
      raise ValueError("run_skb runs a tc program")
    self.meta = None
    rc, out, mark_out = _test_run_skb(
      fd, packet, mark=mark, ingress_ifindex=ingress_ifindex,
      gso_size=gso_size, gso_segs=gso_segs)
    return bpf_runner.tc_verdict(rc), out, mark_out

  def load_onto(self, source: str, program: str) -> int:
    """Loads another object (C source) onto these objects' shared
    maps, as a bundle's pins would, and returns the descriptor of its
    program `program`: the tc companion beside the park."""
    compiled = bpf_runner.compile_c(source)
    self._compiled.append(compiled)
    obj = bpf_runner._open_onto(self._lib, compiled.obj_path, self._objs[0],
                                SHARED_MAPS)
    self._objs.append(obj)
    prog = self._lib.bpf_object__find_program_by_name(obj, program.encode())
    if not prog:
      raise RuntimeError(f"no program {program!r} in the object")
    return self._lib.bpf_program__fd(prog)

  def has_map(self, name: str) -> bool:
    """Whether some object holds a map `name`."""
    try:
      self._map_fd(name)
    except KeyError:
      return False
    return True

  def prog_fd(self, obj: int = 0) -> int:
    """The descriptor of object `obj`'s entry program."""
    return self._progs[obj][0]

  def map_put(self, name: str, key: bytes, value: bytes) -> None:
    """Write one entry of any map the objects hold."""
    if self._update(name, key, value) != 0:
      raise OSError(ctypes.get_errno(), f"update of {name} failed")

  def dump(self, name: str) -> dict[bytes, bytes]:
    """Every entry of a hash map the objects hold (empty when none)."""
    for obj in self._objs:
      out = bpf_runner.dump_map(self._lib, obj, name.encode())
      if out is not None:
        return out
    return {}

  def events(self) -> list[l7_abi.Event]:
    """Every copy waiting in the rings, decoded, in ring order."""
    self._raw.clear()
    if self._rb:
      self._lib.ring_buffer__consume(self._rb)
    return [l7_abi.decode(r) for r in self._raw]

  def _lookup(self, name: str, key: bytes, size: int) -> bytes | None:
    k = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
    v = (ctypes.c_ubyte * size)()
    if self._lib.bpf_map_lookup_elem(self._map_fd(name), k, v) != 0:
      return None
    return bytes(v)

  def _update(self, name: str, key: bytes, value: bytes,
              flags: int = 0) -> int:
    k = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
    v = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
    return self._lib.bpf_map_update_elem(self._map_fd(name), k, v, flags)

  def ct(self, src: str, dst: str, sport: int,
         dport: int, proto: int = 6) -> l7_abi.CtValue | None:
    """The flow's conntrack entry, or None."""
    name, key = ct_key(src, dst, sport, dport, proto)
    raw = self._lookup(name, key, l7_abi.CT_VALUE_SIZE)
    return l7_abi.CtValue.unpack(raw) if raw is not None else None

  def ct_put(self, src: str, dst: str, sport: int, dport: int,
             value: l7_abi.CtValue, proto: int = 6) -> None:
    """Write the flow's conntrack entry whole (TCP's, or `proto`'s)."""
    name, key = ct_key(src, dst, sport, dport, proto)
    if self._update(name, key, value.pack()) != 0:
      raise OSError(ctypes.get_errno(), f"update of {name} failed")

  def ct_delete(self, src: str, dst: str, sport: int, dport: int,
                proto: int = 6) -> bool:
    """Delete the flow's conntrack entry, as `fd`'s collector does;
    False if there was none."""
    name, key = ct_key(src, dst, sport, dport, proto)
    k = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
    return self._lib.bpf_map_delete_elem(self._map_fd(name), k) == 0

  def verdict(self, src: str, dst: str, sport: int, dport: int,
              state: int, guard: int = 0, rule: int = 0,
              proto: int = 6, tag: int = 0) -> bool:
    """What f-l7 writes on a decision: the L7 fields of the existing
    entry, read, changed and written back with BPF_EXIST so a reaped
    entry is not made again; `tag` beside `rule`, in `l7_released`
    (the deciding entry's, `l7_rules.entry_tag`). False if the entry
    is gone."""
    name, key = ct_key(src, dst, sport, dport, proto)
    raw = self._lookup(name, key, l7_abi.CT_VALUE_SIZE)
    if raw is None:
      return False
    old = l7_abi.CtValue.unpack(raw)
    new = l7_abi.CtValue(
      last_seen_ns=old.last_seen_ns, packets=old.packets,
      l7_base=old.l7_base, state=old.state, l7_state=state,
      l7_guard=guard, l7_copies=0, l7_rule=rule, l7_released=tag)
    return self._update(name, key, new.pack(), _BPF_EXIST) == 0

  def take(self, src: str, dst: str, sport: int, dport: int,
           proto: int = 6) -> l7_abi.CtValue | None:
    """Take the flow's conntrack entry out of the map, as it is at that
    moment (BPF_MAP_LOOKUP_AND_DELETE_ELEM, under the bucket's lock),
    or None if there was none."""
    name, key = ct_key(src, dst, sport, dport, proto)
    k = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
    v = (ctypes.c_ubyte * l7_abi.CT_VALUE_SIZE)()
    fd = self._map_fd(name)
    if self._lib.bpf_map_lookup_and_delete_elem(fd, k, v) != 0:
      return None
    return l7_abi.CtValue.unpack(bytes(v))

  def put_new(self, src: str, dst: str, sport: int, dport: int,
              value: l7_abi.CtValue, proto: int = 6) -> int:
    """Put `value` in as the flow's entry only where it has none
    (BPF_NOEXIST): 0, or the update's negated errno."""
    name, key = ct_key(src, dst, sport, dport, proto)
    return self._update(name, key, value.pack(), _BPF_NOEXIST)

  def write_verdict(self, src: str, dst: str, sport: int, dport: int,
                    base: int, state: int, guard: int = 0, rule: int = 0,
                    tag: int = 0, *, before=None, between=None) -> str:
    """f-l7's verdict write for a TCP flow held from `base`, step for
    step as `WriteVerdict` in src/l7_abi.cc: "written", "gone" or
    "failed". `before` runs after the first read, `between` while the
    entry is out of the map: the datapath at those moments."""
    old = self.ct(src, dst, sport, dport)
    if old is None or not decidable(old, base):
      return "gone"
    if before is not None:
      before()
    took = self.take(src, dst, sport, dport)
    if took is None:
      return "gone"
    if between is not None:
      between()
    if not decidable(took, base):
      self.put_over(src, dst, sport, dport, put_back(took))
      return "gone"
    new = l7_abi.CtValue(
      last_seen_ns=took.last_seen_ns, packets=took.packets,
      l7_base=took.l7_base, state=took.state, l7_state=state,
      l7_guard=guard, l7_copies=0, l7_rule=rule,
      l7_released=tag if state == l7_abi.L7_ALLOW else 0)
    err = self.put_over(src, dst, sport, dport, new)
    if err == 0:
      return "written"
    return "gone" if err == -errno.EEXIST else "failed"

  def put_over(self, src: str, dst: str, sport: int, dport: int,
               value: l7_abi.CtValue, tries: int = 3) -> int:
    """`PutOver` (src/l7_abi.cc): `put_new`, and where the flow has an
    entry again that is an orphan's anchor its own segment made while
    the entry was out (`gap_orphan`), that taken out again and `value`
    put in its place, `tries` times in all at most."""
    err = self.put_new(src, dst, sport, dport, value)
    for _ in range(tries - 1):
      if err != -errno.EEXIST:
        break
      there = self.ct(src, dst, sport, dport)
      if there is None or not gap_orphan(there):
        break
      there = self.take(src, dst, sport, dport)
      if there is None:
        break
      if not gap_orphan(there):
        self.put_new(src, dst, sport, dport, put_back(there))
        break
      err = self.put_new(src, dst, sport, dport, value)
    return err

  def relabel(self, src: str, dst: str, sport: int, dport: int, rule: int,
              tag: int, to_rule: int = 0, to_tag: int = 0,
              deny: bool = False) -> int:
    """f-l7's relabel of a decided flow's entry after a reload, as
    `FdCtMap::Relabel` asks it (src/l7_abi.cc): the relabel program
    (`l7_relabel.py`, loaded onto these maps the first time) run on the
    request. Its answer, `l7_relabel.WRITTEN`, `CHANGED`, `GONE` or
    `BAD`."""
    from fwl import emitter  # pylint: disable=import-outside-toplevel
    from fwl import l7_relabel  # pylint: disable=import-outside-toplevel
    family = ipaddress.ip_address(src).version
    if not hasattr(self, "_relabel"):
      text = emitter.emit_l7_relabel(pinned=False)
      self._relabel = {f: self.load_onto(text, l7_relabel.PROGRAMS[f])
                       for f in ("4", "6")}
    _, key = ct_key(src, dst, sport, dport)
    req = l7_relabel.request(key, rule, tag, to_rule, to_tag, deny)
    return _test_run_xdp(self._relabel[str(family)], req)[0]

  def hop(self, src: str, dst: str, sport: int,
          dport: int) -> l7_abi.Hop | None:
    """The link the flow's segments last left by (`fwl_l7_hop`), or
    None."""
    family = ipaddress.ip_address(src).version
    key = l7_abi.tuple_key(family, src, dst, sport, dport)
    raw = self._lookup(l7_abi.HOP_MAP, key, l7_abi.HOP_SIZE)
    return l7_abi.Hop.unpack(raw) if raw is not None else None

  def native(self, ifindex: int) -> None:
    """Writes `ifindex` into `fwl_l7_inject`, as fwd does for a port
    running native XDP."""
    self.map_put(l7_abi.INJECT_MAP, struct.pack("<I", ifindex),
                 bytes([l7_abi.INJECT_NATIVE]))

  def generic(self, ifindex: int) -> None:
    """Writes `ifindex` into `fwl_l7_inject`, as fwd does for a port
    running generic XDP."""
    self.map_put(l7_abi.INJECT_MAP, struct.pack("<I", ifindex),
                 bytes([l7_abi.INJECT_GENERIC]))

  def seal(self, value: bytes, slot: int = l7_abi.SEAL_CURRENT) -> None:
    """Writes a seal (`fwl_l7_seal`) into `slot`, as fwd does: the
    current one, or the previous one it keeps for a moment after it
    draws a new one (all zero: none)."""
    assert len(value) == l7_abi.SEAL_SIZE
    self.map_put(l7_abi.SEAL_MAP, struct.pack("<I", slot), value)

  def heartbeat(self, ns: int) -> None:
    """f-l7's heartbeat: the time it last said it was there (0: never)."""
    key = struct.pack("<I", l7_abi.CFG_HEARTBEAT)
    if self._update(l7_abi.CFG_MAP, key, struct.pack("<Q", ns)) != 0:
      raise OSError(ctypes.get_errno(), "heartbeat write failed")

  def terminate_mark(self, mark: int) -> None:
    """fd.yaml `l7.terminate_mark`, as fwd writes it where the bundle
    terminates flows (0: none, and a terminated segment is dropped)."""
    key = struct.pack("<I", l7_abi.CFG_TERMINATE_MARK)
    if self._update(l7_abi.CFG_MAP, key, struct.pack("<Q", mark)) != 0:
      raise OSError(ctypes.get_errno(), "terminate mark write failed")

  def l7_mark(self, mark: int) -> None:
    """fd.yaml `l7.mark`, as fwd writes it: what f-l7's packets and the
    park's RSTs carry (0: none)."""
    key = struct.pack("<I", l7_abi.CFG_MARK)
    if self._update(l7_abi.CFG_MAP, key, struct.pack("<Q", mark)) != 0:
      raise OSError(ctypes.get_errno(), "mark write failed")

  def stats(self) -> dict[str, int]:
    """The park's tally since the object was loaded, by slot name."""
    slots = bpf_runner.read_percpu_slots(
      self._lib, self._objs[0], l7_abi.STATS_MAP.encode(), len(l7_abi.STATS))
    return {name: slots.get(i, 0) for i, name in enumerate(l7_abi.STATS)}
