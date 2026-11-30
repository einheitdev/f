"""Backend selection for Services: one definition every oracle shares.

A Service frontend (`<vip>:<port>/<proto>`) is translated to one of its
backends by a lookup table of `slots` entries per service number, the
shape Maglev uses: the program hashes the flow to a slot and the slot
names a backend, so the per-packet cost is one hash and one lookup
whatever the number of backends.

What differs from Maglev is how the table is filled. Maglev's
permutation fill balances to within one slot but moves some slots
between SURVIVING backends when one is removed, so "removing backend N
moves only N's flows" holds only approximately. Here every slot is
given to the backend with the highest rendezvous score for that slot
(highest random weight, HRW): `score(slot, backend)` is a fixed hash
and the winner is the argmax, ties broken by the smaller (address,
port). Removing N changes the argmax of exactly the slots N won, and
adding one changes exactly the slots the newcomer wins, so

  * a flow whose backend survives a removal keeps it, and
  * a flow moves on an addition only to the backend that was added.

That is the property `tests/unit/test_service_lb.py` holds as an
oracle. The price is balance: each backend's share of `slots` is
binomial rather than exact, about +-sqrt(slots/n) slots -- 5% at 1021
slots and 3 backends. The table is rebuilt from the backend set alone,
by `fd` (`src/services.cc`, held to this file by golden vectors in
`tests/test_services.cc`) and by the oracles here, so a table is never
an input anyone has to trust.

The flow hash is the program's (`fwl_svc_flow_hash` in the emitter):
the 5-tuple, or with ClientIP session affinity the 5-tuple with the
source port zeroed, so every connection of one client lands on the
same slot and therefore the same backend.

All arithmetic is on host-order integers: an IPv4 address is its
network-order bytes read big-endian, a port its number.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Iterable, Sequence

_M32 = 0xFFFFFFFF

# The golden ratio constant, as the seed of every chain: a zero input
# must not hash to zero.
SEED = 0x9E3779B9

# The default selection table size: a prime, so `hash % slots` uses
# every bit of the hash, and large enough that three backends share it
# within about 5%. Each service costs 8 bytes a slot in the kernel.
DEFAULT_SLOTS = 1021
MAX_SLOTS = 16381

# The service number lives in the low 24 bits of a frontend's value;
# bit 31 is ClientIP session affinity.
NUMBER_MAX = 0x00FFFFFF
AFFINITY_FLAG = 0x80000000

PROTOS = {"tcp": 6, "udp": 17}
PROTO_NAMES = {v: k for k, v in PROTOS.items()}

def mix32(h: int) -> int:
  """MurmurHash3's 32-bit finaliser: every input bit moves every output
  bit. The C (emitter, fd) is the same five lines."""
  h &= _M32
  h ^= h >> 16
  h = (h * 0x85EBCA6B) & _M32
  h ^= h >> 13
  h = (h * 0xC2B2AE35) & _M32
  h ^= h >> 16
  return h

def score(slot: int, ip: int, port: int) -> int:
  """The rendezvous score of backend `ip:port` for `slot`."""
  h = mix32(SEED ^ slot)
  h = mix32(h ^ ip)
  return mix32(h ^ port)

def flow_hash(src: int, dst: int, sport: int, dport: int, proto: int,
              affinity: bool) -> int:
  """The program's hash of a flow. Affinity drops the source port."""
  h = mix32(SEED ^ src)
  h = mix32(h ^ dst)
  h = mix32(h ^ (((0 if affinity else sport) << 16) | dport))
  return mix32(h ^ proto)

@dataclass(frozen=True, order=True)
class Backend:
  """One backend: a host-order address and a port."""
  ip: int
  port: int

  def __str__(self) -> str:
    return f"{ipaddress.IPv4Address(self.ip)}:{self.port}"

def population(backends: Iterable[Backend], slots: int) -> list[Backend]:
  """The selection table for a backend set: `slots` entries, each the
  backend with the highest score for that slot. Empty for no backends.
  """
  bs = sorted(set(backends))
  if not bs:
    return []
  out = []
  for s in range(slots):
    best = bs[0]
    best_score = score(s, best.ip, best.port)
    for b in bs[1:]:
      sc = score(s, b.ip, b.port)
      # Strictly greater: on a tie the smaller backend, which comes
      # first in sorted order, keeps the slot.
      if sc > best_score:
        best, best_score = b, sc
    out.append(best)
  return out

def select(table: Sequence[Backend], src: int, dst: int, sport: int,
           dport: int, proto: int, affinity: bool) -> Backend | None:
  """The backend a new flow is translated to, or None (no backends)."""
  if not table:
    return None
  h = flow_hash(src, dst, sport, dport, proto, affinity)
  return table[h % len(table)]

def lb_value_bytes(table: Sequence[Backend], slots: int,
                   count: int) -> bytes:
  """The `fwl_svclb_<id>` map value `fd` writes for one service.

  `{__u32 count; __u32 pad; struct {__be32 ip; __be16 port; __u16
  pad;} slot[slots]}`: the number of backends (0 is never written; a
  service with none has no entry) and the table, addresses and ports
  in network order as the program rewrites them into the packet.
  """
  out = bytearray(struct.pack("=II", count, 0))
  for b in table:
    out += b.ip.to_bytes(4, "big") + b.port.to_bytes(2, "big") + bytes(2)
  out += bytes(8 * (slots - len(table)))
  return bytes(out)

# --- The flow maps, as the oracles seed and read them ----------------
#
# `fwl_svc_fwd`: a client's flow to a frontend -> (backend address,
# backend port, service number). `fwl_svc_rev`: the reply's flow ->
# (frontend address, frontend port, hairpin). A flow is `(src, dst,
# sport, dport, proto)` of host-order ints; in a `.pkt` it is written
# `"<src>:<sport> > <dst>:<dport> <tcp|udp>"`.

_FLOW_KEY = struct.Struct(">IIHHB3x")
_FWD_VAL = struct.Struct(">IHH")
_REV_VAL = struct.Struct(">IHBB")


def parse_flow(text: str) -> tuple[int, int, int, int, int]:
  """`"<src>:<sport> > <dst>:<dport> <proto>"` -> a flow tuple."""
  try:
    left, right = str(text).split(">")
    dst_part, proto = right.split()
    src_ip, src_port = left.strip().rsplit(":", 1)
    dst_ip, dst_port = dst_part.rsplit(":", 1)
    return (int(ipaddress.IPv4Address(src_ip)),
            int(ipaddress.IPv4Address(dst_ip)),
            int(src_port), int(dst_port), PROTOS[proto])
  except (ValueError, KeyError) as exc:
    raise ValueError(
      f"'{text}' is not a flow, written "
      f"\"<src>:<sport> > <dst>:<dport> <tcp|udp>\"") from exc


def flow_text(flow: tuple) -> str:
  """The `.pkt` spelling of a flow tuple."""
  s, d, sp, dp, proto = flow
  return (f"{ipaddress.IPv4Address(s)}:{sp} > "
          f"{ipaddress.IPv4Address(d)}:{dp} {PROTO_NAMES[proto]}")


def parse_endpoint(text: str) -> tuple[int, int]:
  """`"<address>:<port>"` -> (address, port)."""
  try:
    ip, port = str(text).rsplit(":", 1)
    return int(ipaddress.IPv4Address(ip)), int(port)
  except ValueError as exc:
    raise ValueError(f"'{text}' is not <address>:<port>") from exc


def flow_key_bytes(flow: tuple) -> bytes:
  """`struct fwl_svc_flow`."""
  return _FLOW_KEY.pack(*flow)


def flow_from_bytes(raw: bytes) -> tuple:
  """`struct fwl_svc_flow` -> a flow tuple."""
  return _FLOW_KEY.unpack(raw[:_FLOW_KEY.size])


def fwd_value_bytes(value: tuple) -> bytes:
  """`struct fwl_svc_fwd_val` for (ip, port, number)."""
  ip, port, number = value
  return _FWD_VAL.pack(ip, port, 0) + struct.pack("=I", number)


def fwd_from_bytes(raw: bytes) -> tuple:
  """`struct fwl_svc_fwd_val` -> (ip, port, number)."""
  ip, port, _ = _FWD_VAL.unpack(raw[:8])
  return (ip, port, struct.unpack("=I", raw[8:12])[0])


def rev_value_bytes(value: tuple) -> bytes:
  """`struct fwl_svc_rev_val` for (address, port, hairpin)."""
  addr, port, hairpin = value
  return _REV_VAL.pack(addr, port, 1 if hairpin else 0, 0)


def rev_from_bytes(raw: bytes) -> tuple:
  """`struct fwl_svc_rev_val` -> (address, port, hairpin)."""
  addr, port, flags, _ = _REV_VAL.unpack(raw[:8])
  return (addr, port, bool(flags & 1))


def parse_flows(raw: dict, where: str) -> tuple[dict, dict]:
  """A `.pkt` `{fwd: [...], rev: [...]}` block -> (fwd, rev) dicts."""
  if not isinstance(raw, dict) or set(raw) - {"fwd", "rev"}:
    raise ValueError(f"{where}: expected a mapping of fwd and rev")
  fwd: dict = {}
  rev: dict = {}
  for i, e in enumerate(raw.get("fwd") or ()):
    if not isinstance(e, dict) or set(e) != {"flow", "backend", "number"}:
      raise ValueError(f"{where}.fwd[{i}]: needs flow, backend, number")
    ip, port = parse_endpoint(e["backend"])
    fwd[parse_flow(e["flow"])] = (ip, port, int(e["number"]))
  for i, e in enumerate(raw.get("rev") or ()):
    if (not isinstance(e, dict)
        or set(e) - {"flow", "frontend", "hairpin"}
        or not {"flow", "frontend"} <= set(e)):
      raise ValueError(f"{where}.rev[{i}]: needs flow and frontend")
    addr, port = parse_endpoint(e["frontend"])
    rev[parse_flow(e["flow"])] = (addr, port, bool(e.get("hairpin")))
  return fwd, rev


def describe_flows(fwd: dict, rev: dict) -> str:
  """A readable dump of the two maps, for a diff."""
  lines = []
  for k, (ip, port, n) in sorted(fwd.items()):
    lines.append(f"fwd {flow_text(k)} -> "
                 f"{ipaddress.IPv4Address(ip)}:{port} #{n}")
  for k, (a, port, hp) in sorted(rev.items()):
    lines.append(f"rev {flow_text(k)} -> "
                 f"{ipaddress.IPv4Address(a)}:{port}"
                 f"{' hairpin' if hp else ''}")
  return "; ".join(lines) or "(empty)"
