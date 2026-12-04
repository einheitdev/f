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

IPv6 (`service6` / `backend6`) is the same definition with the address
fed to the chain as its four 32-bit words, most significant first,
where IPv4 feeds its one: the score is `mix(mix(SEED ^ slot) ^ w0) ...
^ w3) ^ port`, the flow hash `SEED ^ src words ^ dst words ^ ports ^
proto`, each step through `mix32`. An IPv4 address is the one-word case
of the same chain, so the two families are one definition, not two.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Iterable, NamedTuple, Sequence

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
# bit 31 is ClientIP session affinity, and bit 30 that the frontend's
# sources are classified by its table's origins (`+origins`).
NUMBER_MAX = 0x00FFFFFF
AFFINITY_FLAG = 0x80000000
ORIGINS_FLAG = 0x40000000

# The longest ClientIP affinity timeout, in seconds: Kubernetes refuses
# a `timeoutSeconds` above a day.
AFFINITY_MAX_S = 86400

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

def words6(ip: int) -> tuple[int, int, int, int]:
  """An IPv6 address (a 128-bit int) as four host-order u32 words, the
  most significant first: its network-order bytes, four at a time."""
  return tuple((ip >> (96 - 32 * i)) & _M32 for i in range(4))

def score(slot: int, ip: int, port: int) -> int:
  """The rendezvous score of backend `ip:port` for `slot`."""
  h = mix32(SEED ^ slot)
  h = mix32(h ^ ip)
  return mix32(h ^ port)

def score6(slot: int, ip: int, port: int) -> int:
  """The rendezvous score of IPv6 backend `[ip]:port` for `slot`."""
  h = mix32(SEED ^ slot)
  for w in words6(ip):
    h = mix32(h ^ w)
  return mix32(h ^ port)

def flow_hash(src: int, dst: int, sport: int, dport: int, proto: int,
              affinity: bool) -> int:
  """The program's hash of a flow. Affinity drops the source port."""
  h = mix32(SEED ^ src)
  h = mix32(h ^ dst)
  h = mix32(h ^ (((0 if affinity else sport) << 16) | dport))
  return mix32(h ^ proto)

def flow_hash6(src: int, dst: int, sport: int, dport: int, proto: int,
               affinity: bool) -> int:
  """The IPv6 program's hash of a flow (`fwl_svc6_flow_hash`)."""
  h = SEED
  for w in words6(src) + words6(dst):
    h = mix32(h ^ w)
  h = mix32(h ^ (((0 if affinity else sport) << 16) | dport))
  return mix32(h ^ proto)

@dataclass(frozen=True, order=True)
class Backend:
  """One backend: a host-order address and a port."""
  ip: int
  port: int

  def __str__(self) -> str:
    return f"{ipaddress.IPv4Address(self.ip)}:{self.port}"

@dataclass(frozen=True, order=True)
class Backend6:
  """One IPv6 backend: the address as a 128-bit int, and a port."""
  ip: int
  port: int

  def __str__(self) -> str:
    return f"[{ipaddress.IPv6Address(self.ip)}]:{self.port}"

def population(backends: Iterable[Backend], slots: int) -> list[Backend]:
  """The selection table for a backend set: `slots` entries, each the
  backend with the highest score for that slot. Empty for no backends.
  """
  bs = sorted(set(backends))
  if not bs:
    return []
  sc_fn = score6 if isinstance(bs[0], Backend6) else score
  out = []
  for s in range(slots):
    best = bs[0]
    best_score = sc_fn(s, best.ip, best.port)
    for b in bs[1:]:
      sc = sc_fn(s, b.ip, b.port)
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
  hash_fn = flow_hash6 if isinstance(table[0], Backend6) else flow_hash
  h = hash_fn(int(src), int(dst), sport, dport, proto, affinity)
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

def lb6_value_bytes(table: Sequence[Backend6], slots: int,
                    count: int) -> bytes:
  """The `fwl_svclb_<id>` value of a `service6` table: `{__u32 count;
  __u32 pad; struct {__be32 ip[4]; __be16 port; __u16 pad;}
  slot[slots]}`, 20 bytes a slot."""
  out = bytearray(struct.pack("=II", count, 0))
  for b in table:
    out += b.ip.to_bytes(16, "big") + b.port.to_bytes(2, "big") + bytes(2)
  out += bytes(20 * (slots - len(table)))
  return bytes(out)

# --- The flow maps, as the oracles seed and read them ----------------
#
# `fwl_svc_fwd`: a client's flow to a frontend -> (backend address,
# backend port, service number). `fwl_svc_rev`: the reply's flow -> a
# `Rev`: the frontend address and port, hairpin, and how long the entry
# lives -- its flow's state and the seconds since its last packet,
# which the program keeps in `fwl_svc_life` under the same tuple. A
# flow is `(src, dst, sport, dport, proto)` of host-order ints; in a
# `.pkt` it is written `"<src>:<sport> > <dst>:<dport> <tcp|udp>"`.
#
# An IPv6 flow (`fwl_svc6_fwd`, `fwl_svc6_rev`) is the same tuple with
# its addresses `ipaddress.IPv6Address` -- so the two families can share
# a dict without one's address reading as the other's -- and is written
# with the addresses in brackets: `"[fd00::10]:40000 > [fd00::1]:80
# tcp"`.

_FLOW_KEY = struct.Struct(">IIHHB3x")
_FWD_VAL = struct.Struct(">IHH")
_FLOW6_KEY = struct.Struct(">16s16sHHB3x")
_FWD6_VAL = struct.Struct(">16sHH")
_REV_VAL = struct.Struct(">IHBB")
_REV6_VAL = struct.Struct(">16sHBB")
# `struct fwl_svc_life`, both families': `{__u64 seen; __u8 state; __u8
# pad[7]}`, `seen` in host order.
_LIFE_VAL = struct.Struct("=QB7x")

# A reverse entry's lifetime (FWL_V04_SPEC.md § Services, "Flow
# lifetimes"): what its flow's packets showed, and the seconds it lives
# after the last of them. MUST equal the emitter's FWL_SVC_ST_* and
# FWL_SVC_LIFE_*.
REV_STATES = {"replied": 0x01, "fin_out": 0x02, "fin_in": 0x04,
              "rst": 0x08}
_FINS = REV_STATES["fin_out"] | REV_STATES["fin_in"]
LIFE_TCP_NEW = 60
LIFE_TCP = 86400
LIFE_TCP_CLOSED = 10
LIFE_UDP_NEW = 30
LIFE_UDP = 120


class Rev(NamedTuple):
  """One `fwl_svc_rev` entry: the frontend a reply is given back.

  `addr` is an int, or an `ipaddress.IPv6Address`. `state` is the
  `REV_STATES` bits its flow's packets showed and `age` the seconds
  since the last of them, its `fwl_svc_life` entry; both None when it
  has none -- an entry written before lifetimes existed, which lives
  until its flow's next packet gives it one.
  """
  addr: object
  port: int
  hairpin: bool
  state: int | None = None
  age: float | None = None
  # Written by direct server return from an option another node's
  # uplink sent (FWL_SVC_REV_DSR), not by this node's own translation.
  dsr: bool = False


# `fwl_svc_rev_val.flags`: the entry was written from a direct server
# return option. MUST equal the emitter's FWL_SVC_REV_DSR.
REV_DSR = 2


def rev_closed(proto: int, state: int) -> bool:
  """A TCP flow that has closed: a FIN each way, or a RST."""
  return proto == PROTOS["tcp"] and bool(
    state & REV_STATES["rst"] or state & _FINS == _FINS)


def rev_lifetime(proto: int, state: int) -> int:
  """Seconds an entry lives after its flow's last packet."""
  replied = state & REV_STATES["replied"]
  if proto == PROTOS["tcp"]:
    if rev_closed(proto, state):
      return LIFE_TCP_CLOSED
    return LIFE_TCP if replied else LIFE_TCP_NEW
  return LIFE_UDP if replied else LIFE_UDP_NEW


def rev_live(proto: int, ent: Rev) -> bool:
  """Whether an entry still translates: not past its lifetime, or with
  none."""
  return ent.state is None or ent.age <= rev_lifetime(proto, ent.state)


def rev_touch(ent: Rev, shows: int) -> Rev:
  """A packet of the entry's flow: its lifetime refreshed and given what
  the packet shows, or begun when it has none."""
  return ent._replace(state=(ent.state or 0) | shows, age=0.0)


def rev_shows(proto: int, flags: int, reply: bool) -> int:
  """The state bits one packet shows: from the backend (`reply`)
  that the flow is answered, and a FIN or a RST from either side.
  `flags` is the TCP flags byte (0 for UDP)."""
  st = REV_STATES["replied"] if reply else 0
  if proto == PROTOS["tcp"]:
    if flags & 0x04:
      st |= REV_STATES["rst"]
    if flags & 0x01:
      st |= REV_STATES["fin_in" if reply else "fin_out"]
  return st


def age_rev(rev: dict, seconds: float) -> None:
  """`seconds` pass for every flow: each entry grows that much
  older."""
  for k, ent in rev.items():
    if ent.age is not None:
      rev[k] = ent._replace(age=ent.age + seconds)


def _addr_text(a) -> str:
  if isinstance(a, ipaddress.IPv6Address):
    return f"[{a}]"
  return str(ipaddress.IPv4Address(a))


def _parse_addr(text: str):
  """`10.0.0.1` -> an int; `[fd00::1]` -> an IPv6Address."""
  text = text.strip()
  if text.startswith("[") and text.endswith("]"):
    return ipaddress.IPv6Address(text[1:-1])
  return int(ipaddress.IPv4Address(text))


def is_v6_flow(flow: tuple) -> bool:
  """Whether `flow` is an IPv6 one (its addresses IPv6Address)."""
  return isinstance(flow[0], ipaddress.IPv6Address)


def parse_flow(text: str) -> tuple[int, int, int, int, int]:
  """`"<src>:<sport> > <dst>:<dport> <proto>"` -> a flow tuple."""
  try:
    left, right = str(text).split(">")
    dst_part, proto = right.split()
    src_ip, src_port = left.strip().rsplit(":", 1)
    dst_ip, dst_port = dst_part.rsplit(":", 1)
    src, dst = _parse_addr(src_ip), _parse_addr(dst_ip)
    if type(src) is not type(dst):
      raise ValueError("mixed families")
    return (src, dst, int(src_port), int(dst_port), PROTOS[proto])
  except (ValueError, KeyError) as exc:
    raise ValueError(
      f"'{text}' is not a flow, written "
      f"\"<src>:<sport> > <dst>:<dport> <tcp|udp>\"") from exc


def flow_text(flow: tuple) -> str:
  """The `.pkt` spelling of a flow tuple."""
  s, d, sp, dp, proto = flow
  return (f"{_addr_text(s)}:{sp} > "
          f"{_addr_text(d)}:{dp} {PROTO_NAMES[proto]}")


def parse_endpoint(text: str) -> tuple[int, int]:
  """`"<address>:<port>"` -> (address, port); `"[<address6>]:<port>"`
  -> (IPv6Address, port)."""
  try:
    ip, port = str(text).rsplit(":", 1)
    return _parse_addr(ip), int(port)
  except ValueError as exc:
    raise ValueError(f"'{text}' is not <address>:<port>") from exc


def flow_key_bytes(flow: tuple) -> bytes:
  """`struct fwl_svc_flow`, or `struct fwl_svc6_flow` for IPv6."""
  if is_v6_flow(flow):
    s, d, sp, dp, proto = flow
    return _FLOW6_KEY.pack(s.packed, d.packed, sp, dp, proto)
  return _FLOW_KEY.pack(*flow)


def flow_from_bytes(raw: bytes) -> tuple:
  """`struct fwl_svc_flow` (16 bytes) or `struct fwl_svc6_flow` (40)
  -> a flow tuple."""
  if len(raw) >= _FLOW6_KEY.size:
    s, d, sp, dp, proto = _FLOW6_KEY.unpack(raw[:_FLOW6_KEY.size])
    return (ipaddress.IPv6Address(s), ipaddress.IPv6Address(d), sp, dp,
            proto)
  return _FLOW_KEY.unpack(raw[:_FLOW_KEY.size])


def fwd_value_bytes(value: tuple) -> bytes:
  """`struct fwl_svc_fwd_val` (or `fwl_svc6_fwd_val`) for (ip, port,
  number)."""
  ip, port, number = value
  if isinstance(ip, ipaddress.IPv6Address):
    return _FWD6_VAL.pack(ip.packed, port, 0) + struct.pack("=I", number)
  return _FWD_VAL.pack(ip, port, 0) + struct.pack("=I", number)


def fwd_from_bytes(raw: bytes) -> tuple:
  """`struct fwl_svc_fwd_val` (12 bytes) or `fwl_svc6_fwd_val` (24) ->
  (ip, port, number)."""
  if len(raw) >= 24:
    ip, port, _ = _FWD6_VAL.unpack(raw[:20])
    return (ipaddress.IPv6Address(ip), port,
            struct.unpack("=I", raw[20:24])[0])
  ip, port, _ = _FWD_VAL.unpack(raw[:8])
  return (ip, port, struct.unpack("=I", raw[8:12])[0])


def rev_value_bytes(value: Rev) -> bytes:
  """`struct fwl_svc_rev_val` (or `fwl_svc6_rev_val`) for a `Rev`."""
  addr, port, hairpin = value[:3]
  flags = (1 if hairpin else 0) | (REV_DSR if value.dsr else 0)
  if isinstance(addr, ipaddress.IPv6Address):
    return _REV6_VAL.pack(addr.packed, port, flags, 0)
  return _REV_VAL.pack(addr, port, flags, 0)


def life_value_bytes(value: Rev, now_ns: int) -> bytes | None:
  """`struct fwl_svc_life` for a `Rev`, `seen` the monotonic time
  `value.age` seconds before `now_ns`; None when it has none."""
  if value.state is None:
    return None
  seen = max(0, now_ns - int((value.age or 0) * _NS))
  return _LIFE_VAL.pack(seen, value.state)


def rev_from_bytes(raw: bytes, life: bytes | None = None,
                   now_ns: int = 0) -> Rev:
  """`struct fwl_svc_rev_val` (8 bytes) or `fwl_svc6_rev_val` (20), and
  its `struct fwl_svc_life` if it has one -> a `Rev`, its age from
  `now_ns`."""
  if len(raw) >= _REV6_VAL.size:
    addr, port, flags, _ = _REV6_VAL.unpack(raw[:_REV6_VAL.size])
    addr = ipaddress.IPv6Address(addr)
  else:
    addr, port, flags, _ = _REV_VAL.unpack(raw[:_REV_VAL.size])
  if life is None:
    return Rev(addr, port, bool(flags & 1), dsr=bool(flags & REV_DSR))
  seen, state = _LIFE_VAL.unpack(life[:_LIFE_VAL.size])
  return Rev(addr, port, bool(flags & 1), state,
             max(0, now_ns - seen) / _NS, bool(flags & REV_DSR))


def rev_view(rev: dict) -> dict:
  """What an assertion compares of every entry: (address, port,
  hairpin). The state is compared where a case names it
  (`rev_state_diff`), and the age never (the oracles' clocks differ by
  how long a run takes)."""
  return {k: (v.addr, v.port, v.hairpin, v.dsr) for k, v in rev.items()}


def rev_state_diff(want: dict, got: dict) -> str | None:
  """Where an expected entry's named `state` differs from the
  entry's."""
  for k, w in want.items():
    if w.state is None or k not in got:
      continue
    if got[k].state is None or got[k].state != w.state:
      got_text = ("no lifetime" if got[k].state is None
                  else state_text(got[k].state))
      return (f"rev {flow_text(k)} state: expected "
              f"{state_text(w.state)}, got {got_text}")
  return None


def state_text(state: int) -> str:
  """`REV_STATES` bits, as a `.pkt` names them."""
  return "[" + ", ".join(n for n, b in REV_STATES.items()
                         if state & b) + "]"


def _parse_state(raw, where: str) -> int:
  """A `.pkt` state, a list of `REV_STATES` names -> its bits."""
  if not isinstance(raw, list) or set(raw) - set(REV_STATES):
    raise ValueError(f"{where}: state is a list of "
                     f"{', '.join(REV_STATES)}")
  bits = 0
  for name in raw:
    bits |= REV_STATES[name]
  return bits


def parse_flows(raw: dict, where: str,
                seed: bool = True) -> tuple[dict, dict]:
  """A `.pkt` `{fwd: [...], rev: [...]}` block -> (fwd, rev) dicts.

  A rev entry is `{flow, frontend}`, optionally `hairpin` and `state`
  (a list of `REV_STATES` names); a seed (`seed`) may also give `age`,
  the seconds since the flow's last packet. A seed that names neither
  has no lifetime (an entry from before lifetimes); one that names
  either has one, its state empty or its age 0 when not named. An
  expectation's state is None unless named, which compares any. The
  block may also hold `aff`, the affinity entries, which
  `parse_affinity` reads.
  """
  if not isinstance(raw, dict) or set(raw) - {"fwd", "rev", "aff"}:
    raise ValueError(f"{where}: expected a mapping of fwd, rev and aff")
  fwd: dict = {}
  rev: dict = {}
  for i, e in enumerate(raw.get("fwd") or ()):
    if not isinstance(e, dict) or set(e) != {"flow", "backend", "number"}:
      raise ValueError(f"{where}.fwd[{i}]: needs flow, backend, number")
    ip, port = parse_endpoint(e["backend"])
    fwd[parse_flow(e["flow"])] = (ip, port, int(e["number"]))
  allowed = {"flow", "frontend", "hairpin", "dsr", "state"} | (
    {"age"} if seed else set())
  for i, e in enumerate(raw.get("rev") or ()):
    if (not isinstance(e, dict) or set(e) - allowed
        or not {"flow", "frontend"} <= set(e)):
      raise ValueError(
        f"{where}.rev[{i}]: needs flow and frontend, optionally "
        f"hairpin, state{' and age' if seed else ''}")
    addr, port = parse_endpoint(e["frontend"])
    state = (_parse_state(e["state"], f"{where}.rev[{i}]")
             if "state" in e else None)
    age = None
    if seed and ("state" in e or "age" in e):
      state = state or 0
      age = float(e.get("age", 0))
    rev[parse_flow(e["flow"])] = Rev(addr, port, bool(e.get("hairpin")),
                                     state, age, bool(e.get("dsr")))
  return fwd, rev


def describe_flows(fwd: dict, rev: dict) -> str:
  """A readable dump of the two maps, for a diff."""
  lines = []
  for k, (ip, port, n) in sorted(fwd.items(), key=lambda i: str(i)):
    lines.append(f"fwd {flow_text(k)} -> "
                 f"{_addr_text(ip)}:{port} #{n}")
  for k, v in sorted(rev.items(), key=lambda i: str(i)):
    a, port, hp = v[:3]
    dsr = isinstance(v, Rev) and v.dsr
    lines.append(f"rev {flow_text(k)} -> "
                 f"{_addr_text(a)}:{port}"
                 f"{' hairpin' if hp else ''}{' dsr' if dsr else ''}")
  return "; ".join(lines) or "(empty)"


# --- ClientIP affinity with a timeout --------------------------------
#
# A frontend marked `+affinity` whose number has an entry in its
# table's affinity table (`timeoutSeconds`) keeps each client on the
# backend it was given in `fwl_svc_aff` (`fwl_svc6_aff` for IPv6),
# keyed by the number the backend was chosen from and the client's
# address. While the client keeps sending -- a new flow, or a packet
# of one that already has that backend -- the entry is refreshed; once
# the client has been silent for longer than the timeout, its next new
# flow is chosen again with the entry's generation one higher. The
# generation stands in for the source port in the flow hash (affinity
# leaves the port out), so generation 0 is exactly the stateless
# affinity hash and every later one an independent draw: the backend
# MAY change after the timeout, which is all kube-proxy promises, and
# every oracle can say which one it is. A remembered backend that has
# left the backend table is chosen again at the same generation, which
# is the backend the stateless hash would now give.
#
# The oracles have no clock. An entry's `age` is the seconds since its
# client was last seen; a `.pkt` seeds it and a sequence step's
# `advance` adds to every entry's, which the BPF oracle does by moving
# each entry's timestamp back (`bpf_runner.age_map`).

AFFINITY_GEN_MASK = 0xFFFF


@dataclass
class Affine:
  """One client's remembered backend: an `fwl_svc_aff` entry.

  `ip` is an int, or an `ipaddress.IPv6Address` for an IPv6 backend;
  `age` the seconds since the client was last seen.
  """
  ip: object
  port: int
  gen: int = 0
  age: float = 0.0


def _be_of(client, ip, port):
  if isinstance(client, ipaddress.IPv6Address):
    return Backend6(int(ip), port)
  return Backend(int(ip), port)


def affine_select(aff: dict, number: int, client, timeout: int,
                  table: Sequence, alive, dst, dport: int,
                  proto: int):
  """A new flow's backend under ClientIP affinity with a timeout.

  `aff` maps (number, client) to an `Affine` and is updated as the
  program updates its map; `table` is the number's selection table and
  `alive` its backends. None when the number has no backend, which
  leaves `aff` as it was.
  """
  ent = aff.get((number, client))
  gen = 0
  if ent is not None:
    if ent.age <= timeout:
      be = _be_of(client, ent.ip, ent.port)
      if be in alive:
        ent.age = 0.0
        return be
      gen = ent.gen
    else:
      gen = (ent.gen + 1) & AFFINITY_GEN_MASK
  be = select(table, client, dst, gen, dport, proto, False)
  if be is None:
    return None
  ip = (ipaddress.IPv6Address(be.ip)
        if isinstance(client, ipaddress.IPv6Address) else be.ip)
  aff[(number, client)] = Affine(ip, be.port, gen, 0.0)
  return be


def affine_touch(aff: dict, number: int, client, ip, port: int) -> None:
  """A packet of a flow that already has backend `ip:port`: its client
  is still using that backend, so an entry naming it is refreshed."""
  ent = aff.get((number, client))
  if ent is not None and (int(ent.ip), ent.port) == (int(ip), port):
    ent.age = 0.0


def age_affinity(aff: dict, seconds: float) -> None:
  """`seconds` pass for every client: each entry grows that much older."""
  for ent in aff.values():
    ent.age += seconds


_AFF_KEY = struct.Struct("=I4s")
_AFF6_KEY = struct.Struct("=I16s")
_AFF_VAL = struct.Struct("=Q4s2sH")
_AFF6_VAL = struct.Struct("=Q16s2sH4x")
_NS = 1_000_000_000


def aff_key_bytes(number: int, client) -> bytes:
  """`struct fwl_svc_aff_key` (`fwl_svc6_aff_key` for an IPv6 client):
  `{__u32 number (host order); client address (network order)}`."""
  if isinstance(client, ipaddress.IPv6Address):
    return _AFF6_KEY.pack(number, client.packed)
  return _AFF_KEY.pack(number, int(client).to_bytes(4, "big"))


def aff_value_bytes(ent: Affine, now_ns: int) -> bytes:
  """`struct fwl_svc_aff_val` (`fwl_svc6_aff_val`): `{__u64 seen;
  backend address; __be16 port; __u16 gen}`, `seen` the monotonic time
  `ent.age` seconds before `now_ns`."""
  seen = max(0, now_ns - int(ent.age * _NS))
  port = ent.port.to_bytes(2, "big")
  if isinstance(ent.ip, ipaddress.IPv6Address):
    return _AFF6_VAL.pack(seen, ent.ip.packed, port, ent.gen)
  return _AFF_VAL.pack(seen, int(ent.ip).to_bytes(4, "big"), port,
                       ent.gen)


def aff_from_bytes(key: bytes, value: bytes, now_ns: int):
  """A map entry -> ((number, client), Affine), its age from `now_ns`."""
  if len(key) >= _AFF6_KEY.size:
    number, client = _AFF6_KEY.unpack(key[:_AFF6_KEY.size])
    seen, ip, port, gen = _AFF6_VAL.unpack(value[:_AFF6_VAL.size])
    client, ip = ipaddress.IPv6Address(client), ipaddress.IPv6Address(ip)
  else:
    number, client = _AFF_KEY.unpack(key[:_AFF_KEY.size])
    seen, ip, port, gen = _AFF_VAL.unpack(value[:_AFF_VAL.size])
    client, ip = int.from_bytes(client, "big"), int.from_bytes(ip, "big")
  age = max(0, now_ns - seen) / _NS
  return ((number, client),
          Affine(ip, int.from_bytes(port, "big"), gen, age))


def parse_affinity(raw, where: str, seed: bool) -> dict:
  """A `.pkt` list of affinity entries -> {(number, client): Affine}.

  Each is `{number, client, backend, gen}`, and a seed (`seed`) may
  also give `age`, the seconds since the client was last seen (0 when
  absent). An IPv6 client and backend are written in brackets.
  """
  if not isinstance(raw, list):
    raise ValueError(f"{where}: expected a list of affinity entries")
  allowed = {"number", "client", "backend", "gen"} | (
    {"age"} if seed else set())
  out: dict = {}
  for i, e in enumerate(raw):
    if (not isinstance(e, dict) or set(e) - allowed
        or not {"number", "client", "backend"} <= set(e)):
      raise ValueError(
        f"{where}[{i}]: needs number, client, backend"
        f"{', optionally gen' + (' and age' if seed else '')}")
    client = _parse_addr(str(e["client"]))
    ip, port = parse_endpoint(e["backend"])
    if type(client) is not type(ip):
      raise ValueError(f"{where}[{i}]: client and backend of two families")
    gen = int(e.get("gen", 0))
    if not 0 <= gen <= AFFINITY_GEN_MASK:
      raise ValueError(f"{where}[{i}]: gen is 0..{AFFINITY_GEN_MASK}")
    out[(int(e["number"]), client)] = Affine(
      ip, port, gen, float(e.get("age", 0)))
  return out


def affinity_view(aff: dict) -> dict:
  """What an assertion compares: (number, client) -> (ip, port, gen),
  the age left out (the oracles' clocks differ by how long a run
  takes)."""
  return {k: (int(v.ip), v.port, v.gen) for k, v in aff.items()}


def describe_affinity(view: dict) -> str:
  """A readable dump of an `affinity_view`, for a diff."""
  lines = []
  for (n, client), (ip, port, gen) in sorted(view.items(),
                                             key=lambda i: str(i)):
    be = (ipaddress.IPv6Address(ip)
          if isinstance(client, ipaddress.IPv6Address) else ip)
    lines.append(f"aff #{n} {_addr_text(client)} -> "
                 f"{_addr_text(be)}:{port} gen {gen}")
  return "; ".join(lines) or "(empty)"
