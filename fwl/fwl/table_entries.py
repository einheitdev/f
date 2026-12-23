"""One model of a table entry, shared by every oracle (TABLES.md).

A table's key is its declared `kind` and its value, when it has one, a
u32 identity (`value = ident`) or an IPv4 address (`value = ipv4`, a
tunnel endpoint), both a host-order u32 in the map. An entry is written
the way `fd`'s verbs take it:

  - `cidr4`/`cidr6`: a prefix, or a bare address meaning one host;
  - `ipv4`/`ipv6`: one address (a host-length prefix is accepted);
  - `ident`: a u32;
  - `port`: a u16;
  - `cgroup`: a cgroup v2 id, a u64 other than 0;
  - `service` (a Service frontend): `<vip>:<port>/<tcp|udp>`, valued
    with a service number and optionally `+affinity`;
  - `backend`: `<service number>/<address>:<port>`, a set;
  - `service6` / `backend6`: the same over IPv6, the address in
    brackets: `[fd00:96::10]:80/tcp`, `7/[fd00:244::20]:8080`;
  - `origin` (a frontend's origins): `<service number>/<prefix>`, a
    prefix of sources under a service number, valued with the number
    whose backends those sources reach: `7/203.0.113.0/24=7`; a bare
    address is one host. `origin6`: the same with an IPv6 prefix;
  - `affinity` (a frontend's affinity timeout): `<service number>`,
    valued with ClientIP session affinity's timeout in seconds,
    1..86400 as Kubernetes allows: `7=10800`;
  - `policy` (NetworkPolicy admission): `<local>/<peer>/<proto>` or
    `<local>/<peer>/<proto>/<ports>`, a set. `local` and `peer` are
    identities, `peer` may be `*` (any peer); `proto` is `any`, `tcp`,
    `udp` or a number 1..255; `ports` (tcp and udp only) one port or an
    aligned block `<lo>-<hi>`: `5/300/tcp/80`, `5/*/udp/8080-8087`;
  - `fqdn` (DNS names): a name, `*.` and a name (every name under it,
    at any depth, not the name itself) or `*` (every name), valued
    with a name class: `www.example.com=7`, `*.example.com=8`;

and, for a table that carries values, `<key>=<value>` or `<key> <value>`
-- the second is a line of the table's file.

The interpreter, the BPF runner and the `.pkt` loader all go through
here. Three copies of "what does `10.0.0.5/24=7` mean" were three
chances to disagree, and an oracle that disagrees with another about
its INPUT reports a compiler bug that is not there -- or hides one that
is.
"""

from __future__ import annotations

import ipaddress
import re
import struct
from dataclasses import dataclass
from typing import Union

from . import ast
from . import service_lb

Key = Union[ipaddress.IPv4Network, ipaddress.IPv6Network, int, tuple]

# `10.96.0.10:53/udp` and `7/10.244.1.5:53`: dotted quad. The IPv6
# kinds have their own spellings, below.
_SVC_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+):(\d+)/([a-z]+)$")
_BE_RE = re.compile(r"^(\d+)/(\d+\.\d+\.\d+\.\d+):(\d+)$")
# The IPv6 spellings: the address in brackets, as a URL writes it.
_SVC6_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:(\d+)/([a-z]+)$")
_BE6_RE = re.compile(r"^(\d+)/\[([0-9A-Fa-f:.]+)\]:(\d+)$")
_SVC_VALUE_RE = re.compile(
  r"^(0x[0-9a-fA-F]+|\d+)((?:\+affinity|\+origins)*)$")
# `7/203.0.113.0/24`, `7/fd00::/64`: a number, then a prefix.
_ORIGIN_RE = re.compile(r"^(\d+)/([0-9A-Fa-f:.]+(?:/\d+)?)$")

_INT_RE = re.compile(r"^(0x[0-9a-fA-F]+|\d+)$")
# `5/300/tcp/80`, `5/*/udp/8080-8087`, `5/300/any`, `5/300/47`.
_POLICY_RE = re.compile(
  r"^([^/\s]+)/([^/\s]+)/([A-Za-z]+|\d+)(?:/(\d+)(?:-(\d+))?)?$")
_POLICY_PROTOS = {"tcp": 6, "udp": 17}
# One label of a name an `fqdn` entry spells: letters, digits, `-` and
# `_` (service labels), 1..63 of them.
_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")
# The longest name in text: 255 bytes on the wire less the first length
# byte and the root (RFC 1035 § 2.3.4).
_NAME_TEXT_MAX = ast.DNS_NAME_WIRE_MAX - 2
_POLICY_PROTO_NAMES = {6: "tcp", 17: "udp"}

@dataclass(frozen=True)
class Entry:
  """One parsed entry: its canonical key and its value (None for a set)."""
  key: Key
  value: int | None = None

class EntryError(ValueError):
  """An entry the table's kind cannot hold."""

def split(text: str) -> tuple[str, str | None]:
  """`k=v` or `k v` -> (k, v); a bare `k` -> (k, None)."""
  t = str(text).strip()
  if "=" in t:
    k, v = t.split("=", 1)
    return k.strip(), v.strip()
  parts = t.split()
  if len(parts) == 2:
    return parts[0], parts[1]
  return t, None

def _parse_int(text: str, hi: int, what: str) -> int:
  if not _INT_RE.match(text):
    raise EntryError(f"'{text}' is not {what}")
  n = int(text, 0)
  if not 0 <= n <= hi:
    raise EntryError(f"{what} {n} is outside 0..{hi}")
  return n

def _parse_v4(text: str) -> int:
  try:
    return int(ipaddress.IPv4Address(text))
  except ValueError as exc:
    raise EntryError(f"'{text}' is not an IPv4 address") from exc

def _parse_v6(text: str) -> int:
  try:
    return int(ipaddress.IPv6Address(text))
  except ValueError as exc:
    raise EntryError(f"'{text}' is not an IPv6 address") from exc

def _parse_port(text: str, what: str) -> int:
  n = _parse_int(text, 0xFFFF, what)
  if n == 0:
    raise EntryError(f"{what} 0 is not a port a flow can use")
  return n

def parse_service_key(text: str,
                      v6: bool = False) -> tuple[int, int, int]:
  """`<vip>:<port>/<proto>` -> (address, port, protocol number).

  `v6`: a `service6` key, `[<vip6>]:<port>/<proto>`.
  """
  m = (_SVC6_RE if v6 else _SVC_RE).match(text.strip())
  if not m:
    raise EntryError(
      f"'{text}' is not {'an IPv6' if v6 else 'a'} Service frontend, "
      f"written {'[<address>]' if v6 else '<address>'}:<port>/<tcp|udp>")
  proto = service_lb.PROTOS.get(m.group(3))
  if proto is None:
    raise EntryError(
      f"'{text}': protocol '{m.group(3)}' is not tcp or udp")
  addr = _parse_v6(m.group(1)) if v6 else _parse_v4(m.group(1))
  return (addr, _parse_port(m.group(2), "a port"), proto)

def parse_service_value(text: str) -> int:
  """`<number>[+affinity][+origins]` -> the frontend's u32 value."""
  m = _SVC_VALUE_RE.match(text.strip())
  flags = m.group(2).split("+")[1:] if m else []
  if not m or len(set(flags)) != len(flags):
    raise EntryError(
      f"'{text}' is not a service number, written <n>, optionally "
      f"followed by +affinity and +origins")
  n = int(m.group(1), 0)
  if not 1 <= n <= service_lb.NUMBER_MAX:
    raise EntryError(
      f"service number {n} is outside 1..{service_lb.NUMBER_MAX}")
  return (n | (service_lb.AFFINITY_FLAG if "affinity" in flags else 0)
          | (service_lb.ORIGINS_FLAG if "origins" in flags else 0))

def _parse_number(text: str, what: str) -> int:
  n = _parse_int(text, service_lb.NUMBER_MAX, what)
  if n == 0:
    raise EntryError(f"{what} 0 names no service")
  return n

def parse_origin_key(text: str, v6: bool = False):
  """`<number>/<prefix>` -> (number, network).

  `v6`: an `origin6` key, the prefix IPv6. A bare address is a host.
  Raises EntryError for a prefix of the other family: an origin table
  holds one family, and an entry of the other could never match.
  """
  m = _ORIGIN_RE.match(text.strip())
  if not m:
    raise EntryError(
      f"'{text}' is not an origin, written <service number>/<prefix>")
  n = _parse_number(m.group(1), "a service number")
  try:
    net = ipaddress.ip_network(m.group(2), strict=False)
  except ValueError as exc:
    raise EntryError(f"'{text}': {exc}") from exc
  if (net.version == 6) != v6:
    raise EntryError(
      f"'{text}': an {'origin6' if v6 else 'origin'} table holds IPv"
      f"{6 if v6 else 4} prefixes")
  return (n, net)

def parse_backend_key(text: str,
                      v6: bool = False) -> tuple[int, int, int]:
  """`<number>/<address>:<port>` -> (number, address, port).

  `v6`: a `backend6` key, `<number>/[<address6>]:<port>`.
  """
  m = (_BE6_RE if v6 else _BE_RE).match(text.strip())
  if not m:
    raise EntryError(
      f"'{text}' is not {'an IPv6' if v6 else 'a'} backend, written "
      f"<service number>/{'[<address>]' if v6 else '<address>'}:<port>")
  n = _parse_int(m.group(1), service_lb.NUMBER_MAX, "a service number")
  if n == 0:
    raise EntryError(f"'{text}': service number 0 names no service")
  addr = _parse_v6(m.group(2)) if v6 else _parse_v4(m.group(2))
  return (n, addr, _parse_port(m.group(3), "a port"))

def service_value_text(value: int) -> str:
  """The canonical spelling of a frontend's value."""
  out = str(value & service_lb.NUMBER_MAX)
  if value & service_lb.AFFINITY_FLAG:
    out += "+affinity"
  if value & service_lb.ORIGINS_FLAG:
    out += "+origins"
  return out

def parse_affinity_seconds(text: str) -> int:
  """An affinity entry's value: a timeout in seconds, 1..86400."""
  n = _parse_int(text, service_lb.AFFINITY_MAX_S, "a timeout in seconds")
  if n == 0:
    raise EntryError("a timeout of 0 seconds would expire every client")
  return n

def parse_policy_key(text: str) -> tuple:
  """`<local>/<peer>/<proto>[/<ports>]` -> (local, peer, proto, port,
  bits), canonical.

  `proto` is None for `any`; `port` is the first port of the block and
  `bits` its prefix length, 0..16, with port None and bits 0 for every
  port. `peer` is ast.POLICY_ANY_PEER for `*`. The block `0-65535` is
  every port, so the same key as none.
  """
  m = _POLICY_RE.match(str(text).strip())
  if not m:
    raise EntryError(
      f"'{text}' is not a policy entry, written <local>/<peer>/<proto> "
      f"or <local>/<peer>/<proto>/<ports>")
  local_t, peer_t, proto_t, lo_t, hi_t = m.groups()
  if local_t == "*":
    raise EntryError(
      f"'{text}': the local identity is the endpoint whose policy this "
      f"is, and cannot be `*`")
  local = _parse_int(local_t, ast.IDENT_MAX, "an identity")
  peer = (ast.POLICY_ANY_PEER if peer_t == "*"
          else _parse_int(peer_t, ast.IDENT_MAX, "an identity"))
  if proto_t == "any":
    if lo_t is not None:
      raise EntryError(
        f"'{text}': `any` protocol has no ports; name tcp or udp")
    return (local, peer, None, None, 0)
  if proto_t.isdigit():
    proto = int(proto_t)
    if not 1 <= proto <= 255:
      raise EntryError(f"'{text}': protocol {proto} is outside 1..255")
  elif proto_t in _POLICY_PROTOS:
    proto = _POLICY_PROTOS[proto_t]
  else:
    raise EntryError(
      f"'{text}': protocol '{proto_t}' is not any, tcp, udp or a number")
  if lo_t is None:
    return (local, peer, proto, None, 0)
  if proto not in _POLICY_PROTO_NAMES:
    raise EntryError(
      f"'{text}': only tcp and udp have ports; protocol {proto} does not")
  lo = _parse_int(lo_t, 0xFFFF, "a port")
  hi = lo if hi_t is None else _parse_int(hi_t, 0xFFFF, "a port")
  if hi < lo:
    raise EntryError(f"'{text}': the block {lo}-{hi} runs backwards")
  size = hi - lo + 1
  if size & (size - 1) or lo % size:
    raise EntryError(
      f"'{text}': {lo}-{hi} is not one aligned block of ports (a power "
      f"of two of them, starting at a multiple of it); write it as "
      f"several entries")
  if hi_t is None and lo == 0:
    raise EntryError(f"'{text}': port 0 is not a port a flow can use")
  bits = 16 - (size.bit_length() - 1)
  if lo == hi == 0:
    raise EntryError(f"'{text}': port 0 is not a port a flow can use")
  if bits == 0:
    return (local, peer, proto, None, 0)
  return (local, peer, proto, lo, bits)

def policy_key_text(key: tuple) -> str:
  """The canonical spelling of a policy key."""
  local, peer, proto, port, bits = key
  peer_t = "*" if peer == ast.POLICY_ANY_PEER else str(peer)
  if proto is None:
    return f"{local}/{peer_t}/any"
  out = f"{local}/{peer_t}/{_POLICY_PROTO_NAMES.get(proto, proto)}"
  if port is None:
    return out
  if bits == 16:
    return f"{out}/{port}"
  return f"{out}/{port}-{port + (1 << (16 - bits)) - 1}"

def policy_prefixlen(key: tuple) -> int:
  """The trie prefix length of a policy key."""
  _, _, proto, port, bits = key
  if proto is None:
    return ast.POLICY_PLEN_ANY_PROTO
  return ast.POLICY_PLEN_PROTO + (bits if port is not None else 0)

def policy_covers(key: tuple, local: int, peer: int, proto: int,
                  port: int | None) -> bool:
  """Whether the entry `key` admits (local, peer, proto, port).

  `proto` is the packet's IP protocol, 0 for a frame that is not IP;
  `port` its destination port, or None when the packet has none this
  program reads. An unknown port is covered only by an entry for every
  port, never by a block that happens to include 0.
  """
  k_local, k_peer, k_proto, k_port, bits = key
  if k_local != local or k_peer != peer:
    return False
  if k_proto is None:
    return True
  if k_proto != proto:
    return False
  if k_port is None:
    return True
  if port is None:
    return False
  return (port >> (16 - bits)) == (k_port >> (16 - bits))

def parse_fqdn_key(text: str) -> str:
  """A name pattern, canonical: lowercase, no trailing dot.

  `www.example.com` is that name; `*.example.com` every name under
  example.com, at any depth, and not example.com itself; `*` every
  name.
  """
  t = str(text).strip().lower().rstrip(".")
  if t == "*":
    return t
  name = t[2:] if t.startswith("*.") else t
  labels = name.split(".")
  if (not name or len(name) > _NAME_TEXT_MAX
      or not all(_LABEL_RE.match(lb) for lb in labels)):
    raise EntryError(
      f"'{text}' is not a DNS name, `*.` and a name, or `*`: labels of "
      f"1..63 letters, digits, '-' or '_', at most {_NAME_TEXT_MAX} "
      f"characters")
  return t

def fqdn_key_bytes(pattern: str) -> tuple[int, bytes]:
  """(prefix length in bits, the name bytes) of a pattern's trie key.

  The name is written backwards, byte by byte, so every name under a
  wildcard starts with the wildcard's suffix: `www.example.com` is
  `moc.elpmaxe.www` and a NUL (the name ends there), `*.example.com` is
  `moc.elpmaxe.` (a prefix only of names with a label before it), and
  `*` is nothing at all.
  """
  if pattern == "*":
    return 0, b""
  if pattern.startswith("*."):
    data = ("." + pattern[2:])[::-1].encode()
    return 8 * len(data), data
  data = pattern[::-1].encode() + b"\x00"
  return 8 * len(data), data

def fqdn_match(entries, name: str) -> "Entry | None":
  """The entry a name is classed by: the most specific that covers it.

  Written from the patterns' meaning rather than from the trie: a name
  is covered by itself, by `*.` and any proper suffix of it, and by
  `*`; the most specific is the exact name, then the longest suffix.
  The trie's longest prefix is the same entry (`fqdn_key_bytes`).
  """
  best, best_len = None, -1
  for e in entries:
    p = e.key
    if p == name:
      score = len(p) + 1
    elif p == "*":
      score = 0
    elif p.startswith("*.") and name.endswith(p[1:]):
      score = len(p) - 1
    else:
      continue
    if score > best_len:
      best, best_len = e, score
  return best

def check_shape(text) -> None:
  """Refuse what no kind of table could hold. Used where the kind is
  not known yet (the `.pkt` loader, before the policy is compiled)."""
  k, v = split(str(text))
  m = _POLICY_RE.match(k)
  if m and (m.group(2) == "*" or _INT_RE.match(m.group(2))):
    if v is not None:
      raise EntryError(f"'{text}' has a value and a policy table is a set")
    parse_policy_key(k)
    return
  if _SVC_RE.match(k):
    parse_service_key(k)
    if v is not None:
      parse_service_value(v)
    return
  if _BE_RE.match(k):
    parse_backend_key(k)
    return
  if _SVC6_RE.match(k):
    parse_service_key(k, v6=True)
    if v is not None:
      parse_service_value(v)
    return
  if _BE6_RE.match(k):
    parse_backend_key(k, v6=True)
    return
  if _ORIGIN_RE.match(k):
    parse_origin_key(k, v6=":" in k)
    if v is not None:
      _parse_number(v, "a service number")
    return
  if v is not None and not re.match(r"^\d+\.\d+\.\d+\.\d+$", v):
    _parse_int(v, ast.IDENT_MAX, "an identity")
  if _INT_RE.match(k):
    # An identity, a port or a cgroup id (64 bits).
    _parse_int(k, ast.CGROUP_ID_MAX, "an integer key")
    return
  # A name: only ever with its class, which tells it from a typo.
  if v is not None and (k == "*" or (re.search(r"[a-z_*-]", k.lower())
                                     and ":" not in k)):
    parse_fqdn_key(k)
    return
  try:
    ipaddress.ip_network(k, strict=False)
  except ValueError as exc:
    raise EntryError(str(exc)) from exc

def parse(kind: str, valued, text) -> Entry | None:
  """Parse one entry for a table of `kind`.

  `valued` is the table's value type -- "ident", "ipv4" -- or None for
  a set; True means "ident", for callers from before there were two.

  Returns None for an address of the other family: the compiler and
  `fd` refuse such a source, so it can only come from a `.pkt`, and
  every oracle ignores it identically. Raises EntryError for anything
  else the table cannot hold -- including a value on a set, a missing
  value on a value table, and identity 0 as a value, which would read
  exactly like a miss (ast.IDENT_MISS).
  """
  k, v = split(str(text))
  if kind in ("service", "service6"):
    if v is None:
      raise EntryError(
        f"'{text}' has no service number, written <frontend>=<n>")
    return Entry(parse_service_key(k, kind == "service6"),
                 parse_service_value(v))
  if kind in ("backend", "backend6"):
    if v is not None:
      raise EntryError(f"'{text}' has a value and a backend table is a set")
    return Entry(parse_backend_key(k, kind == "backend6"), None)
  if kind in ("origin", "origin6"):
    if v is None:
      raise EntryError(
        f"'{text}' has no service number, written <origin>=<n>")
    return Entry(parse_origin_key(k, kind == "origin6"),
                 _parse_number(v, "a service number"))
  if kind == "affinity":
    if v is None:
      raise EntryError(
        f"'{text}' has no timeout, written <service number>=<seconds>")
    return Entry(_parse_number(k, "a service number"),
                 parse_affinity_seconds(v))
  if kind == ast.TABLE_POLICY_KIND:
    if v is not None:
      raise EntryError(f"'{text}' has a value and a policy table is a set")
    return Entry(parse_policy_key(k), None)
  if kind == ast.TABLE_DNS_KIND:
    raise EntryError(
      f"'{text}': a dns table is learned from DNS responses by its "
      f"`observe`, and holds nothing anyone writes")
  if kind == ast.TABLE_FQDN_KIND:
    if v is None:
      raise EntryError(
        f"'{text}' has no name class, written <name>=<class>")
    value = _parse_int(v, ast.IDENT_MAX, "a name class")
    if value == ast.IDENT_MISS:
      raise EntryError(
        f"'{text}' maps to class {ast.IDENT_MISS}, which is what a miss "
        f"reads; delete the entry instead")
    return Entry(parse_fqdn_key(k), value)
  if valued == "ipv4":
    if v is None:
      raise EntryError(
        f"'{text}' has no value; this table maps each key to an IPv4 "
        f"address, written <key>=<address>"
      )
    value = _parse_v4(v)
    if value == 0:
      raise EntryError(
        f"'{text}' maps to 0.0.0.0, which is what a miss reads; delete "
        f"the entry instead"
      )
  elif valued:
    if v is None:
      raise EntryError(
        f"'{text}' has no value; this table maps each key to an identity"
        f", written <key>=<identity>"
      )
    value = _parse_int(v, ast.IDENT_MAX, "an identity")
    if value == ast.IDENT_MISS:
      raise EntryError(
        f"'{text}' maps to identity {ast.IDENT_MISS}, which is what a "
        f"miss reads; delete the entry instead"
      )
  else:
    if v is not None:
      raise EntryError(f"'{text}' has a value and this table is a set")
    value = None
  if kind == "ident":
    return Entry(_parse_int(k, ast.IDENT_MAX, "an identity"), value)
  if kind == "port":
    return Entry(_parse_int(k, 0xFFFF, "a port"), value)
  if kind == ast.TABLE_CGROUP_KIND:
    n = _parse_int(k, ast.CGROUP_ID_MAX, "a cgroup id")
    if n == 0:
      raise EntryError(
        f"'{k}': cgroup id 0 is what a packet with no socket reads; no "
        f"cgroup has it")
    return Entry(n, value)
  if _INT_RE.match(k):
    raise EntryError(f"'{k}' is not an address")
  try:
    net = ipaddress.ip_network(k, strict=False)
  except ValueError as exc:
    raise EntryError(str(exc)) from exc
  want_v4 = kind in ("cidr4", "ipv4")
  if isinstance(net, ipaddress.IPv4Network) != want_v4:
    return None
  if kind in ("ipv4", "ipv6") and net.prefixlen != net.max_prefixlen:
    raise EntryError(
      f"'{k}' is a prefix and kind = {kind} holds single addresses"
    )
  return Entry(net, value)

def parse_key(kind: str, text) -> Key | None:
  """Parse a key alone, as `del` names one; None for the other family."""
  if kind in ("service", "service6"):
    return parse_service_key(str(text), kind == "service6")
  if kind in ("backend", "backend6"):
    return parse_backend_key(str(text), kind == "backend6")
  if kind in ("origin", "origin6"):
    return parse_origin_key(str(text), kind == "origin6")
  if kind == "affinity":
    return _parse_number(str(text).strip(), "a service number")
  if kind == ast.TABLE_POLICY_KIND:
    return parse_policy_key(str(text))
  if kind == ast.TABLE_FQDN_KIND:
    return parse_fqdn_key(str(text))
  e = parse(kind, False, text)
  return None if e is None else e.key

def key_text(kind: str, key: Key) -> str:
  """The canonical spelling of a key, as `fd` prints it."""
  if kind == "service":
    ip, port, proto = key
    return (f"{ipaddress.IPv4Address(ip)}:{port}/"
            f"{service_lb.PROTO_NAMES[proto]}")
  if kind == "backend":
    n, ip, port = key
    return f"{n}/{ipaddress.IPv4Address(ip)}:{port}"
  if kind == "service6":
    ip, port, proto = key
    return (f"[{ipaddress.IPv6Address(ip)}]:{port}/"
            f"{service_lb.PROTO_NAMES[proto]}")
  if kind == "backend6":
    n, ip, port = key
    return f"{n}/[{ipaddress.IPv6Address(ip)}]:{port}"
  if kind in ("origin", "origin6"):
    n, net = key
    return f"{n}/{net}"
  if kind == ast.TABLE_POLICY_KIND:
    return policy_key_text(key)
  if kind in ("ident", "port", "affinity", ast.TABLE_FQDN_KIND):
    return str(key)
  if kind in ("ipv4", "ipv6"):
    return str(key.network_address)
  return str(key)

def text(kind: str, entry: Entry, valued=None) -> str:
  """The canonical spelling of an entry: `<key>` or `<key>=<value>`.

  `valued` is the table's value type, as `parse` takes it.
  """
  k = key_text(kind, entry.key)
  if entry.value is None:
    return k
  if kind in ("service", "service6"):
    return f"{k}={service_value_text(entry.value)}"
  if valued == "ipv4":
    return f"{k}={ipaddress.IPv4Address(entry.value)}"
  return f"{k}={entry.value}"

def key_bytes(kind: str, key: Key) -> bytes:
  """The kernel key `fd` writes for `key` in a table of `kind`.

  Tries are `{__u32 prefixlen (host order); address (network order)}`;
  address hashes the bare address in network order; `ident` a host-
  order u32 and `port` a host-order u16 -- the emitter's layouts. A
  frontend is `{__be32 vip; __be16 port; __u8 proto; __u8 pad}` and a
  backend `{__u32 number (host order); __be32 ip; __be16 port; __u16
  pad}`, `struct fwl_svc_key` and `struct fwl_be_key` in the emitter.
  The IPv6 kinds are the same with a 16-byte address: `struct
  fwl_svc6_key` and `struct fwl_be6_key`. An origin is a trie key
  whose first 32 bits are the number: `{__u32 prefixlen (32 + the
  prefix's, host order); __u32 number (host order); address (network
  order)}`, `struct fwl_svc_origin_key` (`fwl_svc6_origin_key`). An
  affinity entry's key is its service number, a host-order u32. A
  policy entry is a trie key `{__u32 prefixlen (host order); __u32
  local; __u32 peer (host order); __u8 proto; __be16 port; __u8 pad}`,
  the bits past the prefix zero (`struct fwl_tbl_<id>_key`).
  """
  if kind == ast.TABLE_CGROUP_KIND:
    # A host-order u64, as the program looks the kernel's ids up.
    return struct.pack("=Q", key)
  if kind == "service":
    ip, port, proto = key
    return struct.pack(">IHBB", ip, port, proto, 0)
  if kind == "backend":
    n, ip, port = key
    return struct.pack("=I", n) + struct.pack(">IHH", ip, port, 0)
  if kind == "service6":
    ip, port, proto = key
    return ip.to_bytes(16, "big") + struct.pack(">HBB", port, proto, 0)
  if kind == "backend6":
    n, ip, port = key
    return (struct.pack("=I", n) + ip.to_bytes(16, "big")
            + struct.pack(">HH", port, 0))
  if kind in ("origin", "origin6"):
    n, net = key
    width = 4 if kind == "origin" else 16
    return (struct.pack("=II", 32 + net.prefixlen, n)
            + int(net.network_address).to_bytes(width, "big"))
  if kind == ast.TABLE_POLICY_KIND:
    local, peer, proto, port, _ = key
    return (struct.pack("=III", policy_prefixlen(key), local, peer)
            + struct.pack(">BHB", proto or 0, port or 0, 0))
  if kind == ast.TABLE_FQDN_KIND:
    plen, data = fqdn_key_bytes(key)
    return struct.pack("=I", plen) + data.ljust(ast.DNS_KEY_NAME_BYTES,
                                                b"\x00")
  if kind in ("ident", "affinity"):
    return struct.pack("=I", key)
  if kind == "port":
    return struct.pack("=H", key)
  width = 4 if kind in ("cidr4", "ipv4") else 16
  addr = int(key.network_address).to_bytes(width, "big")
  if kind in ("cidr4", "cidr6"):
    return struct.pack("=I", key.prefixlen) + addr
  return addr

def value_bytes(entry: Entry) -> bytes:
  """The map value: a presence byte for a set, a host-order u32 else."""
  if entry.value is None:
    return b"\x01"
  return struct.pack("=I", entry.value)

def lookup(kind: str, entries, value) -> Entry | None:
  """The entry a lookup of `value` finds: longest prefix, or exact.

  `value` is an address as an int for the address kinds, an int for
  `ident` and `port`. The longest covering prefix wins, as in the
  kernel's trie; for a set that only decides WHICH entry matched, but
  for a value table it decides the identity, which is what makes an
  ipBlock with an `except` expressible as a more specific prefix
  carrying a different identity.
  """
  if kind in ("ident", "port", "service", "backend", "service6",
              "backend6", "affinity", ast.TABLE_CGROUP_KIND):
    for e in entries:
      if e.key == value:
        return e
    return None
  if kind == ast.TABLE_FQDN_KIND:
    # `value` is a name, dotted and lowercase.
    return fqdn_match(entries, value)
  if kind == ast.TABLE_POLICY_KIND:
    # `value` is (local, peer, proto, port): any entry covering it, the
    # peer's own or `*`'s. A peer of None (the read had no address of
    # its family) is covered only by `*`.
    local, peer, proto, port = value
    for e in entries:
      for p in (peer, ast.POLICY_ANY_PEER):
        if p is not None and policy_covers(e.key, local, p, proto, port):
          return e
    return None
  if kind in ("origin", "origin6"):
    # `value` is (number, address): the longest prefix of that number.
    number, addr = value
    addr = int(addr)
    width = 32 if kind == "origin" else 128
    best = None
    for e in entries:
      n, net = e.key
      bits = net.prefixlen
      mask = ((1 << bits) - 1) << (width - bits) if bits else 0
      if n == number and (addr & mask) == int(net.network_address):
        if best is None or net.prefixlen > best.key[1].prefixlen:
          best = e
    return best
  width = 32 if kind in ("cidr4", "ipv4") else 128
  best = None
  for e in entries:
    bits = e.key.prefixlen
    mask = ((1 << bits) - 1) << (width - bits) if bits else 0
    if (value & mask) == int(e.key.network_address):
      if best is None or bits > best.key.prefixlen:
        best = e
  return best
