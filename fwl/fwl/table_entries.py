"""One model of a table entry, shared by every oracle (TABLES.md).

A table's key is its declared `kind` and its value, when it has one, a
u32 identity (`value = ident`). An entry is written the way `fd`'s
verbs take it:

  - `cidr4`/`cidr6`: a prefix, or a bare address meaning one host;
  - `ipv4`/`ipv6`: one address (a host-length prefix is accepted);
  - `ident`: a u32;
  - `port`: a u16;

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

Key = Union[ipaddress.IPv4Network, ipaddress.IPv6Network, int]

_INT_RE = re.compile(r"^(0x[0-9a-fA-F]+|\d+)$")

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

def check_shape(text) -> None:
  """Refuse what no kind of table could hold. Used where the kind is
  not known yet (the `.pkt` loader, before the policy is compiled)."""
  k, v = split(str(text))
  if v is not None:
    _parse_int(v, ast.IDENT_MAX, "an identity")
  if _INT_RE.match(k):
    _parse_int(k, ast.IDENT_MAX, "an integer key")
    return
  try:
    ipaddress.ip_network(k, strict=False)
  except ValueError as exc:
    raise EntryError(str(exc)) from exc

def parse(kind: str, valued: bool, text) -> Entry | None:
  """Parse one entry for a table of `kind`.

  Returns None for an address of the other family: the compiler and
  `fd` refuse such a source, so it can only come from a `.pkt`, and
  every oracle ignores it identically. Raises EntryError for anything
  else the table cannot hold -- including a value on a set, a missing
  value on a value table, and identity 0 as a value, which would read
  exactly like a miss (ast.IDENT_MISS).
  """
  k, v = split(str(text))
  if valued:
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

def key_text(kind: str, key: Key) -> str:
  """The canonical spelling of a key, as `fd` prints it."""
  if kind in ("ident", "port"):
    return str(key)
  if kind in ("ipv4", "ipv6"):
    return str(key.network_address)
  return str(key)

def text(kind: str, entry: Entry) -> str:
  """The canonical spelling of an entry: `<key>` or `<key>=<value>`."""
  k = key_text(kind, entry.key)
  return k if entry.value is None else f"{k}={entry.value}"

def key_bytes(kind: str, key: Key) -> bytes:
  """The kernel key `fd` writes for `key` in a table of `kind`.

  Tries are `{__u32 prefixlen (host order); address (network order)}`;
  address hashes the bare address in network order; `ident` a host-
  order u32 and `port` a host-order u16 -- the emitter's layouts.
  """
  if kind == "ident":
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
  if kind in ("ident", "port"):
    for e in entries:
      if e.key == value:
        return e
    return None
  width = 32 if kind in ("cidr4", "ipv4") else 128
  best = None
  for e in entries:
    bits = e.key.prefixlen
    mask = ((1 << bits) - 1) << (width - bits) if bits else 0
    if (value & mask) == int(e.key.network_address):
      if best is None or bits > best.key.prefixlen:
        best = e
  return best
