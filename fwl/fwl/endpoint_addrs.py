"""The local endpoints a `.pkt` case's delivery is looked up in (IV-A3).

`redirect to <endpoints zone>` in a `@tc_ingress` block delivers an
admitted packet to the local endpoint that owns its destination address,
or hands it to the stack. Which endpoints exist is not in the policy:
`fd` writes them at runtime (`attach endpoint ... ip <addr> mac <mac>`).
A case supplies them the same way a `topology:` supplies a box's routes:

    endpoints:
      - ifname: vapi              # the node's side of the pod's veth
        addr: "10.244.0.20"       # or `addrs: [...]`, one per family
        mac: "02:00:00:00:02:02"  # the pod's own MAC
        host_mac: "02:00:00:00:02:01"
        ident: 2000
        zone: pods                # default: the case's endpoints zone

The interpreter evaluates delivery over this description with its own
model; the BPF oracles encode it into the address maps the program reads
(`map_entries`) and, as root, build it for real in network namespaces
(`endpoint_oracle`). Nothing else is shared between them.
"""
from __future__ import annotations
import ipaddress
import re
import struct
from dataclasses import dataclass
from typing import Any, Callable

from . import log_abi


# The netns oracle creates the host side of each veth under this name,
# so a name the kernel would refuse is refused at load.
_IFNAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,14}$")
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_KEYS = frozenset({"ifname", "addr", "addrs", "mac", "host_mac", "ident",
                   "zone"})

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class Endpoint:
  """One local endpoint as `fd` records it: where, who, and its addresses."""
  ifname: str
  addrs: tuple[IpAddress, ...]
  mac: str
  host_mac: str
  ident: int
  # None: the case's own endpoints zone, resolved by the runner.
  zone: str | None = None


def _mac(raw: Any, where: str) -> str:
  """Validate and lower-case a colon-separated MAC address."""
  text = str(raw).lower()
  if not _MAC_RE.match(text):
    raise ValueError(f"{where}: {raw!r} is not a MAC address")
  return text


def parse(raw: Any) -> tuple[Endpoint, ...]:
  """Parse and validate an `endpoints:` block.

  Raises ValueError naming the offending entry. The checks are the ones
  `fd` makes on attach, plus the ones that would make the oracles
  disagree for a reason that is not the program: two endpoints owning
  one address, two sharing a MAC (a capture could not tell them apart),
  an address of each family more than once per endpoint.
  """
  if not isinstance(raw, list) or not raw:
    raise ValueError("endpoints must be a non-empty list")
  out: list[Endpoint] = []
  owners: dict[IpAddress, str] = {}
  macs: set[str] = set()
  for i, entry in enumerate(raw):
    where = f"endpoints[{i}]"
    if not isinstance(entry, dict):
      raise ValueError(f"{where} must be a mapping")
    for key in entry:
      if key not in _KEYS:
        raise ValueError(f"unknown field {key!r} at {where}")
    name = str(entry.get("ifname", ""))
    if not _IFNAME_RE.match(name):
      raise ValueError(f"{where}.ifname: {name!r} is not an interface name")
    if any(e.ifname == name for e in out):
      raise ValueError(f"{where}.ifname: {name} appears twice")
    if ("addr" in entry) == ("addrs" in entry):
      raise ValueError(f"{where}: exactly one of addr / addrs")
    texts = entry["addrs"] if "addrs" in entry else [entry["addr"]]
    if not isinstance(texts, list) or not texts:
      raise ValueError(f"{where}.addrs must be a non-empty list")
    addrs: list[IpAddress] = []
    for text in texts:
      try:
        addr = ipaddress.ip_address(str(text))
      except ValueError as exc:
        raise ValueError(f"{where}: {text!r} is not an address") from exc
      if any(a.version == addr.version for a in addrs):
        raise ValueError(
          f"{where}: one address per family, as fd records them")
      if addr in owners:
        raise ValueError(
          f"{where}: {addr} is already {owners[addr]}'s")
      owners[addr] = name
      addrs.append(addr)
    mac = _mac(entry.get("mac"), f"{where}.mac")
    host_mac = _mac(entry.get("host_mac"), f"{where}.host_mac")
    for m in (mac, host_mac):
      if m in macs:
        raise ValueError(f"{where}: MAC {m} appears twice")
      macs.add(m)
    ident = entry.get("ident")
    if isinstance(ident, bool) or not isinstance(ident, int) or not (
        0 < ident <= 0xFFFFFFFF):
      raise ValueError(f"{where}.ident must be 1..4294967295")
    zone = entry.get("zone")
    out.append(Endpoint(
      ifname=name, addrs=tuple(addrs), mac=mac, host_mac=host_mac,
      ident=ident, zone=str(zone) if zone is not None else None))
  return tuple(out)


def resolve_zones(endpoints: tuple[Endpoint, ...],
                  default_zone: str) -> tuple[Endpoint, ...]:
  """Fill in the zone of every entry that names none."""
  return tuple(
    e if e.zone is not None else Endpoint(
      e.ifname, e.addrs, e.mac, e.host_mac, e.ident, default_zone)
    for e in endpoints
  )


def _mac_bytes(text: str) -> bytes:
  return bytes(int(x, 16) for x in text.split(":"))


def encode_value(ifindex: int, ep: Endpoint) -> bytes:
  """One `struct fwl_ep_addr`, as the emitter declares it: 24 bytes.

  ifindex, ident and zone as host-order u32, then the two MACs.
  """
  return (struct.pack("<III", ifindex, ep.ident,
                      log_abi.zone_id(ep.zone or ""))
          + _mac_bytes(ep.mac) + _mac_bytes(ep.host_mac))


def map_entries(
  endpoints: tuple[Endpoint, ...], ifindex_of: Callable[[str], int],
  v4_map: str, v6_map: str,
) -> dict[str, dict[bytes, bytes]]:
  """The address maps' contents for `endpoints`, keyed as `fd` keys them.

  An IPv4 key is the address in network order (`__be32`), an IPv6 key
  its 16 bytes. `ifindex_of` is the interface's ifindex: a real one in
  a namespace, a stand-in under BPF_PROG_TEST_RUN.
  """
  out: dict[str, dict[bytes, bytes]] = {v4_map: {}, v6_map: {}}
  for ep in endpoints:
    value = encode_value(ifindex_of(ep.ifname), ep)
    for addr in ep.addrs:
      out[v4_map if addr.version == 4 else v6_map][addr.packed] = value
  return {name: entries for name, entries in out.items() if entries}
