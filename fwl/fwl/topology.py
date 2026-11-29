"""The network a `.pkt` case's redirect is forwarded through (v0.4 § 6.3).

A `redirect to <zone>` is an egress decision and a next-hop decision,
and both depend on things the policy does not contain: which of the
zone's interfaces exist on the box, what the routing table says, and
which neighbours are resolved. Without them a case can only assert
"XDP_REDIRECT, towards zone X" — which is exactly the blind spot that
let every redirect into a multi-interface zone leave through its first
interface. A `topology:` block supplies them:

    topology:
      ingress: wan0              # the interface the frame arrives on
      forwarding: true           # net.ipv4.ip_forward (default true)
      interfaces:
        wan0: {mac: "02:00:00:00:00:02", addr: "192.0.2.1/24"}
        lan0: {mac: "02:00:00:00:01:01", addr: "10.0.1.1/24"}
        lan1: {mac: "02:00:00:00:02:01", addr: "10.0.2.1/24"}
      routes:                    # beyond the connected ones
        - {dst: "198.51.100.0/24", via: "10.0.2.254"}
        - {dst: "203.0.113.0/24", type: blackhole}
      neighbours:
        - {iface: lan1, ip: "10.0.2.5", mac: "02:00:00:00:02:05"}

An interface a zone declares but the topology omits is one this host
does not have, which is how the daemon treats it too: it is left out of
the zone's devmap. The interpreter evaluates this description with its
own FIB model; the BPF oracle builds it, for real, in a network
namespace (`netns_oracle`). Neither shares code with the other beyond
this parse.
"""
from __future__ import annotations
import ipaddress
import re
from dataclasses import dataclass
from typing import Any


# Linux interface names are at most IFNAMSIZ - 1 = 15 bytes. The
# netns oracle creates the interfaces under these names, so a name the
# kernel would refuse is refused here, at load, with the case named.
_IFNAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,14}$")
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
ROUTE_KINDS = frozenset({"unicast", "blackhole", "unreachable", "prohibit"})

_TOPOLOGY_KEYS = frozenset({"ingress", "forwarding", "interfaces", "routes",
                            "neighbours"})
_IFACE_KEYS = frozenset({"mac", "addr"})
_ROUTE_KEYS = frozenset({"dst", "via", "type"})
_NEIGH_KEYS = frozenset({"iface", "ip", "mac"})


@dataclass(frozen=True)
class Interface:
  """One interface of the box: its MAC and its (optional) IPv4 address."""
  name: str
  mac: str
  addr: ipaddress.IPv4Interface | None


@dataclass(frozen=True)
class Route:
  """A route beyond the connected ones.

  `via` is the gateway of a unicast route; the other kinds have none.
  """
  dst: ipaddress.IPv4Network
  via: ipaddress.IPv4Address | None
  kind: str


@dataclass(frozen=True)
class Neighbour:
  """A resolved neighbour: `ip` answers on `iface` with `mac`."""
  iface: str
  ip: ipaddress.IPv4Address
  mac: str


@dataclass(frozen=True)
class Topology:
  """The box a redirect is forwarded through. See the module docstring."""
  ingress: str
  forwarding: bool
  interfaces: tuple[Interface, ...]
  routes: tuple[Route, ...]
  neighbours: tuple[Neighbour, ...]

  def interface(self, name: str) -> Interface | None:
    """The interface called `name`, or None when the box has none."""
    for i in self.interfaces:
      if i.name == name:
        return i
    return None


def _reject_unknown(block: Any, allowed: frozenset[str], where: str) -> None:
  """Refuse a non-mapping, or a key nothing reads (a typo is a no-op)."""
  if not isinstance(block, dict):
    raise ValueError(f"{where} must be a mapping")
  for key in block:
    if key not in allowed:
      raise ValueError(f"unknown field {key!r} at {where}")


def _mac(raw: Any, where: str) -> str:
  """Validate and lower-case a colon-separated MAC address."""
  text = str(raw).lower()
  if not _MAC_RE.match(text):
    raise ValueError(f"{where}: {raw!r} is not a MAC address")
  return text


def parse(raw: Any) -> Topology:
  """Parse and validate a `.pkt` `topology:` block.

  Raises ValueError naming the offending field. The checks are the
  ones that would otherwise make the two oracles disagree for a reason
  that is not the program: an interface name the kernel refuses, a
  duplicate MAC (the capture could not tell two egresses apart), a
  gateway no connected route reaches (the kernel refuses the route), or
  a route that shadows a connected prefix (which of two equal prefixes
  wins is kernel policy, not something the model should guess).
  """
  _reject_unknown(raw, _TOPOLOGY_KEYS, "topology")
  ifaces_raw = raw.get("interfaces")
  if not isinstance(ifaces_raw, dict) or not ifaces_raw:
    raise ValueError("topology.interfaces must name at least one interface")
  interfaces: list[Interface] = []
  macs: set[str] = set()
  for name, spec in ifaces_raw.items():
    where = f"topology.interfaces.{name}"
    if not _IFNAME_RE.match(str(name)):
      raise ValueError(f"{where}: not a usable interface name")
    _reject_unknown(spec, _IFACE_KEYS, where)
    mac = _mac(spec.get("mac"), f"{where}.mac")
    if mac in macs:
      raise ValueError(f"{where}.mac: {mac} is used twice")
    macs.add(mac)
    addr = spec.get("addr")
    interfaces.append(Interface(
      name=str(name), mac=mac,
      addr=(ipaddress.IPv4Interface(addr) if addr is not None else None),
    ))
  names = {i.name for i in interfaces}
  ingress = raw.get("ingress")
  if ingress not in names:
    raise ValueError(f"topology.ingress {ingress!r} is not an interface")
  connected = [i.addr.network for i in interfaces if i.addr is not None]

  routes: list[Route] = []
  for n, r in enumerate(raw.get("routes") or []):
    where = f"topology.routes[{n}]"
    _reject_unknown(r, _ROUTE_KEYS, where)
    kind = r.get("type", "unicast")
    if kind not in ROUTE_KINDS:
      raise ValueError(f"{where}.type: {kind!r} is not one of "
                       f"{sorted(ROUTE_KINDS)}")
    dst = ipaddress.IPv4Network(r["dst"])
    if dst in connected or any(dst == x.dst for x in routes):
      raise ValueError(f"{where}: {dst} is already routed")
    via = None
    if kind == "unicast":
      if r.get("via") is None:
        raise ValueError(f"{where}: a unicast route needs `via`")
      via = ipaddress.IPv4Address(r["via"])
      if not any(via in net for net in connected):
        raise ValueError(f"{where}.via: {via} is on no connected network")
    elif r.get("via") is not None:
      raise ValueError(f"{where}: a {kind} route has no gateway")
    routes.append(Route(dst=dst, via=via, kind=kind))

  neighbours: list[Neighbour] = []
  for n, nb in enumerate(raw.get("neighbours") or []):
    where = f"topology.neighbours[{n}]"
    _reject_unknown(nb, _NEIGH_KEYS, where)
    if nb.get("iface") not in names:
      raise ValueError(f"{where}.iface: {nb.get('iface')!r} is not an "
                       f"interface")
    mac = _mac(nb.get("mac"), f"{where}.mac")
    if mac in macs:
      raise ValueError(f"{where}.mac: {mac} is used twice")
    macs.add(mac)
    neighbours.append(Neighbour(
      iface=nb["iface"], ip=ipaddress.IPv4Address(nb["ip"]), mac=mac,
    ))

  forwarding = raw.get("forwarding", True)
  if not isinstance(forwarding, bool):
    raise ValueError("topology.forwarding must be true or false")
  return Topology(
    ingress=ingress, forwarding=forwarding, interfaces=tuple(interfaces),
    routes=tuple(routes), neighbours=tuple(neighbours),
  )


def zone_members(topology: Topology, declared: tuple[str, ...]) -> list[str]:
  """The interfaces of a zone this box has, in declared order.

  This is the daemon's devmap for the zone: `fd` resolves each declared
  interface and writes the ones it finds to slots 0..n-1, skipping any
  that are missing (`src/bpf_loader.cc`, the per-zone load loop).
  """
  return [name for name in declared if topology.interface(name) is not None]
