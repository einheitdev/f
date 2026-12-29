"""The node's own TCP sockets a `.pkt` case seeds (`node_sockets:`).

A `snat_remote` zone (the uplink) asks the kernel, before it gives a
Service flow or a direct server return flow a backend at the node's own
address, whether a TCP socket of the node's already owns the 4-tuple the
flow would have there (`fwl_svc_sk_held`, `bpf_skc_lookup_tcp`): a
direct connection to the node, which it knows of without conntrack
(FWL_V04_SPEC.md § Services, "A 4-tuple two flows would share"). What
that lookup finds is the network namespace's, not a map's, so a case
says which sockets exist (docs/PKT_V02_SPEC.md § `node_sockets`):

  node_sockets:
    - {local: "172.18.0.3:29000", remote: "203.0.113.5:51000"}
    - {local: "[fc00::3]:29000", state: listen}

The interpreter reads the list (`held`). The BPF oracles make each
socket in the network namespace of their own that the test run is in
(`seed`): an established one in TCP repair mode, which puts a socket in
ESTABLISHED with the 4-tuple it is given and sends nothing, bound with
IP_TRANSPARENT to an address no interface has; a listener bound so. A
socket's `connect` needs a route to its remote, so a dummy device
carries one route per remote while the sockets are made, and is
deleted before the run: the namespace is then as it was, with the
sockets in it. Root (CAP_NET_ADMIN) is needed, as for every BPF oracle.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import socket
import subprocess
from typing import Any

# The states a case can seed. An established socket owns its 4-tuple; a
# listener owns none (the kernel's lookup finds it for any client).
STATES = ("established", "listen")

# <netinet/tcp.h>, <linux/in.h>, <linux/in6.h>: Python's socket module
# names none of them.
_TCP_REPAIR = 19
_IP_TRANSPARENT = 19
_IPV6_TRANSPARENT = 75

# The device the routes to the remotes are on while the sockets are
# made.
_DEVICE = "fwlsk0"


@dataclasses.dataclass(frozen=True)
class NodeSocket:
  """One TCP socket of the node's: its local address and port, and for
  an established one its remote's (None and 0 for a listener)."""
  local: Any
  local_port: int
  remote: Any = None
  remote_port: int = 0
  state: str = "established"

  @property
  def family(self) -> int:
    """socket.AF_INET or socket.AF_INET6."""
    return socket.AF_INET6 if self.local.version == 6 else socket.AF_INET


def _endpoint(text: Any, what: str) -> tuple[Any, int]:
  """`"a.b.c.d:port"` or `"[v6]:port"` as (ipaddress object, port)."""
  if not isinstance(text, str) or ":" not in text:
    raise ValueError(f"node_sockets: {what} {text!r} is not "
                     f"\"<address>:<port>\" (\"[<IPv6>]:<port>\")")
  host, _, port = text.rpartition(":")
  if host.startswith("[") and host.endswith("]"):
    host = host[1:-1]
    if ":" not in host:
      raise ValueError(f"node_sockets: {what} {text!r}: only an IPv6 "
                       f"address is bracketed")
  elif ":" in host:
    raise ValueError(f"node_sockets: {what} {text!r}: an IPv6 address "
                     f"is written in brackets, [<IPv6>]:<port>")
  try:
    addr = ipaddress.ip_address(host)
    num = int(port)
  except ValueError as exc:
    raise ValueError(f"node_sockets: {what} {text!r}: {exc}") from exc
  if not 0 < num <= 0xFFFF:
    raise ValueError(f"node_sockets: {what} {text!r}: the port is 1 to "
                     f"65535")
  return addr, num


def parse(raw: Any) -> tuple[NodeSocket, ...]:
  """A case's `node_sockets:` list, validated; () when absent."""
  if raw is None:
    return ()
  if not isinstance(raw, list):
    raise ValueError("node_sockets is a list of sockets, each "
                     "{local, remote, state}")
  out = []
  for item in raw:
    if not isinstance(item, dict):
      raise ValueError(f"node_sockets: {item!r} is not a mapping")
    unknown = set(item) - {"local", "remote", "state", "proto"}
    if unknown:
      raise ValueError(f"node_sockets: unknown key(s) {sorted(unknown)}")
    if item.get("proto", "tcp") != "tcp":
      raise ValueError("node_sockets: only TCP sockets are seeded "
                       "(proto: tcp)")
    state = item.get("state", "established")
    if state not in STATES:
      raise ValueError(f"node_sockets: state {state!r} is not one of "
                       f"{', '.join(STATES)}")
    local, lport = _endpoint(item.get("local"), "local")
    if state == "listen":
      if "remote" in item:
        raise ValueError("node_sockets: a listener has no remote")
      out.append(NodeSocket(local, lport, state=state))
      continue
    remote, rport = _endpoint(item.get("remote"), "remote")
    if remote.version != local.version:
      raise ValueError(f"node_sockets: {item['local']} and "
                       f"{item['remote']} are of two families")
    out.append(NodeSocket(local, lport, remote, rport, state))
  keys = [(s.local, s.local_port, s.remote, s.remote_port) for s in out]
  if len(set(keys)) != len(keys):
    raise ValueError("node_sockets: a socket appears twice")
  return tuple(out)


def held(sockets: tuple, client: Any, client_port: int, addr: Any,
         port: int) -> bool:
  """`fwl_svc_sk_held` over the seeded sockets: whether one owns the
  4-tuple client `client:client_port` to `addr:port`. Only an
  established socket does, for a backend just chosen and one kept alike
  (it is past its SYN); a listener never does. Addresses are ints for
  IPv4 (host order) or `ipaddress` objects."""
  def norm(a):
    return ipaddress.ip_address(a) if a is not None else None
  c, a = norm(client), norm(addr)
  return any(s.state == "established" and s.local == a
             and s.local_port == port and s.remote == c
             and s.remote_port == client_port for s in sockets)


def route_commands(sockets: tuple) -> list[list[str]]:
  """The `ip` commands that give each remote a route while the sockets
  are made (lo up as well: without an address, a socket's bound IPv4
  address is dropped at `connect`)."""
  cmds = [["ip", "link", "set", "lo", "up"],
          ["ip", "link", "add", _DEVICE, "type", "dummy"],
          ["ip", "link", "set", _DEVICE, "up"]]
  for r in sorted({s.remote for s in sockets if s.remote is not None},
                  key=lambda a: (a.version, str(a))):
    fam = "-6" if r.version == 6 else "-4"
    bits = 128 if r.version == 6 else 32
    cmds.append(["ip", fam, "route", "add", f"{r}/{bits}", "dev", _DEVICE])
  return cmds


def _make(s: NodeSocket) -> socket.socket:
  """One seeded socket, in the calling thread's network namespace."""
  sk = socket.socket(s.family, socket.SOCK_STREAM)
  try:
    if s.family == socket.AF_INET6:
      sk.setsockopt(socket.IPPROTO_IPV6, _IPV6_TRANSPARENT, 1)
    else:
      sk.setsockopt(socket.SOL_IP, _IP_TRANSPARENT, 1)
    # A listener and an established socket share a local port.
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    if s.state == "listen":
      sk.bind((str(s.local), s.local_port))
      sk.listen(4)
      return sk
    # Repair mode: `connect` sends no SYN and leaves the socket
    # ESTABLISHED; closed in it, the socket sends nothing either.
    sk.setsockopt(socket.SOL_TCP, _TCP_REPAIR, 1)
    sk.bind((str(s.local), s.local_port))
    sk.connect((str(s.remote), s.remote_port))
    return sk
  except OSError:
    sk.close()
    raise


def seed(sockets: tuple, run=subprocess.run) -> list[socket.socket]:
  """Make `sockets` in the calling process's network namespace, which
  must be one of the run's own: the sockets, which the caller keeps
  open for as long as they are to exist. `run` runs the `ip` commands
  (a seam for tests)."""
  if not sockets:
    return []
  for cmd in route_commands(sockets):
    run(cmd, check=True, capture_output=True)
  made = []
  try:
    for s in sockets:
      made.append(_make(s))
  except OSError as exc:
    for sk in made:
      sk.close()
    raise RuntimeError(f"node_sockets: could not make {s}: {exc}") from exc
  finally:
    run(["ip", "link", "del", _DEVICE], check=True, capture_output=True)
  return made
