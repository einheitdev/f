"""Layer-2 announcement: answering ARP and neighbour solicitations.

The node that announces a LoadBalancer address (lb.py chooses it) makes
the segment send that address's frames to its uplink: it answers ARP
requests (IPv4) and neighbour solicitations (IPv6) for the address with
the uplink's MAC, and says so unasked when it takes the address over
(gratuitous ARP, an unsolicited neighbour advertisement), so the
neighbours that had the previous node's MAC change it at once. The
packets then arrive addressed to the LoadBalancer address, and fd's
uplink programs translate them like any other (docs/loadbalancer.md).

**Why here and not in the datapath** (docs/design/lb-pools.md). FWL
has no way to make a packet: an answer would need an action that
rewrites the request into its reply and sends it back out of the
interface it came in on, and the takeover announcement has no request
at all, so something outside the datapath would send frames anyway.
And an answer must stop when the agent that was chosen stops: a table
read by the uplink program would go on answering for a dead agent, and
two nodes would claim one address. A socket closes with its process.

**The kernel does not answer too.** The address is on no interface of
the node, so the kernel's own ARP and neighbour discovery know nothing
of it; only this responder speaks for it.

The frames are built and read here by hand (the agent uses the standard
library only); the functions are pure and tested as such, and
`Responder` is the sockets around them.
"""

import ctypes
import ipaddress
import logging
import os
import selectors
import socket
import struct
import threading

LOG = logging.getLogger("f-agent.l2")

ETH_P_ARP = 0x0806
ETH_P_IPV6 = 0x86DD
BROADCAST = b"\xff" * 6
ALL_NODES = ipaddress.IPv6Address("ff02::1")
ALL_NODES_MAC = bytes.fromhex("333300000001")
ICMPV6 = 58
NS, NA = 135, 136
# Neighbour advertisement flags: solicited, override.
NA_SOLICITED, NA_OVERRIDE = 0x40000000, 0x20000000
# linux/if_packet.h
SOL_PACKET = 263
PACKET_QDISC_BYPASS = 20
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26

def mac_bytes(text):
  """`aa:bb:cc:dd:ee:ff` as six bytes."""
  raw = bytes.fromhex(text.replace(":", "").replace("-", ""))
  if len(raw) != 6:
    raise ValueError(f"{text!r} is not a MAC address")
  return raw

def arp_request(frame):
  """(sender MAC, sender IPv4 as bytes, target address as text) of an
  Ethernet ARP request for an IPv4 address; None for anything else."""
  if len(frame) < 42 or frame[12:14] != b"\x08\x06":
    return None
  htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", frame[14:22])
  if (htype, ptype, hlen, plen, op) != (1, 0x0800, 6, 4, 1):
    return None
  return (frame[22:28], frame[28:32],
          str(ipaddress.IPv4Address(frame[38:42])))

def _arp(op, eth_dst, mac, spa, tha, tpa):
  return (eth_dst + mac + b"\x08\x06"
          + struct.pack("!HHBBH", 1, 0x0800, 6, 4, op)
          + mac + spa + tha + tpa)

def arp_reply(mac, address, to_mac, to_ip):
  """The answer to a request from `to_mac` / `to_ip` (bytes): `address`
  is at `mac`."""
  return _arp(2, to_mac, mac, ipaddress.IPv4Address(address).packed,
              to_mac, to_ip)

def arp_gratuitous(mac, address):
  """The frames that tell the segment `address` is at `mac` now: a
  gratuitous request and a gratuitous reply, both broadcast (some
  stacks act on one, some on the other)."""
  ip = ipaddress.IPv4Address(address).packed
  return [_arp(1, BROADCAST, mac, ip, b"\x00" * 6, ip),
          _arp(2, BROADCAST, mac, ip, BROADCAST, ip)]

def checksum(data):
  """The Internet checksum of `data`."""
  if len(data) % 2:
    data += b"\x00"
  total = sum(struct.unpack(f"!{len(data) // 2}H", data))
  while total >> 16:
    total = (total & 0xffff) + (total >> 16)
  return ~total & 0xffff

def _icmp6_checksum(src, dst, payload):
  pseudo = src + dst + struct.pack("!I3xB", len(payload), ICMPV6)
  return checksum(pseudo + payload)

def solicitation(frame):
  """(sender MAC, source address as bytes, target as text) of a valid
  neighbour solicitation; None for anything else. Valid as RFC 4861
  7.1.1 has it: hop limit 255, code 0, a checksum that holds, a target
  that is not multicast."""
  if len(frame) < 78 or frame[12:14] != b"\x86\xdd":
    return None
  if frame[14] >> 4 != 6 or frame[20] != ICMPV6 or frame[21] != 255:
    return None
  length = struct.unpack("!H", frame[18:20])[0]
  src, dst = frame[22:38], frame[38:54]
  body = frame[54:54 + length]
  if len(body) < 24 or body[0] != NS or body[1] != 0:
    return None
  if _icmp6_checksum(src, dst, body) != 0:
    return None
  target = ipaddress.IPv6Address(body[8:24])
  if target.is_multicast:
    return None
  return frame[6:12], src, str(target)

def advertisement(mac, address, source=None, to_mac=None, to_ip=None):
  """A neighbour advertisement: `address` is at `mac`.

  With `to_mac` and `to_ip` (bytes; a solicitation's sender) it is the
  solicited answer; a solicitation from the unspecified address
  (duplicate address detection) and no solicitation at all are
  answered to all nodes, unsolicited. Override is always set: the
  receiver replaces what it had. `source` is the IPv6 source, the
  interface's link-local address; without one, the address itself.
  """
  target = ipaddress.IPv6Address(address).packed
  src = ipaddress.IPv6Address(source or address).packed
  flags = NA_OVERRIDE
  if to_ip is None or to_ip == b"\x00" * 16:
    dst, eth_dst = ALL_NODES.packed, ALL_NODES_MAC
  else:
    dst, eth_dst = to_ip, to_mac
    flags |= NA_SOLICITED
  # Option 2: the target's link-layer address.
  body = struct.pack("!BBHI", NA, 0, 0, flags) + target + b"\x02\x01" + mac
  body = body[:2] + struct.pack(
    "!H", _icmp6_checksum(src, dst, body)) + body[4:]
  header = struct.pack("!IHBB", 6 << 28, len(body), ICMPV6, 255) + src + dst
  return eth_dst + mac + b"\x86\xdd" + header + body

def solicited_node(address):
  """The solicited-node multicast group of an IPv6 address."""
  low = ipaddress.IPv6Address(address).packed[13:]
  return ipaddress.IPv6Address(
    bytes.fromhex("ff0200000000000000000001ff") + low)

def link_local(ifname, path="/proc/net/if_inet6"):
  """The interface's link-local address, or None."""
  try:
    with open(path, encoding="utf-8") as fh:
      for line in fh:
        parts = line.split()
        if len(parts) == 6 and parts[5] == ifname and parts[3] == "20":
          return str(ipaddress.IPv6Address(bytes.fromhex(parts[0])))
  except (OSError, ValueError):
    pass
  return None

def interfaces(sys_net="/sys/class/net"):
  """The names of the node's interfaces, sorted."""
  try:
    return tuple(sorted(os.listdir(sys_net)))
  except OSError:
    return ()

# A classic BPF program for the IPv6 socket: neighbour solicitations
# only (next header ICMPv6 at 20, type 135 at 54), so the agent is not
# woken for every IPv6 packet the uplink receives.
_NS_FILTER = ((0x30, 0, 0, 20), (0x15, 0, 3, ICMPV6), (0x30, 0, 0, 54),
              (0x15, 0, 1, NS), (0x06, 0, 0, 0x40000), (0x06, 0, 0, 0))

def _attach_filter(sock, program):
  raw = b"".join(struct.pack("HBBI", *ins) for ins in program)
  buf = ctypes.create_string_buffer(raw)
  sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER,
                  struct.pack("HL", len(program), ctypes.addressof(buf)))

def open_packet(ifname, proto):
  """A raw packet socket on `ifname` for EtherType `proto`. What it
  sends skips the interface's tc programs: an announcement is not a
  pod's or the node's traffic, and fd's egress program has no say over
  it."""
  # Protocol 0 until it is bound: nothing is queued from the node's
  # other interfaces in between.
  sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
  try:
    if proto == ETH_P_IPV6:
      _attach_filter(sock, _NS_FILTER)
    sock.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
    sock.bind((ifname, proto))
    sock.setblocking(False)
  except OSError:
    sock.close()
    raise
  return sock

def join_group(ifname, address):
  """A socket that holds the interface's membership of `address`'s
  solicited-node group while it is open: the kernel then takes the
  group's frames from the wire (and reports the membership, for
  switches that snoop MLD)."""
  sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
  try:
    sock.setsockopt(
      socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
      solicited_node(address).packed
      + struct.pack("@I", socket.if_nametoindex(ifname)))
  except OSError:
    sock.close()
    raise
  return sock

def _mac_of(ifname, sys_net="/sys/class/net"):
  with open(os.path.join(sys_net, ifname, "address"),
            encoding="utf-8") as fh:
    return mac_bytes(fh.read().strip())

class Responder:
  """Answers for the addresses it was last given, per interface.

  `set({interface: addresses})` replaces what it answers for and
  returns what is new; `announce(interface, address)` sends the
  takeover frames. A thread reads the sockets. Closing it (or the
  process ending) ends every answer.
  """

  def __init__(self, open_packet=open_packet, join_group=join_group,
               mac_of=_mac_of, link_local=link_local):
    self._open = open_packet
    self._join = join_group
    self._mac_of = mac_of
    self._link_local = link_local
    self._lock = threading.Lock()
    # interface: {"arp", "nd" (sockets), "mac", "addresses" (frozenset)}
    self._ifs = {}
    # (interface, address): the socket holding its group.
    self._groups = {}
    self._selector = selectors.DefaultSelector()
    self._stop = threading.Event()
    self._thread = None
    # Counted for the metrics: answers and takeover frames sent.
    self.answered = 0
    self.errors = {}

  def start(self):
    """Start the reading thread."""
    self._thread = threading.Thread(target=self._run, name="l2-responder",
                                    daemon=True)
    self._thread.start()

  def _ensure(self, ifname):
    port = self._ifs.get(ifname)
    if port is not None:
      return port
    mac = self._mac_of(ifname)
    arp = self._open(ifname, ETH_P_ARP)
    try:
      nd = self._open(ifname, ETH_P_IPV6)
    except OSError:
      arp.close()
      raise
    port = {"arp": arp, "nd": nd, "mac": mac, "addresses": frozenset()}
    self._ifs[ifname] = port
    self._selector.register(arp, selectors.EVENT_READ, (ifname, "arp"))
    self._selector.register(nd, selectors.EVENT_READ, (ifname, "nd"))
    return port

  def _drop(self, ifname):
    port = self._ifs.pop(ifname)
    for kind in ("arp", "nd"):
      try:
        self._selector.unregister(port[kind])
      except (KeyError, ValueError):
        pass
      port[kind].close()

  def set(self, wanted):
    """Answer for exactly `wanted` ({interface: addresses as text});
    the (interface, address) pairs that are new, sorted. An interface
    that cannot be opened is in `errors` and answers nothing."""
    fresh = []
    with self._lock:
      self.errors = {}
      for ifname in [i for i in self._ifs if not wanted.get(i)]:
        self._drop(ifname)
      for ifname, addresses in sorted(wanted.items()):
        if not addresses:
          continue
        try:
          port = self._ensure(ifname)
        except (OSError, ValueError) as exc:
          self.errors[ifname] = str(exc)
          continue
        addresses = frozenset(addresses)
        fresh += [(ifname, a) for a in sorted(addresses - port["addresses"])]
        port["addresses"] = addresses
      live = {(i, a) for i, p in self._ifs.items() for a in p["addresses"]
              if ":" in a}
      for key in [k for k in self._groups if k not in live]:
        self._groups.pop(key).close()
      for key in sorted(live - set(self._groups)):
        try:
          self._groups[key] = self._join(*key)
        except OSError as exc:
          LOG.warning("l2: %s: cannot join %s's group: %s", key[0], key[1],
                      exc)
    return fresh

  def announced(self):
    """{interface: sorted addresses} answered for now."""
    with self._lock:
      return {i: sorted(p["addresses"]) for i, p in self._ifs.items()}

  def announce(self, ifname, address):
    """Tell the segment `address` is here now. False when it could not
    be sent."""
    with self._lock:
      port = self._ifs.get(ifname)
      if port is None or address not in port["addresses"]:
        return False
      try:
        if ":" in address:
          port["nd"].send(advertisement(
            port["mac"], address, source=self._link_local(ifname)))
        else:
          for frame in arp_gratuitous(port["mac"], address):
            port["arp"].send(frame)
      except OSError as exc:
        LOG.warning("l2: %s: announcing %s: %s", ifname, address, exc)
        return False
    return True

  def answer(self, ifname, kind, frame):
    """The reply to `frame`, read from `ifname`'s `kind` socket, or
    None when it asks for nothing this node announces."""
    with self._lock:
      port = self._ifs.get(ifname)
      if port is None:
        return None
      if kind == "arp":
        asked = arp_request(frame)
        if asked is None or asked[2] not in port["addresses"]:
          return None
        return arp_reply(port["mac"], asked[2], asked[0], asked[1])
      asked = solicitation(frame)
      if asked is None or asked[2] not in port["addresses"]:
        return None
      return advertisement(port["mac"], asked[2],
                           source=self._link_local(ifname),
                           to_mac=asked[0], to_ip=asked[1])

  def _run(self):
    while not self._stop.is_set():
      try:
        ready = self._selector.select(timeout=0.5)
      except (OSError, ValueError):
        # A socket closed under the select: the next round has the
        # new set.
        continue
      for key, _mask in ready:
        ifname, kind = key.data
        try:
          frame, addr = key.fileobj.recvfrom(2048)
        except OSError:
          continue
        if len(addr) > 2 and addr[2] == PACKET_OUTGOING:
          continue
        reply = self.answer(ifname, kind, frame)
        if reply is None:
          continue
        try:
          key.fileobj.send(reply)
          self.answered += 1
        except OSError as exc:
          LOG.warning("l2: %s: answering: %s", ifname, exc)

  def close(self):
    """Stop answering and close every socket."""
    self._stop.set()
    if self._thread is not None:
      self._thread.join(timeout=2)
    with self._lock:
      for ifname in list(self._ifs):
        self._drop(ifname)
      for sock in self._groups.values():
        sock.close()
      self._groups = {}
