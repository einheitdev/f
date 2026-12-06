"""l2.py: the frames that answer for a LoadBalancer address, and the
responder around them on sockets that record."""

import ipaddress
import struct

import pytest

from f_agent import l2

MAC = l2.mac_bytes("02:42:ac:12:00:03")
ASKER = l2.mac_bytes("02:42:ac:12:00:09")
VIP = "172.18.255.200"
VIP6 = "fc00:f853:ccd:e793::c8"

def arp_request(target, sender="172.18.0.9", mac=ASKER):
  return (l2.BROADCAST + mac + b"\x08\x06"
          + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac
          + ipaddress.IPv4Address(sender).packed + b"\x00" * 6
          + ipaddress.IPv4Address(target).packed)

def solicitation(target, source="fe80::9", mac=ASKER, hop=255, option=True):
  src = ipaddress.IPv6Address(source).packed
  dst = l2.solicited_node(target).packed
  body = struct.pack("!BBHI", l2.NS, 0, 0, 0) + ipaddress.IPv6Address(
    target).packed + (b"\x01\x01" + mac if option else b"")
  pseudo = src + dst + struct.pack("!I3xB", len(body), 58)
  body = body[:2] + struct.pack("!H", l2.checksum(pseudo + body)) + body[4:]
  header = struct.pack("!IHBB", 6 << 28, len(body), 58, hop) + src + dst
  return (bytes.fromhex("3333ff0000c8") + mac + b"\x86\xdd" + header
          + body)

# -- ARP ----------------------------------------------------------------------

def test_an_arp_request_is_read():
  assert l2.arp_request(arp_request(VIP)) == (
    ASKER, ipaddress.IPv4Address("172.18.0.9").packed, VIP)

@pytest.mark.parametrize("frame", [
  b"", arp_request(VIP)[:30],
  # A reply, not a request.
  arp_request(VIP)[:20] + b"\x00\x02" + arp_request(VIP)[22:],
  # Not ARP.
  arp_request(VIP)[:12] + b"\x08\x00" + arp_request(VIP)[14:],
])
def test_what_is_no_arp_request_is_ignored(frame):
  assert l2.arp_request(frame) is None

def test_the_arp_reply_says_the_address_is_at_this_mac_to_the_asker():
  sender_mac, sender_ip, target = l2.arp_request(arp_request(VIP))
  reply = l2.arp_reply(MAC, target, sender_mac, sender_ip)
  assert len(reply) == 42
  assert reply[:6] == ASKER and reply[6:12] == MAC
  assert reply[12:14] == b"\x08\x06"
  assert struct.unpack("!HHBBH", reply[14:22]) == (1, 0x0800, 6, 4, 2)
  assert reply[22:28] == MAC
  assert reply[28:32] == ipaddress.IPv4Address(VIP).packed
  assert reply[32:38] == ASKER
  assert reply[38:42] == ipaddress.IPv4Address("172.18.0.9").packed

def test_gratuitous_arp_is_a_broadcast_request_and_reply_for_itself():
  request, reply = l2.arp_gratuitous(MAC, VIP)
  ip = ipaddress.IPv4Address(VIP).packed
  for frame, op in ((request, 1), (reply, 2)):
    assert frame[:6] == l2.BROADCAST and frame[6:12] == MAC
    assert struct.unpack("!H", frame[20:22])[0] == op
    assert frame[22:28] == MAC
    assert frame[28:32] == ip and frame[38:42] == ip

# -- neighbour discovery ------------------------------------------------------

def test_the_checksum_is_the_internet_checksum():
  # RFC 1071's example.
  assert l2.checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220d
  assert l2.checksum(b"\x01") == 0xfeff

def test_the_solicited_node_group():
  assert str(l2.solicited_node(VIP6)) == "ff02::1:ff00:c8"

def test_a_solicitation_is_read():
  assert l2.solicitation(solicitation(VIP6)) == (
    ASKER, ipaddress.IPv6Address("fe80::9").packed, VIP6)
  # Without the source link-layer option, too.
  assert l2.solicitation(solicitation(VIP6, option=False))[2] == VIP6

def test_a_solicitation_that_is_not_valid_is_ignored():
  good = solicitation(VIP6)
  assert l2.solicitation(solicitation(VIP6, hop=64)) is None
  assert l2.solicitation(good[:-1] + bytes([good[-1] ^ 1])) is None
  assert l2.solicitation(good[:60]) is None
  # An advertisement is no solicitation.
  assert l2.solicitation(l2.advertisement(MAC, VIP6)) is None
  assert l2.solicitation(solicitation("ff02::1")) is None

def parse_na(frame):
  length = struct.unpack("!H", frame[18:20])[0]
  src, dst, body = frame[22:38], frame[38:54], frame[54:]
  assert len(body) == length == 32
  assert frame[20] == 58 and frame[21] == 255
  pseudo = src + dst + struct.pack("!I3xB", len(body), 58)
  assert l2.checksum(pseudo + body) == 0
  kind, code, _sum, flags = struct.unpack("!BBHI", body[:8])
  assert (kind, code) == (l2.NA, 0)
  assert body[24:26] == b"\x02\x01"
  return {"eth_dst": frame[:6], "eth_src": frame[6:12],
          "src": str(ipaddress.IPv6Address(src)),
          "dst": str(ipaddress.IPv6Address(dst)), "flags": flags,
          "target": str(ipaddress.IPv6Address(body[8:24])),
          "lladdr": body[26:32]}

def test_the_solicited_advertisement_goes_to_the_asker():
  mac, src, target = l2.solicitation(solicitation(VIP6))
  na = parse_na(l2.advertisement(MAC, target, source="fe80::3",
                                 to_mac=mac, to_ip=src))
  assert na == {"eth_dst": ASKER, "eth_src": MAC, "src": "fe80::3",
                "dst": "fe80::9", "target": VIP6, "lladdr": MAC,
                "flags": l2.NA_SOLICITED | l2.NA_OVERRIDE}

def test_the_unsolicited_advertisement_goes_to_all_nodes_with_override():
  na = parse_na(l2.advertisement(MAC, VIP6))
  assert na["dst"] == "ff02::1" and na["eth_dst"] == l2.ALL_NODES_MAC
  assert na["flags"] == l2.NA_OVERRIDE
  # No link-local address known: the address speaks for itself.
  assert na["src"] == VIP6

def test_duplicate_address_detection_is_answered_to_all_nodes():
  mac, src, target = l2.solicitation(solicitation(VIP6, source="::"))
  na = parse_na(l2.advertisement(MAC, target, to_mac=mac, to_ip=src))
  assert na["dst"] == "ff02::1" and na["flags"] == l2.NA_OVERRIDE

def test_the_link_local_address_is_read_from_proc(tmp_path):
  table = tmp_path / "if_inet6"
  table.write_text(
    "fc00f8530ccde7930000000000000003 0b 40 00 80     eth0\n"
    "fe800000000000000042acfffe120003 0b 40 20 80     eth0\n"
    "fe800000000000000000000000000001 01 80 20 80       lo\n")
  assert l2.link_local("eth0", str(table)) == "fe80::42:acff:fe12:3"
  assert l2.link_local("eth9", str(table)) is None
  assert l2.link_local("eth0", str(tmp_path / "none")) is None

def test_a_mac_is_six_bytes():
  with pytest.raises(ValueError):
    l2.mac_bytes("02:42:ac")

# -- the responder ------------------------------------------------------------

class Sock:
  def __init__(self, log, what):
    self.log, self.what, self.closed = log, what, False
    self.sent = []

  def send(self, frame):
    self.sent.append(frame)

  def close(self):
    self.closed = True
    self.log.append(("close",) + self.what)

  def fileno(self):
    raise ValueError("not a real socket")

class Selector:
  """Stands in for the selector: the fake sockets have no descriptor."""

  def __init__(self):
    self.keys = {}

  def register(self, sock, _events, data):
    self.keys[id(sock)] = data

  def unregister(self, sock):
    del self.keys[id(sock)]

def responder(missing=()):
  log, socks = [], {}

  def open_packet(ifname, proto):
    if ifname in missing:
      raise OSError(19, "No such device")
    socks[(ifname, proto)] = Sock(log, ("packet", ifname, proto))
    return socks[(ifname, proto)]

  def join(ifname, address):
    log.append(("join", ifname, address))
    return Sock(log, ("group", ifname, address))

  def mac_of(ifname):
    if ifname in missing:
      raise OSError(2, "No such file")
    return MAC
  r = l2.Responder(open_packet=open_packet, join_group=join,
                   mac_of=mac_of, link_local=lambda _i: "fe80::3")
  r._selector = Selector()
  return r, log, socks

def test_it_answers_only_for_what_it_was_given():
  r, _log, _socks = responder()
  assert r.set({"eth0": {VIP, VIP6}}) == [("eth0", VIP), ("eth0", VIP6)]
  reply = r.answer("eth0", "arp", arp_request(VIP))
  assert reply == l2.arp_reply(MAC, VIP, ASKER, ipaddress.IPv4Address(
    "172.18.0.9").packed)
  assert parse_na(r.answer("eth0", "nd", solicitation(VIP6)))[
    "src"] == "fe80::3"
  assert r.answer("eth0", "arp", arp_request("172.18.255.201")) is None
  assert r.answer("eth0", "nd", solicitation("fc00::1")) is None
  assert r.answer("eth1", "arp", arp_request(VIP)) is None

def test_an_address_taken_away_is_no_longer_answered_for():
  r, log, _socks = responder()
  r.set({"eth0": {VIP, VIP6}})
  assert r.set({"eth0": {VIP}}) == []
  assert r.answer("eth0", "nd", solicitation(VIP6)) is None
  assert ("close", "group", "eth0", VIP6) in log
  assert r.set({}) == []
  assert r.answer("eth0", "arp", arp_request(VIP)) is None
  assert r.announced() == {}
  assert ("close", "packet", "eth0", l2.ETH_P_ARP) in log
  assert ("close", "packet", "eth0", l2.ETH_P_IPV6) in log
  # And given back, it is new again.
  assert r.set({"eth0": {VIP}}) == [("eth0", VIP)]

def test_the_group_of_an_ipv6_address_is_joined_once():
  r, log, _socks = responder()
  r.set({"eth0": {VIP6}})
  r.set({"eth0": {VIP6, VIP}})
  assert [e for e in log if e[0] == "join"] == [("join", "eth0", VIP6)]

def test_the_takeover_frames_are_sent_on_the_address_s_interface():
  r, _log, socks = responder()
  r.set({"eth0": {VIP, VIP6}})
  assert r.announce("eth0", VIP) and r.announce("eth0", VIP6)
  assert socks[("eth0", l2.ETH_P_ARP)].sent == l2.arp_gratuitous(MAC, VIP)
  (na,) = socks[("eth0", l2.ETH_P_IPV6)].sent
  assert parse_na(na)["dst"] == "ff02::1"
  # Not for an address it does not hold.
  assert r.announce("eth0", "172.18.255.201") is False
  assert r.announce("eth7", VIP) is False

def test_an_interface_that_cannot_be_opened_is_an_error_not_a_crash():
  r, _log, _socks = responder(missing={"bond0"})
  assert r.set({"bond0": {VIP}, "eth0": {VIP6}}) == [("eth0", VIP6)]
  assert list(r.errors) == ["bond0"]
  assert r.announced() == {"eth0": [VIP6]}
  # Said again while it lasts, gone when it is.
  r.set({"eth0": {VIP6}})
  assert r.errors == {}

def test_closing_ends_every_answer():
  r, log, _socks = responder()
  r.set({"eth0": {VIP, VIP6}})
  r.close()
  assert r.answer("eth0", "arp", arp_request(VIP)) is None
  assert len([e for e in log if e[0] == "close"]) == 3
