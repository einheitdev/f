"""What `observe dns_responses` learns from a frame: the reference model.

FWL_V04_SPEC.md § DNS-observed tables. The interpreter's half of the
construct, written from the spec and not from the emitted C: it reads
the frame the BPF program reads, byte by byte, and says which name was
asked for and which answers a program would learn, in order. The C in
`emitter.py` (`_DNS_OBSERVE_TEMPLATE`) is the other half; the corpus
holds the two to each other.

The parse is bounded the same way in both, and stops the same way: a
read past the end of the frame ends it, keeping what was learned
before, and so does anything the spec does not learn from.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import struct

from . import ast

_ETH_P_IP = 0x0800
_ETH_P_IPV6 = 0x86DD
_IPPROTO_UDP = 17
_TYPE_A = 1
_TYPE_AAAA = 28
_CLASS_IN = 1


@dataclasses.dataclass(frozen=True)
class Answer:
  """One answer the program learns: its family, address and own TTL."""
  family: int
  addr: int
  ttl: int


@dataclasses.dataclass(frozen=True)
class Response:
  """The name a response answers (lowercase, dotted) and its answers."""
  name: str
  answers: tuple[Answer, ...]


class _End(Exception):
  """A read past the frame, or something the spec does not learn from."""


def _take(frame: bytes, off: int, n: int) -> bytes:
  if off < 0 or off + n > len(frame):
    raise _End()
  return frame[off:off + n]


def frame_family(frame: bytes) -> int:
  """4 or 6 by the frame's EtherType (0 for neither): the family of the
  client an @xdp block's observe learns for."""
  try:
    ethertype = struct.unpack(">H", _take(frame, 12, 2))[0]
  except _End:
    return 0
  return {_ETH_P_IP: 4, _ETH_P_IPV6: 6}.get(ethertype, 0)


def _udp_payload_offset(frame: bytes,
                        src_port: int | None = None) -> int | None:
  """Where the DNS message starts, or None when the frame is not an
  untagged, unfragmented UDP datagram from port 53.

  `src_port`, when given, is the datagram's source port as the program
  reads it: an @xdp block parses the frame after the NAT's reverse
  translation, which may have rewritten it."""
  try:
    ethertype = struct.unpack(">H", _take(frame, 12, 2))[0]
    if ethertype == _ETH_P_IP:
      ip = _take(frame, 14, 10)
      if ip[0] >> 4 != 4:
        return None
      ihl = (ip[0] & 0x0F) * 4
      if ihl < 20:
        return None
      # More fragments, or an offset: not a whole datagram.
      if (ip[6] & 0x3F) or ip[7]:
        return None
      if ip[9] != _IPPROTO_UDP:
        return None
      l4 = 14 + ihl
    elif ethertype == _ETH_P_IPV6:
      if _take(frame, 14 + 6, 1)[0] != _IPPROTO_UDP:
        return None
      l4 = 14 + 40
    else:
      return None
    udp = _take(frame, l4, 8)
  except _End:
    return None
  if src_port is None:
    src_port = struct.unpack(">H", udp[:2])[0]
  if int(src_port) != ast.DNS_PORT:
    return None
  return l4 + 8


def _question_name(frame: bytes, qoff: int) -> tuple[str, int] | None:
  """(the dotted, lowercased name, its length on the wire) or None.

  Labels of 1..63 bytes, uncompressed, ending in the root within
  DNS_NAME_WIRE_MAX bytes; a label holding a dot or a NUL is not a name
  this learns, nor is the root itself.
  """
  avail = len(frame) - qoff
  if avail < 1:
    return None
  raw = frame[qoff:qoff + min(avail, ast.DNS_NAME_WIRE_MAX)]
  labels = []
  i = 0
  while True:
    if i >= len(raw):
      return None
    n = raw[i]
    if n == 0:
      break
    if n > 63:
      return None
    label = raw[i + 1:i + 1 + n]
    if len(label) < n:
      return None
    if b"." in label or b"\x00" in label:
      return None
    # ASCII A-Z only, as the program folds case.
    labels.append(label.lower())
    i += 1 + n
  if not labels:
    return None
  return b".".join(labels).decode("latin-1"), i + 1


def parse(frame: bytes, src_port: int | None = None) -> Response | None:
  """What a program learns from `frame`, before any name is classed.

  None when nothing is: not a UDP datagram from port 53, not a
  response, not a standard query, not NOERROR, not exactly one
  question, no answer, or a question name this does not learn.
  Otherwise the name and every A / AAAA answer of class IN among the
  first DNS_ANSWERS_MAX records, in order, up to the first that cannot
  be read whole. `src_port` is `_udp_payload_offset`'s.
  """
  dns = _udp_payload_offset(frame, src_port)
  if dns is None:
    return None
  try:
    hdr = _take(frame, dns, 12)
  except _End:
    return None
  # QR set, opcode QUERY; RCODE NOERROR; one question; some answer.
  if hdr[2] & 0xF8 != 0x80 or hdr[3] & 0x0F:
    return None
  qdcount, ancount = struct.unpack(">HH", hdr[4:8])
  if qdcount != 1 or ancount == 0:
    return None
  q = _question_name(frame, dns + 12)
  if q is None:
    return None
  name, wire = q
  # The question's type and class are skipped, not read.
  off = dns + 12 + wire + 4
  answers = []
  try:
    for _ in range(min(ancount, ast.DNS_ANSWERS_MAX)):
      off = _skip_owner(frame, off)
      rtype, rclass, ttl, rdlen = struct.unpack(">HHIH",
                                                _take(frame, off, 10))
      off += 10
      if rclass == _CLASS_IN and rtype == _TYPE_A and rdlen == 4:
        addr = int.from_bytes(_take(frame, off, 4), "big")
        answers.append(Answer(4, addr, ttl))
      elif rclass == _CLASS_IN and rtype == _TYPE_AAAA and rdlen == 16:
        addr = int.from_bytes(_take(frame, off, 16), "big")
        answers.append(Answer(6, addr, ttl))
      off += rdlen
  except _End:
    pass
  return Response(name, tuple(answers))


def _skip_owner(frame: bytes, off: int) -> int:
  """The offset after an answer's owner name: labels ending in the root
  or a compression pointer, at most DNS_OWNER_LABELS_MAX of them."""
  for _ in range(ast.DNS_OWNER_LABELS_MAX):
    b = _take(frame, off, 1)[0]
    if b == 0:
      return off + 1
    if b >= 0xC0:
      return off + 2
    if b > 63:
      raise _End()
    off += 1 + b
  raise _End()


def clamp_ttl(ttl: int, ttl_min: int, ttl_max: int) -> int:
  """An answer's TTL held between a table's `ttl_min` and `ttl`."""
  return min(max(ttl, ttl_min), ttl_max)


def address_text(answer: Answer) -> str:
  """An answer's address, as a table entry spells one."""
  if answer.family == 4:
    return str(ipaddress.IPv4Address(answer.addr))
  return str(ipaddress.IPv6Address(answer.addr))
