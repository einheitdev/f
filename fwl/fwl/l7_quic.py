"""QUIC client Initials, read and built: the oracles' own, in Python.

`f.planning/LAYER7_REDESIGN.md` § 4. f-l7 reads a QUIC flow's client
Initial packets (`src/l7/quic.cc`): it derives the Initial keys from
the Destination Connection ID of the first Initial and the version's
published salt (RFC 9001 § 5.2, RFC 9369 § 3.3), removes header
protection, opens the payload with AES-128-GCM, places the CRYPTO
frames by offset, and parses the ClientHello the stream carries as a
bare handshake message. This module does the same, independently, for
the interpreter's stand-in for f-l7 (`l7_standin.py`) and for the
differential test against f-l7's reader; and it builds Initials, for
the `.pkt` builder `quic(...)` and for f-l7's tests.

The cryptography is written out here (AES-128, GCM, HKDF over the
standard library's HMAC-SHA256): fwl depends on nothing that has AES,
and the oracles' sizes are small. Not constant time, and never used to
protect anything: every key it handles is public by design.

`DatagramKind` and `HelloStatus` are `quic.h`'s, word for word.
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
from collections.abc import Iterable, Sequence

from fwl import l7_parse

VERSION_1 = 0x00000001
VERSION_2 = 0x6B3343CF
CID_MAX = 20
INITIALS_MAX = 4
CRYPTO_MAX = 16384
# A client's Initial datagrams are at least this long (RFC 9000 § 14.1).
MIN_INITIAL_DATAGRAM = 1200

_SALTS = {
  VERSION_1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
  VERSION_2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}
_LABELS = {
  VERSION_1: ("quic key", "quic iv", "quic hp"),
  VERSION_2: ("quicv2 key", "quicv2 iv", "quicv2 hp"),
}
# A long header's type bits by meaning, per version (RFC 9369 § 3.2).
INITIAL = "initial"
ZERO_RTT = "0rtt"
HANDSHAKE = "handshake"
RETRY = "retry"
SHORT = "short"
OTHER_VERSION = "other_version"
_TYPES = {
  VERSION_1: (INITIAL, ZERO_RTT, HANDSHAKE, RETRY),
  VERSION_2: (RETRY, INITIAL, ZERO_RTT, HANDSHAKE),
}

# quic.h's DatagramKind.
KIND_INITIAL = "initial"
KIND_OTHER = "other"
KIND_FOREIGN = "foreign"
KIND_CONFLICT = "conflict"
KIND_MALFORMED = "malformed"
# quic.h's HelloStatus.
NEED_MORE = "need-more"
HELLO = "hello"
NOT_QUIC = "not-quic"
MALFORMED = "malformed"

class QuicError(Exception):
  """A packet that does not read; `reason` is quic.h's error name."""

  def __init__(self, reason: str) -> None:
    super().__init__(reason)
    self.reason = reason

# AES-128 (FIPS 197), encryption only: GCM and the header protection
# mask need no decryption.

def _sbox() -> bytes:
  box = bytearray(256)
  p = q = 1
  while True:
    p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
    q ^= q << 1
    q ^= q << 2
    q ^= q << 4
    q &= 0xFF
    if q & 0x80:
      q ^= 0x09
    x = q ^ ((q << 1 | q >> 7) & 0xFF) ^ ((q << 2 | q >> 6) & 0xFF)
    x ^= ((q << 3 | q >> 5) & 0xFF) ^ ((q << 4 | q >> 4) & 0xFF)
    box[p] = x ^ 0x63
    if p == 1:
      break
  box[0] = 0x63
  return bytes(box)

_SBOX = _sbox()

def _xtime(a: int) -> int:
  return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

def _expand(key: bytes) -> list[list[int]]:
  """The eleven round keys of AES-128, as 16-byte lists."""
  w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
  rcon = 1
  for i in range(4, 44):
    t = list(w[i - 1])
    if i % 4 == 0:
      t = [_SBOX[b] for b in t[1:] + t[:1]]
      t[0] ^= rcon
      rcon = _xtime(rcon)
    w.append([a ^ b for a, b in zip(w[i - 4], t)])
  return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]

def _encrypt_block(rounds: list[list[int]], block: bytes) -> bytes:
  s = [b ^ k for b, k in zip(block, rounds[0])]
  for r in range(1, 11):
    s = [_SBOX[b] for b in s]
    # ShiftRows over the column-major state.
    s = [s[(c * 4 + row * 5) % 16] for c in range(4) for row in range(4)]
    if r != 10:
      m = []
      for c in range(4):
        a = s[c * 4:c * 4 + 4]
        t = a[0] ^ a[1] ^ a[2] ^ a[3]
        m += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
      s = m
    s = [b ^ k for b, k in zip(s, rounds[r])]
  return bytes(s)

def aes128_encrypt_block(key: bytes, block: bytes) -> bytes:
  """AES-128 of one 16-byte block."""
  return _encrypt_block(_expand(key), block)

# GCM (NIST SP 800-38D) with a 12-byte nonce and a 16-byte tag.

_R = 0xE1 << 120

def _gmul(x: int, y: int) -> int:
  z = 0
  for i in range(127, -1, -1):
    if (y >> i) & 1:
      z ^= x
    x = (x >> 1) ^ _R if x & 1 else x >> 1
  return z

def _ghash(h: int, aad: bytes, ct: bytes) -> int:
  y = 0
  for data in (aad, ct):
    for i in range(0, len(data), 16):
      block = data[i:i + 16].ljust(16, b"\0")
      y = _gmul(y ^ int.from_bytes(block, "big"), h)
  lengths = ((len(aad) * 8).to_bytes(8, "big")
             + (len(ct) * 8).to_bytes(8, "big"))
  return _gmul(y ^ int.from_bytes(lengths, "big"), h)

def _ctr(rounds, nonce: bytes, data: bytes) -> bytes:
  out = bytearray()
  for i in range(0, len(data), 16):
    counter = nonce + (2 + i // 16).to_bytes(4, "big")
    ks = _encrypt_block(rounds, counter)
    out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
  return bytes(out)

def gcm_seal(key: bytes, nonce: bytes, aad: bytes, plain: bytes) -> bytes:
  """AES-128-GCM: the ciphertext and its 16-byte tag."""
  rounds = _expand(key)
  h = int.from_bytes(_encrypt_block(rounds, bytes(16)), "big")
  ct = _ctr(rounds, nonce, plain)
  s = _ghash(h, aad, ct)
  ek = int.from_bytes(_encrypt_block(rounds, nonce + b"\0\0\0\1"), "big")
  return ct + (s ^ ek).to_bytes(16, "big")

def gcm_open(key: bytes, nonce: bytes, aad: bytes, sealed: bytes) -> bytes:
  """The plaintext of `sealed` (ciphertext and tag), or QuicError
  "decrypt" when the tag does not verify."""
  if len(sealed) < 16:
    raise QuicError("bad_length")
  rounds = _expand(key)
  ct, tag = sealed[:-16], sealed[-16:]
  h = int.from_bytes(_encrypt_block(rounds, bytes(16)), "big")
  s = _ghash(h, aad, ct)
  ek = int.from_bytes(_encrypt_block(rounds, nonce + b"\0\0\0\1"), "big")
  if not hmac.compare_digest((s ^ ek).to_bytes(16, "big"), tag):
    raise QuicError("decrypt")
  return _ctr(rounds, nonce, ct)

# Keys (RFC 9001 § 5.2, RFC 8446 § 7.1).

def _expand_label(secret: bytes, label: str, length: int) -> bytes:
  full = b"tls13 " + label.encode()
  info = (length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\0"
          + b"\x01")
  return hmac.new(secret, info, hashlib.sha256).digest()[:length]

@dataclasses.dataclass(frozen=True)
class Keys:
  """One side's Initial keys."""
  key: bytes
  iv: bytes
  hp: bytes

def initial_keys(version: int, dcid: bytes, server: bool = False) -> Keys:
  """The Initial keys of `version` for a first DCID `dcid`."""
  if version not in _SALTS:
    raise QuicError("other_version")
  if len(dcid) > CID_MAX:
    raise QuicError("bad_cid")
  initial = hmac.new(_SALTS[version], dcid, hashlib.sha256).digest()
  secret = _expand_label(initial, "server in" if server else "client in", 32)
  k, iv, hp = _LABELS[version]
  return Keys(key=_expand_label(secret, k, 16),
              iv=_expand_label(secret, iv, 12),
              hp=_expand_label(secret, hp, 16))

# Variable-length integers (RFC 9000 § 16).

def varint(v: int) -> bytes:
  """The shortest encoding of `v`."""
  if v < 1 << 6:
    return bytes([v])
  if v < 1 << 14:
    return (v | 0x4000).to_bytes(2, "big")
  if v < 1 << 30:
    return (v | 0x80000000).to_bytes(4, "big")
  return (v | 0xC000000000000000).to_bytes(8, "big")

def read_varint(b: bytes, at: int) -> tuple[int, int]:
  """(value, position after it), or QuicError "short"."""
  if at >= len(b):
    raise QuicError("short")
  n = 1 << (b[at] >> 6)
  if len(b) - at < n:
    raise QuicError("short")
  v = b[at] & 0x3F
  for i in range(1, n):
    v = (v << 8) | b[at + i]
  return v, at + n

@dataclasses.dataclass(frozen=True)
class Header:
  """A long header, read: `end` is where its packet ends, from the
  packet's first byte (the datagram's end for Retry and another
  version, and for a short header)."""
  type: str
  version: int = 0
  dcid: bytes = b""
  scid: bytes = b""
  token: bytes = b""
  pn_offset: int = 0
  end: int = 0

def read_header(packet: bytes) -> Header:
  """The header of the packet `packet` starts with (quic.h
  `ReadLongHeader`)."""
  if not packet:
    raise QuicError("short")
  if not packet[0] & 0x80:
    return Header(type=SHORT, end=len(packet))
  if len(packet) < 6:
    raise QuicError("short")
  version = int.from_bytes(packet[1:5], "big")
  kind = (_TYPES[version][(packet[0] >> 4) & 3] if version in _TYPES
          else OTHER_VERSION)
  known = kind != OTHER_VERSION
  at = 5
  dl = packet[at]
  at += 1
  if known and dl > CID_MAX:
    raise QuicError("bad_cid")
  if len(packet) - at < dl + 1:
    raise QuicError("short")
  dcid = packet[at:at + dl]
  at += dl
  sl = packet[at]
  at += 1
  if known and sl > CID_MAX:
    raise QuicError("bad_cid")
  if len(packet) - at < sl:
    raise QuicError("short")
  scid = packet[at:at + sl]
  at += sl
  if not known or kind == RETRY:
    return Header(type=kind, version=version, dcid=dcid, scid=scid,
                  end=len(packet))
  token = b""
  if kind == INITIAL:
    tl, at = read_varint(packet, at)
    if tl > len(packet) - at:
      raise QuicError("bad_length")
    token = packet[at:at + tl]
    at += tl
  length, at = read_varint(packet, at)
  if length > len(packet) - at:
    raise QuicError("bad_length")
  return Header(type=kind, version=version, dcid=dcid, scid=scid,
                token=token, pn_offset=at, end=at + length)

def open_initial(packet: bytes, h: Header, keys: Keys) -> bytes:
  """The frames of the Initial `h` reads at the start of `packet`."""
  if h.end > len(packet) or h.end < h.pn_offset + 4 + 16:
    raise QuicError("no_sample")
  sample = packet[h.pn_offset + 4:h.pn_offset + 20]
  mask = aes128_encrypt_block(keys.hp, sample)
  first = packet[0] ^ (mask[0] & 0x0F)
  pn_len = (first & 3) + 1
  aad = bytearray(packet[:h.pn_offset + pn_len])
  aad[0] = first
  pn = 0
  for i in range(pn_len):
    aad[h.pn_offset + i] ^= mask[1 + i]
    pn = (pn << 8) | aad[h.pn_offset + i]
  nonce = bytes(a ^ b for a, b in zip(keys.iv, pn.to_bytes(12, "big")))
  return gcm_open(keys.key, nonce, bytes(aad),
                  packet[h.pn_offset + pn_len:h.end])

def read_frames(frames: bytes) -> list[tuple[int, bytes]]:
  """The CRYPTO frames of an Initial's payload, (offset, data) each;
  QuicError "bad_frame" for a frame no Initial carries, or one cut
  short (quic.h `ReadFrames`)."""
  out = []
  at = 0
  try:
    while at < len(frames):
      t, at = read_varint(frames, at)
      if t in (0x00, 0x01):
        continue
      if t in (0x02, 0x03):
        fields = [0, 0, 0, 0]
        for i in range(4):
          fields[i], at = read_varint(frames, at)
        if fields[2] > (len(frames) - at) // 2:
          raise QuicError("bad_frame")
        for _ in range(fields[2] * 2 + (3 if t == 0x03 else 0)):
          _, at = read_varint(frames, at)
        continue
      if t == 0x06:
        off, at = read_varint(frames, at)
        n, at = read_varint(frames, at)
        if n > len(frames) - at:
          raise QuicError("bad_frame")
        out.append((off, frames[at:at + n]))
        at += n
        continue
      if t == 0x1C:
        _, at = read_varint(frames, at)
        _, at = read_varint(frames, at)
        n, at = read_varint(frames, at)
        if n > len(frames) - at:
          raise QuicError("bad_frame")
        at += n
        continue
      raise QuicError("bad_frame")
  except QuicError as e:
    raise QuicError("bad_frame") from e
  return out

class Reader:
  """One flow's client Initials, datagram by datagram (quic.h
  `InitialReader`, answer for answer)."""

  def __init__(self) -> None:
    self.status = NEED_MORE
    self.error = "none"
    self.version = 0
    self.dcid = b""
    self.keys: Keys | None = None
    self.datagrams = 0
    self._read_initial = False
    self.stream: dict[int, int] = {}
    self.result: l7_parse.Result | None = None

  @property
  def done(self) -> bool:
    """The answer is final."""
    return self.status != NEED_MORE

  def prefix(self) -> bytes:
    """The CRYPTO bytes from offset 0 with no gap."""
    out = bytearray()
    while len(out) in self.stream:
      out.append(self.stream[len(out)])
    return bytes(out)

  def _read(self, datagram: bytes) -> tuple[str, list, str]:
    frames: list = []
    initial = False
    at = 0
    while at < len(datagram):
      rest = datagram[at:]
      try:
        h = read_header(rest)
      except QuicError as e:
        if at == 0:
          return KIND_MALFORMED, frames, e.reason
        break
      if h.type in (SHORT, OTHER_VERSION, RETRY):
        break
      if h.type == INITIAL:
        if self.keys is None or h.version != self.version:
          return KIND_FOREIGN, frames, "none"
        try:
          plain = open_initial(rest, h, self.keys)
        except QuicError as e:
          # Another DCID the connection's keys do not open: another
          # connection. (The server's DCID, which a client takes after
          # the server's first answer, opens with the first DCID's.)
          if h.dcid != self.dcid:
            return KIND_FOREIGN, frames, "none"
          return KIND_MALFORMED, frames, e.reason
        try:
          frames += read_frames(plain)
        except QuicError as e:
          return KIND_MALFORMED, frames, e.reason
        initial = True
      at += h.end
    return (KIND_INITIAL if initial else KIND_OTHER), frames, "none"

  def check(self, datagram: bytes) -> str:
    """What `datagram` is against what was read, placing nothing."""
    kind, frames, _ = self._read(bytes(datagram))
    if kind == KIND_INITIAL and self._place(frames) is None:
      return KIND_CONFLICT
    return kind

  def _place(self, frames):
    """The stream with `frames` placed one after another, and whether
    some byte lay past the bound; None for a conflict, with the stream
    or with an earlier frame."""
    trial = dict(self.stream)
    too_long = False
    for off, data in frames:
      if off > CRYPTO_MAX or len(data) > CRYPTO_MAX - off:
        too_long = True
      for i, b in enumerate(data):
        if off + i >= CRYPTO_MAX:
          break
        if trial.setdefault(off + i, b) != b:
          return None
    return trial, too_long

  def add(self, datagram: bytes) -> str:
    """Reads one UDP payload of the flow; what it was."""
    datagram = bytes(datagram)
    self.datagrams += 1
    if self.done:
      return self.check(datagram)
    if self.keys is None:
      try:
        h = read_header(datagram)
      except QuicError as e:
        self.status, self.error = NOT_QUIC, e.reason
        return KIND_MALFORMED
      if h.type in (SHORT, OTHER_VERSION):
        self.status = NOT_QUIC
        # Another version's long header still says its version
        # (`quic.version == other`).
        if h.type == OTHER_VERSION:
          self.version = h.version
        return KIND_OTHER
      if h.type != INITIAL:
        return KIND_OTHER
      self.keys = initial_keys(h.version, h.dcid)
      self.version, self.dcid = h.version, h.dcid
    kind, frames, error = self._read(datagram)
    if kind == KIND_MALFORMED:
      self.error = error
      if not self._read_initial:
        self.status = MALFORMED
      return kind
    if kind != KIND_INITIAL:
      return kind
    self._read_initial = True
    placed = self._place(frames)
    if placed is None:
      return KIND_CONFLICT
    before = len(self.prefix())
    self.stream, too_long = placed
    if too_long:
      self.status, self.error = MALFORMED, "crypto_too_long"
    grew = len(self.prefix()) > before
    if grew and self.status == NEED_MORE:
      self.result = l7_parse.parse_client_hello_message(self.prefix())
      if self.result.status == l7_parse.STATUS_OK:
        self.status = HELLO
      elif self.result.status == l7_parse.STATUS_INVALID:
        self.status = MALFORMED
    return KIND_INITIAL

  def finish(self) -> None:
    """No more datagrams: a stream still short is malformed."""
    if self.status == NEED_MORE:
      self.status = MALFORMED if self.keys is not None else NOT_QUIC

# Building Initials, as a client sends them.

def crypto_frames(stream: bytes, pieces: Sequence[tuple[int, int]]) -> bytes:
  """CRYPTO frames carrying `stream[start:end]` for each (start, end),
  in the order given (chaos protection's split and shuffle)."""
  return b"".join(b"\x06" + varint(s) + varint(e - s) + stream[s:e]
                  for s, e in pieces)

def seal_initial(version: int, dcid: bytes, scid: bytes, pn: int,
                 frames: bytes, keys: Keys | None = None,
                 token: bytes = b"", pn_len: int = 4,
                 pad_to: int = MIN_INITIAL_DATAGRAM) -> bytes:
  """A protected Initial packet whose payload is `frames`, padded with
  PADDING frames so the packet is at least `pad_to` bytes."""
  if keys is None:
    keys = initial_keys(version, dcid)
  type_bits = 0 if version == VERSION_1 else 1
  first = 0xC0 | (type_bits << 4) | (pn_len - 1)
  head = (bytes([first]) + version.to_bytes(4, "big") + bytes([len(dcid)])
          + dcid + bytes([len(scid)]) + scid + varint(len(token)) + token)
  # The Length field is written in two bytes, as most clients do.
  fixed = len(head) + 2 + pn_len + 16
  plain = frames + bytes(max(0, pad_to - fixed - len(frames)))
  # The header protection sample needs 16 bytes, 4 after the packet
  # number's start; the tag gives 16.
  plain += bytes(max(0, 4 - pn_len - len(plain)))
  length = pn_len + len(plain) + 16
  head += (length | 0x4000).to_bytes(2, "big")
  pn_bytes = pn.to_bytes(pn_len, "big")
  aad = head + pn_bytes
  nonce = bytes(a ^ b for a, b in zip(keys.iv, pn.to_bytes(12, "big")))
  sealed = gcm_seal(keys.key, nonce, aad, plain)
  pn_offset = len(head)
  sample = sealed[4 - pn_len:4 - pn_len + 16]
  mask = aes128_encrypt_block(keys.hp, sample)
  out = bytearray(aad + sealed)
  out[0] ^= mask[0] & 0x0F
  for i in range(pn_len):
    out[pn_offset + i] ^= mask[1 + i]
  return bytes(out)

def hello_message(records: bytes) -> bytes:
  """The handshake message of a ClientHello in one record
  (`l7_hello.client_hello(records=1)`): what QUIC's CRYPTO carries."""
  return records[5:]

def client_initials(hello: bytes, version: int = VERSION_1,
                    dcid: bytes = bytes(range(8)), scid: bytes = b"\x01" * 4,
                    initials: int = 1, chaos: bool = False,
                    first_pn: int = 0) -> list[bytes]:
  """A client's first Initial datagrams carrying the handshake message
  `hello`, cut into `initials` packets of about equal shares; `chaos`
  splits each share into three CRYPTO frames sent out of order, as
  Chrome's chaos protection does. One packet per datagram, each padded
  to 1,200 bytes."""
  n = len(hello)
  cuts = [n * i // initials for i in range(initials + 1)]
  out = []
  for k in range(initials):
    s, e = cuts[k], cuts[k + 1]
    if chaos and e - s >= 3:
      a, b = s + (e - s) // 3, s + 2 * (e - s) // 3
      pieces = [(b, e), (s, a), (a, b)]
    else:
      pieces = [(s, e)]
    frames = crypto_frames(hello, pieces)
    if chaos:
      # PING and PADDING between the CRYPTO frames, as Chrome mixes them.
      frames = b"\x01" + frames + b"\x00\x00\x01"
    out.append(seal_initial(version, dcid, scid, first_pn + k, frames))
  return out

def facts_of(reader: Reader) -> l7_parse.Result | None:
  """The parse of a reader's hello, or None when it has none."""
  return reader.result if reader.status == HELLO else None

def read_all(datagrams: Iterable[bytes]) -> Reader:
  """A reader over `datagrams`, finished."""
  r = Reader()
  for d in datagrams:
    r.add(d)
  r.finish()
  return r
