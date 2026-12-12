"""Real bytes for Layer 7 test packets: TLS ClientHellos, HTTP requests.

The `.pkt` format's `tls(...)` and `http(...)` builders call these
(`f.planning/LAYER7_REDESIGN.md` § 6, "The oracles"). The output is what
a client sends, byte for byte, and deterministic: the same arguments
always give the same bytes, so a test's packets are reproducible. The
random-looking fields (the random, the session id, key shares, the ECH
payload) are drawn from SHA-256 in counter mode over a fixed label.
"""
from __future__ import annotations

import hashlib
from typing import Sequence

TLS_1_3 = 0x0304
TLS_1_2 = 0x0303

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_SIGNATURE_ALGORITHMS = 13
EXT_ALPN = 16
EXT_PADDING = 21
EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51
EXT_ECH = 0xFE0D

GROUP_X25519 = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_X25519MLKEM768 = 0x11EC
# An X25519MLKEM768 client share: the ML-KEM-768 encapsulation key (1184
# bytes) then the X25519 share (32).
PQ_SHARE_LEN = 1216

_CIPHER_SUITES = (0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
                  0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F,
                  0x0035)
# The ordinary extensions a browser sends that the parse does not keep:
# status_request, ec_point_formats, extended_master_secret,
# session_ticket, compress_certificate, psk_key_exchange_modes,
# signed_certificate_timestamp, renegotiation_info.
_ORDINARY_EXTENSIONS = (
  (5, b"\x01\x00\x00\x00\x00"), (11, b"\x01\x00"), (23, b""), (35, b""),
  (27, b"\x02\x00\x02"), (45, b"\x01\x01"), (18, b""), (0xFF01, b"\x00"))
_SIGNATURE_ALGORITHMS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501)
# GREASE values (RFC 8701), each used once so no extension repeats.
_GREASE = (0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A)
# The record version a client's first records carry.
_RECORD_VERSION = 0x0301

def _u8(n: int) -> bytes:
  return n.to_bytes(1, "big")

def _u16(n: int) -> bytes:
  return n.to_bytes(2, "big")

def _u24(n: int) -> bytes:
  return n.to_bytes(3, "big")

def _vec8(b: bytes) -> bytes:
  return _u8(len(b)) + b

def _vec16(b: bytes) -> bytes:
  return _u16(len(b)) + b

def _ext(ext_type: int, body: bytes) -> bytes:
  return _u16(ext_type) + _vec16(body)

def _noise(label: str, n: int) -> bytes:
  """n deterministic random-looking bytes named by label."""
  out = bytearray()
  counter = 0
  while len(out) < n:
    seed = f"fwl-l7-hello/{label}/{counter}".encode()
    out += hashlib.sha256(seed).digest()
    counter += 1
  return bytes(out[:n])

def _records(message: bytes, records: int) -> bytes:
  """message cut into `records` handshake records, as evenly as can be."""
  if not 1 <= records <= len(message):
    raise ValueError(
      f"records must be 1..{len(message)} for a {len(message)}-byte "
      f"handshake message, not {records}")
  out = bytearray()
  base, extra = divmod(len(message), records)
  pos = 0
  for i in range(records):
    n = base + (1 if i < extra else 0)
    out += b"\x16" + _u16(_RECORD_VERSION) + _vec16(message[pos:pos + n])
    pos += n
  return bytes(out)

def _ech_body() -> bytes:
  """An outer ECHClientHello: type, cipher suite, config id, enc, payload."""
  return (_u8(0) + _u16(0x0001) + _u16(0x0001) + _u8(0x2A)
          + _vec16(_noise("ech-enc", 32)) + _vec16(_noise("ech", 208)))

def client_hello(sni: str | None = "example.com",
                 alpn: Sequence[str] = (), ech: bool = False,
                 records: int = 1, grease: bool = False, pq: bool = False,
                 versions: Sequence[int] = (TLS_1_3, TLS_1_2),
                 padding: int = 0, sni_raw: bytes | None = None,
                 extra_extensions: Sequence[tuple[int, bytes]] = ()
                 ) -> bytes:
  """A TLS 1.3-style ClientHello in handshake records, as a client sends it.

  Args:
    sni: the server_name host_name, UTF-8 encoded; None for none.
    alpn: the ALPN protocols offered, latin-1 encoded; none omits ALPN.
    ech: offer an encrypted_client_hello extension.
    records: the number of handshake records the message is cut into.
    grease: add GREASE cipher suite, groups, versions and extensions.
    pq: add an X25519MLKEM768 key share, making the hello about 1.5 KB.
    versions: the supported_versions list; empty omits the extension.
    padding: the padding extension's length; 0 omits it.
    sni_raw: the host_name bytes exactly; overrides sni.
    extra_extensions: (type, body) pairs appended after the others.

  Returns:
    The records' bytes.

  Raises:
    ValueError: records is not 1 to the handshake message's length.
  """
  suites = list(_CIPHER_SUITES)
  groups = [GROUP_X25519, GROUP_SECP256R1]
  shares = _u16(GROUP_X25519) + _vec16(_noise("x25519", 32))
  vers = list(versions)
  if pq:
    groups.insert(0, GROUP_X25519MLKEM768)
    shares = (_u16(GROUP_X25519MLKEM768)
              + _vec16(_noise("mlkem", PQ_SHARE_LEN)) + shares)
  if grease:
    suites.insert(0, _GREASE[0])
    groups.insert(0, _GREASE[1])
    shares = _u16(_GREASE[1]) + _vec16(b"\x00") + shares
    if vers:
      vers.insert(0, _GREASE[2])
  exts = []
  if grease:
    exts.append(_ext(_GREASE[3], b""))
  name = sni_raw if sni_raw is not None else (
    None if sni is None else sni.encode("utf-8"))
  if name is not None:
    entry = _u8(0) + _vec16(name)
    exts.append(_ext(EXT_SERVER_NAME, _vec16(entry)))
  exts.append(_ext(EXT_SUPPORTED_GROUPS,
                   _vec16(b"".join(_u16(g) for g in groups))))
  exts.append(_ext(EXT_SIGNATURE_ALGORITHMS,
                   _vec16(b"".join(_u16(a) for a in _SIGNATURE_ALGORITHMS))))
  exts.append(_ext(EXT_KEY_SHARE, _vec16(shares)))
  exts.extend(_ext(t, b) for t, b in _ORDINARY_EXTENSIONS)
  if alpn:
    protos = b"".join(_vec8(p.encode("latin-1")) for p in alpn)
    exts.append(_ext(EXT_ALPN, _vec16(protos)))
  if vers:
    exts.append(_ext(EXT_SUPPORTED_VERSIONS,
                     _vec8(b"".join(_u16(v) for v in vers))))
  if ech:
    exts.append(_ext(EXT_ECH, _ech_body()))
  for ext_type, body in extra_extensions:
    exts.append(_ext(ext_type, bytes(body)))
  if grease:
    exts.append(_ext(_GREASE[4], b"\x00"))
  if padding > 0:
    exts.append(_ext(EXT_PADDING, bytes(padding)))
  body = (_u16(TLS_1_2) + _noise("random", 32)
          + _vec8(_noise("session", 32))
          + _vec16(b"".join(_u16(s) for s in suites))
          + _vec8(b"\x00") + _vec16(b"".join(exts)))
  message = b"\x01" + _u24(len(body)) + body
  return _records(message, records)

def http_request(host: str | None = "example.com", method: str = "GET",
                 target: str = "/", version: str = "HTTP/1.1",
                 headers: Sequence[tuple[str, str]] = (),
                 body: bytes = b"") -> bytes:
  """An HTTP/1.x request: the Host header first, then headers, then body."""
  lines = [f"{method} {target} {version}"]
  if host is not None:
    lines.append(f"Host: {host}")
  lines.extend(f"{name}: {value}" for name, value in headers)
  head = "\r\n".join(lines) + "\r\n\r\n"
  return head.encode("utf-8") + bytes(body)

def split(data: bytes, at: Sequence[int]) -> list[bytes]:
  """data cut at the given offsets, which must rise strictly within it.

  Raises:
    ValueError: an offset is not inside data, or the offsets do not rise.
  """
  out = []
  prev = 0
  for cut in at:
    if not prev < cut < len(data):
      raise ValueError(
        f"split offsets must rise strictly within 1..{len(data) - 1}: "
        f"{list(at)}")
    out.append(bytes(data[prev:cut]))
    prev = cut
  out.append(bytes(data[prev:]))
  return out
