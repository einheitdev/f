"""The Layer 7 facts of a flow's first bytes: a TLS ClientHello, an HTTP head.

`f.planning/LAYER7_REDESIGN.md` § 3 ("Parse"), § 6 (the fields) and
§ 10 ("Parser hardening"). f-l7 parses a held flow's contiguous prefix in
C++; this is the same parse written once more, independently, as the
reference that parser is differentially tested against and as what the
fwl interpreter reads real bytes with. Standard library only.

Every function here is pure and total: bytes in, a `Result` out, never an
exception. A malformed input is a value (`STATUS_INVALID` with a short,
stable `reason`); a prefix that may still become well formed is
`STATUS_INCOMPLETE`. One pass, no recursion, every length checked against
its enclosing length before use, and fixed maximums:

- a TLS record at most `MAX_RECORD` (16384) bytes, the TLSPlaintext limit;
- a ClientHello body (the handshake header's u24 length) at most
  `MAX_HANDSHAKE` (16384) bytes;
- the records carrying the hello must end within the first
  `MAX_REASSEMBLY` (16384 + 5) bytes of the flow, the size of f-l7's
  reassembly buffer; a hello that needs more is invalid;
- an HTTP head, blank line included, at most `MAX_HTTP_HEAD` (8192) bytes;
- a name at most `MAX_NAME` (253) bytes;
- at most `MAX_ALPN` (32) ALPN protocols kept: a longer list is well
  formed, and the protocols after the 32nd are dropped, not refused.

Decisions where the RFCs leave room:

- A record's legacy version must have major byte 3 and minor 0 to 4
  (SSL 3.0 to TLS 1.3); RFC 8446 says to ignore it, but anything else is
  not TLS. Zero-length handshake records are invalid (RFC 8446 § 5.1).
- `Result.need`, for an incomplete TLS prefix, is the least total input
  length at which the parse can progress: the end of the record header
  or of the record being read. The whole record carrying the end of the
  hello must be present before the parse says ok.
- Vector minimums are enforced as the RFCs state them: a non-empty
  server_name list and host_name, a non-empty ALPN list of non-empty
  protocols, a supported_versions list of at least one version.
- An SNI or Host that is an IPv4 dotted quad or a bracketed IPv6 literal
  is not a name: `sni` / `host` is None and the raw bytes are kept.
- HTTP: a line ends with CRLF or a bare LF (RFC 9112 § 2.2 allows a
  recipient to accept LF); any other CR, a NUL or a control character
  other than HTAB is invalid. The method is 1 to 20 of `A-Z`. The version
  is `HTTP/1.0` or `HTTP/1.1`. Every header line must be a token, a colon
  and a value (no whitespace before the colon, no obs-fold), since a
  head f-l7 and the server read differently is a bypass.
- HTTP, an absolute-form target (`GET http://a.example/ HTTP/1.1`): a
  server takes the host from the target's authority and ignores `Host`
  (RFC 9112 § 3.2.2), so `host` is the authority's. A request whose
  `Host` names another host than the authority (ports aside, case and one
  trailing dot ignored) is invalid (`host_mismatch`): one server reads
  one name and another server, or a later proxy, the other, and no
  conforming client sends it (RFC 9112 § 3.2: the Host is the
  authority). An authority with userinfo (`http://a@b/`) is invalid
  (`bad_target`): RFC 9110 § 4.2.4 forbids it, and it is the oldest way
  to show a reader one name and a server another.
"""
from __future__ import annotations

import dataclasses
import re

STATUS_OK = "ok"
STATUS_INCOMPLETE = "incomplete"
STATUS_INVALID = "invalid"

MAX_RECORD = 16384
MAX_HANDSHAKE = 16384
MAX_REASSEMBLY = 16384 + 5
MAX_HTTP_HEAD = 8192
MAX_NAME = 253
MAX_LABEL = 63
MAX_ALPN = 32
MAX_SESSION_ID = 32
MAX_METHOD = 20

RECORD_HEADER = 5
HANDSHAKE_HEADER = 4
CONTENT_HANDSHAKE = 0x16
HANDSHAKE_CLIENT_HELLO = 1

EXT_SERVER_NAME = 0
EXT_ALPN = 16
EXT_SUPPORTED_VERSIONS = 43
EXT_ECH = 0xFE0D
NAME_TYPE_HOST = 0

_LABEL_RE = re.compile(rb"^[a-z0-9_-]{1,63}$")
_IPV4_RE = re.compile(rb"^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])"
                      rb"(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$")
_METHOD_RE = re.compile(rb"^[A-Z]{1,20}$")
_TOKEN_RE = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_TARGET_RE = re.compile(rb"^[\x21-\x7e]+$")
_PORT_RE = re.compile(rb"^[0-9]*$")
# An absolute-form target: a scheme (RFC 3986 § 3.1) and "//".
_ABSOLUTE_RE = re.compile(rb"^[A-Za-z][A-Za-z0-9+.-]*://")
_HTTP_VERSIONS = (b"HTTP/1.0", b"HTTP/1.1")
# Bytes not allowed anywhere in a head line once its CR LF is gone.
_BAD_LINE_RE = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")

@dataclasses.dataclass(frozen=True)
class TlsFacts:
  """What a ClientHello says, of what rules can test.

  Attributes:
    sni: the first host_name entry, normalised; None without one, or when
      it is not a valid name.
    sni_raw: that entry's bytes as sent; None without one.
    alpn: the offered protocols in order, latin-1 decoded, at most 32.
    ech: an encrypted_client_hello extension was offered (real or GREASE).
    versions: the supported_versions list; () without the extension.
    legacy_version: ClientHello.legacy_version.
  """
  sni: str | None
  sni_raw: bytes | None
  alpn: tuple[str, ...]
  ech: bool
  versions: tuple[int, ...]
  legacy_version: int

@dataclasses.dataclass(frozen=True)
class HttpFacts:
  """What an HTTP/1.x request head says, of what rules can test.

  Attributes:
    method: the request method.
    target: the request target, latin-1 decoded.
    version: "HTTP/1.0" or "HTTP/1.1".
    host: the name the server routes by, normalised (port stripped,
      lowercase, no trailing dot): an absolute-form target's authority,
      else the first Host header; None without either, or when it is not
      a valid name.
    host_raw: the first Host header's value as sent, OWS trimmed; None
      without one.
    authority: an absolute-form target's authority as sent; None for any
      other form.
  """
  method: str
  target: str
  version: str
  host: str | None
  host_raw: bytes | None
  authority: bytes | None = None

@dataclasses.dataclass(frozen=True)
class Result:
  """The outcome of a parse.

  Attributes:
    status: one of STATUS_OK, STATUS_INCOMPLETE, STATUS_INVALID.
    reason: None when ok; a short stable token otherwise.
    tls: the facts of a ClientHello, when ok.
    http: the facts of a request head, when ok.
    need: when incomplete, the least total input length worth parsing
      again, if known.
    consumed: when ok, the bytes of the input used: through the end of the
      last record carrying the hello, or the head through its blank line.
  """
  status: str
  reason: str | None
  tls: TlsFacts | None = None
  http: HttpFacts | None = None
  need: int | None = None
  consumed: int = 0

class _Bad(Exception):
  """A malformed field, caught before it leaves this module."""

  def __init__(self, reason: str) -> None:
    super().__init__(reason)
    self.reason = reason

class _Reader:
  """A bounds-checked cursor over a slice of bytes.

  Every read that would pass the end raises `_Bad` with the reason the
  caller names, so a length that overruns its enclosing length is that
  field's error.
  """

  def __init__(self, buf: bytes, start: int = 0,
               end: int | None = None) -> None:
    self.buf = buf
    self.pos = start
    self.end = len(buf) if end is None else end

  def remaining(self) -> int:
    """Bytes left before the end."""
    return self.end - self.pos

  def take(self, n: int, reason: str) -> bytes:
    """The next n bytes."""
    if n > self.remaining():
      raise _Bad(reason)
    out = self.buf[self.pos:self.pos + n]
    self.pos += n
    return out

  def uint(self, width: int, reason: str) -> int:
    """The next big-endian unsigned integer of `width` bytes."""
    return int.from_bytes(self.take(width, reason), "big")

  def sub(self, n: int, reason: str) -> _Reader:
    """A reader over the next n bytes, which this one skips."""
    if n > self.remaining():
      raise _Bad(reason)
    child = _Reader(self.buf, self.pos, self.pos + n)
    self.pos += n
    return child

def _invalid(reason: str) -> Result:
  return Result(STATUS_INVALID, reason)

def _incomplete(need: int | None = None) -> Result:
  return Result(STATUS_INCOMPLETE, "short", need=need)

def normalise_name(raw: bytes) -> str | None:
  """A name as an `fqdn` table entry spells it, or None.

  ASCII, lowercased, one trailing dot removed; then labels of 1 to 63 of
  `[a-z0-9_-]`, at most 253 bytes in all. Anything else is not a name.
  """
  if not isinstance(raw, (bytes, bytearray)):
    return None
  name = bytes(raw)
  if any(b >= 0x80 for b in name):
    return None
  name = name.lower()
  if name.endswith(b"."):
    name = name[:-1]
  if not name or len(name) > MAX_NAME:
    return None
  for label in name.split(b"."):
    if not _LABEL_RE.match(label):
      return None
  return name.decode("ascii")

def _host_name(raw: bytes) -> str | None:
  """`normalise_name`, but None for an IP literal, which is not a name."""
  if raw.startswith(b"["):
    return None
  stripped = raw[:-1] if raw.endswith(b".") else raw
  if _IPV4_RE.match(stripped):
    return None
  return normalise_name(raw)

def _gather(data: bytes) -> tuple[bytes, int] | Result:
  """The handshake message from the leading records, and their end.

  Returns (message, end of the last record used), or a Result when the
  records are incomplete or not a ClientHello's.
  """
  pos = 0
  hs = bytearray()
  total = None
  while True:
    if len(data) - pos < RECORD_HEADER:
      if pos + RECORD_HEADER > MAX_REASSEMBLY:
        return _invalid("reassembly_too_long")
      # The bytes there are must still be a handshake record's start.
      if len(data) > pos and data[pos] != CONTENT_HANDSHAKE:
        return _invalid("not_handshake")
      if len(data) > pos + 1 and data[pos + 1] != 3:
        return _invalid("bad_record_version")
      if len(data) > pos + 2 and data[pos + 2] > 4:
        return _invalid("bad_record_version")
      return _incomplete(pos + RECORD_HEADER)
    ctype = data[pos]
    version = int.from_bytes(data[pos + 1:pos + 3], "big")
    length = int.from_bytes(data[pos + 3:pos + 5], "big")
    if ctype != CONTENT_HANDSHAKE:
      return _invalid("not_handshake")
    if version >> 8 != 3 or version & 0xFF > 4:
      return _invalid("bad_record_version")
    if length > MAX_RECORD:
      return _invalid("record_too_long")
    if length == 0:
      return _invalid("empty_record")
    end = pos + RECORD_HEADER + length
    if end > MAX_REASSEMBLY:
      return _invalid("reassembly_too_long")
    hs += data[pos + RECORD_HEADER:min(end, len(data))]
    if hs and hs[0] != HANDSHAKE_CLIENT_HELLO:
      return _invalid("not_client_hello")
    if total is None and len(hs) >= HANDSHAKE_HEADER:
      body = int.from_bytes(hs[1:4], "big")
      if body > MAX_HANDSHAKE:
        return _invalid("handshake_too_long")
      total = HANDSHAKE_HEADER + body
    if end > len(data):
      return _incomplete(end)
    if total is not None and len(hs) >= total:
      return bytes(hs[:total]), end
    pos = end

def _server_name(r: _Reader) -> bytes | None:
  """The first host_name entry of a server_name extension (RFC 6066 § 3)."""
  lst = r.sub(r.uint(2, "bad_server_name"), "bad_server_name")
  if r.remaining() != 0 or lst.remaining() == 0:
    raise _Bad("bad_server_name")
  first = None
  while lst.remaining():
    name_type = lst.uint(1, "bad_server_name")
    name = lst.take(lst.uint(2, "bad_server_name"), "bad_server_name")
    if not name:
      raise _Bad("bad_server_name")
    if name_type == NAME_TYPE_HOST and first is None:
      first = name
  return first

def _alpn(r: _Reader) -> tuple[str, ...]:
  """The protocols of an ALPN extension (RFC 7301 § 3.1), the first 32."""
  lst = r.sub(r.uint(2, "bad_alpn"), "bad_alpn")
  if r.remaining() != 0 or lst.remaining() == 0:
    raise _Bad("bad_alpn")
  out = []
  while lst.remaining():
    proto = lst.take(lst.uint(1, "bad_alpn"), "bad_alpn")
    if not proto:
      raise _Bad("bad_alpn")
    if len(out) < MAX_ALPN:
      out.append(proto.decode("latin-1"))
  return tuple(out)

def _versions(r: _Reader) -> tuple[int, ...]:
  """A ClientHello's supported_versions list (RFC 8446 § 4.2.1)."""
  n = r.uint(1, "bad_supported_versions")
  if n != r.remaining() or n < 2 or n % 2:
    raise _Bad("bad_supported_versions")
  return tuple(r.uint(2, "bad_supported_versions") for _ in range(n // 2))

def _hello(body: bytes) -> TlsFacts:
  """The facts of a ClientHello body (RFC 8446 § 4.1.2)."""
  r = _Reader(body)
  legacy_version = r.uint(2, "bad_length")
  r.take(32, "bad_length")
  sid = r.uint(1, "bad_session_id")
  if sid > MAX_SESSION_ID:
    raise _Bad("bad_session_id")
  r.take(sid, "bad_session_id")
  suites = r.uint(2, "bad_cipher_suites")
  if suites < 2 or suites % 2:
    raise _Bad("bad_cipher_suites")
  r.take(suites, "bad_cipher_suites")
  methods = r.uint(1, "bad_compression")
  if methods < 1:
    raise _Bad("bad_compression")
  r.take(methods, "bad_compression")
  sni_raw = None
  alpn: tuple[str, ...] = ()
  versions: tuple[int, ...] = ()
  ech = False
  if r.remaining():
    if r.uint(2, "bad_extensions_length") != r.remaining():
      raise _Bad("bad_extensions_length")
    seen = set()
    while r.remaining():
      ext_type = r.uint(2, "bad_extension")
      ext = r.sub(r.uint(2, "bad_extension"), "bad_extension")
      if ext_type in seen:
        raise _Bad("duplicate_extension")
      seen.add(ext_type)
      if ext_type == EXT_SERVER_NAME:
        sni_raw = _server_name(ext)
      elif ext_type == EXT_ALPN:
        alpn = _alpn(ext)
      elif ext_type == EXT_SUPPORTED_VERSIONS:
        versions = _versions(ext)
      elif ext_type == EXT_ECH:
        ech = True
  sni = None if sni_raw is None else _host_name(sni_raw)
  return TlsFacts(sni=sni, sni_raw=sni_raw, alpn=alpn, ech=ech,
                  versions=versions, legacy_version=legacy_version)

def parse_client_hello(data: bytes) -> Result:
  """The ClientHello a flow opens with, from the flow's first byte.

  The hello may span several handshake records; bytes after it are
  ignored.
  """
  data = bytes(data)
  gathered = _gather(data)
  if isinstance(gathered, Result):
    return gathered
  message, end = gathered
  try:
    facts = _hello(message[HANDSHAKE_HEADER:])
  except _Bad as bad:
    return _invalid(bad.reason)
  return Result(STATUS_OK, None, tls=facts, consumed=end)

def parse_client_hello_message(data: bytes) -> Result:
  """A bare ClientHello handshake message, as QUIC's CRYPTO stream
  carries it (RFC 9001 § 4: no TLS records): f-l7's
  `ParseClientHelloMessage`. `consumed` is the message's length."""
  data = bytes(data)
  if not data:
    return _incomplete(HANDSHAKE_HEADER)
  if data[0] != HANDSHAKE_CLIENT_HELLO:
    return _invalid("not_client_hello")
  if len(data) < HANDSHAKE_HEADER:
    return _incomplete(HANDSHAKE_HEADER)
  body = int.from_bytes(data[1:4], "big")
  if body > MAX_HANDSHAKE:
    return _invalid("handshake_too_long")
  total = HANDSHAKE_HEADER + body
  if len(data) < total:
    return _incomplete(total)
  try:
    facts = _hello(data[HANDSHAKE_HEADER:total])
  except _Bad as bad:
    return _invalid(bad.reason)
  return Result(STATUS_OK, None, tls=facts, consumed=total)

def _method_prefix(data: bytes) -> str | None:
  """Whether data starts like a request line: "yes", "maybe" or None."""
  for i, b in enumerate(data[:MAX_METHOD + 1]):
    if b == 0x20:
      return "yes" if i > 0 else None
    if not 0x41 <= b <= 0x5A:
      return None
  return "maybe" if len(data) <= MAX_METHOD else None

def _request_line(line: bytes) -> tuple[str, str, str]:
  """(method, target, version) of a request line, CR LF gone."""
  parts = line.split(b" ")
  if len(parts) != 3 or _BAD_LINE_RE.search(line):
    raise _Bad("bad_request_line")
  method, target, version = parts
  if not _METHOD_RE.match(method) or not _TARGET_RE.match(target):
    raise _Bad("bad_request_line")
  if version not in _HTTP_VERSIONS:
    raise _Bad("bad_version")
  authority = _authority(target)
  if authority is not None and b"@" in authority:
    raise _Bad("bad_target")
  return (method.decode("ascii"), target.decode("latin-1"),
          version.decode("ascii"))

def _authority(target: bytes) -> bytes | None:
  """An absolute-form target's authority (RFC 3986 § 3.2), or None."""
  m = _ABSOLUTE_RE.match(target)
  if m is None:
    return None
  rest = target[m.end():]
  end = len(rest)
  for stop in b"/?#":
    i = rest.find(bytes([stop]))
    if 0 <= i < end:
      end = i
  return rest[:end]

def _host_part(value: bytes) -> bytes:
  """A Host value or an authority without its port, for comparing:
  lowercase, one trailing dot gone; a bracketed literal whole."""
  if value.startswith(b"["):
    close = value.find(b"]")
    part = value if close < 0 else value[:close + 1]
  else:
    part = value.partition(b":")[0]
  part = part.lower()
  return part[:-1] if part.endswith(b".") else part

def _header(line: bytes) -> tuple[bytes, bytes]:
  """(lowercase name, OWS-trimmed value) of a header line."""
  name, colon, value = line.partition(b":")
  if not colon or not _TOKEN_RE.match(name):
    raise _Bad("bad_header")
  if _BAD_LINE_RE.search(line):
    raise _Bad("bad_header")
  return name.lower(), value.strip(b" \t")

def _host_of(value: bytes) -> str | None:
  """The name a Host value gives, its port stripped; None if no name."""
  if value.startswith(b"["):
    return None
  name, colon, port = value.partition(b":")
  if colon and not _PORT_RE.match(port):
    return None
  return _host_name(name)

def parse_http_head(data: bytes) -> Result:
  """The request line and first Host header of an HTTP/1.x request head.

  The head ends at the first empty line; until then the prefix is
  incomplete, and past 8192 bytes without one it is invalid. The host is
  an absolute-form target's authority where there is one, and a Host
  naming another host than it makes the head invalid.
  """
  data = bytes(data)
  if _method_prefix(data) is None:
    return _invalid("bad_request_line")
  window = data[:MAX_HTTP_HEAD]
  try:
    pos = 0
    request = None
    host_raw = None
    while True:
      nl = window.find(b"\n", pos)
      if nl < 0:
        if len(data) >= MAX_HTTP_HEAD:
          return _invalid("head_too_long")
        return _incomplete()
      line = window[pos:nl]
      if line.endswith(b"\r"):
        line = line[:-1]
      pos = nl + 1
      if request is None:
        request = _request_line(line)
        continue
      if not line:
        break
      if line[0] in b" \t":
        raise _Bad("bad_header")
      name, value = _header(line)
      if name == b"host" and host_raw is None:
        host_raw = value
  except _Bad as bad:
    return _invalid(bad.reason)
  method, target, version = request
  authority = _authority(target.encode("latin-1"))
  if authority is None:
    host = None if host_raw is None else _host_of(host_raw)
  else:
    if host_raw is not None and _host_part(host_raw) != _host_part(authority):
      return _invalid("host_mismatch")
    host = _host_of(authority)
  facts = HttpFacts(method=method, target=target, version=version,
                    host=host, host_raw=host_raw, authority=authority)
  return Result(STATUS_OK, None, http=facts, consumed=pos)

def parse(data: bytes) -> Result:
  """What f-l7 makes of a flow's contiguous prefix.

  TLS if the first byte is a handshake record's, HTTP if the bytes start
  with a method token and a space, incomplete while too short to tell,
  else invalid ("not_tls_or_http").
  """
  data = bytes(data)
  if not data:
    return _incomplete()
  if data[0] == CONTENT_HANDSHAKE:
    return parse_client_hello(data)
  prefix = _method_prefix(data)
  if prefix == "yes":
    return parse_http_head(data)
  if prefix == "maybe":
    return _incomplete()
  return _invalid("not_tls_or_http")
