"""f-confd's control socket, spoken without pyzmq or msgpack.

f-confd serves the einheit-cli confd protocol: a ZMQ REP socket whose
request and reply are MessagePack maps (einheit-cli's
`protocol/msgpack_codec.cc`). The request is a map of eight keys
(`envelope_version`, `id`, `user`, `role`, `session_id`, `command`,
`args`, `flags`), the reply a map of five (`envelope_version`, `id`,
`status`, `data`, `error`). The transport is fdctl's ZMTP REQ client,
and the subset of MessagePack here is what those two maps use: maps,
arrays, strings, binary, integers, booleans and nil.
"""

import json
import struct
import uuid

from f_agent import fdctl

ENVELOPE_VERSION = 1

class ConfdError(Exception):
  """f-confd answered with an error: `code` and the message."""

  def __init__(self, code, message):
    super().__init__(f"{code}: {message}")
    self.code = code
    self.message = message

# -- MessagePack, the subset the envelopes use --------------------------------

def pack(value):
  """`value` as MessagePack bytes."""
  out = bytearray()
  _pack(value, out)
  return bytes(out)

def _pack(v, out):
  if v is None:
    out.append(0xC0)
  elif v is True:
    out.append(0xC3)
  elif v is False:
    out.append(0xC2)
  elif isinstance(v, int):
    if 0 <= v < 0x80:
      out.append(v)
    elif -32 <= v < 0:
      out.append(v & 0xFF)
    elif 0 <= v <= 0xFFFFFFFF:
      out += b"\xce" + struct.pack(">I", v)
    elif v >= 0:
      out += b"\xcf" + struct.pack(">Q", v)
    else:
      out += b"\xd3" + struct.pack(">q", v)
  elif isinstance(v, str):
    data = v.encode()
    n = len(data)
    if n < 32:
      out.append(0xA0 | n)
    elif n < 0x100:
      out += bytes([0xD9, n])
    elif n < 0x10000:
      out += b"\xda" + struct.pack(">H", n)
    else:
      out += b"\xdb" + struct.pack(">I", n)
    out += data
  elif isinstance(v, (bytes, bytearray)):
    n = len(v)
    if n < 0x100:
      out += bytes([0xC4, n])
    elif n < 0x10000:
      out += b"\xc5" + struct.pack(">H", n)
    else:
      out += b"\xc6" + struct.pack(">I", n)
    out += v
  elif isinstance(v, (list, tuple)):
    n = len(v)
    if n < 16:
      out.append(0x90 | n)
    elif n < 0x10000:
      out += b"\xdc" + struct.pack(">H", n)
    else:
      out += b"\xdd" + struct.pack(">I", n)
    for item in v:
      _pack(item, out)
  elif isinstance(v, dict):
    n = len(v)
    if n < 16:
      out.append(0x80 | n)
    elif n < 0x10000:
      out += b"\xde" + struct.pack(">H", n)
    else:
      out += b"\xdf" + struct.pack(">I", n)
    for k, item in v.items():
      _pack(k, out)
      _pack(item, out)
  else:
    raise TypeError(f"cannot pack {type(v).__name__}")

def unpack(data):
  """The value MessagePack `data` holds. Raises ValueError."""
  value, at = _unpack(data, 0, 0)
  if at != len(data):
    raise ValueError("trailing bytes after the value")
  return value

def _take(data, at, n):
  if at + n > len(data):
    raise ValueError("truncated")
  return data[at:at + n], at + n

def _unpack(data, at, depth):
  if depth > 64:
    raise ValueError("nested too deep")
  b, at = _take(data, at, 1)
  t = b[0]
  if t <= 0x7F:
    return t, at
  if t >= 0xE0:
    return t - 0x100, at
  if 0x80 <= t <= 0x8F:
    return _map(data, at, t & 0x0F, depth)
  if 0x90 <= t <= 0x9F:
    return _array(data, at, t & 0x0F, depth)
  if 0xA0 <= t <= 0xBF:
    raw, at = _take(data, at, t & 0x1F)
    return raw.decode(), at
  fixed = {0xC0: None, 0xC2: False, 0xC3: True}
  if t in fixed:
    return fixed[t], at
  sizes = {0xC4: 1, 0xC5: 2, 0xC6: 4, 0xD9: 1, 0xDA: 2, 0xDB: 4,
           0xDC: 2, 0xDD: 4, 0xDE: 2, 0xDF: 4}
  if t in sizes:
    raw, at = _take(data, at, sizes[t])
    n = int.from_bytes(raw, "big")
    if t in (0xC4, 0xC5, 0xC6):
      blob, at = _take(data, at, n)
      return bytes(blob), at
    if t in (0xD9, 0xDA, 0xDB):
      blob, at = _take(data, at, n)
      return blob.decode(), at
    if t in (0xDC, 0xDD):
      return _array(data, at, n, depth)
    return _map(data, at, n, depth)
  ints = {0xCC: ">B", 0xCD: ">H", 0xCE: ">I", 0xCF: ">Q", 0xD0: ">b",
          0xD1: ">h", 0xD2: ">i", 0xD3: ">q", 0xCA: ">f", 0xCB: ">d"}
  if t in ints:
    fmt = ints[t]
    raw, at = _take(data, at, struct.calcsize(fmt))
    return struct.unpack(fmt, raw)[0], at
  raise ValueError(f"MessagePack type {t:#x} is not one the envelopes use")

def _array(data, at, n, depth):
  out = []
  for _ in range(n):
    v, at = _unpack(data, at, depth + 1)
    out.append(v)
  return out, at

def _map(data, at, n, depth):
  out = {}
  for _ in range(n):
    k, at = _unpack(data, at, depth + 1)
    v, at = _unpack(data, at, depth + 1)
    out[k] = v
  return out, at

# -- the envelopes ------------------------------------------------------------

def encode_request(command, args=(), flags=None, user="", role="",
                   request_id=None):
  """A request envelope as f-confd decodes it."""
  return pack({
    "envelope_version": ENVELOPE_VERSION,
    "id": request_id or str(uuid.uuid4()),
    "user": user,
    "role": role,
    "session_id": None,
    "command": command,
    "args": list(args),
    "flags": dict(flags or {}),
  })

def decode_response(data):
  """(ok, data bytes, error dict or None) of a response envelope."""
  reply = unpack(data)
  if not isinstance(reply, dict):
    raise ValueError("the response is not a map")
  body = reply.get("data") or b""
  if isinstance(body, str):
    body = body.encode()
  return reply.get("status") == "ok", body, reply.get("error")

class ConfdClient:
  """f-confd's product verbs, one request at a time."""

  def __init__(self, socket_path, transport=fdctl.request, user="f-metrics"):
    self.socket_path = socket_path
    self._transport = transport
    self.user = user

  def call(self, command, args=(), timeout=10.0):
    """The verb's data bytes. Raises fdctl.FdUnreachable when f-confd
    does not answer and ConfdError when it refuses."""
    raw = self._transport(self.socket_path,
                          encode_request(command, args, user=self.user),
                          timeout)
    try:
      ok, body, error = decode_response(raw)
    except ValueError as exc:
      raise fdctl.FdProtocolError(f"f-confd's reply: {exc}") from exc
    if not ok:
      error = error or {}
      raise ConfdError(error.get("code", "error"),
                       error.get("message", "refused"))
    return body

  def call_json(self, command, args=(), timeout=10.0):
    """The verb's data as JSON."""
    return json.loads(self.call(command, args, timeout).decode())
