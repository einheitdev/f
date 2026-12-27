"""fd's control socket, spoken without pyzmq.

`fd` serves a ZMQ REP socket (`include/f/protocol.h`). The agent needs one
request and one reply at a time, so this is a ZMTP 3.0 REQ client of the
NULL mechanism over the Unix socket, the same subset f-cni speaks
(`include/f/cni/zmtp.h`): a greeting, a READY naming the socket type, an
empty delimiter frame and the body, and a reply in the same shape. It
keeps the agent to the standard library and the distribution's Python,
which is what the compiler image already carries.
"""

import json
import socket
import struct

# include/f/protocol.h; tests/test_protocol.cc pins these numbers.
OPS = {
  "status": 3,
  "zones": 9,
  "fwl_counters": 12,
  "fwl_rules": 13,
  "table_add": 19,
  "table_del": 20,
  "table_replace": 21,
  "table_list": 22,
  "table_batch": 24,
  "endpoint_attach": 25,
  "endpoint_detach": 26,
  "endpoint_list": 27,
  "load_bundle": 28,
  "drops": 29,
  "flows": 30,
  "table_forget": 31,
  "l7": 36,
  "set_gateway": 38,
}

_MORE = 0x01
_LONG = 0x02
_COMMAND = 0x04

class FdUnreachable(Exception):
  """fd did not answer: not running, not listening, or too slow."""

class FdProtocolError(Exception):
  """Something answered that was not a ZMTP 3 REP socket."""

def _greeting():
  g = bytearray(64)
  g[0] = 0xFF
  g[9] = 0x7F
  g[10] = 3
  g[12:16] = b"NULL"
  return bytes(g)

def _ready():
  name, value = b"Socket-Type", b"REQ"
  return (bytes([5]) + b"READY" + bytes([len(name)]) + name
          + struct.pack(">I", len(value)) + value)

def _frame(flags, body):
  if len(body) > 255:
    return bytes([flags | _LONG]) + struct.pack(">Q", len(body)) + body
  return bytes([flags, len(body)]) + body

def _read_exact(sock, n):
  out = bytearray()
  while len(out) < n:
    try:
      chunk = sock.recv(n - len(out))
    except socket.timeout as exc:
      raise FdUnreachable("no answer in time") from exc
    except OSError as exc:
      raise FdUnreachable(str(exc)) from exc
    if not chunk:
      raise FdUnreachable("the peer closed the connection")
    out += chunk
  return bytes(out)

def _read_frame(sock):
  flags = _read_exact(sock, 1)[0]
  if flags & ~(_MORE | _LONG | _COMMAND):
    raise FdProtocolError(f"frame flags {flags:#x} are not ZMTP 3")
  if flags & _LONG:
    (size,) = struct.unpack(">Q", _read_exact(sock, 8))
  else:
    size = _read_exact(sock, 1)[0]
  if size > (1 << 30):
    raise FdProtocolError(f"a frame of {size} bytes")
  return flags, _read_exact(sock, size) if size else b""

def request(path, payload, timeout=15.0):
  """One request to the REP socket at `path`; the reply body."""
  try:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
  except OSError as exc:
    raise FdUnreachable(f"socket: {exc}") from exc
  sock.settimeout(timeout)
  try:
    try:
      sock.connect(path)
      sock.sendall(_greeting())
    except OSError as exc:
      raise FdUnreachable(f"connect {path}: {exc}") from exc
    peer = _read_exact(sock, 64)
    if peer[0] != 0xFF or not peer[9] & 1 or peer[10] < 3:
      raise FdProtocolError("the peer's greeting is not ZMTP 3")
    if peer[12:16] != b"NULL" or peer[16] != 0:
      raise FdProtocolError("the peer wants a mechanism other than NULL")
    sock.sendall(_frame(_COMMAND, _ready()))
    flags, body = _read_frame(sock)
    if not flags & _COMMAND or not body.startswith(b"\x05READY"):
      raise FdProtocolError("the peer's first command is not READY")
    sock.sendall(_frame(_MORE, b"") + _frame(0, payload))
    delimited = False
    reply = b""
    while True:
      flags, body = _read_frame(sock)
      if flags & _COMMAND:
        continue
      if not delimited:
        if body or not flags & _MORE:
          raise FdProtocolError("the reply has no empty delimiter")
        delimited = True
        continue
      reply += body
      if not flags & _MORE:
        return reply
  finally:
    sock.close()

class FdClient:
  """The verbs of fd the agent uses.

  Every method returns fd's JSON reply as a dict, `error` included when
  fd refused; only "fd did not answer" raises (FdUnreachable).
  """

  def __init__(self, socket_path, transport=request):
    self.socket_path = socket_path
    self._transport = transport

  def call(self, op, body=None, timeout=15.0, allow_list=False):
    """Send opcode `op` (a name of OPS) with a JSON `body`. A reply that
    is a JSON array is refused unless `allow_list` (opcode 9 answers
    with one)."""
    payload = b"" if body is None else json.dumps(body).encode()
    raw = self._transport(self.socket_path, bytes([OPS[op]]) + payload,
                          timeout)
    try:
      reply = json.loads(raw)
    except ValueError as exc:
      raise FdProtocolError(f"fd's reply is not JSON: {raw[:80]!r}") from exc
    if isinstance(reply, list) and allow_list:
      return reply
    if not isinstance(reply, dict):
      raise FdProtocolError(f"fd's reply is not an object: {raw[:80]!r}")
    return reply

  def status(self):
    """`fctl status`'s answer."""
    return self.call("status")

  def set_gateway(self, document, digest):
    """The routes f-l7 serves for the Gateways (gateway.py): fd's
    `kSetGateway`."""
    return self.call("set_gateway", {"gateway": document, "digest": digest})

  def table_batch(self, ops):
    """Many adds and dels over several tables, all or none."""
    return self.call("table_batch", {"ops": ops})

  def table_list(self, name=None):
    """Every table, or one with its entries."""
    return self.call("table_list", {"table": name} if name else None)

  def table_forget(self, name, entries):
    """Delete addresses a learned table's rules remembered (opcode 31)."""
    return self.call("table_forget", {"table": name,
                                      "entries": list(entries)})

  def endpoint_attach(self, ifname, ident, zone=None, addrs=None, mac=None):
    """Attach an endpoint, or relabel one (no `addrs`: keep them)."""
    body = {"ifname": ifname, "ident": ident}
    if zone:
      body["zone"] = zone
    if addrs is not None:
      body["addrs"] = list(addrs)
    if mac:
      body["mac"] = mac
    return self.call("endpoint_attach", body)

  def endpoint_detach(self, ifname):
    """Take an endpoint off; not an error when it is not attached."""
    return self.call("endpoint_detach", {"ifname": ifname})

  def endpoint_list(self):
    """Every attached endpoint, and the running policy's zones."""
    return self.call("endpoint_list")

  def load_bundle(self, version, timeout=180.0):
    """Load `<compiled_dir>/<version>`, already compiled (opcode 28)."""
    return self.call("load_bundle", {"version": version}, timeout=timeout)
