#!/usr/bin/env python3
"""The origin servers and the DNS server of `l7_browsers.py`.

  l7_browser_peer.py <config.json>

The configuration (`site_config` in l7_browsers.py writes it):

  {"log": "<path>", "alt_svc": "h3=\\":443\\"; ma=86400" | null,
   "ctl_port": 8443,
   "sites": [{"addr": "<ip>", "cert": "<pem>", "key": "<pem>"}, ...],
   "dns": {"addr": "<ip>", "zone": {"<name or *.suffix>": {
       "a": "<ipv4>", "https": {"alpn": ["h3"], "ech": "<base64>"}}}}}

For every site, HTTPS on TCP 443 (HTTP/1.1, the certificate chosen by
the address) and HTTP/3 on UDP 443 (aioquic). Every answer on 443
carries the `alt_svc` header, so a browser that loaded a name over TCP
upgrades to HTTP/3, and CORS and Timing-Allow-Origin headers, so the
driver page's script may read other origins' answers and their
protocol. HTTPS on TCP `ctl_port` too, with no Alt-Svc: the port the
driver page is loaded from, which no rule by name holds. Paths:

  /drive.html  the driver page: it fetches the URLs of its plan (in its
               query) one after another and posts what each did.
  /result      (POST) the page's results, written to the log.
  /close       answered, then the connection closed (HTTP/3: a
               CONNECTION_CLOSE with H3_NO_ERROR), so the next request
               opens a new one.
  anything     200, `proto=<p> sni=<name> conn=<n> peer=<addr:port>`.

The DNS server answers A and HTTPS (type 65) questions from the zone,
over UDP: an HTTPS record is how a browser learns, before its first
connection, that a name speaks HTTP/3 (alpn) and its Encrypted Client
Hello key (ech).

Every ClientHello read (TCP or QUIC: its server name, ALPN, the key
share groups offered, whether it offers Encrypted Client Hello, its
size), every request, every DNS question and every result is one JSON
line in the log, `ev` saying which. That is what reached the server:
the harness reads a denied name's absence from it.

Prints "ready" once everything listens. Needs aioquic; the parts that
do not (the DNS messages, HTTP heads, Encrypted Client Hello configs)
are importable without it and unit tested in test_l7_browsers.py.
"""
import base64
import json
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse

PORT = 443
DNS_PORT = 53
QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_HTTPS = 65
# SvcParamKeys (RFC 9460 § 14.3.2).
SVC_ALPN = 1
SVC_ECH = 5
# TLS extension codepoints the log names.
EXT_ECH = 0xFE0D
# HPKE: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.
HPKE_X25519 = 0x0020
HPKE_HKDF_SHA256 = 0x0001
HPKE_AES_128_GCM = 0x0001
# The driver page. Its plan is in its query (`plan`, URL-safe base64
# of JSON): {"run": <tag>, "steps": [{"label", "url", "timeout_ms",
# "wait_ms"}, ...]}; each URL is fetched once, its outcome, time and
# protocol (Resource Timing's nextHopProtocol) kept, and all of it
# posted to /result with the run's tag.
DRIVER_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>l7 browsers</title></head>
<body><pre id="out">running</pre><script>
function plan() {
  const q = new URLSearchParams(location.search).get("plan");
  const b = atob(q.replace(/-/g, "+").replace(/_/g, "/"));
  return JSON.parse(b);
}
async function step(s) {
  const r = {label: s.label, url: s.url};
  if (s.wait_ms) await new Promise(ok => setTimeout(ok, s.wait_ms));
  const t0 = performance.now();
  try {
    const resp = await fetch(s.url, {cache: "no-store", mode: "cors",
        signal: AbortSignal.timeout(s.timeout_ms || 15000)});
    r.status = resp.status;
    r.body = await resp.text();
  } catch (e) {
    r.error = String(e);
  }
  r.ms = performance.now() - t0;
  const ents = performance.getEntriesByName(s.url);
  if (ents.length) {
    const e = ents[ents.length - 1];
    r.proto = e.nextHopProtocol;
    r.connect_ms = e.connectEnd - e.connectStart;
    r.tls_ms = e.secureConnectionStart > 0 ?
        e.connectEnd - e.secureConnectionStart : null;
    r.reused = e.connectStart === e.connectEnd;
  }
  return r;
}
(async () => {
  const p = plan();
  const out = {run: p.run, ua: navigator.userAgent, steps: []};
  for (const s of p.steps) {
    out.steps.push(await step(s));
  }
  document.getElementById("out").textContent = JSON.stringify(out);
  await fetch("/result", {method: "POST", body: JSON.stringify(out)});
})();
</script></body></html>
"""


# --- DNS ---------------------------------------------------------------

def encode_name(name):
  """`name` in DNS wire form."""
  out = b""
  for label in name.rstrip(".").split("."):
    if label:
      raw = label.encode("ascii")
      out += bytes([len(raw)]) + raw
  return out + b"\x00"


def decode_name(data, off):
  """The name at `off` (no compression in questions): (name, next)."""
  labels = []
  while True:
    n = data[off]
    off += 1
    if n == 0:
      return ".".join(labels).lower(), off
    if n & 0xC0:
      raise ValueError("compressed name in a question")
    labels.append(data[off:off + n].decode("ascii"))
    off += n


def parse_query(data):
  """A DNS query's (id, flags, name, type, end of the question)."""
  if len(data) < 12:
    raise ValueError("short DNS message")
  qid, flags, qd = struct.unpack("!HHH", data[:6])
  if qd != 1:
    raise ValueError("not one question")
  name, off = decode_name(data, 12)
  qtype, _ = struct.unpack("!HH", data[off:off + 4])
  return qid, flags, name, qtype, off + 4


def svc_params(alpn=None, ech=None):
  """SvcParams of an HTTPS record, in key order."""
  out = b""
  if alpn:
    value = b"".join(bytes([len(p)]) + p.encode("ascii") for p in alpn)
    out += struct.pack("!HH", SVC_ALPN, len(value)) + value
  if ech:
    out += struct.pack("!HH", SVC_ECH, len(ech)) + ech
  return out


def https_rdata(alpn=None, ech=None, priority=1):
  """An HTTPS record's data: the name itself as target ("."), then its
  parameters."""
  return struct.pack("!H", priority) + b"\x00" + svc_params(alpn, ech)


def zone_entry(zone, name):
  """What `zone` says of `name`: the name itself, else the longest
  `*.suffix` covering it, else None."""
  if name in zone:
    return zone[name]
  best = None
  for key, entry in zone.items():
    if key.startswith("*.") and name.endswith(key[1:]):
      if best is None or len(key) > len(best[0]):
        best = (key, entry)
  return best[1] if best else None


def answer(query, zone):
  """The response to `query` from `zone` (see the module docstring):
  NXDOMAIN for a name it does not hold, no data for a type it has none
  of."""
  qid, flags, name, qtype, end = parse_query(query)
  entry = zone_entry(zone, name)
  records = []
  if entry is not None:
    if qtype == QTYPE_A and entry.get("a"):
      records.append((QTYPE_A, socket.inet_aton(entry["a"])))
    elif qtype == QTYPE_HTTPS and entry.get("https") is not None:
      h = entry["https"]
      ech = base64.b64decode(h["ech"]) if h.get("ech") else None
      records.append((QTYPE_HTTPS, https_rdata(h.get("alpn"), ech)))
  # QR, the opcode and RD echoed, RA; NXDOMAIN (3) for an unknown name.
  rcode = 3 if entry is None else 0
  rflags = 0x8000 | (flags & 0x7900) | 0x0080 | rcode
  out = struct.pack("!HHHHHH", qid, rflags, 1, len(records), 0, 0)
  out += query[12:end]
  for rtype, rdata in records:
    # The name by a pointer to the question's (offset 12).
    out += struct.pack("!HHHIH", 0xC00C, rtype, 1, 60, len(rdata)) + rdata
  return out


def ech_config_list(public_name, public_key, config_id=1):
  """An ECHConfigList (RFC 9849 § 4) with one version 0xfe0d config:
  an X25519 key, HKDF-SHA256 with AES-128-GCM, and `public_name`, the
  name a client puts in its outer ClientHello."""
  suites = struct.pack("!HH", HPKE_HKDF_SHA256, HPKE_AES_128_GCM)
  name = public_name.encode("ascii")
  contents = (bytes([config_id]) + struct.pack("!H", HPKE_X25519) +
              struct.pack("!H", len(public_key)) + public_key +
              struct.pack("!H", len(suites)) + suites +
              bytes([0]) + bytes([len(name)]) + name + struct.pack("!H", 0))
  config = struct.pack("!HH", 0xFE0D, len(contents)) + contents
  return struct.pack("!H", len(config)) + config


# --- HTTP --------------------------------------------------------------

def parse_head(head):
  """An HTTP/1.1 request head: (method, target, headers by lower-case
  name)."""
  lines = head.decode("latin-1").split("\r\n")
  method, target, _ = lines[0].split(" ", 2)
  headers = {}
  for line in lines[1:]:
    if ":" in line:
      k, v = line.split(":", 1)
      headers[k.strip().lower()] = v.strip()
  return method, target, headers


def respond(method, target, info, alt_svc):
  """What a request gets: (status, headers, body, result or None).
  `info` names the connection for the answer's body. A result is the
  posted bytes of /result; the caller closes the connection after
  answering a target whose path is `/close` (`closes`)."""
  path = urllib.parse.urlsplit(target).path
  headers = [("access-control-allow-origin", "*"),
             ("timing-allow-origin", "*"),
             ("cache-control", "no-store")]
  if alt_svc:
    headers.append(("alt-svc", alt_svc))
  result = None
  if method == "OPTIONS":
    return 204, headers, b"", None
  if path == "/drive.html":
    headers.append(("content-type", "text/html; charset=utf-8"))
    body = DRIVER_HTML.encode()
  elif path == "/result" and method == "POST":
    result = info.get("body", b"")
    body = b""
    return 204, headers, body, result
  elif path == "/favicon.ico":
    return 404, headers, b"", None
  else:
    headers.append(("content-type", "text/plain"))
    body = (f"proto={info['proto']} sni={info['sni']} conn={info['conn']} "
            f"peer={info['peer']}\n").encode()
  return 200, headers, body, result


def closes(target):
  """Whether the connection ends after answering `target`."""
  return urllib.parse.urlsplit(target).path == "/close"


def hello_record(hello, proto, size, addr, peer):
  """The log line of a ClientHello aioquic's parser read."""
  exts = [t for t, _ in getattr(hello, "other_extensions", None) or []]
  return {"ev": "hello", "proto": proto, "sni": hello.server_name,
          "alpn": list(hello.alpn_protocols or []),
          "groups": [int(g) for g, _ in hello.key_share or []],
          "ech": EXT_ECH in exts, "bytes": size, "addr": addr,
          "peer": peer}


def tls_record_length(data):
  """The length of the TLS handshake record at the start of `data`
  with its header, or None until the header is in."""
  if len(data) < 5:
    return None
  if data[0] != 22:
    raise ValueError("not a TLS handshake record")
  return 5 + struct.unpack("!H", data[3:5])[0]


# --- the servers --------------------------------------------------------

class Log:
  """The JSON-lines log, shared by the threads."""

  def __init__(self, path):
    self.path = path
    self.lock = threading.Lock()
    self.conns = 0

  def write(self, record):
    """One line, stamped."""
    record["t"] = time.time()
    with self.lock, open(self.path, "a", encoding="utf-8") as f:
      f.write(json.dumps(record) + "\n")

  def next_conn(self):
    """A number for a new connection."""
    with self.lock:
      self.conns += 1
      return self.conns


def serve_dns(addr, zone, log):
  """Answers DNS over UDP on `addr`:53, forever."""
  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.bind((addr, DNS_PORT))

  def loop():
    while True:
      data, peer = s.recvfrom(4096)
      try:
        _, _, name, qtype, _ = parse_query(data)
        log.write({"ev": "dns", "name": name, "qtype": qtype,
                   "peer": peer[0]})
        s.sendto(answer(data, zone), peer)
      except (ValueError, struct.error, IndexError):
        continue
  threading.Thread(target=loop, daemon=True).start()


def serve_tcp(site, cfg, log, port, alt_svc):
  """HTTPS (HTTP/1.1) on `site`'s address and `port`, one thread a
  connection, every answer with `alt_svc`."""
  from aioquic import tls  # pylint: disable=import-outside-toplevel
  from aioquic.buffer import Buffer  # pylint: disable=import-outside-toplevel
  # aioquic's own parser, before serve_quic wraps it to log QUIC's
  # hellos.
  pull = tls.pull_client_hello
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
  ctx.load_cert_chain(site["cert"], site["key"])
  ctx.set_alpn_protocols(["http/1.1"])
  lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  lsock.bind((site["addr"], port))
  lsock.listen(128)

  def conn_thread(conn, peer):
    num = log.next_conn()
    peer_s = f"{peer[0]}:{peer[1]}"
    conn.settimeout(30)
    try:
      # The ClientHello, peeked before the handshake reads it.
      data = b""
      for _ in range(50):
        data = conn.recv(16384, socket.MSG_PEEK)
        need = tls_record_length(data)
        if need is not None and len(data) >= need:
          break
        time.sleep(0.01)
      sni = None
      try:
        hello = pull(Buffer(data=data[5:need]))
        rec = hello_record(hello, "tcp", need - 5, site["addr"], peer_s)
        sni = rec["sni"]
        log.write(rec)
      except Exception:  # pylint: disable=broad-except
        log.write({"ev": "hello", "proto": "tcp", "error": "unparsed",
                   "addr": site["addr"], "peer": peer_s})
      tconn = ctx.wrap_socket(conn, server_side=True)
      buf = b""
      while True:
        while b"\r\n\r\n" not in buf:
          chunk = tconn.recv(65536)
          if not chunk:
            return
          buf += chunk
        head, buf = buf.split(b"\r\n\r\n", 1)
        method, target, headers = parse_head(head)
        n = int(headers.get("content-length", "0"))
        while len(buf) < n:
          chunk = tconn.recv(65536)
          if not chunk:
            return
          buf += chunk
        body, buf = buf[:n], buf[n:]
        info = {"proto": "http/1.1", "sni": sni, "conn": num,
                "peer": peer_s, "body": body}
        log.write({"ev": "request", "proto": "http/1.1", "sni": sni,
                   "authority": headers.get("host"), "method": method,
                   "path": target, "conn": num, "addr": site["addr"],
                   "port": port, "peer": peer_s})
        status, hdrs, out, result = respond(method, target, info, alt_svc)
        if result is not None:
          log.write({"ev": "result", "body": json.loads(result or b"{}"),
                     "proto": "http/1.1"})
        lines = [f"HTTP/1.1 {status} X"] + [f"{k}: {v}" for k, v in hdrs]
        lines.append(f"content-length: {len(out)}")
        tconn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + out)
        if closes(target):
          return
    except (OSError, ssl.SSLError, ValueError):
      pass
    finally:
      conn.close()

  def accept():
    while True:
      c, p = lsock.accept()
      threading.Thread(target=conn_thread, args=(c, p), daemon=True).start()
  threading.Thread(target=accept, daemon=True).start()


async def serve_quic(cfg, log):
  """HTTP/3 on every site's address, UDP 443, until killed."""
  # pylint: disable=import-outside-toplevel
  import asyncio
  from aioquic import tls
  from aioquic.asyncio import serve
  from aioquic.asyncio.protocol import QuicConnectionProtocol
  from aioquic.h3.connection import H3_ALPN, H3Connection, ErrorCode
  from aioquic.h3.events import DataReceived, HeadersReceived
  from aioquic.quic.configuration import QuicConfiguration
  from aioquic.quic.events import HandshakeCompleted
  from aioquic.quic.packet import QuicProtocolVersion

  H3_NO_ERROR = ErrorCode.H3_NO_ERROR  # noqa: N806
  names = {}
  pull = tls.pull_client_hello

  def logged(buf):
    start = buf.tell()
    hello = pull(buf)
    names[hello.random] = hello.server_name
    # The address and peer are the connection's; aioquic does not tell
    # its parser, so the request lines carry them.
    log.write(hello_record(hello, "quic", buf.tell() - start, None, None))
    return hello
  tls.pull_client_hello = logged

  class Server(QuicConnectionProtocol):
    """HTTP/3 with the answers of `respond`."""

    def __init__(self, *args, **kwargs):
      super().__init__(*args, **kwargs)
      self._h3 = None
      self._sni = None
      self._conn = log.next_conn()
      self._streams = {}

    def quic_event_received(self, event):
      if isinstance(event, HandshakeCompleted):
        self._h3 = H3Connection(self._quic)
        self._sni = names.get(self._quic.tls.client_random)
      if self._h3 is None:
        return
      for ev in self._h3.handle_event(event):
        if isinstance(ev, HeadersReceived):
          self._streams[ev.stream_id] = [dict(ev.headers), b""]
          if ev.stream_ended:
            self._answer(ev.stream_id)
        elif isinstance(ev, DataReceived) and ev.stream_id in self._streams:
          self._streams[ev.stream_id][1] += ev.data
          if ev.stream_ended:
            self._answer(ev.stream_id)

    def _answer(self, sid):
      headers, body = self._streams.pop(sid)
      method = headers.get(b":method", b"GET").decode()
      target = headers.get(b":path", b"/").decode()
      # pylint: disable=protected-access
      path0 = self._quic._network_paths[0].addr
      peer = f"{path0[0]}:{path0[1]}"
      log.write({"ev": "request", "proto": "h3", "sni": self._sni,
                 "authority": headers.get(b":authority", b"").decode(),
                 "method": method, "path": target, "conn": self._conn,
                 "peer": peer,
                 "version": int(self._quic._version)})
      info = {"proto": "h3", "sni": self._sni, "conn": self._conn,
              "peer": peer, "body": body}
      status, hdrs, out, result = respond(method, target, info,
                                          cfg.get("alt_svc"))
      if result is not None:
        log.write({"ev": "result", "body": json.loads(result or b"{}"),
                   "proto": "h3"})
      fields = [(b":status", str(status).encode())] + [
          (k.encode(), v.encode()) for k, v in hdrs] + [
              (b"content-length", str(len(out)).encode())]
      self._h3.send_headers(sid, fields, end_stream=not out)
      if out:
        self._h3.send_data(sid, out, end_stream=True)
      self.transmit()
      if closes(target):
        # Once the answer is out: a close sent with it would discard it.
        asyncio.get_running_loop().call_later(0.02, self._close)

    def _close(self):
      self._quic.close(error_code=H3_NO_ERROR)
      self.transmit()

  for site in cfg["sites"]:
    qc = QuicConfiguration(
        is_client=False, alpn_protocols=H3_ALPN,
        supported_versions=[QuicProtocolVersion.VERSION_1,
                            QuicProtocolVersion.VERSION_2])
    qc.load_cert_chain(site["cert"], site["key"])
    await serve(site["addr"], PORT, configuration=qc, create_protocol=Server)
  print("ready", flush=True)
  await asyncio.Event().wait()


def main():
  """Serves everything the configuration names, until killed."""
  if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
    print(__doc__)
    return 0 if len(sys.argv) == 2 else 2
  import asyncio  # pylint: disable=import-outside-toplevel
  with open(sys.argv[1], encoding="utf-8") as f:
    cfg = json.load(f)
  log = Log(cfg["log"])
  if cfg.get("dns"):
    serve_dns(cfg["dns"]["addr"], cfg["dns"]["zone"], log)
  for site in cfg["sites"]:
    serve_tcp(site, cfg, log, PORT, cfg.get("alt_svc"))
    if cfg.get("ctl_port"):
      serve_tcp(site, cfg, log, cfg["ctl_port"], None)
  asyncio.run(serve_quic(cfg, log))
  return 0


if __name__ == "__main__":
  sys.exit(main())
