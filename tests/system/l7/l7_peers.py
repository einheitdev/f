#!/usr/bin/env python3
"""The server and the clients of `tests/system/test_l7_park.py`.

  l7_peers.py server <cert> <key> <log>
    TLS on 443 (answers `sni=<name>`), HTTP on 80 (answers
    `host=<name>`), and a byte sink on 8443 that records what it got
    (its SHA-256 and length) until the client closes or ten seconds
    pass. IPv4 and IPv6. One JSON line per connection in <log>.
  l7_peers.py hello <dst> <port> <sni> [--segments N] [--records M]
                    [--extra N] [--partial N] [--hold S] [--gap MS]
    a real ClientHello (Python's ssl, through a memory BIO), its
    handshake message cut into M records, sent in N segments (or only
    its first N bytes, held open S seconds), then N bytes past it;
    against 8443 the server's record says what arrived. Prints JSON:
    what was sent, how the connection ended, how long it took.
  l7_peers.py tls <dst> <sni> [--segments N] [--records M]
    a whole TLS handshake on 443 with the hello sent as `hello` sends
    it, then a request; prints the answer.
  l7_peers.py flood <dst> <port> <sni> --sources A,B --per N [hello's]
    `hello` N times from each source address at once, one thread a
    connection; prints a JSON list, one outcome a connection.
  l7_peers.py stream <dst> <sni> --seconds S --threads N [tls's]
    `tls` again and again on N threads for S seconds, each connection
    a new one; prints JSON: how many ended how (`ok` is an answer that
    names the SNI), and the first of every other end with its time.
  l7_peers.py synflood <dst> <port> <count> <first-source> <n-sources>
    <count> SYNs, as fast as Python sends them, from <n-sources>
    addresses counted from <first-source>, each from a random port with
    a random sequence number, through a raw socket: a spoofed SYN
    flood. Prints JSON: how many were sent and in how long.

`hello` and `tls` take `--source A` to send from that address.

Everything is the standard library: the bench needs no other client.
"""
import argparse
import hashlib
import json
import os
import random
import socket
import ssl
import struct
import sys
import threading
import time


def log_line(path, record):
  """Appends one JSON line to the server's log."""
  with open(path, "a", encoding="utf-8") as f:
    f.write(json.dumps(record) + "\n")


def listeners(port):
  """An IPv4 and an IPv6 listening socket on `port`."""
  out = []
  for family, addr in ((socket.AF_INET, "0.0.0.0"),
                       (socket.AF_INET6, "::")):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
      s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port))
    s.listen(256)
    out.append(s)
  return out


def serve(sock, handler):
  """Accepts forever, one thread a connection."""
  while True:
    try:
      conn, peer = sock.accept()
    except OSError:
      return
    threading.Thread(target=handler, args=(conn, peer), daemon=True).start()


def run_server(cert, key, log):
  """The three services, until killed."""
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
  ctx.load_cert_chain(cert, key)
  # The handshake runs on the connection's own thread.
  seen = threading.local()

  def on_sni(_sslobj, name, _ctx):
    seen.sni = name

  ctx.sni_callback = on_sni

  def tls(conn, peer):
    rec = {"svc": "tls", "peer": peer[0], "port": peer[1]}
    try:
      conn.settimeout(5)
      seen.sni = None
      s = ctx.wrap_socket(conn, server_side=True)
      sni = seen.sni
      rec["sni"] = sni
      request = b""
      while b"\r\n\r\n" not in request:
        chunk = s.recv(4096)
        if not chunk:
          break
        request += chunk
      s.sendall(f"HTTP/1.0 200 OK\r\n\r\nsni={sni}\n".encode())
      try:
        s.unwrap().close()
      except (OSError, ssl.SSLError):
        s.close()
      rec["ok"] = True
    except (OSError, ssl.SSLError) as e:
      rec["error"] = type(e).__name__ + ": " + str(e)
    log_line(log, rec)

  def http(conn, peer):
    rec = {"svc": "http", "peer": peer[0], "port": peer[1]}
    try:
      conn.settimeout(5)
      data = b""
      while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
          break
        data += chunk
      host = ""
      for line in data.split(b"\r\n")[1:]:
        if line.lower().startswith(b"host:"):
          host = line[5:].strip().decode("latin-1")
          break
      rec["host"] = host
      conn.sendall(f"HTTP/1.0 200 OK\r\n\r\nhost={host}\n".encode())
      conn.close()
      rec["ok"] = True
    except OSError as e:
      rec["error"] = type(e).__name__ + ": " + str(e)
    log_line(log, rec)

  def sink(conn, peer):
    rec = {"svc": "sink", "peer": peer[0], "port": peer[1]}
    h = hashlib.sha256()
    n = 0
    # Longer than f-l7's deadline (5 s): a flow decided by it arrives.
    conn.settimeout(10)
    try:
      while True:
        chunk = conn.recv(65536)
        if not chunk:
          rec["end"] = "eof"
          break
        h.update(chunk)
        n += len(chunk)
    except socket.timeout:
      rec["end"] = "timeout"
    except OSError as e:
      rec["end"] = type(e).__name__
    rec["bytes"] = n
    rec["sha256"] = h.hexdigest()
    log_line(log, rec)
    conn.close()

  for port, handler in ((443, tls), (80, http), (8443, sink)):
    for s in listeners(port):
      threading.Thread(target=serve, args=(s, handler), daemon=True).start()
  print("ready", flush=True)
  while True:
    time.sleep(3600)


def client_hello(sni):
  """A real ClientHello for `sni`, its records as Python's ssl sends
  them, and the SSLObject and BIOs to go on with the handshake."""
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
  obj = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
  try:
    obj.do_handshake()
  except ssl.SSLWantReadError:
    pass
  return outgoing.read(), obj, incoming, outgoing


def rerecord(data, records):
  """The handshake message of `data`'s records in `records` records."""
  msg = b""
  pos = 0
  version = data[1:3]
  while pos + 5 <= len(data):
    n = struct.unpack("!H", data[pos + 3:pos + 5])[0]
    msg += data[pos + 5:pos + 5 + n]
    pos += 5 + n
  if records <= 1:
    return b"\x16" + version + struct.pack("!H", len(msg)) + msg
  size = -(-len(msg) // records)
  out = b""
  for i in range(0, len(msg), size):
    part = msg[i:i + size]
    out += b"\x16" + version + struct.pack("!H", len(part)) + part
  return out


def connect(dst, port, source=None):
  """A TCP connection that sends each write as its own segment, from
  `source` when given."""
  family = socket.AF_INET6 if ":" in dst else socket.AF_INET
  s = socket.socket(family, socket.SOCK_STREAM)
  s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
  s.settimeout(5)
  try:
    if source:
      s.bind((source, 0))
    s.connect((dst, port))
  except OSError:
    s.close()
    raise
  return s


def send_cut(s, data, segments, gap_ms):
  """`data` in `segments` writes, `gap_ms` apart."""
  size = max(1, -(-len(data) // max(1, segments)))
  for i in range(0, len(data), size):
    s.sendall(data[i:i + size])
    if gap_ms and i + size < len(data):
      time.sleep(gap_ms / 1000)


def outcome(s, wait):
  """How the connection ended: the first bytes the server sent, a
  reset, or nothing within `wait` seconds."""
  s.settimeout(wait)
  try:
    first = s.recv(1)
    return "reply" if first else "eof"
  except ConnectionResetError:
    return "reset"
  except socket.timeout:
    return "silence"
  except OSError as e:
    return type(e).__name__


def run_hello(a):
  """The `hello` client."""
  print(json.dumps(hello_once(a)))


def hello_once(a, source=None):
  """One `hello` connection, from `source` or `a.source`; its outcome."""
  hello, _, _, _ = client_hello(a.sni)
  hello = rerecord(hello, a.records)
  extra = os.urandom(a.extra) if a.extra else b""
  payload = hello + extra
  if a.partial:
    payload = payload[:a.partial]
  t0 = time.monotonic()
  res = {"sni": a.sni, "hello": len(hello), "sent": len(payload),
         "sha256": hashlib.sha256(payload).hexdigest()}
  source = source or a.source
  if source:
    res["src"] = source
  try:
    s = connect(a.dst, a.port, source)
  except OSError as e:
    res["end"] = "connect:" + type(e).__name__
    res["ms"] = round((time.monotonic() - t0) * 1000, 2)
    return res
  res["sport"] = s.getsockname()[1]
  try:
    send_cut(s, payload, a.segments, a.gap)
    if a.port == 8443 and not a.partial:
      # The sink answers nothing: a reset is the deny, else close.
      res["end"] = outcome(s, a.hold or 1.0)
      if res["end"] == "silence":
        s.shutdown(socket.SHUT_WR)
        res["end"] = outcome(s, 2.0)
    else:
      res["end"] = outcome(s, a.hold or 3.0)
  except ConnectionResetError:
    res["end"] = "reset"
  except OSError as e:
    res["end"] = type(e).__name__
  res["ms"] = round((time.monotonic() - t0) * 1000, 2)
  s.close()
  return res


def run_flood(a):
  """The `flood` client: `hello` from every source, `per` times each,
  all at once."""
  out = []
  lock = threading.Lock()

  def one(source):
    r = hello_once(a, source)
    with lock:
      out.append(r)

  threads = [threading.Thread(target=one, args=(src,))
             for src in a.sources.split(",") for _ in range(a.per)]
  for t in threads:
    t.start()
  for t in threads:
    t.join()
  print(json.dumps(out))


def ip_checksum(data):
  """The Internet checksum of `data`."""
  if len(data) % 2:
    data += b"\0"
  s = sum(struct.unpack(f"!{len(data) // 2}H", data))
  while s >> 16:
    s = (s & 0xFFFF) + (s >> 16)
  return ~s & 0xFFFF


def syn_packet(src, dst, sport, dport, seq):
  """An IPv4 SYN from `src`:`sport` to `dst`:`dport`, checksums right."""
  s4, d4 = socket.inet_aton(src), socket.inet_aton(dst)
  tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x02,
                    64240, 0, 0)
  csum = ip_checksum(s4 + d4 + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
  tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
  ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64,
                   6, 0, s4, d4)
  ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
  return ip + tcp


def run_synflood(a):
  """The `synflood` client."""
  first = struct.unpack("!I", socket.inet_aton(a.first_source))[0]
  sources = [socket.inet_ntoa(struct.pack("!I", first + i))
             for i in range(a.n_sources)]
  rnd = random.Random(7)
  s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
  t0 = time.monotonic()
  sent = 0
  for i in range(a.count):
    pkt = syn_packet(sources[i % len(sources)], a.dst,
                     rnd.randrange(1024, 65536), a.port,
                     rnd.randrange(1 << 32))
    try:
      s.sendto(pkt, (a.dst, 0))
      sent += 1
    except OSError:
      # ENOBUFS when the qdisc is full: the flood goes on.
      pass
  took = time.monotonic() - t0
  print(json.dumps({"sent": sent, "s": round(took, 3),
                    "per_s": round(sent / took) if took else 0}))


def run_tls(a):
  """The `tls` client: a whole handshake with a cut hello."""
  print(json.dumps(tls_once(a)))


def run_stream(a):
  """The `stream` client: `tls` on `a.threads` threads until
  `a.seconds` pass; the tally of how they ended."""
  until = time.monotonic() + a.seconds
  lock = threading.Lock()
  ends = {}
  firsts = []

  def loop():
    while time.monotonic() < until:
      res = tls_once(a)
      end = res["end"]
      if end == "ok" and f"sni={a.sni}" not in res.get("answer", ""):
        end = "other_answer"
      with lock:
        ends[end] = ends.get(end, 0) + 1
        if end != "ok" and len(firsts) < 20:
          firsts.append({"end": end, "at": round(time.time(), 3),
                         "ms": res["ms"]})

  threads = [threading.Thread(target=loop) for _ in range(a.threads)]
  for t in threads:
    t.start()
  for t in threads:
    t.join()
  print(json.dumps({"sni": a.sni, "total": sum(ends.values()),
                    "ends": ends, "firsts": firsts}))


def tls_once(a):
  """One `tls` connection; its outcome."""
  hello, obj, incoming, outgoing = client_hello(a.sni)
  hello = rerecord(hello, a.records)
  t0 = time.monotonic()
  res = {"sni": a.sni}
  s = None
  try:
    s = connect(a.dst, 443, a.source)
    send_cut(s, hello, a.segments, a.gap)
    while True:
      try:
        obj.do_handshake()
        break
      except ssl.SSLWantReadError:
        out = outgoing.read()
        if out:
          s.sendall(out)
        data = s.recv(65536)
        if not data:
          raise ConnectionResetError("eof in the handshake")
        incoming.write(data)
    out = outgoing.read()
    if out:
      s.sendall(out)
    obj.write(b"GET / HTTP/1.0\r\n\r\n")
    s.sendall(outgoing.read())
    answer = b""
    while True:
      try:
        chunk = obj.read(4096)
        if not chunk:
          break
        answer += chunk
      except ssl.SSLWantReadError:
        data = s.recv(65536)
        if not data:
          break
        incoming.write(data)
      except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
        break
    res["answer"] = answer.decode("latin-1")
    res["end"] = "ok"
  except ConnectionResetError:
    res["end"] = "reset"
  except OSError as e:
    res["end"] = type(e).__name__
  except ssl.SSLError as e:
    res["end"] = "ssl:" + str(e)
  finally:
    if s is not None:
      s.close()
  res["ms"] = round((time.monotonic() - t0) * 1000, 2)
  return res


def main():
  """Dispatches on the first argument."""
  ap = argparse.ArgumentParser()
  sub = ap.add_subparsers(dest="cmd", required=True)
  sv = sub.add_parser("server")
  sv.add_argument("cert")
  sv.add_argument("key")
  sv.add_argument("log")
  for name in ("hello", "tls", "flood", "stream"):
    p = sub.add_parser(name)
    p.add_argument("dst")
    if name not in ("tls", "stream"):
      p.add_argument("port", type=int)
    p.add_argument("sni")
    p.add_argument("--segments", type=int, default=1)
    p.add_argument("--records", type=int, default=1)
    p.add_argument("--gap", type=float, default=2.0)
    p.add_argument("--source", default=None)
    if name == "stream":
      p.add_argument("--seconds", type=float, default=10.0)
      p.add_argument("--threads", type=int, default=4)
    if name not in ("tls", "stream"):
      p.add_argument("--extra", type=int, default=0)
      p.add_argument("--partial", type=int, default=0)
      p.add_argument("--hold", type=float, default=0.0)
    if name == "flood":
      p.add_argument("--sources", required=True)
      p.add_argument("--per", type=int, default=1)
  sf = sub.add_parser("synflood")
  sf.add_argument("dst")
  sf.add_argument("port", type=int)
  sf.add_argument("count", type=int)
  sf.add_argument("first_source")
  sf.add_argument("n_sources", type=int)
  a = ap.parse_args()
  if a.cmd == "server":
    run_server(a.cert, a.key, a.log)
  elif a.cmd == "hello":
    run_hello(a)
  elif a.cmd == "flood":
    run_flood(a)
  elif a.cmd == "synflood":
    run_synflood(a)
  elif a.cmd == "stream":
    run_stream(a)
  else:
    run_tls(a)


if __name__ == "__main__":
  sys.exit(main())
