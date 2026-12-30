#!/usr/bin/env python3
"""Steady load through `proxy to`, for `test_l7_gateway.py proxyrestart`.

  gw_load.py <seconds> <sni> <target>... [--threads N] [--held N]
             [--timeout S] [--protocol http|echo|plain] [--pause S]

Each target (`addr:port`, `[addr6]:port`) gets N threads that open one
connection after another for <seconds> (--pause seconds between
them, none by default): a TLS handshake naming <sni> (no TLS with
`plain`), a request, the whole answer read; `ok` is an answer that
names the SNI.
Beside them, --held connections per target are opened first and kept
for the whole run, carrying bytes both ways across whatever happens
meanwhile, and answered at its end. The servers it speaks to:

  http  l7_peers.py's TLS server (test_l7_gateway.py): a request, the
        answer says `sni=<name>`. Held: the request sent a header line
        every quarter second, ended and answered at the end.
  echo  kind_gateway.py's backends: `ping`, the answer's second word
        the name. Held: `hold`, then a byte every quarter second, each
        echoed.
  plain HTTP in the clear to HAProxy's `web` frontend
        (test_l7_gateway.py's `proxy to`): a request whose Host is
        <sni>, the answer says `authority=<sni>`. Held: a keep-alive
        request every quarter second, each answered, the last one
        closing.

Prints JSON: per target, how many connections ended how, the first and
last failures with their times (time.time(), so the caller can set
them against its own), the longest an `ok` connection took, and how
each held connection ended.
"""

import argparse
import json
import socket
import ssl
import sys
import threading
import time

TICK = 0.25

def split(target):
  """`addr:port` or `[addr6]:port`: (family, addr, port)."""
  host, _, port = target.rpartition(":")
  if host.startswith("["):
    return socket.AF_INET6, host[1:-1], int(port)
  return socket.AF_INET, host, int(port)

class ConnectTimeout(Exception):
  """The TCP handshake did not complete in time."""

def outcome(exc):
  """The word for how a connection failed."""
  if isinstance(exc, ConnectTimeout):
    return "connect-timeout"
  if isinstance(exc, ConnectionRefusedError):
    return "refused"
  if isinstance(exc, ConnectionResetError):
    return "reset"
  if isinstance(exc, (socket.timeout, TimeoutError)):
    return "timeout"
  if isinstance(exc, (ssl.SSLEOFError, ssl.SSLZeroReturnError, EOFError)):
    return "eof"
  return "error:" + type(exc).__name__

def context():
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  return ctx

def connect(target, sni, timeout, tls=True):
  """A TLS connection to `target` naming `sni` (a TCP one without
  `tls`)."""
  fam, addr, port = split(target)
  s = socket.socket(fam, socket.SOCK_STREAM)
  s.settimeout(timeout)
  try:
    try:
      s.connect((addr, port))
    except (socket.timeout, TimeoutError) as exc:
      # No handshake at all, told apart from an answer that never came.
      raise ConnectTimeout() from exc
    if not tls:
      return s
    return context().wrap_socket(s, server_hostname=sni)
  except BaseException:
    s.close()
    raise

def read_all(t):
  out = b""
  while True:
    chunk = t.recv(4096)
    if not chunk:
      return out
    out += chunk

def answered(protocol, sni, got):
  """Whether `got` is the server's answer naming `sni`."""
  if protocol == "echo":
    words = got.decode(errors="replace").split()
    return len(words) > 1 and words[1] == sni
  if protocol == "plain":
    return f"authority={sni}".encode() in got
  return f"sni={sni}".encode() in got

def request(protocol, sni, held=None):
  """A connection's one request; for a held `plain` one, `held` is
  "next" (kept alive) or "last" (closing)."""
  if protocol == "echo":
    return b"ping"
  if protocol == "plain":
    version, close = "1.0", ""
    if held is not None:
      version = "1.1"
      close = "Connection: close\r\n" if held == "last" else ""
    return (f"GET / HTTP/{version}\r\nHost: {sni}\r\n{close}\r\n"
            .encode())
  return b"GET / HTTP/1.0\r\n\r\n"

def read_response(t):
  """One HTTP response of a keep-alive connection: head and body."""
  got = b""
  while b"\r\n\r\n" not in got:
    chunk = t.recv(4096)
    if not chunk:
      raise EOFError
    got += chunk
  head, _, body = got.partition(b"\r\n\r\n")
  length = 0
  for line in head.split(b"\r\n")[1:]:
    name, _, value = line.partition(b":")
    if name.strip().lower() == b"content-length":
      length = int(value.strip())
  while len(body) < length:
    chunk = t.recv(4096)
    if not chunk:
      raise EOFError
    body += chunk
  return head + b"\r\n\r\n" + body

def one(target, sni, timeout, protocol="http"):
  """One connection: its outcome."""
  t = connect(target, sni, timeout, tls=protocol != "plain")
  try:
    t.sendall(request(protocol, sni))
    got = read_all(t)
  finally:
    t.close()
  return "ok" if answered(protocol, sni, got) else "answer"

class Load:
  """The threads and what they saw."""

  def __init__(self, args):
    self.args = args
    self.lock = threading.Lock()
    self.records = {t: [] for t in args.targets}
    self.held = {t: [] for t in args.targets}
    self.end = 0.0

  def worker(self, target):
    while time.time() < self.end:
      t0 = time.time()
      try:
        word = one(target, self.args.sni, self.args.timeout,
                   self.args.protocol)
      except Exception as exc:  # noqa: BLE001 - every end is a result
        word = outcome(exc)
      with self.lock:
        self.records[target].append((t0, word, time.time() - t0))
      if word != "ok":
        # A refused port answers at once: not a busy loop.
        time.sleep(max(0.02, self.args.pause))
      elif self.args.pause:
        time.sleep(self.args.pause)

  def keeper(self, target, t):
    """A held connection: bytes a tick, then the answer."""
    word = "ok"
    when = None
    echo = self.args.protocol == "echo"
    plain = self.args.protocol == "plain"
    sni = self.args.sni
    try:
      if not plain:
        t.sendall(b"hold" if echo else b"GET / HTTP/1.0\r\n")
      n = 0
      while time.time() < self.end:
        if echo:
          t.sendall(b"x")
          if t.recv(1) != b"x":
            raise EOFError
        elif plain:
          t.sendall(request("plain", sni, "next"))
          if not answered("plain", sni, read_response(t)):
            raise EOFError
        else:
          t.sendall(f"X-Held: {n}\r\n".encode())
        n += 1
        time.sleep(TICK)
      if echo:
        t.sendall(b"end")
      elif plain:
        t.sendall(request("plain", sni, "last"))
      else:
        t.sendall(b"\r\n")
      got = read_all(t)
      if not answered(self.args.protocol, self.args.sni, got):
        word = "answer"
    except Exception as exc:  # noqa: BLE001
      word, when = outcome(exc), time.time()
    finally:
      t.close()
    with self.lock:
      self.held[target].append({"end": word, "at": when})

  def run(self):
    keep = []
    for target in self.args.targets:
      for _ in range(self.args.held):
        try:
          keep.append((target, connect(
              target, self.args.sni, self.args.timeout,
              tls=self.args.protocol != "plain")))
        except Exception as exc:  # noqa: BLE001
          self.held[target].append({"end": "open:" + outcome(exc),
                                    "at": time.time()})
    start = time.time()
    self.end = start + self.args.seconds
    threads = [threading.Thread(target=self.keeper, args=k) for k in keep]
    threads += [threading.Thread(target=self.worker, args=(t,))
                for t in self.args.targets for _ in range(self.args.threads)]
    for th in threads:
      th.start()
    for th in threads:
      th.join()
    return start

def summary(records, held, start, end):
  """The JSON the caller reads."""
  out = {"start": start, "end": end, "targets": {}}
  for target, recs in records.items():
    counts = {}
    for _t, word, _d in recs:
      counts[word] = counts.get(word, 0) + 1
    fails = [(round(t, 3), w) for t, w, _d in recs if w != "ok"]
    oks = [d for _t, w, d in recs if w == "ok"]
    out["targets"][target] = {
      "counts": counts,
      "failed": len(fails),
      "first_fail": fails[0][0] if fails else None,
      "last_fail": fails[-1][0] if fails else None,
      "fails": fails[:10] + (fails[-5:] if len(fails) > 15 else []),
      "max_ok_s": round(max(oks), 3) if oks else None,
      "held": held[target],
    }
  return out

def main():
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("seconds", type=float)
  ap.add_argument("sni")
  ap.add_argument("targets", nargs="+")
  ap.add_argument("--threads", type=int, default=2)
  ap.add_argument("--held", type=int, default=0)
  ap.add_argument("--timeout", type=float, default=30.0)
  ap.add_argument("--protocol", choices=("http", "echo", "plain"),
                  default="http")
  ap.add_argument("--pause", type=float, default=0.0)
  args = ap.parse_args()
  load = Load(args)
  start = load.run()
  print(json.dumps(summary(load.records, load.held, start, time.time())),
        flush=True)
  return 0

if __name__ == "__main__":
  sys.exit(main())
