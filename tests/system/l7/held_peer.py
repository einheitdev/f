#!/usr/bin/env python3
"""Long-lived held connections across a reload (`test_l7_gateway.py`'s
`decided`, `test_l7_endpoints.py`'s `decided`).

  held_peer.py echo <port>
    an echo server on <port>, IPv4 and IPv6: every byte a connection
    sends comes back, until it closes. Prints `ready` once listening.
  held_peer.py hold <dst> <port> <name>[,<name>...] --conns N
                    --seconds S --interval MS
    N connections a name, each opened with a real ClientHello for the
    name (`l7_peers.client_hello`) and kept: once every hello has come
    back (each connection decided and allowed), it prints `ready` and
    then, every MS milliseconds for S seconds, sends a ping on each
    connection and waits for it to come back. Prints JSON: per name,
    the connections that came back to the end (`alive`), and those that
    stopped (`stalled`: a ping not back within its wait, `reset`, `eof`),
    with when the first stopped, and the slowest ping that came back
    (`max_ms`).
  held_peer.py denied <dst> <port> <name> <src> --seconds S
    one connection from <src>, an address no interface of the namespace
    has (raw sockets, as attack.py's client: the namespace's stack never
    answers the server, so the connection outlives a RST), opened with
    the ClientHello of <name> and then, every 200 ms for S seconds, a
    data segment past the hello carrying `DENIED-PING`, whatever came
    back. Prints `ready` after the hello, and JSON at the end. Whether
    any ping reached the server is the server side's to say (a capture).

The standard library and the sibling scripts only.
"""
import argparse
import json
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack  # noqa: E402  pylint: disable=wrong-import-position
import l7_peers  # noqa: E402  pylint: disable=wrong-import-position

# What a ping that is not back within this long counts as: stalled. A
# dropped segment comes again after TCP's retransmission timeout (200
# ms at first), so a passing flow's ping is back well within it.
PING_WAIT_S = 1.5
DENIED_MARK = b"DENIED-PING"


def run_echo(port):
  """The echo server, until killed."""
  def handle(conn):
    try:
      while True:
        data = conn.recv(65536)
        if not data:
          break
        conn.sendall(data)
    except OSError:
      pass
    finally:
      conn.close()

  for s in l7_peers.listeners(port):
    threading.Thread(target=l7_peers.serve, args=(s, lambda c, _: handle(c)),
                     daemon=True).start()
  print("ready", flush=True)
  while True:
    time.sleep(3600)


def recv_exact(s, n):
  """`n` bytes from `s`, or what came before it closed."""
  out = b""
  while len(out) < n:
    chunk = s.recv(n - len(out))
    if not chunk:
      break
    out += chunk
  return out


class Held:
  """One held connection and how it is doing."""

  def __init__(self, name):
    self.name = name
    self.end = None
    self.at = None
    self.rounds = 0
    self.s = None
    # The slowest ping that came back, in ms: a stall short of a stop.
    self.max_ms = 0.0

  def open(self, dst, port):
    """Connects, sends the hello in two segments, and waits for it to
    come back: the connection decided and allowed."""
    hello, *_ = l7_peers.client_hello(self.name)
    try:
      self.s = l7_peers.connect(dst, port)
      l7_peers.send_cut(self.s, hello, 2, 2)
      self.s.settimeout(5)
      back = recv_exact(self.s, len(hello))
    except OSError as e:
      self.stop(type(e).__name__)
      return
    if back != hello:
      self.stop("refused" if not back else "garbled")

  def stop(self, end):
    """Marks the connection stopped, by `end`."""
    if self.end is None:
      self.end = end
      self.at = time.time()

  def ping(self, k):
    """One ping and its echo; False once the connection stopped."""
    if self.end is not None:
      return False
    msg = f"ping {self.name} {k:06d}\n".encode()
    self.s.settimeout(PING_WAIT_S)
    t0 = time.monotonic()
    try:
      self.s.sendall(msg)
      back = recv_exact(self.s, len(msg))
    except ConnectionResetError:
      self.stop("reset")
      return False
    except socket.timeout:
      self.stop("stalled")
      return False
    except OSError as e:
      self.stop(type(e).__name__)
      return False
    if len(back) < len(msg):
      self.stop("eof")
      return False
    self.rounds += 1
    self.max_ms = max(self.max_ms, (time.monotonic() - t0) * 1000)
    return True


def run_hold(a):
  """The `hold` client."""
  names = a.names.split(",")
  conns = []
  for name in names:
    for _ in range(a.conns):
      c = Held(name)
      c.open(a.dst, a.port)
      conns.append(c)
  opened = {n: sum(1 for c in conns if c.name == n and c.end is None)
            for n in names}
  print("ready " + json.dumps(opened), flush=True)
  until = time.monotonic() + a.seconds
  k = 0
  while time.monotonic() < until:
    t0 = time.monotonic()
    threads = [threading.Thread(target=c.ping, args=(k,)) for c in conns]
    for t in threads:
      t.start()
    for t in threads:
      t.join()
    k += 1
    time.sleep(max(0.0, a.interval / 1000 - (time.monotonic() - t0)))
  out = {}
  for name in names:
    mine = [c for c in conns if c.name == name]
    ends = {}
    for c in mine:
      if c.end is not None:
        ends[c.end] = ends.get(c.end, 0) + 1
    stopped = [c.at for c in mine if c.at is not None]
    out[name] = {"conns": len(mine),
                 "alive": sum(1 for c in mine if c.end is None),
                 "ends": ends, "rounds": k,
                 "max_ms": round(max((c.max_ms for c in mine), default=0), 1),
                 "first_stop": round(min(stopped), 3) if stopped else None}
  for c in conns:
    if c.s is not None:
      c.s.close()
  print(json.dumps(out))


def run_denied(a):
  """The `denied` client."""
  hello, *_ = l7_peers.client_hello(a.name)
  tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
  rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                     socket.htons(attack.ETH_P_IP))
  rx.bind((os.environ.get("ATTACK_IF", "cl0"), 0))
  c = attack.Conn(tx, rx, a.src, a.dst, a.port)
  if not c.handshake():
    print(json.dumps({"error": "no SYN-ACK"}))
    return 1
  cut = 1400
  for off in range(0, len(hello), cut):
    c.data(off, hello[off:off + cut])
  c.poll(1.0)
  print("ready", flush=True)
  sent = 0
  off = len(hello)
  until = time.monotonic() + a.seconds
  while time.monotonic() < until:
    payload = DENIED_MARK + f" {sent:06d}\n".encode()
    c.data(off, payload)
    off += len(payload)
    sent += 1
    c.poll(0.2)
  print(json.dumps({"sport": c.sport, "sent": sent, "rst": c.rst}))
  return 0


def main():
  """Dispatches on the first argument."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  sub = ap.add_subparsers(dest="cmd", required=True)
  e = sub.add_parser("echo")
  e.add_argument("port", type=int)
  h = sub.add_parser("hold")
  h.add_argument("dst")
  h.add_argument("port", type=int)
  h.add_argument("names")
  h.add_argument("--conns", type=int, default=4)
  h.add_argument("--seconds", type=float, default=8.0)
  h.add_argument("--interval", type=float, default=200.0)
  d = sub.add_parser("denied")
  d.add_argument("dst")
  d.add_argument("port", type=int)
  d.add_argument("name")
  d.add_argument("src")
  d.add_argument("--seconds", type=float, default=8.0)
  a = ap.parse_args()
  if a.cmd == "echo":
    run_echo(a.port)
    return 0
  if a.cmd == "hold":
    run_hold(a)
    return 0
  return run_denied(a)


if __name__ == "__main__":
  sys.exit(main())
