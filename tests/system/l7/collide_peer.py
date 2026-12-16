#!/usr/bin/env python3
"""Pairs of connections on one source port through a masquerade
(`test_l7_gateway.py`'s `natmove`).

  collide_peer.py pairs <dst> <port> <src-a> <src-b> --first-port P
                        --pairs N [--pings K]
    N pairs of connections to the echo server at <dst> <port>
    (`held_peer.py echo`), pair i both from source port P + i: the
    first from <src-a>, opened first, which the masquerade gives its
    own port, and the second from <src-b>, which it moves to another.
    Each is checked once with a ping. Prints a JSON line (`ready`, and
    each connection's end so far), then reads commands from stdin, one
    a line:
      close   the first of every pair closed cleanly (a FIN each way,
              and its echo's EOF read); prints a JSON line.
      ping    K pings on the second of every pair; prints a JSON line,
              how each ended (`ok`, `reset`, `stalled`, `eof`, ...),
              and exits.

The standard library only.
"""
import argparse
import json
import socket
import sys

# A ping not back within this long counts as stalled: a segment lost
# comes again after TCP's retransmission timeout (200 ms at first).
PING_WAIT_S = 2.0

def connect(dst, port, src, sport):
  """A connection to `dst`:`port` from `src`:`sport`."""
  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((src, sport))
  s.settimeout(5)
  s.connect((dst, port))
  return s

def ping(s, msg):
  """One ping and its echo: `ok`, or how the connection ended."""
  s.settimeout(PING_WAIT_S)
  try:
    s.sendall(msg)
    back = b""
    while len(back) < len(msg):
      chunk = s.recv(len(msg) - len(back))
      if not chunk:
        return "eof"
      back += chunk
  except ConnectionResetError:
    return "reset"
  except socket.timeout:
    return "stalled"
  except OSError as e:
    return type(e).__name__
  return "ok" if back == msg else "garbled"

def close_clean(s):
  """Closes `s` with a FIN, after the other end's: `ok`, or how it
  ended."""
  try:
    s.shutdown(socket.SHUT_WR)
    s.settimeout(PING_WAIT_S)
    while s.recv(4096):
      pass
  except OSError as e:
    return type(e).__name__
  finally:
    s.close()
  return "ok"

def tally(ends):
  """How many of `ends` ended each way."""
  out = {}
  for e in ends:
    out[e] = out.get(e, 0) + 1
  return out

def run_pairs(a):
  """The `pairs` client."""
  firsts, seconds = [], []
  opened = []
  for i in range(a.pairs):
    sport = a.first_port + i
    for src, group in ((a.src_a, firsts), (a.src_b, seconds)):
      try:
        s = connect(a.dst, a.port, src, sport)
        end = ping(s, f"open {src} {sport}\n".encode())
      except OSError as e:
        s, end = None, type(e).__name__
      group.append(s)
      opened.append(end)
  print(json.dumps({"ready": True, "opened": tally(opened)}), flush=True)
  for line in sys.stdin:
    cmd = line.strip()
    if cmd == "close":
      ends = [close_clean(s) if s is not None else "none" for s in firsts]
      print(json.dumps({"closed": tally(ends)}), flush=True)
    elif cmd == "ping":
      ends = []
      for i, s in enumerate(seconds):
        end = "none" if s is None else "ok"
        for k in range(a.pings):
          if end != "ok":
            break
          end = ping(s, f"ping {i} {k}\n".encode())
        ends.append(end)
      print(json.dumps({"pinged": tally(ends), "ends": ends}), flush=True)
      return 0
  return 1

def main():
  """Parses the arguments and runs the client."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  sub = ap.add_subparsers(dest="cmd", required=True)
  p = sub.add_parser("pairs")
  p.add_argument("dst")
  p.add_argument("port", type=int)
  p.add_argument("src_a")
  p.add_argument("src_b")
  p.add_argument("--first-port", type=int, required=True)
  p.add_argument("--pairs", type=int, required=True)
  p.add_argument("--pings", type=int, default=3)
  a = ap.parse_args()
  return run_pairs(a)

if __name__ == "__main__":
  sys.exit(main())
