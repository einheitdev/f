#!/usr/bin/env python3
"""Connections in a loop over a few source ports, for `proxy to`'s
TIME_WAIT checks (tests/system/test_l7_gateway.py, scenario `proxy`).

  proxy_loop.py <dst> <port> <count> <first-source-port> <ports>
      [--send TEXT] [--client-closes] [--kill-tw]

Each connection binds the next of `ports` source ports from
`first-source-port`, sends TEXT, and reads to the end (the far side
closes first) or, with --client-closes, half-closes after sending and
reads to the end (the client closes first). With --kill-tw the client's
own TIME_WAIT socket on the tuple is destroyed after each connection
(`ss -K`), so the next one can bind it whatever the timestamps. Prints
JSON: connections made, failures, the first failures' errors, the
seconds taken and the connections a second.
"""
import argparse
import json
import socket
import subprocess
import time


def one(dst, port, sport, text, client_closes):
  """One connection; None, or what went wrong."""
  fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
  s = socket.socket(fam, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.settimeout(3)
  try:
    s.bind(("::" if fam == socket.AF_INET6 else "0.0.0.0", sport))
    s.connect((dst, port))
    s.sendall(text.encode())
    if client_closes:
      s.shutdown(socket.SHUT_WR)
    got = b""
    while True:
      chunk = s.recv(65536)
      if not chunk:
        break
      got += chunk
    return None if (got or client_closes) else "nothing came back"
  except OSError as e:
    return f"{type(e).__name__}: {e}"
  finally:
    s.close()


def main():
  """Runs the loop and prints what it did."""
  ap = argparse.ArgumentParser()
  ap.add_argument("dst")
  ap.add_argument("port", type=int)
  ap.add_argument("count", type=int)
  ap.add_argument("first", type=int)
  ap.add_argument("ports", type=int)
  ap.add_argument("--send", default="GET / HTTP/1.0\r\nHost: x\r\n\r\n")
  ap.add_argument("--client-closes", action="store_true")
  ap.add_argument("--kill-tw", action="store_true")
  a = ap.parse_args()
  text = a.send.encode().decode("unicode_escape")
  errors = []
  t0 = time.monotonic()
  for i in range(a.count):
    sport = a.first + (i % a.ports)
    err = one(a.dst, a.port, sport, text, a.client_closes)
    if err:
      errors.append(err)
    if a.kill_tw:
      subprocess.run(["ss", "-K", "state", "time-wait",
                      f"( sport = :{sport} )"],
                     capture_output=True, check=False)
  took = time.monotonic() - t0
  print(json.dumps({"made": a.count - len(errors), "failed": len(errors),
                    "errors": errors[:5], "s": round(took, 3),
                    "per_s": round(a.count / took, 1)}))


if __name__ == "__main__":
  main()
