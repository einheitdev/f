#!/usr/bin/env python3
"""A proxy that reads no PROXY protocol header, and its client.

`tests/system/test_l7_gateway.py --only transparent` (`proxy to` an
upstream in `mode = transparent`): what such a proxy knows of a client
is the connection's own source, so this server says what it sees.

  peer_echo.py server <port> <address>...
    listens on each address (IPv4 or IPv6) at <port>; to each
    connection it writes one line, `peer=<ip> sport=<port> local=<ip>
    lport=<port>`, then echoes what it reads until the client closes.
    Prints `ready` once it listens.
  peer_echo.py client <dst> <port> [--source A] [--sport P] [--send S]
                      [--first F] [--timeout T]
    connects (from A and P where given), sends F (backslash escapes
    read, as an HTTP request a rule by name needs before the proxy is
    connected), reads the server's line, sends S, and reads F and S
    back; prints JSON: the line's fields, whether the echo came back,
    or how it failed.
"""
import argparse
import codecs
import json
import socket
import sys
import threading


def _family(addr):
  return socket.AF_INET6 if ":" in addr else socket.AF_INET


def _handle(conn, peer, local):
  try:
    conn.sendall(f"peer={peer[0]} sport={peer[1]} local={local[0]} "
                 f"lport={local[1]}\n".encode())
    while True:
      data = conn.recv(4096)
      if not data:
        break
      conn.sendall(data)
  except OSError:
    pass
  finally:
    conn.close()


def _serve(sock):
  while True:
    try:
      conn, peer = sock.accept()
    except OSError:
      return
    threading.Thread(target=_handle,
                     args=(conn, peer, conn.getsockname()),
                     daemon=True).start()


def run_server(port, addresses):
  """Serves on every address until killed."""
  socks = []
  for addr in addresses:
    s = socket.socket(_family(addr), socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(256)
    socks.append(s)
  for s in socks:
    threading.Thread(target=_serve, args=(s,), daemon=True).start()
  print("ready", flush=True)
  threading.Event().wait()


def parse_line(line):
  """The server's line as a dict of its fields."""
  return dict(w.split("=", 1) for w in line.split() if "=" in w)


def run_client(a):
  """One connection; its outcome as a dict."""
  out = {}
  s = socket.socket(_family(a.dst), socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.settimeout(a.timeout)
  try:
    if a.source or a.sport:
      s.bind((a.source or ("::" if ":" in a.dst else "0.0.0.0"), a.sport))
    s.connect((a.dst, a.port))
    out["own_sport"] = s.getsockname()[1]
    first = b""
    if a.first:
      first = codecs.decode(a.first, "unicode_escape").encode()
    if first:
      s.sendall(first)
    buf = b""
    while b"\n" not in buf:
      data = s.recv(4096)
      if not data:
        break
      buf += data
    line, _, rest = buf.partition(b"\n")
    out.update(parse_line(line.decode(errors="replace")))
    if a.send or first:
      want = first + a.send.encode()
      if a.send:
        s.sendall(a.send.encode())
      got = rest
      while len(got) < len(want):
        data = s.recv(4096)
        if not data:
          break
        got += data
      out["echo"] = got == want
    out["ok"] = "peer" in out
  except OSError as e:
    out["ok"] = False
    out["error"] = f"{type(e).__name__}: {e}"
  finally:
    s.close()
  return out


def main():
  """The command line."""
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  sub = ap.add_subparsers(dest="cmd", required=True)
  sv = sub.add_parser("server")
  sv.add_argument("port", type=int)
  sv.add_argument("addresses", nargs="+")
  cl = sub.add_parser("client")
  cl.add_argument("dst")
  cl.add_argument("port", type=int)
  cl.add_argument("--source", default="")
  cl.add_argument("--sport", type=int, default=0)
  cl.add_argument("--send", default="")
  cl.add_argument("--first", default="")
  cl.add_argument("--timeout", type=float, default=4.0)
  a = ap.parse_args()
  if a.cmd == "server":
    run_server(a.port, a.addresses)
    return 0
  print(json.dumps(run_client(a)), flush=True)
  return 0


if __name__ == "__main__":
  sys.exit(main())
