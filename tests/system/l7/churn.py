#!/usr/bin/env python3
"""Short connections by the thousand: a refused name beside an allowed
one, to one server, on a narrow range of client ports.

  churn.py server <port> <bad-name> <counts> [--procs N] [--threads M]
                  [--answer B] [--stream]
    reads each connection's ClientHello, answers B bytes (4096: a few
    segments) and closes its side first (a FIN, as a web server's
    close sends), then reads what else the client sends until the
    client closes. --stream: the first 1,024 bytes of the answer, then
    the rest and the FIN once the client's own bytes come in. N
    processes on one SO_REUSEPORT port, M threads each. Every second
    it writes <counts>: how many hellos naming <bad-name> it read
    (`bad_read`) and how many others (`ok_read`). Prints `ready` once
    listening.
  churn.py client <dst> <port> <ok-name> <bad-name> --seconds S
                  [--procs N] [--threads M] [--bad-share F] [--stream]
    N processes of M threads, each opening a connection, sending a
    ClientHello for <bad-name> (a share F of them) or <ok-name>,
    reading the answer to its end and closing, again and again for S
    seconds. --stream: once the answer begins, 16 bytes at a time
    sent while it reads the rest (against a --stream server), so the
    client's segments go through while the server's FIN does. Prints
    JSON: per name how many were sent, answered (any byte back), reset
    or timed out, and the first answered refused connections' local
    ports and times
    (`leaks`, at most 50).

The client ports come from the client's namespace's
`net.ipv4.ip_local_port_range`, so a narrow range there makes every
4-tuple carry connection after connection: what a busy client does to
a busy server's tuples within seconds. The bench sets it in the pod's
namespace, never on the host. `--stream` puts the client's own
segments on one CPU while the server's FIN is on another, so that the
flow's close marks, which each side's segments write, are written at
the same moment.

Everything is the standard library.
"""
import argparse
import json
import multiprocessing
import os
import random
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# pylint: disable=wrong-import-position
import l7_peers  # noqa: E402

def read_record(conn):
  """The first TLS record `conn` sends (header and body), or what came
  before it closed."""
  data = b""
  want = 5
  while len(data) < want:
    part = conn.recv(want - len(data))
    if not part:
      break
    data += part
    if len(data) == 5:
      want = 5 + struct.unpack("!H", data[3:5])[0]
  return data

def drain(conn):
  """Reads `conn` until the client closes it (or resets it)."""
  while conn.recv(4096):
    pass

def serve_thread(sock, bad, counts, lock, answer, stream):
  """Accepts and answers until the process ends."""
  while True:
    try:
      conn, _ = sock.accept()
    except OSError:
      continue
    try:
      conn.settimeout(5)
      conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      hello = read_record(conn)
      kind = "bad_read" if bad in hello else "ok_read"
      if len(hello) > 5:
        with lock:
          counts[kind] += 1
        if stream:
          conn.sendall(answer[:1024])
          conn.recv(16)
          conn.sendall(answer[1024:])
        else:
          conn.sendall(answer)
        conn.shutdown(socket.SHUT_WR)
        drain(conn)
    except OSError:
      pass
    finally:
      conn.close()

def serve_proc(port, bad, path, threads, answer, stream):
  """One server process: its own listener on the shared port."""
  socks = []
  for family, addr in ((socket.AF_INET, "0.0.0.0"),
                       (socket.AF_INET6, "::")):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    if family == socket.AF_INET6:
      s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port))
    s.listen(4096)
    socks.append(s)
  counts = {"bad_read": 0, "ok_read": 0}
  lock = threading.Lock()
  for s in socks:
    for _ in range(threads):
      threading.Thread(target=serve_thread,
                       args=(s, bad, counts, lock, answer, stream),
                       daemon=True).start()
  while True:
    with lock:
      snap = dict(counts)
    tmp = f"{path}.{os.getpid()}"
    with open(tmp + ".tmp", "w", encoding="utf-8") as f:
      json.dump(snap, f)
    os.replace(tmp + ".tmp", tmp)
    time.sleep(1)

def run_server(a):
  """The server's processes; `ready` once each listens."""
  procs = []
  for _ in range(a.procs):
    p = multiprocessing.Process(
        target=serve_proc, args=(a.port, a.bad_name.encode(), a.counts,
                                 a.threads, b"a" * a.answer, a.stream),
        daemon=True)
    p.start()
    procs.append(p)
  time.sleep(0.5)
  print("ready", flush=True)
  for p in procs:
    p.join()

def server_counts(path):
  """The server's counts so far, summed over its processes."""
  out = {"bad_read": 0, "ok_read": 0}
  d = os.path.dirname(path) or "."
  base = os.path.basename(path) + "."
  for name in os.listdir(d):
    if name.startswith(base) and not name.endswith(".tmp"):
      try:
        with open(os.path.join(d, name), encoding="utf-8") as f:
          got = json.load(f)
      except (OSError, ValueError):
        continue
      for k in out:
        out[k] += got.get(k, 0)
  return out

def one(dst, port, hello, stream):
  """One connection: (how it ended, its local port)."""
  family = socket.AF_INET6 if ":" in dst else socket.AF_INET
  s = socket.socket(family, socket.SOCK_STREAM)
  s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
  s.settimeout(5)
  lport = 0
  try:
    s.connect((dst, port))
    lport = s.getsockname()[1]
    s.sendall(hello)
    got = s.recv(65536)
    while got and stream:
      s.send(b"t" * 16)
      try:
        part = s.recv(65536, socket.MSG_DONTWAIT)
      except BlockingIOError:
        continue
      if not part:
        break
      got += part
    while got and not stream:
      part = s.recv(65536)
      if not part:
        break
      got += part
    return ("answered" if got else "eof"), lport
  except ConnectionResetError:
    return "reset", lport
  except BrokenPipeError:
    return "reset", lport
  except socket.timeout:
    return "timeout", lport
  except OSError as e:
    return ("noport" if e.errno == 99 else "error"), lport
  finally:
    s.close()

def client_proc(a, hellos, out):
  """One client process: its threads' tallies, put on `out`."""
  end = time.monotonic() + a.seconds
  tally = {n: {} for n in ("ok", "bad")}
  leaks = []
  lock = threading.Lock()

  def loop(seed):
    rnd = random.Random(seed)
    mine = {n: {} for n in ("ok", "bad")}
    while time.monotonic() < end:
      name = "bad" if rnd.random() < a.bad_share else "ok"
      how, lport = one(a.dst, a.port, hellos[name], a.stream)
      mine[name][how] = mine[name].get(how, 0) + 1
      if name == "bad" and how == "answered":
        with lock:
          leaks.append({"port": lport, "t": time.time()})
    with lock:
      for n, d in mine.items():
        for k, v in d.items():
          tally[n][k] = tally[n].get(k, 0) + v

  threads = [threading.Thread(target=loop, args=(os.getpid() * 1000 + i,))
             for i in range(a.threads)]
  for t in threads:
    t.start()
  for t in threads:
    t.join()
  out.put({"tally": tally, "leaks": leaks})

def run_client(a):
  """The client's processes; their tallies summed, as JSON."""
  hellos = {"ok": l7_peers.client_hello(a.ok_name)[0],
            "bad": l7_peers.client_hello(a.bad_name)[0]}
  q = multiprocessing.Queue()
  procs = [multiprocessing.Process(target=client_proc, args=(a, hellos, q))
           for _ in range(a.procs)]
  for p in procs:
    p.start()
  res = [q.get() for _ in procs]
  for p in procs:
    p.join()
  tally = {"ok": {}, "bad": {}}
  leaks = []
  for r in res:
    leaks += r["leaks"]
    for n, d in r["tally"].items():
      for k, v in d.items():
        tally[n][k] = tally[n].get(k, 0) + v
  for d in tally.values():
    d["sent"] = sum(d.values())
  print(json.dumps({"ok": tally["ok"], "bad": tally["bad"],
                    "leaks": sorted(leaks, key=lambda x: x["t"])[:50]}))

def main(argv):
  """Parses the mode and runs it."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  sub = ap.add_subparsers(dest="mode", required=True)
  s = sub.add_parser("server")
  s.add_argument("port", type=int)
  s.add_argument("bad_name")
  s.add_argument("counts")
  s.add_argument("--procs", type=int, default=4)
  s.add_argument("--threads", type=int, default=16)
  s.add_argument("--answer", type=int, default=4096)
  s.add_argument("--stream", action="store_true")
  c = sub.add_parser("client")
  c.add_argument("dst")
  c.add_argument("port", type=int)
  c.add_argument("ok_name")
  c.add_argument("bad_name")
  c.add_argument("--seconds", type=float, required=True)
  c.add_argument("--procs", type=int, default=4)
  c.add_argument("--threads", type=int, default=8)
  c.add_argument("--bad-share", type=float, default=0.5)
  c.add_argument("--stream", action="store_true")
  a = ap.parse_args(argv)
  if a.mode == "server":
    run_server(a)
  else:
    run_client(a)
  return 0

if __name__ == "__main__":
  sys.exit(main(sys.argv[1:]))
