#!/usr/bin/env python3
"""A connection flood beside held connections, for a Gateway listener.

  gw_flood.py serve <port>
    The backend: IPv4 and IPv6 on <port>. Each connection sends a TLS
    record (a ClientHello, as the Gateway routes it) and one mode byte
    in the same write: the server answers `ok\\n`, then on `Q` closes
    (the server ends first, so the client keeps no TIME_WAIT and its
    ports last), on `E` echoes every byte until the client ends.
    Prints `ready` once it listens.

  gw_flood.py run <seconds> <sni> <target>... --rate R [--procs P]
                  [--held N] [--tick S] [--sources A,B,...]
    R new connections a second in all, open loop (each started on its
    schedule whether those before ended or not), spread over the
    targets and over P processes: the hello, `Q`, the answer read to
    its end. Beside them, N connections per target opened first and
    kept for the whole run (`E`), each sending eight bytes every tick
    and timing their echo. `--sources` binds IPv4 flood connections to
    these addresses in turn.

Prints JSON: the flood's outcomes and times (connect and whole, in
ms), and per held connection how it ended and the latency of its
bytes (p50, p99, max, and how many waited a second or more).

Everything is the standard library; one process of asyncio per P.
"""
import argparse
import asyncio
import json
import multiprocessing
import os
import resource
import socket
import ssl
import struct
import sys
import threading
import time

TLS_HEADER = 5
MODE_QUICK = b"Q"
MODE_ECHO = b"E"
ANSWER = b"ok\n"
# A connection's whole life in the flood at most.
FLOOD_TIMEOUT_S = 10.0
# Started and not ended, per process, before more are skipped: the
# load generator's own bound, said in the outcomes.
IN_FLIGHT_MAX = 4000

def split(target):
  """`addr:port` or `[addr6]:port`: (family, addr, port)."""
  host, _, port = target.rpartition(":")
  if host.startswith("["):
    return socket.AF_INET6, host[1:-1], int(port)
  return socket.AF_INET, host, int(port)

def hello(sni):
  """A real ClientHello naming `sni`, as Python's ssl sends it."""
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
  obj = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
  try:
    obj.do_handshake()
  except ssl.SSLWantReadError:
    pass
  return outgoing.read()

def record_length(header):
  """The length of the TLS record `header` (five bytes) opens."""
  if len(header) != TLS_HEADER:
    raise ValueError("short header")
  return struct.unpack("!H", header[3:5])[0]

def outcome(exc):
  """The word for how a connection failed."""
  if isinstance(exc, ConnectionRefusedError):
    return "refused"
  if isinstance(exc, ConnectionResetError):
    return "reset"
  if isinstance(exc, (asyncio.TimeoutError, socket.timeout, TimeoutError)):
    return "timeout"
  if isinstance(exc, (asyncio.IncompleteReadError, EOFError)):
    return "eof"
  if isinstance(exc, OSError) and exc.errno is not None:
    return "error:" + (os.strerror(exc.errno).split()[0].lower())
  return "error:" + type(exc).__name__

def percentiles(values):
  """p50, p99 and the max of `values` (ms, rounded), {} for none."""
  if not values:
    return {}
  s = sorted(values)

  def at(q):
    return s[min(len(s) - 1, int(q * len(s)))]
  return {"n": len(s), "p50": round(at(0.50), 2), "p99": round(at(0.99), 2),
          "max": round(s[-1], 2)}

# --- the backend ---------------------------------------------------------

async def serve_one(reader, writer):
  """One connection: the hello, its mode, the answer, then the mode's."""
  try:
    header = await reader.readexactly(TLS_HEADER)
    await reader.readexactly(record_length(header))
    mode = await reader.readexactly(1)
    writer.write(ANSWER)
    await writer.drain()
    if mode == MODE_ECHO:
      while True:
        data = await reader.read(4096)
        if not data:
          break
        writer.write(data)
        await writer.drain()
  except (OSError, asyncio.IncompleteReadError, ValueError):
    pass
  finally:
    writer.close()

async def serve(port):
  """Both families on `port`, until killed."""
  servers = [
      await asyncio.start_server(serve_one, "0.0.0.0", port, backlog=4096,
                                 reuse_address=True),
      await asyncio.start_server(serve_one, "::", port, backlog=4096,
                                 reuse_address=True,
                                 family=socket.AF_INET6),
  ]
  print("ready", flush=True)
  await asyncio.gather(*(s.serve_forever() for s in servers))

# --- the flood -----------------------------------------------------------

async def flood_one(target, data, source, records):
  """One flood connection: its outcome and times appended to
  `records` as (outcome, connect ms, whole ms)."""
  fam, addr, port = split(target)
  t0 = time.monotonic()
  t_conn = None
  writer = None
  word = "ok"
  try:
    async with asyncio.timeout(FLOOD_TIMEOUT_S):
      local = (source, 0) if source and fam == socket.AF_INET else None
      reader, writer = await asyncio.open_connection(
          addr, port, family=fam, local_addr=local)
      t_conn = time.monotonic()
      writer.write(data + MODE_QUICK)
      got = await reader.read(64)
      if got != ANSWER:
        word = "eof" if not got else "answer"
      elif await reader.read(64):
        word = "answer"
  except Exception as exc:  # noqa: BLE001 - every end is a result
    word = outcome(exc)
  finally:
    if writer is not None:
      writer.close()
  t1 = time.monotonic()
  records.append((word, None if t_conn is None else (t_conn - t0) * 1e3,
                  (t1 - t0) * 1e3))

async def flood(args, share, start_at, index):
  """`share` connections a second from `start_at` (time.time()) for
  the run, open loop: its records."""
  data = hello(args.sni)
  records = []
  tasks = set()
  sources = args.sources or [None]
  interval = 1.0 / share
  t_start = time.monotonic() + max(0.0, start_at - time.time())
  n = 0
  # Each process starts at its own fraction of the interval, so the
  # processes together send evenly.
  offset = interval * index / max(1, args.procs)
  while True:
    due = t_start + offset + n * interval
    if due - t_start >= args.seconds:
      break
    wait = due - time.monotonic()
    if wait > 0:
      await asyncio.sleep(wait)
    target = args.targets[n % len(args.targets)]
    source = sources[(n // len(args.targets)) % len(sources)]
    n += 1
    if len(tasks) >= IN_FLIGHT_MAX:
      records.append(("skipped", None, 0.0))
      continue
    t = asyncio.create_task(flood_one(target, data, source, records))
    tasks.add(t)
    t.add_done_callback(tasks.discard)
  if tasks:
    await asyncio.wait(tasks)
  return records

def flood_process(args, share, start_at, index, queue):
  """A flood process: its records onto `queue`."""
  queue.put(asyncio.run(flood(args, share, start_at, index)))

# --- the held connections ------------------------------------------------

class Held:
  """A connection kept open for the run, its bytes timed."""

  def __init__(self, target, data, tick, timeout):
    self.target = target
    self.data = data
    self.tick = tick
    self.timeout = timeout
    self.rtts = []
    self.end = "ok"
    self.at = None
    self.sock = None

  def open(self):
    """Connected, the hello sent, the answer read."""
    fam, addr, port = split(self.target)
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(self.timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.connect((addr, port))
    s.sendall(self.data + MODE_ECHO)
    got = b""
    while len(got) < len(ANSWER):
      chunk = s.recv(len(ANSWER) - len(got))
      if not chunk:
        raise EOFError
      got += chunk
    if got != ANSWER:
      raise EOFError
    self.sock = s

  def run(self, end):
    """Eight bytes a tick until `end` (time.time()), each echo timed."""
    try:
      while time.time() < end:
        t0 = time.monotonic()
        self.sock.sendall(struct.pack("!d", t0))
        got = b""
        while len(got) < 8:
          chunk = self.sock.recv(8 - len(got))
          if not chunk:
            raise EOFError
          got += chunk
        self.rtts.append((time.monotonic() - t0) * 1e3)
        time.sleep(self.tick)
    except Exception as exc:  # noqa: BLE001
      self.end, self.at = outcome(exc), time.time()
    finally:
      self.sock.close()

  def summary(self):
    """How it ended and its bytes' latency."""
    out = {"target": self.target, "end": self.end, "at": self.at,
           "rtt_ms": percentiles(self.rtts),
           "over_1s": sum(1 for r in self.rtts if r >= 1000.0)}
    return out

# --- the run -------------------------------------------------------------

def summarise(records, seconds, rate):
  """The flood's records as the JSON says them."""
  counts = {}
  for word, _c, _w in records:
    counts[word] = counts.get(word, 0) + 1
  ok = [w for word, _c, w in records if word == "ok"]
  conn = [c for _word, c, _w in records if c is not None]
  return {"rate": rate, "seconds": seconds, "attempted": len(records),
          "counts": counts, "ok_per_s": round(len(ok) / seconds, 1),
          "connect_ms": percentiles(conn), "whole_ms": percentiles(ok)}

def run(args):
  """The held connections, the flood beside them: the JSON."""
  data = hello(args.sni)
  held = []
  for target in args.targets:
    for _ in range(args.held):
      h = Held(target, data, args.tick, args.held_timeout)
      try:
        h.open()
      except Exception as exc:  # noqa: BLE001
        h.end, h.at = "open:" + outcome(exc), time.time()
      held.append(h)
  start = time.time() + 0.5
  end = start + args.seconds
  threads = [threading.Thread(target=h.run, args=(end,))
             for h in held if h.sock is not None]
  for th in threads:
    th.start()
  records = []
  if args.rate > 0:
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    share = args.rate / args.procs
    procs = [ctx.Process(target=flood_process,
                         args=(args, share, start, i, queue))
             for i in range(args.procs)]
    for p in procs:
      p.start()
    for _ in procs:
      records += queue.get()
    for p in procs:
      p.join()
  for th in threads:
    th.join()
  return {"start": start, "end": time.time(),
          "flood": summarise(records, args.seconds, args.rate),
          "held": [h.summary() for h in held]}

def main():
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  sub = ap.add_subparsers(dest="cmd", required=True)
  s = sub.add_parser("serve")
  s.add_argument("port", type=int)
  r = sub.add_parser("run")
  r.add_argument("seconds", type=float)
  r.add_argument("sni")
  r.add_argument("targets", nargs="+")
  r.add_argument("--rate", type=float, default=100.0)
  r.add_argument("--procs", type=int, default=4)
  r.add_argument("--held", type=int, default=1)
  r.add_argument("--tick", type=float, default=0.1)
  r.add_argument("--held-timeout", type=float, default=30.0)
  r.add_argument("--sources", type=lambda v: [a for a in v.split(",") if a],
                 default=[])
  args = ap.parse_args()
  # Thousands of sockets at once, in both roles.
  _soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
  resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
  if args.cmd == "serve":
    asyncio.run(serve(args.port))
    return 0
  print(json.dumps(run(args)), flush=True)
  return 0

if __name__ == "__main__":
  sys.exit(main())
