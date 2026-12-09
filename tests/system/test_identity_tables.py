#!/usr/bin/env python3
"""Pod churn is a map write: identities and selectors on a live datapath.

RELEASE_GAP_MAP.md IV-A1/IV-A2. The real fd, on a veth, in a network
namespace, enforcing a NetworkPolicy-shaped rule compiled once:

  allow if ident(pkt.src_ip, ipcache) in sel_frontend
       and ident(pkt.dst_ip, ipcache) in sel_api
       and pkt.proto == tcp and pkt.dst_port == 80
  default drop

and from then on driven only through fd's control socket. Nothing is
recompiled or reloaded between a write and the connection that proves
it, and each check also asserts that the XDP program attached to the
interface is the same program it was at the start:

  0. a client the ipcache does not know is world, and is dropped;
  1. the client is given an identity no selector holds: dropped;
  2. that identity is added to sel_frontend: the connection succeeds;
  3. the client's address is relabelled in the ipcache to an identity
     outside the selector, as an agent does on pod churn: dropped;
  4. relabelled back: it passes again;
  5. an fd restart keeps the identities (the file has them);
  6. a batch that brings a new identity into the selector and moves the
     client onto it, in that order, passes;
  9. with --cli, the same relabel typed at einheit-f, and identity 0
     refused with a non-zero exit.

Then the cost: a single-entry write, a batched write of many entries
into one table, a two-table batch, and a single write as the ipcache
grows -- the file is rewritten whole on every write, so that is the
curve that decides whether a 10,000-pod node can be written per event.

The peer is a second namespace, so the connection really crosses the
veth and meets XDP on ingress. Neighbours are static, so no ARP has to
pass a `default drop`. fd's bpffs is a private mount under the test's
own scratch directory. Needs root.
"""

import argparse
import json
import os
import pathlib
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

import zmq

FD = None
FWL = None
CLI = ""
NS = "fidn"
PEER = "fidnp"
SERVER = "10.78.0.1"
CLIENT = "10.78.0.2"
OPS = {"add": 19, "del": 20, "replace": 21, "list": 22, "reload": 23,
       "batch": 24}
PINS = pathlib.Path("/run/f/table-pins.json")

POLICY = """table ipcache {{
  kind = cidr4
  value = ident
  max = 65536
  source = "{work}/ipcache.txt"
  writable = true
}}

table sel_frontend {{
  kind = ident
  max = 1024
  source = "{work}/sel_frontend.txt"
  writable = true
}}

table sel_api {{
  kind = ident
  max = 1024
  source = "{work}/sel_api.txt"
  writable = true
}}

zone pods = [vt0]

@xdp(pods)
""" + (
    # One rule, one line: FWL's Tier 1 is line-oriented.
    "allow if ident(pkt.src_ip, ipcache) in sel_frontend"
    " and ident(pkt.dst_ip, ipcache) in sel_api"
    " and pkt.proto == tcp and pkt.dst_port == 80\n"
    "default drop\n")


def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def connects():
  """True when a TCP connection from the peer to SERVER:80 completes."""
  probe = ("import socket,sys\n"
           "try:\n"
           f"  socket.create_connection(('{SERVER}', 80), timeout=1).close()\n"
           "except OSError:\n"
           "  sys.exit(1)\n")
  r = sh("ip", "netns", "exec", PEER, sys.executable, "-c", probe,
         check=False, quiet=True)
  return r.returncode == 0


def xdp_prog_id():
  """The id of the XDP program attached to vt0, or None."""
  r = sh("ip", "-n", NS, "-j", "-d", "link", "show", "vt0", quiet=True)
  link = json.loads(r.stdout)[0]
  xdp = link.get("xdp") or {}
  if "prog" in xdp:
    return xdp["prog"].get("id")
  for att in xdp.get("attached", []):
    if "prog" in att:
      return att["prog"].get("id")
  return None


def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]


class Fd:
  """One fd process in NS and a client for its control socket."""

  def __init__(self, work):
    self.work = work
    self.sock = f"ipc://{work}/fd.sock"
    self.ctx = zmq.Context()
    self.proc = None
    self.log = None

  def start(self, seconds=20):
    """Start fd and wait until it reports the datapath armed."""
    self.log = self.work / f"fd-{time.monotonic_ns()}.log"
    fh = open(self.log, "w")
    self.proc = subprocess.Popen(
        ["ip", "netns", "exec", NS, str(FD), "-c",
         str(self.work / "fd.yaml"), "-s", self.sock, "--pin-path",
         str(self.work / "bpffs" / "f"), "--bundle-dir",
         str(self.work / "bundles"), "run"],
        stdout=fh, stderr=subprocess.STDOUT)
    deadline = time.time() + seconds
    while time.time() < deadline and self.proc.poll() is None:
      if "Engine running" in self.log.read_text():
        return True
      time.sleep(0.1)
    return False

  def stop(self):
    """SIGTERM fd and wait for it."""
    if self.proc and self.proc.poll() is None:
      self.proc.send_signal(signal.SIGTERM)
      try:
        self.proc.wait(timeout=15)
      except subprocess.TimeoutExpired:
        self.proc.kill()
        self.proc.wait()

  def ask(self, op, payload=b"", timeout_ms=30000):
    """Send one request; return (reply dict, round trip in us)."""
    s = self.ctx.socket(zmq.REQ)
    s.setsockopt(zmq.LINGER, 0)
    s.setsockopt(zmq.RCVTIMEO, timeout_ms)
    s.connect(self.sock)
    if isinstance(payload, (dict, list)):
      payload = json.dumps(payload).encode()
    t0 = time.perf_counter_ns()
    s.send(bytes([op]) + payload)
    reply = s.recv()
    us = (time.perf_counter_ns() - t0) / 1000
    s.close()
    return json.loads(reply), us

  def table(self, verb, table, entries=None, force=False):
    """One table verb; returns (reply, round trip us)."""
    body = {"table": table}
    if entries is not None:
      body["entries"] = entries
    if force:
      body["force"] = True
    return self.ask(OPS[verb], body)

  def batch(self, ops):
    """One `table batch`; `ops` is [(op, table, entries), ...]."""
    return self.ask(OPS["batch"], {"ops": [
        {"op": o, "table": t, "entries": e} for o, t, e in ops]})


def cli_table(fd, *words):
  """Run `einheit-f table ...` against fd's socket; (rc, output)."""
  r = sh(CLI, "--socket", fd.sock, "--format", "json", "table", *words,
         check=False)
  return r.returncode, r.stdout + r.stderr


def quantiles(xs):
  """p50 and p99 of `xs`, rounded."""
  if len(xs) < 2:
    return {"p50": round(xs[0]) if xs else None, "p99": None}
  q = statistics.quantiles(xs, n=100)
  return {"p50": round(q[49]), "p99": round(q[98])}


def measure(fd, work):
  """The write costs; returns a dict for the report."""
  out = {}
  # Single-entry relabels of one address, the per-pod-event write.
  rtt, inside, disk = [], [], []
  for i in range(200):
    r, us = fd.table("add", "ipcache", [f"10.78.9.1={5000 + i % 2}"])
    if r.get("ok") is not True:
      break
    rtt.append(us)
    inside.append(r["elapsed_us"])
    disk.append(r["persist_us"])
  out["single_write"] = {
      "writes": len(rtt), "round_trip_us": quantiles(rtt),
      "in_fd_us": quantiles(inside), "file_us": quantiles(disk),
      "map_and_rest_us": quantiles([a - b for a, b in zip(inside, disk)]),
  }
  # The same 200 events as ONE request: one file write, 200 updates.
  entries = [f"10.78.{10 + i // 250}.{i % 250 + 1}={7000 + i}"
             for i in range(200)]
  r, us = fd.table("add", "ipcache", entries)
  out["batched_one_table"] = {
      "entries": len(entries), "ok": r.get("ok") is True,
      "round_trip_us": round(us), "in_fd_us": r.get("elapsed_us"),
      "file_us": r.get("persist_us"),
      "per_entry_us": round(us / max(1, len(entries)), 1),
  }
  # Two tables in one batch: a new identity into the selector, and the
  # pods moved onto it.
  r, us = fd.batch([
      ("add", "sel_frontend", ["8000"]),
      ("add", "ipcache", [f"10.78.11.{i}=8000" for i in range(1, 101)]),
  ])
  out["batched_two_tables"] = {
      "entries": 101, "ok": r.get("ok") is True, "round_trip_us": round(us),
      "in_fd_us": r.get("elapsed_us"), "file_us": r.get("persist_us"),
  }
  # A single write as the ipcache grows: the file is rewritten whole.
  growth = {}
  have = len(fd.table("list", "ipcache")[0].get("entries", []))
  for target in (1000, 10000):
    need = target - have
    filler = [f"10.{100 + n // 65536}.{(n // 256) % 256}.{n % 256}="
              f"{9000 + n % 100}" for n in range(have, have + need)]
    for chunk in range(0, len(filler), 2000):
      fd.table("add", "ipcache", filler[chunk:chunk + 2000])
    have = target
    samples = []
    for i in range(30):
      r, us = fd.table("add", "ipcache", [f"10.78.9.2={5000 + i % 2}"])
      samples.append((us, r.get("elapsed_us"), r.get("persist_us")))
    growth[f"{target}_entries"] = {
        "round_trip_us": quantiles([s[0] for s in samples]),
        "file_us": quantiles([s[2] for s in samples]),
        "file_bytes": (work / "ipcache.txt").stat().st_size,
    }
  out["single_write_as_the_table_grows"] = growth
  return out


def main():
  """Run every check and print a verdict per check."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix="fidn-"))
  fd = Fd(work)
  server = None
  latency = {}
  pins_existed = PINS.exists()
  try:
    sh("ip", "netns", "add", NS)
    sh("ip", "netns", "add", PEER)
    sh("ip", "link", "add", "vt0", "netns", NS, "type", "veth", "peer",
       "name", "vt1", "netns", PEER)
    sh("ip", "-n", NS, "addr", "add", f"{SERVER}/24", "dev", "vt0")
    sh("ip", "-n", PEER, "addr", "add", f"{CLIENT}/24", "dev", "vt1")
    for ns, dev in ((NS, "vt0"), (PEER, "vt1"), (NS, "lo"), (PEER, "lo")):
      sh("ip", "-n", ns, "link", "set", dev, "up")
    # Static neighbours: under `default drop` no ARP would get through.
    sh("ip", "-n", NS, "neigh", "replace", CLIENT, "lladdr",
       mac(PEER, "vt1"), "dev", "vt0", "nud", "permanent")
    sh("ip", "-n", PEER, "neigh", "replace", SERVER, "lladdr",
       mac(NS, "vt0"), "dev", "vt1", "nud", "permanent")
    server = subprocess.Popen(
        ["ip", "netns", "exec", NS, sys.executable, "-m", "http.server",
         "80", "--bind", SERVER],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (work / "bpffs").mkdir()
    sh("mount", "-t", "bpf", "bpf", work / "bpffs")
    (work / "bundles").mkdir()
    wrapper = work / "fwl"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.join(FWL) + ' "$@"\n')
    wrapper.chmod(0o755)
    (work / "fd.yaml").write_text(
        "watch:\n  enabled: false\n"
        f"  source: {work}/rules.fw\n"
        f"  compiled_dir: {work}/bundles\n"
        f"  fwl: {wrapper}\n")
    (work / "rules.fw").write_text(POLICY.format(work=work))
    sh(*FWL, "compile", work / "rules.fw", "--bundle", work / "bundles" / "v1")
    os.symlink("v1", work / "bundles" / "current")

    started = fd.start()
    time.sleep(0.5)
    prog = xdp_prog_id()
    results["fd starts and attaches XDP to vt0"] = (
        started and prog is not None, f"started={started} prog_id={prog}")

    def same_prog():
      return xdp_prog_id() == prog

    c0 = connects()
    results["0. an unknown client is world, and is dropped"] = (
        not c0, f"connected={c0}")

    r1, _ = fd.batch([("add", "sel_api", ["2000"]),
                      ("add", "sel_frontend", ["1234"]),
                      ("add", "ipcache", [f"{SERVER}=2000",
                                          f"{CLIENT}=1235"])])
    c1 = connects()
    results["1. identity 1235, not in sel_frontend: dropped"] = (
        r1.get("ok") is True and not c1 and same_prog(),
        f"batch_ok={r1.get('ok')} connected={c1} same_prog={same_prog()}")

    r2, us2 = fd.table("add", "sel_frontend", ["1235"])
    c2 = connects()
    results["2. 1235 added to sel_frontend: passes"] = (
        r2.get("ok") is True and c2 and same_prog(),
        f"connected={c2} round_trip_us={us2:.0f} same_prog={same_prog()}")

    r3, us3 = fd.table("add", "ipcache", [f"{CLIENT}=999"])
    c3 = connects()
    results["3. client relabelled to 999 in the ipcache: dropped"] = (
        r3.get("ok") is True and r3.get("updated") == 1
        and r3.get("added") == 0 and not c3 and same_prog(),
        f"updated={r3.get('updated')} added={r3.get('added')} "
        f"connected={c3} round_trip_us={us3:.0f} same_prog={same_prog()}")

    r4, us4 = fd.table("add", "ipcache", [f"{CLIENT}=1235"])
    c4 = connects()
    results["4. relabelled back to 1235: passes again"] = (
        r4.get("ok") is True and r4.get("updated") == 1 and c4
        and same_prog(),
        f"connected={c4} round_trip_us={us4:.0f} same_prog={same_prog()}")

    fd.stop()
    up = fd.start()
    time.sleep(0.5)
    c5 = connects()
    lst, _ = fd.table("list", "ipcache")
    text = (work / "ipcache.txt").read_text()
    results["5. an fd restart keeps the identities"] = (
        up and c5 and f"{CLIENT}/32=1235" in lst.get("entries", [])
        and f"{CLIENT}/32 1235" in text,
        f"up={up} connected={c5} entries={lst.get('entries')}")
    prog = xdp_prog_id()

    r6, us6 = fd.batch([("add", "sel_frontend", ["4242"]),
                        ("add", "ipcache", [f"{CLIENT}=4242"])])
    c6 = connects()
    results["6. one batch: new identity into the selector, client onto it"] = (
        r6.get("ok") is True and c6 and same_prog(),
        f"connected={c6} round_trip_us={us6:.0f} "
        f"persist_us={r6.get('persist_us')} same_prog={same_prog()}")

    r7, _ = fd.table("add", "ipcache", [f"{CLIENT}=0"])
    results["7. identity 0 is refused as a value"] = (
        "error" in r7 and "identity 0" in r7["error"],
        f"error={r7.get('error', '')[:70]!r}")

    if CLI:
      rc, out = cli_table(fd, "add", "ipcache", f"{CLIENT}=999")
      c9 = connects()
      rc2, out2 = cli_table(fd, "add", "ipcache", f"{CLIENT}=0")
      rc3, _ = cli_table(fd, "add", "ipcache", f"{CLIENT}=4242")
      c9b = connects()
      results["9. einheit-f relabels; identity 0 exits non-zero"] = (
          rc == 0 and '{"FIELD":"updated","VALUE":"1"}' in out
          and not c9 and rc2 != 0 and "identity 0" in out2 and rc3 == 0
          and c9b and same_prog(),
          f"rc={rc} connected_after_999={c9} zero_rc={rc2} "
          f"connected_after_4242={c9b}")

    latency = measure(fd, work)
    results["latency measured"] = (
        latency["single_write"]["writes"] == 200
        and latency["batched_one_table"]["ok"]
        and latency["batched_two_tables"]["ok"],
        json.dumps(latency))
    c8 = connects()
    results["8. after all of it, the client still passes"] = (
        c8 and same_prog(), f"connected={c8} same_prog={same_prog()}")
  finally:
    fd.stop()
    if server is not None:
      server.terminate()
      server.wait()
    sh("ip", "netns", "del", NS, check=False)
    sh("ip", "netns", "del", PEER, check=False)
    sh("umount", work / "bpffs", check=False)
    if PINS.exists() and not pins_existed:
      PINS.unlink()
    print("logs in", work)
  ok = True
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


def cli():
  """Parse arguments, check for root, and run."""
  global FD, FWL, CLI
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd", help="path to the fwd binary")
  ap.add_argument(
    "--fwl", default=shutil.which("fwl") or "fwl",
    help="the compiler, as a command; split like a shell word list")
  ap.add_argument("--cli", default="",
                  help="path to einheit-f, to drive a relabel through it")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("this test attaches real XDP programs and needs root",
          file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  if not FD.exists():
    print(f"no fd binary at {args.fd}", file=sys.stderr)
    return 2
  FWL = shlex.split(args.fwl)
  CLI = str(pathlib.Path(args.cli).resolve()) if args.cli else ""
  return main()


if __name__ == "__main__":
  sys.exit(cli())
