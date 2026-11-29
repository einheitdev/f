#!/usr/bin/env python3
"""A table write changes what the running datapath drops, and survives.

TABLES.md, RELEASE_GAP_MAP.md IV-A1. The real fd, on a veth, in a
network namespace, enforcing a policy that drops sources in a writable
table. Nothing is recompiled and nothing is reloaded between a write
and the packet that proves it:

  1. a ping from the peer passes;
  2. `table add` puts its source in the table, and the next identical
     ping is dropped;
  3. `table del` takes it out, and the next one passes again.

Then the persistence claims, each one against the datapath and not
against fd's own report:

  4. a policy reload (same text) keeps the entry;
  5. an fd restart keeps it -- the pins survive, and so does the file;
  6. a policy CHANGE that shifts the table's id keeps it under the new
     id, and the table that now owns the old id does not inherit it;
  7. capacity is refused, naming the numbers, and nothing is evicted.

And the cost: the latency of a single-entry write, measured as a round
trip over the control socket and as fd reports it.

The peer is a second namespace, so the ping really crosses the veth and
meets XDP on ingress. fd's bpffs is a private mount under the test's
own scratch directory, so nothing is pinned on the host, and it is the
same mount across fd's restart, which is what makes step 5 a test of
adoption rather than of a reboot. Needs root.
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
CLI = None
NS = "ftbl"
PEER = "ftblp"
ADDR = "10.77.0.1"
SRC = "10.77.0.2"
OPS = {"add": 19, "del": 20, "replace": 21, "list": 22, "reload": 23}
RELOAD_PROG = 4

POLICY_V1 = """table blocked {{
  kind = cidr4
  max = 4
  source = "{work}/blocked.txt"
  writable = true
}}

zone lan = [vt0]

@xdp(lan)
drop if pkt.src_ip in blocked
default allow
"""

# A new table declared FIRST, so `blocked` moves from id 0 to id 1 and
# `fwl_tbl_0` now names `allowed`.
POLICY_V2 = """table allowed {{
  kind = cidr4
  max = 16
  source = "{work}/allowed.txt"
  writable = true
}}

table blocked {{
  kind = cidr4
  max = 4
  source = "{work}/blocked.txt"
  writable = true
}}

zone lan = [vt0]

@xdp(lan)
allow if pkt.src_ip in allowed
drop if pkt.src_ip in blocked
default allow
"""


def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def ping():
  """True when one ping from the peer to ADDR is answered."""
  r = sh("ip", "netns", "exec", PEER, "ping", "-c1", "-W1", "-n", ADDR,
         check=False, quiet=True)
  return r.returncode == 0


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


def cli_table(fd, *words):
  """Run `einheit-f table ...` against fd's socket; (rc, stdout)."""
  env = dict(os.environ, F_SOCKET=fd.sock, EINHEIT_F_SOCKET=fd.sock)
  r = sh(CLI, "--fd-socket", fd.sock, "--format", "json", "table",
         *words, check=False, env=env)
  return r.returncode, r.stdout + r.stderr


def compile_to(work, policy, name):
  """Write `policy`, compile it into bundles/<name>, point current."""
  (work / "rules.fw").write_text(policy.format(work=work))
  sh(*FWL, "compile", work / "rules.fw", "--bundle",
     work / "bundles" / name)
  cur = work / "bundles" / "current"
  if cur.is_symlink():
    cur.unlink()
  os.symlink(name, cur)


def main():
  """Run every check and print a verdict per check."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix="ftbl-"))
  fd = Fd(work)
  latency = {}
  try:
    sh("ip", "netns", "add", NS)
    sh("ip", "netns", "add", PEER)
    sh("ip", "link", "add", "vt0", "netns", NS, "type", "veth", "peer",
       "name", "vt1", "netns", PEER)
    sh("ip", "-n", NS, "addr", "add", f"{ADDR}/24", "dev", "vt0")
    sh("ip", "-n", PEER, "addr", "add", f"{SRC}/24", "dev", "vt1")
    for ns, dev in ((NS, "vt0"), (PEER, "vt1"), (NS, "lo"), (PEER, "lo")):
      sh("ip", "-n", ns, "link", "set", dev, "up")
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
    compile_to(work, POLICY_V1, "v1")

    started = fd.start()
    results["fd starts with an empty writable table"] = (
        started and not (work / "blocked.txt").exists(),
        f"started={started}")
    time.sleep(0.5)
    p0 = ping()
    results["0. a ping passes with the table empty"] = (p0, f"ping={p0}")

    # 1-3: add, observe, delete, observe. No reload in between.
    r, us = fd.table("add", "blocked", [SRC])
    p1 = ping()
    results["1. table add: the next ping is dropped"] = (
        r.get("ok") is True and not p1,
        f"reply={r} round_trip_us={us:.0f} ping={p1}")
    r, us = fd.table("del", "blocked", [SRC])
    p2 = ping()
    results["2. table del: the next ping passes again"] = (
        r.get("ok") is True and p2, f"reply_ok={r.get('ok')} ping={p2}")

    # 4: reload of the same policy keeps the entry.
    fd.table("add", "blocked", [SRC])
    rr, _ = fd.ask(RELOAD_PROG)
    p4 = ping()
    lst, _ = fd.table("list", "blocked")
    results["4. a policy reload keeps a runtime entry"] = (
        "error" not in rr and not p4
        and lst.get("entries") == [f"{SRC}/32"],
        f"reload={rr} ping={p4} entries={lst.get('entries')}")

    # 5: restart keeps it.
    fd.stop()
    up = fd.start()
    time.sleep(0.5)
    p5 = ping()
    lst, _ = fd.table("list", "blocked")
    log5 = fd.log.read_text()
    results["5. an fd restart keeps a runtime entry"] = (
        up and not p5 and lst.get("entries") == [f"{SRC}/32"]
        and "Cold-boot: adopted pinned 'fwl_tbl_0'" in log5,
        f"up={up} ping={p5} entries={lst.get('entries')}")

    # 6: policy change that shifts the id.
    (work / "rules.fw").write_text(POLICY_V2.format(work=work))
    rr, _ = fd.ask(RELOAD_PROG)
    p6 = ping()
    blocked, _ = fd.table("list", "blocked")
    allowed, _ = fd.table("list", "allowed")
    log6 = fd.log.read_text()
    results["6. a policy change that moves the id keeps the entry"] = (
        "error" not in rr and not p6
        and blocked.get("map") == "fwl_tbl_1"
        and blocked.get("entries") == [f"{SRC}/32"]
        and allowed.get("entries") == []
        and "held table 'blocked' and now backs 'allowed'" in log6,
        f"reload={rr} ping={p6} blocked={blocked.get('map')}:"
        f"{blocked.get('entries')} allowed={allowed.get('entries')}")

    # 7: capacity.
    r, _ = fd.table("add", "blocked",
                    ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"])
    after, _ = fd.table("list", "blocked")
    p7 = ping()
    results["7. capacity is refused and nothing is evicted"] = (
        "error" in r and "holds 1 of its 4" in r["error"]
        and after.get("count") == 1 and not p7,
        f"error={r.get('error', '')[:80]!r} count={after.get('count')}")

    # The CLI, if given: the same verbs from the operator's side.
    if CLI:
      rc, out = cli_table(fd, "del", "blocked", SRC)
      pc = ping()
      rc2, out2 = cli_table(fd, "add", "nosuch", SRC)
      results["8. einheit-f table del works; a refusal exits non-zero"] = (
          rc == 0 and pc and rc2 != 0 and "nosuch" in out2,
          f"rc={rc} ping={pc} refused_rc={rc2}")
      fd.table("add", "blocked", [SRC])

    # Latency: single-entry writes into the (larger) `allowed` table.
    rtt, inside, disk = [], [], []
    for i in range(200):
      entry = f"198.18.{i // 250}.{i % 250 + 1}"
      r, us = fd.table("add", "allowed", [entry])
      if r.get("ok") is not True:
        break
      rtt.append(us)
      inside.append(r["elapsed_us"])
      disk.append(r["persist_us"])
      r, us = fd.table("del", "allowed", [entry])
      rtt.append(us)
      inside.append(r["elapsed_us"])
      disk.append(r["persist_us"])
    if rtt:
      q = statistics.quantiles(rtt, n=100)
      qi = statistics.quantiles(inside, n=100)
      qd = statistics.quantiles(disk, n=100)
      # What is left once the file is written: the map update, the
      # parse and the reply.
      rest = [a - b for a, b in zip(inside, disk)]
      qr = statistics.quantiles(rest, n=100)
      latency = {
          "writes": len(rtt),
          "round_trip_us_p50": round(q[49]),
          "round_trip_us_p99": round(q[98]),
          "in_fd_us_p50": round(qi[49]),
          "in_fd_us_p99": round(qi[98]),
          "file_write_us_p50": round(qd[49]),
          "map_and_rest_us_p50": round(qr[49]),
          "map_and_rest_us_p99": round(qr[98]),
      }
    results["latency measured"] = (len(rtt) == 400, json.dumps(latency))
  finally:
    fd.stop()
    sh("ip", "netns", "del", NS, check=False)
    sh("ip", "netns", "del", PEER, check=False)
    sh("umount", work / "bpffs", check=False)
    pins = pathlib.Path("/run/f/table-pins.json")
    if pins.exists():
      pins.unlink()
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
  ap.add_argument("--fd", default="build/fd", help="path to the fd binary")
  ap.add_argument(
    "--fwl", default=shutil.which("fwl") or "fwl",
    help="the compiler, as a command; split like a shell word list")
  ap.add_argument("--cli", default="",
                  help="path to einheit-f, to drive the verbs through it")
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
