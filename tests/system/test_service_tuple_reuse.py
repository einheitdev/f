#!/usr/bin/env python3
"""A direct connection on a 4-tuple a ClusterIP connection uses.

The real fd, in a network namespace standing in for a Kubernetes node,
with a client pod and one backend pod on veths and a policy whose
endpoints zone translates Services, both families:

  @tc_ingress(pods)    # what a pod sends: translated before the rules
  allow if conntrack(pkt).state in [established, related]
  drop if pkt.src_ip6 in fd00:dead::/32   # tracks IPv6 in conntrack6
  allow

  @tc_egress(pods)     # what a pod receives: replies translated back
  allow

The client reaches a ClusterIP whose one backend is the other pod from
a fixed source port, closes, and then reaches the backend's own
address from the same port: the 4-tuple the backend sees is the same
both times. A headless Service beside a ClusterIP, and connection
churn that reuses source ports quickly, do exactly this (docs/
performance.md, "Kubernetes CNI", finding 2).

  1. TCP: the direct connection completes at once (under a second), and
     answers from the backend;
  2. TCP: through the ClusterIP again from that port, then directly
     again, a few times over: every one completes;
  3. UDP: a connected socket's query to the backend's own address, from
     the port a query to the ClusterIP just used, is answered from the
     backend (the kernel drops any other source);
  4-6. the same over IPv6;
  7. TCP, both open at once: a connection through the ClusterIP from a
     port stays open while a direct one to the backend from the same
     port opens, and both carry data afterwards -- the direct one leaves
     with another source port (counted `moved`);
  8. the other order: a direct connection open, then one through the
     ClusterIP from the same port; both carry data;
  9-10. the same over IPv6.

Checks 1-6 are the bug as measured on GKE: on f before 0.9 the direct
connection timed out, because the backend's reply matched the reverse
translation the ClusterIP flow left behind and reached the client from
the ClusterIP; on Dataplane V2 and Calico it connected in under a
millisecond. Checks 7-10 are the bug after that: through 0.12 the newer
connection took the tuple, the backend took the newer one's SYN for the
open connection's, and the client's reset of its challenge ACK closed
the open one; kube-proxy gives the newer flow another source port.

Run once per attach mode (`--mode tcx`, `--mode clsact`, or both).
Needs root. Creates its own namespaces and a private mount namespace
for its bpffs and /run, and attaches to nothing outside them.
"""

import argparse
import json
import os
import pathlib
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import zmq

FD = None
FWL = None
NODE = "fftrn"
PODS = {
    # pod -> (namespace, host-side veth, address, IPv6 address, identity)
    "client": ("fftrc", "trc", "10.244.0.10", "fd00:244::10", 1234),
    "be": ("fftrb", "trb", "10.244.0.20", "fd00:244::20", 2000),
}
GATEWAY = "10.244.0.1"
GATEWAY6 = "fe80::1"
VIP = "10.96.0.10"
VIP6 = "fd00:96::10"
# The frontend port of the backend's echo server (8081), which keeps a
# connection open.
ECHO = 81
OPS = {"batch": 24, "attach": 25}

POLICY = """table services {{
  kind = service
  max = 64
  backends = svc_backends
  source = "{work}/services.txt"
  writable = true
}}

table svc_backends {{
  kind = backend
  max = 64
  source = "{work}/svc_backends.txt"
  writable = true
}}

table services6 {{
  kind = service6
  max = 64
  backends = svc_backends6
  source = "{work}/services6.txt"
  writable = true
}}

table svc_backends6 {{
  kind = backend6
  max = 64
  source = "{work}/svc_backends6.txt"
  writable = true
}}

endpoints pods {{ services = services services6 = services6 }}

# Naming an IPv6 field is what makes the hook track IPv6 flows in
# conntrack6, as the agent's dual-stack text does: a ClusterIP flow on
# an open direct flow's tuple is moved only where conntrack knows that
# flow.
@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
drop if pkt.src_ip6 in fd00:dead::/32
allow

@tc_egress(pods)
allow
"""

# tcp/8080: send the server's name and close. tcp/8081: echo each line,
# open until the client closes. udp/5353: answer the name.
SERVER = r"""
import socket, sys, threading
name = sys.argv[1]
def fam(addr):
  return socket.AF_INET6 if ":" in addr else socket.AF_INET
def web(addr):
  s = socket.socket(fam(addr))
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8080))
  s.listen(128)
  while True:
    c, _ = s.accept()
    c.sendall(f"{name}\n".encode())
    c.close()
def echo_one(c):
  f = c.makefile("rb")
  for line in f:
    c.sendall(line)
  c.close()
def echo(addr):
  s = socket.socket(fam(addr))
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8081))
  s.listen(128)
  while True:
    c, _ = s.accept()
    threading.Thread(target=echo_one, args=(c,), daemon=True).start()
def udp(addr):
  s = socket.socket(fam(addr), socket.SOCK_DGRAM)
  s.bind((addr, 5353))
  while True:
    b, peer = s.recvfrom(512)
    s.sendto(name.encode(), peer)
for addr in sys.argv[2:]:
  for f in (web, echo, udp):
    threading.Thread(target=f, args=(addr,), daemon=True).start()
threading.Event().wait()
"""

# One exchange from a fixed source address and port: argv is proto,
# source, source port, destination, destination port. Prints JSON:
# {"ok", "answer", "seconds", "error"}. TCP: connect, read the line,
# close. UDP: a connected socket, so that recv() takes an answer only
# from the address it sent to.
EXCHANGE = r"""
import json, socket, sys, time
proto, src, sport, dst, dport = sys.argv[1:6]
fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
s = socket.socket(fam, kind)
# The ClusterIP connection just closed is in TIME_WAIT on this port.
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(3)
s.bind((src, int(sport)))
out = {"ok": False, "answer": "", "seconds": None, "error": ""}
t0 = time.monotonic()
try:
  s.connect((dst, int(dport)))
  if proto == "udp":
    s.send(b"q")
    out["answer"] = s.recv(512).decode()
  else:
    out["answer"] = s.makefile().readline().strip()
  out["ok"] = bool(out["answer"])
except OSError as e:
  out["error"] = type(e).__name__
out["seconds"] = round(time.monotonic() - t0, 4)
s.close()
print(json.dumps(out))
"""


# Two connections from one source port, both open at once: argv is
# source, source port, then the first and the second destination and
# port. Each says a line and reads it back, then both again. Prints
# JSON: {"ok", "steps", "error"}.
BOTH = r"""
import json, socket, sys
src, sport = sys.argv[1], int(sys.argv[2])
dests = [(sys.argv[3], int(sys.argv[4])), (sys.argv[5], int(sys.argv[6]))]
fam = socket.AF_INET6 if ":" in src else socket.AF_INET
out = {"ok": False, "steps": [], "error": ""}
socks = []
def say(i, word):
  s, f = socks[i]
  s.sendall(word.encode() + b"\n")
  got = f.readline().decode().strip()
  out["steps"].append(f"{i}:{word}={got}")
  return got == word
try:
  ok = True
  for i, d in enumerate(dests):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(3)
    s.bind((src, sport))
    s.connect(d)
    socks.append((s, s.makefile("rb")))
    ok &= say(i, f"open{i}")
  ok &= say(0, "first-again")
  ok &= say(1, "second-again")
  out["ok"] = bool(ok)
except OSError as e:
  out["error"] = type(e).__name__ + " " + str(e)
for s, _ in socks:
  s.close()
print(json.dumps(out))
"""


def sh(*args, check=True, quiet=False, **kw):
  """Runs a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def exchange(proto, family, sport, dst, dport):
  """One exchange from the client pod; the EXCHANGE script's result."""
  ns, _, addr, addr6, _ = PODS["client"]
  src = addr6 if family == 6 else addr
  r = sh("ip", "netns", "exec", ns, sys.executable, "-c", EXCHANGE, proto,
         src, sport, dst, dport, check=False, quiet=True)
  try:
    return json.loads(r.stdout)
  except ValueError:
    return {"ok": False, "answer": "", "seconds": None,
            "error": r.stderr.strip()[-200:]}


def both(family, sport, first, second):
  """Two connections from `sport` open at once, `first` then `second`,
  each a (destination, port); both must carry data afterwards."""
  ns, _, addr, addr6, _ = PODS["client"]
  src = addr6 if family == 6 else addr
  r = sh("ip", "netns", "exec", ns, sys.executable, "-c", BOTH, src, sport,
         *first, *second, check=False, quiet=True)
  try:
    out = json.loads(r.stdout)
  except ValueError:
    out = {"ok": False, "error": r.stderr.strip()[-200:]}
  return out["ok"], out


def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]


class Fd:
  """One fd process in the node namespace and a client for its socket."""

  def __init__(self, work):
    self.work = work
    self.sock = f"ipc://{work}/fd.sock"
    self.ctx = zmq.Context()
    self.proc = None

  def start(self, seconds=20):
    """Starts fd and waits until it reports the datapath armed."""
    log = self.work / "fd.log"
    fh = open(log, "w", encoding="utf-8")
    self.proc = subprocess.Popen(
        ["ip", "netns", "exec", NODE, str(FD), "-c",
         str(self.work / "fd.yaml"), "-s", self.sock, "--pin-path",
         str(self.work / "bpffs" / "f"), "--bundle-dir",
         str(self.work / "bundles"), "run"],
        stdout=fh, stderr=subprocess.STDOUT)
    deadline = time.time() + seconds
    while time.time() < deadline and self.proc.poll() is None:
      if "Engine running" in log.read_text(encoding="utf-8"):
        return True
      time.sleep(0.1)
    return False

  def stop(self):
    """Stops fd."""
    if self.proc and self.proc.poll() is None:
      self.proc.send_signal(signal.SIGTERM)
      try:
        self.proc.wait(timeout=15)
      except subprocess.TimeoutExpired:
        self.proc.kill()
        self.proc.wait()

  def ask(self, op, payload):
    """Sends one request; returns the reply dict."""
    s = self.ctx.socket(zmq.REQ)
    s.setsockopt(zmq.LINGER, 0)
    s.setsockopt(zmq.RCVTIMEO, 60000)
    s.connect(self.sock)
    s.send(bytes([OPS[op]]) + json.dumps(payload).encode())
    reply = s.recv()
    s.close()
    return json.loads(reply)

  def attach(self, pod):
    """`attach endpoint` with the pod's identity, addresses and MAC."""
    ns, dev, addr, addr6, ident = PODS[pod]
    return self.ask("attach", {"ifname": dev, "ident": ident,
                               "zone": "pods", "addrs": [addr, addr6],
                               "mac": mac(ns, "eth0")})

  def batch(self, *ops):
    """`table batch` of (op, table, entries) triples."""
    return self.ask("batch", {"ops": [
        {"op": o, "table": t, "entries": list(e)} for o, t, e in ops]})


def build_network():
  """The node, the two pods and the backend's servers."""
  for ns in [NODE] + [p[0] for p in PODS.values()]:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  for key in ("all", "default"):
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
       f"net.ipv4.conf.{key}.rp_filter=0")
  sh("ip", "netns", "exec", NODE, "sysctl", "-qw", "net.ipv4.ip_forward=1")
  sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
     "net.ipv6.conf.all.forwarding=1")
  for ns, dev, addr, addr6, _ in PODS.values():
    sh("ip", "link", "add", dev, "netns", NODE, "type", "veth", "peer",
       "name", "eth0", "netns", ns)
    sh("ip", "-n", NODE, "addr", "add", f"{GATEWAY}/32", "dev", dev)
    sh("ip", "-n", NODE, "link", "set", dev, "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/32", "dev", "eth0")
    sh("ip", "-n", ns, "addr", "add", f"{addr6}/128", "dev", "eth0",
       "nodad")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", GATEWAY, "dev", "eth0")
    sh("ip", "-n", ns, "route", "add", "default", "via", GATEWAY, "dev",
       "eth0")
    sh("ip", "-n", ns, "-6", "route", "add", GATEWAY6, "dev", "eth0")
    sh("ip", "-n", ns, "-6", "route", "add", "default", "via", GATEWAY6,
       "dev", "eth0")
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr",
       mac(NODE, dev), "dev", "eth0", "nud", "permanent")
    sh("ip", "-n", ns, "-6", "neigh", "replace", GATEWAY6, "lladdr",
       mac(NODE, dev), "dev", "eth0", "nud", "permanent")
    sh("ip", "-n", NODE, "route", "replace", f"{addr}/32", "dev", dev)
    sh("ip", "-n", NODE, "-6", "route", "replace", f"{addr6}/128", "dev",
       dev)
    sh("ip", "-n", NODE, "neigh", "replace", addr, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    sh("ip", "-n", NODE, "-6", "neigh", "replace", addr6, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
  ns, _, addr, addr6, _ = PODS["be"]
  return subprocess.Popen(
      ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, "be", addr,
       addr6],
      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def collide(proto, family, sport):
  """Through the ClusterIP from `sport`, then directly from it.

  Returns (passed, detail).
  """
  vip = VIP6 if family == 6 else VIP
  be = PODS["be"][3] if family == 6 else PODS["be"][2]
  port = 53 if proto == "udp" else 80
  be_port = 5353 if proto == "udp" else 8080
  via = exchange(proto, family, sport, vip, port)
  direct = exchange(proto, family, sport, be, be_port)
  passed = (via["ok"] and direct["ok"] and direct["answer"] == "be"
            and direct["seconds"] < 1.0)
  return passed, f"via ClusterIP {via} then direct {direct}"


def run(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix=f"fftr-{mode}-"))
  fd = Fd(work)
  server = None
  try:
    server = build_network()
    (work / "bpffs").mkdir()
    sh("mount", "-t", "bpf", "bpf", work / "bpffs")
    (work / "bundles").mkdir()
    wrapper = work / "fwl"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.join(FWL) + ' "$@"\n',
                       encoding="utf-8")
    wrapper.chmod(0o755)
    (work / "fd.yaml").write_text(
        "watch:\n  enabled: false\n"
        f"  source: {work}/rules.fw\n"
        f"  compiled_dir: {work}/bundles\n"
        f"  fwl: {wrapper}\n"
        f"endpoints:\n  tc: {mode}\n", encoding="utf-8")
    (work / "rules.fw").write_text(POLICY.format(work=work),
                                   encoding="utf-8")
    sh(*FWL, "compile", work / "rules.fw", "--bundle",
       work / "bundles" / "v1")
    os.symlink("v1", work / "bundles" / "current")
    started = fd.start()
    time.sleep(0.5)
    attached = all(fd.attach(p).get("ok") is True for p in PODS)
    be, be6 = PODS["be"][2], PODS["be"][3]
    w = fd.batch(
        ("add", "svc_backends",
         [f"1/{be}:8080", f"2/{be}:5353", f"3/{be}:8081"]),
        ("add", "services", [f"{VIP}:80/tcp=1", f"{VIP}:53/udp=2",
                             f"{VIP}:{ECHO}/tcp=3"]),
        ("add", "svc_backends6",
         [f"11/[{be6}]:8080", f"12/[{be6}]:5353", f"13/[{be6}]:8081"]),
        ("add", "services6",
         [f"[{VIP6}]:80/tcp=11", f"[{VIP6}]:53/udp=12",
          f"[{VIP6}]:{ECHO}/tcp=13"]))
    if not (started and attached and w.get("ok") is True):
      results["0. fd up, pods attached, Services written"] = (
          False, f"started={started} attached={attached} batch={w}")
      return results
    for family, base in ((4, 0), (6, 3)):
      sport = 41000 + 100 * family
      ok, detail = collide("tcp", family, sport)
      results[f"{base + 1}. IPv{family} TCP: a direct connection on the "
              "4-tuple a ClusterIP one just used completes at once"] = (
                  ok, detail)
      rounds = [collide("tcp", family, sport + 1) for _ in range(4)]
      results[f"{base + 2}. IPv{family} TCP: ClusterIP and direct, "
              "alternating on one port, every one completes"] = (
                  all(r[0] for r in rounds), rounds[-1][1])
      ok, detail = collide("udp", family, sport + 2)
      results[f"{base + 3}. IPv{family} UDP: a direct query from the "
              "port a ClusterIP query used is answered by the "
              "backend"] = (ok, detail)
    for family, base in ((4, 6), (6, 8)):
      vip = (VIP6 if family == 6 else VIP, str(ECHO))
      direct = (be6 if family == 6 else be, "8081")
      sport = 43000 + 100 * family
      results[f"{base + 1}. IPv{family} TCP: a direct connection opens "
              "while a ClusterIP one from its port is open; both carry "
              "data"] = both(family, sport, vip, direct)
      results[f"{base + 2}. IPv{family} TCP: a ClusterIP connection "
              "opens while a direct one from its port is open; both "
              "carry data"] = both(family, sport + 1, direct, vip)
  finally:
    fd.stop()
    if server is not None:
      server.terminate()
      server.wait()
    for ns in [NODE] + [p[0] for p in PODS.values()]:
      sh("ip", "netns", "del", ns, check=False, quiet=True)
    sh("umount", work / "bpffs", check=False, quiet=True)
    print("logs in", work)
  return results


def main(modes):
  """Runs every mode and prints a verdict per check."""
  ok = True
  for mode in modes:
    results = run(mode)
    print(f"\n== {mode} ==")
    for name, (passed, detail) in results.items():
      print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
      ok &= passed
    # Ten checks; fewer means one never ran.
    ok &= len(results) == 10
  return 0 if ok else 1


def cli():
  """Parses arguments, checks for root, and runs."""
  global FD, FWL
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd", help="path to the fwd binary")
  ap.add_argument(
      "--fwl", default=shutil.which("fwl") or "fwl",
      help="the compiler, as a command; split like a shell word list")
  ap.add_argument("--mode", choices=("tcx", "clsact", "both"),
                  default="both", help="how tc programs are attached")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("this test attaches real tc programs and needs root",
          file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  if not FD.exists():
    print(f"no fd binary at {args.fd}", file=sys.stderr)
    return 2
  FWL = shlex.split(args.fwl)
  if os.environ.get("FFTR_PRIVATE") != "1":
    # fd records its endpoints under /run/f and `ip netns` its
    # namespaces under /run/netns: both go to a /run of this run's own,
    # which is gone with it.
    os.environ["FFTR_PRIVATE"] = "1"
    inner = shlex.join([sys.executable, *sys.argv])
    return subprocess.run(
        ["unshare", "-m", "--", "sh", "-c",
         "mount --make-rprivate / && mount -t tmpfs tmpfs /run && "
         f"exec {inner}"], check=False).returncode
  return main(["tcx", "clsact"] if args.mode == "both" else [args.mode])


if __name__ == "__main__":
  sys.exit(cli())
