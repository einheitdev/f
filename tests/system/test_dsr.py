#!/usr/bin/env python3
"""Direct server return for a NodePort, between two nodes, as root.

Two network namespaces stand in for two nodes, A and B, and a third for
a client outside the cluster, X: all three on one L2 (a bridge in a
namespace of its own), as kind's nodes and the host are. Each node runs
the real fd with the policy f-agent generates for `nodeports: "1"` and
`nodeport-mode: dsr` (translate.translate over a model of this very
cluster), routes the other node's podCIDR via that node (native
routing), and has its pod and its uplink attached as the agent attaches
them. A NodePort Service, tcp/30080 and udp/30053, has one backend, pb,
on node B: what X sends to node A's address is sent on to node B.

  0. both fds up, pods and uplinks attached, tables written;
  1. X reaches the NodePort on node A's address: answered, and pb sees
     X's own address (the client is preserved);
  2. the answer went from node B straight to X: on the switch, frames
     from node A's address and the NodePort leave node B's port and
     never node A's;
  3. the SYN node A sent on carried the frontend in its IPv4 option
     (IHL 7, 172.30.0.2:30080 in its 8 bytes), and the segments after it
     did not;
  4. 1 MB from pb to X through the NodePort, every byte of it from node
     B's port;
  5. a UDP datagram to the NodePort is answered from it, by node B, and
     pb sees X;
  6. control: node B no longer says it reads the option (node A's
     `dsr_peers` loses it, as the agent's next pass writes it): the same
     fetch is answered through node A, from node A's port, and pb sees
     node A's address -- snat_remote, what the mode is measured against;
  7. timing: 200 fetches each way, the median and p90 connect-to-answer
     time, DSR against snat (reported, not judged: the namespaces share
     one CPU's worth of scheduling).

Needs root. Run it in a mount namespace of its own, so the bpffs it
mounts is private:

  sudo unshare -m --propagation private \\
    env PYTHONPATH=agent:fwl python3 tests/system/test_dsr.py \\
      --fd build/fwd --fwl fwl --mode tcx

Attaches to nothing outside the namespaces it creates; each fd runs in a
mount namespace of its own with a private /run/f.
"""

import argparse
import dataclasses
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

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "agent"))
sys.path.insert(0, str(REPO / "fwl"))

from f_agent import identity as ids  # noqa: E402
from f_agent import model  # noqa: E402
from f_agent import translate  # noqa: E402

FD = None
FWL = None
NODE_A = "fdsa"
NODE_B = "fdsb"
SWITCH = "fdsw"
CLIENT = "fdsx"
POD_A = "fdspa"
POD_B = "fdspb"
A_IP = "172.30.0.2"
B_IP = "172.30.0.3"
X_IP = "172.30.0.100"
ADDR = {NODE_A: A_IP, NODE_B: B_IP}
CIDR = {NODE_A: "10.244.0.0/24", NODE_B: "10.244.1.0/24"}
PODS = {
  # pod -> (namespace, node, host-side veth, address)
  "pa": (POD_A, NODE_A, "wpa", "10.244.0.10"),
  "pb": (POD_B, NODE_B, "wpb", "10.244.1.20"),
}
NODEPORT = 30080
UDP_NODEPORT = 30053
GATEWAY = "169.254.1.1"
OPS = {"batch": 24, "attach": 25}

# tcp/8080: "<peer>\n"; tcp/8082: 1 MB then close; udp/5353: "<peer>"
# back to the sender.
SERVER = r"""
import socket, sys, threading
addr = sys.argv[1]
def web():
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8080))
  s.listen(256)
  while True:
    c, peer = s.accept()
    c.sendall(f"{peer[0]}\n".encode())
    c.close()
def bulk():
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8082))
  s.listen(16)
  while True:
    c, _ = s.accept()
    c.sendall(b"x" * 1000000)
    c.close()
def echo():
  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.bind((addr, 5353))
  while True:
    data, peer = s.recvfrom(2048)
    s.sendto(peer[0].encode(), peer)
for f in (web, bulk, echo):
  threading.Thread(target=f, daemon=True).start()
threading.Event().wait()
"""

FETCH = r"""
import socket, sys
try:
  s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
  print(s.makefile().readline().strip())
except OSError:
  pass
"""

BULK = r"""
import socket, sys
n = 0
try:
  s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
  while True:
    b = s.recv(65536)
    if not b:
      break
    n += len(b)
except OSError:
  pass
print(n)
"""

UDP = r"""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(b"hi", (sys.argv[1], int(sys.argv[2])))
try:
  data, peer = s.recvfrom(2048)
  print(data.decode(), f"{peer[0]}:{peer[1]}")
except OSError:
  pass
"""

# `n` fetches, each its connect-to-answer time in microseconds, one a
# line; a failed one is -1.
TIMED = r"""
import socket, sys, time
for _ in range(int(sys.argv[3])):
  t = time.perf_counter()
  try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
    s.makefile().readline()
    s.close()
    print(int((time.perf_counter() - t) * 1e6))
  except OSError:
    print(-1)
"""

# On the switch: every IPv4 frame on the given ports for `secs`, with
# the port it was seen on, its addresses and ports, its IHL and its
# options' bytes, and its length.
SNIFF = r"""
import json, select, socket, struct, sys, time
secs = float(sys.argv[1])
socks = {}
for dev in sys.argv[2:]:
  s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
  # A bulk transfer through two ports outruns the default buffer
  # (33: SO_RCVBUFFORCE, which Python does not name).
  s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)
  s.bind((dev, 3))
  socks[s] = dev
out = []
end = time.time() + secs
while time.time() < end:
  r, _, _ = select.select(list(socks), [], [], 0.1)
  for s in r:
    f, a = s.recvfrom(65535)
    # Frames the bridge sends out of the port: what the port's node
    # receives. Only what a node sends counts here.
    if a[2] == 4 or len(f) < 34 or f[12:14] != b"\x08\x00":
      continue
    ihl = f[14] & 15
    rec = {"dev": socks[s], "src": socket.inet_ntoa(f[26:30]),
           "dst": socket.inet_ntoa(f[30:34]), "proto": f[23], "ihl": ihl,
           "opt": f[34:14 + ihl * 4].hex(),
           # The IP header's length: a GSO frame on a veth is longer
           # than one read takes.
           "len": 14 + struct.unpack(">H", f[16:18])[0]}
    l4 = 14 + ihl * 4
    if rec["proto"] in (6, 17) and len(f) >= l4 + 4:
      rec["sport"], rec["dport"] = struct.unpack(">HH", f[l4:l4 + 4])
    if rec["proto"] == 6 and len(f) >= l4 + 14:
      rec["flags"] = f[l4 + 13]
    out.append(rec)
print(json.dumps(out))
"""


def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def in_ns(ns, script, *args, timeout=60):
  """Run a Python snippet in a namespace; its stdout."""
  r = sh("ip", "netns", "exec", ns, sys.executable, "-c", script, *args,
         check=False, quiet=True, timeout=timeout)
  return r.stdout.strip()


def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]


class Fd:
  """One fd in a node's namespace, with a private /run/f, and a client."""

  def __init__(self, work, node):
    self.work = work
    self.node = node
    self.sock = f"ipc://{work}/fd.sock"
    self.ctx = zmq.Context()
    self.proc = None
    self.log = None

  def start(self, seconds=20):
    """Start fd and wait until it reports the datapath armed."""
    self.log = self.work / f"fd-{time.monotonic_ns()}.log"
    fh = open(self.log, "w")
    inner = shlex.join([
      str(FD), "-c", str(self.work / "fd.yaml"), "-s", self.sock,
      "--pin-path", str(self.work / "bpffs" / "f"), "--bundle-dir",
      str(self.work / "bundles"), "run"])
    self.proc = subprocess.Popen(
        ["ip", "netns", "exec", self.node, "unshare", "-m",
         "--propagation", "private", "sh", "-ec",
         f"mkdir -p /run/f; mount -t tmpfs tmpfs /run/f; exec {inner}"],
        stdout=fh, stderr=subprocess.STDOUT)
    deadline = time.time() + seconds
    while time.time() < deadline and self.proc.poll() is None:
      if "Engine running" in self.log.read_text():
        return True
      time.sleep(0.1)
    return False

  def stop(self, sig=signal.SIGTERM):
    """Signal fd and wait for it."""
    if self.proc and self.proc.poll() is None:
      self.proc.send_signal(sig)
      try:
        self.proc.wait(timeout=15)
      except subprocess.TimeoutExpired:
        self.proc.kill()
        self.proc.wait()

  def ask(self, op, payload=b"", timeout_ms=60000):
    """Send one request; return the reply dict."""
    s = self.ctx.socket(zmq.REQ)
    s.setsockopt(zmq.LINGER, 0)
    s.setsockopt(zmq.RCVTIMEO, timeout_ms)
    s.connect(self.sock)
    if isinstance(payload, (dict, list)):
      payload = json.dumps(payload).encode()
    s.send(bytes([OPS[op]]) + payload)
    reply = s.recv()
    s.close()
    return json.loads(reply)


def cluster():
  """The model the agent would see: two nodes that both say they read
  the option, a pod on each, and the NodePort Service whose one backend
  is pb on node B."""
  c = model.Cluster()
  for n in (NODE_A, NODE_B):
    c.nodes[n] = model.Node(n, (ADDR[n],), CIDR[n], dsr="on")
  c.namespaces["x"] = model.Namespace("x", {})
  for name, (_ns, n, _dev, ip) in PODS.items():
    c.pods[f"x/{name}"] = model.Pod("x", name, labels={"app": name}, ip=ip,
                                    node=n, phase="Running")
  c.services["x/web"] = model.Service(
    "x", "web", ("10.96.0.50",),
    (model.ServicePort("http", 80, "TCP", 8080, node_port=NODEPORT),
     model.ServicePort("bulk", 81, "TCP", 8082, node_port=NODEPORT + 2),
     model.ServicePort("dns", 53, "UDP", 5353, node_port=UDP_NODEPORT)),
    type="NodePort")
  c.slices["x/web-4"] = model.EndpointSlice(
    "x", "web-4", "web", (("http", 8080, "TCP"), ("bulk", 8082, "TCP"),
                          ("dns", 5353, "UDP")),
    (model.Endpoint(PODS["pb"][3], node=NODE_B),))
  return c


def build_network():
  """Two nodes and a client on one bridge, and a pod on each node."""
  servers = []
  for ns in (NODE_A, NODE_B, SWITCH, CLIENT, POD_A, POD_B):
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  sh("ip", "-n", SWITCH, "link", "add", "br0", "type", "bridge")
  sh("ip", "-n", SWITCH, "link", "set", "br0", "up")
  for ns, port, addr in ((NODE_A, "sa", A_IP), (NODE_B, "sb", B_IP),
                         (CLIENT, "sx", X_IP)):
    sh("ip", "link", "add", "up0", "netns", ns, "type", "veth", "peer",
       "name", port, "netns", SWITCH)
    sh("ip", "-n", SWITCH, "link", "set", port, "master", "br0", "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/24", "dev", "up0")
    sh("ip", "-n", ns, "link", "set", "up0", "up")
  for n in (NODE_A, NODE_B):
    for k in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0",
              "net.ipv4.conf.default.rp_filter=0"):
      sh("ip", "netns", "exec", n, "sysctl", "-qw", k)
  # Native routing: each node's podCIDR via that node.
  sh("ip", "-n", NODE_A, "route", "add", CIDR[NODE_B], "via", B_IP)
  sh("ip", "-n", NODE_B, "route", "add", CIDR[NODE_A], "via", A_IP)
  for name, (ns, node, dev, addr) in PODS.items():
    sh("ip", "link", "add", dev, "netns", node, "type", "veth", "peer",
       "name", "eth0", "netns", ns)
    sh("ip", "-n", node, "link", "set", dev, "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/32", "dev", "eth0")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", GATEWAY, "dev", "eth0")
    sh("ip", "-n", ns, "route", "add", "default", "via", GATEWAY, "dev",
       "eth0")
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr", mac(node, dev),
       "dev", "eth0", "nud", "permanent")
    sh("ip", "-n", node, "route", "replace", f"{addr}/32", "dev", dev)
    sh("ip", "-n", node, "neigh", "replace", addr, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, addr],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  time.sleep(0.5)
  return servers


def setup_node(work, n, mode, c):
  """Compile the agent's policy for node `n` and stage it; the plan."""
  (work / "bpffs").mkdir(parents=True)
  sh("mount", "-t", "bpf", "bpf", work / "bpffs")
  (work / "bundles").mkdir()
  config = translate.Config(node_name=n, nodeports=True,
                            nodeport_mode="dsr", masquerade=False,
                            sockets=False, table_dir=str(work / "tables"))
  assert config.dsr
  plan = translate.translate(c, ids.Allocator(), config)
  assert "dsr = dsr_peers" in plan.text
  (work / "fd.yaml").write_text(
      "watch:\n  enabled: false\n"
      f"  source: {work}/rules.fw\n"
      f"  compiled_dir: {work}/bundles\n"
      f"endpoints:\n  tc: {mode}\n")
  (work / "rules.fw").write_text(plan.text)
  sh(*FWL, "compile", work / "rules.fw", "--bundle", work / "bundles" / "v1")
  os.symlink("v1", work / "bundles" / "current")
  return plan


def attach(fd, n, plan):
  """The node's pod and its uplink, as the agent attaches them, and
  every table of the plan; True when all answered ok."""
  ok = True
  for name, (ns, node, dev, addr) in PODS.items():
    if node != n:
      continue
    r = fd.ask("attach", {"ifname": dev, "ident": plan.pod_idents[f"x/{name}"],
                          "zone": "pods", "addrs": [addr],
                          "mac": mac(ns, "eth0")})
    ok &= r.get("ok") is True
  r = fd.ask("attach", {"ifname": "up0", "ident": ids.HOST,
                        "zone": translate.UPLINK_ZONE, "addrs": [ADDR[n]],
                        "mac": mac(n, "up0")})
  ok &= r.get("ok") is True
  ops = [{"op": "add", "table": t, "entries": sorted(e)}
         for t, e in plan.tables.items() if e]
  r = fd.ask("batch", {"ops": ops})
  return ok and r.get("ok") is True


def sniff(seconds):
  """Start capturing on the switch's ports to the two nodes; call the
  result to get what it saw."""
  proc = subprocess.Popen(
      ["ip", "netns", "exec", SWITCH, sys.executable, "-c", SNIFF,
       str(seconds), "sa", "sb"], stdout=subprocess.PIPE, text=True)
  time.sleep(0.3)

  def done():
    out, _ = proc.communicate(timeout=seconds + 10)
    return json.loads(out or "[]")
  return done


def answers(frames, port, proto=6, size=False):
  """{switch port: how many frames (or, `size`, bytes) left a node from
  the frontend}."""
  out = {"sa": 0, "sb": 0}
  for f in frames:
    if (f["src"] == A_IP and f.get("sport") == port
        and f["proto"] == proto and f["dst"] == X_IP):
      out[f["dev"]] += f["len"] if size else 1
  return out


def _through_a(frames):
  """The bytes node A sent, of a capture: the forward direction's ACKs
  alone under DSR, the whole answer as well under snat."""
  return sum(f["len"] for f in frames if f["dev"] == "sa")


def stats(c):
  """(median, p90) of a list of microsecond timings, failures apart."""
  ok = sorted(v for v in c if v >= 0)
  if not ok:
    return None, None, len(c)
  return (statistics.median(ok), ok[int(len(ok) * 0.9) - 1],
          len(c) - len(ok))


def run(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  base = pathlib.Path(tempfile.mkdtemp(prefix=f"fds-{mode}-"))
  fds = {NODE_A: Fd(base / "a", NODE_A), NODE_B: Fd(base / "b", NODE_B)}
  servers = []
  try:
    servers = build_network()
    c = cluster()
    plans = {n: setup_node(fd.work, n, mode, c) for n, fd in fds.items()}

    # 0. Up.
    started = all(fd.start() for fd in fds.values())
    time.sleep(0.5)
    attached = all(attach(fd, n, plans[n]) for n, fd in fds.items())
    peers = sorted(plans[NODE_A].tables.get("dsr_peers", ()))
    results["0. both fds up, pods and uplinks attached, tables written"] = (
        started and attached and bool(peers),
        f"started={started} attached={attached} dsr_peers on A={peers}")

    # 1-3. One fetch through node A's NodePort, watched on the switch.
    seen = sniff(3)
    got = in_ns(CLIENT, FETCH, A_IP, NODEPORT)
    frames = seen()
    results["1. X reaches the NodePort on node A, and pb sees X's own "
            "address"] = (got == X_IP, f"pb saw {got!r}")
    out = answers(frames, NODEPORT)
    results["2. the answer leaves node B's port for X, never node A's"] = (
        out["sb"] > 0 and out["sa"] == 0, f"frames from {A_IP}:{NODEPORT} "
        f"by port: {out}")
    to_b = [f for f in frames if f["dev"] == "sa" and f["dst"] ==
            PODS["pb"][3] and f["proto"] == 6]
    syns = [f for f in to_b if f.get("flags", 0) & 0x12 == 0x02]
    rest = [f for f in to_b if f not in syns]
    want_opt = "9e08" + NODEPORT.to_bytes(2, "big").hex() + "ac1e0002"
    results["3. the SYN node A sent on carried the frontend in its option, "
            "and nothing after it did"] = (
        bool(syns) and all(f["ihl"] == 7 and f["opt"] == want_opt
                           for f in syns)
        and bool(rest) and all(f["ihl"] == 5 for f in rest)
        and all(f["src"] == X_IP for f in to_b),
        f"SYNs {[(f['ihl'], f['opt']) for f in syns]}; "
        f"{len(rest)} later segments, IHLs {sorted({f['ihl'] for f in rest})}")

    # 4. Bulk.
    seen = sniff(5)
    n = in_ns(CLIENT, BULK, A_IP, NODEPORT + 2)
    out = answers(seen_bulk := seen(), NODEPORT + 2, size=True)
    results["4. 1 MB through the NodePort, every byte from node B"] = (
        n == "1000000" and out["sb"] > 0 and out["sa"] == 0,
        f"bytes={n}; reply bytes on the wire by port: {out}; node A "
        f"sent {_through_a(seen_bulk)} bytes")

    # 5. UDP.
    seen = sniff(3)
    got = in_ns(CLIENT, UDP, A_IP, UDP_NODEPORT)
    out = answers(seen(), UDP_NODEPORT, proto=17)
    results["5. a UDP datagram is answered from the NodePort by node B, "
            "and pb sees X"] = (
        got == f"{X_IP} {A_IP}:{UDP_NODEPORT}" and out["sb"] > 0
        and out["sa"] == 0, f"answer={got!r}; frames by port: {out}")

    dsr_times = [int(v) for v in in_ns(
        CLIENT, TIMED, A_IP, NODEPORT, 200, timeout=120).split()]

    # 6. Control: node B stops saying it reads the option; node A's next
    # pass drops it from `dsr_peers`.
    c.nodes[NODE_B] = dataclasses.replace(c.nodes[NODE_B], dsr="")
    want = translate.dsr_ranges(c)
    gone = sorted(set(peers) - want)
    r = fds[NODE_A].ask("batch", {"ops": [
      {"op": "del", "table": "dsr_peers", "entries": gone}]})
    seen = sniff(3)
    got = in_ns(CLIENT, FETCH, A_IP, NODEPORT)
    out = answers(seen(), NODEPORT)
    seen = sniff(5)
    n = in_ns(CLIENT, BULK, A_IP, NODEPORT + 2)
    snat_bulk = seen()
    results["6. without node B's word, snat_remote: answered through node "
            "A, and pb sees node A"] = (
        r.get("ok") is True and got == A_IP and out["sa"] > 0
        and out["sb"] == 0 and n == "1000000",
        f"removed {gone}; pb saw {got!r}; frames by port: {out}; 1 MB: "
        f"node A sent {_through_a(snat_bulk)} bytes")
    snat_times = [int(v) for v in in_ns(
        CLIENT, TIMED, A_IP, NODEPORT, 200, timeout=120).split()]

    # 7. Timing, reported.
    d, s = stats(dsr_times), stats(snat_times)
    results["7. 200 fetches each way (median / p90 us, failed)"] = (
        d[2] == 0 and s[2] == 0,
        f"dsr {d[0]} / {d[1]}, {d[2]} failed; snat {s[0]} / {s[1]}, "
        f"{s[2]} failed")
  finally:
    for fd in fds.values():
      fd.stop()
    for s in servers:
      s.terminate()
      s.wait()
    for ns in (NODE_A, NODE_B, SWITCH, CLIENT, POD_A, POD_B):
      sh("ip", "netns", "del", ns, check=False, quiet=True)
    for fd in fds.values():
      sh("umount", fd.work / "bpffs", check=False, quiet=True)
    print("logs in", base)
  return results


def main(modes):
  """Run every mode and print a verdict per check."""
  ok = True
  for mode in modes:
    results = run(mode)
    print(f"\n== {mode} ==")
    for name, (passed, detail) in results.items():
      print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
      ok &= passed
    # Eight checks, 0 to 7. Fewer means one never ran.
    ok &= len(results) == 8
  return 0 if ok else 1


def cli():
  """Parse arguments, check for root, and run."""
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
    print("this test attaches real tc programs, and needs root",
          file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  if not FD.exists():
    print(f"no fd binary at {args.fd}", file=sys.stderr)
    return 2
  FWL = shlex.split(args.fwl)
  return main(["tcx", "clsact"] if args.mode == "both" else [args.mode])


if __name__ == "__main__":
  sys.exit(cli())
