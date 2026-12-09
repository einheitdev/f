#!/usr/bin/env python3
"""Encryption between two nodes with kernel WireGuard, as root.

Two network namespaces stand in for two nodes, joined only through a
router, R, on two different subnets, as in test_encap.py. Each runs the
real fd with the policy f-agent generates for `encryption: wireguard`
(translate.translate over a model of this very cluster), and has a
WireGuard device made, keyed and given its peers by the agent's own code
(f_agent/wireguard.py's Device, desired_peers, sync_table, sync_rules;
node.sync_routes): the device, its key file, `wg syncconf` of the
configuration the agent writes, every other node's podCIDR routed into
it, and the table and rules that send pods' packets for other nodes' own
addresses into it.

Node B's api pod admits only `frontend` (node A's pa) on tcp/8080; its
db pod admits anything. Every pod is dual-stack. Each node numbers its
identities on its own: the receiver reads a sender by address, from its
ipcache, which WireGuard's allowed IPs vouch for.

  0. both fds up, pods and uplinks attached, tables written, devices up;
  1. frontend -> api across the nodes connects; api sees the pod;
  2. what R carried between the nodes was UDP 51871 alone: no pod
     address in any header, and the server's answer nowhere in any
     frame's bytes;
  3. the other pod on node A is refused at api (NetworkPolicy, by
     identity read from the ipcache);
  4. frontend -> api over IPv6 connects, and R carried only WireGuard;
  5. a packet node A sends through its device with an inner source in a
     third node's pod range (node B has that node as a peer, with its
     own key) is dropped by node B's WireGuard: db never sees it; the
     same packet with pa's own address is delivered;
  6. a plain packet from the wire, R claiming pa's address, for db: dropped
     at node B's uplink (`podnets`), db never sees it; the same from an
     outside address is delivered; over IPv6 too;
  7. node A's own process reaches db, and the reply comes back through
     the device: R carried only WireGuard;
  8. pa reaches node B's own address (a server in node B's namespace)
     through the device, and the server sees pa's address;
  9. ping and ping6 across the nodes, both ways;
 10. 300 KB from api to frontend (the pods' MTU is the uplink's less 60);
 11. a NodePort from outside (X, behind R) via node A to db on node B,
     while node A does not yet say it hands off (`f.einheit.dev/
     wireguard-handoff`, as an older agent would not): answered, and the
     answer crosses node B's uplink in the clear -- what this test sees
     when the reply is not encrypted;
 12. the same once node A says it does (node B routes node A's address
     into its device for every port, table 248): answered, db sees node
     A, and node B's uplink carried WireGuard alone, no plaintext;
 13. the same over IPv6;
 14. pa reaches a server on node B's own address at a port of the
     masquerade's (62000) through the device: no mapping, so node B's
     device leaves it to the stack rather than handing it to the uplink.

Needs root and the wireguard module ALREADY loaded: the test never loads
it (making a wireguard link would), and exits 77 (skipped) without it.
Run it in a mount namespace of its own, so the bpffs it mounts is
private:

  sudo unshare -m --propagation private \\
    env PYTHONPATH=agent:fwl python3 tests/system/test_wireguard.py \\
      --fd build/fwd --fwl fwl --mode tcx

Attaches to nothing outside the namespaces it creates; each fd runs in a
mount namespace of its own with a private /run/f.
"""

import argparse
import dataclasses
import json
import os
import pathlib
import select
import shlex
import shutil
import signal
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
from f_agent import node as agent_node  # noqa: E402
from f_agent import translate  # noqa: E402
from f_agent import wireguard  # noqa: E402

FD = None
FWL = None
NODE_A = "ffwa"
NODE_B = "ffwb"
ROUTER = "ffwr"
# The outside: a client behind R, on a subnet of its own.
OUTSIDE = "ffwx"
X_IP = "203.0.113.9"
X_IP6 = "2001:db8:c::9"
NODEPORT = 30080
# A port of the masquerade's range, served on node B's own address.
HIGH_PORT = 62000
NAMES = {NODE_A: "a", NODE_B: "b"}
A_IP = "192.0.2.1"
B_IP = "198.51.100.2"
A_IP6 = "2001:db8:a::1"
B_IP6 = "2001:db8:b::2"
GATEWAY = "169.254.1.1"
GATEWAY6 = "fe80::1"
UPLINK_MTU = 1500
MTU = UPLINK_MTU - wireguard.OVERHEAD4
PORT = wireguard.DEFAULT_PORT
# What the servers answer with: looked for in every frame R carries.
MARKER = "f-wireguard-plaintext-marker"
PODS = {
  # pod -> (namespace, node, host-side veth, IPv4, IPv6, labels)
  "pa": ("ffwpa", NODE_A, "wpa", "10.244.0.10", "fd00:10:244::10",
         {"app": "frontend"}),
  "po": ("ffwpo", NODE_A, "wpo", "10.244.0.11", "fd00:10:244::11",
         {"app": "other"}),
  "pb": ("ffwpb", NODE_B, "wpb", "10.244.1.20", "fd00:10:244:1::20",
         {"app": "api"}),
  "pd": ("ffwpd", NODE_B, "wpd", "10.244.1.21", "fd00:10:244:1::21",
         {"app": "db"}),
}
CIDR = {NODE_A: "10.244.0.0/24", NODE_B: "10.244.1.0/24"}
CIDR6 = {NODE_A: "fd00:10:244::/64", NODE_B: "fd00:10:244:1::/64"}
ADDR = {NODE_A: A_IP, NODE_B: B_IP}
ADDR6 = {NODE_A: A_IP6, NODE_B: B_IP6}
# A third node only node B knows, as a peer with a key of its own and
# no device anywhere: the pod range node A must not be able to claim.
NODE_C_CIDR = "10.244.2.0/24"
NODE_C_POD = "10.244.2.7"
OPS = {"batch": 24, "attach": 25, "list": 27}

# tcp/8080 (or the 5th argument): "<name> <peer> MARKER"; tcp/8082:
# 300 KB then close; udp/9999: every datagram's source, one per line, on
# stdout.
SERVER = r"""
import socket, sys, threading
name, addr, marker = sys.argv[1], sys.argv[2], sys.argv[3]
port = int(sys.argv[4]) if len(sys.argv) > 4 else 8080
family = socket.AF_INET6 if ":" in addr else socket.AF_INET
def web():
  s = socket.socket(family)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, port))
  s.listen(128)
  while True:
    c, peer = s.accept()
    c.sendall(f"{name} {peer[0]} {marker}\n".encode())
    c.close()
def bulk():
  s = socket.socket(family)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8082))
  s.listen(16)
  while True:
    c, _ = s.accept()
    c.sendall(b"x" * 300000)
    c.close()
def dgrams():
  s = socket.socket(family, socket.SOCK_DGRAM)
  s.bind((addr, 9999))
  while True:
    data, peer = s.recvfrom(2048)
    print(peer[0], data.decode(errors="replace"), flush=True)
for f in (web, bulk, dgrams):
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
  s = socket.create_connection((sys.argv[1], 8082), timeout=3)
  while True:
    b = s.recv(65536)
    if not b:
      break
    n += len(b)
except OSError:
  pass
print(n)
"""

# A UDP datagram to <dst>:9999 from <src>, whatever this namespace's
# addresses are (IP_HDRINCL / IPV6_HDRINCL), routed by its destination.
SPOOF = r"""
import socket, struct, sys
src, dst, payload = sys.argv[1], sys.argv[2], sys.argv[3].encode()
def csum(b):
  if len(b) % 2:
    b += b"\0"
  s = sum(struct.unpack(f">{len(b)//2}H", b))
  while s >> 16:
    s = (s & 0xffff) + (s >> 16)
  return ~s & 0xffff
if ":" in dst:
  fam, a, b = socket.AF_INET6, socket.inet_pton(socket.AF_INET6, src), \
      socket.inet_pton(socket.AF_INET6, dst)
  udp = struct.pack(">HHHH", 40000, 9999, 8 + len(payload), 0) + payload
  ph = a + b + struct.pack(">I3xB", len(udp), 17)
  udp = udp[:6] + struct.pack(">H", csum(ph + udp) or 0xffff) + udp[8:]
  ip = struct.pack(">IHBB", 6 << 28, len(udp), 17, 64) + a + b
  s = socket.socket(fam, socket.SOCK_RAW, socket.IPPROTO_RAW)
  for _ in range(3):
    s.sendto(ip + udp, (dst, 0))
else:
  a, b = socket.inet_aton(src), socket.inet_aton(dst)
  udp = struct.pack(">HHHH", 40000, 9999, 8 + len(payload), 0) + payload
  ph = a + b + struct.pack(">BBH", 0, 17, len(udp))
  udp = udp[:6] + struct.pack(">H", csum(ph + udp) or 0xffff) + udp[8:]
  ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17,
                   0, a, b)
  ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
  s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
  for _ in range(3):
    s.sendto(ip + udp, (dst, 0))
"""

# On R: every frame on its two interfaces for `secs`: its addresses, its
# protocol and UDP port, and whether MARKER is anywhere in its bytes.
SNIFF = r"""
import json, select, socket, struct, sys, time
secs, marker = float(sys.argv[1]), sys.argv[2].encode()
socks = []
for dev in sys.argv[3:]:
  s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
  s.bind((dev, 3))
  socks.append(s)
out = []
end = time.time() + secs
while time.time() < end:
  r, _, _ = select.select(socks, [], [], 0.1)
  for s in r:
    f, a = s.recvfrom(65535)
    if a[2] == 4:
      continue
    rec = {"marker": marker in f}
    if len(f) >= 54 and f[12:14] == b"\x86\xdd":
      rec.update(src=socket.inet_ntop(socket.AF_INET6, f[22:38]),
                 dst=socket.inet_ntop(socket.AF_INET6, f[38:54]),
                 proto=f[20])
      l4 = 54
    elif len(f) >= 34 and f[12:14] == b"\x08\x00":
      rec.update(src=socket.inet_ntoa(f[26:30]),
                 dst=socket.inet_ntoa(f[30:34]), proto=f[23])
      l4 = 14 + (f[14] & 15) * 4
    else:
      continue
    if rec["proto"] == 17 and len(f) >= l4 + 4:
      rec["sport"], rec["dport"] = struct.unpack(">HH", f[l4:l4 + 4])
    out.append(rec)
print(json.dumps(out))
"""


def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def ns_runner(ns):
  """The agent's `run(argv, stdin=None)`, inside namespace `ns`."""
  def run(argv, stdin=None):
    return subprocess.run(["ip", "netns", "exec", ns] + list(argv),
                          check=True, capture_output=True, text=True,
                          input=stdin).stdout
  return run


def ns_exists(ns):
  """The agent's `exists(name)`, inside namespace `ns`."""
  def exists(name):
    return sh("ip", "-n", ns, "link", "show", name, check=False,
              quiet=True).returncode == 0
  return exists


def in_ns(ns, script, *args):
  """Run a Python snippet in a namespace; its stdout."""
  r = sh("ip", "netns", "exec", ns, sys.executable, "-c", script, *args,
         check=False, quiet=True)
  return r.stdout.strip()


def fetch(ns, addr, port=8080):
  """One TCP fetch from `ns`: (server, peer it saw) or None."""
  line = in_ns(ns, FETCH, addr, port)
  return tuple(line.split()[:2]) if line else None


def ping(ns, addr):
  """Whether one ping from `ns` to `addr` (either family) is answered."""
  return sh("ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "2", addr,
            check=False, quiet=True).returncode == 0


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
  """The model the agent would see: two nodes, four pods, the policy,
  and node C, which only node B has as a peer."""
  c = model.Cluster()
  for n in (NODE_A, NODE_B):
    c.nodes[n] = model.Node(n, (ADDR[n],), CIDR[n], (ADDR6[n],), CIDR6[n])
  c.nodes["ffwc"] = model.Node("ffwc", ("203.0.113.50",), NODE_C_CIDR)
  c.namespaces["x"] = model.Namespace("x", {})
  for name, (_ns, n, _dev, ip, ip6, labels) in PODS.items():
    c.pods[f"x/{name}"] = model.Pod("x", name, labels=labels, ip=ip, ip6=ip6,
                                    node=n, phase="Running")
  # A NodePort Service whose one backend, db, is on node B
  # (externalTrafficPolicy: Cluster): what arrives at node A is sent on.
  c.services["x/web"] = model.Service(
    "x", "web", ("10.96.0.50",),
    (model.ServicePort("http", 80, "TCP", 8080, node_port=NODEPORT),),
    type="NodePort", cluster_ips6=("fd00:10:96::50",))
  pd = PODS["pd"]
  c.slices["x/web-4"] = model.EndpointSlice(
    "x", "web-4", "web", (("http", 8080, "TCP"),),
    (model.Endpoint(pd[3], node=NODE_B),))
  c.slices["x/web-6"] = model.EndpointSlice(
    "x", "web-6", "web", (("http", 8080, "TCP"),),
    (model.Endpoint(pd[4], node=NODE_B),), family=6)
  c.policies["x/api"] = model.Policy("x", "api", {
    "podSelector": {"matchLabels": {"app": "api"}},
    "ingress": [{"from": [{"podSelector": {"matchLabels":
                                           {"app": "frontend"}}}],
                 "ports": [{"protocol": "TCP", "port": 8080}]}]})
  return c


def build_network():
  """Two nodes on two subnets of R, both families, and the pods."""
  servers = []
  pod_ns = [p[0] for p in PODS.values()]
  for ns in [NODE_A, NODE_B, ROUTER, OUTSIDE] + pod_ns:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  # X, the outside, on a subnet of its own behind R.
  sh("ip", "link", "add", "up0", "netns", OUTSIDE, "type", "veth", "peer",
     "name", "rx", "netns", ROUTER)
  sh("ip", "-n", ROUTER, "addr", "add", "203.0.113.254/24", "dev", "rx")
  sh("ip", "-n", ROUTER, "-6", "addr", "add", "2001:db8:c::fe/64", "dev",
     "rx", "nodad")
  sh("ip", "-n", ROUTER, "link", "set", "rx", "up")
  sh("ip", "-n", OUTSIDE, "addr", "add", f"{X_IP}/24", "dev", "up0")
  sh("ip", "-n", OUTSIDE, "-6", "addr", "add", f"{X_IP6}/64", "dev", "up0",
     "nodad")
  sh("ip", "-n", OUTSIDE, "link", "set", "up0", "up")
  sh("ip", "-n", OUTSIDE, "route", "add", "default", "via", "203.0.113.254")
  sh("ip", "-n", OUTSIDE, "-6", "route", "add", "default", "via",
     "2001:db8:c::fe")
  for ns, rside, rip, rip6 in ((NODE_A, "ra", "192.0.2.254",
                                "2001:db8:a::fe"),
                               (NODE_B, "rb", "198.51.100.254",
                                "2001:db8:b::fe")):
    sh("ip", "link", "add", "up0", "netns", ns, "type", "veth", "peer",
       "name", rside, "netns", ROUTER)
    sh("ip", "-n", ROUTER, "addr", "add", f"{rip}/24", "dev", rside)
    sh("ip", "-n", ROUTER, "-6", "addr", "add", f"{rip6}/64", "dev", rside,
       "nodad")
    sh("ip", "-n", ROUTER, "link", "set", rside, "up")
    sh("ip", "-n", ns, "addr", "add", f"{ADDR[ns]}/24", "dev", "up0")
    sh("ip", "-n", ns, "-6", "addr", "add", f"{ADDR6[ns]}/64", "dev", "up0",
       "nodad")
    sh("ip", "-n", ns, "link", "set", "up0", "mtu", UPLINK_MTU, "up")
    sh("ip", "-n", ns, "route", "add", "default", "via", rip)
    sh("ip", "-n", ns, "-6", "route", "add", "default", "via", rip6)
    for k in ("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
              "net.ipv4.conf.all.rp_filter=0",
              "net.ipv4.conf.default.rp_filter=0"):
      sh("ip", "netns", "exec", ns, "sysctl", "-qw", k)
  for k in ("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"):
    sh("ip", "netns", "exec", ROUTER, "sysctl", "-qw", k)
  # R routes node B's pods to node B: only for the forgeries of check 6.
  # Nothing of the encrypted path needs it.
  sh("ip", "-n", ROUTER, "route", "add", CIDR[NODE_B], "via", B_IP)
  sh("ip", "-n", ROUTER, "-6", "route", "add", CIDR6[NODE_B], "via", B_IP6)
  for name, (ns, node, dev, addr, addr6, _labels) in PODS.items():
    sh("ip", "link", "add", dev, "mtu", MTU, "netns", node, "type", "veth",
       "peer", "name", "eth0", "mtu", MTU, "netns", ns)
    sh("ip", "-n", node, "link", "set", dev, "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/32", "dev", "eth0")
    sh("ip", "-n", ns, "-6", "addr", "add", f"{addr6}/128", "dev", "eth0",
       "nodad")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", GATEWAY, "dev", "eth0")
    sh("ip", "-n", ns, "route", "add", "default", "via", GATEWAY, "dev",
       "eth0")
    sh("ip", "-n", ns, "-6", "route", "add", GATEWAY6, "dev", "eth0")
    sh("ip", "-n", ns, "-6", "route", "add", "default", "via", GATEWAY6,
       "dev", "eth0")
    node_mac = mac(node, dev)
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr", node_mac,
       "dev", "eth0", "nud", "permanent")
    sh("ip", "-n", ns, "-6", "neigh", "replace", GATEWAY6, "lladdr",
       node_mac, "dev", "eth0", "nud", "permanent")
    pod_mac = mac(ns, "eth0")
    sh("ip", "-n", node, "route", "replace", f"{addr}/32", "dev", dev)
    sh("ip", "-n", node, "neigh", "replace", addr, "lladdr", pod_mac, "dev",
       dev, "nud", "permanent")
    sh("ip", "-n", node, "-6", "route", "replace", f"{addr6}/128", "dev",
       dev)
    sh("ip", "-n", node, "-6", "neigh", "replace", addr6, "lladdr", pod_mac,
       "dev", dev, "nud", "permanent")
    for a in (addr, addr6):
      servers.append(subprocess.Popen(
          ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, name, a,
           MARKER], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
  # A server on node B's own address, for check 8, and one at a port of
  # the masquerade's, for check 14.
  servers.append(subprocess.Popen(
      ["ip", "netns", "exec", NODE_B, sys.executable, "-c", SERVER, "nodeb",
       B_IP, MARKER], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  servers.append(subprocess.Popen(
      ["ip", "netns", "exec", NODE_B, sys.executable, "-c", SERVER,
       "nodeb-high", B_IP, MARKER, str(HIGH_PORT)],
      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  time.sleep(0.5)
  return servers


def setup_wireguard(base, c):
  """Each node's device, keyed, sized, its peers, the routes into it,
  and the table and rules for pods' packets to other nodes' addresses:
  all by the agent's own code, run inside the node's namespace. Node C's
  key is published for node B to make it a peer; node C has no device."""
  devices = {}
  for n in (NODE_A, NODE_B):
    devices[n] = wireguard.Device(str(base / NAMES[n] / "wg" / "private.key"),
                                  PORT, run=ns_runner(n), exists=ns_exists(n))
    devices[n].load_key()
  # What each agent publishes, as the informer would show it.
  for n in (NODE_A, NODE_B):
    c.nodes[n] = model.Node(
      n, c.nodes[n].internal_ips, c.nodes[n].pod_cidr,
      c.nodes[n].internal_ips6, c.nodes[n].pod_cidr6,
      wg_key=devices[n].public,
      wg_endpoint=wireguard.format_endpoint(ADDR[n], PORT))
  c_key = wireguard.public_key(wireguard.generate_private_key())
  node_c = c.nodes["ffwc"]
  peers = {}
  for n in (NODE_A, NODE_B):
    dev = devices[n]
    dev.ensure(MTU)
    view = dict(c.nodes)
    if n == NODE_A:
      # Node A does not know node C at all.
      view.pop("ffwc")
    else:
      view["ffwc"] = model.Node(node_c.name, node_c.internal_ips,
                                node_c.pod_cidr, wg_key=c_key,
                                wg_endpoint="203.0.113.50:51871")
    peers[n], problems = wireguard.desired_peers(view, n, dev.public)
    assert not problems, problems
    dev.sync_peers(peers[n])
    run = ns_runner(n)
    agent_node.sync_routes(view, n, run, {"dev": dev.name, "src": ADDR[n]},
                           wireguard=True)
    agent_node.sync_routes(view, n, run, {"dev": dev.name, "src": ADDR6[n]},
                           family=6, wireguard=True)
    for family, cidr in ((4, CIDR[n]), (6, CIDR6[n])):
      wireguard.sync_table(view, n, family, dev.name, run)
      wireguard.sync_rules(cidr, family, run)
  return devices, peers


def setup_node(work, n, mode, c):
  """Compile the agent's policy for node `n` and stage it; the plan."""
  (work / "bpffs").mkdir(parents=True)
  sh("mount", "-t", "bpf", "bpf", work / "bpffs")
  (work / "bundles").mkdir()
  config = translate.Config(node_name=n, encryption="wireguard",
                            masquerade=False, sockets=False, nodeports=True,
                            table_dir=str(work / "tables"))
  # Each node numbers its own identities: nothing carries them.
  plan = translate.translate(c, ids.Allocator(), config)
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
  """The node's pods and its uplink, as the agent attaches them, and
  every table of the plan; True when all answered ok."""
  ok = True
  for name, (ns, node, dev, addr, addr6, _labels) in PODS.items():
    if node != n:
      continue
    r = fd.ask("attach", {"ifname": dev, "ident": plan.pod_idents[f"x/{name}"],
                          "zone": "pods", "addrs": [addr, addr6],
                          "mac": mac(ns, "eth0")})
    ok &= r.get("ok") is True
  r = fd.ask("attach", {"ifname": "up0", "ident": ids.HOST,
                        "zone": translate.UPLINK_ZONE,
                        "addrs": [ADDR[n], ADDR6[n]], "mac": mac(n, "up0")})
  ok &= r.get("ok") is True
  # The device, in the zone that hands its NodePort replies to the uplink.
  r = fd.ask("attach", {"ifname": "f_wg", "ident": ids.REMOTE_NODE,
                        "zone": translate.WIREGUARD_ZONE})
  ok &= r.get("ok") is True
  ops = [{"op": "add", "table": t, "entries": sorted(e)}
         for t, e in plan.tables.items() if e]
  r = fd.ask("batch", {"ops": ops})
  return ok and r.get("ok") is True


def sniff(seconds, devs=("ra", "rb")):
  """Start capturing on R (its side of both nodes' links, or `devs`);
  call the result to get what it saw."""
  proc = subprocess.Popen(
      ["ip", "netns", "exec", ROUTER, sys.executable, "-c", SNIFF,
       str(seconds), MARKER, *devs], stdout=subprocess.PIPE, text=True)
  time.sleep(0.3)

  def done():
    out, _ = proc.communicate(timeout=seconds + 10)
    return json.loads(out or "[]")
  return done


def only_wireguard(frames):
  """(ok, detail): every frame between the nodes is WireGuard's UDP
  between their addresses, none carries a pod's address in a header,
  none carries the marker, and some were seen."""
  nodes = {A_IP, B_IP, A_IP6, B_IP6}
  between = [f for f in frames if f["src"] in nodes and f["dst"] in nodes]
  wg = [f for f in between if f["proto"] == 17
        and PORT in (f.get("sport"), f.get("dport"))]
  pods = [f for f in frames if f["src"].startswith(("10.244.", "fd00:10:244"))
          or f["dst"].startswith(("10.244.", "fd00:10:244"))]
  plain = [f for f in frames if f["marker"]]
  other = [f for f in between if f not in wg]
  return (bool(wg) and not pods and not plain and not other,
          f"{len(wg)} WireGuard frames, {len(pods)} with a pod address, "
          f"{len(plain)} with the plaintext, {len(other)} other between "
          f"the nodes; e.g. {wg[:1]}")


def say_handoff(devices, c, n):
  """Node `n` says it hands off, as its agent would once fd holds its
  device in the handoff zone; the other node routes it into its device
  for every port (table 248), as its agent would on its next pass."""
  c.nodes[n] = dataclasses.replace(c.nodes[n],
                                   wg_handoff=wireguard.HANDOFF_ON)
  for other, dev in devices.items():
    if other == n:
      continue
    for family in (4, 6):
      wireguard.sync_table(c.nodes, other, family, dev.name,
                           ns_runner(other), table=wireguard.HANDOFF_TABLE)


def received(server, seconds=1.5):
  """The lines a pod's UDP server printed in the next `seconds`."""
  data = b""
  fd = server.stdout.fileno()
  end = time.time() + seconds
  while True:
    left = end - time.time()
    if left <= 0:
      break
    ready, _, _ = select.select([fd], [], [], left)
    if ready:
      chunk = os.read(fd, 65536)
      if not chunk:
        break
      data += chunk
  return [line for line in data.decode(errors="replace").splitlines()
          if line.strip()]


def run(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  base = pathlib.Path(tempfile.mkdtemp(prefix=f"ffw-{mode}-"))
  fds = {NODE_A: Fd(base / "a", NODE_A), NODE_B: Fd(base / "b", NODE_B)}
  servers = []
  pa, po, pb, pd = (PODS[p][0] for p in ("pa", "po", "pb", "pd"))
  pa_ip, pb_ip, pd_ip = PODS["pa"][3], PODS["pb"][3], PODS["pd"][3]
  pa6, pb6, pd6 = PODS["pa"][4], PODS["pb"][4], PODS["pd"][4]
  try:
    servers = build_network()
    # The UDP server of db's IPv4 and IPv6 address (SERVER's stdout).
    pd_udp = servers[6]
    pd_udp6 = servers[7]
    c = cluster()
    devices, peers = setup_wireguard(base, c)
    plans = {n: setup_node(fd.work, n, mode, c) for n, fd in fds.items()}

    # 0. Up.
    started = all(fd.start() for fd in fds.values())
    time.sleep(0.5)
    attached = all(attach(fd, n, plans[n]) for n, fd in fds.items())
    shown = {n: sh("ip", "netns", "exec", n, "wg", "show", "f_wg", "dump",
                   quiet=True).stdout.count("\n") - 1 for n in fds}
    results["0. both fds up, pods and uplinks attached, tables written, "
            "devices up with their peers"] = (
        started and attached and shown == {NODE_A: 1, NODE_B: 2},
        f"started={started} attached={attached} peers={shown} "
        f"mtu={devices[NODE_A].mtu}")

    # 1 and 2. frontend -> api, watched from R.
    seen = sniff(4)
    got = fetch(pa, pb_ip)
    ok, detail = only_wireguard(seen())
    results["1. frontend -> api across the nodes connects, and api sees "
            "the pod"] = (got == ("pb", pa_ip), f"answer={got}")
    results["2. R carried WireGuard alone: no pod address, no plaintext"] = (
        ok, detail)

    # 3. NetworkPolicy, by the identity node B reads from its ipcache.
    denied = fetch(po, pb_ip)
    results["3. the other pod is refused at api"] = (
        denied is None, f"answer={denied}")

    # 4. IPv6.
    seen = sniff(4)
    got6 = fetch(pa, pb6)
    ok6, detail6 = only_wireguard(seen())
    results["4. frontend -> api over IPv6 connects, through WireGuard "
            "alone"] = (got6 == ("pb", pa6) and ok6,
                        f"answer={got6}; {detail6}")

    # 5. Cryptokey routing: node A sends, through its own device, a
    # datagram claiming node C's pod.
    received(pd_udp, 0.2)
    in_ns(NODE_A, SPOOF, NODE_C_POD, pd_ip, "from-c")
    spoofed = received(pd_udp)
    in_ns(NODE_A, SPOOF, pa_ip, pd_ip, "from-pa")
    honest = received(pd_udp)
    results["5. an inner source outside node A's allowed IPs is dropped by "
            "node B's WireGuard; pa's own address is delivered"] = (
        not any("from-c" in s for s in spoofed)
        and any(s.startswith(pa_ip) and "from-pa" in s for s in honest),
        f"claiming node C: {spoofed}; as pa: {honest}")

    # 6. The wire, bypassing WireGuard.
    received(pd_udp, 0.2)
    in_ns(ROUTER, SPOOF, pa_ip, pd_ip, "plain-pa")
    forged = received(pd_udp)
    in_ns(ROUTER, SPOOF, "203.0.113.9", pd_ip, "plain-outside")
    outside = received(pd_udp)
    received(pd_udp6, 0.2)
    in_ns(ROUTER, SPOOF, pa6, pd6, "plain-pa6")
    forged6 = received(pd_udp6)
    in_ns(ROUTER, SPOOF, "2001:db8:ffff::9", pd6, "plain-outside6")
    outside6 = received(pd_udp6)
    results["6. a pod's address from the wire is dropped at node B's "
            "uplink; an outside address is delivered; both families"] = (
        not forged and not forged6
        and any("plain-outside" in s for s in outside)
        and any("plain-outside6" in s for s in outside6),
        f"forged={forged} outside={outside} forged6={forged6} "
        f"outside6={outside6}")

    # 7. Node A's own process to db, and back.
    seen = sniff(4)
    got = fetch(NODE_A, pd_ip)
    ok, detail = only_wireguard(seen())
    results["7. node A's own process reaches db through WireGuard, both "
            "ways"] = (got == ("pd", A_IP) and ok, f"answer={got}; {detail}")

    # 8. A pod to another node's own address.
    seen = sniff(4)
    got = fetch(pa, B_IP)
    ok, detail = only_wireguard(seen())
    results["8. pa reaches node B's own address through WireGuard, and is "
            "seen as itself"] = (got == ("nodeb", pa_ip) and ok,
                                 f"answer={got}; {detail}")

    # 9. Ping, both families, both ways.
    p = [ping(pa, pd_ip), ping(pd, pa_ip), ping(pa, pd6), ping(pd, pa6)]
    results["9. ping and ping6 across the nodes, both ways"] = (
        all(p), f"a->b={p[0]} b->a={p[1]} a->b6={p[2]} b->a6={p[3]}")

    # 10. Bulk, B's api to A's frontend.
    n = in_ns(pb, BULK, pa_ip)
    results["10. 300 KB across WireGuard"] = (n == "300000", f"bytes={n}")

    # 11. A NodePort via node A to db on node B, node A not yet saying
    # it hands off: the reply leaves node B in the clear, as before.
    seen = sniff(4, ("rb",))
    got = fetch(OUTSIDE, A_IP, NODEPORT)
    frames = seen()
    plain = [f for f in frames if f["marker"]]
    results["11. without node A's handoff, the NodePort reply crosses "
            "node B's uplink in the clear"] = (
        got == ("pd", A_IP) and bool(plain),
        f"answer={got}; {len(plain)} frames with the plaintext on rb")

    # 12. Node A says it hands off: node B sends the reply through its
    # device, node A hands it to its uplink.
    say_handoff(devices, c, NODE_A)
    shown = sh("ip", "-n", NODE_B, "route", "show", "table",
               wireguard.HANDOFF_TABLE, quiet=True).stdout.strip()
    seen = sniff(4, ("rb",))
    got = fetch(OUTSIDE, A_IP, NODEPORT)
    ok, detail = only_wireguard(seen())
    results["12. with it, the NodePort reply crosses node B's uplink as "
            "WireGuard alone, and is answered"] = (
        got == ("pd", A_IP) and ok,
        f"answer={got}; table 248 on B: {shown!r}; {detail}")

    # 13. The same over IPv6.
    seen = sniff(4, ("rb",))
    got6 = fetch(OUTSIDE, A_IP6, NODEPORT)
    ok6, detail6 = only_wireguard(seen())
    results["13. an IPv6 NodePort reply crosses node B's uplink as "
            "WireGuard alone, and is answered"] = (
        got6 == ("pd", A_IP6) and ok6, f"answer={got6}; {detail6}")

    # 14. A pod to a port of the masquerade's range on node B's own
    # address, now through the device: no mapping, not handed.
    say_handoff(devices, c, NODE_B)
    seen = sniff(4)
    got = fetch(pa, B_IP, HIGH_PORT)
    ok, detail = only_wireguard(seen())
    results["14. pa reaches node B's own address at a masquerade port "
            "through WireGuard, delivered on node B"] = (
        got == ("nodeb-high", pa_ip) and ok, f"answer={got}; {detail}")
  finally:
    for fd in fds.values():
      fd.stop()
    for s in servers:
      s.terminate()
      s.wait()
    for ns in [NODE_A, NODE_B, ROUTER, OUTSIDE] + [
        p[0] for p in PODS.values()]:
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
    # Fifteen checks, 0 to 14. Fewer means one never ran.
    ok &= len(results) == 15
  return 0 if ok else 1


def cli():
  """Parse arguments, check for root and the module, and run."""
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
    print("this test makes WireGuard devices and attaches real tc programs, "
          "and needs root", file=sys.stderr)
    return 2
  if not os.path.isdir("/sys/module/wireguard"):
    # Making a wireguard link would load the module: a change to the
    # machine this test does not make.
    print("SKIP: the wireguard module is not loaded (modprobe wireguard "
          "first)", file=sys.stderr)
    return 77
  if not shutil.which("wg"):
    print("no wg (wireguard-tools)", file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  if not FD.exists():
    print(f"no fd binary at {args.fd}", file=sys.stderr)
    return 2
  FWL = shlex.split(args.fwl)
  return main(["tcx", "clsact"] if args.mode == "both" else [args.mode])


if __name__ == "__main__":
  sys.exit(cli())
