#!/usr/bin/env python3
"""Encapsulation between two nodes that share no L2, as root.

Two network namespaces stand in for two nodes, each running the real fd
with the same policy compiled for it. They are joined only through a
router, R, on two different subnets: nothing routes the pods' ranges
between them, so a pod on node A reaches a pod on node B only through
the tunnel. Each node has a collect_md VXLAN device attached to the
policy's tunnel zone, and routes the other node's podCIDR into it:

  endpoints overlay { tunnel = nodes tunnel6 = nodes6 }

Every pod is dual-stack. Node B's policy lets only `frontend` (identity
1000) reach its `api` pod on tcp/8080, judged on the identity the tunnel
carried, over IPv4 and over IPv6 (`ident(pkt.src_ip6, ipcache6,
tunnel)`). Node B's ipcaches hold NONE of node A's pods: the receiver
needs no entry for a remote pod to judge it.

  0. both fds up, pods and the VXLAN devices attached, tables written;
  1. before the tunnel zone is attached, pod -> pod across the nodes
     does not work: there is no other way between them;
  2. frontend -> api across the nodes connects; api sees the pod's own
     address;
  3. what R carried was VXLAN, UDP 8472 between the nodes' addresses,
     VNI 1000 one way and 2000 back, and no packet with a pod's address
     on the outside;
  4. a pod whose identity the policy does not name is refused across
     the nodes -- and still is when node B's ipcache claims its
     address belongs to frontend: the carried identity decides;
  5. ping across the nodes, both ways;
  6. a large transfer across the tunnel, node A to node B (the pods'
     MTU is 1450);
  7. VXLAN forged from R, claiming frontend's identity for an inner
     packet from node A's pod: refused at node B (bad_source), the
     server never sees it;
  8. node A's entries removed from node B's node map at runtime: A's
     pods are refused at B, no recompile; put back, they reach it;
  9. what each fd counted: encapsulated and decapsulated;
 10. IPv6 (`tunnel6 = nodes6`): frontend -> api over IPv6 across the
     nodes connects, and api sees the pod's own IPv6 address;
 11. what R carried was the same IPv4 VXLAN, VNI 1000 one way and 2000
     back, with IPv6 inside, and no pod's IPv6 address on the outside;
 12. the other pod is refused over IPv6 too, even when node B's
     ipcache6 claims its address belongs to frontend;
 13. ping6 across the nodes, both ways.

Run once per attach mode (`--mode tcx`, `--mode clsact`, or both).
Needs root. Attaches to nothing outside the namespaces it creates; each
fd runs in a mount namespace of its own with a private /run/f.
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
NODE_A = "ffea"
NODE_B = "ffeb"
ROUTER = "ffer"
A_IP = "192.0.2.1"
B_IP = "198.51.100.2"
GATEWAY = "10.244.0.1"
VXLAN = "f_vxlan"
MTU = 1450
FRONTEND = 1000
API = 2000
OTHER = 1300
PODS = {
  # pod -> (namespace, node, host-side veth, address, identity)
  "pa": ("ffepa", NODE_A, "epa", "10.244.0.10", FRONTEND),
  "pother": ("ffepo", NODE_A, "epo", "10.244.0.11", OTHER),
  "pb": ("ffepb", NODE_B, "epb", "10.244.1.20", API),
}
# Each pod's IPv6 address, beside its IPv4 one.
PODS6 = {"pa": "fd00:10:244::10", "pother": "fd00:10:244::11",
         "pb": "fd00:10:244:1::20"}
GATEWAY6 = "fe80::1"
CIDR = {NODE_A: "10.244.0.0/24", NODE_B: "10.244.1.0/24"}
CIDR6 = {NODE_A: "fd00:10:244::/64", NODE_B: "fd00:10:244:1::/64"}
ADDR = {NODE_A: A_IP, NODE_B: B_IP}
OPS = {"reload": 4, "batch": 24, "attach": 25, "detach": 26, "list": 27}

POLICY = """table ipcache {{
  kind = cidr4
  value = ident
  max = 256
  source = "{work}/ipcache.txt"
  writable = true
}}

table nodes {{
  kind = cidr4
  value = ipv4
  max = 64
  source = "{work}/nodes.txt"
  writable = true
}}

table ipcache6 {{
  kind = cidr6
  value = ident
  max = 256
  source = "{work}/ipcache6.txt"
  writable = true
}}

table nodes6 {{
  kind = cidr6
  value = ipv4
  max = 64
  source = "{work}/nodes6.txt"
  writable = true
}}

table frontend {{
  kind = ident
  max = 64
  source = "{work}/frontend.txt"
  writable = true
}}

endpoints pods
endpoints overlay {{ tunnel = nodes tunnel6 = nodes6 }}

@tc_ingress(overlay)
redirect to pods

@tc_egress(overlay)
allow

# What a pod sends is allowed, and tracked: its replies are established
# when they come back.
@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
allow

# Only frontend reaches api, judged on the identity the tunnel carried.
@tc_egress(pods)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == icmp
allow if pkt.proto == icmp6
allow if pkt.endpoint == {api} and ident(pkt.src_ip, ipcache, tunnel) \
in frontend and pkt.proto == tcp and pkt.dst_port == 8080
allow if pkt.endpoint == {api} and ident(pkt.src_ip6, ipcache6, tunnel) \
in frontend and pkt.proto == tcp and pkt.dst_port == 8080
allow if pkt.endpoint != {api}
drop
"""

# tcp/8080: "<name> <peer>"; tcp/8082: 300 KB then close.
SERVER = r"""
import socket, sys, threading
name, addr = sys.argv[1], sys.argv[2]
family = socket.AF_INET6 if ":" in addr else socket.AF_INET
def web():
  s = socket.socket(family)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8080))
  s.listen(128)
  while True:
    c, peer = s.accept()
    c.sendall(f"{name} {peer[0]}\n".encode())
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
for f in (web, bulk):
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

# On R: every IPv4 frame on its two interfaces for `secs`, as JSON, and
# every IPv6 one's addresses (none should cross: the underlay is IPv4).
SNIFF = r"""
import json, select, socket, struct, sys, time
secs = float(sys.argv[1])
socks = []
for dev in sys.argv[2:]:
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
    if len(f) >= 54 and f[12:14] == b"\x86\xdd":
      out.append({"src": socket.inet_ntop(socket.AF_INET6, f[22:38]),
                  "dst": socket.inet_ntop(socket.AF_INET6, f[38:54]),
                  "proto": f[20]})
      continue
    if len(f) < 34 or f[12:14] != b"\x08\x00":
      continue
    ihl = (f[14] & 15) * 4
    src, dst = socket.inet_ntoa(f[26:30]), socket.inet_ntoa(f[30:34])
    rec = {"src": src, "dst": dst, "proto": f[23]}
    l4 = 14 + ihl
    if f[23] == 17 and len(f) >= l4 + 16:
      sport, dport = struct.unpack(">HH", f[l4:l4 + 4])
      rec["dport"] = dport
      if dport == 8472:
        v = f[l4 + 8:]
        rec["vni"] = int.from_bytes(v[4:7], "big")
        inner = v[8:]
        if len(inner) >= 34 and inner[12:14] == b"\x08\x00":
          rec["inner_src"] = socket.inet_ntoa(inner[26:30])
          rec["inner_dst"] = socket.inet_ntoa(inner[30:34])
        elif len(inner) >= 54 and inner[12:14] == b"\x86\xdd":
          rec["inner_src"] = socket.inet_ntop(socket.AF_INET6,
                                              inner[22:38])
          rec["inner_dst"] = socket.inet_ntop(socket.AF_INET6,
                                              inner[38:54])
    out.append(rec)
print(json.dumps(out))
"""

# On R: a VXLAN packet to node B claiming frontend's identity, with an
# inner TCP SYN from node A's pod to node B's api pod.
FORGE = r"""
import socket, struct, sys
def csum(b):
  if len(b) % 2:
    b += b"\0"
  s = sum(struct.unpack(f">{len(b)//2}H", b))
  while s >> 16:
    s = (s & 0xffff) + (s >> 16)
  return ~s & 0xffff
src, dst, vni, target = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
tcp = struct.pack(">HHIIBBHHH", 40000, 8080, 1, 0, 5 << 4, 2, 64240, 0, 0)
ph = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack(
    ">BBH", 0, 6, len(tcp))
tcp = tcp[:16] + struct.pack(">H", csum(ph + tcp)) + tcp[18:]
ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                 socket.inet_aton(src), socket.inet_aton(dst))
ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
eth = bytes.fromhex("02aaaaaaaaaa02bbbbbbbbbb0800")
vx = bytes([8, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\0"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(3):
  s.sendto(vx + eth + ip + tcp, (target, 8472))
"""

STATS = r"""
import ctypes, json, os, struct, sys
lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
fd = lib.bpf_obj_get(sys.argv[1].encode())
if fd < 0:
  print("{}")
  sys.exit(0)
ncpu = os.sysconf("SC_NPROCESSORS_CONF")
out = {}
names = ("encapsulated", "decapsulated", "no_node", "no_source", "local",
         "no_key", "bad_source", "bad_ident", "not_ip", "error")
for slot, name in enumerate(names):
  key = ctypes.c_uint32(slot)
  buf = (ctypes.c_ubyte * (8 * ncpu))()
  if lib.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) == 0:
    out[name] = sum(struct.unpack_from(f"<{ncpu}Q", bytes(buf)))
print(json.dumps(out))
"""


def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def in_ns(ns, script, *args):
  """Run a Python snippet in a namespace; its stdout."""
  r = sh("ip", "netns", "exec", ns, sys.executable, "-c", script, *args,
         check=False, quiet=True)
  return r.stdout.strip()


def fetch(ns, addr, port=8080):
  """One TCP fetch from namespace `ns`: (server, peer it saw) or None."""
  line = in_ns(ns, FETCH, addr, port)
  return tuple(line.split()) if line else None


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
    # Two fds on one machine: each takes its lock, its endpoint record
    # and its markers under a /run/f nobody else sees.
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

  def attach(self, pod):
    """`attach endpoint` with the pod's identity, address and MAC."""
    ns, _node, dev, addr, ident = PODS[pod]
    return self.ask("attach", {"ifname": dev, "ident": ident,
                               "zone": "pods", "addrs": [addr, PODS6[pod]],
                               "mac": mac(ns, "eth0")})

  def batch(self, *ops):
    """`table batch` of (op, table, entries) triples."""
    return self.ask("batch", {"ops": [
        {"op": o, "table": t, "entries": list(e)} for o, t, e in ops]})

  def tun_stats(self):
    """`fwl_tun_stats` from its pin."""
    r = sh("ip", "netns", "exec", self.node, sys.executable, "-c", STATS,
           self.work / "bpffs" / "f" / "fwl_tun_stats", quiet=True)
    return json.loads(r.stdout or "{}")

  def compiles(self):
    """How many bundles fd has loaded (each reload logs one line)."""
    return self.log.read_text().count("reload: ok") if self.log else 0


def node_map():
  """Both nodes' podCIDRs and addresses, each mapped to its node."""
  out = []
  for node in (NODE_A, NODE_B):
    out += [f"{CIDR[node]}={ADDR[node]}", f"{ADDR[node]}/32={ADDR[node]}"]
  return out


def node_map6():
  """Both nodes' IPv6 podCIDRs, each mapped to its node's IPv4 address:
  the underlay stays IPv4."""
  return [f"{CIDR6[node]}={ADDR[node]}" for node in (NODE_A, NODE_B)]


def build_network():
  """Two nodes on two subnets of R, the pods, their servers, and each
  node's VXLAN device with the other node's podCIDR routed into it."""
  servers = []
  pod_ns = [p[0] for p in PODS.values()]
  for ns in [NODE_A, NODE_B, ROUTER] + pod_ns:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  for ns, addr, rside, rip in ((NODE_A, A_IP, "ra", "192.0.2.254"),
                               (NODE_B, B_IP, "rb", "198.51.100.254")):
    sh("ip", "link", "add", "up0", "netns", ns, "type", "veth", "peer",
       "name", rside, "netns", ROUTER)
    sh("ip", "-n", ROUTER, "addr", "add", f"{rip}/24", "dev", rside)
    sh("ip", "-n", ROUTER, "link", "set", rside, "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/24", "dev", "up0")
    sh("ip", "-n", ns, "link", "set", "up0", "up")
    sh("ip", "-n", ns, "route", "add", "default", "via", rip)
    sh("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    sh("ip", "netns", "exec", ns, "sysctl", "-qw",
       "net.ipv6.conf.all.forwarding=1")
    for key in ("all", "default"):
      sh("ip", "netns", "exec", ns, "sysctl", "-qw",
         f"net.ipv4.conf.{key}.rp_filter=0")
    sh("ip", "-n", ns, "link", "add", VXLAN, "type", "vxlan", "external",
       "dstport", "8472", "nolearning")
    sh("ip", "-n", ns, "link", "set", VXLAN, "mtu", MTU, "arp", "off", "up")
  sh("ip", "netns", "exec", ROUTER, "sysctl", "-qw", "net.ipv4.ip_forward=1")
  # Each node's route to the other's pods: into the tunnel, from itself.
  sh("ip", "-n", NODE_A, "route", "add", CIDR[NODE_B], "dev", VXLAN, "src",
     A_IP)
  sh("ip", "-n", NODE_B, "route", "add", CIDR[NODE_A], "dev", VXLAN, "src",
     B_IP)
  # And the other's IPv6 pods, into the same device.
  sh("ip", "-n", NODE_A, "-6", "route", "add", CIDR6[NODE_B], "dev", VXLAN)
  sh("ip", "-n", NODE_B, "-6", "route", "add", CIDR6[NODE_A], "dev", VXLAN)
  for name, (ns, node, dev, addr, _ident) in PODS.items():
    sh("ip", "link", "add", dev, "mtu", MTU, "netns", node, "type", "veth",
       "peer", "name", "eth0", "mtu", MTU, "netns", ns)
    sh("ip", "-n", node, "addr", "add", f"{GATEWAY}/32", "dev", dev)
    sh("ip", "-n", node, "link", "set", dev, "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/32", "dev", "eth0")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", GATEWAY, "dev", "eth0")
    sh("ip", "-n", ns, "route", "add", "default", "via", GATEWAY, "dev",
       "eth0")
    sh("ip", "-n", node, "route", "replace", f"{addr}/32", "dev", dev)
    sh("ip", "-n", node, "neigh", "replace", addr, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr",
       mac(node, dev), "dev", "eth0", "nud", "permanent")
    # The pod's IPv6, as f-cni gives it: a /128, the link-local gateway
    # with a permanent neighbour, and the node's /128 route and
    # neighbour for the pod.
    addr6 = PODS6[name]
    sh("ip", "-n", ns, "-6", "addr", "add", f"{addr6}/128", "dev", "eth0",
       "nodad")
    sh("ip", "-n", ns, "-6", "route", "add", GATEWAY6, "dev", "eth0")
    sh("ip", "-n", ns, "-6", "route", "add", "default", "via", GATEWAY6,
       "dev", "eth0")
    sh("ip", "-n", ns, "-6", "neigh", "replace", GATEWAY6, "lladdr",
       mac(node, dev), "dev", "eth0", "nud", "permanent")
    sh("ip", "-n", node, "-6", "route", "replace", f"{addr6}/128", "dev",
       dev)
    sh("ip", "-n", node, "-6", "neigh", "replace", addr6, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    for a in (addr, addr6):
      servers.append(subprocess.Popen(
          ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, name,
           a], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  time.sleep(0.5)
  return servers


def setup_node(work, node, mode):
  """Compile the policy for `node` and stage it."""
  (work / "bpffs").mkdir(parents=True)
  sh("mount", "-t", "bpf", "bpf", work / "bpffs")
  (work / "bundles").mkdir()
  (work / "fd.yaml").write_text(
      "watch:\n  enabled: false\n"
      f"  source: {work}/rules.fw\n"
      f"  compiled_dir: {work}/bundles\n"
      f"endpoints:\n  tc: {mode}\n")
  (work / "rules.fw").write_text(POLICY.format(work=work, api=API))
  sh(*FWL, "compile", work / "rules.fw", "--bundle", work / "bundles" / "v1")
  os.symlink("v1", work / "bundles" / "current")


def sniff(seconds):
  """Start capturing on R; call the result to get what it saw."""
  proc = subprocess.Popen(
      ["ip", "netns", "exec", ROUTER, sys.executable, "-c", SNIFF,
       str(seconds), "ra", "rb"], stdout=subprocess.PIPE, text=True)
  time.sleep(0.3)

  def done():
    out, _ = proc.communicate(timeout=seconds + 10)
    return json.loads(out or "[]")
  return done


def run(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  base = pathlib.Path(tempfile.mkdtemp(prefix=f"ffe-{mode}-"))
  fds = {NODE_A: Fd(base / "a", NODE_A), NODE_B: Fd(base / "b", NODE_B)}
  servers = []
  pa, po, pb = PODS["pa"][0], PODS["pother"][0], PODS["pb"][0]
  pb_ip = PODS["pb"][3]
  try:
    servers = build_network()
    for node, fd in fds.items():
      setup_node(fd.work, node, mode)

    # 0. Up: pods attached, tables written; the devices not yet.
    started = all(fd.start() for fd in fds.values())
    time.sleep(0.5)
    a, b = fds[NODE_A], fds[NODE_B]
    attached = all(a.attach(p).get("ok") is True for p in ("pa", "pother"))
    attached &= b.attach("pb").get("ok") is True
    # Node A's ipcache: its own pods and B's. Node B's: its own pod
    # only. Both: the node map, and frontend's selector.
    wa = a.batch(("add", "nodes", node_map()),
                 ("add", "nodes6", node_map6()),
                 ("add", "frontend", [str(FRONTEND)]),
                 ("add", "ipcache", [f"{p[3]}/32={p[4]}"
                                     for p in PODS.values()]),
                 ("add", "ipcache6", [f"{PODS6[n]}/128={p[4]}"
                                      for n, p in PODS.items()]))
    wb = b.batch(("add", "nodes", node_map()),
                 ("add", "nodes6", node_map6()),
                 ("add", "frontend", [str(FRONTEND)]),
                 ("add", "ipcache", [f"{pb_ip}/32={API}"]),
                 ("add", "ipcache6", [f"{PODS6['pb']}/128={API}"]))
    results["0. both fds up, pods attached, tables written"] = (
        started and attached and wa.get("ok") is True
        and wb.get("ok") is True,
        f"started={started} attached={attached} a={wa.get('ok') or wa} "
        f"b={wb.get('ok') or wb}")

    # 1. No way between the nodes' pods but the tunnel: the device drops
    # what has no key, and R routes no pod range.
    before = fetch(pa, pb_ip)
    up = [fd.ask("attach", {"ifname": VXLAN, "ident": 2,
                            "zone": "overlay"}) for fd in fds.values()]
    results["1. without the tunnel zone attached, pod -> pod across the "
            "nodes does not work"] = (
        before is None and all(u.get("ok") is True for u in up),
        f"before={before} attach={[u.get('ok') or u for u in up]}")

    # 2 and 3. Through the tunnel, watched from R.
    seen = sniff(4)
    got = fetch(pa, pb_ip)
    frames = seen()
    vx = [f for f in frames if f.get("dport") == 8472]
    leaked = [f for f in frames if f["src"].startswith("10.244.")
              or f["dst"].startswith("10.244.")]
    there = [f for f in vx if f.get("inner_src") == PODS["pa"][3]]
    back = [f for f in vx if f.get("inner_src") == pb_ip]
    results["2. frontend -> api across the nodes connects, and api sees "
            "the pod"] = (got == ("pb", PODS["pa"][3]), f"answer={got}")
    results["3. R carried VXLAN between the nodes, VNI = the sender's "
            "identity, and no pod address on the outside"] = (
        bool(there) and bool(back) and not leaked
        and all(f["src"] == A_IP and f["dst"] == B_IP
                and f["vni"] == FRONTEND for f in there)
        and all(f["src"] == B_IP and f["dst"] == A_IP and f["vni"] == API
                for f in back),
        f"{len(vx)} VXLAN frames ({len(there)} A->B, {len(back)} B->A), "
        f"VNIs A->B {sorted({f['vni'] for f in there})} B->A "
        f"{sorted({f['vni'] for f in back})}, {len(leaked)} leaked; "
        f"e.g. {there[:1]}")

    # 4. Another pod's identity is refused, whatever B's ipcache says.
    denied = fetch(po, pb_ip)
    lie = b.batch(("add", "ipcache", [f"{PODS['pother'][3]}/32={FRONTEND}"]))
    still = fetch(po, pb_ip)
    b.batch(("del", "ipcache", [f"{PODS['pother'][3]}/32"]))
    results["4. a pod the policy does not name is refused across the "
            "nodes, even with B's ipcache claiming it is frontend"] = (
        denied is None and lie.get("ok") is True and still is None,
        f"refused={denied is None} ipcache lie={lie.get('ok') or lie} "
        f"then={still}")

    # 5. Ping, both ways.
    p1, p2 = ping(pa, pb_ip), ping(pb, PODS["pa"][3])
    results["5. ping across the nodes, both ways"] = (p1 and p2,
                                                      f"a->b={p1} b->a={p2}")

    # 6. Bulk, A to B: GSO through the device, segments within the pods'
    # MTU. (api takes only tcp/8080, so api fetches from frontend.)
    n = in_ns(pb, BULK, PODS["pa"][3])
    results["6. 300 KB across the tunnel"] = (n == "300000", f"bytes={n}")

    # 7. Forged VXLAN from R.
    s0 = b.tun_stats()
    in_ns(ROUTER, FORGE, PODS["pa"][3], pb_ip, FRONTEND, B_IP)
    time.sleep(0.5)
    s1 = b.tun_stats()
    results["7. VXLAN forged from R with frontend's identity is refused at "
            "node B"] = (
        s1.get("bad_source", 0) - s0.get("bad_source", 0) == 3,
        f"bad_source {s0.get('bad_source', 0)} -> "
        f"{s1.get('bad_source', 0)}")

    # 8. The node map at runtime.
    loads = b.compiles()
    gone = b.batch(("del", "nodes", [CIDR[NODE_A], f"{A_IP}/32"]))
    cut = fetch(pa, pb_ip)
    back_in = b.batch(("add", "nodes", [f"{CIDR[NODE_A]}={A_IP}",
                                        f"{A_IP}/32={A_IP}"]))
    again = fetch(pa, pb_ip)
    results["8. node A removed from B's node map at runtime is refused, "
            "put back reaches it, no recompile"] = (
        gone.get("ok") is True and cut is None
        and back_in.get("ok") is True and again == ("pb", PODS["pa"][3])
        and b.compiles() == loads,
        f"removed={cut} restored={again} reloads {loads}->{b.compiles()}")

    # 10 and 11. IPv6 through the same tunnel, watched from R.
    pb6, pa6 = PODS6["pb"], PODS6["pa"]
    seen = sniff(4)
    got6 = fetch(pa, pb6)
    frames = seen()
    vx = [f for f in frames if f.get("dport") == 8472]
    there = [f for f in vx if f.get("inner_src") == pa6]
    back = [f for f in vx if f.get("inner_src") == pb6]
    leaked6 = [f for f in frames if ":" in f["src"]
               and f["src"].startswith("fd00:10:244")]
    results["10. frontend -> api over IPv6 across the nodes connects, and "
            "api sees the pod's IPv6 address"] = (
        got6 == ("pb", pa6), f"answer={got6}")
    results["11. R carried IPv6 inside IPv4 VXLAN between the nodes, VNI "
            "= the sender's identity, no pod IPv6 address outside"] = (
        bool(there) and bool(back) and not leaked6
        and all(f["src"] == A_IP and f["dst"] == B_IP
                and f["vni"] == FRONTEND for f in there)
        and all(f["src"] == B_IP and f["dst"] == A_IP and f["vni"] == API
                for f in back),
        f"{len(there)} A->B, {len(back)} B->A, {len(leaked6)} leaked; "
        f"e.g. {there[:1]}")

    # 12. The other pod over IPv6, whatever B's ipcache6 says.
    po6 = PODS6["pother"]
    denied6 = fetch(po, pb6)
    lie6 = b.batch(("add", "ipcache6", [f"{po6}/128={FRONTEND}"]))
    still6 = fetch(po, pb6)
    b.batch(("del", "ipcache6", [f"{po6}/128"]))
    results["12. a pod the policy does not name is refused over IPv6, even "
            "with B's ipcache6 claiming it is frontend"] = (
        denied6 is None and lie6.get("ok") is True and still6 is None,
        f"refused={denied6 is None} ipcache6 lie={lie6.get('ok') or lie6} "
        f"then={still6}")

    # 13. ping6, both ways.
    q1, q2 = ping(pa, pb6), ping(pb, pa6)
    results["13. ping6 across the nodes, both ways"] = (
        q1 and q2, f"a->b={q1} b->a={q2}")

    # 9. The tallies, after both families crossed.
    sa, sb = a.tun_stats(), b.tun_stats()
    results["9. each fd counted what it encapsulated and decapsulated"] = (
        sa.get("encapsulated", 0) > 0 and sa.get("decapsulated", 0) > 0
        and sb.get("encapsulated", 0) > 0
        and sb.get("decapsulated", 0) > 0,
        f"A={sa} B={sb}")
  finally:
    for fd in fds.values():
      fd.stop()
    for s in servers:
      s.terminate()
      s.wait()
    for ns in [NODE_A, NODE_B, ROUTER] + [p[0] for p in PODS.values()]:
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
    # Fourteen checks, 0 to 13. Fewer means one never ran.
    ok &= len(results) == 14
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
    print("this test attaches real tc programs and needs root",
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
