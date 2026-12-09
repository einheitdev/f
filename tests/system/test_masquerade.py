#!/usr/bin/env python3
"""Masquerade and NodePort to another node's backend, as root.

The real fd in a network namespace standing in for node A, pods on
veths, and a policy compiled ONCE whose uplink zone masquerades and
sends Service flows on to remote backends:

  endpoints uplink { services = services source_check = off
                     masquerade = cluster snat_remote = on }

Node A and node B share one L2 (a bridge) with a router, R, behind which
is "the internet": a host that routes nothing back to the pod ranges.
Node B runs no fd; its pod is reached by native routing. Nothing on
either node runs iptables.

  0. fd up; pods and the uplink (with the node's address) attached;
     tables written with one `table batch`;
  1. a pod reaches the internet host over TCP, which sees node A's
     address, and the reply comes back to the pod;
  2. UDP the same way;
  3. ping from a pod is answered;
  4. pod -> pod on node B is not masqueraded: B's pod sees the pod;
  5. the pod's own egress policy is judged on the pod before the
     masquerade: a denied pod does not reach the internet host, and
     nothing is masqueraded for it;
  6. NodePort via node A to the backend on node B (`externalTrafficPolicy:
     Cluster`): the internet host is answered, the backend sees node A;
  7. the same over UDP;
  8. NodePort to a backend on node A keeps the client's address;
  9. what fd reports: the uplink zone's address, the masquerade tally
     (masqueraded, forwarded, reply_forwarded), the NAT collector on;
  10. a reload and an fd SIGKILL + restart keep a masqueraded
     connection and keep masquerading;
  20. path MTU: the internet's link is 1280 bytes, so a pod's large TCP
     segments (DF set) draw fragmentation needed from the router, sent
     to node A's address; translated back to the pod, outer destination
     and embedded source and port, they lower its path MTU and the
     transfer completes.

The same over IPv6, every pod and node dual-stack (a pod's /128 beside
its /32, the link-local gateway `fe80::1` as a permanent neighbour; the
internet behind the router at 2001:db8:7::7, which routes nothing back
to the pods' IPv6 range either), the uplink zone with `masquerade6 =
cluster6` and `services6`:

  11. a pod reaches the internet host over IPv6 TCP, which sees node A's
      IPv6 address, and the reply comes back;
  12. IPv6 UDP the same way;
  13. ping6 from a pod is answered;
  14. pod -> pod on node B over IPv6 keeps the pod's address;
  15. IPv6 egress policy is judged on the pod before the masquerade;
  16. an IPv6 NodePort via node A to node B's backend (TCP and UDP):
      the backend sees node A's IPv6 address;
  17. an IPv6 NodePort to a backend on node A keeps the client's;
  18. path MTU: the internet's link is 1280 bytes, so a pod's large
      IPv6 TCP segments draw packet too big from the router, sent to
      node A's address; translated back to the pod, they lower its path
      MTU and the transfer completes;
  19. fd reports the zone's IPv6 address, and an IPv6 connection
      survives a reload.

`--ipv4-only` runs checks 0-10 and 20 on the IPv4-only policy instead.
Run once per attach mode (`--mode tcx`, `--mode clsact`, or both).
Needs root. Attaches to nothing outside the namespaces it creates.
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
NODE_A = "ffma"
NODE_B = "ffmb"
LAN = "ffml"
ROUTER = "ffmr"
NET = "ffmi"
A_IP = "192.0.2.1"
B_IP = "192.0.2.2"
R_IP = "192.0.2.254"
NET_IP = "198.51.100.7"
GATEWAY = "10.244.0.1"
A_IP6 = "fc00:2::1"
B_IP6 = "fc00:2::2"
R_IP6 = "fc00:2::fe"
NET_IP6 = "2001:db8:7::7"
GATEWAY6 = "fe80::1"
# pod -> its IPv6 address.
PODS6 = {"pa": "fd00:244::10", "pdeny": "fd00:244::11",
         "pb": "fd00:244:1::20"}
NODEPORT6 = 30090
NODEPORT6_UDP = 30054
NODEPORT6_LOCAL = 30091
# Set by cli(): whether the run is dual-stack.
DUAL = True
PODS = {
  # pod -> (namespace, node, host-side veth, address, identity)
  "pa": ("ffmpa", NODE_A, "mpa", "10.244.0.10", 1234),
  "pdeny": ("ffmpd", NODE_A, "mpd", "10.244.0.11", 1300),
  "pb": ("ffmpb", NODE_B, "mpb", "10.244.1.20", 2000),
}
NODEPORT = 30080
NODEPORT_UDP = 30053
NODEPORT_LOCAL = 30081
OPS = {"reload": 4, "batch": 24, "attach": 25, "detach": 26, "list": 27}
RECORD = pathlib.Path("/run/f/endpoints.json")
PINS = pathlib.Path("/run/f/table-pins.json")

POLICY = """table services {{
  kind = service
  max = 64
  backends = svc_backends
  source = "{work}/services.txt"
  writable = true
}}

table svc_backends {{
  kind = backend
  max = 256
  source = "{work}/svc_backends.txt"
  writable = true
}}

table cluster {{
  kind = cidr4
  max = 64
  source = "{work}/cluster.txt"
  writable = true
}}

{tables6}endpoints pods {{ services = services{svc6} }}
endpoints uplink {{ services = services{svc6} source_check = off \
masquerade = cluster{masq6} snat_remote = on }}

@tc_ingress(uplink)
allow

@tc_egress(uplink)
allow

# The sender's egress policy: identity 1300 may not reach the internet.
@tc_ingress(pods)
drop if pkt.endpoint == 1300 and pkt.dst_ip in [198.51.100.0/24]
{deny6}allow

@tc_egress(pods)
allow
"""

# The IPv6 half of the policy, on a dual-stack run.
TABLES6 = """table services6 {{
  kind = service6
  max = 64
  backends = svc_backends6
  source = "{work}/services6.txt"
  writable = true
}}

table svc_backends6 {{
  kind = backend6
  max = 256
  source = "{work}/svc_backends6.txt"
  writable = true
}}

table cluster6 {{
  kind = cidr6
  max = 64
  source = "{work}/cluster6.txt"
  writable = true
}}

"""
DENY6 = ("drop if pkt.endpoint == 1300 and pkt.dst_ip6 in "
         "[2001:db8:7::/64]\n")


def policy(work):
  """The policy, dual-stack unless the run is IPv4 only."""
  return POLICY.format(
    work=work, tables6=TABLES6.format(work=work) if DUAL else "",
    svc6=" services6 = services6" if DUAL else "",
    masq6=" masquerade6 = cluster6" if DUAL else "",
    deny6=DENY6 if DUAL else "")


# tcp/8080: send "<name> <peer>" and close. tcp/8081: echo, for a
# connection held open. tcp/8082: read to the end, answer the byte
# count. udp/5353: answer "<name> <peer>". Each on the address it is
# given, of either family.
SERVER = r"""
import socket, sys, threading
name, addr = sys.argv[1], sys.argv[2]
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
def web():
  s = socket.socket(fam)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8080))
  s.listen(128)
  while True:
    c, peer = s.accept()
    c.sendall(f"{name} {peer[0]}\n".encode())
    c.close()
def echo():
  s = socket.socket(fam)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8081))
  s.listen(16)
  while True:
    c, _ = s.accept()
    def loop(c=c):
      while True:
        b = c.recv(64)
        if not b:
          break
        c.sendall(name.encode() + b":" + b)
      c.close()
    threading.Thread(target=loop, daemon=True).start()
def sink():
  s = socket.socket(fam)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8082))
  s.listen(16)
  while True:
    c, _ = s.accept()
    def count(c=c):
      n = 0
      while True:
        b = c.recv(65536)
        if not b:
          break
        n += len(b)
      c.sendall(f"{n}\n".encode())
      c.close()
    threading.Thread(target=count, daemon=True).start()
def udp():
  s = socket.socket(fam, socket.SOCK_DGRAM)
  s.bind((addr, 5353))
  while True:
    b, peer = s.recvfrom(512)
    s.sendto(f"{name} {peer[0]}".encode(), peer)
for f in (web, echo, sink, udp):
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

# Send `n` bytes on one connection, then read the server's count.
SEND = r"""
import socket, sys
try:
  s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=8)
  s.sendall(b"x" * int(sys.argv[3]))
  s.shutdown(socket.SHUT_WR)
  print(s.makefile().readline().strip())
except OSError:
  pass
"""

QUERY = r"""
import socket, sys
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect((sys.argv[1], int(sys.argv[2])))
s.send(b"q")
try:
  print(s.recv(512).decode())
except OSError:
  pass
"""

HOLD = r"""
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
print("open", flush=True)
for line in sys.stdin:
  try:
    s.sendall(line.strip().encode())
    print(s.recv(128).decode(), flush=True)
  except OSError:
    print("", flush=True)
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
names = ("masqueraded", "forwarded", "reply_forwarded", "no_route",
         "no_address")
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


def query(ns, addr, port=5353):
  """One connected UDP query: (server, peer it saw) or None."""
  line = in_ns(ns, QUERY, addr, port)
  return tuple(line.split()) if line else None


def ping(ns, addr):
  """Whether one ping from `ns` to `addr` (either family) is answered."""
  return sh("ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "2", addr,
            check=False, quiet=True).returncode == 0


def send(ns, addr, port, n):
  """Send `n` bytes over TCP from `ns`: the count the server read, or
  None."""
  line = in_ns(ns, SEND, addr, port, n)
  return int(line) if line.isdigit() else None


def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]


class Hold:
  """A TCP connection kept open by a process in a namespace."""

  def __init__(self, ns, addr, port):
    self.proc = subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", HOLD, addr,
         str(port)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True)
    self.opened = self.proc.stdout.readline().strip() == "open"

  def ping(self, word):
    """Send `word`; the server's answer, "" when gone."""
    if self.proc.poll() is not None:
      return ""
    self.proc.stdin.write(word + "\n")
    self.proc.stdin.flush()
    return self.proc.stdout.readline().strip()

  def close(self):
    """End the process."""
    self.proc.kill()
    self.proc.wait()


class Fd:
  """One fd process in node A's namespace and a client for its socket."""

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
        ["ip", "netns", "exec", NODE_A, str(FD), "-c",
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
    """`attach endpoint` with the pod's identity, addresses and MAC."""
    ns, _node, dev, addr, ident = PODS[pod]
    addrs = [addr] + ([PODS6[pod]] if DUAL else [])
    return self.ask("attach", {"ifname": dev, "ident": ident,
                               "zone": "pods", "addrs": addrs,
                               "mac": mac(ns, "eth0")})

  def batch(self, *ops):
    """`table batch` of (op, table, entries) triples."""
    return self.ask("batch", {"ops": [
        {"op": o, "table": t, "entries": list(e)} for o, t, e in ops]})

  def masq_stats(self):
    """`fwl_masq_stats` from its pin."""
    r = sh("ip", "netns", "exec", NODE_A, sys.executable, "-c", STATS,
           self.work / "bpffs" / "f" / "fwl_masq_stats", quiet=True)
    return json.loads(r.stdout or "{}")

  def nat_stats(self):
    """`fwl_nat_stats` from its pin: the slots by their header names."""
    r = sh("ip", "netns", "exec", NODE_A, sys.executable, "-c",
           STATS.replace('"masqueraded", "forwarded", "reply_forwarded", '
                         '"no_route",\n         "no_address"',
                         '"installed", "realloc", "refused", "table_full",'
                         '\n         "denat", "icmp_error"'),
           self.work / "bpffs" / "f" / "fwl_nat_stats", quiet=True)
    return json.loads(r.stdout or "{}")


def build_network6(servers):
  """The IPv6 half: addresses on the L2, the router and the internet,
  routes between the nodes' pod ranges, and each pod's /128."""
  for ns in [NODE_A, NODE_B, ROUTER, NET] + [p[0] for p in PODS.values()]:
    sh("ip", "netns", "exec", ns, "sysctl", "-qw",
       "net.ipv6.conf.all.accept_dad=0")
  for ns, addr in ((NODE_A, A_IP6), (NODE_B, B_IP6), (ROUTER, R_IP6)):
    sh("ip", "-n", ns, "addr", "add", f"{addr}/64", "dev", "up0", "nodad")
  sh("ip", "-n", ROUTER, "addr", "add", "2001:db8:7::1/64", "dev", "wan0",
     "nodad")
  sh("ip", "-n", NET, "addr", "add", f"{NET_IP6}/64", "dev", "eth0", "nodad")
  sh("ip", "-n", NET, "-6", "route", "add", "default", "via",
     "2001:db8:7::1")
  for ns in (ROUTER, NODE_A, NODE_B):
    sh("ip", "netns", "exec", ns, "sysctl", "-qw",
       "net.ipv6.conf.all.forwarding=1")
  for ns in (NODE_A, NODE_B):
    sh("ip", "-n", ns, "-6", "route", "add", "default", "via", R_IP6)
  sh("ip", "-n", NODE_A, "-6", "route", "add", "fd00:244:1::/64", "via",
     B_IP6)
  sh("ip", "-n", NODE_B, "-6", "route", "add", "fd00:244::/64", "via", A_IP6)
  for name, (ns, node, dev, _addr, _ident) in PODS.items():
    addr6 = PODS6[name]
    sh("ip", "-n", ns, "addr", "add", f"{addr6}/128", "dev", "eth0", "nodad")
    sh("ip", "-n", ns, "-6", "route", "add", GATEWAY6, "dev", "eth0")
    sh("ip", "-n", ns, "-6", "route", "add", "default", "via", GATEWAY6,
       "dev", "eth0")
    sh("ip", "-n", ns, "-6", "neigh", "replace", GATEWAY6, "lladdr",
       mac(node, dev), "dev", "eth0", "nud", "permanent")
    sh("ip", "-n", node, "-6", "route", "replace", f"{addr6}/128", "dev",
       dev)
    sh("ip", "-n", node, "-6", "neigh", "replace", addr6, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, name,
         addr6], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  servers.append(subprocess.Popen(
      ["ip", "netns", "exec", NET, sys.executable, "-c", SERVER, "net",
       NET_IP6], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))


def build_network():
  """Two nodes and a router on one L2, the internet behind the router,
  the pods, and their servers."""
  servers = []
  pod_ns = [p[0] for p in PODS.values()]
  for ns in [NODE_A, NODE_B, LAN, ROUTER, NET] + pod_ns:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  sh("ip", "-n", LAN, "link", "add", "br0", "type", "bridge")
  sh("ip", "-n", LAN, "link", "set", "br0", "up")
  for ns, addr in ((NODE_A, A_IP), (NODE_B, B_IP), (ROUTER, R_IP)):
    port = f"p{ns[-1]}"
    sh("ip", "link", "add", "up0", "netns", ns, "type", "veth", "peer",
       "name", port, "netns", LAN)
    sh("ip", "-n", LAN, "link", "set", port, "master", "br0", "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/24", "dev", "up0")
    sh("ip", "-n", ns, "link", "set", "up0", "up")
  # The internet: a host behind the router, which routes nothing back
  # to the pods' ranges -- a reply reaches a pod only if it was
  # addressed to the node.
  sh("ip", "link", "add", "wan0", "netns", ROUTER, "type", "veth", "peer",
     "name", "eth0", "netns", NET)
  sh("ip", "-n", ROUTER, "addr", "add", "198.51.100.1/24", "dev", "wan0")
  sh("ip", "-n", ROUTER, "link", "set", "wan0", "up")
  # The internet's link is narrower than the nodes' (path MTU, checks 18
  # and 20).
  sh("ip", "-n", ROUTER, "link", "set", "wan0", "mtu", "1280")
  sh("ip", "-n", NET, "addr", "add", f"{NET_IP}/24", "dev", "eth0")
  sh("ip", "-n", NET, "link", "set", "eth0", "up")
  sh("ip", "-n", NET, "route", "add", "default", "via", "198.51.100.1")
  sh("ip", "netns", "exec", ROUTER, "sysctl", "-qw", "net.ipv4.ip_forward=1")
  for ns in (NODE_A, NODE_B):
    sh("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    for key in ("all", "default"):
      sh("ip", "netns", "exec", ns, "sysctl", "-qw",
         f"net.ipv4.conf.{key}.rp_filter=0")
    sh("ip", "-n", ns, "route", "add", "default", "via", R_IP)
  # Native routing between the nodes' pod ranges.
  sh("ip", "-n", NODE_A, "route", "add", "10.244.1.0/24", "via", B_IP)
  sh("ip", "-n", NODE_B, "route", "add", "10.244.0.0/24", "via", A_IP)
  for name, (ns, node, dev, addr, _ident) in PODS.items():
    sh("ip", "link", "add", dev, "netns", node, "type", "veth", "peer",
       "name", "eth0", "netns", ns)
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
    servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, name,
         addr], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  servers.append(subprocess.Popen(
      ["ip", "netns", "exec", NET, sys.executable, "-c", SERVER, "net",
       NET_IP], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  if DUAL:
    build_network6(servers)
  time.sleep(0.5)
  return servers


def run(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix=f"ffm-{mode}-"))
  fd = Fd(work)
  servers = []
  holds = []
  pa = PODS["pa"][0]
  try:
    servers = build_network()
    # Before f: the internet host cannot answer a pod, because nothing
    # routes the pod's address back. What the checks below rely on.
    before = fetch(pa, NET_IP)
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
        f"  fwl: {wrapper}\n"
        f"endpoints:\n  tc: {mode}\n")
    (work / "rules.fw").write_text(policy(work))
    sh(*FWL, "compile", work / "rules.fw", "--bundle",
       work / "bundles" / "v1")
    os.symlink("v1", work / "bundles" / "current")

    # 0. Up: pods, the uplink with the node's address, the tables.
    started = fd.start()
    time.sleep(0.5)
    attached = all(fd.attach(p).get("ok") is True for p in ("pa", "pdeny"))
    up = fd.ask("attach", {"ifname": "up0", "ident": 1, "zone": "uplink",
                           "addrs": [A_IP] + ([A_IP6] if DUAL else []),
                           "mac": mac(NODE_A, "up0")})
    batch6 = [] if not DUAL else [
        ("add", "cluster6", ["fd00:244::/32", f"{A_IP6}/128",
                             f"{B_IP6}/128"]),
        ("add", "svc_backends6",
         [f"4/[{PODS6['pb']}]:8080", f"5/[{PODS6['pb']}]:5353",
          f"6/[{PODS6['pa']}]:8080"]),
        ("add", "services6",
         [f"[{A_IP6}]:{NODEPORT6}/tcp=4",
          f"[{A_IP6}]:{NODEPORT6_UDP}/udp=5",
          f"[{A_IP6}]:{NODEPORT6_LOCAL}/tcp=6"])]
    w = fd.batch(
        *batch6,
        ("add", "cluster", ["10.244.0.0/16", f"{A_IP}/32", f"{B_IP}/32"]),
        ("add", "svc_backends",
         [f"1/{PODS['pb'][3]}:8080", f"2/{PODS['pb'][3]}:5353",
          f"3/{PODS['pa'][3]}:8080"]),
        ("add", "services",
         [f"{A_IP}:{NODEPORT}/tcp=1", f"{A_IP}:{NODEPORT_UDP}/udp=2",
          f"{A_IP}:{NODEPORT_LOCAL}/tcp=3"]))
    results["0. fd up, pods and the uplink attached, tables written"] = (
        before is None and started and attached and up.get("ok") is True
        and w.get("ok") is True,
        f"before f={before} started={started} attached={attached} "
        f"uplink={up.get('ok') or up} batch={w.get('ok') or w}")

    # 1. TCP to the internet, from the node's address.
    got = fetch(pa, NET_IP)
    results["1. a pod reaches the internet from the node's address, and "
            "the reply comes back"] = (
        got == ("net", A_IP), f"answer={got}")

    # 2. UDP.
    got = query(pa, NET_IP)
    results["2. a pod's UDP to the internet is masqueraded and answered"] = (
        got == ("net", A_IP), f"answer={got}")

    # 3. Ping.
    results["3. a pod's ping to the internet is answered"] = (
        ping(pa, NET_IP), "")

    # 4. Inside the cluster nothing is masqueraded.
    got = fetch(pa, PODS["pb"][3])
    results["4. pod -> pod on another node keeps the pod's address"] = (
        got == ("pb", PODS["pa"][3]), f"answer={got}")

    # 5. The sender's egress policy, judged on the pod.
    stats_before = fd.masq_stats()
    denied = fetch(PODS["pdeny"][0], NET_IP)
    stats_after = fd.masq_stats()
    results["5. egress policy is judged on the pod before the masquerade"] = (
        denied is None and stats_after.get("masqueraded") ==
        stats_before.get("masqueraded"),
        f"denied pod={denied} masqueraded "
        f"{stats_before.get('masqueraded')} -> "
        f"{stats_after.get('masqueraded')}")

    # 6. NodePort via node A to node B's backend.
    got = fetch(NET, A_IP, NODEPORT)
    results["6. NodePort via node A reaches the backend on node B, which "
            "sees node A"] = (got == ("pb", A_IP), f"answer={got}")

    # 7. The same over UDP.
    got = query(NET, A_IP, NODEPORT_UDP)
    results["7. a UDP NodePort reaches node B's backend and is answered "
            "from the frontend"] = (got == ("pb", A_IP), f"answer={got}")

    # 8. A local backend sees the client.
    got = fetch(NET, A_IP, NODEPORT_LOCAL)
    results["8. NodePort to a backend on node A keeps the client's "
            "address"] = (got == ("pa", NET_IP), f"answer={got}")

    # 9. What fd says.
    listed = fd.ask("list")
    stats = fd.masq_stats()
    log = fd.log.read_text()
    results["9. fd reports the zone address, the tally and the NAT "
            "collector"] = (
        listed.get("zone_addresses", {}).get("uplink") == A_IP
        and stats.get("masqueraded", 0) >= 3
        and stats.get("forwarded", 0) >= 2
        and stats.get("reply_forwarded", 0) >= 2
        and "NAT mapping GC enabled" in log,
        f"zone_addresses={listed.get('zone_addresses')} stats={stats} "
        f"gc={'NAT mapping GC enabled' in log}")

    # 20. Path MTU over IPv4: fragmentation needed, translated back.
    before = fd.nat_stats().get("icmp_error", 0)
    n = 60000
    got = send(pa, NET_IP, 8082, n)
    after = fd.nat_stats().get("icmp_error", 0)
    results["20. fragmentation needed reaches the pod: a transfer over a "
            "1280-byte link completes"] = (
        got == n and after > before,
        f"server read {got} of {n}; ICMP errors translated "
        f"{before} -> {after}")

    if DUAL:
      run6(fd, results, holds)

    # 10. Reload, then SIGKILL and restart, under a held connection.
    hold = Hold(pa, NET_IP, 8081)
    hold6 = Hold(pa, NET_IP6, 8081) if DUAL else None
    if hold6:
      holds.append(hold6)
      h6 = [hold6.ping("a")]
    holds.append(hold)
    k0 = hold.ping("a")
    rel = fd.ask("reload")
    k1 = hold.ping("b")
    if hold6:
      h6.append(hold6.ping("b"))
    fd.stop(signal.SIGKILL)
    while_dead = hold.ping("c")
    restarted = fd.start()
    time.sleep(0.5)
    k2 = hold.ping("d")
    fresh = fetch(pa, NET_IP)
    results["10. reload and SIGKILL+restart keep a masqueraded "
            "connection and keep masquerading"] = (
        hold.opened and k0 == "net:a" and rel.get("status") == "reloaded"
        and k1 == "net:b" and while_dead == "net:c" and restarted
        and k2 == "net:d" and fresh == ("net", A_IP),
        f"held={k0!r},{k1!r},{while_dead!r},{k2!r} "
        f"reload={rel.get('status') or rel.get('error')} "
        f"restarted={restarted} fresh={fresh}")
    if hold6:
      h6.append(hold6.ping("d"))
      listed = fd.ask("list")
      results["19. fd reports the zone's IPv6 address, and an IPv6 "
              "connection survives a reload and a restart"] = (
          listed.get("zone_addresses6", {}).get("uplink") == A_IP6
          and hold6.opened and h6 == ["net:a", "net:b", "net:d"],
          f"zone_addresses6={listed.get('zone_addresses6')} held={h6}")
  finally:
    for h in holds:
      h.close()
    fd.stop()
    for s in servers:
      s.terminate()
      s.wait()
    for ns in ([NODE_A, NODE_B, LAN, ROUTER, NET]
               + [p[0] for p in PODS.values()]):
      sh("ip", "netns", "del", ns, check=False, quiet=True)
    sh("umount", work / "bpffs", check=False, quiet=True)
    print("logs in", work)
  return results


def run6(fd, results, holds):
  """Checks 11-18: the IPv6 half, on the running fd."""
  del holds
  pa = PODS["pa"][0]
  got = fetch(pa, NET_IP6)
  results["11. a pod reaches the internet over IPv6 from node A's IPv6 "
          "address, and the reply comes back"] = (
      got == ("net", A_IP6), f"answer={got}")
  got = query(pa, NET_IP6)
  results["12. a pod's IPv6 UDP to the internet is masqueraded and "
          "answered"] = (got == ("net", A_IP6), f"answer={got}")
  results["13. a pod's ping6 to the internet is answered"] = (
      ping(pa, NET_IP6), "")
  got = fetch(pa, PODS6["pb"])
  results["14. pod -> pod on another node over IPv6 keeps the pod's "
          "address"] = (got == ("pb", PODS6["pa"]), f"answer={got}")
  stats_before = fd.masq_stats()
  denied = fetch(PODS["pdeny"][0], NET_IP6)
  stats_after = fd.masq_stats()
  results["15. IPv6 egress policy is judged on the pod before the "
          "masquerade"] = (
      denied is None and stats_after.get("masqueraded") ==
      stats_before.get("masqueraded"),
      f"denied pod={denied} masqueraded "
      f"{stats_before.get('masqueraded')} -> "
      f"{stats_after.get('masqueraded')}")
  tcp = fetch(NET, A_IP6, NODEPORT6)
  udp = query(NET, A_IP6, NODEPORT6_UDP)
  results["16. an IPv6 NodePort via node A reaches node B's backend, "
          "which sees node A's IPv6 address (TCP and UDP)"] = (
      tcp == ("pb", A_IP6) and udp == ("pb", A_IP6),
      f"tcp={tcp} udp={udp}")
  got = fetch(NET, A_IP6, NODEPORT6_LOCAL)
  results["17. an IPv6 NodePort to a backend on node A keeps the "
          "client's address"] = (got == ("pa", NET_IP6), f"answer={got}")
  before = fd.nat_stats().get("icmp_error", 0)
  n = 60000
  got = send(pa, NET_IP6, 8082, n)
  after = fd.nat_stats().get("icmp_error", 0)
  results["18. packet too big reaches the pod: a transfer over a "
          "1280-byte link completes"] = (
      got == n and after > before,
      f"server read {got} of {n}; ICMPv6 errors translated "
      f"{before} -> {after}")


def main(modes):
  """Run every mode and print a verdict per check."""
  pins_existed = PINS.exists()
  if RECORD.exists():
    print(f"{RECORD} exists: another fd's endpoints; refusing to run",
          file=sys.stderr)
    return 2
  ok = True
  try:
    for mode in modes:
      results = run(mode)
      print(f"\n== {mode} ==")
      for name, (passed, detail) in results.items():
        print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
        ok &= passed
      # Twelve checks, 0 to 10 and 20, and the IPv6 ones, 11 to 19.
      # Fewer means one never ran.
      ok &= len(results) == (21 if DUAL else 12)
  finally:
    if PINS.exists() and not pins_existed:
      PINS.unlink()
    if RECORD.exists():
      RECORD.unlink()
  return 0 if ok else 1


def cli():
  """Parse arguments, check for root, and run."""
  global FD, FWL, DUAL
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd", help="path to the fwd binary")
  ap.add_argument(
    "--fwl", default=shutil.which("fwl") or "fwl",
    help="the compiler, as a command; split like a shell word list")
  ap.add_argument("--mode", choices=("tcx", "clsact", "both"),
                  default="both", help="how tc programs are attached")
  ap.add_argument("--ipv4-only", action="store_true",
                  help="the IPv4-only policy and checks 0-10 and 20")
  args = ap.parse_args()
  DUAL = not args.ipv4_only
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
