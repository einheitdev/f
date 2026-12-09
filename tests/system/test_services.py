#!/usr/bin/env python3
"""Services in the datapath: ClusterIP with no kube-proxy, as root.

The real fd, in a network namespace standing in for a Kubernetes node,
with pods on veths and a policy compiled ONCE, whose endpoints zone
translates Services (`endpoints pods { services = services }`):

  @tc_ingress(pods)    # what a pod sends: translated before the rules
  allow if conntrack(pkt).state in [established, related]
  drop if ident(pkt.dst_ip, ipcache) in sel_api
       and not (pkt.endpoint in sel_client)
  allow

  @tc_egress(pods)     # what a pod receives: replies translated back
  allow

Nothing on the node runs kube-proxy or any iptables rule; the node's
routes are a /32 per pod and one to the "other node" on the uplink. A
Service address exists nowhere but in the `services` table.

  0. fd up; frontends and backends written with one `table batch`;
  1. a pod reaches a ClusterIP over TCP, answered by a backend, and its
     connections are spread over all three backends;
  2. UDP: a connected socket's query to the DNS ClusterIP is answered
     FROM the ClusterIP (the kernel drops any other source);
  3. NetworkPolicy is judged on the backend: a pod not in `sel_client`
     cannot reach the backends through the ClusterIP, nor directly;
  4. scale down: a backend removed from the table gets no new
     connection, and an established connection to a surviving backend
     carries on -- no recompile, the bundle directory unchanged;
  5. scale up: a fourth pod attached and written as a backend takes new
     connections, and the established connection still carries on;
  6. a backend that is not a pod on this node -- an address behind the
     uplink, as the API server is -- is reached and answers through the
     ClusterIP;
  7. hairpin: the only backend of a Service reaching itself through it
     connects, and sees the ClusterIP as its peer;
  8. a Service with no backend refuses the connection, TCP and UDP,
     at once (ICMP port unreachable);
  9. ClientIP affinity: every connection of a client reaches one backend;
  10. a policy reload and an fd SIGKILL + restart keep an established
     connection through a ClusterIP, and keep translating;
  11. NodePort: the node's uplink attached to the `uplink` endpoints
     zone translates the node's address at a nodePort to a backend on
     this node, which sees the client's own address, and the reply
     leaves from the node's address.

The same over IPv6, every pod dual-stack (a /128 beside its /32, the
link-local gateway `fe80::1` as a permanent neighbour) and the zones
naming `services6` beside `services`:

  12. an IPv6 ClusterIP answers over TCP from all three backends;
  13. an IPv6 UDP query is answered from the ClusterIP;
  14. NetworkPolicy is judged on the IPv6 backend;
  15. a backend behind the uplink answers through an IPv6 ClusterIP;
  16. IPv6 hairpin;
  17. an IPv6 Service with no backend refuses at once (ICMPv6 port
      unreachable: ECONNREFUSED for TCP and connected UDP);
  18. IPv6 ClientIP affinity;
  19. an IPv6 connection through a ClusterIP survives the reload and
      the SIGKILL + restart of check 10;
  20. an IPv6 NodePort to a local backend, which sees the client.

And path MTU through a Service:

  21. the node's route to the backend behind the uplink is 1280 bytes,
      so a client's large TCP upload through a ClusterIP draws
      fragmentation needed from the node, about the translated segment
      (to the backend); given its ClusterIP back -- the error's source
      and the embedded destination and port -- it lowers the client's
      path MTU and the transfer completes.

LoadBalancer addresses and externalIPs, with the frontend tables'
origins (`origins = svc_origins`), the other node standing in for the
outside and routing the addresses to this node:

  22. a Local LoadBalancer address (`+origins`, the pods' range to the
      number of every backend, everything else to this node's set):
      the outside reaches the local set's backend, which sees it, and a
      pod reaches the other backends -- kube-proxy's short circuit;
  23. source ranges: a LoadBalancer address whose only range is
      elsewhere drops the outside and a pod (counted `filtered`); the
      outside's /32 written at runtime admits it, and still not the pod;
  24. an externalIP (a plain frontend) reached from the outside, which
      the backend sees, and from a pod;
  25. 22 over IPv6;
  26. 23 over IPv6.

ClientIP affinity with a timeout (`affinity = svc_affinity`: 5 seconds
for the IPv4 frontend, so that a reload fits inside it, 3 for the IPv6
one):

  27. a client fetching twice a second for twice the timeout stays on
      one backend; silent for longer than the timeout, its next fetch
      may go elsewhere and, within a few tries, does; a reload then
      keeps it on that new backend, which the stateless hash would not
      give it;
  28. 27 over IPv6, without the reload.

Run once per attach mode (`--mode tcx`, `--mode clsact`, or both).
Needs root. Attaches to nothing outside the namespaces it creates.
"""

import argparse
import ipaddress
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
NODE = "ffsn"
OTHER = "ffsup"
PODS = {
    # pod -> (namespace, host-side veth, address, identity)
    "client": ("ffscl", "scl", "10.244.0.10", 1234),
    "outsider": ("ffsout", "sout", "10.244.0.11", 1300),
    "be1": ("ffsb1", "sb1", "10.244.0.20", 2000),
    "be2": ("ffsb2", "sb2", "10.244.0.21", 2000),
    "be3": ("ffsb3", "sb3", "10.244.0.22", 2000),
    "be4": ("ffsb4", "sb4", "10.244.0.23", 2000),
}
GATEWAY = "10.244.0.1"
GATEWAY6 = "fe80::1"
# Each pod's IPv6 address, beside its IPv4 one.
PODS6 = {"client": "fd00:244::10", "outsider": "fd00:244::11",
         "be1": "fd00:244::20", "be2": "fd00:244::21",
         "be3": "fd00:244::22", "be4": "fd00:244::23"}
REMOTE = "10.244.1.20"
REMOTE6 = "fd00:244:1::20"
WEB6 = "fd00:96::10"
DNS6 = "fd00:96::53"
API6 = "fd00:96::1"
SELF6 = "fd00:96::12"
EMPTY6 = "fd00:96::13"
STICKY6 = "fd00:96::14"
NODE_IP6 = "fc00::1"
WEB = "10.96.0.10"
DNS = "10.96.0.53"
API = "10.96.0.1"
SELF = "10.96.0.12"
EMPTY = "10.96.0.13"
STICKY = "10.96.0.14"
BIG = "10.96.0.15"
# ClientIP affinity with a timeout (checks 27 and 28), in seconds.
TIMED = "10.96.0.16"
TIMED6 = "fd00:96::16"
TIMEOUT = 5
TIMEOUT6 = 3
NODE_IP = "192.0.2.1"
NODEPORT = 30080
# LoadBalancer addresses and an external IP, routed to this node by the
# other node (checks 22-26).
LB = "198.51.100.80"
RANGED = "198.51.100.81"
EXT = "198.51.100.82"
LB6 = "2001:db8:80::80"
RANGED6 = "2001:db8:80::81"
OPS = {"reload": 4, "batch": 24, "attach": 25, "detach": 26, "list": 27}
RECORD = pathlib.Path("/run/f/endpoints.json")
PINS = pathlib.Path("/run/f/table-pins.json")

POLICY = """table services {{
  kind = service
  max = 64
  backends = svc_backends
  origins = svc_origins
  affinity = svc_affinity
  source = "{work}/services.txt"
  writable = true
}}

table svc_affinity {{
  kind = affinity
  max = 64
  source = "{work}/svc_affinity.txt"
  writable = true
}}

table svc_origins {{
  kind = origin
  max = 64
  source = "{work}/svc_origins.txt"
  writable = true
}}

table svc_origins6 {{
  kind = origin6
  max = 64
  source = "{work}/svc_origins6.txt"
  writable = true
}}

table svc_backends {{
  kind = backend
  max = 256
  source = "{work}/svc_backends.txt"
  writable = true
}}

table ipcache {{
  kind = cidr4
  value = ident
  max = 1024
  source = "{work}/ipcache.txt"
  writable = true
}}

table services6 {{
  kind = service6
  max = 64
  backends = svc_backends6
  origins = svc_origins6
  affinity = svc_affinity
  source = "{work}/services6.txt"
  writable = true
}}

table svc_backends6 {{
  kind = backend6
  max = 256
  source = "{work}/svc_backends6.txt"
  writable = true
}}

table ipcache6 {{
  kind = cidr6
  value = ident
  max = 1024
  source = "{work}/ipcache6.txt"
  writable = true
}}

table sel_client {{
  kind = ident
  max = 64
  source = "{work}/sel_client.txt"
  writable = true
}}

table sel_api {{
  kind = ident
  max = 64
  source = "{work}/sel_api.txt"
  writable = true
}}

endpoints pods {{ services = services services6 = services6 }}
endpoints uplink {{ services = services services6 = services6
                   source_check = off }}

@tc_ingress(uplink)
allow

@tc_egress(uplink)
allow

@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
drop if ident(pkt.dst_ip, ipcache) in sel_api and
  not (pkt.endpoint in sel_client)
drop if ident(pkt.dst_ip6, ipcache6) in sel_api and
  not (pkt.endpoint in sel_client)
allow

@tc_egress(pods)
allow
"""

# tcp/8080: send the server's name and close. tcp/8081: echo, for a
# connection held open across the checks. tcp/8082: read to the end,
# answer the byte count. udp/5353: answer the name.
# Every reply carries the peer the server saw, for the hairpin check.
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
    c, peer = s.accept()
    c.sendall(f"{name} {peer[0]}\n".encode())
    c.close()
def echo(addr):
  s = socket.socket(fam(addr))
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
def sink(addr):
  s = socket.socket(fam(addr))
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
def udp(addr):
  s = socket.socket(fam(addr), socket.SOCK_DGRAM)
  s.bind((addr, 5353))
  while True:
    b, peer = s.recvfrom(512)
    s.sendto(name.encode(), peer)
# Every address of the pod: its IPv4 one and, dual-stack, its IPv6 one.
for addr in sys.argv[2:]:
  for f in (web, echo, sink, udp):
    threading.Thread(target=f, args=(addr,), daemon=True).start()
threading.Event().wait()
"""

# One TCP fetch: the server's "<name> <peer>" line, or "" on failure.
FETCH = r"""
import socket, sys
try:
  s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1)
  print(s.makefile().readline().strip())
except OSError:
  pass
"""

# N fetches in one process, one line each.
FETCH_MANY = r"""
import socket, sys
for _ in range(int(sys.argv[3])):
  try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1)
    print(s.makefile().readline().strip(), flush=True)
    s.close()
  except OSError:
    print("", flush=True)
"""

# Why a TCP connect and a connected UDP send fail: "refused" (the
# ICMP port unreachable a frontend with no backend answers with),
# "timeout", or "ok".
REFUSAL = r"""
import socket, sys
addr = (sys.argv[1], int(sys.argv[2]))
def tcp():
  try:
    socket.create_connection(addr, timeout=2).close()
    return "ok"
  except ConnectionRefusedError:
    return "refused"
  except OSError:
    return "timeout"
def udp():
  s = socket.socket(socket.AF_INET6 if ":" in addr[0] else socket.AF_INET,
                    socket.SOCK_DGRAM)
  s.settimeout(2)
  s.connect(addr)
  s.send(b"q")
  try:
    s.recv(512)
    return "ok"
  except ConnectionRefusedError:
    return "refused"
  except OSError:
    return "timeout"
print(tcp() if sys.argv[3] == "tcp" else udp())
"""

# A connected UDP query: recv() sees only datagrams from the address
# the socket is connected to, so an answer from the backend's own
# address -- an untranslated reply -- times out.
QUERY = r"""
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET,
                  socket.SOCK_DGRAM)
s.settimeout(1)
s.connect((sys.argv[1], int(sys.argv[2])))
s.send(b"q")
try:
  print(s.recv(512).decode())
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

# A connection held open: reads a line from stdin, sends it, prints the
# answer; "" when the connection is gone.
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

# The per-CPU totals of a pinned stats array, by slot.
STATS = r"""
import ctypes, json, os, struct, sys
lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
fd = lib.bpf_obj_get(sys.argv[1].encode())
if fd < 0:
  print("{}")
  sys.exit(0)
ncpu = os.sysconf("SC_NPROCESSORS_CONF")
out = {}
names = ("translated", "selected", "no_backend", "reversed", "hairpin",
         "error", "filtered", "moved", "clash")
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


def fetch(pod, addr, port=80):
  """One TCP fetch from `pod`: (server name, peer it saw) or None."""
  line = in_ns(PODS[pod][0], FETCH, addr, port)
  return tuple(line.split()) if line else None


def fetch_many(pod, addr, n, port=80):
  """`n` fetches: the server names that answered (None for a failure)."""
  out = in_ns(PODS[pod][0], FETCH_MANY, addr, port, n).splitlines()
  return [line.split()[0] if line else None for line in out]


def refusal(pod, addr, port, proto):
  """How a `proto` connection from `pod` to addr:port fails, if it does."""
  return in_ns(PODS[pod][0], REFUSAL, addr, port, proto)


def query(pod, addr, port=53):
  """A connected UDP query: the answering server's name or ""."""
  return in_ns(PODS[pod][0], QUERY, addr, port)


def stays_then_moves(pod, addr, timeout):
  """ClientIP affinity with a `timeout`, from `pod` to `addr`.

  Fetches twice a second for twice the timeout, then waits out the
  timeout before each further fetch, up to eight times, until one
  reaches another backend. Returns (the backends of the first phase,
  the backend it moved to or None, how many silences that took).
  """
  kept = []
  end = time.monotonic() + 2 * timeout
  while time.monotonic() < end:
    got = fetch(pod, addr)
    kept.append(got[0] if got else None)
    time.sleep(0.5)
  for tries in range(1, 9):
    time.sleep(timeout + 1.5)
    got = fetch(pod, addr)
    now = got[0] if got else None
    if now is not None and now != kept[0]:
      return kept, now, tries
  return kept, None, 8


def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]


class Hold:
  """A TCP connection kept open by a process in a pod."""

  def __init__(self, pod, addr, port):
    self.proc = subprocess.Popen(
        ["ip", "netns", "exec", PODS[pod][0], sys.executable, "-c", HOLD,
         addr, str(port)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True)
    self.opened = self.proc.stdout.readline().strip() == "open"

  def ping(self, word):
    """Send `word`; the server's answer ("be2:word"), "" when gone."""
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
  """One fd process in the node namespace and a client for its socket."""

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
        ["ip", "netns", "exec", NODE, str(FD), "-c",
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
    ns, dev, addr, ident = PODS[pod]
    return self.ask("attach", {"ifname": dev, "ident": ident,
                               "zone": "pods", "addrs": [addr, PODS6[pod]],
                               "mac": mac(ns, "eth0")})

  def batch(self, *ops):
    """`table batch` of (op, table, entries) triples."""
    return self.ask("batch", {"ops": [
        {"op": o, "table": t, "entries": list(e)} for o, t, e in ops]})

  def stats(self):
    """`fwl_svc_stats` from its pin."""
    r = sh("ip", "netns", "exec", NODE, sys.executable, "-c", STATS,
           self.work / "bpffs" / "f" / "fwl_svc_stats", quiet=True)
    return json.loads(r.stdout or "{}")


def build_network():
  """The node, the other node on its uplink, the pods and their servers."""
  servers = []
  for ns in [NODE, OTHER] + [p[0] for p in PODS.values()]:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  sh("ip", "link", "add", "up0", "netns", NODE, "type", "veth", "peer",
     "name", "up1", "netns", OTHER)
  sh("ip", "-n", NODE, "addr", "add", "192.0.2.1/24", "dev", "up0")
  sh("ip", "-n", OTHER, "addr", "add", "192.0.2.2/24", "dev", "up1")
  sh("ip", "-n", NODE, "link", "set", "up0", "up")
  sh("ip", "-n", OTHER, "link", "set", "up1", "up")
  # The other node: a backend that is no pod here, on its own address,
  # routed back to this node's pods natively.
  sh("ip", "-n", OTHER, "addr", "add", f"{REMOTE}/32", "dev", "lo")
  sh("ip", "-n", OTHER, "route", "add", "10.244.0.0/24", "via",
     "192.0.2.1")
  # Narrower than the pods' links, as a tunnel is (path MTU, check 21).
  sh("ip", "-n", NODE, "route", "add", f"{REMOTE}/32", "via", "192.0.2.2",
     "mtu", "1280")
  # The same over IPv6: the uplink's addresses, the remote backend and
  # the routes both ways.
  sh("ip", "-n", NODE, "addr", "add", f"{NODE_IP6}/64", "dev", "up0",
     "nodad")
  sh("ip", "-n", OTHER, "addr", "add", "fc00::2/64", "dev", "up1", "nodad")
  sh("ip", "-n", OTHER, "addr", "add", f"{REMOTE6}/128", "dev", "lo")
  sh("ip", "-n", OTHER, "route", "add", "fd00:244::/64", "via", NODE_IP6)
  sh("ip", "-n", NODE, "route", "add", f"{REMOTE6}/128", "via", "fc00::2")
  # The outside's way to the LoadBalancer addresses and the external IP:
  # this node, as a load balancer or a router would send them.
  for addr in (LB, RANGED, EXT):
    sh("ip", "-n", OTHER, "route", "add", f"{addr}/32", "via", "192.0.2.1")
  for addr in (LB6, RANGED6):
    sh("ip", "-n", OTHER, "route", "add", f"{addr}/128", "via", NODE_IP6)
  sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
     "net.ipv6.conf.all.forwarding=1")
  for key in ("all", "default"):
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
       f"net.ipv4.conf.{key}.rp_filter=0")
  sh("ip", "netns", "exec", NODE, "sysctl", "-qw", "net.ipv4.ip_forward=1")
  sh("ip", "netns", "exec", OTHER, "sysctl", "-qw",
     "net.ipv4.conf.all.rp_filter=0")
  for name, (ns, dev, addr, _ident) in PODS.items():
    sh("ip", "link", "add", dev, "netns", NODE, "type", "veth", "peer",
       "name", "eth0", "netns", ns)
    sh("ip", "-n", NODE, "addr", "add", f"{GATEWAY}/32", "dev", dev)
    sh("ip", "-n", NODE, "link", "set", dev, "up")
    sh("ip", "-n", ns, "addr", "add", f"{addr}/32", "dev", "eth0")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", GATEWAY, "dev", "eth0")
    sh("ip", "-n", ns, "route", "add", "default", "via", GATEWAY, "dev",
       "eth0")
    sh("ip", "-n", NODE, "route", "replace", f"{addr}/32", "dev", dev)
    sh("ip", "-n", NODE, "neigh", "replace", addr, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr",
       mac(NODE, dev), "dev", "eth0", "nud", "permanent")
    # IPv6, as f-cni gives it: a /128, the link-local gateway as a
    # permanent neighbour, and the node's /128 route and neighbour.
    addr6 = PODS6[name]
    sh("ip", "-n", ns, "addr", "add", f"{addr6}/128", "dev", "eth0",
       "nodad")
    sh("ip", "-n", ns, "-6", "route", "add", GATEWAY6, "dev", "eth0")
    sh("ip", "-n", ns, "-6", "route", "add", "default", "via", GATEWAY6,
       "dev", "eth0")
    sh("ip", "-n", ns, "-6", "neigh", "replace", GATEWAY6, "lladdr",
       mac(NODE, dev), "dev", "eth0", "nud", "permanent")
    sh("ip", "-n", NODE, "-6", "route", "replace", f"{addr6}/128", "dev",
       dev)
    sh("ip", "-n", NODE, "-6", "neigh", "replace", addr6, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, name,
         addr, addr6],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  servers.append(subprocess.Popen(
      ["ip", "netns", "exec", OTHER, sys.executable, "-c", SERVER,
       "remote", REMOTE, REMOTE6],
      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  time.sleep(0.5)
  return servers


def be(n, pod, port=8080):
  """A backend entry: service `n` -> pod's address."""
  return f"{n}/{PODS[pod][2]}:{port}"


def be6(n, pod, port=8080):
  """An IPv6 backend entry: service `n` -> pod's IPv6 address."""
  return f"{n}/[{PODS6[pod]}]:{port}"


def same(a, b):
  """Two IPv6 addresses alike, whatever their spelling."""
  try:
    return ipaddress.ip_address(a) == ipaddress.ip_address(b)
  except ValueError:
    return False


def run(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix=f"ffs-{mode}-"))
  fd = Fd(work)
  servers = []
  holds = []
  try:
    servers = build_network()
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
    (work / "rules.fw").write_text(POLICY.format(work=work))
    sh(*FWL, "compile", work / "rules.fw", "--bundle",
       work / "bundles" / "v1")
    os.symlink("v1", work / "bundles" / "current")

    # 0. Up, and the cluster's Services written as one batch: backends
    # before the frontends that read them.
    started = fd.start()
    time.sleep(0.5)
    attached = all(fd.attach(p).get("ok") is True
                   for p in ("client", "outsider", "be1", "be2", "be3"))
    w = fd.batch(
        ("add", "sel_client", ["1234"]),
        ("add", "sel_api", ["2000"]),
        ("add", "ipcache", [f"{p[2]}={p[3]}" for p in PODS.values()]),
        ("add", "svc_backends",
         [be(1, "be1"), be(1, "be2"), be(1, "be3"),
          f"2/{PODS['be1'][2]}:5353", f"3/{REMOTE}:8080",
          f"10/{REMOTE}:8082",
          be(4, "be1"), be(6, "be1"), be(6, "be2"), be(6, "be3"),
          be(7, "be1", 8081), be(7, "be2", 8081), be(7, "be3", 8081)]),
        ("add", "services",
         [f"{WEB}:80/tcp=1", f"{DNS}:53/udp=2", f"{API}:443/tcp=3",
          f"{SELF}:80/tcp=4", f"{EMPTY}:80/tcp=5", f"{EMPTY}:53/udp=9",
          f"{STICKY}:80/tcp=6+affinity", f"{WEB}:81/tcp=7",
          f"{NODE_IP}:{NODEPORT}/tcp=8", f"{BIG}:80/tcp=10"]),
        ("add", "svc_backends", [be(8, "be2")]),
        # IPv6: the same Services by their IPv6 ClusterIPs, numbered
        # apart (their backends are the IPv6 table's).
        ("add", "ipcache6",
         [f"{PODS6[p]}/128={PODS[p][3]}" for p in PODS6]),
        ("add", "svc_backends6",
         [be6(11, "be1"), be6(11, "be2"), be6(11, "be3"),
          f"12/[{PODS6['be1']}]:5353", f"13/[{REMOTE6}]:8080",
          be6(14, "be1"), be6(16, "be1"), be6(16, "be2"), be6(16, "be3"),
          be6(17, "be1", 8081), be6(17, "be2", 8081),
          be6(17, "be3", 8081), be6(18, "be2")]),
        ("add", "services6",
         [f"[{WEB6}]:80/tcp=11", f"[{DNS6}]:53/udp=12",
          f"[{API6}]:443/tcp=13", f"[{SELF6}]:80/tcp=14",
          f"[{EMPTY6}]:80/tcp=15", f"[{EMPTY6}]:53/udp=19",
          f"[{STICKY6}]:80/tcp=16+affinity", f"[{WEB6}]:81/tcp=17",
          f"[{NODE_IP6}]:{NODEPORT}/tcp=18"]))
    results["0. fd up, pods attached, Services written in one batch"] = (
        started and attached and w.get("ok") is True,
        f"started={started} attached={attached} batch={w.get('ok') or w}")

    # 1. TCP through a ClusterIP, spread over the backends.
    names = fetch_many("client", WEB, 30)
    spread = {n for n in names if n}
    results["1. a ClusterIP answers over TCP from all three backends"] = (
        None not in names and spread == {"be1", "be2", "be3"},
        f"answers={len([n for n in names if n])}/30 from {sorted(spread)} "
        f"stats={fd.stats()}")

    # 2. UDP, answered from the ClusterIP.
    answer = query("client", DNS)
    results["2. a UDP query is answered from the ClusterIP"] = (
        answer == "be1", f"answer={answer!r}")

    # 3. Policy on the backend.
    denied_svc = fetch("outsider", WEB)
    denied_direct = fetch("outsider", PODS["be1"][2], 8080)
    allowed = fetch("client", WEB)
    results["3. NetworkPolicy is judged on the backend, not the "
            "ClusterIP"] = (
        denied_svc is None and denied_direct is None and allowed is not None,
        f"outsider->svc={denied_svc} outsider->be1={denied_direct} "
        f"client->svc={allowed}")

    # 4. Scale down, with a connection held open to a survivor.
    bundles = sorted(p.name for p in (work / "bundles").iterdir())
    hold = None
    for _ in range(12):
      h = Hold("client", WEB, 81)
      holds.append(h)
      first = h.ping("a")
      if first.startswith(("be2", "be3")):
        hold = h
        break
    w = fd.batch(("del", "svc_backends", [be(1, "be1"), be(7, "be1", 8081)]))
    after = fetch_many("client", WEB, 30)
    kept = hold.ping("b") if hold else ""
    no_compile = (sorted(p.name for p in (work / "bundles").iterdir())
                  == bundles)
    results["4. scale down: the removed backend gets nothing new, an "
            "established connection carries on"] = (
        hold is not None and w.get("ok") is True and None not in after
        and "be1" not in after and kept.startswith(first.split(":")[0])
        and no_compile,
        f"held on {first!r} -> {kept!r} new={sorted(set(after))} "
        f"bundles unchanged={no_compile}")

    # 5. Scale up.
    a4 = fd.attach("be4")
    w = fd.batch(("add", "ipcache", [f"{PODS['be4'][2]}=2000"]),
                 ("add", "svc_backends", [be(1, "be4")]))
    after = fetch_many("client", WEB, 40)
    kept2 = hold.ping("c") if hold else ""
    results["5. scale up: a new backend takes new connections; the "
            "established one carries on"] = (
        a4.get("ok") is True and w.get("ok") is True and "be4" in after
        and None not in after and kept2.startswith(first.split(":")[0]),
        f"new={sorted(set(after))} held -> {kept2!r}")

    # 6. A backend behind the uplink.
    r = in_ns(PODS["client"][0], FETCH, API, 443)
    results["6. a backend that is no pod here answers through the "
            "ClusterIP"] = (
        r.startswith("remote"), f"answer={r!r}")

    # 7. Hairpin.
    hp = fetch("be1", SELF)
    results["7. hairpin: a pod reaches itself through its Service"] = (
        hp is not None and hp[0] == "be1" and hp[1] == SELF,
        f"answer={hp}")

    # 8. No backend.
    # It is told so at once (ICMP port unreachable, ECONNREFUSED), as
    # under kube-proxy, rather than left to time out.
    t0 = time.monotonic()
    how = (refusal("client", EMPTY, 80, "tcp"),
           refusal("client", EMPTY, 53, "udp"))
    took = time.monotonic() - t0
    results["8. a Service with no backend refuses the connection"] = (
        how == ("refused", "refused") and took < 2
        and fd.stats().get("no_backend", 0) >= 2,
        f"tcp/udp {how} after {took:.1f}s stats={fd.stats()}")

    # 9. Affinity.
    sticky = fetch_many("client", STICKY, 20)
    results["9. ClientIP affinity keeps a client on one backend"] = (
        None not in sticky and len(set(sticky)) == 1,
        f"answers={sorted(set(sticky))}")

    # 21. Path MTU through a ClusterIP: fragmentation needed from the
    # node, about the translated segment, given the ClusterIP back.
    n = 60000
    line = in_ns(PODS["client"][0], SEND, BIG, 80, n)
    got = int(line) if line.isdigit() else None
    results["21. fragmentation needed about a Service flow reaches the "
            "client: a transfer over a 1280-byte route completes"] = (
        got == n, f"server read {got} of {n}")

    # IPv6: 12-18, on the same node and bundle. A connection is held
    # open through an IPv6 ClusterIP for check 19.
    names = fetch_many("client", WEB6, 30)
    spread = {n for n in names if n}
    results["12. an IPv6 ClusterIP answers over TCP from all three "
            "backends"] = (
        None not in names and spread == {"be1", "be2", "be3"},
        f"answers={len([n for n in names if n])}/30 from {sorted(spread)}")
    answer = query("client", DNS6)
    results["13. an IPv6 UDP query is answered from the ClusterIP"] = (
        answer == "be1", f"answer={answer!r}")
    denied_svc = fetch("outsider", WEB6)
    denied_direct = fetch("outsider", PODS6["be1"], 8080)
    allowed = fetch("client", WEB6)
    results["14. NetworkPolicy is judged on the IPv6 backend, not the "
            "ClusterIP"] = (
        denied_svc is None and denied_direct is None and allowed is not None,
        f"outsider->svc={denied_svc} outsider->be1={denied_direct} "
        f"client->svc={allowed}")
    r = in_ns(PODS["client"][0], FETCH, API6, 443)
    results["15. a backend that is no pod here answers through an IPv6 "
            "ClusterIP"] = (r.startswith("remote"), f"answer={r!r}")
    hp = fetch("be1", SELF6)
    results["16. IPv6 hairpin: a pod reaches itself through its "
            "Service"] = (
        hp is not None and hp[0] == "be1" and same(hp[1], SELF6),
        f"answer={hp}")
    t0 = time.monotonic()
    how = (refusal("client", EMPTY6, 80, "tcp"),
           refusal("client", EMPTY6, 53, "udp"))
    took = time.monotonic() - t0
    results["17. an IPv6 Service with no backend refuses the "
            "connection"] = (
        how == ("refused", "refused") and took < 2,
        f"tcp/udp {how} after {took:.1f}s stats={fd.stats()}")
    sticky = fetch_many("client", STICKY6, 20)
    results["18. IPv6 ClientIP affinity keeps a client on one backend"] = (
        None not in sticky and len(set(sticky)) == 1,
        f"answers={sorted(set(sticky))}")
    hold6 = Hold("client", WEB6, 81)
    holds.append(hold6)
    first6 = hold6.ping("a6")

    # 27-28. ClientIP affinity with a timeout.
    w = fd.batch(
        ("add", "svc_backends", [be(27, "be1"), be(27, "be2"),
                                 be(27, "be3")]),
        ("add", "svc_backends6", [be6(28, "be1"), be6(28, "be2"),
                                  be6(28, "be3")]),
        ("add", "svc_affinity", [f"27={TIMEOUT}", f"28={TIMEOUT6}"]),
        ("add", "services", [f"{TIMED}:80/tcp=27+affinity"]),
        ("add", "services6", [f"[{TIMED6}]:80/tcp=28+affinity"]))
    kept, moved, tries = stays_then_moves("client", TIMED, TIMEOUT)
    # The new backend is the client's second generation or later: lost
    # state would hand it its first again. The reload has to fit in the
    # timeout for that to mean anything.
    t0 = time.monotonic()
    rel = fd.ask("reload")
    took = time.monotonic() - t0
    after = [fetch("client", TIMED) for _ in range(3)]
    after = [a[0] if a else None for a in after]
    results["27. affinity with a timeout: a client in use stays, one "
            "silent past the timeout moves, and a reload keeps it"] = (
        w.get("ok") is True and None not in kept and len(set(kept)) == 1
        and moved is not None and rel.get("status") == "reloaded"
        and took < TIMEOUT - 1 and after == [moved] * 3,
        f"batch={w.get('ok') or w} {len(kept)} fetches on "
        f"{sorted(set(map(str, kept)))}, moved to {moved} after {tries} "
        f"silence(s), after a {took:.1f}s reload={after} "
        f"({rel.get('status') or rel.get('error')})")
    kept6, moved6, tries6 = stays_then_moves("client", TIMED6, TIMEOUT6)
    results["28. IPv6 affinity with a timeout: a client in use stays, one "
            "silent past the timeout moves"] = (
        None not in kept6 and len(set(kept6)) == 1 and moved6 is not None,
        f"{len(kept6)} fetches on {sorted(set(map(str, kept6)))}, moved "
        f"to {moved6} after {tries6} silence(s)")

    # 10. Reload, then SIGKILL and restart.
    rel = fd.ask("reload")
    k1 = hold.ping("d") if hold else ""
    fd.stop(signal.SIGKILL)
    while_dead = hold.ping("e") if hold else ""
    up = fd.start()
    time.sleep(0.5)
    attached = fd.ask("list")
    k2 = hold.ping("f") if hold else ""
    fresh = fetch("client", WEB)
    want = first.split(":")[0]
    results["10. reload and SIGKILL+restart keep the connection and "
            "keep translating"] = (
        rel.get("status") == "reloaded" and k1.startswith(want)
        and while_dead.startswith(want) and up and k2.startswith(want)
        and fresh is not None,
        f"reload={rel.get('status') or rel.get('error')} "
        f"after_reload={k1!r} while_dead={while_dead!r} restarted={up} "
        f"endpoints={len(attached.get('endpoints', []))} "
        f"after_restart={k2!r} fresh={fresh}")
    kept6 = hold6.ping("g6")
    fresh6 = fetch("client", WEB6)
    want6 = first6.split(":")[0]
    results["19. an IPv6 connection through a ClusterIP survives the "
            "reload and the restart"] = (
        bool(want6) and kept6.startswith(want6) and fresh6 is not None,
        f"held on {first6!r} -> {kept6!r} fresh={fresh6}")

    # 11. NodePort, from the other side of the uplink.
    up = fd.ask("attach", {"ifname": "up0", "ident": 1, "zone": "uplink"})
    line = in_ns(OTHER, FETCH, NODE_IP, NODEPORT)
    results["11. NodePort: the uplink translates to a local backend, "
            "which sees the client"] = (
        up.get("ok") is True and line == "be2 192.0.2.2",
        f"attach={up.get('ok') or up} answer={line!r}")
    line6 = in_ns(OTHER, FETCH, NODE_IP6, NODEPORT).split()
    results["20. IPv6 NodePort: the uplink translates to a local backend, "
            "which sees the client"] = (
        len(line6) == 2 and line6[0] == "be2" and same(line6[1], "fc00::2"),
        f"answer={line6!r}")

    # 22-26. LoadBalancer addresses and an external IP. Number 20 is a
    # Local address: the pods' range reaches its own backends (be1,
    # be3), anything else the local set, 21 (be2) -- the agent's
    # split, with every pod here standing in for both. 22 admits only
    # 203.0.113.0/24. 23 is an external IP, from anywhere.
    w = fd.batch(
        ("add", "svc_backends",
         [be(20, "be1"), be(20, "be3"), be(21, "be2"), be(22, "be2"),
          be(23, "be2")]),
        ("add", "svc_origins",
         ["20/0.0.0.0/0=21", "20/10.244.0.0/24=20",
          "22/203.0.113.0/24=22"]),
        ("add", "services",
         [f"{LB}:80/tcp=20+origins", f"{RANGED}:80/tcp=22+origins",
          f"{EXT}:80/tcp=23"]),
        ("add", "svc_backends6",
         [be6(24, "be1"), be6(24, "be3"), be6(25, "be2"), be6(26, "be2")]),
        ("add", "svc_origins6",
         ["24/::/0=25", "24/fd00:244::/64=24", "26/2001:db8:5::/48=26"]),
        ("add", "services6",
         [f"[{LB6}]:80/tcp=24+origins", f"[{RANGED6}]:80/tcp=26+origins"]))
    outside = in_ns(OTHER, FETCH, LB, 80)
    inside = fetch_many("client", LB, 20)
    results["22. a Local LoadBalancer address: the outside reaches this "
            "node's set and is seen, a pod every backend"] = (
        w.get("ok") is True and outside == "be2 192.0.2.2"
        and set(inside) == {"be1", "be3"},
        f"batch={w.get('ok') or w} outside={outside!r} "
        f"pod={sorted(set(map(str, inside)))}")

    before = fd.stats().get("filtered", 0)
    out_dropped = in_ns(OTHER, FETCH, RANGED, 80)
    pod_dropped = fetch("client", RANGED)
    counted = fd.stats().get("filtered", 0) - before
    w = fd.batch(("add", "svc_origins", ["22/192.0.2.2/32=22"]))
    out_admitted = in_ns(OTHER, FETCH, RANGED, 80)
    pod_still = fetch("client", RANGED)
    results["23. source ranges: out of range dropped and counted; a range "
            "written at runtime admits its source only"] = (
        out_dropped == "" and pod_dropped is None and counted >= 2
        and w.get("ok") is True and out_admitted == "be2 192.0.2.2"
        and pod_still is None,
        f"outside {out_dropped!r} -> {out_admitted!r}, pod {pod_dropped} "
        f"-> {pod_still}, filtered +{counted}")

    outside = in_ns(OTHER, FETCH, EXT, 80)
    pod = fetch("client", EXT)
    results["24. an external IP is reached from the outside, which the "
            "backend sees, and from a pod"] = (
        outside == "be2 192.0.2.2" and pod is not None and pod[0] == "be2",
        f"outside={outside!r} pod={pod}")

    outside6 = in_ns(OTHER, FETCH, LB6, 80).split()
    inside6 = fetch_many("client", LB6, 20)
    results["25. a Local IPv6 LoadBalancer address: the outside reaches "
            "this node's set and is seen, a pod every backend"] = (
        len(outside6) == 2 and outside6[0] == "be2"
        and same(outside6[1], "fc00::2")
        and set(inside6) == {"be1", "be3"},
        f"outside={outside6!r} pod={sorted(set(map(str, inside6)))}")

    out_dropped6 = in_ns(OTHER, FETCH, RANGED6, 80)
    pod_dropped6 = fetch("client", RANGED6)
    w = fd.batch(("add", "svc_origins6", ["26/fc00::2/128=26"]))
    out_admitted6 = in_ns(OTHER, FETCH, RANGED6, 80).split()
    results["26. IPv6 source ranges: out of range dropped; a range "
            "written at runtime admits its source"] = (
        out_dropped6 == "" and pod_dropped6 is None and w.get("ok") is True
        and len(out_admitted6) == 2 and out_admitted6[0] == "be2",
        f"outside {out_dropped6!r} -> {out_admitted6!r}, pod "
        f"{pod_dropped6}")
  finally:
    for h in holds:
      h.close()
    fd.stop()
    for s in servers:
      s.terminate()
      s.wait()
    for ns in [NODE, OTHER] + [p[0] for p in PODS.values()]:
      sh("ip", "netns", "del", ns, check=False, quiet=True)
    sh("umount", work / "bpffs", check=False, quiet=True)
    print("logs in", work)
  return results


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
      # Twenty-nine checks, 0 to 28. Fewer means one never ran.
      ok &= len(results) == 29
  finally:
    if PINS.exists() and not pins_existed:
      PINS.unlink()
    if RECORD.exists():
      RECORD.unlink()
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
