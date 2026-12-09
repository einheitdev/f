#!/usr/bin/env python3
"""Socket-level Services: ClusterIP from the node itself, as root.

The real fd in a network namespace standing in for a Kubernetes node,
pods on veths, a second node behind the uplink, and a policy whose
Services zone also translates the node's own sockets:

  endpoints pods { services = services sockets = host }

  @tc_ingress(pods)    # what a pod sends: translated per packet
  allow

  @tc_egress(pods)     # what a pod receives: be3 admits only sel_client,
  allow if conntrack(pkt).state in [established, related]
  allow if ident(pkt.src_ip, ipcache) == 1        # and its own node
  drop if pkt.endpoint == 2003 and not (ident(pkt.src_ip, ipcache)
                                         in sel_client)
  allow

The "node's processes" are processes in the node's namespace inside a
cgroup this test CREATES for the run -- `/sys/fs/cgroup/f-socklb-test.
<pid>`, with a child standing in for a hostNetwork pod's -- and removes
at the end; fd attaches the socket programs to that cgroup (`sockets.
cgroup` in fd.yaml) and to nothing else. This host's root cgroup is
never touched.

  0. fd up: the four socket programs on the test cgroup, one each;
  1. a node process reaches a ClusterIP over TCP, answered by all three
     backends; each saw the node's address, and getpeername() said the
     ClusterIP;
  2. UDP from the node, unconnected (sendto / recvfrom, as musl does)
     and connected (as glibc does): answered from the ClusterIP;
  3. a hostNetwork pod's process, in a child cgroup, is translated too;
  4. not translated twice: the per-packet translation counted nothing
     for 1-3, the socket programs counted every one;
  5. a pod's socket -- its process in the test cgroup, but in the pod's
     namespace -- is left to its veth, which translates it per packet;
  6. a node process outside the cgroup is not translated;
  7. NetworkPolicy on the backend reads the node's own identity: the
     isolated be3 admits the node (host) through a ClusterIP; with the
     node's address relabelled to remote-node it refuses it; with
     remote-node in its selector it admits it again; pods are judged
     on their own identity as before;
  8. a backend on the other node, reached through the uplink: it sees
     the node's uplink address;
  9. a Service with no backend refuses the connect at once (EPERM);
  10. scale down: the removed backend gets no new connection, a held
     connection to a survivor carries on, nothing recompiled;
  11. a policy reload replaces the programs in place -- one per hook --
     and the held connection and the translation carry on;
  12. SIGKILL: the node keeps its ClusterIPs while fd is dead, and the
     next fd replaces its predecessor's programs (one per hook);
  13. a clean stop (on_stop: detach) takes them off the cgroup.

Run once per tc attach mode (`--mode tcx`, `--mode clsact`, or both).
Needs root and cgroup v2. Attaches to nothing outside the namespaces
and the cgroup it creates.
"""

import argparse
import ctypes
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
NODE = "fskn"
OTHER = "fskup"
PODS = {
    # pod -> (namespace, host-side veth, address, identity)
    "client": ("fskcl", "kcl", "10.244.0.10", 1234),
    "outsider": ("fskout", "kout", "10.244.0.11", 1300),
    "be1": ("fskb1", "kb1", "10.244.0.20", 2000),
    "be2": ("fskb2", "kb2", "10.244.0.21", 2000),
    "be3": ("fskb3", "kb3", "10.244.0.22", 2003),
}
GATEWAY = "10.244.0.1"
NODE_IP = "192.0.2.1"
OTHER_IP = "192.0.2.2"
REMOTE = "10.244.1.20"
WEB = "10.96.0.10"
DNS = "10.96.0.53"
ISO = "10.96.0.11"
API = "10.96.0.1"
EMPTY = "10.96.0.13"
HELD = "10.96.0.14"
OPS = {"status": 3, "reload": 4, "batch": 24, "attach": 25, "list": 27}
RECORD = pathlib.Path("/run/f/endpoints.json")
PINS = pathlib.Path("/run/f/table-pins.json")
CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")
# <linux/bpf.h> enum bpf_attach_type.
SOCK_HOOKS = {"connect4": 10, "sendmsg4": 14, "recvmsg4": 19,
              "getpeername4": 29}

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

table ipcache {{
  kind = cidr4
  value = ident
  max = 1024
  source = "{work}/ipcache.txt"
  writable = true
}}

table sel_client {{
  kind = ident
  max = 64
  source = "{work}/sel_client.txt"
  writable = true
}}

endpoints pods {{ services = services sockets = host }}

@tc_ingress(pods)
allow

@tc_egress(pods)
allow if conntrack(pkt).state in [established, related]
allow if ident(pkt.src_ip, ipcache) == 1
drop if pkt.endpoint == 2003 and not (ident(pkt.src_ip, ipcache) in sel_client)
allow
"""

# tcp/8080: "<name> <peer>" and close. tcp/8081: echo, for a held
# connection. udp/5353: "<name> <peer>".
SERVER = r"""
import socket, sys, threading
name, addr = sys.argv[1], sys.argv[2]
def web():
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 8080))
  s.listen(128)
  while True:
    c, peer = s.accept()
    c.sendall(f"{name} {peer[0]}\n".encode())
    c.close()
def echo():
  s = socket.socket()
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
def udp():
  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  s.bind((addr, 5353))
  while True:
    b, peer = s.recvfrom(512)
    s.sendto(f"{name} {peer[0]}".encode(), peer)
for f in (web, echo, udp):
  threading.Thread(target=f, daemon=True).start()
threading.Event().wait()
"""

# N TCP fetches: "<name> <peer-the-server-saw> <getpeername>" or "" each.
# "EPERM" for a refused connect.
FETCH = r"""
import errno, socket, sys
for _ in range(int(sys.argv[3])):
  try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1)
    peer = s.getpeername()[0]
    print(s.makefile().readline().strip(), peer, flush=True)
    s.close()
  except PermissionError:
    print("EPERM", flush=True)
  except OSError:
    print("", flush=True)
"""

# UDP: `sendto` (unconnected, recvfrom's address) or `connect`.
QUERY = r"""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
dst = (sys.argv[1], int(sys.argv[2]))
try:
  if sys.argv[3] == "connect":
    s.connect(dst)
    s.send(b"q")
    data, frm = s.recv(512), s.getpeername()
  else:
    s.sendto(b"q", dst)
    data, frm = s.recvfrom(512)
  print(data.decode(), f"{frm[0]}:{frm[1]}")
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
for slot, name in enumerate(sys.argv[2].split(",")):
  key = ctypes.c_uint32(slot)
  buf = (ctypes.c_ubyte * (8 * ncpu))()
  if lib.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) == 0:
    out[name] = sum(struct.unpack_from(f"<{ncpu}Q", bytes(buf)))
print(json.dumps(out))
"""
SVC_STATS = "translated,selected,no_backend,reversed,hairpin,error"
SOCK_STATS = "connect,sendmsg,selected,no_backend,reversed,other_netns"


def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def in_cg(cgroup, ns, script, *args):
  """A Python snippet in namespace `ns`, moved into `cgroup` first (None:
  left where it is): its stdout."""
  py = shlex.join([sys.executable, "-c", script, *map(str, args)])
  cmd = f"exec {py}"
  if cgroup is not None:
    cmd = f"echo $$ > {shlex.quote(str(cgroup))}/cgroup.procs && {cmd}"
  r = sh("ip", "netns", "exec", ns, "sh", "-c", cmd, check=False,
         quiet=True)
  return r.stdout.strip()


def fetch(cgroup, ns, addr, port, n=1):
  """`n` fetches: [(name, seen-by-server, getpeername) | "EPERM" | None]."""
  out = []
  for line in in_cg(cgroup, ns, FETCH, addr, port, n).splitlines():
    if line == "EPERM":
      out.append("EPERM")
    else:
      parts = line.split()
      out.append(tuple(parts) if len(parts) == 3 else None)
  return out + [None] * (n - len(out))


def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]


def cgroup_progs(cgroup):
  """{hook: [prog id, ...]} on the cgroup itself, asked of the kernel."""
  lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
  fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY)
  out = {}
  try:
    for hook, kind in SOCK_HOOKS.items():
      ids = (ctypes.c_uint32 * 16)()
      cnt = ctypes.c_uint32(16)
      flags = ctypes.c_uint32(0)
      rc = lib.bpf_prog_query(fd, kind, 0, ctypes.byref(flags), ids,
                              ctypes.byref(cnt))
      out[hook] = list(ids[:cnt.value]) if rc == 0 else None
  finally:
    os.close(fd)
  return out


def one_each(progs):
  """Exactly one program on every socket hook."""
  return all(v is not None and len(v) == 1 for v in progs.values())


class Hold:
  """A TCP connection kept open by a node process in the cgroup."""

  def __init__(self, cgroup, addr, port):
    py = shlex.join([sys.executable, "-c", HOLD, addr, str(port)])
    self.proc = subprocess.Popen(
        ["ip", "netns", "exec", NODE, "sh", "-c",
         f"echo $$ > {shlex.quote(str(cgroup))}/cgroup.procs && exec {py}"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True)
    self.opened = self.proc.stdout.readline().strip() == "open"

  def ping(self, word):
    """Send `word`; the answer ("be2:word"), "" when the connection is
    gone."""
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
    """`attach endpoint` with the pod's identity, address and MAC."""
    ns, dev, addr, ident = PODS[pod]
    return self.ask("attach", {"ifname": dev, "ident": ident,
                               "zone": "pods", "addrs": [addr],
                               "mac": mac(ns, "eth0")})

  def batch(self, *ops):
    """`table batch` of (op, table, entries) triples."""
    return self.ask("batch", {"ops": [
        {"op": o, "table": t, "entries": list(e)} for o, t, e in ops]})

  def stats(self, pin, names):
    """A per-CPU stats map, from its pin."""
    r = sh("ip", "netns", "exec", NODE, sys.executable, "-c", STATS,
           self.work / "bpffs" / "f" / pin, names, quiet=True)
    return json.loads(r.stdout or "{}")

  def sock_stats(self):
    """`fwl_sock_stats`."""
    return self.stats("fwl_sock_stats", SOCK_STATS)

  def svc_stats(self):
    """`fwl_svc_stats`: the per-packet translation."""
    return self.stats("fwl_svc_stats", SVC_STATS)


def build_network():
  """The node, the other node on its uplink, the pods and their servers."""
  servers = []
  for ns in [NODE, OTHER] + [p[0] for p in PODS.values()]:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  sh("ip", "link", "add", "up0", "netns", NODE, "type", "veth", "peer",
     "name", "up1", "netns", OTHER)
  sh("ip", "-n", NODE, "addr", "add", f"{NODE_IP}/24", "dev", "up0")
  sh("ip", "-n", OTHER, "addr", "add", f"{OTHER_IP}/24", "dev", "up1")
  sh("ip", "-n", NODE, "link", "set", "up0", "up")
  sh("ip", "-n", OTHER, "link", "set", "up1", "up")
  sh("ip", "-n", OTHER, "addr", "add", f"{REMOTE}/32", "dev", "lo")
  sh("ip", "-n", OTHER, "route", "add", "10.244.0.0/24", "via", NODE_IP)
  sh("ip", "-n", NODE, "route", "add", f"{REMOTE}/32", "via", OTHER_IP)
  for key in ("all", "default"):
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
       f"net.ipv4.conf.{key}.rp_filter=0")
  sh("ip", "netns", "exec", NODE, "sysctl", "-qw", "net.ipv4.ip_forward=1")
  sh("ip", "netns", "exec", OTHER, "sysctl", "-qw",
     "net.ipv4.conf.all.rp_filter=0")
  for name, (ns, dev, addr, _ident) in PODS.items():
    sh("ip", "link", "add", dev, "netns", NODE, "type", "veth", "peer",
       "name", "eth0", "netns", ns)
    # As f-cni leaves it: the node's side of the veth has no address, so
    # the node reaches a pod from its own (uplink) address.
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
    servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, name,
         addr], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  servers.append(subprocess.Popen(
      ["ip", "netns", "exec", OTHER, sys.executable, "-c", SERVER,
       "remote", REMOTE],
      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  time.sleep(0.5)
  return servers


def be(n, pod, port=8080):
  """A backend entry: service `n` -> pod's address."""
  return f"{n}/{PODS[pod][2]}:{port}"


def make_cgroup(mode):
  """The run's own cgroup and a child for a hostNetwork pod's process."""
  cg = CGROUP_ROOT / f"f-socklb-test.{os.getpid()}.{mode}"
  cg.mkdir()
  (cg / "hostpod").mkdir()
  return cg


def remove_cgroup(cg):
  """Kill what is left in the run's cgroup and remove it."""
  if not cg.name.startswith("f-socklb-test.") or cg.parent != CGROUP_ROOT:
    raise RuntimeError(f"refusing to remove {cg}")
  for d in (cg / "hostpod", cg):
    if not d.exists():
      continue
    for pid in (d / "cgroup.procs").read_text().split():
      try:
        os.kill(int(pid), signal.SIGKILL)
      except OSError:
        pass
  for _ in range(50):
    try:
      if (cg / "hostpod").exists():
        (cg / "hostpod").rmdir()
      cg.rmdir()
      return
    except OSError:
      time.sleep(0.1)
  print(f"could not remove {cg}", file=sys.stderr)


def run(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix=f"fsk-{mode}-"))
  fd = Fd(work)
  servers = []
  holds = []
  real_cg = make_cgroup(mode)
  # `ip netns exec` mounts a fresh /sys, with no cgroup2 under it: the
  # run's cgroup is bind-mounted where fd and the processes in the
  # namespaces can reach it, as the DaemonSet mounts the node's.
  cg = work / "cgroup"
  cg.mkdir()
  sh("mount", "--bind", real_cg, cg)
  hostpod = cg / "hostpod"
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
        f"endpoints:\n  tc: {mode}\n"
        f"sockets:\n  cgroup: {cg}\n")
    (work / "rules.fw").write_text(POLICY.format(work=work))
    sh(*FWL, "compile", work / "rules.fw", "--bundle",
       work / "bundles" / "v1")
    os.symlink("v1", work / "bundles" / "current")

    # 0. Up: the four programs on the run's cgroup, one each.
    started = fd.start()
    time.sleep(0.5)
    attached = all(fd.attach(p).get("ok") is True for p in PODS)
    w = fd.batch(
        ("add", "sel_client", ["1234"]),
        ("add", "ipcache", [f"{p[2]}={p[3]}" for p in PODS.values()]
         + [f"{NODE_IP}=1", f"{OTHER_IP}=2"]),
        ("add", "svc_backends",
         [be(1, "be1"), be(1, "be2"), be(1, "be3"),
          f"2/{PODS['be1'][2]}:5353", f"2/{PODS['be2'][2]}:5353",
          be(3, "be3"), f"4/{REMOTE}:8080",
          be(6, "be1", 8081), be(6, "be2", 8081)]),
        ("add", "services",
         [f"{WEB}:80/tcp=1", f"{DNS}:53/udp=2", f"{ISO}:80/tcp=3",
          f"{API}:443/tcp=4", f"{EMPTY}:80/tcp=5", f"{HELD}:81/tcp=6"]))
    status = fd.ask("status").get("sockets", {})
    progs = cgroup_progs(cg)
    results["0. fd up; the socket programs on the run's cgroup, one "
            "each"] = (
        started and attached and w.get("ok") is True
        and status.get("attached") is True
        and status.get("cgroup") == str(cg) and one_each(progs),
        f"started={started} attached={attached} batch={w.get('ok') or w} "
        f"status={status} progs={progs}")

    svc0 = fd.svc_stats().get("translated", 0)
    sock0 = fd.sock_stats()

    # 1. TCP from the node.
    got = fetch(cg, NODE, WEB, 80, 30)
    names = {g[0] for g in got if isinstance(g, tuple)}
    seen = {g[1] for g in got if isinstance(g, tuple)}
    peers = {g[2] for g in got if isinstance(g, tuple)}
    results["1. a node process reaches a ClusterIP over TCP; the backend "
            "sees the node, getpeername the ClusterIP"] = (
        None not in got and names == {"be1", "be2", "be3"}
        and seen == {NODE_IP} and peers == {WEB},
        f"answers={len([g for g in got if g])}/30 from {sorted(names)} "
        f"seen={sorted(seen)} getpeername={sorted(peers)}")

    # 2. UDP from the node, both ways a resolver asks.
    unconn = in_cg(cg, NODE, QUERY, DNS, 53, "sendto")
    conn = in_cg(cg, NODE, QUERY, DNS, 53, "connect")
    results["2. UDP from the node is answered from the ClusterIP, "
            "unconnected and connected"] = (
        unconn.endswith(f"{NODE_IP} {DNS}:53")
        and conn.endswith(f"{NODE_IP} {DNS}:53"),
        f"sendto={unconn!r} connect={conn!r}")

    # 3. A hostNetwork pod's process, in a child cgroup.
    hp = fetch(hostpod, NODE, WEB, 80, 6)
    results["3. a hostNetwork pod (a child cgroup) is translated too"] = (
        all(isinstance(g, tuple) and g[2] == WEB for g in hp),
        f"answers={hp}")

    # 4. Not translated twice.
    svc1 = fd.svc_stats().get("translated", 0)
    sock1 = fd.sock_stats()
    connects = sock1.get("connect", 0) - sock0.get("connect", 0)
    sends = sock1.get("sendmsg", 0) - sock0.get("sendmsg", 0)
    results["4. a flow chosen at the socket is not translated again at "
            "a veth"] = (
        svc1 == svc0 and connects == 37 and sends == 1,
        f"per-packet translated {svc0}->{svc1}; socket connect +{connects} "
        f"sendmsg +{sends}")

    # 5. A pod's socket is the veth's.
    pod = fetch(cg, PODS["client"][0], WEB, 80, 3)
    sock2 = fd.sock_stats()
    svc2 = fd.svc_stats().get("translated", 0)
    results["5. a pod's socket, even in the cgroup, is translated at its "
            "veth, not at the socket"] = (
        all(isinstance(g, tuple) and g[1] == PODS["client"][2]
            and g[2] == WEB for g in pod)
        and sock2.get("other_netns", 0) - sock1.get("other_netns", 0) == 3
        and sock2.get("connect", 0) == sock1.get("connect", 0)
        and svc2 - svc1 >= 3,
        f"answers={pod} other_netns="
        f"+{sock2.get('other_netns', 0) - sock1.get('other_netns', 0)} "
        f"per-packet +{svc2 - svc1}")

    # 6. Outside the cgroup: the kernel's own routing, which has none.
    outside = fetch(None, NODE, WEB, 80, 1)
    results["6. a node process outside the cgroup is not translated"] = (
        outside == [None], f"answer={outside}")

    # 7. The backend's policy reads the node's identity.
    host = fetch(cg, NODE, ISO, 80, 2)
    fd.batch(("add", "ipcache", [f"{NODE_IP}=2"]))
    as_remote = fetch(cg, NODE, ISO, 80, 2)
    fd.batch(("add", "sel_client", ["2"]))
    allowed = fetch(cg, NODE, ISO, 80, 2)
    fd.batch(("del", "sel_client", ["2"]),
             ("add", "ipcache", [f"{NODE_IP}=1"]))
    outsider = fetch(cg, PODS["outsider"][0], ISO, 80, 1)
    client = fetch(cg, PODS["client"][0], ISO, 80, 1)
    results["7. NetworkPolicy on the backend reads the node's identity "
            "after the socket's translation"] = (
        all(isinstance(g, tuple) and g[:2] == ("be3", NODE_IP)
            for g in host)
        and as_remote == [None, None]
        and all(isinstance(g, tuple) for g in allowed)
        and outsider == [None] and isinstance(client[0], tuple),
        f"host={host} as-remote-node={as_remote} "
        f"remote-node-selected={allowed} outsider={outsider} "
        f"client={client}")

    # 8. A backend on the other node.
    remote = fetch(cg, NODE, API, 443, 1)
    results["8. a backend on the other node, through the uplink, sees "
            "the node's address"] = (
        remote == [("remote", NODE_IP, API)], f"answer={remote}")

    # 9. No backend.
    t0 = time.monotonic()
    refused = fetch(cg, NODE, EMPTY, 80, 1)
    took = time.monotonic() - t0
    results["9. a Service with no backend refuses the connect at once"] = (
        refused == ["EPERM"] and took < 0.9
        and fd.sock_stats().get("no_backend", 0) >= 1,
        f"answer={refused} in {took:.2f}s")

    # 10. Scale down with a held connection.
    bundles = sorted(p.name for p in (work / "bundles").iterdir())
    hold = Hold(cg, HELD, 81)
    holds.append(hold)
    first = hold.ping("a")
    w = fd.batch(("del", "svc_backends", [be(1, "be1")]))
    after = {g[0] for g in fetch(cg, NODE, WEB, 80, 20)
             if isinstance(g, tuple)}
    kept = hold.ping("b")
    same = sorted(p.name for p in (work / "bundles").iterdir()) == bundles
    results["10. scale down: no new connection to the removed backend, "
            "the held one carries on, no compile"] = (
        hold.opened and w.get("ok") is True and after == {"be2", "be3"}
        and kept.split(":")[0] == first.split(":")[0] and same,
        f"held {first!r}->{kept!r} new={sorted(after)} unchanged={same}")

    # 11. Reload: replaced in place.
    before = cgroup_progs(cg)
    rel = fd.ask("reload")
    progs = cgroup_progs(cg)
    k1 = hold.ping("c")
    fresh = fetch(cg, NODE, WEB, 80, 2)
    results["11. a reload replaces the socket programs in place; the "
            "held connection and the translation carry on"] = (
        rel.get("status") == "reloaded" and one_each(progs)
        and all(progs[h] != before[h] for h in SOCK_HOOKS)
        and k1.split(":")[0] == first.split(":")[0]
        and all(isinstance(g, tuple) for g in fresh)
        and fd.ask("status").get("sockets", {}).get("attached") is True,
        f"reload={rel.get('status') or rel.get('error')} "
        f"{before}->{progs} held={k1!r} fresh={fresh}")

    # 12. SIGKILL, then a new fd.
    fd.stop(signal.SIGKILL)
    dead = fetch(cg, NODE, WEB, 80, 3)
    dead_held = hold.ping("d")
    killed = cgroup_progs(cg)
    up = fd.start()
    time.sleep(0.5)
    progs = cgroup_progs(cg)
    again = fetch(cg, NODE, WEB, 80, 3)
    results["12. SIGKILL: the node keeps its ClusterIPs; the next fd "
            "replaces its predecessor's programs"] = (
        all(isinstance(g, tuple) for g in dead)
        and dead_held.split(":")[0] == first.split(":")[0]
        and up and one_each(progs)
        and all(progs[h] != killed[h] for h in SOCK_HOOKS)
        and all(isinstance(g, tuple) for g in again),
        f"while dead={dead} held={dead_held!r} restarted={up} "
        f"{killed}->{progs} after={again}")

    # 13. A clean stop under on_stop: detach.
    fd.stop()
    left = cgroup_progs(cg)
    results["13. a clean stop takes the programs off the cgroup"] = (
        all(v == [] for v in left.values()), f"left={left}")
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
    sh("umount", cg, check=False, quiet=True)
    remove_cgroup(real_cg)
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
      # Fourteen checks, 0 to 13. Fewer means one never ran.
      ok &= len(results) == 14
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
    print("needs root", file=sys.stderr)
    return 2
  if not (CGROUP_ROOT / "cgroup.controllers").exists():
    print("needs cgroup v2 at /sys/fs/cgroup", file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  FWL = shlex.split(args.fwl)
  modes = ("tcx", "clsact") if args.mode == "both" else (args.mode,)
  return main(modes)


if __name__ == "__main__":
  sys.exit(cli())
