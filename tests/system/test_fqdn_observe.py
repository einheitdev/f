#!/usr/bin/env python3
"""DNS-observed egress, on real veths, with a real DNS server.

docs/FWL_V04_SPEC.md § DNS-observed tables; docs/kubernetes.md, "Egress
to DNS names". The real fd, in a network namespace standing in for a
Kubernetes node, with two "pods" on veths and, beyond the node's
uplink, an "internet": a DNS server (a small responder in Python that
answers from a fixed zone) and three web servers. The policy is the
shape f-agent writes for an FQDNPolicy:

  @tc_egress(pods)     # what is delivered to a pod
  observe dns_responses into resolved
      if conntrack(pkt).state == established and pkt.src_ip in dns_servers
  allow

  @tc_ingress(pods)    # what a pod sends
  allow if conntrack(pkt).state in [established, related]
  allow if pkt.proto == udp and pkt.dst_port == 53 and pkt.dst_ip in dns_servers
  allow if ident(pkt.dst_ip, resolved) == 7 and pkt.proto == tcp
  drop

with www.allowed.test and long.allowed.test of class 7 and
www.denied.test of class 9. Then:

  0. before any answer, the client cannot reach www.allowed.test's
     address;
  1. the client asks the DNS server; the answer is learned and the
     connection is admitted -- nothing in userspace saw the answer;
  2. an address the client was not told is refused;
  3. a name of another class teaches an address that stays refused;
  4. the other pod, which asked nothing, is refused the address the
     client was told: what is learned is per endpoint;
  5. a forged answer -- from an address that is not a trusted server,
     and from the trusted server to a port the pod never asked from --
     teaches nothing;
  6. past the answer's TTL (3 s) a new connection is refused, and asking
     again admits it;
  7. fd SIGKILLed and restarted: an answer learned before (TTL 30 s)
     still admits, without asking again -- the learned map is pinned
     and adopted, and the restart loses nothing;
  8. `table list` shows the learned table, learned, with what it holds.

Every connection is a real TCP connect from inside the pod's namespace.
Needs root; makes its own namespaces, a private bpffs and a tmpfs over
/run/f, and touches nothing outside them.

    sudo python3 tests/system/test_fqdn_observe.py --fd build/fwd \\
        --fwl "python3 -m fwl.cli"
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
NODE = "ffqn"
NET = "ffqnet"
PODS = {
  # pod -> (namespace, host-side veth, address, identity)
  "client": ("ffqcli", "vfqc", "10.244.0.10", 300),
  "other": ("ffqoth", "vfqo", "10.244.0.11", 301),
}
GATEWAY = "10.244.0.1"
DNS = "198.51.100.53"
FORGER = "198.51.100.66"
WEB = {"allowed": "198.51.100.10", "denied": "198.51.100.11",
       "forged": "198.51.100.12", "long": "198.51.100.13"}
OPS = {"tables": 22, "batch": 24, "attach": 25, "list": 27}

POLICY = """table names {{
  kind = fqdn
  max = 64
  source = "{work}/names.txt"
  writable = true
}}

table resolved {{
  kind = dns
  names = names
  max = 1024
  ttl = 60
  ttl_min = 1
}}

table dns_servers {{
  kind = cidr4
  max = 16
  source = "{work}/dns_servers.txt"
  writable = true
}}

zone up = [up0]
endpoints pods

@xdp(up)
allow

@tc_egress(pods)
observe dns_responses into resolved
  if conntrack(pkt).state == established and pkt.src_ip in dns_servers
allow

@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == udp and pkt.dst_port == 53 and pkt.dst_ip in dns_servers
allow if ident(pkt.dst_ip, resolved) == 7 and pkt.proto == tcp
drop
"""

# The DNS server: answers A queries from a fixed zone, each answer's
# owner a compression pointer to the question, as servers write them.
DNS_SERVER = r"""
import socket, struct, sys
ZONE = {
  b"www.allowed.test": ("198.51.100.10", 3),
  b"long.allowed.test": ("198.51.100.13", 30),
  b"www.denied.test": ("198.51.100.11", 30),
}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 53))
while True:
  q, peer = s.recvfrom(512)
  i, labels = 12, []
  while q[i]:
    labels.append(q[i + 1:i + 1 + q[i]])
    i += 1 + q[i]
  question = q[12:i + 5]
  name = b".".join(labels).lower()
  hit = ZONE.get(name)
  flags = 0x8180 if hit else 0x8183
  out = q[:2] + struct.pack(">HHHHH", flags, 1, 1 if hit else 0, 0, 0)
  out += question
  if hit:
    out += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, hit[1], 4)
    out += socket.inet_aton(hit[0])
  s.sendto(out, peer)
"""

# Ask the DNS server for a name, from a pod; exit 0 with an answer.
RESOLVE = r"""
import random, socket, struct, sys
name = sys.argv[2]
q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
for label in name.split("."):
  q += bytes([len(label)]) + label.encode()
q += b"\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(q, (sys.argv[1], 53))
try:
  r, _ = s.recvfrom(512)
except OSError:
  sys.exit(2)
sys.exit(0 if struct.unpack(">H", r[6:8])[0] else 1)
"""

# A forged answer for www.allowed.test naming `forged`, sent from
# `src`:53 to a pod port nobody asked from.
FORGE = r"""
import socket, struct, sys
src, dst, addr = sys.argv[1], sys.argv[2], sys.argv[3]
q = b"\x03www\x07allowed\x04test\x00" + struct.pack(">HH", 1, 1)
m = struct.pack(">HHHHHH", 0x4242, 0x8180, 1, 1, 0, 0) + q
m += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(addr)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((src, 53))
for _ in range(3):
  s.sendto(m, (dst, 40999))
"""

WEB_SERVER = r"""
import socket, sys, threading
def serve(addr):
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((addr, 80))
  s.listen(64)
  while True:
    c, _ = s.accept()
    c.close()
for a in sys.argv[1:]:
  threading.Thread(target=serve, args=(a,), daemon=True).start()
threading.Event().wait()
"""


def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def in_ns(ns, code, *args):
  """Run Python `code` in namespace `ns`; its exit code."""
  return sh("ip", "netns", "exec", ns, sys.executable, "-c", code, *args,
            check=False, quiet=True).returncode


def connects(pod, addr):
  """True when a TCP connection from `pod` to `addr`:80 completes."""
  probe = ("import socket,sys\n"
           "try:\n"
           f"  socket.create_connection(('{addr}', 80), timeout=1).close()\n"
           "except OSError:\n"
           "  sys.exit(1)\n")
  return in_ns(PODS[pod][0], probe) == 0


def resolves(pod, name):
  """True when `pod` asked the DNS server for `name` and was answered."""
  return in_ns(PODS[pod][0], RESOLVE, DNS, name) == 0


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
    self.log = None

  def start(self, seconds=30):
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
    """Send one request; the reply."""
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
    """`attach endpoint`, with the pod's address and MAC as f-cni gives
    them (the zone's source check reads them)."""
    ns, dev, addr, ident = PODS[pod]
    return self.ask("attach", {"ifname": dev, "ident": ident,
                               "addrs": [addr], "mac": mac(ns, "eth0")})


def build_network():
  """The node, its uplink to the internet, two pods; the servers."""
  procs = []
  for ns in [NODE, NET] + [p[0] for p in PODS.values()]:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  sh("ip", "link", "add", "up0", "netns", NODE, "type", "veth", "peer",
     "name", "up1", "netns", NET)
  sh("ip", "-n", NODE, "addr", "add", "192.0.2.1/24", "dev", "up0")
  sh("ip", "-n", NET, "addr", "add", "192.0.2.2/24", "dev", "up1")
  for a in [DNS, FORGER] + list(WEB.values()):
    sh("ip", "-n", NET, "addr", "add", f"{a}/32", "dev", "lo")
  sh("ip", "-n", NODE, "link", "set", "up0", "up")
  sh("ip", "-n", NET, "link", "set", "up1", "up")
  sh("ip", "-n", NET, "route", "add", "10.244.0.0/24", "via", "192.0.2.1")
  sh("ip", "-n", NODE, "route", "add", "198.51.100.0/24", "via",
     "192.0.2.2")
  sh("ip", "-n", NODE, "neigh", "replace", "192.0.2.2", "lladdr",
     mac(NET, "up1"), "dev", "up0", "nud", "permanent")
  sh("ip", "-n", NET, "neigh", "replace", "192.0.2.1", "lladdr",
     mac(NODE, "up0"), "dev", "up1", "nud", "permanent")
  for key in ("all", "default"):
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
       f"net.ipv4.conf.{key}.rp_filter=0")
  for ns, dev, addr, _ident in PODS.values():
    sh("ip", "link", "add", dev, "netns", NODE, "type", "veth", "peer",
       "name", "eth0", "netns", ns)
    sh("ip", "-n", NODE, "addr", "add", f"{GATEWAY}/32", "dev", dev)
    sh("ip", "-n", NODE, "link", "set", dev, "up")
    sh("ip", "-n", NODE, "route", "add", f"{addr}/32", "dev", dev)
    sh("ip", "-n", ns, "addr", "add", f"{addr}/32", "dev", "eth0")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", GATEWAY, "dev", "eth0")
    sh("ip", "-n", ns, "route", "add", "default", "via", GATEWAY, "dev",
       "eth0")
  for ns, dev, addr, _ident in PODS.values():
    sh("ip", "-n", NODE, "neigh", "replace", addr, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr",
       mac(NODE, dev), "dev", "eth0", "nud", "permanent")
  procs.append(subprocess.Popen(
    ["ip", "netns", "exec", NET, sys.executable, "-c", DNS_SERVER, DNS],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  procs.append(subprocess.Popen(
    ["ip", "netns", "exec", NET, sys.executable, "-c", WEB_SERVER,
     *WEB.values()],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  return procs


def learned(fd):
  """`table list resolved`: (kind, lifetime, count)."""
  r = fd.ask("tables", {"table": "resolved"})
  return r.get("kind"), r.get("lifetime"), r.get("count")


def run():
  """Every check. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix="ffq-"))
  fd = Fd(work)
  procs = []
  try:
    procs = build_network()
    (work / "bpffs").mkdir()
    sh("mount", "-t", "bpf", "bpf", work / "bpffs")
    (work / "bundles").mkdir()
    (work / "names.txt").write_text(
      "www.allowed.test 7\nlong.allowed.test 7\nwww.denied.test 9\n")
    (work / "dns_servers.txt").write_text(f"{DNS}/32\n")
    (work / "fd.yaml").write_text(
      "watch:\n  enabled: false\n"
      f"  source: {work}/rules.fw\n"
      f"  compiled_dir: {work}/bundles\n"
      "endpoints:\n  tc: tcx\n")
    (work / "rules.fw").write_text(POLICY.format(work=work))
    sh(*FWL, "compile", work / "rules.fw", "--bundle",
       work / "bundles" / "v1")
    os.symlink("v1", work / "bundles" / "current")
    started = fd.start()
    for pod in PODS:
      fd.attach(pod)
    time.sleep(0.5)

    # 0. Nothing learned.
    before = connects("client", WEB["allowed"])
    results["0. before any answer, the address is refused"] = (
      started and not before, f"started={started} connects={before}")

    # 1. Asked, answered, admitted.
    asked = resolves("client", "www.allowed.test")
    after = connects("client", WEB["allowed"])
    results["1. the answer is learned and the connection admitted"] = (
      asked and after, f"resolved={asked} connects={after}")

    # 2. Not told.
    told_not = connects("client", WEB["long"])
    results["2. an address the client was not told is refused"] = (
      not told_not, f"connects={told_not}")

    # 3. Another class.
    asked_d = resolves("client", "www.denied.test")
    denied = connects("client", WEB["denied"])
    results["3. a name of another class teaches nothing admitted"] = (
      asked_d and not denied, f"resolved={asked_d} connects={denied}")

    # 4. Per endpoint.
    other = connects("other", WEB["allowed"])
    results["4. the other pod, which asked nothing, is refused"] = (
      not other, f"connects={other}")

    # 5. Forged answers.
    in_ns(NET, FORGE, FORGER, PODS["client"][2], WEB["forged"])
    in_ns(NET, FORGE, DNS, PODS["client"][2], WEB["forged"])
    time.sleep(0.2)
    forged = connects("client", WEB["forged"])
    results["5. forged answers (untrusted source, unasked port) teach "
            "nothing"] = (not forged, f"connects={forged}")

    # 6. Expiry, and asking again.
    long_asked = resolves("client", "long.allowed.test")
    time.sleep(4)
    expired = connects("client", WEB["allowed"])
    again = resolves("client", "www.allowed.test")
    renewed = connects("client", WEB["allowed"])
    results["6. past the TTL refused; asking again admits"] = (
      long_asked and not expired and again and renewed,
      f"connects after 4 s={expired} resolved again={again} "
      f"connects={renewed}")

    # 7. fd restarted: learned entries survive.
    fd.stop(signal.SIGKILL)
    restarted = fd.start()
    time.sleep(0.5)
    kept = connects("client", WEB["long"])
    results["7. SIGKILL and restart: an answer learned before still "
            "admits"] = (restarted and kept,
                         f"restarted={restarted} connects={kept}")

    # 8. Visible.
    kind, lifetime, count = learned(fd)
    results["8. `table list` shows the learned table"] = (
      kind == "dns" and lifetime == "learned" and (count or 0) >= 1,
      f"kind={kind} lifetime={lifetime} count={count}")
  finally:
    fd.stop()
    for p in procs:
      p.kill()
    for ns in [NODE, NET] + [p[0] for p in PODS.values()]:
      sh("ip", "netns", "del", ns, check=False, quiet=True)
    sh("umount", work / "bpffs", check=False, quiet=True)
    if fd.log is not None:
      print(f"fd's log: {fd.log}")
  return results


def main():
  """Parse arguments, isolate /run/f, run, and print a verdict per check."""
  global FD, FWL
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd", help="path to the fwd binary")
  ap.add_argument(
    "--fwl", default=shutil.which("fwl") or "fwl",
    help="the compiler, as a command; split like a shell word list")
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
  if os.environ.get("FFQ_ISOLATED") != "1":
    # fd records endpoints and table pins under /run/f: a private mount
    # namespace with its own /run/f and /run/netns keeps them, and the
    # namespaces' names, off the host's.
    env = dict(os.environ, FFQ_ISOLATED="1")
    inner = ("mount --make-rprivate / && mkdir -p /run/f /run/netns && "
             "mount -t tmpfs none /run/f && "
             "mount -t tmpfs none /run/netns && exec \"$0\" \"$@\"")
    return subprocess.call(
      ["unshare", "-m", "sh", "-c", inner, sys.executable,
       os.path.abspath(__file__), "--fd", str(FD), "--fwl", args.fwl],
      env=env)
  results = run()
  ok = True
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  # Nine checks, 0 to 8. Fewer means one never ran.
  ok &= len(results) == 9
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
