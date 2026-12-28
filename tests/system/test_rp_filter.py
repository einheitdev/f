#!/usr/bin/env python3
"""Strict reverse-path filtering and the tunnel's way back, as root.

docs/kubernetes.md, "Reverse-path filtering". Two network namespaces
stand in for two nodes, A and B, joined by one veth (the underlay,
192.168.50.0/24 and fd50::/64), and a third for a pod on B
(10.244.2.2, fd44:2::2). Each node has a VXLAN device, `vx`, with no
address, as `f_vxlan` has none, and A routes B's pod range into it from
its own address, as the agent does with `routing: tunnel`. B routes
A's address natively, by the underlay, so what A sends into the tunnel
is answered by the underlay, and what B's pod sends to A's address
arrives at A by the underlay too, where A routes the pod into the
tunnel. B stands in for f's datapath, which delivers what the tunnel
carries to the pod past the stack (`redirect to pods`): its filtering
is off.

  1. A strict (all 1, the underlay 1): A's connection to B's pod over
     IPv4 times out, and so does the pod's connection to A's address,
     A's reverse-path filter counting the drops;
  2. the agent's code (node.loosen_rp_filter on node.ipv4_links_of(A's
     address) and `vx`, through node.Sysctl, in A's namespace): the
     underlay and `vx` loose, `all` still 1; both connections are
     answered;
  3. the agent's record put back (node.restore_rp_filter): strict again,
     and both time out again;
  4. IPv6, the same shape, A strict for IPv4: both connections are
     answered (the kernel has no reverse-path filter for IPv6);
  5. the kernel on a device with no address: B's `vx` at 2 (loose, `all`
     0) drops what A sends through the tunnel from its own address,
     which B routes by the underlay, as strict would. Loose filtering
     does not help on such a device, which is why f's datapath must
     deliver what the tunnel carries past the stack, as it does.

Needs root, and runs only in a network namespace with nothing but `lo`
(and the tunnel modules' fallback devices) in it, in a mount namespace
of its own (`unshare -n -m -p --fork --kill-child --mount-proc`, then
`mount --make-rprivate /`): it mounts a tmpfs of its own on
/run/netns. Touches nothing outside the namespaces it makes.
"""

import argparse
import os
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
AGENT = REPO / "agent"
A, B, POD = "rpa", "rpb", "rpp"
A_IP, B_IP = "192.168.50.1", "192.168.50.2"
A_IP6, B_IP6 = "fd50::1", "fd50::2"
POD_IP, POD_GW, POD_NET = "10.244.2.2", "10.244.2.1", "10.244.2.0/24"
POD_IP6, POD_GW6, POD_NET6 = "fd44:2::2", "fd44:2::1", "fd44:2::/64"
PORT = 8080
# The tunnel devices' MACs, A's then B's: A's neighbours behind its
# device are B's, written down (f_vxlan's receiver reads no inner MAC;
# a plain VXLAN device drops a frame not to its own).
VX_MAC = {"rpa": "02:00:00:00:50:01", "rpb": "02:00:00:00:50:02"}

SERVER = r"""
import socket, sys
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", int(sys.argv[1])))
s.listen(16)
print("ready", flush=True)
while True:
  c, _ = s.accept()
  c.sendall(b"hi")
  c.close()
"""

CLIENT = r"""
import socket, sys
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(fam)
s.settimeout(float(sys.argv[3]))
try:
  s.connect((sys.argv[1], int(sys.argv[2])))
  print("OK" if s.recv(2) == b"hi" else "EOF")
except socket.timeout:
  print("TIMEOUT")
except OSError as exc:
  print(type(exc).__name__)
"""

LOOSEN = r"""
import json, sys
from f_agent import node
s = node.Sysctl()
got = node.loosen_rp_filter(node.ipv4_links_of([sys.argv[1]]) + ["vx"], s)
node.remember_rp_filter(sys.argv[2], got["changed"])
print(json.dumps(got))
"""

RESTORE = r"""
import json, sys
from f_agent import node
print(json.dumps(node.restore_rp_filter(sys.argv[1], node.Sysctl())))
"""

def sh(*argv, check=True):
  """Run a command; its stdout."""
  p = subprocess.run([str(a) for a in argv], capture_output=True,
                     text=True, check=False)
  if check and p.returncode:
    raise RuntimeError(f"{' '.join(map(str, argv))}: {p.stderr.strip()}")
  return p.stdout

def ns(name, *argv, check=True):
  """Run a command in namespace `name`."""
  return sh("ip", "netns", "exec", name, *argv, check=check)

def sysctl(name, key, value):
  """Set sysctl `key` in namespace `name` (its own, not the box's)."""
  ns(name, "sysctl", "-qw", f"{key}={value}")

def rp(name, dev):
  """`dev`'s rp_filter in namespace `name`."""
  return int(ns(name, "sysctl", "-n", f"net.ipv4.conf.{dev}.rp_filter"))

# The devices the kernel puts in every new network namespace while their
# tunnel modules are loaded.
FALLBACK = {"lo", "sit0", "tunl0", "ip6tnl0", "gre0", "gretap0", "erspan0",
            "ip6gre0", "ip_vti0", "ip6_vti0"}

def only_lo():
  """Whether this network namespace has nothing but `lo` (and the
  tunnel modules' fallback devices of every new namespace): a fresh
  one, not the box's."""
  # By netlink: /sys/class/net is the namespace's that mounted /sys.
  names = {line.split(":")[1].strip().split("@")[0]
           for line in sh("ip", "-o", "link", "show").splitlines()}
  return names <= FALLBACK

def build():
  """The two nodes, the pod, the underlay and the tunnel."""
  sh("mount", "-t", "tmpfs", "netns", "/run/netns")
  for n in (A, B, POD):
    sh("ip", "netns", "add", n)
    ns(n, "ip", "link", "set", "lo", "up")
  sh("ip", "link", "add", "uA", "netns", A, "type", "veth", "peer", "uB",
     "netns", B)
  sh("ip", "link", "add", "pB", "netns", B, "type", "veth", "peer",
     "eth0", "netns", POD)
  for n, dev, ip4, ip6 in ((A, "uA", A_IP, A_IP6), (B, "uB", B_IP, B_IP6)):
    ns(n, "ip", "addr", "add", f"{ip4}/24", "dev", dev)
    ns(n, "ip", "addr", "add", f"{ip6}/64", "dev", dev, "nodad")
    ns(n, "ip", "link", "set", dev, "up")
  ns(B, "ip", "addr", "add", f"{POD_GW}/24", "dev", "pB")
  ns(B, "ip", "addr", "add", f"{POD_GW6}/64", "dev", "pB", "nodad")
  ns(B, "ip", "link", "set", "pB", "up")
  ns(POD, "ip", "addr", "add", f"{POD_IP}/24", "dev", "eth0")
  ns(POD, "ip", "addr", "add", f"{POD_IP6}/64", "dev", "eth0", "nodad")
  ns(POD, "ip", "link", "set", "eth0", "up")
  ns(POD, "ip", "route", "add", "default", "via", POD_GW)
  ns(POD, "ip", "-6", "route", "add", "default", "via", POD_GW6)
  for n, local, remote in ((A, A_IP, B_IP), (B, B_IP, A_IP)):
    ns(n, "ip", "link", "add", "vx", "type", "vxlan", "id", "1", "local",
       local, "remote", remote, "dstport", "8472", "nolearning")
    ns(n, "ip", "link", "set", "vx", "address", VX_MAC[n], "mtu", "1450",
       "up")
  # A: B's pod range into the tunnel from A's own address, as the agent
  # routes it.
  ns(A, "ip", "route", "add", POD_NET, "dev", "vx", "src", A_IP)
  ns(A, "ip", "-6", "route", "add", POD_NET6, "dev", "vx", "src", A_IP6)
  for addr in (POD_IP, POD_IP6):
    ns(A, "ip", "neigh", "replace", addr, "lladdr", VX_MAC[B], "dev", "vx",
       "nud", "permanent")
  # B forwards; it reaches A's address by the underlay (connected).
  sysctl(B, "net.ipv4.ip_forward", 1)
  sysctl(B, "net.ipv6.conf.all.forwarding", 1)
  for key in ("all", "default", "uB", "pB", "vx"):
    sysctl(B, f"net.ipv4.conf.{key}.rp_filter", 0)

def strict_a():
  """A filters strictly, as a node with all=1 and its uplink at 1."""
  for key in ("all", "default", "uA", "vx"):
    sysctl(A, f"net.ipv4.conf.{key}.rp_filter", 1)

def connect(src_ns, addr, timeout=2.0):
  """A connection from `src_ns` to `addr`:PORT: OK, TIMEOUT or why."""
  return ns(src_ns, sys.executable, "-c", CLIENT, addr, PORT,
            timeout).strip()

def serve(name):
  """A server in namespace `name`, listening on PORT, both families."""
  p = subprocess.Popen(["ip", "netns", "exec", name, sys.executable, "-c",
                        SERVER, str(PORT)], stdout=subprocess.PIPE,
                       text=True)
  if p.stdout.readline().strip() != "ready":
    raise RuntimeError(f"no server in {name}")
  return p

def agent_py(code, *argv):
  """Run the agent's own code in A's namespace."""
  env = dict(os.environ, PYTHONPATH=str(AGENT), PYTHONDONTWRITEBYTECODE="1")
  p = subprocess.run(["ip", "netns", "exec", A, sys.executable, "-c", code]
                     + [str(a) for a in argv], capture_output=True,
                     text=True, env=env, check=False)
  if p.returncode:
    raise RuntimeError(p.stderr.strip())
  return p.stdout.strip()

def rp_drops(name):
  """The reverse-path filter's drops in namespace `name` so far."""
  out = ns(name, "nstat", "-az", "TcpExtIPReversePathFilter")
  for line in out.splitlines():
    if line.startswith("TcpExtIPReversePathFilter"):
      return int(line.split()[1])
  return 0

def both(want):
  """A to B's pod and B's pod to A, IPv4; whether both are `want`."""
  got = {"A -> pod": connect(A, POD_IP), "pod -> A": connect(POD, A_IP)}
  return all(v == want for v in got.values()), got

def run(record_dir):
  """Every check; {name: (passed, detail)}."""
  results = {}
  build()
  servers = [serve(POD), serve(A)]
  try:
    strict_a()
    before = rp_drops(A)
    ok, got = both("TIMEOUT")
    drops = rp_drops(A) - before
    results["1. strict: the tunnel's answers dropped"] = (
      ok and drops > 0,
      f"{got}; uA {rp(A, 'uA')}, all {rp(A, 'all')}; A's reverse-path "
      f"drops {drops}")

    fact = agent_py(LOOSEN, A_IP, record_dir)
    vals = {k: rp(A, k) for k in ("all", "uA", "vx")}
    ok, got = both("OK")
    results["2. the agent's loosening: answered"] = (
      ok and vals == {"all": 1, "uA": 2, "vx": 2},
      f"{got}; now {vals}; agent said {fact}")

    back = agent_py(RESTORE, record_dir)
    vals = {k: rp(A, k) for k in ("all", "uA", "vx")}
    ok, got = both("TIMEOUT")
    results["3. put back: strict, dropped again"] = (
      ok and vals == {"all": 1, "uA": 1, "vx": 1},
      f"{got}; now {vals}; restored {back}")

    got = {"A -> pod": connect(A, POD_IP6), "pod -> A": connect(POD, A_IP6)}
    results["4. IPv6, same shape, A strict for IPv4: answered"] = (
      all(v == "OK" for v in got.values()), str(got))

    # Loose on B's addressless device, `all` 0: what A sends into the
    # tunnel from its own address, which B routes by the underlay, is
    # dropped all the same. A loose so its side is not in the way.
    for key in ("all", "uA", "vx"):
      sysctl(A, f"net.ipv4.conf.{key}.rp_filter", 2)
    sysctl(B, "net.ipv4.conf.vx.rp_filter", 2)
    loose = connect(A, POD_IP)
    sysctl(B, "net.ipv4.conf.vx.rp_filter", 0)
    off = connect(A, POD_IP)
    results["5. loose on a device with no address acts strict"] = (
      loose == "TIMEOUT" and off == "OK",
      f"B's vx at 2: {loose}; at 0: {off}")
  finally:
    for p in servers:
      p.kill()
      p.wait()
  return results

def main():
  """Parse arguments, check where it runs, run, print a verdict."""
  ap = argparse.ArgumentParser(description=__doc__,
                               formatter_class=argparse.RawTextHelpFormatter)
  ap.add_argument("--record-dir", default="/tmp/f-rp-filter-test",
                  help="where the agent's record is written (inside the "
                  "sandbox's mount namespace)")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("needs root", file=sys.stderr)
    return 2
  if not only_lo():
    print("refusing: this network namespace has more than lo; run it "
          "under unshare -n -m -p --fork --kill-child --mount-proc",
          file=sys.stderr)
    return 2
  results = run(args.record_dir)
  ok = len(results) == 5
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  print(f"{sum(p for p, _ in results.values())}/5")
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
