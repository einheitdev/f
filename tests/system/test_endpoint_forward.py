#!/usr/bin/env python3
"""Pod -> pod delivery by the datapath, with the kernel's routes gone.

RELEASE_GAP_MAP.md IV-A3. The real fd, in a network namespace standing
in for a Kubernetes node, with three "pods" -- each its own namespace on
a veth -- and a policy compiled ONCE:

  endpoints pods

  @tc_ingress(pods)       # what a pod sends
  redirect to pods        # delivered to the local pod that owns dst,
                          # or the stack's when no pod does

  @tc_egress(pods)        # what is delivered to a pod
  allow if pkt.endpoint in sel_api
       and ident(pkt.src_ip, ipcache) in sel_frontend
       and pkt.proto == tcp and pkt.dst_port in [80, 5201, 7]
  allow if conntrack(pkt).state == established
  default drop

The node starts in the CNI shape -- the gateway address on every pod
veth and a /32 route per pod -- and then the /32 routes are DELETED, so
anything that still crosses from one pod to another was forwarded by the
datapath and not by the kernel:

  0. fd up, frontend and api attached WITHOUT addresses: with no routes
     the kernel cannot reach api, and nothing else does;
  1. api re-attached with its address and MAC (a map write, no
     recompile): frontend -> api tcp/80 now connects, `fwl_ep_stats`
     counts the deliveries, and `ip route get` on the node still finds
     no route to api;
  2. the destination's policy still decides: tcp/22, api -> frontend,
     and a non-frontend sender are all denied, though each is delivered
     to the veth -- the @tc_egress program on it drops them;
  3. a third pod attached with an api identity and its address is
     reachable at once, with the bundle, the XDP program and the tc
     programs unchanged; detached, it is unreachable again;
  4. the uplink -> pod path is the stack's in this version: from outside
     the cluster api is unreachable with its /32 route gone, and
     reachable with it back;
  5. a policy reload, and an fd SIGKILL and restart, keep delivering:
     the addresses are rewritten into the new bundle's maps from fd's
     record;
  6. throughput and latency, frontend -> api, delivered by the datapath
     (no routes) against routed by the kernel (the same policy with
     `allow` for `redirect to pods`, routes back), same hooks, same fd.

Run once per attach mode (`--mode tcx`, `--mode clsact`, or both).
Needs root, iperf3 for the throughput figure. Attaches to nothing
outside the namespaces it creates.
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
NODE = "ffwn"
UPLINK = "ffwup"
PODS = {
    # pod name -> (namespace, host-side veth, address, identity)
    "frontend": ("ffwfe", "wfe", "10.244.0.10", 1234),
    "api": ("ffwapi", "wapi", "10.244.0.20", 2000),
    "third": ("ffw3", "wthird", "10.244.0.30", 3000),
}
GATEWAY = "10.244.0.1"
UPLINK_CLIENT = "192.0.2.2"
OPS = {"reload": 4, "batch": 24, "attach": 25, "detach": 26, "list": 27}
RECORD = pathlib.Path("/run/f/endpoints.json")
PINS = pathlib.Path("/run/f/table-pins.json")

TABLES = """table ipcache {{
  kind = cidr4
  value = ident
  max = 1024
  source = "{work}/ipcache.txt"
  writable = true
}}

table sel_frontend {{
  kind = ident
  max = 64
  source = "{work}/sel_frontend.txt"
  writable = true
}}

table sel_api {{
  kind = ident
  max = 64
  source = "{work}/sel_api.txt"
  writable = true
}}

zone up = [up0]
endpoints pods

@xdp(up)
allow

@tc_ingress(pods)
{ingress}

@tc_egress(pods)
""" + (
    "allow if pkt.endpoint in sel_api"
    " and ident(pkt.src_ip, ipcache) in sel_frontend"
    " and pkt.proto == tcp and pkt.dst_port in [80, 5201, 7]\n"
    "allow if conntrack(pkt).state == established\n"
    "default drop\n")
# The same policy, forwarding by the datapath or by the kernel.
DELIVER = "redirect to pods"
ROUTE = "allow"

# tcp/80 and tcp/22 accept and close; tcp/7 echoes, for the latency
# figure.
SERVER = r"""
import socket, sys, threading
def serve(port, echo):
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((sys.argv[1], port))
  s.listen(64)
  while True:
    c, _ = s.accept()
    if not echo:
      c.close()
      continue
    def loop(c=c):
      c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      while True:
        b = c.recv(64)
        if not b:
          break
        c.sendall(b)
      c.close()
    threading.Thread(target=loop, daemon=True).start()
for port, echo in ((80, False), (22, False), (7, True)):
  threading.Thread(target=serve, args=(port, echo), daemon=True).start()
threading.Event().wait()
"""

# Request/response round trips over one connection: p50 and p99 in us.
LATENCY = r"""
import socket, sys, time, json
s = socket.create_connection((sys.argv[1], 7), timeout=2)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
n = int(sys.argv[2])
samples = []
for _ in range(n):
  t0 = time.perf_counter_ns()
  s.sendall(b"x" * 32)
  got = 0
  while got < 32:
    got += len(s.recv(64))
  samples.append((time.perf_counter_ns() - t0) / 1000)
samples.sort()
print(json.dumps({"p50": samples[n // 2], "p99": samples[n * 99 // 100]}))
"""

# Run inside the node namespace: the per-CPU totals of a pinned
# `fwl_ep_stats`, by slot.
EP_STATS = r"""
import ctypes, json, os, struct, sys
lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
fd = lib.bpf_obj_get(sys.argv[1].encode())
if fd < 0:
  print("{}")
  sys.exit(0)
ncpu = os.sysconf("SC_NPROCESSORS_CONF")
out = {}
for slot, name in enumerate(("delivered", "miss", "ttl", "not_ip")):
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

def connects(src, dst, port):
  """True when a TCP connection from `src` to pod `dst` completes.

  `src` is a pod, or "outside": the uplink's far end.
  """
  ns = UPLINK if src == "outside" else PODS[src][0]
  addr = PODS[dst][2]
  probe = ("import socket,sys\n"
           "try:\n"
           f"  socket.create_connection(('{addr}', {port}), timeout=1)"
           ".close()\n"
           "except OSError:\n"
           "  sys.exit(1)\n")
  r = sh("ip", "netns", "exec", ns, sys.executable, "-c", probe,
         check=False, quiet=True)
  return r.returncode == 0

def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]

def route_to(addr):
  """What the node's kernel would do with a packet for `addr`."""
  r = sh("ip", "-n", NODE, "route", "get", addr, check=False, quiet=True)
  return (r.stdout or r.stderr).strip().splitlines()[0]

def set_pod_routes(present):
  """Add or delete the node's /32 route to every pod."""
  for _name, (_ns, dev, addr, _ident) in PODS.items():
    sh("ip", "-n", NODE, "route", "replace" if present else "del",
       f"{addr}/32", "dev", dev, check=False, quiet=True)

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
    """Send one request; return (reply dict, round trip in us)."""
    s = self.ctx.socket(zmq.REQ)
    s.setsockopt(zmq.LINGER, 0)
    s.setsockopt(zmq.RCVTIMEO, timeout_ms)
    s.connect(self.sock)
    if isinstance(payload, (dict, list)):
      payload = json.dumps(payload).encode()
    t0 = time.perf_counter_ns()
    s.send(bytes([OPS[op]]) + payload)
    reply = s.recv()
    us = (time.perf_counter_ns() - t0) / 1000
    s.close()
    return json.loads(reply), us

  def attach(self, pod, ident=None, addressed=True):
    """`attach endpoint`, with the pod's address and MAC or without."""
    ns, dev, addr, default_ident = PODS[pod]
    body = {"ifname": dev,
            "ident": ident if ident is not None else default_ident}
    if addressed:
      body["addrs"] = [addr]
      body["mac"] = mac(ns, "eth0")
    return self.ask("attach", body)

  def detach(self, pod):
    """`detach endpoint`."""
    return self.ask("detach", {"ifname": PODS[pod][1]})

  def listed(self):
    """`endpoint list`, by interface name."""
    r, _ = self.ask("list")
    return {row["endpoint"]: row for row in r.get("endpoints", [])}

  def stats(self):
    """`fwl_ep_stats` from its pin."""
    r = sh("ip", "netns", "exec", NODE, sys.executable, "-c", EP_STATS,
           self.work / "bpffs" / "f" / "fwl_ep_stats", quiet=True)
    return json.loads(r.stdout or "{}")

def build_network():
  """The node, its uplink, three pods and their servers."""
  servers = []
  for ns in [NODE, UPLINK] + [p[0] for p in PODS.values()]:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  sh("ip", "link", "add", "up0", "netns", NODE, "type", "veth", "peer",
     "name", "up1", "netns", UPLINK)
  sh("ip", "-n", NODE, "addr", "add", "192.0.2.1/24", "dev", "up0")
  sh("ip", "-n", UPLINK, "addr", "add", "192.0.2.2/24", "dev", "up1")
  sh("ip", "-n", NODE, "link", "set", "up0", "up")
  sh("ip", "-n", UPLINK, "link", "set", "up1", "up")
  sh("ip", "-n", UPLINK, "route", "add", "10.244.0.0/24", "via",
     "192.0.2.1")
  sh("ip", "-n", NODE, "neigh", "replace", "192.0.2.2", "lladdr",
     mac(UPLINK, "up1"), "dev", "up0", "nud", "permanent")
  sh("ip", "-n", UPLINK, "neigh", "replace", "192.0.2.1", "lladdr",
     mac(NODE, "up0"), "dev", "up1", "nud", "permanent")
  for key in ("all", "default"):
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
       f"net.ipv4.conf.{key}.rp_filter=0")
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
  set_pod_routes(True)
  for name, (ns, dev, addr, _ident) in PODS.items():
    sh("ip", "-n", NODE, "neigh", "replace", addr, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr",
       mac(NODE, dev), "dev", "eth0", "nud", "permanent")
    servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, addr],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  return servers

def bench(seconds):
  """frontend -> api: iperf3 throughput (Gbit/s) and TCP_RR latency."""
  out = {}
  srv = None
  if shutil.which("iperf3"):
    srv = subprocess.Popen(
        ["ip", "netns", "exec", PODS["api"][0], "iperf3", "-s", "-1",
         "-B", PODS["api"][2], "-p", "5201"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    r = sh("ip", "netns", "exec", PODS["frontend"][0], "iperf3", "-c",
           PODS["api"][2], "-p", "5201", "-t", str(seconds), "-J",
           check=False, quiet=True)
    try:
      end = json.loads(r.stdout)["end"]
      out["gbps"] = end["sum_received"]["bits_per_second"] / 1e9
    except (ValueError, KeyError):
      out["gbps"] = None
    try:
      srv.wait(timeout=10)
    except subprocess.TimeoutExpired:
      srv.kill()
      srv.wait()
  r = sh("ip", "netns", "exec", PODS["frontend"][0], sys.executable, "-c",
         LATENCY, PODS["api"][2], "5000", check=False, quiet=True)
  try:
    out.update(json.loads(r.stdout))
  except ValueError:
    out["p50"] = out["p99"] = None
  return out

def compile_policy(work, version, ingress):
  """Write and compile the policy into bundles/<version>."""
  (work / "rules.fw").write_text(TABLES.format(work=work, ingress=ingress))
  sh(*FWL, "compile", work / "rules.fw", "--bundle",
     work / "bundles" / version)

def run(bench_seconds, mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix=f"ffw-{mode}-"))
  fd = Fd(work)
  servers = []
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
    compile_policy(work, "v1", DELIVER)
    os.symlink("v1", work / "bundles" / "current")

    started = fd.start()
    time.sleep(0.5)
    batch, _ = fd.ask("batch", {"ops": [
        {"op": "add", "table": "sel_api", "entries": ["2000"]},
        {"op": "add", "table": "sel_frontend", "entries": ["1234"]},
        {"op": "add", "table": "ipcache",
         "entries": [f"{p[2]}={p[3]}" for p in PODS.values()]
         + [f"{UPLINK_CLIENT}=1234"]},
    ]})

    # 0. No routes and no addresses: nothing reaches api.
    set_pod_routes(False)
    a_fe, _ = fd.attach("frontend")
    a_api, _ = fd.attach("api", addressed=False)
    in_mode = a_fe.get("mode") == mode
    unaddressed = connects("frontend", "api", 80)
    no_route = route_to(PODS["api"][2])
    results["0. routes gone, api attached without an address: "
            "unreachable"] = (
        started and batch.get("ok") is True and a_fe.get("ok") is True
        and a_api.get("ok") is True and in_mode and not unaddressed
        and "wapi" not in no_route,
        f"started={started} mode={a_fe.get('mode')} "
        f"fe->api:80={unaddressed} "
        f"node route to api: {no_route!r}")

    # 1. The address is a map write; the datapath delivers.
    before = fd.stats()
    r_api, us_addr = fd.attach("api")
    delivered80 = connects("frontend", "api", 80)
    after = fd.stats()
    moved = after.get("delivered", 0) - before.get("delivered", 0)
    # fd reads the same tally for `show endpoints`.
    fd_says = fd.ask("list")[0].get("delivery", {}).get("delivered", -1)
    still_no_route = route_to(PODS["api"][2])
    results["1. api given its address: delivered with no route"] = (
        r_api.get("ok") is True and r_api.get("readdressed") is True
        and delivered80 and moved >= 2 and fd_says >= moved
        and "wapi" not in still_no_route,
        f"fe->api:80={delivered80} fwl_ep_stats.delivered +{moved} "
        f"(fd reads {fd_says}) "
        f"node route to api: {still_no_route!r} readdress_us={us_addr:.0f}")

    # 2. The destination's own policy still decides.
    deny22 = connects("frontend", "api", 22)
    a_third, _ = fd.attach("third")
    deny_rev = connects("api", "frontend", 80)
    deny_third = connects("third", "api", 80)
    s2 = fd.stats()
    results["2. delivered or not, the destination's policy denies"] = (
        a_third.get("ok") is True and not deny22 and not deny_rev
        and not deny_third,
        f"fe->api:22={deny22} api->fe:80={deny_rev} "
        f"third->api:80={deny_third} stats={s2}")

    # 3. A new pod, reachable at once, no recompile.
    current = os.readlink(work / "bundles" / "current")
    bundles = sorted(p.name for p in (work / "bundles").iterdir())
    fd.detach("third")
    gone_before = connects("frontend", "third", 80)
    r3, us3 = fd.attach("third", ident=2000)
    reach3 = connects("frontend", "third", 80)
    same = (os.readlink(work / "bundles" / "current") == current
            and sorted(p.name for p in (work / "bundles").iterdir())
            == bundles)
    d3, _ = fd.detach("third")
    after_detach = connects("frontend", "third", 80)
    results["3. a new pod is reachable at once; detached, it is not"] = (
        not gone_before and r3.get("attached") is True and reach3 and same
        and d3.get("detached") is True and not after_detach,
        f"before={gone_before} attached={reach3} same_bundle={same} "
        f"after_detach={after_detach} attach_us={us3:.0f}")

    # 4. Uplink -> pod is the stack's: it needs the route.
    out_noroute = connects("outside", "api", 80)
    set_pod_routes(True)
    out_route = connects("outside", "api", 80)
    set_pod_routes(False)
    results["4. uplink -> pod takes the stack: only with the /32 route"] = (
        not out_noroute and out_route,
        f"outside->api:80 without route={out_noroute} with={out_route}")

    # 5. Reload and SIGKILL: the addresses are rewritten from the record.
    rel, _ = fd.ask("reload")
    after_reload = connects("frontend", "api", 80)
    fd.stop(signal.SIGKILL)
    while_dead = connects("frontend", "api", 80)
    record = json.loads(RECORD.read_text()) if RECORD.exists() else {}
    recorded = {r["ifname"]: r.get("addrs") for r in
                record.get("endpoints", [])}
    up = fd.start()
    time.sleep(0.5)
    adopted = fd.listed()
    after_restart = connects("frontend", "api", 80)
    deny_after = connects("frontend", "api", 22)
    results["5. reload and SIGKILL+restart keep delivering"] = (
        rel.get("status") == "reloaded" and after_reload and while_dead
        and recorded.get("wapi") == [PODS["api"][2]] and up
        and adopted.get("wapi", {}).get("addrs") == [PODS["api"][2]]
        and after_restart and not deny_after,
        f"reload={rel.get('status') or rel.get('error')} "
        f"after_reload={after_reload} while_dead={while_dead} "
        f"record={recorded} restarted={up} after_restart={after_restart} "
        f"fe->api:22={deny_after}")

    # 6. Delivered by the datapath against routed by the kernel,
    # alternated -- delivered, routed, delivered, routed -- so neither
    # is always the first measurement on a cold machine.
    # A reload compiles the source again, so each switch writes it.
    def switch(n, ingress, routes):
      version = f"b{n}"
      compile_policy(work, version, ingress)
      os.remove(work / "bundles" / "current")
      os.symlink(version, work / "bundles" / "current")
      set_pod_routes(routes)
      return fd.ask("reload")[0].get("status") == "reloaded"

    runs = {"delivered": [], "routed": []}
    switched = True
    for n in range(2):
      switched &= switch(2 * n, DELIVER, False)
      runs["delivered"].append(bench(bench_seconds))
      switched &= switch(2 * n + 1, ROUTE, True)
      runs["routed"].append(bench(bench_seconds))
    results["6. throughput and latency, datapath against kernel"] = (
        switched and all(r.get("p50") is not None
                         for rs in runs.values() for r in rs),
        " ".join(
            f"{k}=[" + ", ".join(
                f"{r.get('gbps') or 0:.1f}Gb/s p50={r.get('p50')}"
                f" p99={r.get('p99')}" for r in rs) + "]"
            for k, rs in runs.items()))
  finally:
    fd.stop()
    for s in servers:
      s.terminate()
      s.wait()
    for ns in [NODE, UPLINK] + [p[0] for p in PODS.values()]:
      sh("ip", "netns", "del", ns, check=False, quiet=True)
    sh("umount", work / "bpffs", check=False, quiet=True)
    print("logs in", work)
  return results

def main(bench_seconds, modes):
  """Run every mode and print a verdict per check."""
  pins_existed = PINS.exists()
  if RECORD.exists():
    print(f"{RECORD} exists: another fd's endpoints; refusing to run",
          file=sys.stderr)
    return 2
  ok = True
  try:
    for mode in modes:
      results = run(bench_seconds, mode)
      print(f"\n== {mode} ==")
      for name, (passed, detail) in results.items():
        print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
        ok &= passed
      # Seven checks, 0 to 6. Fewer means one never ran.
      ok &= len(results) == 7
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
  ap.add_argument("--bench-seconds", type=int, default=3,
                  help="iperf3 duration per run")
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
  return main(args.bench_seconds,
              ["tcx", "clsact"] if args.mode == "both" else [args.mode])

if __name__ == "__main__":
  sys.exit(cli())
