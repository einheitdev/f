#!/usr/bin/env python3
"""fd as a CNI's datapath, made robust: five checks against a real fd.

The real fd, in a network namespace standing in for a Kubernetes node,
with three "pods" -- each its own namespace on a veth, routed through
the node by /32 as f-cni sets them up -- and an ENDPOINTS-ONLY policy:
no @xdp block, the pods' veths are the only hooks.

  endpoints pods

  @tc_ingress(pods)              # what a pod sends; source-checked
  allow if conntrack(pkt).state == established
  drop if pkt.proto == tcp and pkt.dst_port == 22
  allow

  @tc_egress(pods)
  allow if conntrack(pkt).state == established
  allow

  A. **An endpoints-only bundle arms.** fd starts with no XDP interface,
     `fctl health` exits 0, and `net.ipv4.ip_forward` is 1 in the node.
     The appliance's rule is unchanged: a bundle whose only @xdp zone
     names an absent interface is still refused and leaves forwarding 0.
  B. **Anti-spoofing.** frontend reaches api from its own address; the
     same connection from a forged source (another pod's address, and
     one nobody has) is dropped at frontend's veth and counted in
     `fwl_ep_guard`, though the kernel would route it.
  C. **A vanished veth.** A pod's namespace deleted without a detach (no
     CNI DEL) takes its veth; fd drops the endpoint within a second,
     logs it, and its address can be given to a new pod.
  D. **No outage on a clean restart, `on_stop: keep`.** A 1 kHz UDP
     stream api -> frontend runs while fd gets SIGTERM and a new fd
     starts: the gap is measured, the endpoints are adopted and still
     policed (tcp/22 denied), and forwarding never drops. The same
     restart under the default `on_stop: detach` is measured for
     comparison: it detaches every endpoint and lowers forwarding.
  E. **An uninstall detaches even under keep.** With the marker f-agent's
     preStop writes, a keep-mode stop takes every program off and lowers
     forwarding.

Needs root. Attaches to nothing outside the namespaces it creates; it
writes fd's records under /run/f, as every fd does, and refuses to run
when another fd's are there.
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
FCTL = None
FWL = None
NODE = "frbn"
PODS = {
  # pod name -> (namespace, host-side veth, address, identity)
  "frontend": ("frbfe", "rfe", "10.244.0.10", 1234),
  "api": ("frbapi", "rapi", "10.244.0.20", 2000),
  "third": ("frb3", "rthird", "10.244.0.30", 3000),
}
GATEWAY = "10.244.0.1"
OPS = {"attach": 25, "detach": 26, "list": 27}
RUN = pathlib.Path("/run/f")
RECORD = RUN / "endpoints.json"
PINS = RUN / "table-pins.json"
KEPT = RUN / "datapath-kept"
UNINSTALL = RUN / "uninstalling"
TCX = {"ingress": 46, "egress": 47}

# It reads conntrack, so the bundle declares an egress tracker it has
# no XDP port to put on: an endpoints-only bundle must load without one.
POLICY = """endpoints pods

@tc_ingress(pods)
allow if conntrack(pkt).state == established
drop if pkt.proto == tcp and pkt.dst_port == 22
allow

@tc_egress(pods)
allow if conntrack(pkt).state == established
allow
"""

# A policy the appliance rule must still refuse: its one XDP zone names
# an interface the node does not have.
ABSENT = """zone up = [nosuchif0]
@xdp(up)
allow
"""

# tcp/80 and tcp/22 accept and close; udp/9 counts sequence numbers.
SERVER = r"""
import socket, sys, threading
def serve(port):
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind((sys.argv[1], port))
  s.listen(64)
  while True:
    c, _ = s.accept()
    c.close()
for port in (80, 22):
  threading.Thread(target=serve, args=(port,), daemon=True).start()
threading.Event().wait()
"""

# The receiving end of the stream: every sequence number it sees, as
# JSON on stdout, after `seconds`.
RECEIVER = r"""
import json, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 9))
s.settimeout(0.2)
end = time.monotonic() + float(sys.argv[2])
seen = []
while time.monotonic() < end:
  try:
    b, _ = s.recvfrom(64)
    seen.append(int(b))
  except socket.timeout:
    pass
print(json.dumps(seen))
"""

# The sending end: one datagram per millisecond for `seconds`.
SENDER = r"""
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
n = int(float(sys.argv[2]) * 1000)
t0 = time.monotonic()
for i in range(n):
  try:
    s.sendto(str(i).encode(), (sys.argv[1], 9))
  except OSError:
    pass
  delay = t0 + (i + 1) / 1000 - time.monotonic()
  if delay > 0:
    time.sleep(delay)
"""

# tcx BPF_PROG_QUERY: the program count on one hook of an interface.
TCX_COUNT = r"""
import ctypes, sys
lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
class Opts(ctypes.Structure):
  _fields_ = [("sz", ctypes.c_size_t), ("query_flags", ctypes.c_uint32),
              ("attach_flags", ctypes.c_uint32),
              ("prog_ids", ctypes.c_void_p), ("count", ctypes.c_uint32),
              ("prog_attach_flags", ctypes.c_void_p),
              ("link_ids", ctypes.c_void_p),
              ("link_attach_flags", ctypes.c_void_p),
              ("revision", ctypes.c_uint64)]
ids = (ctypes.c_uint32 * 64)()
o = Opts(sz=ctypes.sizeof(Opts), prog_ids=ctypes.addressof(ids), count=64)
idx = int(open(f"/sys/class/net/{sys.argv[1]}/ifindex").read())
rc = lib.bpf_prog_query_opts(idx, int(sys.argv[2]), ctypes.byref(o))
print(o.count if rc == 0 else -1)
"""

def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)

def in_pod(pod, script, *args, check=False):
  """Run a Python snippet inside a pod's namespace."""
  return sh("ip", "netns", "exec", PODS[pod][0], sys.executable, "-c",
            script, *args, check=check, quiet=True)

def connects(src, dst, port, bind=None):
  """True when a TCP connection from pod `src` to pod `dst` completes.

  `bind` forges the source: the pod connects from that address, which
  the test has put on its eth0 beside its own.
  """
  addr = PODS[dst][2]
  src_arg = f", source_address=('{bind}', 0)" if bind else ""
  probe = ("import socket,sys\n"
           "try:\n"
           f"  socket.create_connection(('{addr}', {port}), timeout=1"
           f"{src_arg}).close()\n"
           "except OSError:\n"
           "  sys.exit(1)\n")
  return in_pod(src, probe).returncode == 0

def mac(ns, dev):
  """The MAC address of `dev` in namespace `ns`."""
  r = sh("ip", "-n", ns, "-j", "link", "show", dev, quiet=True)
  return json.loads(r.stdout)[0]["address"]

def forwarding():
  """net.ipv4.ip_forward in the node."""
  r = sh("ip", "netns", "exec", NODE, "cat", "/proc/sys/net/ipv4/ip_forward",
         quiet=True)
  return r.stdout.strip()

def tc_count(dev, hook):
  """Programs on a tcx hook of a node interface; -1 if it cannot say."""
  r = sh("ip", "netns", "exec", NODE, sys.executable, "-c", TCX_COUNT, dev,
         TCX[hook], check=False, quiet=True)
  try:
    return int(r.stdout.strip())
  except ValueError:
    return -1

class Fd:
  """One fd process in the node namespace and a client for its socket."""

  def __init__(self, work):
    self.work = work
    self.sock = f"ipc://{work}/fd.sock"
    self.ctx = zmq.Context()
    self.proc = None
    self.log = None

  def start(self, config="fd.yaml", seconds=20):
    """Start fd; True once it reports its engine running."""
    self.log = self.work / f"fd-{time.monotonic_ns()}.log"
    fh = open(self.log, "w")
    self.proc = subprocess.Popen(
        ["ip", "netns", "exec", NODE, str(FD), "-c",
         str(self.work / config), "-s", self.sock, "--pin-path",
         str(self.work / "bpffs" / "f"), "--bundle-dir",
         str(self.work / "bundles"), "run"],
        stdout=fh, stderr=subprocess.STDOUT)
    deadline = time.time() + seconds
    while time.time() < deadline and self.proc.poll() is None:
      if "Engine running" in self.log.read_text():
        return True
      time.sleep(0.02)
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

  def ask(self, op, payload=b"", timeout_ms=10000):
    """Send one request; return the reply."""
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
    """`attach endpoint` with the pod's address and MAC, as f-cni does."""
    ns, dev, addr, ident = PODS[pod]
    return self.ask("attach", {"ifname": dev, "ident": ident,
                               "addrs": [addr], "mac": mac(ns, "eth0")})

  def listed(self):
    """`endpoint list`."""
    return self.ask("list")

  def health(self):
    """`fctl health`: (exit status, what it said)."""
    r = sh("ip", "netns", "exec", NODE, FCTL, "-s", self.sock, "health",
           check=False, quiet=True)
    return r.returncode, (r.stdout + r.stderr).strip()

def build_network():
  """The node and three pods, routed by /32 as f-cni does."""
  servers = []
  for ns in [NODE] + [p[0] for p in PODS.values()]:
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  for key in ("all", "default"):
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
       f"net.ipv4.conf.{key}.rp_filter=0")
  sh("ip", "netns", "exec", NODE, "sysctl", "-qw", "net.ipv4.ip_forward=1")
  for pod in PODS:
    servers.append(add_pod(pod))
  return servers

def add_pod(pod):
  """One pod: its namespace's veth, address, routes, server."""
  ns, dev, addr, _ident = PODS[pod]
  sh("ip", "netns", "add", ns, check=False, quiet=True)
  sh("ip", "-n", ns, "link", "set", "lo", "up")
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
  return subprocess.Popen(
      ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, addr],
      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def stage(work, name, text):
  """Compile `text` into bundles/<name> and point `current` at it."""
  (work / f"{name}.fw").write_text(text)
  sh(*FWL, "compile", work / f"{name}.fw", "--bundle",
     work / "bundles" / name)
  cur = work / "bundles" / "current"
  if cur.is_symlink():
    cur.unlink()
  os.symlink(name, cur)

def stream(restart, seconds=6.0, at=2.0):
  """api -> frontend at 1 kHz while `restart()` runs after `at` seconds.

  Returns (sent, received, longest gap in ms, what restart returned).
  """
  recv = subprocess.Popen(
      ["ip", "netns", "exec", PODS["frontend"][0], sys.executable, "-c",
       RECEIVER, PODS["frontend"][2], str(seconds + 1.5)],
      stdout=subprocess.PIPE, text=True)
  time.sleep(0.3)
  send = subprocess.Popen(
      ["ip", "netns", "exec", PODS["api"][0], sys.executable, "-c", SENDER,
       PODS["frontend"][2], str(seconds)])
  time.sleep(at)
  what = restart()
  send.wait()
  out, _ = recv.communicate()
  seen = sorted(set(json.loads(out or "[]")))
  sent = int(seconds * 1000)
  gap = 0
  prev = -1
  for s in seen + [sent]:
    gap = max(gap, s - prev - 1)
    prev = s
  return sent, len(seen), gap, what

def run():
  """Every check. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix="frb-"))
  fd = Fd(work)
  servers = []
  try:
    servers = build_network()
    (work / "bpffs").mkdir()
    sh("mount", "-t", "bpf", "bpf", work / "bpffs")
    (work / "bundles").mkdir()
    base = ("watch:\n  enabled: false\n"
            f"  source: {work}/policy.fw\n"
            f"  compiled_dir: {work}/bundles\n"
            "endpoints:\n  tc: tcx\n")
    (work / "fd.yaml").write_text(base)
    (work / "fd-keep.yaml").write_text(base + "on_stop: keep\n")

    # A. The appliance's rule first: a bundle attached to nothing is
    # refused, and the node does not forward.
    stage(work, "absent", ABSENT)
    refused_up = fd.start(seconds=5)
    fd.stop()
    refused_fwd = forwarding()
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    # Then the endpoints-only bundle.
    stage(work, "policy", POLICY)
    up = fd.start()
    time.sleep(0.3)
    code, said = fd.health()
    fwd = forwarding()
    attached = {p: fd.attach(p) for p in PODS}
    code2, said2 = fd.health()
    results["A. an endpoints-only bundle arms; an absent XDP zone does "
            "not"] = (
        not refused_up and refused_fwd == "0" and up and code == 0
        and fwd == "1" and all(a.get("ok") for a in attached.values())
        and code2 == 0 and "3 endpoint(s)" in said2,
        f"absent-zone started={refused_up} ip_forward={refused_fwd}; "
        f"endpoints-only started={up} health={code} {said!r} "
        f"ip_forward={fwd}; after attach health={code2} {said2!r}")

    # B. A forged source is dropped at the sender's veth and counted.
    sh("ip", "-n", PODS["frontend"][0], "addr", "add",
       f"{PODS['third'][2]}/32", "dev", "eth0")
    sh("ip", "-n", PODS["frontend"][0], "addr", "add", "10.244.0.99/32",
       "dev", "eth0")
    before = fd.listed().get("spoofed", {})
    real = connects("frontend", "api", 80)
    as_third = connects("frontend", "api", 80, bind=PODS["third"][2])
    as_nobody = connects("frontend", "api", 80, bind="10.244.0.99")
    after = fd.listed().get("spoofed", {})
    moved = after.get("src4", 0) - before.get("src4", 0)
    third_still = connects("third", "api", 80)
    denied22 = connects("frontend", "api", 22)
    results["B. a forged source is dropped and counted, the real one "
            "passes"] = (
        real and not as_third and not as_nobody and moved >= 2
        and third_still and not denied22,
        f"fe->api:80={real} as-third={as_third} as-.99={as_nobody} "
        f"fwl_ep_guard.src4 +{moved} third->api:80={third_still} "
        f"fe->api:22={denied22}")
    for a in (PODS["third"][2], "10.244.0.99"):
      sh("ip", "-n", PODS["frontend"][0], "addr", "del", f"{a}/32", "dev",
         "eth0", check=False)

    # C. A veth that vanishes without a detach.
    # The server holds the namespace open; it goes first, as a pod's
    # processes do.
    servers[2].kill()
    servers[2].wait()
    t0 = time.monotonic()
    sh("ip", "netns", "del", PODS["third"][0])
    gone = False
    while time.monotonic() - t0 < 3:
      if "rthird" not in {r["endpoint"]
                          for r in fd.listed().get("endpoints", [])}:
        gone = True
        break
      time.sleep(0.02)
    dropped_ms = (time.monotonic() - t0) * 1000
    logged = "RTNETLINK" in fd.log.read_text()
    servers[2] = add_pod("third")
    again = fd.attach("third")
    reach = connects("third", "api", 80)
    results["C. a vanished veth's endpoint is dropped; its address is "
            "free"] = (
        gone and logged and again.get("ok") is True and reach,
        f"dropped={gone} in {dropped_ms:.0f} ms logged={logged} "
        f"re-attach={again.get('ok') or again.get('error')} "
        f"third->api:80={reach}")

    # D. A clean restart: keep, then detach for comparison.
    fd.stop()
    up_keep = fd.start("fd-keep.yaml")
    keep_attached = {p: fd.attach(p).get("ok") for p in PODS}
    fwd_samples = []

    def restart_keep():
      t = time.monotonic()
      fd.stop()
      fwd_samples.append(forwarding())
      stopped = (time.monotonic() - t) * 1000
      kept = KEPT.exists()
      progs = tc_count(PODS["api"][1], "ingress")
      ok = fd.start("fd-keep.yaml")
      fwd_samples.append(forwarding())
      return {"stop_ms": stopped, "restart_ms": (time.monotonic() - t)
              * 1000, "kept_marker": kept, "progs_while_down": progs,
              "up": ok}
    sent, got, gap, info = stream(restart_keep)
    adopted = {r["endpoint"] for r in fd.listed().get("endpoints", [])}
    denied_after = connects("frontend", "api", 22)
    allowed_after = connects("frontend", "api", 80)
    adopt_log = "moved onto this bundle's programs" in fd.log.read_text()
    results["D. on_stop: keep -- no outage across a clean restart"] = (
        up_keep and all(keep_attached.values()) and info["up"]
        and info["kept_marker"] and info["progs_while_down"] == 1
        and set(fwd_samples) == {"1"} and gap <= 20
        and adopted == {p[1] for p in PODS.values()} and adopt_log
        and not denied_after and allowed_after,
        f"stream {got}/{sent} received, longest gap {gap} ms; "
        f"stop {info['stop_ms']:.0f} ms, stop+start "
        f"{info['restart_ms']:.0f} ms; tc programs while down="
        f"{info['progs_while_down']} ip_forward={fwd_samples} "
        f"adopted={sorted(adopted)} fe->api:22={denied_after} "
        f"fe->api:80={allowed_after}")

    fd.stop()
    if KEPT.exists():
      KEPT.unlink()
    up_det = fd.start("fd.yaml")
    det_attached = all(fd.attach(p).get("ok") for p in PODS)
    det_samples = []

    def restart_detach():
      t = time.monotonic()
      fd.stop()
      det_samples.append(forwarding())
      progs = tc_count(PODS["api"][1], "ingress")
      ok = fd.start("fd.yaml")
      det_samples.append(forwarding())
      return {"restart_ms": (time.monotonic() - t) * 1000,
              "progs_while_down": progs, "up": ok}
    dsent, dgot, dgap, dinfo = stream(restart_detach)
    readopted = fd.listed().get("endpoints", [])
    results["D'. on_stop: detach (the default) -- fail-closed, for "
            "comparison"] = (
        up_det and det_attached and dinfo["up"]
        and dinfo["progs_while_down"] == 0 and det_samples[0] == "0"
        and not readopted and dgap > gap,
        f"stream {dgot}/{dsent} received, longest gap {dgap} ms; "
        f"stop+start {dinfo['restart_ms']:.0f} ms; tc programs while "
        f"down={dinfo['progs_while_down']} ip_forward={det_samples} "
        f"endpoints after restart={len(readopted)} (f-agent re-attaches "
        f"them on a node)")

    # E. An uninstall under keep: everything comes off.
    fd.stop()
    up_e = fd.start("fd-keep.yaml")
    e_attached = all(fd.attach(p).get("ok") for p in PODS)
    UNINSTALL.write_text("test\n")
    fd.stop()
    progs_after = tc_count(PODS["api"][1], "ingress")
    fwd_after = forwarding()
    results["E. an uninstall detaches even under on_stop: keep"] = (
        up_e and e_attached and progs_after == 0 and fwd_after == "0"
        and not UNINSTALL.exists() and not KEPT.exists()
        and not RECORD.exists(),
        f"tc programs after stop={progs_after} ip_forward={fwd_after} "
        f"marker consumed={not UNINSTALL.exists()} "
        f"record={RECORD.exists()}")
  finally:
    fd.stop()
    for s in servers:
      s.kill()
      s.wait()
    for ns in [NODE] + [p[0] for p in PODS.values()]:
      sh("ip", "netns", "del", ns, check=False, quiet=True)
    sh("umount", work / "bpffs", check=False, quiet=True)
    print("logs in", work)
  return results

def main():
  """Run every check and print a verdict per check."""
  for p in (RECORD, KEPT, UNINSTALL):
    if p.exists():
      print(f"{p} exists: another fd's state; refusing to run",
            file=sys.stderr)
      return 2
  pins_existed = PINS.exists()
  ok = True
  try:
    results = run()
    for name, (passed, detail) in results.items():
      print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
      ok &= passed
    # A, B, C, D, D', E. Fewer means one never ran.
    ok &= len(results) == 6
  finally:
    if PINS.exists() and not pins_existed:
      PINS.unlink()
    for p in (RECORD, KEPT, UNINSTALL):
      if p.exists():
        p.unlink()
  return 0 if ok else 1

def cli():
  """Parse arguments, check for root, and run."""
  global FD, FCTL, FWL
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd", help="path to the fwd binary")
  ap.add_argument("--fctl", default=None,
                  help="path to fctl (default: beside fd)")
  ap.add_argument(
    "--fwl", default=shutil.which("fwl") or "fwl",
    help="the compiler, as a command; split like a shell word list")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("this test attaches real tc programs and needs root",
          file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  FCTL = pathlib.Path(args.fctl).resolve() if args.fctl else FD.parent / "fctl"
  if not FD.exists() or not FCTL.exists():
    print(f"no fd / fctl at {FD} / {FCTL}", file=sys.stderr)
    return 2
  FWL = shlex.split(args.fwl)
  return main()

if __name__ == "__main__":
  sys.exit(cli())
