#!/usr/bin/env python3
"""One shared tc program per hook, attached to pods' veths at runtime.

RELEASE_GAP_MAP.md IV-A4. The real fd, in a network namespace standing
in for a Kubernetes node, with three "pods" -- each its own namespace on
a veth, routed through the node by /32 -- and a policy compiled ONCE:

  endpoints pods

  @tc_egress(pods)        # what is delivered to a pod
  allow if pkt.endpoint in sel_api
       and ident(pkt.src_ip, ipcache) in sel_frontend
       and pkt.proto == tcp and pkt.dst_port == 80
  allow if conntrack(pkt).state == established
  default drop

  @tc_ingress(pods)       # what a pod sends
  allow

From then on fd is driven only through its control socket:

  0. fd starts with XDP on the node's uplink and no endpoint attached,
     and the pods talk freely: nothing polices them yet;
  1. frontend and api are attached at runtime with their identities,
     and the kernel holds the SAME two programs on both veths;
  2. frontend -> api on tcp/80 is allowed (and its replies, by
     conntrack); tcp/22, api -> frontend, and a pod that is not a
     frontend are denied;
  3. a third veth is attached with no recompile -- the bundle, the
     XDP program and the two tc programs are unchanged -- and the very
     next connection to it is policed; relabelling it is a map write.
     Its probes come from outside the cluster (the uplink's far end,
     which the ipcache gives the frontend identity), so they meet one
     tc policy only: the third pod's own;
  4. detached, the kernel holds no program on it and it is unpoliced
     again;
  5. a policy reload moves every endpoint onto the new programs;
  6. a foreign tc program on an interface is refused, by name, and left
     alone;
  7. SIGKILL leaves the endpoints policed, and the restarted fd adopts
     them;
  8. a clean stop takes every program off and removes the record, and
     the node stops forwarding, as it does when XDP comes off.

Every "the kernel holds" is asked of the kernel, not of fd: tcx through
BPF_PROG_QUERY, clsact through `tc filter show`. Run once per attach
mode (`--mode tcx`, `--mode clsact`, or both). Needs root. Attaches to
nothing outside the namespaces it creates.
"""

import argparse
import json
import os
import pathlib
import re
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
NODE = "ftcn"
UPLINK = "ftcup"
PODS = {
    # pod name -> (namespace, host-side veth, address, identity)
    "frontend": ("ftcfe", "vfe", "10.244.0.10", 1234),
    "api": ("ftcapi", "vapi", "10.244.0.20", 2000),
    "third": ("ftc3", "vthird", "10.244.0.30", 3000),
}
GATEWAY = "10.244.0.1"
OPS = {"reload": 4, "batch": 24, "attach": 25, "detach": 26, "list": 27}
RECORD = pathlib.Path("/run/f/endpoints.json")
PINS = pathlib.Path("/run/f/table-pins.json")
TCX = {"ingress": 46, "egress": 47}

POLICY = """table ipcache {{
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

@tc_egress(pods)
""" + (
    "allow if pkt.endpoint in sel_api"
    " and ident(pkt.src_ip, ipcache) in sel_frontend"
    " and pkt.proto == tcp and pkt.dst_port == 80\n"
    "allow if conntrack(pkt).state == established\n"
    "default drop\n"
    "\n"
    "@tc_ingress(pods)\n"
    "allow\n")

# A tc program somebody else attached: what another CNI leaves on a veth.
FOREIGN_C = """#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
SEC("tc") int theirs(struct __sk_buff *skb) { return 0; }
char _license[] SEC("license") = "GPL";
"""

# A listener on tcp/80 and tcp/22 that accepts and closes. Plain sockets
# rather than `http.server`, whose bind does a reverse DNS lookup of its
# own address -- which in a namespace with no resolver can hang long
# enough that the port is not listening when the first probe arrives.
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

# Run inside the node namespace: the tcx programs on one hook, by id.
TCX_QUERY = r"""
import ctypes, socket, sys
lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
class Q(ctypes.Structure):
  _fields_ = [("sz", ctypes.c_size_t), ("query_flags", ctypes.c_uint32),
              ("attach_flags", ctypes.c_uint32),
              ("prog_ids", ctypes.POINTER(ctypes.c_uint32)),
              ("count", ctypes.c_uint32),
              ("prog_attach_flags", ctypes.POINTER(ctypes.c_uint32)),
              ("link_ids", ctypes.POINTER(ctypes.c_uint32)),
              ("link_attach_flags", ctypes.POINTER(ctypes.c_uint32)),
              ("revision", ctypes.c_uint64)]
ids = (ctypes.c_uint32 * 64)()
q = Q(sz=ctypes.sizeof(Q), prog_ids=ids, count=64)
rc = lib.bpf_prog_query_opts(socket.if_nametoindex(sys.argv[1]),
                             int(sys.argv[2]), ctypes.byref(q))
print(" ".join(str(ids[i]) for i in range(q.count)) if rc == 0 else "ERR")
"""

# Run inside the node namespace: load and attach the foreign program.
TCX_PLANT = r"""
import ctypes, socket, sys
lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
lib.bpf_object__open_file.restype = ctypes.c_void_p
lib.bpf_object__open_file.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
lib.bpf_object__load.argtypes = [ctypes.c_void_p]
lib.bpf_object__find_program_by_name.restype = ctypes.c_void_p
lib.bpf_object__find_program_by_name.argtypes = [ctypes.c_void_p,
                                                 ctypes.c_char_p]
lib.bpf_program__fd.argtypes = [ctypes.c_void_p]
obj = lib.bpf_object__open_file(sys.argv[1].encode(), None)
assert obj and lib.bpf_object__load(obj) == 0
fd = lib.bpf_program__fd(lib.bpf_object__find_program_by_name(obj, b"theirs"))
rc = lib.bpf_prog_attach_opts(fd, socket.if_nametoindex(sys.argv[2]),
                              int(sys.argv[3]), None)
sys.exit(0 if rc == 0 else 1)
"""

def sh(*args, check=True, quiet=False, **kw):
  """Run a command; returns CompletedProcess."""
  if not quiet:
    print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)

UPLINK_CLIENT = "192.0.2.2"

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

def xdp_prog_id(ns, dev):
  """The id of the XDP program attached to `dev` in `ns`, or None."""
  r = sh("ip", "-n", ns, "-j", "-d", "link", "show", dev, quiet=True)
  xdp = json.loads(r.stdout)[0].get("xdp") or {}
  if "prog" in xdp:
    return xdp["prog"].get("id")
  for att in xdp.get("attached", []):
    if "prog" in att:
      return att["prog"].get("id")
  return None

def on_hook(mode, dev, direction):
  """The program ids the KERNEL holds on one tc hook of `dev`."""
  if mode == "tcx":
    r = sh("ip", "netns", "exec", NODE, sys.executable, "-c", TCX_QUERY,
           dev, TCX[direction], quiet=True, check=False)
    out = r.stdout.strip()
    if out == "ERR":
      return None
    return [int(x) for x in out.split()]
  r = sh("ip", "netns", "exec", NODE, "tc", "filter", "show", "dev", dev,
         direction, quiet=True, check=False)
  return [int(x) for x in re.findall(r"\bid (\d+)", r.stdout)]

def hooks(mode, dev):
  """(ingress ids, egress ids) on `dev`, asked of the kernel."""
  return on_hook(mode, dev, "ingress"), on_hook(mode, dev, "egress")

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

  def attach(self, pod_or_dev, ident=None):
    """`attach endpoint`; a pod name or a bare interface.

    A pod is attached with its address and MAC, as f-cni attaches one:
    the zone's @tc_ingress program checks that a pod sends from the
    address fd recorded for its veth, and drops everything from one
    recorded with none.
    """
    dev = PODS[pod_or_dev][1] if pod_or_dev in PODS else pod_or_dev
    ident = ident if ident is not None else PODS[pod_or_dev][3]
    body = {"ifname": dev, "ident": ident}
    if pod_or_dev in PODS:
      ns, _dev, addr, _ident = PODS[pod_or_dev]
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

def build_network(work):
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
  # The uplink's far end is a client outside the cluster, routed to the
  # pods through the node. It is never an endpoint, so a probe from it
  # meets exactly one tc policy: the destination pod's.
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
    # The CNI shape: the node owns the gateway address on every pod
    # veth and routes each pod by /32.
    sh("ip", "-n", NODE, "addr", "add", f"{GATEWAY}/32", "dev", dev)
    sh("ip", "-n", NODE, "link", "set", dev, "up")
    sh("ip", "-n", NODE, "route", "add", f"{addr}/32", "dev", dev)
    sh("ip", "-n", ns, "addr", "add", f"{addr}/32", "dev", "eth0")
    sh("ip", "-n", ns, "link", "set", "eth0", "up")
    sh("ip", "-n", ns, "route", "add", GATEWAY, "dev", "eth0")
    sh("ip", "-n", ns, "route", "add", "default", "via", GATEWAY, "dev",
       "eth0")
  for name, (ns, dev, addr, _ident) in PODS.items():
    # Static neighbours both ways, so nothing here depends on ARP.
    sh("ip", "-n", NODE, "neigh", "replace", addr, "lladdr",
       mac(ns, "eth0"), "dev", dev, "nud", "permanent")
    sh("ip", "-n", ns, "neigh", "replace", GATEWAY, "lladdr",
       mac(NODE, dev), "dev", "eth0", "nud", "permanent")
    servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, addr],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
  # A veth with no pod behind it, for the foreign-program check.
  sh("ip", "link", "add", "vfx", "netns", NODE, "type", "veth", "peer",
     "name", "vfy", "netns", NODE)
  sh("ip", "-n", NODE, "link", "set", "vfx", "up")
  sh("ip", "-n", NODE, "link", "set", "vfy", "up")
  return servers

def plant_foreign(mode, work):
  """Attach somebody else's tc program to vfx's ingress."""
  src = work / "theirs.bpf.c"
  obj = work / "theirs.bpf.o"
  src.write_text(FOREIGN_C)
  inc = [f"-I{p}" for p in ("/usr/include/x86_64-linux-gnu",
                            "/usr/include/aarch64-linux-gnu")
         if os.path.isdir(p)]
  sh("clang", "-O2", "-g", "-target", "bpf", *inc, "-c", src, "-o", obj)
  if mode == "tcx":
    sh("ip", "netns", "exec", NODE, sys.executable, "-c", TCX_PLANT, obj,
       "vfx", TCX["ingress"])
  else:
    sh("ip", "netns", "exec", NODE, "tc", "qdisc", "add", "dev", "vfx",
       "clsact")
    # fd's own clsact slot: handle 0xf1, priority 0xf1.
    sh("ip", "netns", "exec", NODE, "tc", "filter", "add", "dev", "vfx",
       "ingress", "handle", "0xf1", "prio", "0xf1", "bpf", "da", "obj",
       obj, "sec", "tc")

def run_mode(mode):
  """Every check, for one attach mode. Returns {name: (ok, detail)}."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix=f"ftc-{mode}-"))
  fd = Fd(work)
  servers = []
  try:
    servers = build_network(work)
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

    # 0. Up, and nothing polices the pods yet.
    started = fd.start()
    time.sleep(0.5)
    xdp = xdp_prog_id(NODE, "up0")
    empty = fd.listed()
    base80 = connects("frontend", "api", 80)
    base22 = connects("frontend", "api", 22)
    results["0. fd up, XDP on the uplink, no endpoint; pods unpoliced"] = (
        started and xdp is not None and not empty and base80 and base22,
        f"started={started} xdp_prog={xdp} endpoints={len(empty)} "
        f"fe->api:80={base80} fe->api:22={base22}")

    batch, _ = fd.ask("batch", {"ops": [
        {"op": "add", "table": "sel_api", "entries": ["2000"]},
        {"op": "add", "table": "sel_frontend", "entries": ["1234"]},
        # The outside client carries the frontend identity, so the third
        # pod can be shown both admitting and refusing it.
        {"op": "add", "table": "ipcache",
         "entries": [f"{p[2]}={p[3]}" for p in PODS.values()]
         + [f"{UPLINK_CLIENT}=1234"]},
    ]})

    # 1. Attach two pods at runtime.
    a_fe, us_fe = fd.attach("frontend")
    a_api, us_api = fd.attach("api")
    fe_hooks = hooks(mode, "vfe")
    api_hooks = hooks(mode, "vapi")
    progs = {(r["hooks"]["tc_ingress"]["prog_id"],
              r["hooks"]["tc_egress"]["prog_id"])
             for r in fd.listed().values()}
    (ing_id, eg_id), = progs if len(progs) == 1 else ((None, None),)
    results["1. two pods attached at runtime share one program per hook"] = (
        batch.get("ok") is True and a_fe.get("ok") is True
        and a_api.get("ok") is True and a_fe.get("mode") == mode
        and fe_hooks == ([ing_id], [eg_id]) == api_hooks,
        f"mode={a_fe.get('mode')} kernel vfe={fe_hooks} vapi={api_hooks} "
        f"fd says ingress={ing_id} egress={eg_id} "
        f"attach_us={us_fe:.0f},{us_api:.0f}")

    # 2. The policy, enforced.
    allow = connects("frontend", "api", 80)
    deny22 = connects("frontend", "api", 22)
    deny_rev = connects("api", "frontend", 80)
    deny_third = connects("third", "api", 80)
    results["2. frontend->api tcp/80 allowed; everything else denied"] = (
        allow and not deny22 and not deny_rev and not deny_third,
        f"fe->api:80={allow} fe->api:22={deny22} api->fe:80={deny_rev} "
        f"third->api:80={deny_third}")

    # 3. A third veth, no recompile, policed at once.
    current = os.readlink(work / "bundles" / "current")
    bundles = sorted(p.name for p in (work / "bundles").iterdir())
    before = connects("outside", "third", 80)
    a3, us3 = fd.attach("third")
    after = connects("outside", "third", 80)
    third_hooks = hooks(mode, "vthird")
    same = (os.readlink(work / "bundles" / "current") == current
            and sorted(p.name for p in (work / "bundles").iterdir())
            == bundles and xdp_prog_id(NODE, "up0") == xdp)
    results["3. third veth attached with no recompile, policed at once"] = (
        before and a3.get("ok") is True and not after
        and third_hooks == ([ing_id], [eg_id]) and same,
        f"outside->third:80 before={before} after={after} "
        f"kernel={third_hooks} "
        f"same_bundle_and_programs={same} attach_us={us3:.0f}")

    r3, us_relabel = fd.attach("third", 2000)
    relabel80 = connects("outside", "third", 80)
    relabel22 = connects("outside", "third", 22)
    results["3b. relabelled to an api identity: a map write, no attach"] = (
        r3.get("relabelled") is True and r3.get("attached") is False
        and relabel80 and not relabel22
        and hooks(mode, "vthird") == ([ing_id], [eg_id]),
        f"outside->third:80={relabel80} outside->third:22={relabel22} "
        f"round_trip_us={us_relabel:.0f}")

    # 4. Detached: nothing on the hooks, unpoliced again.
    d3, us_d = fd.detach("third")
    gone = hooks(mode, "vthird")
    again22 = connects("outside", "third", 22)
    results["4. detached: the kernel holds no program on it"] = (
        d3.get("detached") is True and gone == ([], [])
        and "vthird" not in fd.listed() and again22,
        f"kernel={gone} outside->third:22={again22} "
        f"round_trip_us={us_d:.0f}")

    # 5. A reload moves every endpoint onto the new programs.
    rel, us_rel = fd.ask("reload")
    moved = {r["endpoint"]: (r["hooks"]["tc_ingress"]["prog_id"],
                             r["hooks"]["tc_egress"]["prog_id"])
             for r in fd.listed().values()}
    new_ids = set(moved.values())
    (n_ing, n_eg), = new_ids if len(new_ids) == 1 else ((None, None),)
    k_fe = hooks(mode, "vfe")
    k_api = hooks(mode, "vapi")
    still80 = connects("frontend", "api", 80)
    still22 = connects("frontend", "api", 22)
    results["5. reload: both endpoints on the new programs, still policed"] = (
        rel.get("status") == "reloaded" and n_ing not in (None, ing_id)
        and k_fe == ([n_ing], [n_eg]) == k_api and still80 and not still22,
        f"reload={rel.get('status') or rel.get('error')} old=({ing_id},"
        f"{eg_id}) new=({n_ing},{n_eg}) kernel vfe={k_fe} vapi={k_api} "
        f"fe->api:80={still80} fe->api:22={still22} us={us_rel:.0f}")

    # 6. Somebody else's tc program is refused by name and left alone.
    plant_foreign(mode, work)
    theirs = on_hook(mode, "vfx", "ingress")
    refused, _ = fd.attach("vfx", 4242)
    after_refusal = hooks(mode, "vfx")
    results["6. a foreign tc program is refused, named, and left alone"] = (
        "error" in refused and "theirs" in refused["error"]
        and after_refusal == (theirs, []) and len(theirs) == 1
        and "vfx" not in fd.listed(),
        f"error={refused.get('error', '')[:90]!r} kernel={after_refusal}")

    # 7. SIGKILL: still policed; the restart adopts the endpoints.
    fd.stop(signal.SIGKILL)
    killed80 = connects("frontend", "api", 80)
    killed22 = connects("frontend", "api", 22)
    left = hooks(mode, "vfe")
    record = RECORD.exists()
    up = fd.start()
    time.sleep(0.5)
    adopted = fd.listed()
    a_ok = all(r["hooks"]["tc_ingress"]["attached"]
               and r["hooks"]["tc_egress"]["attached"]
               for r in adopted.values())
    ad80 = connects("frontend", "api", 80)
    ad22 = connects("frontend", "api", 22)
    results["7. SIGKILL leaves pods policed; the restart adopts them"] = (
        killed80 and not killed22 and left == ([n_ing], [n_eg]) and record
        and up and set(adopted) == {"vfe", "vapi"} and a_ok and ad80
        and not ad22,
        f"while_dead fe->api:80={killed80} :22={killed22} kernel={left} "
        f"record={record} adopted={sorted(adopted)} attached={a_ok} "
        f"after fe->api:80={ad80} :22={ad22}")

    # 8. A clean stop takes everything off -- and, as for XDP, the node
    # stops forwarding: nothing would be policing what it forwarded.
    fd.stop()
    off = (hooks(mode, "vfe"), hooks(mode, "vapi"))
    fwd = sh("ip", "netns", "exec", NODE, "sysctl", "-n",
             "net.ipv4.ip_forward", quiet=True).stdout.strip()
    results["8. a clean stop detaches every endpoint and the record"] = (
        off == (([], []), ([], [])) and not RECORD.exists() and fwd == "0",
        f"kernel={off} record={RECORD.exists()} ip_forward={fwd}")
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
      results = run_mode(mode)
      print(f"\n== {mode} ==")
      for name, (passed, detail) in results.items():
        print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
        ok &= passed
      # Ten checks: 0 to 8, and 3b. Fewer means one never ran.
      ok &= len(results) == 10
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
