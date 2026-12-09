#!/usr/bin/env python3
"""f-cni and f-agent against the real fd, in network namespaces.

RELEASE_GAP_MAP.md IV-A2. A namespace stands in for a Kubernetes node:
the real `fd` runs in it, the real `f-cni` is executed in it the way a
container runtime executes a plugin (environment, configuration on
stdin), and the agent's own translation and reconciler drive `fd` from a
cluster model that the test edits -- the parts of the agent that read
the API server are tested against a fake one in agent/tests. Pods are
namespaces of their own.

  0. the agent bootstraps the empty cluster's policy and `fd` boots it;
  1. ADD for three pods: each gets an address from the podCIDR, a /32
     route on the node, its gateway's permanent neighbour entry, and an
     endpoint in `fd` under the `init` identity -- through which only
     the node reaches it; IPv6 is off on both ends of an IPv4 pod's
     veth, which has no IPv6 address at all, and on nothing else;
  2. the agent relabels them from f-cni's records: pod -> pod connects;
  3. a NetworkPolicy (be accepts tcp/80 from app=fe only) is table
     writes to the policy tables and NO compile: fe -> be:80 connects,
     other -> be:80 and fe -> be:81 do not;
  4. a new fe pod (ADD, then the agent's sync) is table writes and a
     relabel, NO compile, and reaches be at once; DEL removes its veth,
     frees its address and detaches it; a second DEL is fine;
  5. CHECK passes on an ADD's result, and fails once the pod's address
     is gone; STATUS passes; VERSION answers;
  6. `fd` stopped and started (a clean stop detaches every endpoint):
     the agent's next sync re-attaches them, and policy still holds.
     Before the stop, the bundle the agent loaded at runtime is fd's
     `last-known-good`, and a bootstrap (the next pod's init container)
     stages nothing: it keeps the running policy and its tables;
  7. deleting the NetworkPolicy is table writes, no compile, and other ->
     be connects;
  8. an IPv6-only node's ADD (one range set, of IPv6): the pod has its
     /128, the fe80::1 gateway's permanent neighbour and the default via
     it and no IPv4 at all; the node a /128 route and a permanent
     neighbour; `fd` an endpoint with the IPv6 address alone; the record
     no `address`; IPv6 is on at both ends of the veth; CHECK passes;
     DEL removes the veth and frees it.

Needs root, and fwl with clang. Attaches to nothing outside the
namespaces it creates.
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
import traceback

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "agent"))

from f_agent import fdctl  # noqa: E402
from f_agent import identity as ids  # noqa: E402
from f_agent import model  # noqa: E402
from f_agent import reconcile  # noqa: E402
from f_agent import translate  # noqa: E402

FD = None
FCNI = None
FWL = None
NODE = "fcni-node"
UPLINK = "fcni-up"
PODCIDR = "10.244.7.0/24"
PODCIDR6 = "fd00:10:244:7::/64"
NODE_IP = "192.0.2.1"
RECORD = pathlib.Path("/run/f/endpoints.json")
PINS = pathlib.Path("/run/f/table-pins.json")

SERVER = r"""
import socket, sys, threading
def serve(port):
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("0.0.0.0", port))
  s.listen(64)
  while True:
    c, _ = s.accept()
    c.close()
for port in (80, 81):
  threading.Thread(target=serve, args=(port,), daemon=True).start()
threading.Event().wait()
"""

def sh(*args, check=True, **kw):
  """Run a command quietly; returns CompletedProcess."""
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)

def connects(src_ns, addr, port):
  """Whether a TCP connection from namespace `src_ns` to addr:port opens."""
  probe = ("import socket,sys\n"
           "try:\n"
           f"  socket.create_connection(('{addr}', {port}), timeout=1)"
           ".close()\n"
           "except OSError:\n"
           "  sys.exit(1)\n")
  return sh("ip", "netns", "exec", src_ns, sys.executable, "-c", probe,
            check=False).returncode == 0

class Cni:
  """f-cni, executed in the node namespace as a runtime would."""

  def __init__(self, work):
    self.work = work
    self.conf = {
      "cniVersion": "1.1.0", "name": "f-test", "type": "f-cni",
      "socket": str(work / "fd.sock"), "recordDir": str(work / "cni"),
      "ipam": {"type": "host-local", "dataDir": str(work / "ipam"),
               "ranges": [[{"subnet": PODCIDR}]]}}

  def run(self, cmd, pod, conf=None):
    env = {"CNI_COMMAND": cmd, "CNI_CONTAINERID": f"cid-{pod}",
           "CNI_NETNS": f"/run/netns/fcni-{pod}", "CNI_IFNAME": "eth0",
           "CNI_PATH": "/opt/cni/bin",
           "CNI_ARGS": f"K8S_POD_NAMESPACE=web;K8S_POD_NAME={pod}",
           "PATH": os.environ.get("PATH", "")}
    r = subprocess.run(["ip", "netns", "exec", NODE, str(FCNI)],
                       input=json.dumps(conf or self.conf), env=env,
                       text=True, capture_output=True, check=False)
    out = json.loads(r.stdout) if r.stdout.strip() else {}
    return r.returncode, out

class Fd:
  """fd in the node namespace."""

  def __init__(self, work):
    self.work = work
    self.proc = None

  def start(self, seconds=30):
    path = self.work / "fd.log"
    offset = path.stat().st_size if path.exists() else 0
    log = open(path, "a")
    self.proc = subprocess.Popen(
      ["ip", "netns", "exec", NODE, str(FD), "-c", str(self.work / "fd.yaml"),
       "-s", f"ipc://{self.work}/fd.sock", "--pin-path",
       str(self.work / "bpffs" / "f"), "--bundle-dir",
       str(self.work / "bundles"), "run"], stdout=log,
      stderr=subprocess.STDOUT)
    deadline = time.time() + seconds
    while time.time() < deadline and self.proc.poll() is None:
      if "Engine running" in path.read_text()[offset:]:
        return True
      time.sleep(0.1)
    return False

  def stop(self):
    if self.proc and self.proc.poll() is None:
      self.proc.send_signal(signal.SIGTERM)
      try:
        self.proc.wait(timeout=20)
      except subprocess.TimeoutExpired:
        self.proc.kill()
        self.proc.wait()

  def reloads(self):
    return (self.work / "fd.log").read_text().count("reload: ok version=")

def build_node():
  """The node, its uplink, and forwarding without reverse-path checks."""
  for ns in (NODE, UPLINK):
    sh("ip", "netns", "add", ns)
    sh("ip", "-n", ns, "link", "set", "lo", "up")
  sh("ip", "link", "add", "eth0", "netns", NODE, "type", "veth", "peer",
     "name", "up1", "netns", UPLINK)
  sh("ip", "-n", NODE, "addr", "add", f"{NODE_IP}/24", "dev", "eth0")
  sh("ip", "-n", UPLINK, "addr", "add", "192.0.2.2/24", "dev", "up1")
  sh("ip", "-n", NODE, "link", "set", "eth0", "up")
  sh("ip", "-n", UPLINK, "link", "set", "up1", "up")
  sh("ip", "-n", NODE, "route", "add", "default", "via", "192.0.2.2")
  for key in ("all", "default"):
    sh("ip", "netns", "exec", NODE, "sysctl", "-qw",
       f"net.ipv4.conf.{key}.rp_filter=0")

def disable_ipv6(ns, ifname):
  """`ifname`'s disable_ipv6 in `ns`, or "" when unreadable."""
  return sh("ip", "netns", "exec", ns, "cat",
            f"/proc/sys/net/ipv6/conf/{ifname}/disable_ipv6",
            check=False).stdout.strip()

def add_pod_ns(pod):
  sh("ip", "netns", "add", f"fcni-{pod}")

def start_server(pod):
  return subprocess.Popen(["ip", "netns", "exec", f"fcni-{pod}",
                           sys.executable, "-c", SERVER],
                          stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)

class World:
  """The cluster model the agent translates, and the agent's pieces."""

  def __init__(self, work):
    self.work = work
    self.cluster = model.Cluster()
    self.cluster.nodes["n1"] = model.Node("n1", (NODE_IP,), PODCIDR)
    self.cluster.namespaces["web"] = model.Namespace(
      "web", {"kubernetes.io/metadata.name": "web"})
    # No socket-level Services: fd would attach its cgroup programs to
    # the root cgroup of the machine running the test.
    self.config = translate.Config(node_name="n1",
                                   table_dir=str(work / "tables"),
                                   sockets=False)
    self.paths = reconcile.Paths(state_dir=str(work / "agent"),
                                 compiled_dir=str(work / "bundles"),
                                 record_dir=str(work / "cni"))
    self.alloc = ids.Allocator(str(work / "agent" / "identities.json"))
    self.fd = fdctl.FdClient(str(work / "fd.sock"))
    self.rec = reconcile.Reconciler(self.fd, self.config, self.paths,
                                    fwl=str(work / "fwl"))

  def pod(self, name, app, ip):
    self.cluster.pods[f"web/{name}"] = model.Pod(
      "web", name, labels={"app": app}, ip=ip, node="n1", phase="Running")

  def link_exists(self, name):
    return sh("ip", "-n", NODE, "link", "show", name,
              check=False).returncode == 0

  def sync(self):
    records = reconcile.read_records(self.paths.record_dir)
    extra = {f"{r['namespace']}/{r['pod']}": r["address"]
             for r in records.values()}
    plan = translate.translate(self.cluster, self.alloc, self.config, extra)
    return plan, self.rec.sync(plan, records, self.link_exists)

BE_FROM_FE = model.Policy("web", "be-from-fe", {
  "podSelector": {"matchLabels": {"app": "be"}},
  "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "fe"}}}],
               "ports": [{"protocol": "TCP", "port": 80}]}]})

NO_POD_IPBLOCK = model.Policy("web", "no-pod", {
  "podSelector": {"matchLabels": {"app": "nobody"}},
  "egress": [{"to": [{"ipBlock": {"cidr": "198.51.100.0/24"}}]}]})

def check_ipv6_only(cni, world, work, results):
  """Check 8: f-cni with one range set, of IPv6."""
  conf6 = dict(cni.conf, ipam=dict(cni.conf["ipam"],
                                   ranges=[[{"subnet": PODCIDR6}]]))
  code, res = cni.run("ADD", "v6", conf6)
  ips = [i["address"] for i in res.get("ips", [])]
  addr6 = ips[0].split("/")[0] if code == 0 and ips else ""
  host = res.get("interfaces", [{}])[0].get("name", "")
  pod4 = sh("ip", "-4", "-n", "fcni-v6", "addr", "show", "dev",
            "eth0").stdout.strip()
  pod6 = sh("ip", "-6", "-n", "fcni-v6", "addr", "show", "dev",
            "eth0").stdout
  neigh = sh("ip", "-6", "-n", "fcni-v6", "neigh", "show", "fe80::1").stdout
  route = sh("ip", "-6", "-n", "fcni-v6", "route", "show",
             "default").stdout
  node_route = sh("ip", "-6", "-n", NODE, "route", "show", f"{addr6}/128",
                  check=False).stdout if addr6 else ""
  node_neigh = sh("ip", "-6", "-n", NODE, "neigh", "show", addr6,
                  check=False).stdout if addr6 else ""
  # A pod with IPv6 keeps it on at both ends.
  on6 = (disable_ipv6("fcni-v6", "eth0"), disable_ipv6(NODE, host))
  listed = {r["endpoint"]: r for r in
            world.fd.endpoint_list().get("endpoints", [])}
  attached = listed.get(host, {}).get("addrs")
  try:
    record = json.loads((work / "cni" / f"{host}.json").read_text())
  except (OSError, ValueError):
    record = {}
  chk, chk_out = cni.run("CHECK", "v6", dict(conf6, prevResult=res))
  del_code, _ = cni.run("DEL", "v6", conf6)
  gone = not world.link_exists(host)
  freed = not (work / "ipam" / "f-test" / addr6).exists()
  detached = host not in {r["endpoint"] for r in
                          world.fd.endpoint_list()["endpoints"]}
  results["8. IPv6-only: ADD, CHECK and DEL with no IPv4"] = (
    code == 0 and len(ips) == 1 and ips[0].endswith("/128")
    and addr6.startswith("fd00:10:244:7:") and not pod4
    and f"{addr6}/128" in pod6 and "PERMANENT" in neigh
    and "via fe80::1" in route and f"dev {host}" in node_route
    and "PERMANENT" in node_neigh and attached == [addr6]
    and "address" not in record and record.get("address6") == addr6
    and on6 == ("0", "0") and chk == 0 and del_code == 0 and gone
    and freed and detached,
    f"add={code} ips={ips} pod4={pod4!r} neigh={neigh.strip()!r} "
    f"default={route.strip()!r} node_route={node_route.strip()!r} "
    f"node_neigh={node_neigh.strip()!r} fd_addrs={attached} "
    f"record={sorted(record)} disable_ipv6={on6} "
    f"check={chk} {chk_out.get('msg', '')} "
    f"del={del_code} veth_gone={gone} freed={freed} detached={detached}")

def run(results):
  """Every check, into `results` as {name: (ok, detail)}."""
  work = pathlib.Path(tempfile.mkdtemp(prefix="fcni-"))
  fd = Fd(work)
  servers = []
  pods = ("fe", "be", "other", "fe2", "v6")
  try:
    build_node()
    for p in pods:
      add_pod_ns(p)
    (work / "bpffs").mkdir()
    sh("mount", "-t", "bpf", "bpf", work / "bpffs")
    (work / "bundles").mkdir()
    wrapper = work / "fwl"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.join(FWL) + ' "$@"\n')
    wrapper.chmod(0o755)
    (work / "fd.yaml").write_text(
      "watch:\n  enabled: false\n"
      f"  source: {work}/unused.fw\n"
      f"  compiled_dir: {work}/bundles\n")
    world = World(work)
    cni = Cni(work)

    # 0. Bootstrap, then fd.
    empty = translate.translate(model.Cluster(), ids.Allocator(),
                                world.config)
    staged = world.rec.bootstrap(empty)
    up = fd.start()
    world.rec.adopt()
    results["0. bootstrap staged, fd boots it, the agent adopts it"] = (
      staged and up and world.rec.loaded is not None,
      f"staged={staged} fd_up={up} adopted={world.rec.loaded}")

    # 1. ADD.
    adds = {p: cni.run("ADD", p) for p in ("fe", "be", "other")}
    addrs = {p: r[1]["ips"][0]["address"].split("/")[0]
             for p, r in adds.items() if r[0] == 0}
    listed = {r["endpoint"]: r
              for r in world.fd.endpoint_list().get("endpoints", [])}
    inits = [r["ident"] for r in listed.values()]
    neigh = sh("ip", "-n", "fcni-fe", "neigh", "show", "169.254.1.1").stdout
    route = sh("ip", "-n", "fcni-fe", "route", "show", "default").stdout
    host_route = sh("ip", "-n", NODE, "route", "get",
                    addrs.get("be", "0.0.0.0")).stdout
    # An IPv4 pod's veth: IPv6 off at both ends, so no link-local
    # address; the node's other interfaces as they were.
    fe_host = adds["fe"][1].get("interfaces", [{}])[0].get("name", "")
    no6 = {"pod": disable_ipv6("fcni-fe", "eth0"),
           "host": disable_ipv6(NODE, fe_host),
           "uplink": disable_ipv6(NODE, "eth0"),
           "all": disable_ipv6(NODE, "all")}
    fe_addrs6 = sh("ip", "-6", "-n", "fcni-fe", "addr", "show", "dev",
                   "eth0").stdout.strip()
    servers = [start_server(p) for p in ("fe", "be", "other")]
    # The agent's first pass: the node's own address is `host` now, and
    # the pods, unknown to the API so far, stay `init`.
    world.sync()
    time.sleep(0.5)
    node_reach = sh("ip", "netns", "exec", NODE, sys.executable, "-c",
                    "import socket;socket.create_connection(("
                    f"'{addrs.get('be')}', 80), timeout=1).close()",
                    check=False).returncode == 0
    pod_reach = connects("fcni-fe", addrs.get("be"), 80)
    results["1. ADD: address, routes, neighbour, endpoint as init"] = (
      len(addrs) == 3 and all(a.startswith("10.244.7.") for a in
                              addrs.values())
      and len(listed) == 3 and inits == [ids.INIT] * 3
      and "PERMANENT" in neigh and "169.254.1.1" in route
      and "dev f" in host_route and node_reach and not pod_reach
      and no6 == {"pod": "1", "host": "1", "uplink": "0", "all": "0"}
      and not fe_addrs6,
      f"addrs={addrs} idents={inits} neigh={neigh.strip()!r} "
      f"disable_ipv6={no6} fe_addrs6={fe_addrs6!r} "
      f"default={route.strip()!r} node->be={node_reach} "
      f"fe->be(init)={pod_reach}")

    # 2. The agent relabels from the records.
    for p, app in (("fe", "fe"), ("be", "be"), ("other", "other")):
      world.pod(p, app, addrs[p])
    _plan, s2 = world.sync()
    relabelled = {r["endpoint"]: r["ident"]
                  for r in world.fd.endpoint_list()["endpoints"]}
    ok2 = connects("fcni-fe", addrs["be"], 80)
    results["2. relabelled from f-cni's records: pod -> pod connects"] = (
      s2["relabels"] == 3 and ids.INIT not in relabelled.values() and ok2,
      f"stats={s2} idents={relabelled} fe->be={ok2}")

    # 3. A policy: table writes, no compile.
    reloads = fd.reloads()
    world.cluster.policies["web/be-from-fe"] = BE_FROM_FE
    _plan, s3 = world.sync()
    fe80 = connects("fcni-fe", addrs["be"], 80)
    fe81 = connects("fcni-fe", addrs["be"], 81)
    other80 = connects("fcni-other", addrs["be"], 80)
    be_out = connects("fcni-be", addrs["other"], 80)
    results["3. a NetworkPolicy is table writes, no compile, enforced"] = (
      not s3["compiled"] and fd.reloads() == reloads and s3["in_force"]
      and s3["entries"] > 0 and fe80
      and not fe81 and not other80 and be_out,
      f"compiled={s3['compiled']} reloads +{fd.reloads() - reloads} "
      f"fe->be:80={fe80} fe->be:81={fe81} other->be:80={other80} "
      f"be->other:80={be_out}")

    # 4. Churn: a new fe pod, no compile.
    reloads = fd.reloads()
    compiles = world.rec.compiles
    code, res = cni.run("ADD", "fe2")
    fe2 = res["ips"][0]["address"].split("/")[0] if code == 0 else ""
    world.pod("fe2", "fe", fe2)
    _plan, s4 = world.sync()
    fe2_80 = connects("fcni-fe2", addrs["be"], 80)
    host = cni_host = res.get("interfaces", [{}])[0].get("name", "")
    del_code, _ = cni.run("DEL", "fe2")
    gone = not world.link_exists(cni_host)
    freed = not (work / "ipam" / "f-test" / fe2).exists()
    detached = host not in {r["endpoint"] for r in
                            world.fd.endpoint_list()["endpoints"]}
    del_again, _ = cni.run("DEL", "fe2")
    del world.cluster.pods["web/fe2"]
    world.sync()
    results["4. a new pod is table writes, no compile; DEL is clean"] = (
      code == 0 and not s4["compiled"] and world.rec.compiles == compiles
      and fd.reloads() == reloads and fe2_80 and del_code == 0 and gone
      and freed and detached and del_again == 0,
      f"add={code} stats={s4} fe2->be:80={fe2_80} del={del_code} "
      f"veth_gone={gone} freed={freed} detached={detached} "
      f"del_again={del_again} reloads +{fd.reloads() - reloads}")

    # 5. CHECK, STATUS, VERSION.
    check_conf = dict(cni.conf, prevResult=adds["fe"][1])
    chk, _ = cni.run("CHECK", "fe", check_conf)
    status, _ = cni.run("STATUS", "fe")
    ver, vout = cni.run("VERSION", "fe")
    sh("ip", "-n", "fcni-fe", "addr", "flush", "dev", "eth0")
    chk_bad, bad_out = cni.run("CHECK", "fe", check_conf)
    results["5. CHECK, STATUS and VERSION"] = (
      chk == 0 and status == 0 and ver == 0
      and "1.1.0" in vout.get("supportedVersions", [])
      and chk_bad != 0 and bad_out.get("code") == 102,
      f"check={chk} status={status} version={ver} "
      f"check_after_flush={chk_bad} {bad_out.get('msg')}")
    # Put fe back as it was: DEL and ADD again (same address, by id).
    cni.run("DEL", "fe")
    cni.run("ADD", "fe")
    world.sync()

    # 6. fd stopped and started: the agent re-attaches. The bundle the
    # agent loaded at runtime is the last-known-good, so the bootstrap of
    # a new pod leaves it (and its tables) alone. A policy with the
    # cluster's first ipBlock, selecting no pod, changes the policy text:
    # a compile, loaded into the running fd.
    world.cluster.policies["web/no-pod"] = NO_POD_IPBLOCK
    _plan, s6 = world.sync()
    bundles = work / "bundles"
    current = os.path.realpath(bundles / "current")
    lkg = os.path.realpath(bundles / "last-known-good")
    fd.stop()
    kept = not reconcile.Reconciler(
      world.fd, world.config, world.paths,
      fwl=str(work / "fwl")).bootstrap(empty)
    restarted = fd.start()
    before = len(world.fd.endpoint_list().get("endpoints", []))
    world.sync()
    after = len(world.fd.endpoint_list().get("endpoints", []))
    fe80 = connects("fcni-fe", addrs["be"], 80)
    other80 = connects("fcni-other", addrs["be"], 80)
    results["6. after an fd restart the agent re-attaches"] = (
      restarted and before == 0 and after == 3 and fe80 and not other80
      and s6["compiled"] and lkg == current and kept,
      f"restarted={restarted} endpoints before={before} after={after} "
      f"fe->be:80={fe80} other->be:80={other80} "
      f"compiled at runtime={s6['compiled']} "
      f"last-known-good={os.path.basename(lkg)} "
      f"current={os.path.basename(current)} bootstrap kept it={kept}")

    # 7. The policy deleted: table writes, traffic restored.
    reloads = fd.reloads()
    del world.cluster.policies["web/be-from-fe"]
    _plan, s7 = world.sync()
    other80 = connects("fcni-other", addrs["be"], 80)
    results["7. deleting the policy is table writes and restores traffic"] = (
      not s7["compiled"] and fd.reloads() == reloads and other80,
      f"compiled={s7['compiled']} reloads +{fd.reloads() - reloads} "
      f"other->be:80={other80}")

    # 8. An IPv6-only node's ADD, CHECK and DEL, against the real fd. Last:
    # the World's sync reads every record's IPv4 address.
    check_ipv6_only(cni, world, work, results)
  except Exception:  # noqa: BLE001 - report what ran, then the cause
    traceback.print_exc()
    log = work / "fd.log"
    if log.exists():
      print("".join(log.read_text().splitlines(True)[-30:]))
  finally:
    for s in servers:
      s.kill()
    fd.stop()
    sh("umount", work / "bpffs", check=False)
    for ns in [NODE, UPLINK] + [f"fcni-{p}" for p in pods]:
      sh("ip", "netns", "del", ns, check=False)
    shutil.rmtree(work, ignore_errors=True)

def main():
  """Parse arguments, check for root, run, print a verdict per check."""
  global FD, FCNI, FWL
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd")
  ap.add_argument("--f-cni", default="build/f-cni")
  ap.add_argument("--fwl", default=shutil.which("fwl") or "fwl",
                  help="the compiler, as a command; split like a shell "
                       "word list")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("needs root", file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  FCNI = pathlib.Path(args.f_cni).resolve()
  FWL = shlex.split(args.fwl)
  if RECORD.exists():
    print(f"{RECORD} exists: another fd's endpoints; refusing to run",
          file=sys.stderr)
    return 2
  pins_existed = PINS.exists()
  results = {}
  try:
    run(results)
  finally:
    if PINS.exists() and not pins_existed:
      PINS.unlink()
    if RECORD.exists():
      RECORD.unlink()
  ok = len(results) == 9
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
