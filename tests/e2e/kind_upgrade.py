#!/usr/bin/env python3
"""A rolling upgrade from a released f to the images under test, under load.

Creates a dual-stack two-node kind cluster with no CNI and no
kube-proxy, deploys the released manifest (`git show
v<from>:deploy/k8s/f-cni.yaml`) with the released images, which the
nodes pull, and then:

  1. a streaming backend on the worker behind a dual-stack NodePort
     (`externalTrafficPolicy: Cluster`), and a NetworkPolicy admitting
     only role=client pods and kind's network to it;
  2. streams, a line every 0.1 s each, plus a new connection every
     0.5 s per target: from a client pod on the control-plane node to
     the ClusterIP and to the backend pod's address in each family (the
     pod's address at a port of its own, DIRECT_PORT: see there), and
     from a container on kind's network that is no node to the
     control-plane node's NodePort in each family; a role=other pod
     probes the same targets, which the NetworkPolicy must refuse
     throughout;
  3. conntrack's half-closed connections: a client pod under a deny-all
     ingress policy whose server half-closes the connection. `control`
     goes quiet for --idle s on the old release and then sends 8 MiB
     (informational: 0.11.0 reaped such an entry 10 s after the FIN and
     the send stalled). `span` is half-closed on the old release, kept
     alive by a byte a second through the upgrade, then goes quiet for
     --idle s on the new one and sends 8 MiB: the entry the old release
     made must survive;
  4. the upgrade: this tree's deploy/k8s/f-cni.yaml with --image and
     --compiler-image applied, the roll timed, --settle s more of
     streams;
  5. a Service made after the upgrade answers in both families; with
     `--encryption wireguard`, every node publishes
     `f.einheit.dev/wireguard-handoff: on` and 30 s of the worker's
     eth0 (captured in its network namespace) carry WireGuard datagrams
     and no stream payload in the clear.

Each check prints PASS or FAIL; the full analysis is written to
<work>/summary.json. Exit status 0 only when every check passed.

Never touches the machine's own network: everything runs inside kind's
node containers and on kind's docker network. `--delete` removes the
cluster and the outside container at the end.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_conformance as kc  # noqa: E402

REPO = base.REPO
NS = "upgrade"
MARK = "UPGREPLY"
CAPTURE_IMAGE = "alpine:3.20"
RELEASED = "ghcr.io/einheitdev/{name}:{version}"
LOCAL = "docker.io/library/"
WG_PORT = 51871
# The backend's port behind the Service, and the one the client reaches
# the pod's own address at. They differ on purpose: the client's kernel
# reuses an ephemeral port for different destinations, so with one
# port a new connection to the pod's address from the port a ClusterIP
# stream holds is, as the backend sees it, that stream's 4-tuple. The
# release this upgrades from (0.12 and earlier) gives the tuple to the
# direct flow, the backend's challenge ACK draws the client's RST, and
# the stream dies in silence (docs/kubernetes-internals.md, "A 4-tuple
# two flows would share"; later releases give the direct flow another
# source port). A probe every 0.5 s walks the ports past the stream's in
# about 25 minutes, so a run met it now and then, in either family.
SERVICE_PORT = 8080
DIRECT_PORT = 8081

SERVER = r"""
import socket, sys, threading, time
def serve(c):
  seq = 0
  try:
    while True:
      c.sendall(b"UPGREPLY-%08d-%s\n" % (seq, b"x" * 40))
      seq += 1
      time.sleep(0.1)
  except OSError:
    pass
def listen(port):
  s = socket.create_server(("::", port), family=socket.AF_INET6,
                           dualstack_ipv6=True, backlog=128)
  while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
for port in sys.argv[1:]:
  threading.Thread(target=listen, args=(int(port),), daemon=True).start()
while True:
  time.sleep(60)
"""

# argv: stream|probe LABEL,HOST,PORT ...; one JSON event per line.
CLIENT = r"""
import json, socket, sys, threading, time
lock = threading.Lock()
def log(**kw):
  kw["t"] = time.time()
  with lock:
    print(json.dumps(kw), flush=True)
def stream(label, host, port):
  while True:
    try:
      c = socket.create_connection((host, port), timeout=3)
      c.settimeout(3)
      log(ev="connect", label=label)
      f = c.makefile("rb")
      while True:
        line = f.readline()
        if not line:
          raise OSError("closed")
        log(ev="line", label=label, seq=int(line.split(b"-")[1]))
    except (OSError, ValueError) as e:
      log(ev="drop", label=label, err=str(e))
      time.sleep(0.5)
def probe(label, host, port):
  while True:
    t0 = time.time()
    try:
      c = socket.create_connection((host, port), timeout=2)
      c.settimeout(2)
      ok = c.recv(64).startswith(b"UPGREPLY")
      c.close()
      log(ev="probe", label=label, ok=ok, dt=time.time() - t0)
    except OSError as e:
      log(ev="probe", label=label, ok=False, err=str(e))
    time.sleep(max(0, 0.5 - (time.time() - t0)))
mode = sys.argv[1]
for spec in sys.argv[2:]:
  label, host, port = spec.rsplit(",", 2)
  fns = (probe,) if mode == "probe" else (stream, probe)
  for fn in fns:
    threading.Thread(target=fn, args=(label, host, int(port)),
                     daemon=True).start()
while True:
  time.sleep(60)
"""

HC_SERVER = r"""
import socket, threading
def serve(c, a):
  buf = b""
  while not buf.endswith(b"\n"):
    buf += c.recv(64)
  c.sendall(b"bye\n")
  c.shutdown(socket.SHUT_WR)
  print("half closed", a, flush=True)
  n = 0
  while True:
    d = c.recv(65536)
    if not d:
      break
    n += len(d)
  print("received", n, "from", a, flush=True)
  c.close()
s = socket.create_server(("0.0.0.0", 9090), backlog=8)
while True:
  c, a = s.accept()
  threading.Thread(target=serve, args=(c, a), daemon=True).start()
"""

# argv: HOST IDLE [TRICKLE-UNTIL-FILE]; exits 1 when the send stalls.
HC_CLIENT = r"""
import os, socket, sys, time
host, idle = sys.argv[1], int(sys.argv[2])
until = sys.argv[3] if len(sys.argv) > 3 else ""
c = socket.create_connection((host, 9090), timeout=30)
c.sendall(b"hello\n")
got = b""
while True:
  d = c.recv(64)
  if not d:
    break
  got += d
print(time.time(), "answer", got, "and EOF: half closed by the server",
      flush=True)
if until:
  n = 0
  while not os.path.exists(until):
    c.sendall(b".")
    n += 1
    time.sleep(1)
  print(time.time(), "trickled", n, "bytes; now quiet", flush=True)
time.sleep(idle)
c.settimeout(30)
t = time.time()
try:
  c.sendall(b"x" * (8 << 20))
  c.shutdown(socket.SHUT_WR)
  print(time.time(), "SENT 8 MiB after", idle, "s idle in",
        round(time.time() - t, 2), "s", flush=True)
except Exception as e:
  print(time.time(), "STALLED after", idle, "s idle:", repr(e), flush=True)
  sys.exit(1)
"""

def release_images(version):
  """The released runtime and compiler images of `version`."""
  return (RELEASED.format(name="f", version=version),
          RELEASED.format(name="f-compiler", version=version))

def local_names(*images):
  """The images kind must load, by the names docker knows them: a local
  build is `docker.io/library/<name>`; anything else the nodes pull
  (kind's import refuses an image pulled with its attestations)."""
  return [i[len(LOCAL):] for i in images if i.startswith(LOCAL)]

def manifest_at(ref):
  """deploy/k8s/f-cni.yaml at git `ref`, or this tree's for ''."""
  if not ref:
    return (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  return subprocess.run(
    ["git", "-C", str(REPO), "show", f"{ref}:deploy/k8s/f-cni.yaml"],
    capture_output=True, text=True, check=True).stdout

def configure(text, image, compiler, api, routing="native",
              encryption="none"):
  """The manifest with the images and kind's settings: the API seed,
  NodePorts, the routing and the encryption."""
  text = re.sub(r"ghcr\.io/einheitdev/f:\S+", image, text)
  text = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+", compiler, text)
  anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
  if anchor not in text:
    raise ValueError("the manifest has no f-cni-config ConfigMap")
  extra = (f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'
           f"  routing: {routing}\n")
  if encryption != "none":
    extra += f"  encryption: {encryption}\n"
  return text.replace(anchor, anchor + extra, 1)

def node(args, role):
  """The node (and docker container) of a role."""
  return f"{args.name}-{role}"

def addresses(run, name):
  """A node's InternalIPs by family (4, 6)."""
  n = run.kj("get", "node", name)
  return {6 if ":" in a["address"] else 4: a["address"]
          for a in n["status"]["addresses"] if a["type"] == "InternalIP"}

def apply(run, *docs):
  """kubectl apply of objects."""
  run.k("apply", "-f", "-", stdin=json.dumps(
    {"apiVersion": "v1", "kind": "List", "items": list(docs)}))

def create(run, args, work, dual_stack):
  """A kind cluster with no CNI and no kube-proxy."""
  (work / "kind.yaml").write_text(kc.kind_config(None,
                                                 dual_stack=dual_stack))
  run.sh(args.kind, "create", "cluster", "--name", args.name, "--config",
         work / "kind.yaml", "--kubeconfig", work / "kubeconfig")

def install(run, args, text, image, compiler):
  """Apply a manifest with these images and settings; wait for it."""
  api = addresses(run, node(args, "control-plane"))[4]
  run.k("apply", "-f", "-", stdin=configure(
    text, image, compiler, api, args.routing, args.encryption))
  run.k("taint", "nodes", "--all", "node-role.kubernetes.io/control-plane-",
        check=False)
  rolled(run)

def rolled(run):
  """f rolled out, every node Ready, CoreDNS up."""
  run.k("-n", "kube-system", "rollout", "status", "daemonset/f",
        "--timeout=900s")
  run.k("wait", "--for=condition=Ready", "node", "--all", "--timeout=300s")
  run.k("-n", "kube-system", "rollout", "status", "deployment/coredns",
        "--timeout=300s")

def pod(name, node_name, image, code, argv, labels, ns=NS):
  """A python pod pinned to a node."""
  return {"apiVersion": "v1", "kind": "Pod",
          "metadata": {"name": name, "namespace": ns, "labels": labels},
          "spec": {"nodeName": node_name, "restartPolicy": "Never",
                   "terminationGracePeriodSeconds": 1,
                   "tolerations": [{"operator": "Exists"}],
                   "containers": [{"name": "c", "image": image,
                                   "command": ["python3", "-u", "-c", code,
                                               *argv]}]}}

def kind_subnets(run):
  """The kind docker network's subnets."""
  info = json.loads(run.sh("docker", "network", "inspect", "kind",
                           quiet=True))
  return [c["Subnet"] for c in info[0]["IPAM"]["Config"]]

def family(address):
  """4 or 6."""
  return 6 if ":" in address else 4

def stream_targets(cluster_ips, pod_ips):
  """The client's targets, LABEL,HOST,PORT: each ClusterIP at the
  Service port, each of the backend's addresses at DIRECT_PORT."""
  return ([f"clusterip-v{family(a)},{a},80" for a in cluster_ips]
          + [f"pod-v{family(a)},{a},{DIRECT_PORT}" for a in pod_ips])

def workload(run, args):
  """The backend, the policies, the streams; the half-close server's
  address."""
  cp, wk = node(args, "control-plane"), node(args, "worker")
  py = args.python_image
  apply(run, {"apiVersion": "v1", "kind": "Namespace",
              "metadata": {"name": NS}})
  ipblocks = [{"ipBlock": {"cidr": s}} for s in kind_subnets(run)]
  apply(
    run,
    pod("backend", wk, py, SERVER, [str(SERVICE_PORT), str(DIRECT_PORT)],
        {"app": "backend"}),
    pod("hc-server", wk, py, HC_SERVER, [], {"app": "hc"}),
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "backend", "namespace": NS},
     "spec": {"type": "NodePort", "externalTrafficPolicy": "Cluster",
              "ipFamilyPolicy": "RequireDualStack",
              "ipFamilies": ["IPv4", "IPv6"],
              "selector": {"app": "backend"},
              "ports": [{"port": 80, "targetPort": SERVICE_PORT}]}},
    {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
     "metadata": {"name": "backend-in", "namespace": NS},
     "spec": {"podSelector": {"matchLabels": {"app": "backend"}},
              "policyTypes": ["Ingress"],
              "ingress": [{"from": [{"podSelector": {"matchLabels": {
                "role": "client"}}}, *ipblocks]}]}},
    {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
     "metadata": {"name": "hc-client-deny", "namespace": NS},
     "spec": {"podSelector": {"matchLabels": {"role": "hc"}},
              "policyTypes": ["Ingress"]}})
  run.k("-n", NS, "wait", "--for=condition=Ready", "pod/backend",
        "pod/hc-server", "--timeout=300s")
  be = run.kj("-n", NS, "get", "pod", "backend")["status"]["podIPs"]
  svc = run.kj("-n", NS, "get", "svc", "backend")["spec"]
  targets = stream_targets(svc["clusterIPs"], [p["ip"] for p in be])
  apply(run,
        pod("client", cp, py, CLIENT, ["stream", *targets],
            {"role": "client"}),
        pod("denied", cp, py, CLIENT, ["probe", *targets],
            {"role": "other"}))
  run.k("-n", NS, "wait", "--for=condition=Ready", "pod/client",
        "pod/denied", "--timeout=300s")
  port = svc["ports"][0]["nodePort"]
  specs = [f"nodeport-v{f},{a},{port}" for f, a in
           sorted(addresses(run, cp).items())]
  outside = f"{args.name}-outside"
  run.sh("docker", "rm", "-f", outside, check=False, quiet=True)
  run.sh("docker", "run", "-d", "--name", outside, "--network", "kind", py,
         "python3", "-u", "-c", CLIENT, "stream", *specs, quiet=True)
  return run.kj("-n", NS, "get", "pod", "hc-server")["status"]["podIP"]

def events(text):
  """The JSON events of a client's log, in order."""
  out = []
  for line in text.splitlines():
    if line.startswith("{"):
      try:
        out.append(json.loads(line))
      except ValueError:
        continue
  return out

def stream_report(evs, t_start, now, lead=30):
  """Per stream label, from `lead` s before the roll on: the longest
  pause between two lines and when it began (s after the roll's
  start), the connections dropped, and the new connections from the
  roll on and how many failed."""
  out = {}
  for label in sorted({e["label"] for e in evs if "label" in e}):
    mine = [e for e in evs if e.get("label") == label]
    lines = [e["t"] for e in mine if e["ev"] == "line"
             and e["t"] >= t_start - lead]
    gaps = [(b - a, a) for a, b in zip(lines, lines[1:])]
    if lines:
      gaps.append((now - lines[-1], lines[-1]))
    worst = max(gaps) if gaps else (None, None)
    probes = [e for e in mine if e["ev"] == "probe" and e["t"] >= t_start]
    failed = [e for e in probes if not e.get("ok")]
    out[label] = {
      "lines": len(lines),
      "longest_gap": None if worst[0] is None else round(worst[0], 2),
      "gap_at": None if worst[1] is None else round(worst[1] - t_start, 1),
      "drops": [e for e in mine if e["ev"] == "drop"
                and e["t"] >= t_start - lead],
      "probes": len(probes),
      "probes_failed": len(failed),
      "first_failures": failed[:5]}
  return out

def streams_unbroken(report, max_gap):
  """(ok, detail): no stream dropped or paused longer than `max_gap`."""
  bad = {k: v for k, v in report.items()
         if v["lines"] == 0 or v["drops"] or v["longest_gap"] is None
         or v["longest_gap"] > max_gap}
  worst = max((v["longest_gap"] or 0 for v in report.values()), default=0)
  detail = (f"{len(report)} streams, longest gap {worst} s, "
            f"{sum(len(v['drops']) for v in report.values())} drops")
  if bad:
    detail += "; broken: " + ", ".join(
      f"{k} (gap {v['longest_gap']} s at {v['gap_at']} s, "
      f"{len(v['drops'])} drops)" for k, v in sorted(bad.items()))
  return bool(report) and not bad, detail

def probes_answered(report):
  """(ok, detail): every new connection from the roll on answered."""
  failed = {k: v["probes_failed"] for k, v in report.items()
            if v["probes_failed"]}
  total = sum(v["probes"] for v in report.values())
  return (bool(report) and total > 0 and not failed,
          f"{total} new connections, failed: {failed or 'none'}")

def denied_refused(evs):
  """(ok, detail): the role=other pod's probes were all refused."""
  probes = [e for e in evs if e["ev"] == "probe"]
  admitted = [e for e in probes if e.get("ok")]
  return (bool(probes) and not admitted,
          f"{len(probes)} probes, {len(admitted)} admitted")

def parse_capture(text, wg_port=WG_PORT, mark=MARK):
  """tcpdump -A output: packets, WireGuard datagrams, stream payload
  lines in the clear, and the busiest other flows."""
  total = wg = clear = 0
  other = {}
  for line in text.splitlines():
    if re.match(r"^\d\d:\d\d:\d\d\.\d+ ", line):
      total += 1
      if f".{wg_port}" in line and "UDP" in line:
        wg += 1
      else:
        key = " ".join(line.split()[2:5]).rstrip(":")
        other[key] = other.get(key, 0) + 1
    elif mark in line:
      clear += 1
  top = sorted(other.items(), key=lambda kv: -kv[1])[:8]
  return {"packets": total, "wireguard": wg, "clear_payload_lines": clear,
          "other_top": top}

def capture(run, args, seconds):
  """The worker's eth0 for `seconds`, from inside its network
  namespace: parse_capture's counts."""
  out = run.sh("docker", "run", "--rm", "--net",
               f"container:{node(args, 'worker')}", "--cap-add", "NET_RAW",
               "--cap-add", "NET_ADMIN", CAPTURE_IMAGE, "sh", "-c",
               "apk add -q tcpdump >/dev/null && timeout "
               f"{seconds} tcpdump -i eth0 -nn -A -l 2>/dev/null; true",
               quiet=True)
  return dict(parse_capture(out), seconds=seconds)

def annotations(run):
  """Every node's f.einheit.dev annotations."""
  return {n["metadata"]["name"]: {
    k: v for k, v in n["metadata"].get("annotations", {}).items()
    if k.startswith("f.einheit.dev/")}
    for n in run.kj("get", "nodes")["items"]}

def f_images(run):
  """The images every f pod's containers run."""
  return sorted({c["image"] for p in run.kj(
    "-n", "kube-system", "get", "pods", "-l",
    "app.kubernetes.io/name=f")["items"]
    for c in p["spec"]["containers"]})

def wait_done(run, name, timeout):
  """A pod's phase once it ended, or 'Running' at the timeout."""
  end = time.time() + timeout
  while time.time() < end:
    phase = run.kj("-n", NS, "get", "pod", name)["status"]["phase"]
    if phase in ("Succeeded", "Failed"):
      return phase
    time.sleep(2)
  return "Running"

def new_service(run):
  """A Service made now: {its ClusterIP: what the client read}."""
  apply(run, {"apiVersion": "v1", "kind": "Service",
              "metadata": {"name": "after", "namespace": NS},
              "spec": {"ipFamilyPolicy": "RequireDualStack",
                       "selector": {"app": "backend"},
                       "ports": [{"port": 81,
                                  "targetPort": SERVICE_PORT}]}})
  ips = run.kj("-n", NS, "get", "svc", "after")["spec"]["clusterIPs"]
  code = ("import socket,sys;c=socket.create_connection((sys.argv[1],81),"
          "timeout=3);print(c.recv(30))")

  def answers():
    got = {ip: run.k("-n", NS, "exec", "client", "--", "python3", "-c",
                     code, ip, check=False, quiet=True).strip()
           for ip in ips}
    return got if all(MARK in v for v in got.values()) else None
  try:
    return base.wait("the new Service answering", answers, timeout=60)
  except RuntimeError:
    return {ip: run.k("-n", NS, "exec", "client", "--", "python3", "-c",
                      code, ip, check=False, quiet=True).strip()
            for ip in ips}

def scenario(run, args, work, results, summary):
  """Everything from the cluster to the analysis, into `results`."""
  old_image, old_compiler = release_images(args.from_version)
  create(run, args, work, dual_stack=True)
  install(run, args, manifest_at(f"v{args.from_version}"), old_image,
          old_compiler)
  summary["images_before"] = f_images(run)
  # Loaded now, so the roll does not wait on a load.
  refs = local_names(args.image, args.compiler_image)
  if refs:
    run.sh(args.kind, "load", "docker-image", "--name", args.name, *refs)
  hc_ip = workload(run, args)
  cp = node(args, "control-plane")
  hc = {"role": "hc"}
  apply(run,
        pod("hc-control", cp, args.python_image, HC_CLIENT,
            [hc_ip, str(args.idle)], hc),
        pod("hc-span", cp, args.python_image, HC_CLIENT,
            [hc_ip, str(args.idle), "/tmp/quiet"], hc))
  summary["hc_control"] = wait_done(run, "hc-control", args.idle + 120)
  summary["hc_control_log"] = run.k("-n", NS, "logs", "hc-control",
                                    quiet=True)
  print(f"\nhalf-closed and quiet on {args.from_version} (information): "
        f"{summary['hc_control']}\n{summary['hc_control_log']}", flush=True)
  summary["annotations_before"] = annotations(run)
  if args.encryption == "wireguard":
    summary["capture_before"] = capture(run, args, 10)
  new_image, new_compiler = args.image, args.compiler_image
  t_start = time.time()
  print(f"\nupgrade to {new_image} starts", flush=True)
  run.k("apply", "-f", "-", stdin=configure(
    manifest_at(""), new_image, new_compiler,
    addresses(run, cp)[4], args.routing, args.encryption))
  rolled(run)
  t_end = time.time()
  summary["roll_s"] = round(t_end - t_start, 1)
  print(f"upgrade done in {summary['roll_s']} s", flush=True)
  images = f_images(run)
  summary["images_after"] = images
  results["1. the roll: every f pod runs the new images"] = (
    new_image in images and set(images) <= {new_image, new_compiler},
    f"{summary['roll_s']} s from {summary['images_before']} to {images}")
  run.k("-n", NS, "exec", "hc-span", "--", "touch", "/tmp/quiet")
  summary["hc_span"] = wait_done(run, "hc-span", args.idle + 120)
  summary["hc_span_log"] = run.k("-n", NS, "logs", "hc-span", quiet=True)
  rest = args.settle - (time.time() - t_end)
  if rest > 0:
    time.sleep(rest)
  now = time.time()
  evs = events(run.k("-n", NS, "logs", "client", quiet=True)
               + run.sh("docker", "logs", f"{args.name}-outside",
                        quiet=True))
  report = stream_report(evs, t_start, now)
  summary["streams"] = report
  results["2. no stream lost its connection or paused longer than "
          f"{args.max_gap} s"] = streams_unbroken(report, args.max_gap)
  results["3. every new connection from the roll on was answered"] = (
    probes_answered(report))
  denied = events(run.k("-n", NS, "logs", "denied", quiet=True))
  results["4. the role=other pod was refused throughout"] = (
    denied_refused(denied))
  results["5. a connection half-closed on the old release, quiet on the "
          "new one, sends again"] = (
    summary["hc_span"] == "Succeeded",
    f"{summary['hc_span']}: {summary['hc_span_log'].strip()[-160:]}")
  summary["new_service"] = new_service(run)
  results["6. a Service made after the upgrade answers in both "
          "families"] = (
    len(summary["new_service"]) == 2
    and all(MARK in v for v in summary["new_service"].values()),
    json.dumps(summary["new_service"]))
  if args.encryption == "wireguard":
    after = annotations(run)
    summary["annotations_after"] = after
    cap = capture(run, args, 30)
    summary["capture_after"] = cap
    handoff = {n: a.get("f.einheit.dev/wireguard-handoff")
               for n, a in after.items()}
    results["7. WireGuard: every node hands off, the wire carries "
            "WireGuard and no stream in the clear"] = (
      all(v == "on" for v in handoff.values()) and cap["wireguard"] > 0
      and cap["clear_payload_lines"] == 0,
      f"handoff {handoff}; {cap['seconds']} s of the worker's eth0: "
      f"{cap['wireguard']} WireGuard datagrams of {cap['packets']}, "
      f"{cap['clear_payload_lines']} payload lines in the clear")

def main():
  """Create, install the old release, load, upgrade, check, report."""
  ap = argparse.ArgumentParser(
    description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--name", default="f-upgrade")
  ap.add_argument("--work", default=str(pathlib.Path(tempfile.gettempdir())
                                        / "f-upgrade"))
  ap.add_argument("--from", dest="from_version", required=True,
                  metavar="VERSION",
                  help="the released version to upgrade from, e.g. 0.11.0: "
                  "its tag's manifest and its ghcr.io images")
  ap.add_argument("--image", default="docker.io/library/f:dev",
                  help="the runtime image to upgrade to")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:dev")
  ap.add_argument("--python-image", default="python:3.13-alpine",
                  help="the test pods' and the outside client's image")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--encryption", choices=("none", "wireguard"),
                  default="none",
                  help="wireguard: also check the handoff and the wire "
                  "(the host needs the wireguard module)")
  ap.add_argument("--idle", type=int, default=75,
                  help="how long the half-closed connections stay quiet")
  ap.add_argument("--settle", type=int, default=120,
                  help="seconds of streams after the roll")
  ap.add_argument("--max-gap", type=float, default=1.0,
                  help="the longest pause a stream may have, in seconds "
                  "(each sends a line every 0.1 s)")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the outside container at "
                  "the end")
  args = ap.parse_args()
  args.kubectl = str(pathlib.Path(args.kubectl).resolve())
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results, summary = {}, {"args": vars(args)}
  try:
    scenario(run, args, work, results, summary)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
    summary["stopped"] = str(exc)
  finally:
    (work / "summary.json").write_text(json.dumps(summary, indent=1))
    if args.delete:
      run.sh("docker", "rm", "-f", f"{args.name}-outside", check=False)
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  want = 7 if args.encryption == "wireguard" else 6
  return report_results(results, want)

def report_results(results, want):
  """Print each check's PASS or FAIL; 0 when all `want` ran and passed."""
  print()
  ok = len(results) == want
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= bool(passed)
  if len(results) != want:
    print(f"FAIL  {len(results)} of {want} checks ran")
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
