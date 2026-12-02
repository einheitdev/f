#!/usr/bin/env python3
"""f as the CNI of a real cluster: kind, two nodes, no other CNI.

RELEASE_GAP_MAP.md IV-A2. Creates a kind cluster with
`disableDefaultCNI: true` (or uses one), loads the f images, deploys
deploy/k8s/f-cni.yaml, and checks, printing a transcript:

  1. every node goes Ready and every pod gets an address from its node's
     podCIDR -- CoreDNS included, which is the cluster's own proof;
  2. pods reach each other on one node and across nodes, by pod IP, by
     Service ClusterIP (translated by f, kube-proxy present but
     bypassed) and by DNS name;
  3. a NetworkPolicy -- the servers accept tcp/80 from role=frontend
     only -- takes effect: frontend still connects, `other` does not,
     on the same node and across; and it is table writes, no compile on
     any node (no `reload: ok` in fd's log; each agent's `policy: in
     force:` line says when it is in force);
  4. scaling the server Deployment up and down is NO compile on any
     node, and the new replicas are policed from their first packet;
  5. deleting the policy restores `other`, again with no compile;
  6. with the policy back: restarting every agent compiles nothing (it
     adopts the running bundle and its tables) and changes nothing;
  7. restarting every fd under `on_stop: keep`: connections probed
     throughout the restart never fail where allowed nor pass where
     denied, the new fd adopts every endpoint, and no agent has to
     re-attach one;
  8. egress through Services: `other` limited to DNS (kube-dns by
     namespace and pod selector, on 53) still resolves names through
     the DNS Service's ClusterIP but cannot reach the server Service;
     allowed the server too, it can;
  9. uninstalling (`kubectl delete -f` the manifest): every node loses
     05-f.conflist and /opt/cni/bin/f-cni, and fd detaches on its way
     out (its endpoint record and the uninstall marker are gone).

Never touches the machine's own network: everything runs inside kind's
node containers. `--delete` removes the cluster at the end.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
AGNHOST = "registry.k8s.io/e2e-test-images/agnhost:2.53"
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 10.244.0.0/16
  serviceSubnet: 10.96.0.0/16
nodes:
  - role: control-plane
  - role: worker
"""

def kind_config(node_storage=None):
  """The cluster's config; with `node_storage`, each node's containerd
  keeps its images in DIR/<role> rather than in docker's storage."""
  out = KIND_CONFIG
  if not node_storage:
    return out
  for role in ("control-plane", "worker"):
    out = out.replace(
      f"  - role: {role}\n",
      f"  - role: {role}\n    extraMounts:\n"
      f"      - hostPath: {pathlib.Path(node_storage) / role}\n"
      f"        containerPath: /var/lib/containerd\n")
  return out

POLICY = {
  "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
  "metadata": {"name": "server-from-frontend", "namespace": "demo"},
  "spec": {
    "podSelector": {"matchLabels": {"app": "server"}},
    "ingress": [{
      "from": [{"podSelector": {"matchLabels": {"role": "frontend"}}}],
      "ports": [{"protocol": "TCP", "port": 80}]}]}}

class Run:
  """kubectl / kind / docker, with a transcript."""

  def __init__(self, kind, kubectl, kubeconfig, cluster):
    self.kind = kind
    self.kubectl = kubectl
    self.kubeconfig = kubeconfig
    self.cluster = cluster

  def sh(self, *argv, check=True, quiet=False, stdin=None):
    """Run a command; returns its stdout."""
    if not quiet:
      print("$", " ".join(map(str, argv)), flush=True)
    r = subprocess.run(list(map(str, argv)), capture_output=True,
                       text=True, input=stdin, check=False,
                       env=self.env())
    if check and r.returncode != 0:
      raise RuntimeError(f"{argv[0]} failed ({r.returncode}): "
                         f"{r.stderr.strip()[-800:]}")
    return r.stdout

  def env(self):
    """kubectl's and kind's environment: their caches in the work dir."""
    return {"KUBECONFIG": str(self.kubeconfig),
            "HOME": str(self.kubeconfig.parent),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}

  def k(self, *argv, **kw):
    """kubectl."""
    return self.sh(self.kubectl, *argv, **kw)

  def kj(self, *argv):
    """kubectl ... -o json, parsed."""
    return json.loads(self.k(*argv, "-o", "json", quiet=True))

def wait(what, fn, timeout=180, every=2):
  """Poll `fn` until it returns truthy; that value."""
  deadline = time.time() + timeout
  last = None
  while time.time() < deadline:
    last = fn()
    if last:
      return last
    time.sleep(every)
  raise RuntimeError(f"timed out waiting for {what} (last: {last!r})")

def pods(run, ns, selector=None):
  """Running pods: name -> (ip, node)."""
  args = ["get", "pods", "-n", ns]
  if selector:
    args += ["-l", selector]
  out = {}
  for p in run.kj(*args)["items"]:
    st = p.get("status", {})
    if st.get("phase") == "Running" and st.get("podIP") and all(
        c.get("ready") for c in st.get("containerStatuses", [])):
      if p["metadata"].get("deletionTimestamp"):
        continue
      out[p["metadata"]["name"]] = (st["podIP"], p["spec"]["nodeName"])
  return out

def connect(run, client, target, port=80):
  """(connected, agnhost's error class) from pod demo/<client>."""
  r = subprocess.run([run.kubectl, "exec", "-n", "demo", client, "--",
                      "/agnhost", "connect", f"{target}:{port}",
                      "--timeout=2s"], capture_output=True, text=True,
                     env=run.env(), check=False)
  words = (r.stdout + r.stderr).split()
  return r.returncode == 0, words[0] if words else ""

def connects(run, client, target, port=80):
  """Whether pod demo/<client> opens a TCP connection to target:port."""
  return connect(run, client, target, port)[0]

def reloads(run):
  """fd's `reload: ok` count per node."""
  out = {}
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    log = run.k("logs", "-n", "kube-system", p["metadata"]["name"], "-c",
                "fd", quiet=True)
    out[p["spec"]["nodeName"]] = log.count("reload: ok version=")
  return out

def in_force(run):
  """The agent's `policy: in force:` count per node: a changed set of
  NetworkPolicies in force, which is table writes and no compile (what
  a NetworkPolicy change was before policy tables: `reloads`)."""
  return {n: sum(1 for line in agent_lines(run, "policy: in force:")
                 if line.startswith(f"{n}: "))
          for n in reloads(run)}

def agent_lines(run, needle):
  """Agent log lines containing `needle`, every node."""
  lines = []
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    log = run.k("logs", "-n", "kube-system", p["metadata"]["name"], "-c",
                "agent", quiet=True)
    lines += [f"{p['spec']['nodeName']}: {line}"
              for line in log.splitlines() if needle in line]
  return lines

def workloads(nodes):
  """The demo namespace: servers, a Service, and a client per role and
  node, pinned so both same-node and cross-node pairs exist."""
  docs = [{"apiVersion": "v1", "kind": "Namespace",
           "metadata": {"name": "demo"}}]
  docs.append({
    "apiVersion": "apps/v1", "kind": "Deployment",
    "metadata": {"name": "server", "namespace": "demo"},
    "spec": {
      "replicas": 2,
      "selector": {"matchLabels": {"app": "server"}},
      "template": {
        "metadata": {"labels": {"app": "server"}},
        "spec": {
          "tolerations": [{"operator": "Exists"}],
          "topologySpreadConstraints": [{
            "maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
            "whenUnsatisfiable": "ScheduleAnyway",
            "labelSelector": {"matchLabels": {"app": "server"}}}],
          "containers": [{
            "name": "netexec", "image": AGNHOST,
            "args": ["netexec", "--http-port=80"],
            "ports": [{"name": "http", "containerPort": 80}],
            "readinessProbe": {"httpGet": {"path": "/healthz",
                                           "port": 80},
                               "periodSeconds": 2}}]}}}})
  docs.append({
    "apiVersion": "v1", "kind": "Service",
    "metadata": {"name": "server", "namespace": "demo"},
    "spec": {"selector": {"app": "server"},
             "ports": [{"port": 80, "targetPort": 80}]}})
  for role in ("frontend", "other"):
    for i, node in enumerate(nodes):
      docs.append({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": f"{role}-{i}", "namespace": "demo",
                     "labels": {"role": role}},
        "spec": {"nodeName": node,
                 "tolerations": [{"operator": "Exists"}],
                 "containers": [{"name": "c", "image": AGNHOST,
                                 "args": ["pause"]}]}})
  return {"apiVersion": "v1", "kind": "List", "items": docs}

def matrix(run, clients, targets):
  """{(client, target name): connects} over pod IPs."""
  return {(c, t): connects(run, c, ip) for c in clients
          for t, (ip, _node) in targets.items()}

def show(title, m):
  """Print a connectivity matrix."""
  print(f"\n{title}")
  for (c, t), ok in sorted(m.items()):
    print(f"  {c:12s} -> {t:28s} {'OK' if ok else 'DENIED'}")

def scenario(run, results):
  """Checks 1-5, into `results`."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  cidrs = {n["metadata"]["name"]: n["spec"].get("podCIDR")
           for n in run.kj("get", "nodes")["items"]}
  dns = wait("CoreDNS running", lambda: pods(run, "kube-system",
                                             "k8s-app=kube-dns"))
  run.k("apply", "-f", "-", stdin=json.dumps(workloads(nodes)))
  wait("the demo pods", lambda: len(pods(run, "demo")) >= 6 and
       pods(run, "demo"), timeout=300)
  all_pods = {**pods(run, "demo"), **{f"dns/{k}": v
                                      for k, v in dns.items()}}
  import ipaddress
  in_cidr = all(ipaddress.ip_address(ip) in ipaddress.ip_network(
    cidrs[node]) for ip, node in all_pods.values())
  print("\nnode podCIDRs:", cidrs)
  for name, (ip, node) in sorted(all_pods.items()):
    print(f"  {name:28s} {ip:15s} {node}")
  results["1. nodes Ready, every pod addressed from its node's podCIDR"] = (
    in_cidr and len(dns) >= 1, f"{len(all_pods)} pods, podCIDRs {cidrs}")

  servers = pods(run, "demo", "app=server")
  clients = sorted(pods(run, "demo", "role"))
  before = matrix(run, clients, servers)
  show("no policy", before)
  svc_ip = run.kj("get", "svc", "-n", "demo", "server")["spec"]["clusterIP"]
  via_svc = all(connects(run, c, svc_ip) for c in clients)
  via_dns = all(connects(run, c, "server.demo.svc.cluster.local")
                for c in clients)
  cross = {(c, t) for c in clients for t, (_ip, n) in servers.items()
           if pods(run, "demo")[c][1] != n}
  results["2. pod -> pod on a node and across, by IP, ClusterIP and DNS"] = (
    all(before.values()) and via_svc and via_dns and bool(cross),
    f"{sum(before.values())}/{len(before)} pod IP pairs "
    f"({len(cross)} cross-node), ClusterIP {svc_ip}: {via_svc}, "
    f"DNS: {via_dns}")

  r0 = reloads(run)
  p0 = in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(POLICY))
  wait("the policy in force on every node",
       lambda: all(in_force(run)[n] >= p0[n] + 1 for n in p0), timeout=120)
  time.sleep(1)
  after = matrix(run, clients, servers)
  show("server-from-frontend applied", after)
  want = {k: k[0].startswith("frontend") for k in after}
  r1 = reloads(run)
  results["3. a NetworkPolicy takes effect, no compile on any node"] = (
    after == want and r1 == r0,
    f"reloads {r0} -> {r1}; "
    f"frontend {sum(v for k, v in after.items() if k[0][0] == 'f')}/"
    f"{sum(1 for k in after if k[0][0] == 'f')} allowed, other "
    f"{sum(v for k, v in after.items() if k[0][0] == 'o')}/"
    f"{sum(1 for k in after if k[0][0] == 'o')} allowed")

  compiles_before = len(agent_lines(run, "policy: compiling"))
  for replicas in (6, 1, 3):
    run.k("scale", "deployment/server", "-n", "demo",
          f"--replicas={replicas}")
    wait(f"{replicas} server replicas", lambda: len(
      pods(run, "demo", "app=server")) == replicas and len(
        run.kj("get", "pods", "-n", "demo", "-l", "app=server")["items"])
      == replicas, timeout=180)
  servers = pods(run, "demo", "app=server")
  churned = matrix(run, clients, servers)
  show("after scaling server 2 -> 6 -> 1 -> 3", churned)
  r2 = reloads(run)
  compiles_after = len(agent_lines(run, "policy: compiling"))
  writes = agent_lines(run, "sync: no compile")
  print("\nagent, during the churn (last lines):")
  for line in writes[-6:]:
    print("  " + line)
  results["4. scaling up and down is no compile; replicas are policed"] = (
    r2 == r1 and compiles_after == compiles_before
    and churned == {k: k[0].startswith("frontend") for k in churned},
    f"reloads {r1} -> {r2}, agent compiles {compiles_before} -> "
    f"{compiles_after}, {len(servers)} replicas checked")

  p2 = in_force(run)
  run.k("delete", "networkpolicy", "-n", "demo", "server-from-frontend")
  wait("the deletion in force on every node",
       lambda: all(in_force(run)[n] >= p2[n] + 1 for n in p2), timeout=120)
  time.sleep(1)
  restored = matrix(run, clients, servers)
  show("policy deleted", restored)
  r3 = reloads(run)
  results["5. deleting the policy restores traffic, no compile"] = (
    all(restored.values()) and r3 == r2,
    f"reloads {r2} -> {r3}, {sum(restored.values())}/{len(restored)}")

def restart(run, container):
  """SIGTERM PID 1 of `container` in every f pod; wait until it is back."""
  before = {}
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    name = p["metadata"]["name"]
    st = [c for c in p["status"]["containerStatuses"]
          if c["name"] == container][0]
    before[name] = st["restartCount"]
    # The shell's kill: the images carry no procps.
    run.k("exec", "-n", "kube-system", name, "-c", container, "--",
          "sh", "-c", "kill -TERM 1")

  def back():
    items = run.kj("get", "pods", "-n", "kube-system", "-l",
                   "app.kubernetes.io/name=f")["items"]
    for p in items:
      st = [c for c in p["status"]["containerStatuses"]
            if c["name"] == container][0]
      if st["restartCount"] <= before[p["metadata"]["name"]] or not (
          st.get("ready")):
        return False
    return True
  wait(f"{container} restarted on every node", back, timeout=180)

def restarts(run, results, clients):
  """Checks 6 and 7, with the policy applied again."""
  servers = pods(run, "demo", "app=server")
  want = {(c, t): c.startswith("frontend") for c in clients
          for t in servers}
  p0 = in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(POLICY))
  wait("the policy in force again",
       lambda: all(in_force(run)[n] >= p0[n] + 1 for n in p0), timeout=120)
  r1 = reloads(run)
  compiles = len(agent_lines(run, "policy: compiling"))
  restart(run, "agent")
  time.sleep(3)
  adopted = agent_lines(run, "adopted bundle")
  m6 = matrix(run, clients, servers)
  r2 = reloads(run)
  results["6. restarting every agent compiles nothing and changes "
          "nothing"] = (
    m6 == want and r2 == r1
    and len(agent_lines(run, "policy: compiling")) == 0
    and len(adopted) == len(r1),
    f"reloads {r1} -> {r2}, compiles before the restart {compiles}, "
    f"after it 0; {adopted}")
  attaches = len(agent_lines(run, "(attached)"))
  # Probed throughout the restart, not only after it: an allowed pair
  # that fails, or a denied one that passes, at any moment is an outage
  # or a hole the before/after matrices would not see.
  allowed = [(c, ip) for c in clients if c.startswith("frontend")
             for _t, (ip, _n) in servers.items()]
  denied = [(c, ip) for c in clients if c.startswith("other")
            for _t, (ip, _n) in servers.items()][:2]
  probes = {"allowed": 0, "allowed_failed": [], "denied": 0,
            "denied_passed": [], "times": []}
  lock = threading.Lock()
  done = threading.Event()

  # Several probers at once: one `kubectl exec` takes a few hundred
  # milliseconds, and the restart is about as long.
  def probe(k, pairs, want_ok):
    i = k
    while not done.is_set():
      c, ip = pairs[i % len(pairs)]
      ok, why = connect(run, c, ip)
      with lock:
        probes["times"].append(time.time())
        if want_ok:
          probes["allowed"] += 1
          if not ok:
            probes["allowed_failed"].append((time.time(), c, ip, why))
        else:
          probes["denied"] += 1
          if ok:
            probes["denied_passed"].append((time.time(), c, ip))
      i += 1
  t0 = time.time()
  probers = [threading.Thread(target=probe, args=(k, allowed, True),
                              daemon=True) for k in range(4)]
  probers.append(threading.Thread(target=probe, args=(0, denied, False),
                                  daemon=True))
  for t in probers:
    t.start()
  restart(run, "fd")
  time.sleep(3)
  done.set()
  for t in probers:
    t.join(timeout=30)
  window = time.time() - t0
  stamps = sorted(probes["times"])
  widest = max((b - a for a, b in zip(stamps, stamps[1:])), default=0)
  adopted = []
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    log = run.k("logs", "-n", "kube-system", p["metadata"]["name"], "-c",
                "fd", quiet=True)
    adopted += [f"{p['spec']['nodeName']}: {line.split('] ')[-1]}"
                for line in log.splitlines()
                if "moved onto this bundle's programs" in line]
  print("\nfd, after the restart:")
  for line in adopted:
    print("  " + line)
  m7 = matrix(run, clients, servers)
  show("after every fd restarted", m7)
  reattached = len(agent_lines(run, "(attached)")) - attaches
  results["7. restarting every fd: no outage, every endpoint adopted, "
          "the policy holds"] = (
    m7 == want and not probes["allowed_failed"]
    and not probes["denied_passed"] and probes["allowed"] >= 10
    and len(adopted) == len(r1)
    and all(" 0 dropped" in line for line in adopted) and reattached == 0,
    f"over {window:.0f} s around the restart: {probes['allowed']} allowed "
    f"probes (at most {widest:.2f} s apart), "
    f"{len(probes['allowed_failed'])} failed; {probes['denied']} "
    f"denied probes, {len(probes['denied_passed'])} passed; "
    f"{reattached} agent re-attaches; adopted: {adopted}")
  p3 = in_force(run)
  run.k("delete", "networkpolicy", "-n", "demo", "server-from-frontend")
  wait("the deletion in force",
       lambda: all(in_force(run)[n] >= p3[n] + 1 for n in p3), timeout=120)

DNS_ONLY = {
  "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
  "metadata": {"name": "other-egress", "namespace": "demo"},
  "spec": {
    "podSelector": {"matchLabels": {"role": "other"}},
    "policyTypes": ["Egress"],
    "egress": [{
      "to": [{"namespaceSelector": {"matchLabels": {
                "kubernetes.io/metadata.name": "kube-system"}},
              "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
      "ports": [{"protocol": "UDP", "port": 53},
                {"protocol": "TCP", "port": 53}]}]}}

def services(run, results):
  """Check 8: egress policy toward pods behind ClusterIPs."""
  name = "server.demo.svc.cluster.local"
  p0 = in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(DNS_ONLY))
  wait("the egress policy in force",
       lambda: all(in_force(run)[n] >= p0[n] + 1 for n in p0), timeout=120)
  time.sleep(1)
  other_dns_only = [connect(run, c, name) for c in ("other-0", "other-1")]
  frontend = [connect(run, c, name) for c in ("frontend-0", "frontend-1")]
  wider = json.loads(json.dumps(DNS_ONLY))
  wider["spec"]["egress"].append({
    "to": [{"podSelector": {"matchLabels": {"app": "server"}}}],
    "ports": [{"protocol": "TCP", "port": 80}]})
  p1 = in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(wider))
  wait("the wider egress policy in force",
       lambda: all(in_force(run)[n] >= p1[n] + 1 for n in p1), timeout=120)
  time.sleep(1)
  other_wider = [connect(run, c, name) for c in ("other-0", "other-1")]
  run.k("delete", "networkpolicy", "-n", "demo", "other-egress")
  print(f"\nother, DNS only: {other_dns_only}\nfrontend: {frontend}\n"
        f"other, DNS and the server: {other_wider}")
  results["8. egress through Services: DNS by ClusterIP allowed, the "
          "server Service only once allowed"] = (
    all(not ok and why == "TIMEOUT" for ok, why in other_dns_only)
    and all(ok for ok, _ in frontend) and all(ok for ok, _ in other_wider),
    f"other DNS-only {other_dns_only} (TIMEOUT: the name resolved, the "
    f"connection was refused), frontend {frontend}, other widened "
    f"{other_wider}")

def uninstall(run, results, manifest, docker):
  """Check 9: deleting f leaves no CNI configuration behind."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  before = {n: run.sh(docker, "exec", n, "ls", "/etc/cni/net.d",
                      quiet=True).split() for n in nodes}
  run.k("delete", "-f", "-", "--wait=true", stdin=manifest)
  wait("every f pod gone", lambda: not run.kj(
    "get", "pods", "-n", "kube-system", "-l",
    "app.kubernetes.io/name=f")["items"], timeout=180)

  def present(node, path):
    return subprocess.run([docker, "exec", node, "test", "-e", path],
                          check=False).returncode == 0
  left = {n: [p for p in ("/etc/cni/net.d/05-f.conflist",
                          "/opt/cni/bin/f-cni", "/run/f/endpoints.json",
                          "/run/f/uninstalling", "/run/f/datapath-kept")
              if present(n, p)] for n in nodes}
  print(f"\nbefore the uninstall /etc/cni/net.d: {before}\nleft after "
        f"it: {left}")
  results["9. uninstalling removes the conflist and the plugin, and fd "
          "detaches"] = (
    all("05-f.conflist" in v for v in before.values())
    and not any(left.values()),
    f"before {before}; left {left}")

def main():
  """Create or reuse the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-cni")
  ap.add_argument("--image", default="docker.io/library/f:cni-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:cni-dev")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  ap.add_argument("--docker", default="docker",
                  help="to look inside kind's node containers")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role> "
                  "(written as root; remove it with sudo)")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  # Any tag: the manifest names the released images, and the test runs
  # the ones it built.
  manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
  manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                    args.compiler_image, manifest)
  try:
    if not args.reuse:
      if args.node_storage:
        for role in ("control-plane", "worker"):
          (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                         exist_ok=True)
      (work / "kind.yaml").write_text(kind_config(args.node_storage))
      run.sh(args.kind, "create", "cluster", "--name", args.name,
             "--config", work / "kind.yaml", "--kubeconfig",
             work / "kubeconfig")
      run.sh(args.kind, "load", "docker-image", "--name", args.name,
             args.image.split("/")[-1], args.compiler_image.split("/")[-1])
      run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results)
    restarts(run, results, sorted(pods(run, "demo", "role")))
    services(run, results)
    uninstall(run, results, manifest, args.docker)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == 9
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
