#!/usr/bin/env python3
"""f as CNI and Service proxy: kind, two nodes, NO kube-proxy.

Creates a kind cluster with `disableDefaultCNI: true` and
`kubeProxyMode: none`, so nothing on any node translates a Service but
f, deploys deploy/k8s/f-cni.yaml with the API server's address and
NodePorts on, and checks, printing a transcript:

  1. no kube-proxy anywhere; nodes Ready; CoreDNS running -- it reaches
     the API server through the `kubernetes` ClusterIP, which only f
     translates;
  2. ClusterIP: pods on both nodes reach a Service by its ClusterIP and
     by DNS name (the DNS query itself goes to the kube-dns ClusterIP),
     answered by every replica;
  3. scaling the backends 2 -> 4 -> 1 -> 3 shifts the answers to exactly
     the running replicas within seconds, with no compile on any node;
  4. a NetworkPolicy on the backends (tcp/80 from role=frontend only) is
     enforced through the Service, on the same node and across, with no
     compile (table writes);
  5. NodePort with `externalTrafficPolicy: Local`: each node's address
     at the nodePort is answered by a backend on that node, and the
     backend sees the client's own address (no SNAT);
  6. `sessionAffinity: ClientIP` keeps a client on one backend;
  7. hairpin: the only backend of a Service reaches itself through it;
  8. a Service with no ready endpoint refuses the connection;
  9. `sessionAffinityConfig.clientIP.timeoutSeconds` (5 s): a client
     fetching every second for twice the timeout stays on one backend;
     silent for longer than the timeout it may move, and within a few
     tries does; changing the timeout compiles nothing;
 10. Kubernetes' conformance case "should create endpoints for unready
     pods", held open: a pod that is never ready, in its Service through
     `publishNotReadyAddresses`, is reached over a TCP connection from
     a client on its node and one on the other; the Service then turns
     `publishNotReadyAddresses` off, which takes the pod out of the
     EndpointSlice while it runs. Each open connection's next request is
     still answered by it, as kube-proxy's conntrack would carry it; a
     new connection is refused (no backend left), and a UDP datagram
     from the port that was answered before is not answered (kube-proxy
     clears a removed endpoint's UDP conntrack entries).

Never touches the machine's own network: everything runs inside kind's
node containers. `--delete` removes the cluster at the end.
"""

import argparse
import collections
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_conformance  # noqa: E402

REPO = base.REPO
AGNHOST = base.AGNHOST
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  kubeProxyMode: "none"
  podSubnet: 10.244.0.0/16
  serviceSubnet: 10.96.0.0/16
nodes:
  - role: control-plane
  - role: worker
"""
NODEPORT = 30080
# The timed Service's ClientIP affinity timeout, in seconds (check 9).
TIMEOUT = 5


def fetch(run, client, url):
  """`wget -qO-` from pod demo/<client>: the body, or None."""
  r = subprocess.run([run.kubectl, "exec", "-n", "demo", client, "--",
                      "busybox", "wget", "-qO-", "-T", "2", url],
                     capture_output=True, text=True, env=run.env(),
                     check=False)
  return r.stdout.strip() if r.returncode == 0 else None


def answers(run, client, url, n):
  """Which backends answered `n` fetches (None for a failure)."""
  return collections.Counter(fetch(run, client, url) for _ in range(n))


def workloads(nodes):
  """Servers (one per node to start), clients per role and node, and the
  Services under test."""
  def server(name, replicas, labels):
    return {
      "apiVersion": "apps/v1", "kind": "Deployment",
      "metadata": {"name": name, "namespace": "demo"},
      "spec": {
        "replicas": replicas,
        "selector": {"matchLabels": labels},
        "template": {
          "metadata": {"labels": labels},
          "spec": {
            "tolerations": [{"operator": "Exists"}],
            "topologySpreadConstraints": [{
              "maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
              "whenUnsatisfiable": "DoNotSchedule",
              "labelSelector": {"matchLabels": labels}}],
            "containers": [{
              "name": "netexec", "image": AGNHOST,
              "args": ["netexec", "--http-port=8080", "--udp-port=8081"],
              "ports": [{"name": "http", "containerPort": 8080}],
              "readinessProbe": {"httpGet": {"path": "/healthz",
                                             "port": 8080},
                                 "periodSeconds": 2}}]}}}}

  def service(name, selector, **spec):
    return {"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": name, "namespace": "demo"},
            "spec": {"selector": selector,
                     "ports": [{"name": "web", "port": 80,
                                "targetPort": "http"}], **spec}}
  docs = [{"apiVersion": "v1", "kind": "Namespace",
           "metadata": {"name": "demo"}},
          server("server", 2, {"app": "server"}),
          server("solo", 1, {"app": "solo"}),
          service("server", {"app": "server"}),
          service("sticky", {"app": "server"},
                  sessionAffinity="ClientIP"),
          service("timed", {"app": "server"}, sessionAffinity="ClientIP",
                  sessionAffinityConfig={"clientIP": {
                    "timeoutSeconds": TIMEOUT}}),
          service("local", {"app": "server"}, type="NodePort",
                  externalTrafficPolicy="Local",
                  ports=[{"name": "web", "port": 80, "targetPort": "http",
                          "nodePort": NODEPORT}]),
          service("solo", {"app": "solo"}),
          service("nobody", {"app": "nobody"})]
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


def scenario(run, results, docker):
  """Every check, into `results`."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  dns = base.wait("CoreDNS ready", lambda: base.pods(
    run, "kube-system", "k8s-app=kube-dns"), timeout=300)
  proxies = [p["metadata"]["name"] for p in run.kj(
    "get", "pods", "-n", "kube-system")["items"]
    if p["metadata"]["name"].startswith("kube-proxy")]
  chains = {n: subprocess.run(
    [docker, "exec", n, "sh", "-c",
     "iptables-save 2>/dev/null | grep -c KUBE-SERVICES || true"],
    capture_output=True, text=True, check=False).stdout.strip()
    for n in nodes}
  results["1. no kube-proxy; CoreDNS reaches the API through f"] = (
    not proxies and all(c in ("", "0") for c in chains.values())
    and len(dns) >= 1,
    f"kube-proxy pods {proxies}, KUBE-SERVICES rules {chains}, CoreDNS "
    f"{sorted(dns)}")

  run.k("apply", "-f", "-", stdin=json.dumps(workloads(nodes)))
  base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 7,
            timeout=300)
  clients = sorted(base.pods(run, "demo", "role"))
  servers = base.pods(run, "demo", "app=server")
  svc_ip = run.kj("get", "svc", "-n", "demo", "server")["spec"]["clusterIP"]
  by_ip = {c: answers(run, c, f"http://{svc_ip}/hostname", 12)
           for c in clients}
  by_name = {c: answers(run, c, "http://server.demo.svc.cluster.local/"
                        "hostname", 4) for c in clients}
  print(f"\nservers: {servers}")
  for c in clients:
    print(f"  {c}: by IP {dict(by_ip[c])}, by name {dict(by_name[c])}")
  seen = set().union(*by_ip.values())
  results["2. ClusterIP and DNS, answered by every replica"] = (
    all(None not in a for a in by_ip.values())
    and all(None not in a for a in by_name.values())
    and seen == set(servers),
    f"ClusterIP {svc_ip}: replicas answering {sorted(seen)} of "
    f"{sorted(servers)}")

  r0 = base.reloads(run)
  steps = []
  ok3 = True
  for replicas in (4, 1, 3):
    run.k("scale", "deployment/server", "-n", "demo",
          f"--replicas={replicas}")
    base.wait(f"{replicas} server replicas", lambda: len(
      base.pods(run, "demo", "app=server")) == replicas and len(
        run.kj("get", "pods", "-n", "demo", "-l",
               "app=server")["items"]) == replicas, timeout=180)
    want = set(base.pods(run, "demo", "app=server"))
    t0 = time.time()

    def converged():
      got = answers(run, "frontend-0", f"http://{svc_ip}/hostname", 16)
      return set(got) == want and got
    try:
      got = base.wait(f"answers from {sorted(want)}", converged,
                      timeout=30, every=1)
      steps.append(f"{replicas}: {dict(got)} after "
                   f"{time.time() - t0:.1f}s")
    except RuntimeError as exc:
      ok3 = False
      steps.append(f"{replicas}: {exc}")
  r1 = base.reloads(run)
  results["3. scaling shifts traffic to the running replicas, no "
          "compile"] = (
    ok3 and r1 == r0, f"reloads {r0} -> {r1}; " + "; ".join(steps))

  servers = base.pods(run, "demo", "app=server")
  p1 = base.in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(base.POLICY).replace(
    '"port": 80', '"port": 8080'))
  base.wait("the policy in force on every node",
            lambda: all(base.in_force(run)[n] >= p1[n] + 1 for n in p1),
            timeout=120)
  time.sleep(1)
  through = {c: fetch(run, c, f"http://{svc_ip}/hostname") is not None
             for c in clients}
  direct = {c: fetch(run, c, f"http://{ip}:8080/hostname") is not None
            for c in clients for ip, _n in list(servers.values())[:1]}
  r2 = base.reloads(run)
  print(f"\nwith server-from-frontend: via the Service {through}, "
        f"direct {direct}")
  results["4. a NetworkPolicy on the backends holds through the "
          "Service"] = (
    all(v == c.startswith("frontend") for c, v in through.items())
    and all(v == c.startswith("frontend") for c, v in direct.items())
    and r2 == r1,
    f"through the ClusterIP {through}; direct {direct}; reloads "
    f"{r1} -> {r2}")
  p2 = base.in_force(run)
  run.k("delete", "networkpolicy", "-n", "demo", "server-from-frontend")
  base.wait("the deletion in force",
            lambda: all(base.in_force(run)[n] >= p2[n] + 1 for n in p2),
            timeout=120)

  node_ips = {n["metadata"]["name"]: next(
    a["address"] for a in n["status"]["addresses"]
    if a["type"] == "InternalIP") for n in run.kj("get", "nodes")["items"]}
  servers = base.pods(run, "demo", "app=server")
  np = {}
  for client in nodes:
    for target, ip in node_ips.items():
      if target == client:
        continue
      r = subprocess.run(
        [docker, "exec", client, "curl", "-s", "-m", "2",
         f"http://{ip}:{NODEPORT}/clientip"],
        capture_output=True, text=True, check=False)
      np[(client, target)] = r.stdout.strip()
  local = {t: sorted(name for name, (_ip, n) in servers.items() if n == t)
           for t in nodes}
  host = {}
  for (client, target), body in np.items():
    r = subprocess.run(
      [docker, "exec", client, "curl", "-s", "-m", "2",
       f"http://{node_ips[target]}:{NODEPORT}/hostname"],
      capture_output=True, text=True, check=False)
    host[(client, target)] = r.stdout.strip()
  print(f"\nNodePort {NODEPORT}: client ip seen {np}, answered by {host}, "
        f"local backends {local}")
  results["5. NodePort, externalTrafficPolicy Local: a local backend, "
          "the client's own address"] = (
    all(body.split(":")[0] == node_ips[client]
        for (client, _t), body in np.items())
    and all(h in local[t] for (_c, t), h in host.items()),
    f"seen {np}; answered {host}; local {local}")

  sticky = run.kj("get", "svc", "-n", "demo", "sticky")["spec"]["clusterIP"]
  aff = {c: answers(run, c, f"http://{sticky}/hostname", 10)
         for c in clients}
  shown = {c: dict(a) for c, a in aff.items()}
  results["6. sessionAffinity ClientIP keeps a client on one backend"] = (
    all(len(a) == 1 and None not in a for a in aff.values()), f"{shown}")

  solo_pod = next(iter(base.pods(run, "demo", "app=solo")))
  solo_ip = run.kj("get", "svc", "-n", "demo", "solo")["spec"]["clusterIP"]
  r = subprocess.run([run.kubectl, "exec", "-n", "demo", solo_pod, "--",
                      "busybox", "wget", "-qO-", "-T", "2",
                      f"http://{solo_ip}/clientip"],
                     capture_output=True, text=True, env=run.env(),
                     check=False)
  results["7. hairpin: a pod reaches itself through its Service"] = (
    r.returncode == 0 and r.stdout.strip().split(":")[0] == solo_ip,
    f"{solo_pod} via {solo_ip}: peer it saw {r.stdout.strip()!r}")

  nobody = run.kj("get", "svc", "-n", "demo", "nobody")["spec"]["clusterIP"]
  refused = base.connect(run, "frontend-0", nobody)
  results["8. a Service with no endpoint refuses the connection"] = (
    not refused[0], f"{nobody}: {refused}")

  timed = run.kj("get", "svc", "-n", "demo", "timed")["spec"]["clusterIP"]
  url = f"http://{timed}/hostname"
  r3 = base.reloads(run)
  kept = []
  end = time.time() + 2 * TIMEOUT
  while time.time() < end:
    kept.append(fetch(run, "frontend-0", url))
    time.sleep(1)
  moved, tries = None, 0
  for tries in range(1, 9):
    time.sleep(TIMEOUT + 2)
    now = fetch(run, "frontend-0", url)
    if now is not None and now != kept[0]:
      moved = now
      break
  run.k("patch", "svc", "-n", "demo", "timed", "--type=merge", "-p",
        json.dumps({"spec": {"sessionAffinityConfig": {"clientIP": {
          "timeoutSeconds": 600}}}}))
  time.sleep(3)
  r4 = base.reloads(run)
  results["9. an affinity timeout: a client in use stays, a silent one "
          "moves, a new timeout compiles nothing"] = (
    None not in kept and len(set(kept)) == 1 and moved is not None
    and r4 == r3,
    f"{len(kept)} fetches on {sorted(set(map(str, kept)))}; moved to "
    f"{moved} after {tries} silence(s); reloads {r3} -> {r4}")

  unready_check(run, results, nodes)


# How long a held connection waits between its two requests: long enough
# for the Service change to reach every node's tables (seconds).
HOLD = 30
UNREADY_UDP_PORT = 40123


def unready_workload(node):
  """A pod that is never ready, on `node`, and a Service that publishes
  it while it is not (`publishNotReadyAddresses`), TCP 80 and UDP 81."""
  labels = {"app": "unready"}
  return {"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "unready", "namespace": "demo",
                  "labels": labels},
     "spec": {"nodeName": node,
              "tolerations": [{"operator": "Exists"}],
              "containers": [{
                "name": "netexec", "image": AGNHOST,
                "args": ["netexec", "--http-port=8080",
                         "--udp-port=8081"],
                "readinessProbe": {"exec": {"command": ["sh", "-c",
                                                        "exit 1"]},
                                   "periodSeconds": 2}}]}},
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "unready", "namespace": "demo"},
     "spec": {"selector": labels, "publishNotReadyAddresses": True,
              "ports": [{"name": "web", "port": 80, "targetPort": 8080,
                         "protocol": "TCP"},
                        {"name": "dns", "port": 81, "targetPort": 8081,
                         "protocol": "UDP"}]}}]}


def held_script(ip, hold=HOLD):
  """A shell line for a client pod: one TCP connection to `ip`:80, a
  request on it, `hold` seconds of nothing, a second request on the
  same connection. Prints both answers.

  busybox nc's `-w` is an idle timeout, which would close the connection
  during the wait: `timeout` bounds the whole instead, so a connection
  that hangs ends with what it got."""
  first = r"GET /hostname HTTP/1.1\r\nHost: unready\r\n\r\n"
  last = (r"GET /hostname HTTP/1.1\r\nHost: unready\r\n"
          r"Connection: close\r\n\r\n")
  return (f"(printf '{first}'; sleep {hold}; printf '{last}'; sleep 5) "
          f"| timeout {hold + 20} busybox nc {ip} 80")


def answered(output, name):
  """How many HTTP answers naming pod `name` a held connection got."""
  return min(output.count("200 OK"), output.count(name))


def udp_ask(run, client, ip):
  """`hostname` over UDP to `ip`:81 from a fixed source port: the
  answer, or '' (none, or refused)."""
  r = subprocess.run(
    [run.kubectl, "exec", "-n", "demo", client, "--", "sh", "-c",
     f"echo hostname | busybox nc -u -w 2 -p {UNREADY_UDP_PORT} {ip} 81"],
    capture_output=True, text=True, env=run.env(), check=False)
  return r.stdout.strip()


def unready_check(run, results, nodes):
  """Check 10: an open connection to a backend that leaves its Service
  keeps working; new connections are refused; UDP is not kept."""
  name = "10. a backend taken out of its Service keeps its open " \
         "connections; new ones are refused, UDP is not kept"
  run.k("apply", "-f", "-", stdin=json.dumps(unready_workload(nodes[-1])))
  base.wait("the unready pod running", lambda: run.kj(
    "get", "pod", "-n", "demo", "unready").get("status", {}).get(
      "phase") == "Running", timeout=180)
  ip = run.kj("get", "svc", "-n", "demo", "unready")["spec"]["clusterIP"]
  clients = [f"frontend-{i}" for i in range(len(nodes))]
  base.wait("the unready pod reached through its Service", lambda: all(
    base.connects(run, c, ip) for c in clients), timeout=60)
  udp_before = udp_ask(run, clients[0], ip)
  held = {c: subprocess.Popen(
    [run.kubectl, "exec", "-n", "demo", c, "--", "sh", "-c",
     held_script(ip)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    text=True, env=run.env()) for c in clients}
  t0 = time.time()
  time.sleep(3)
  run.k("patch", "svc", "-n", "demo", "unready", "--type=merge", "-p",
        json.dumps({"spec": {"publishNotReadyAddresses": False}}))
  refused = None
  try:
    refused = base.wait("new connections refused", lambda: next(
      (r for r in [base.connect(run, clients[0], ip)] if not r[0]), None),
      timeout=HOLD - 8, every=1)
  except RuntimeError as exc:
    print(f"  {exc}")
  removed_after = time.time() - t0
  udp_after = udp_ask(run, clients[0], ip)
  outs = {c: p.communicate(timeout=HOLD + 60)[0] for c, p in held.items()}
  counts = {c: answered(o, "unready") for c, o in outs.items()}
  for c, o in outs.items():
    print(f"\n{c} held connection:\n{o}")
  results[name] = (
    refused is not None and removed_after < HOLD - 1
    and all(n == 2 for n in counts.values())
    and udp_before == "unready" and udp_after == "",
    f"{ip}: answers on each held connection {counts} (2 wanted), new "
    f"connection after the change {refused} at {removed_after:.1f}s of "
    f"{HOLD}s; UDP from one port before {udp_before!r}, after "
    f"{udp_after!r}")
  run.k("delete", "pod", "-n", "demo", "unready", "--grace-period=0",
        "--wait=false")


def main():
  """Create the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-svc")
  ap.add_argument("--set", action="append", metavar="KEY=VALUE",
                  help="an f-cni-config setting (repeatable), e.g. "
                  "--set nodeport-acceleration=xdp")
  ap.add_argument("--image", default="docker.io/library/f:svc-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:svc-dev")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role> "
                       "(as root; `sudo rm -rf` it afterwards)")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    config = KIND_CONFIG
    if args.node_storage:
      # Each node's images in a directory of its own, not docker's
      # storage, which a nearly full /var cannot hold.
      for role in ("control-plane", "worker"):
        (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                       exist_ok=True)
        config = config.replace(
          f"  - role: {role}\n",
          f"  - role: {role}\n    extraMounts:\n"
          f"      - hostPath: {pathlib.Path(args.node_storage) / role}\n"
          f"        containerPath: /var/lib/containerd\n")
    (work / "kind.yaml").write_text(config)
    run.sh(args.kind, "create", "cluster", "--name", args.name,
           "--config", work / "kind.yaml", "--kubeconfig",
           work / "kubeconfig")
    run.sh(args.kind, "load", "docker-image", "--name", args.name,
           args.image.split("/")[-1], args.compiler_image.split("/")[-1])
    cp = next(n for n in run.kj("get", "nodes")["items"]
              if "node-role.kubernetes.io/control-plane"
              in n["metadata"].get("labels", {}))
    api = next(a["address"] for a in cp["status"]["addresses"]
               if a["type"] == "InternalIP")
    manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
    # Any tag: the manifest names the released images, and the test runs
    # the ones it built.
    manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
    manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                      args.compiler_image, manifest)
    anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
    assert anchor in manifest
    manifest = manifest.replace(anchor, anchor + (
      f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'
      + "".join(f'  {k}: "{v}"\n'
                for k, v in kind_conformance.config_sets(args))))
    print(f"API server {api}:6443, given to the agent")
    run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results, args.docker)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == 10
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
