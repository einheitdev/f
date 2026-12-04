#!/usr/bin/env python3
"""ClusterIP from the node itself: kind, two nodes, NO kube-proxy.

Creates a kind cluster with `disableDefaultCNI: true` and
`kubeProxyMode: none`, deploys deploy/k8s/f-cni.yaml (socket-level
Services on, as by default; `--routing tunnel` for VXLAN between the
nodes), and checks, printing a transcript:

  1. no kube-proxy; every node's fd has its socket programs on the
     node's root cgroup;
  2. f-agent reaches the API through the `kubernetes` ClusterIP: it
     seeded the frontend from api-host on its new node and lists through
     it;
  3. from each node itself (`docker exec` into the kind node), `curl` to
     a ClusterIP is answered by every replica, on both nodes, and the
     backend sees the node's own address; a NodePort on the node's own
     address answers too;
  4. a hostNetwork pod reaches the ClusterIP and resolves the Service's
     name through the cluster DNS (its resolver's UDP to the kube-dns
     ClusterIP is translated at the socket and answered from it);
  5. the kubelet's HTTP readiness probe aimed at a ClusterIP makes a pod
     Ready, and one aimed at a ClusterIP with no endpoint does not;
  6. NetworkPolicy on the backends reads the node's identity after the
     socket's translation: with ingress from frontend pods only, a node
     reaches the backend pinned to it (host) and not the one pinned to
     the other node (remote-node); with one node's address added as an
     ipBlock, that node reaches both and the other still only its own --
     natively and through the tunnel;
  7. the agent does not need api-host once its node is up: with
     api-host set to an address where nothing answers and every agent
     restarted, each lists through the ClusterIP again and a Service
     created afterwards is translated from the node.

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
NODEPORT = 30090
# Where nothing answers: TEST-NET-1.
NOWHERE = "192.0.2.99"


def curl(docker, node, url, timeout=2):
  """`curl` from the kind node itself: the body, or None."""
  r = subprocess.run([docker, "exec", node, "curl", "-s", "-m",
                      str(timeout), url], capture_output=True, text=True,
                     check=False)
  return r.stdout.strip() if r.returncode == 0 else None


def from_node(docker, node, url, n):
  """Which backends answered `n` fetches from the node (None: failed)."""
  return collections.Counter(curl(docker, node, url) for _ in range(n))


def in_pod(run, pod, *argv):
  """A command in pod demo/<pod>: (ok, stdout)."""
  r = subprocess.run([run.kubectl, "exec", "-n", "demo", pod, "--",
                      *argv], capture_output=True, text=True,
                     env=run.env(), check=False)
  return r.returncode == 0, r.stdout.strip()


def fd_status(run):
  """Each node's `fctl status` (fd's own JSON), by node."""
  out = {}
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    raw = run.k("exec", "-n", "kube-system", p["metadata"]["name"], "-c",
                "fd", "--", "/usr/bin/fctl", "status", quiet=True,
                check=False)
    try:
      out[p["spec"]["nodeName"]] = json.loads(raw)
    except ValueError:
      out[p["spec"]["nodeName"]] = {"unreadable": raw[:200]}
  return out


def workloads(nodes):
  """Servers spread over both nodes, a NodePort, a hostNetwork client."""
  labels = {"app": "server"}
  docs = [{"apiVersion": "v1", "kind": "Namespace",
           "metadata": {"name": "demo"}},
          {"apiVersion": "apps/v1", "kind": "Deployment",
           "metadata": {"name": "server", "namespace": "demo"},
           "spec": {
             "replicas": 4,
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
                   "args": ["netexec", "--http-port=8080"],
                   "ports": [{"name": "http", "containerPort": 8080}],
                   "readinessProbe": {"httpGet": {"path": "/healthz",
                                                  "port": 8080},
                                      "periodSeconds": 2}}]}}}},
          {"apiVersion": "v1", "kind": "Service",
           "metadata": {"name": "server", "namespace": "demo"},
           "spec": {"selector": labels,
                    "ports": [{"name": "web", "port": 80,
                               "targetPort": "http"}]}},
          {"apiVersion": "v1", "kind": "Service",
           "metadata": {"name": "np", "namespace": "demo"},
           "spec": {"selector": labels, "type": "NodePort",
                    "ports": [{"name": "web", "port": 80,
                               "targetPort": "http",
                               "nodePort": NODEPORT}]}},
          {"apiVersion": "v1", "kind": "Service",
           "metadata": {"name": "nobody", "namespace": "demo"},
           "spec": {"selector": {"app": "nobody"},
                    "ports": [{"port": 80, "targetPort": 8080}]}}]
  for i, node in enumerate(nodes):
    # One backend pinned to each node, behind a Service of its own: what
    # a node is answered by under a policy is then not a matter of which
    # backend a hash happened to pick.
    pinned = {"app": "pinned", "at": f"n{i}"}
    docs.append({
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {"name": f"pinned-{i}", "namespace": "demo",
                   "labels": pinned},
      "spec": {"nodeName": node,
               "tolerations": [{"operator": "Exists"}],
               "containers": [{
                 "name": "netexec", "image": AGNHOST,
                 "args": ["netexec", "--http-port=8080"],
                 "ports": [{"name": "http", "containerPort": 8080}],
                 "readinessProbe": {"httpGet": {"path": "/healthz",
                                                "port": 8080},
                                    "periodSeconds": 2}}]}})
    docs.append({
      "apiVersion": "v1", "kind": "Service",
      "metadata": {"name": f"pinned-{i}", "namespace": "demo"},
      "spec": {"selector": pinned,
               "ports": [{"name": "web", "port": 80,
                          "targetPort": "http"}]}})
    docs.append({
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {"name": f"hostnet-{i}", "namespace": "demo"},
      "spec": {"nodeName": node, "hostNetwork": True,
               "dnsPolicy": "ClusterFirstWithHostNet",
               "tolerations": [{"operator": "Exists"}],
               "containers": [{"name": "c", "image": AGNHOST,
                               "args": ["pause"]}]}})
  return {"apiVersion": "v1", "kind": "List", "items": docs}


def probed(name, host):
  """A pod whose readiness is the kubelet's HTTP GET to `host`:80."""
  return {"apiVersion": "v1", "kind": "Pod",
          "metadata": {"name": name, "namespace": "demo"},
          "spec": {"tolerations": [{"operator": "Exists"}],
                   "containers": [{
                     "name": "c", "image": AGNHOST, "args": ["pause"],
                     "readinessProbe": {
                       "httpGet": {"host": host, "path": "/healthz",
                                   "port": 80},
                       "periodSeconds": 2, "timeoutSeconds": 1}}]}}


def ready(run, name):
  """Whether pod demo/<name> is Ready."""
  p = run.kj("get", "pod", "-n", "demo", name)
  return any(c["type"] == "Ready" and c["status"] == "True"
             for c in p.get("status", {}).get("conditions", []))


def scenario(run, results, docker, routing):
  """Every check, into `results`."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  base.wait("CoreDNS ready", lambda: base.pods(
    run, "kube-system", "k8s-app=kube-dns"), timeout=300)
  node_ips = {n["metadata"]["name"]: next(
    a["address"] for a in n["status"]["addresses"]
    if a["type"] == "InternalIP") for n in run.kj("get", "nodes")["items"]}
  proxies = [p["metadata"]["name"] for p in run.kj(
    "get", "pods", "-n", "kube-system")["items"]
    if p["metadata"]["name"].startswith("kube-proxy")]
  st = fd_status(run)
  socks = {n: s.get("sockets", {}) for n, s in st.items()}
  results["1. no kube-proxy; every fd has its socket programs on the "
          "node's root cgroup"] = (
    not proxies and len(socks) == 2
    and all(s.get("attached") is True
            and s.get("cgroup") == "/host/sys/fs/cgroup"
            for s in socks.values()),
    f"kube-proxy pods {proxies}; sockets {socks}")

  seeded = base.agent_lines(run, "api: ")
  # The agent's start line: "... socket LB on, IPv6 off, API <api>, then
  # <api-host>:<port>" (IPv6 since dual stack, before the API).
  api_line = [line for line in base.agent_lines(run, "socket LB on, ")
              if ", API " in line]
  listed = base.agent_lines(run, "adopted bundle") + base.agent_lines(
    run, "sync:")
  results["2. f-agent reaches the API through the kubernetes ClusterIP, "
          "seeded from api-host on its new node"] = (
    len(api_line) == 2 and all("API 10.96.0.1:443, then" in line
                               for line in api_line)
    and len([s for s in seeded if "written" in s]) == 2
    and len({line.split(":")[0] for line in listed}) == 2,
    f"{api_line}; {seeded}")

  run.k("apply", "-f", "-", stdin=json.dumps(workloads(nodes)))
  base.wait("4 servers, 2 pinned and the hostNetwork pods", lambda: len(
    base.pods(run, "demo", "app=server")) == 4 and len(
      base.pods(run, "demo")) == 8, timeout=300)
  servers = base.pods(run, "demo", "app=server")
  by_node = {n: sorted(s for s, (_ip, sn) in servers.items() if sn == n)
             for n in nodes}
  svc_ip = run.kj("get", "svc", "-n", "demo", "server")["spec"]["clusterIP"]
  got = {n: base.wait(
    f"every replica answering {n}",
    lambda n=n: (lambda c: c if set(c) == set(servers) else None)(
      from_node(docker, n, f"http://{svc_ip}/hostname", 24)),
    timeout=60, every=2) for n in nodes}
  seen = {n: {curl(docker, n, f"http://{svc_ip}/clientip")
              .rsplit(":", 1)[0] for _ in range(6)} for n in nodes}
  nport = {n: curl(docker, n, f"http://{node_ips[n]}:{NODEPORT}/hostname")
           for n in nodes}
  print(f"\nservers by node {by_node}")
  for n in nodes:
    print(f"  {n}: {dict(got[n])}; backends saw {seen[n]}; own NodePort "
          f"-> {nport[n]}")
  results["3. curl on each node reaches a ClusterIP, every replica on "
          "both nodes answering, seeing the node"] = (
    all(set(got[n]) == set(servers) for n in nodes)
    and all(seen[n] == {node_ips[n]} for n in nodes)
    and all(nport[n] in servers for n in nodes),
    f"{dict((n, dict(c)) for n, c in got.items())}; seen {seen}; "
    f"NodePort {nport}")

  host_ok = {}
  for i, n in enumerate(nodes):
    pod = f"hostnet-{i}"
    by_ip = [in_pod(run, pod, "busybox", "wget", "-qO-", "-T", "2",
                    f"http://{svc_ip}/hostname")[1] for _ in range(8)]
    by_name = [in_pod(run, pod, "busybox", "wget", "-qO-", "-T", "2",
                      "http://server.demo.svc.cluster.local/hostname")[1]
               for _ in range(4)]
    look = in_pod(run, pod, "busybox", "nslookup",
                  "server.demo.svc.cluster.local")[1]
    host_ok[n] = (by_ip, by_name, svc_ip in look)
    print(f"  hostnet-{i} on {n}: by IP {collections.Counter(by_ip)}, by "
          f"name {collections.Counter(by_name)}, nslookup "
          f"{'resolves' if svc_ip in look else look!r}")
  results["4. a hostNetwork pod reaches the ClusterIP and resolves it "
          "through the cluster DNS"] = (
    all(set(a) <= set(servers) and len(set(a)) >= 2
        and set(b) <= set(servers) and c
        for a, b, c in host_ok.values()),
    "; ".join(f"{n}: {len(set(a))} replicas by IP, {len(set(b))} by name, "
              f"nslookup {'ok' if c else 'FAILED'}"
              for n, (a, b, c) in host_ok.items()))

  nobody = run.kj("get", "svc", "-n", "demo", "nobody")["spec"]["clusterIP"]
  run.k("apply", "-f", "-", stdin=json.dumps(
    {"apiVersion": "v1", "kind": "List", "items": [
      probed("probe-svc", svc_ip), probed("probe-nobody", nobody)]}))
  ok_probe = base.wait("the probe through the ClusterIP passes",
                       lambda: ready(run, "probe-svc"), timeout=90)
  time.sleep(6)
  results["5. the kubelet's HTTP probe at a ClusterIP passes; one at a "
          "ClusterIP with no endpoint does not"] = (
    ok_probe and not ready(run, "probe-nobody"),
    f"probe-svc Ready={ready(run, 'probe-svc')}, probe-nobody "
    f"Ready={ready(run, 'probe-nobody')}")

  p0 = base.in_force(run)
  pinned = {i: run.kj("get", "svc", "-n", "demo", f"pinned-{i}")["spec"][
    "clusterIP"] for i in range(len(nodes))}

  def reach():
    """{(node, pinned i): answers of 4} from each node to each pinned
    backend, through its ClusterIP."""
    return {(n, i): sum(curl(docker, n, f"http://{ip}/hostname") ==
                        f"pinned-{i}" for _ in range(4))
            for n in nodes for i, ip in pinned.items()}
  open0 = reach()
  policy = {
    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
    "metadata": {"name": "pinned-from-frontend", "namespace": "demo"},
    "spec": {"podSelector": {"matchLabels": {"app": "pinned"}},
             "ingress": [{"from": [{"podSelector": {"matchLabels": {
               "role": "frontend"}}}]}]}}
  run.k("apply", "-f", "-", stdin=json.dumps(policy))
  # A NetworkPolicy is table writes, not a compile: wait for each
  # agent's `policy: in force:` line, as kind_cni.py does.
  base.wait("the policy in force on every node",
            lambda: all(base.in_force(run)[n] >= p0[n] + 1 for n in p0),
            timeout=120)
  time.sleep(2)
  isolated = reach()
  p1 = base.in_force(run)
  a = nodes[0]
  policy["spec"]["ingress"].append(
    {"from": [{"ipBlock": {"cidr": f"{node_ips[a]}/32"}}]})
  policy["metadata"]["name"] = "pinned-from-node-a"
  run.k("apply", "-f", "-", stdin=json.dumps(policy))
  base.wait("the ipBlock in force on every node",
            lambda: all(base.in_force(run)[n] >= p1[n] + 1 for n in p1),
            timeout=120)
  time.sleep(2)
  opened = reach()
  here = {n: i for i, n in enumerate(nodes)}
  print(f"\nanswers of 4, (node, pinned backend on node #): no policy "
        f"{open0}; frontend-only {isolated}; with {a} ({node_ips[a]}/32) "
        f"allowed {opened}")
  results[f"6. NetworkPolicy reads the node's identity after the socket "
          f"({routing})"] = (
    all(v == 4 for v in open0.values())
    and all(v == (4 if here[n] == i else 0)
            for (n, i), v in isolated.items())
    and all(v == (4 if here[n] == i or n == a else 0)
            for (n, i), v in opened.items()),
    f"no policy: every node reached both; frontend-only: each node only "
    f"its own ({isolated}); with {a}'s /32 also allowed: {opened}")
  run.k("delete", "networkpolicy", "-n", "demo", "pinned-from-frontend",
        "pinned-from-node-a")

  run.k("patch", "configmap", "-n", "kube-system", "f-cni-config",
        "--type", "merge", "-p",
        json.dumps({"data": {"api-host": NOWHERE}}))
  base.restart(run, "agent")
  run.k("apply", "-f", "-", stdin=json.dumps(
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "later", "namespace": "demo"},
     "spec": {"selector": {"app": "server"},
              "ports": [{"port": 8000, "targetPort": "http"}]}}))
  later = run.kj("get", "svc", "-n", "demo", "later")["spec"]["clusterIP"]
  late = {n: base.wait(
    f"the new Service from {n}",
    lambda n=n: curl(docker, n, f"http://{later}:8000/hostname"),
    timeout=60, every=2) for n in nodes}
  lines = base.agent_lines(run, f"then {NOWHERE}:")
  already = base.agent_lines(run, "already in fd's tables")
  results["7. with api-host pointing nowhere, every restarted agent "
          "lists through the ClusterIP"] = (
    all(late[n] in servers for n in nodes) and len(already) >= 2
    and bool(lines),
    f"new Service {later}:8000 answered {late}; {already[-2:]}")


def main():
  """Create the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-socklb")
  ap.add_argument("--image", default="docker.io/library/f:socklb")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:socklb")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  ap.add_argument("--docker", default="docker")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    (work / "kind.yaml").write_text(KIND_CONFIG)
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
    manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
    manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                      args.compiler_image, manifest)
    anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
    assert anchor in manifest
    manifest = manifest.replace(anchor, anchor + (
      f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'
      f'  routing: {args.routing}\n'))
    print(f"API server {api}:6443 as the seed; routing {args.routing}")
    run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results, args.docker, args.routing)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == 7
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
