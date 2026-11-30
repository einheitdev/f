#!/usr/bin/env python3
"""Masquerade and NodePort to another node's backend: kind, two nodes.

Creates a kind cluster with `disableDefaultCNI: true` and
`kubeProxyMode: none`, deploys deploy/k8s/f-cni.yaml with the API
server's address and NodePorts on (masquerade is on by default), starts
"the internet" -- a container on kind's docker network that is no node
and routes nothing back to the pods' ranges -- and checks, printing a
transcript:

  1. every node attached its uplink to the uplink zone with its own
     address, and wrote its `cluster` table (every podCIDR and node
     address);
  2. pods on both nodes reach the internet host over TCP, which sees
     their node's address on a port from the masquerade range, and the
     reply comes back to the pod;
  3. the same over UDP, and a ping is answered;
  4. pod -> pod across nodes is not masqueraded: the server sees the pod;
  5. NetworkPolicy egress is judged on the pod, before the masquerade: a
     pod whose egress allows only the cluster does not reach the
     internet host, one whose egress names the host's /32 does;
  6. NodePort with `externalTrafficPolicy: Cluster` from the internet,
     to the node with NO local backend: answered by the backend on the
     other node, which sees the first node's address; to the node with
     the backend: the backend sees the client's own address;
  7. `externalTrafficPolicy: Local` on the node with no backend is
     refused, on the node with one is answered and keeps the client;
  8. no compile for any of it: the internet traffic, the NodePorts, a
     node's address in the `cluster` table.

Never touches the machine's own network: everything runs inside kind's
node containers and one container on kind's own docker network.
`--delete` removes the cluster and the container at the end.
"""

import argparse
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_services as svc  # noqa: E402

REPO = base.REPO
AGNHOST = base.AGNHOST
NODEPORT_CLUSTER = 30090
NODEPORT_LOCAL = 30091
INTERNET = "f-masq-internet"
MASQ_PORTS = range(61440, 65536)


def workloads(nodes):
  """One server pinned to the second node, clients on both nodes, and
  the NodePort Services under test."""
  server_node = nodes[1]
  docs = [{"apiVersion": "v1", "kind": "Namespace",
           "metadata": {"name": "demo"}},
          {"apiVersion": "apps/v1", "kind": "Deployment",
           "metadata": {"name": "server", "namespace": "demo"},
           "spec": {
             "replicas": 1,
             "selector": {"matchLabels": {"app": "server"}},
             "template": {
               "metadata": {"labels": {"app": "server"}},
               "spec": {
                 "nodeName": server_node,
                 "tolerations": [{"operator": "Exists"}],
                 "containers": [{
                   "name": "netexec", "image": AGNHOST,
                   "args": ["netexec", "--http-port=8080",
                            "--udp-port=8081"],
                   "ports": [{"name": "http", "containerPort": 8080}],
                   "readinessProbe": {
                     "httpGet": {"path": "/healthz", "port": 8080},
                     "periodSeconds": 2}}]}}}}]
  for name, port, policy in (("cluster", NODEPORT_CLUSTER, "Cluster"),
                             ("local", NODEPORT_LOCAL, "Local")):
    docs.append({
      "apiVersion": "v1", "kind": "Service",
      "metadata": {"name": name, "namespace": "demo"},
      "spec": {"type": "NodePort", "externalTrafficPolicy": policy,
               "selector": {"app": "server"},
               "ports": [{"name": "web", "port": 80, "targetPort": "http",
                          "nodePort": port}]}})
  for role in ("open", "closed", "pinhole"):
    for i, node in enumerate(nodes):
      docs.append({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": f"{role}-{i}", "namespace": "demo",
                     "labels": {"role": role}},
        "spec": {"nodeName": node,
                 "tolerations": [{"operator": "Exists"}],
                 "containers": [{"name": "c", "image": AGNHOST,
                                 "args": ["netexec", "--http-port=8080",
                                          "--udp-port=8081"]}]}})
  return {"apiVersion": "v1", "kind": "List", "items": docs}


def egress_policies(internet_ip):
  """`closed` may reach only the pods and DNS; `pinhole` also the
  internet host's /32."""
  def policy(name, role, extra):
    return {
      "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
      "metadata": {"name": name, "namespace": "demo"},
      "spec": {
        "podSelector": {"matchLabels": {"role": role}},
        "policyTypes": ["Egress"],
        "egress": [
          {"to": [{"ipBlock": {"cidr": "10.244.0.0/16"}}]},
          {"to": [{"namespaceSelector": {}, "podSelector": {
            "matchLabels": {"k8s-app": "kube-dns"}}}],
           "ports": [{"protocol": "UDP", "port": 53}]}] + extra}}
  return {"apiVersion": "v1", "kind": "List", "items": [
    policy("closed", "closed", []),
    policy("pinhole", "pinhole",
           [{"to": [{"ipBlock": {"cidr": f"{internet_ip}/32"}}]}])]}


def pod_exec(run, pod, *argv):
  """Run a command in pod demo/<pod>; (ok, stdout)."""
  r = subprocess.run([run.kubectl, "exec", "-n", "demo", pod, "--",
                      *argv], capture_output=True, text=True,
                     env=run.env(), check=False)
  return r.returncode == 0, r.stdout.strip()


def http(run, pod, url):
  """`wget -qO-` from a pod: the body, or None."""
  ok, out = pod_exec(run, pod, "busybox", "wget", "-qO-", "-T", "3", url)
  return out if ok else None


def udp_nc(run, pod, ip, port, word="clientip"):
  """agnhost netexec's UDP protocol from a pod, through busybox nc: the
  answer, or None."""
  ok, out = pod_exec(run, pod, "busybox", "sh", "-c",
                     f"echo {word} | busybox nc -u -w 3 {ip} {port}")
  return out if ok and out else None


def ping(run, pod, ip):
  """Whether one ping from a pod is answered."""
  return pod_exec(run, pod, "busybox", "ping", "-c", "1", "-W", "3", ip)[0]


def outside(docker, url):
  """`wget -qO-` from the internet container: the body, or None."""
  r = subprocess.run([docker, "exec", INTERNET, "busybox", "wget", "-qO-",
                      "-T", "3", url], capture_output=True, text=True,
                     check=False)
  return r.stdout.strip() if r.returncode == 0 else None


def peer(body):
  """(address, port) of agnhost's `/clientip` answer, or (None, None)."""
  if not body or ":" not in body:
    return None, None
  addr, port = body.rsplit(":", 1)
  try:
    return addr, int(port)
  except ValueError:
    return addr, None


def scenario(run, results, docker, internet_ip):
  """Every check, into `results`."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  node_ips = {n["metadata"]["name"]: next(
    a["address"] for a in n["status"]["addresses"]
    if a["type"] == "InternalIP") for n in run.kj("get", "nodes")["items"]}
  cidrs = {n["metadata"]["name"]: n["spec"].get("podCIDR")
           for n in run.kj("get", "nodes")["items"]}

  uplinks = base.wait("every agent's uplink", lambda: (
    lambda lines: lines if len(lines) >= len(nodes) else None)(
      base.agent_lines(run, "uplink: ")), timeout=120)
  tables = {}
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    node = p["spec"]["nodeName"]
    text = run.k(
      "exec", "-n", "kube-system", p["metadata"]["name"], "-c", "fd",
      "--", "cat", "/var/lib/f/tables/cluster.txt", quiet=True,
      check=False)
    tables[node] = sorted(
      line.split("#", 1)[0].strip() for line in text.splitlines()
      if line.split("#", 1)[0].strip())
  want = sorted({f"{ip}/32" for ip in node_ips.values()}
                | {c for c in cidrs.values() if c})
  results["1. every uplink attached with its node's address; the "
          "cluster table holds every podCIDR and node"] = (
    all(any(f"{n}: " in u and node_ips[n] in u for u in uplinks)
        for n in nodes)
    and all(t == want for t in tables.values()),
    f"agents: {uplinks}; cluster tables {tables}; want {want}")

  run.k("apply", "-f", "-", stdin=json.dumps(workloads(nodes)))
  base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 7,
            timeout=300)
  clients = base.pods(run, "demo", "role=open")
  r0 = base.reloads(run)

  seen = {c: peer(http(run, c, f"http://{internet_ip}:8080/clientip"))
          for c in clients}
  print(f"\nthe internet host {internet_ip} saw: {seen}")
  results["2. pods reach the internet from their node's address, on a "
          "masquerade port, and the replies come back"] = (
    all(seen[c][0] == node_ips[n] and seen[c][1] in MASQ_PORTS
        for c, (_ip, n) in clients.items()),
    f"seen {seen}; nodes {node_ips}")

  udp_seen = {c: peer(udp_nc(run, c, internet_ip, 8081)) for c in clients}
  pings = {c: ping(run, c, internet_ip) for c in clients}
  results["3. UDP from a pod is masqueraded and answered; a ping is "
          "answered"] = (
    all(udp_seen[c][0] == node_ips[n] for c, (_ip, n) in clients.items())
    and all(pings.values()),
    f"UDP seen {udp_seen}; ping {pings}")

  pod_ips = {name: ip for name, (ip, _n) in base.pods(run, "demo").items()}
  across = {}
  for c, (_ip, n) in clients.items():
    other = next(o for o, (_i, on) in clients.items() if on != n)
    across[(c, other)] = peer(http(
      run, c, f"http://{pod_ips[other]}:8080/clientip"))[0]
  results["4. pod -> pod across nodes keeps the pod's address"] = (
    all(seen_ip == pod_ips[c] for (c, _o), seen_ip in across.items()),
    f"{across}")

  run.k("apply", "-f", "-", stdin=json.dumps(egress_policies(internet_ip)))
  base.wait("the egress policies compiled on every node",
            lambda: all(base.reloads(run)[n] >= r0[n] + 1 for n in r0),
            timeout=120)
  r1 = base.reloads(run)
  closed = {c: http(run, c, f"http://{internet_ip}:8080/clientip")
            for c in base.pods(run, "demo", "role=closed")}
  pinhole = {c: peer(http(run, c, f"http://{internet_ip}:8080/clientip"))
             for c in base.pods(run, "demo", "role=pinhole")}
  inside = {c: http(run, c, f"http://{next(iter(pod_ips.values()))}:8080/"
                    "hostname") is not None
            for c in base.pods(run, "demo", "role=closed")}
  results["5. egress policy is judged on the pod before the masquerade"] = (
    all(v is None for v in closed.values()) and all(inside.values())
    and all(p[0] in node_ips.values() for p in pinhole.values()),
    f"closed -> internet {closed}; closed -> a pod {inside}; pinhole -> "
    f"internet {pinhole}")

  server_node = nodes[1]
  far, near = nodes[0], nodes[1]
  internet = ipaddress.IPv4Address(internet_ip)
  cl = {n: peer(outside(docker, f"http://{node_ips[n]}:{NODEPORT_CLUSTER}"
                        "/clientip")) for n in nodes}
  print(f"\nNodePort {NODEPORT_CLUSTER} (Cluster) from the internet: {cl}")
  results["6. NodePort, externalTrafficPolicy Cluster: the node without a "
          "backend sends the client on from its own address; the node "
          "with one keeps the client"] = (
    cl[far][0] == node_ips[far] and cl[far][1] in MASQ_PORTS
    and cl[near][0] == str(internet),
    f"via {far} (no backend): server saw {cl[far]}; via {near} (the "
    f"server's node, {server_node}): saw {cl[near]}")

  lo = {n: peer(outside(docker, f"http://{node_ips[n]}:{NODEPORT_LOCAL}"
                        "/clientip")) for n in nodes}
  results["7. NodePort, externalTrafficPolicy Local: refused without a "
          "local backend, the client kept with one"] = (
    lo[far] == (None, None) and lo[near][0] == str(internet),
    f"via {far}: {lo[far]}; via {near}: {lo[near]}")

  r2 = base.reloads(run)
  results["8. none of it compiles: masquerade, NodePorts, the cluster "
          "table"] = (
    r2 == r1, f"reloads after the egress policies {r1}, at the end {r2}")


def main():
  """Create the cluster and the internet, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-masq")
  ap.add_argument("--image", default="docker.io/library/f:masq-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:masq-dev")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the internet at the end")
  ap.add_argument("--docker", default="docker")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    (work / "kind.yaml").write_text(svc.KIND_CONFIG)
    run.sh(args.kind, "create", "cluster", "--name", args.name,
           "--config", work / "kind.yaml", "--kubeconfig",
           work / "kubeconfig")
    run.sh(args.kind, "load", "docker-image", "--name", args.name,
           args.image.split("/")[-1], args.compiler_image.split("/")[-1])
    # The internet: on kind's network, no node, nothing routed back to
    # the pods' ranges (its default route is the docker host's).
    run.sh(args.docker, "rm", "-f", INTERNET, check=False, quiet=True)
    run.sh(args.docker, "run", "-d", "--name", INTERNET, "--network",
           "kind", AGNHOST, "netexec", "--http-port=8080",
           "--udp-port=8081")
    internet_ip = json.loads(run.sh(
      args.docker, "inspect", INTERNET, quiet=True))[0][
        "NetworkSettings"]["Networks"]["kind"]["IPAddress"]
    print(f"the internet: {INTERNET} at {internet_ip}")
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
      f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'))
    run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results, args.docker, internet_ip)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
      run.sh(args.docker, "rm", "-f", INTERNET, check=False)
  print()
  ok = len(results) == 8
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
