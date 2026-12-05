#!/usr/bin/env python3
"""LoadBalancer addresses, externalIPs and health checks: kind, two nodes.

Creates a dual-stack kind cluster with `disableDefaultCNI: true` and
`kubeProxyMode: none`, deploys deploy/k8s/f-cni.yaml with NodePorts on,
and plays the cloud: kind has no load balancer, so each LoadBalancer
Service's `status.loadBalancer.ingress` is written with `kubectl patch
--subresource=status`, as the upstream e2e suite's fake load balancer
does, and "the outside" -- a container on kind's docker network that is
no node -- routes each address to the node a load balancer would send
it to. One server runs on the second node. Then, printing a transcript:

  L1. every node holds the LoadBalancer addresses and the external IP as
      frontends of both families, the Local and ranged ones marked
      `+origins` over an origin table, after one compile per node;
  L2. a `Cluster` LoadBalancer from the outside, over IPv4 and IPv6: via
      the node without the server, the server sees that node's address;
      via the server's node, the outside's own;
  L3. a `Local` LoadBalancer from the outside: via the server's node the
      server sees the outside's own address; via the other node nothing
      answers;
  L4. its healthCheckNodePort, asked from the outside over IPv4 and
      IPv6: 200 from the server's node with `localEndpoints: 1`, 503
      from the other with `localEndpoints: 0`, kube-proxy's body;
  L5. loadBalancerSourceRanges: the outside's /32 and /128 admit it, a
      pod is dropped; the ranges moved elsewhere, the outside is dropped
      too -- with no compile;
  L6. an external IP (both families) reached from the outside and from a
      pod;
  L7. in the cluster, the `Local` address is short-circuited: a pod and
      the node without the server reach it over both families, the
      server seeing the pod's own address;
  L8. `ipMode: Proxy`: the address is no frontend anywhere, and a pod's
      packet to it is left for the load balancer (here: unanswered);
  L9. a LoadBalancer's address changed in its status: the new one
      answers the outside, the old one is gone from every node's
      tables, with no compile;
  L10. every LoadBalancer and external IP Service deleted: no address
      left in any node's tables, the origin tables gone (one compile per
      node), and the health-check port closed on both nodes.

`--node-storage DIR` keeps each node's containerd in DIR/<role> (as
root; `sudo rm -rf` it afterwards).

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
import kind_dualstack as dual  # noqa: E402
import kind_masq as masq  # noqa: E402
import kind_conformance  # noqa: E402

REPO = base.REPO
AGNHOST = base.AGNHOST
OUTSIDE = "f-lb-outside"
# The load balancer's addresses: on no network, routed by the outside.
LB = {"cluster": ("198.51.100.10", "2001:db8:100::10"),
      "local": ("198.51.100.11", "2001:db8:100::11"),
      "ranged": ("198.51.100.12", "2001:db8:100::12"),
      "proxied": ("198.51.100.14", "2001:db8:100::14")}
EXTERNAL = ("198.51.100.13", "2001:db8:100::13")
MOVED = ("198.51.100.20", "2001:db8:100::20")
ELSEWHERE = ["203.0.113.0/24", "2001:db8:5::/48"]
HEALTH_PORT = 32100


def svc(name, kind="LoadBalancer", **spec):
  """A dual-stack Service of demo/server on port 80."""
  return {"apiVersion": "v1", "kind": "Service",
          "metadata": {"name": name, "namespace": "demo"},
          "spec": {"type": kind, "selector": {"app": "server"},
                   "ipFamilyPolicy": "RequireDualStack",
                   "ipFamilies": ["IPv4", "IPv6"],
                   "ports": [{"name": "web", "port": 80,
                              "targetPort": "http"}],
                   **spec}}


def workloads(nodes, outside_ips):
  """The server on the second node, a client pod on the first, and the
  Services under test."""
  return {"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Namespace",
     "metadata": {"name": "demo"}},
    {"apiVersion": "apps/v1", "kind": "Deployment",
     "metadata": {"name": "server", "namespace": "demo"},
     "spec": {
       "replicas": 1,
       "selector": {"matchLabels": {"app": "server"}},
       "template": {
         "metadata": {"labels": {"app": "server"}},
         "spec": {
           "nodeName": nodes[1],
           "tolerations": [{"operator": "Exists"}],
           "containers": [{
             "name": "netexec", "image": AGNHOST,
             "args": ["netexec", "--http-port=8080"],
             "ports": [{"name": "http", "containerPort": 8080}],
             "readinessProbe": {
               "httpGet": {"path": "/healthz", "port": 8080},
               "periodSeconds": 2}}]}}}},
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "client", "namespace": "demo"},
     "spec": {"nodeName": nodes[0],
              "tolerations": [{"operator": "Exists"}],
              "containers": [{"name": "c", "image": AGNHOST,
                              "args": ["pause"]}]}},
    svc("cluster", externalTrafficPolicy="Cluster"),
    svc("local", externalTrafficPolicy="Local",
        healthCheckNodePort=HEALTH_PORT),
    svc("ranged", externalTrafficPolicy="Cluster",
        loadBalancerSourceRanges=[f"{outside_ips[0]}/32",
                                  f"{outside_ips[1]}/128"]),
    svc("proxied", externalTrafficPolicy="Cluster"),
    svc("external", kind="ClusterIP", externalIPs=list(EXTERNAL)),
  ]}


def set_ingress(run, name, ips, mode=None):
  """Write demo/<name>'s load balancer addresses, as a cloud would."""
  ingress = [{"ip": ip, **({"ipMode": mode} if mode else {})}
             for ip in ips]
  run.k("patch", "svc", "-n", "demo", name, "--subresource=status",
        "--type=merge", "-p", json.dumps(
          {"status": {"loadBalancer": {"ingress": ingress}}}))


def route(docker, addr, via):
  """The outside sends `addr` to the node at `via`."""
  six = ["-6"] if ":" in addr else []
  plen = 128 if ":" in addr else 32
  subprocess.run([docker, "exec", OUTSIDE, "busybox", "ip", *six, "route",
                  "replace",
                  f"{addr}/{plen}", "via", via], check=True,
                 capture_output=True)


def from_outside(docker, addr, path="clientip", port=80):
  """`wget` from the outside: the body, or None."""
  r = subprocess.run([docker, "exec", OUTSIDE, "busybox", "wget", "-qO-",
                      "-T", "3", masq.url(addr, port, path)],
                     capture_output=True, text=True, check=False)
  return r.stdout.strip() if r.returncode == 0 else None


def health(docker, addr):
  """The health check of the Local Service at node `addr`, asked from
  the outside in plain HTTP/1.0 (a 503's body too): (status, parsed
  body), or (None, None) when nothing answers."""
  r = subprocess.run([docker, "exec", OUTSIDE, "busybox", "sh", "-c",
                      "printf 'GET /healthz HTTP/1.0\\r\\n\\r\\n' | "
                      f"busybox nc -w 3 {addr} {HEALTH_PORT}"],
                     capture_output=True, text=True, check=False)
  # Text mode has turned every CRLF into a newline.
  head, _, text = r.stdout.partition("\n\n")
  m = re.match(r"HTTP/1\.[01] (\d{3})", head)
  if not m:
    return None, None
  try:
    body = json.loads(text)
  except ValueError:
    body = {"unreadable": text[:200]}
  return int(m.group(1)), body


def tables(run, name):
  """node -> the lines of fd's table file `name` (None if none)."""
  out = {}
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    r = subprocess.run([run.kubectl, "exec", "-n", "kube-system",
                        p["metadata"]["name"], "-c", "fd", "--", "cat",
                        f"/var/lib/f/tables/{name}.txt"],
                       capture_output=True, text=True, env=run.env(),
                       check=False)
    out[p["spec"]["nodeName"]] = (
      [line.split("#", 1)[0].strip() for line in r.stdout.splitlines()
       if line.split("#", 1)[0].strip()] if r.returncode == 0 else None)
  return out


def frontends(run):
  """node -> {frontend key: value} over both families' tables."""
  out = {}
  for name in ("services", "services6"):
    for node, lines in tables(run, name).items():
      for line in lines or ():
        key, _, value = line.replace("=", " ").partition(" ")
        out.setdefault(node, {})[key] = value.strip()
  return out


def key(addr, port=80):
  """The frontend key of addr:port/tcp."""
  return (f"[{ipaddress.ip_address(addr)}]:{port}/tcp" if ":" in addr
          else f"{addr}:{port}/tcp")


def policy_has_origins(run):
  """node -> whether the running bundle declares the origin tables."""
  out = {}
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    manifest = run.k("exec", "-n", "kube-system", p["metadata"]["name"],
                     "-c", "agent", "--", "cat",
                     "/var/lib/f/compiled/current/manifest.json",
                     quiet=True, check=False)
    out[p["spec"]["nodeName"]] = "svc_origins" in manifest
  return out


def scenario(run, results, docker, outside_ips):
  """Every check, into `results`."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  addrs = dual.node_addrs(run)
  far, near = nodes[0], nodes[1]
  r0 = base.reloads(run)

  run.k("apply", "-f", "-", stdin=json.dumps(workloads(nodes, outside_ips)))
  base.wait("the server and the client", lambda: {"client"} <= set(
    dual.pod_ips(run, "demo")) and dual.pod_ips(run, "demo", "app=server"),
    timeout=300)
  for name in ("cluster", "local", "ranged"):
    set_ingress(run, name, LB[name])
  set_ingress(run, "proxied", LB["proxied"], mode="Proxy")
  client = dual.pod_ips(run, "demo")["client"]
  # The load balancer: every address to the server's node, as a Local
  # one's health check would choose; L2 and L3 move them.
  for addr in [a for name in ("cluster", "local", "ranged", "proxied")
               for a in LB[name]] + list(EXTERNAL) + list(MOVED):
    route(docker, addr, addrs[near][str(dual.family_of(addr))])

  want = [key(a) for name in ("cluster", "local", "ranged")
          for a in LB[name]] + [key(a) for a in EXTERNAL]
  fronts = base.wait("every node's LoadBalancer frontends", lambda: (
    lambda f: f if len(f) == len(nodes) and all(
      all(k in v for k in want) for v in f.values()) else None)(
        frontends(run)), timeout=120)
  marked = all(
    v[key(a)].endswith("+origins") for v in fronts.values()
    for name in ("local", "ranged") for a in LB[name])
  plain = all(not v[key(a)].endswith("+origins") for v in fronts.values()
              for a in LB["cluster"] + EXTERNAL)
  origins = tables(run, "svc_origins")
  origins6 = tables(run, "svc_origins6")
  r1 = base.wait("one compile per node for the origins", lambda: (
    lambda r: r if all(r[n] >= r0[n] + 1 for n in r0) else None)(
      base.reloads(run)), timeout=120)
  results["L1. every node holds the LoadBalancer addresses and the "
          "external IP; Local and ranged ones +origins over origin "
          "tables, after a compile"] = (
    marked and plain and all(origins.values()) and all(origins6.values()),
    f"marked={marked} plain={plain} origins={origins} "
    f"origins6={origins6} reloads {r0} -> {r1}")

  # L2. Cluster: via the far node, then the near one.
  seen = {}
  for via in (far, near):
    for fam, addr in zip(("4", "6"), LB["cluster"]):
      route(docker, addr, addrs[via][fam])
      seen[(via, fam)] = dual.host_of(dual.settle(
        lambda addr=addr: from_outside(docker, addr), lambda b: b,
        timeout=10))
  results["L2. a Cluster LoadBalancer from the outside: via the node "
          "without the server it is SNATed, via the server's node the "
          "client is kept; both families"] = (
    seen[(far, "4")] == addrs[far]["4"]
    and ipaddress.ip_address(seen[(far, "6")] or "::")
    == ipaddress.ip_address(addrs[far]["6"])
    and seen[(near, "4")] == outside_ips[0]
    and ipaddress.ip_address(seen[(near, "6")] or "::")
    == ipaddress.ip_address(outside_ips[1]),
    f"server saw {seen}; nodes {addrs}; outside {outside_ips}")

  # L3. Local.
  local = {}
  for via in (near, far):
    for fam, addr in zip(("4", "6"), LB["local"]):
      route(docker, addr, addrs[via][fam])
      local[(via, fam)] = dual.host_of(from_outside(docker, addr))
  for fam, addr in zip(("4", "6"), LB["local"]):
    route(docker, addr, addrs[near][fam])
  results["L3. a Local LoadBalancer from the outside: the server's node "
          "keeps the client, the other node does not answer; both "
          "families"] = (
    local[(near, "4")] == outside_ips[0]
    and ipaddress.ip_address(local[(near, "6")] or "::")
    == ipaddress.ip_address(outside_ips[1])
    and local[(far, "4")] is None and local[(far, "6")] is None,
    f"{local}")

  # L4. The health check.
  checks = {(n, f): health(docker, addrs[n][f]) for n in nodes
            for f in "46"}
  results["L4. the health-check node port: 200 and localEndpoints 1 on "
          "the server's node, 503 and 0 on the other; both families"] = (
    all(checks[(near, f)][0] == 200
        and (checks[(near, f)][1] or {}).get("localEndpoints") == 1
        and checks[(far, f)][0] == 503
        and (checks[(far, f)][1] or {}).get("localEndpoints") == 0
        and (checks[(near, f)][1] or {}).get("service") == {
          "namespace": "demo", "name": "local"}
        for f in "46"),
    f"{checks}")

  # L5. Source ranges.
  admitted = [dual.host_of(from_outside(docker, a)) for a in LB["ranged"]]
  pod_in = [dual.wget(run, "client", masq.url(a, 80, "hostname"))
            for a in LB["ranged"]]
  run.k("patch", "svc", "-n", "demo", "ranged", "--type=merge", "-p",
        json.dumps({"spec": {"loadBalancerSourceRanges": ELSEWHERE}}))
  dropped = dual.settle(
    lambda: [from_outside(docker, a) for a in LB["ranged"]],
    lambda got: got == [None, None], timeout=30)
  r2 = base.reloads(run)
  results["L5. source ranges: the outside's admits it and not a pod; "
          "moved elsewhere, the outside is dropped, with no compile"] = (
    admitted[0] is not None and admitted[1] is not None
    and pod_in == [None, None] and dropped == [None, None] and r2 == r1,
    f"outside {admitted} -> {dropped}; pod {pod_in}; reloads {r1} -> "
    f"{r2}")

  # L6. External IPs.
  ext_out = [dual.host_of(from_outside(docker, a)) for a in EXTERNAL]
  ext_pod = [dual.wget(run, "client", masq.url(a, 80, "hostname"))
             for a in EXTERNAL]
  results["L6. an external IP from the outside and from a pod; both "
          "families"] = (
    ext_out[0] == outside_ips[0]
    and ipaddress.ip_address(ext_out[1] or "::")
    == ipaddress.ip_address(outside_ips[1])
    and all(ext_pod),
    f"outside saw {ext_out}; pod got {ext_pod}")

  # L7. The Local address from inside the cluster.
  pod_seen = [dual.host_of(dual.wget(run, "client",
                                     masq.url(a, 80, "clientip")))
              for a in LB["local"]]
  node_seen = [dual.host_of(dual.curl(docker, far,
                                      masq.url(a, 80, "clientip")))
               for a in LB["local"]]
  results["L7. the Local address short-circuited in the cluster: a pod "
          "and the node without the server reach it, the pod seen as "
          "itself; both families"] = (
    pod_seen[0] == client["4"]
    and ipaddress.ip_address(pod_seen[1] or "::")
    == ipaddress.ip_address(client["6"])
    and all(node_seen),
    f"pod {client} seen as {pod_seen}; node {far} seen as {node_seen}")

  # L8. ipMode: Proxy.
  fronts = frontends(run)
  none_here = all(key(a) not in v for v in fronts.values()
                  for a in LB["proxied"])
  pod_proxied = [dual.wget(run, "client", masq.url(a, 80, "hostname"))
                 for a in LB["proxied"]]
  results["L8. ipMode Proxy: the address is no frontend, and a pod's "
          "packet to it goes to the load balancer (none here)"] = (
    none_here and pod_proxied == [None, None],
    f"absent from every node={none_here}; pod got {pod_proxied}")

  # L9. An address change.
  r3 = base.reloads(run)
  set_ingress(run, "cluster", MOVED)
  moved = dual.settle(
    lambda: [dual.host_of(from_outside(docker, a)) for a in MOVED],
    lambda got: all(got), timeout=30)
  fronts = frontends(run)
  old_gone = all(key(a) not in v for v in fronts.values()
                 for a in LB["cluster"])
  r4 = base.reloads(run)
  results["L9. a changed address answers, the old one leaves every node, "
          "with no compile"] = (
    all(moved) and old_gone and r4 == r3,
    f"new answers {moved}; old gone={old_gone}; reloads {r3} -> {r4}")

  # L10. Removal.
  run.k("delete", "svc", "-n", "demo", "cluster", "local", "ranged",
        "proxied", "external")
  r5 = base.wait("the origins compiled out on every node", lambda: (
    lambda r: r if all(r[n] >= r4[n] + 1 for n in r4) else None)(
      base.reloads(run)), timeout=120)
  every = ([a for name in LB for a in LB[name]] + list(EXTERNAL)
           + list(MOVED))

  def clean():
    f = frontends(run)
    return f if all(key(a) not in v for v in f.values()
                    for a in every) else None
  fronts = base.wait("no address left", clean, timeout=60)
  gone = tables(run, "svc_origins")
  closed = dual.settle(
    lambda: {(n, f): health(docker, addrs[n][f])[0] for n in nodes
             for f in "46"},
    lambda c: all(v is None for v in c.values()), timeout=30)
  manifests = policy_has_origins(run)
  results["L10. every LoadBalancer and external IP deleted: no address "
          "in any table, the origin tables compiled out, the health "
          "check closed"] = (
    bool(fronts) and not any(manifests.values())
    and all(v is None for v in closed.values()),
    f"origin tables {gone}; policy names origins {manifests}; health "
    f"{closed}; reloads {r4} -> {r5}")


def main():
  """Create the cluster and the outside, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-lb")
  ap.add_argument("--set", action="append", metavar="KEY=VALUE",
                  help="an f-cni-config setting (repeatable), e.g. "
                  "--set nodeport-acceleration=xdp")
  ap.add_argument("--image", default="docker.io/library/f:lb-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:lb-dev")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role>")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the outside at the end")
  ap.add_argument("--docker", default="docker")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    if args.node_storage:
      for role in ("control-plane", "worker"):
        (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                       exist_ok=True)
    (work / "kind.yaml").write_text(
      dual.kind_config(args.node_storage, no_kube_proxy=True))
    run.sh(args.kind, "create", "cluster", "--name", args.name,
           "--config", work / "kind.yaml", "--kubeconfig",
           work / "kubeconfig")
    run.sh(args.kind, "load", "docker-image", "--name", args.name,
           args.image.split("/")[-1], args.compiler_image.split("/")[-1])
    # The outside: on kind's network, no node; it routes the load
    # balancer's addresses to a node, as a load balancer would.
    run.sh(args.docker, "rm", "-f", OUTSIDE, check=False, quiet=True)
    run.sh(args.docker, "run", "-d", "--name", OUTSIDE, "--network",
           "kind", "--cap-add", "NET_ADMIN", AGNHOST, "pause")
    net = json.loads(run.sh(
      args.docker, "inspect", OUTSIDE, quiet=True))[0][
        "NetworkSettings"]["Networks"]["kind"]
    outside_ips = (net["IPAddress"],
                   str(ipaddress.IPv6Address(net["GlobalIPv6Address"])))
    print(f"the outside: {OUTSIDE} at {outside_ips}")
    cp = next(n for n in run.kj("get", "nodes")["items"]
              if "node-role.kubernetes.io/control-plane"
              in n["metadata"].get("labels", {}))
    api = masq.internal_ip(cp, 4)
    manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
    manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
    manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                      args.compiler_image, manifest)
    anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
    assert anchor in manifest
    manifest = manifest.replace(anchor, anchor + (
      f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'
      + "".join(f'  {k}: "{v}"\n'
                for k, v in kind_conformance.config_sets(args))))
    run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results, args.docker, outside_ips)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
      run.sh(args.docker, "rm", "-f", OUTSIDE, check=False)
  print()
  ok = len(results) == 10
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
