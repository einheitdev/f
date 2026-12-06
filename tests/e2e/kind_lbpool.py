#!/usr/bin/env python3
"""LoadBalancerPools: f gives out the addresses and announces them.

Creates a dual-stack kind cluster of three nodes with
`disableDefaultCNI: true` and `kubeProxyMode: none`, deploys
deploy/k8s/f-cni.yaml with NodePorts on and no MetalLB, and makes a
LoadBalancerPool out of the top of kind's own docker network, in both
families. "The outside" is a container on that network that is no node
and has no route to anything: it reaches a LoadBalancer address only if
some node answers ARP (IPv4) or neighbour solicitations (IPv6) for it.
A server runs on every node, and one more on the first worker only.
Then, printing a transcript:

  P1. a Service of class f.einheit.dev/lb gets the pool's first address
      of each family in its status; `kubectl get loadbalancerpools`
      counts it;
  P2. the outside reaches both addresses, exactly one node says it
      announces them, and the outside's neighbour table holds that
      node's MAC for both;
  P3. a Service with no class is left alone until the pool says
      `default: true`, and then gets an address;
  P4. a requested address (`f.einheit.dev/lb-address`) is given; a
      second Service asking for the same one gets none and an
      `AddressInUse` Event;
  P5. `externalTrafficPolicy: Local`: announced by the node with the
      endpoint, and the server sees the outside's own address, both
      families;
  P6. the announcing node's f pod is deleted: another node takes the
      address over (the outside's neighbour entry changes without the
      outside asking: gratuitous ARP) and the outside is answered; the
      time is printed;
  P7. a worker that announces is killed (`docker kill`): the same,
      within lb.py's DEAD_AFTER plus a pass plus slack; the time is
      printed; the worker is started again and one node announces;
  P8. a Service deleted: its address is announced by nobody, the
      outside is not answered, the pool counts it free, and the next
      Service gets it;
  P9. a Service that stops being a LoadBalancer loses its address the
      same way;
  P10. `kubectl f status` shows the pool, each address and its
      announcer, and is healthy.

Never touches the machine's own network: everything runs inside kind's
node containers and one container on kind's own docker network.
`--delete` removes the cluster and the container at the end.
"""

import argparse
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_dualstack as dual  # noqa: E402
import kind_masq as masq  # noqa: E402

REPO = base.REPO
AGNHOST = base.AGNHOST
OUTSIDE = "f-lbpool-outside"
LB_CLASS = "f.einheit.dev/lb"
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  ipFamily: dual
  kubeProxyMode: "none"
  podSubnet: 10.244.0.0/16,fd00:10:244::/56
  serviceSubnet: 10.96.0.0/16,fd00:10:96::/112
nodes:
  - role: control-plane
  - role: worker
  - role: worker
"""
# agent/f_agent/lb.py: a dead node is replaced DEAD_AFTER seconds after
# its last renewal, plus a pass; the rest is this script's polling.
HARD_FAILOVER_MAX = 4.0 + 0.5 + 2.0
# A deleted pod's agent gives its Lease up after the pod's preStop hook.
SOFT_FAILOVER_MAX = 4.0
CHECKS = 10

def pool_ranges(docker):
  """(IPv4 range, IPv6 range) at the top of kind's docker network,
  where docker's own allocation (from the bottom) does not reach."""
  net = json.loads(subprocess.run(
    [docker, "network", "inspect", "kind"], capture_output=True, text=True,
    check=True).stdout)[0]
  out = {}
  for cfg in net["IPAM"]["Config"]:
    subnet = ipaddress.ip_network(cfg["Subnet"])
    if subnet.version == 4:
      top = int(subnet.broadcast_address)
      out[4] = (ipaddress.ip_address(top - 55), ipaddress.ip_address(top - 40))
    else:
      low = int(subnet.network_address) + 0xffff0100
      out[6] = (ipaddress.ip_address(low), ipaddress.ip_address(low + 15))
  return (f"{out[4][0]}-{out[4][1]}", f"{out[6][0]}-{out[6][1]}"), out

def pool(ranges, **spec):
  """The LoadBalancerPool under test."""
  return {"apiVersion": "f.einheit.dev/v1alpha1",
          "kind": "LoadBalancerPool", "metadata": {"name": "kind"},
          "spec": {"addresses": list(ranges), **spec}}

def svc(name, app="server", cls=LB_CLASS, annotations=None, **spec):
  """A dual-stack LoadBalancer Service of demo/<app> on port 80."""
  body = {"type": "LoadBalancer", "selector": {"app": app},
          "ipFamilyPolicy": "RequireDualStack",
          "ipFamilies": ["IPv4", "IPv6"],
          "ports": [{"name": "web", "port": 80, "targetPort": 8080}],
          **spec}
  if cls:
    body["loadBalancerClass"] = cls
  return {"apiVersion": "v1", "kind": "Service",
          "metadata": {"name": name, "namespace": "demo",
                       "annotations": annotations or {}},
          "spec": body}

def _netexec(labels, **pod):
  return {"metadata": {"labels": labels},
          "spec": {"tolerations": [{"operator": "Exists"}],
                   "terminationGracePeriodSeconds": 1,
                   "containers": [{
                     "name": "netexec", "image": AGNHOST,
                     "args": ["netexec", "--http-port=8080"],
                     "readinessProbe": {
                       "httpGet": {"path": "/healthz", "port": 8080},
                       "periodSeconds": 2}}], **pod}}

def workloads(lone_node):
  """A server on every node, and one on `lone_node` only."""
  return {"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Namespace",
     "metadata": {"name": "demo"}},
    {"apiVersion": "apps/v1", "kind": "DaemonSet",
     "metadata": {"name": "server", "namespace": "demo"},
     "spec": {"selector": {"matchLabels": {"app": "server"}},
              "template": _netexec({"app": "server"})}},
    {"apiVersion": "apps/v1", "kind": "Deployment",
     "metadata": {"name": "lone", "namespace": "demo"},
     "spec": {"replicas": 1,
              "selector": {"matchLabels": {"app": "lone"}},
              "template": _netexec({"app": "lone"}, nodeName=lone_node)}},
  ]}

def apply(run, *docs):
  """kubectl apply of `docs`."""
  run.k("apply", "-f", "-", stdin=json.dumps(
    {"apiVersion": "v1", "kind": "List", "items": list(docs)}), quiet=True)

def ingress(run, name):
  """demo/<name>'s LoadBalancer addresses, in order."""
  r = subprocess.run([run.kubectl, "get", "svc", "-n", "demo", name, "-o",
                      "json"], capture_output=True, text=True,
                     env=run.env(), check=False)
  if r.returncode:
    return []
  return [i["ip"] for i in json.loads(r.stdout).get("status", {}).get(
    "loadBalancer", {}).get("ingress") or []]

def wait_ingress(run, name, count=2, timeout=60):
  """The addresses once demo/<name> has `count` of them."""
  return base.wait(f"demo/{name}'s addresses", lambda: (
    lambda a: a if len(a) == count else None)(ingress(run, name)),
    timeout=timeout, every=0.5)

def f_pods(run):
  """node -> its f pod's name (pods being deleted left out)."""
  return {p["spec"]["nodeName"]: p["metadata"]["name"]
          for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                          "app.kubernetes.io/name=f")["items"]
          if not p["metadata"].get("deletionTimestamp")}

def agents(run):
  """node -> the `lb` part of its agent's /status ({} when the agent
  does not answer)."""
  out = {}
  for node, pod in sorted(f_pods(run).items()):
    r = subprocess.run([run.kubectl, "exec", "-n", "kube-system", pod, "-c",
                        "agent", "--", "f-agent", "status", "--json"],
                       capture_output=True, text=True, env=run.env(),
                       check=False)
    try:
      out[node] = json.loads(r.stdout).get("lb") or {}
    except ValueError:
      out[node] = {}
  return out

def announcers(run):
  """address -> the nodes whose agent says it announces it."""
  out = {}
  for node, doc in agents(run).items():
    for a in doc.get("announcing") or ():
      out.setdefault(a["address"], []).append(node)
  return out

def all_alive(run, nodes, timeout=600):
  """Wait until every node's agent says it is alive to announce: a
  failover is only measured against nodes that could all have taken
  the address."""
  base.wait("every node's agent alive to announce", lambda: (
    lambda docs: sorted(n for n, d in docs.items() if d.get("alive"))
    == sorted(nodes))(agents(run)), timeout=timeout)

def one_announcer(run, addresses, timeout=60):
  """The one node that announces every address of `addresses`, once
  exactly one does; None if that never settles."""
  def look():
    got = announcers(run)
    owners = [tuple(got.get(a, ())) for a in addresses]
    if all(len(o) == 1 for o in owners) and len(set(owners)) == 1:
      return owners[0][0]
    return None
  return dual.settle(look, bool, timeout=timeout)

def mac_of(docker, node):
  """The MAC of a node container's eth0."""
  return subprocess.run([docker, "exec", node, "cat",
                         "/sys/class/net/eth0/address"],
                        capture_output=True, text=True,
                        check=True).stdout.strip()

def neighbour(docker, addr):
  """The MAC the outside holds for `addr`, or None."""
  r = subprocess.run([docker, "exec", OUTSIDE, "busybox", "ip", "neigh",
                      "show", addr], capture_output=True, text=True,
                     check=False)
  m = re.search(r"lladdr (\S+)", r.stdout)
  return m.group(1) if m and "FAILED" not in r.stdout else None

def from_outside(docker, addr, path="hostname", timeout=2):
  """`wget` from the outside: the body, or None."""
  r = subprocess.run([docker, "exec", OUTSIDE, "busybox", "wget", "-qO-",
                      "-T", str(timeout), masq.url(addr, 80, path)],
                     capture_output=True, text=True, check=False)
  return r.stdout.strip() if r.returncode == 0 else None

def reach(docker, addrs, path="hostname", timeout=30):
  """{address: body} once the outside is answered at every address
  (the last answers after `timeout`)."""
  return dual.settle(lambda: {a: from_outside(docker, a, path)
                              for a in addrs},
                     lambda got: all(got.values()), timeout=timeout)

def takeover(docker, addrs, old_mac, macs, limit=60.0):
  """Seconds until the outside's neighbour entry for every address of
  `addrs` is another node's MAC than `old_mac`, with the outside not
  asking: the gratuitous frames did it. (seconds or None, the MACs)."""
  start = time.monotonic()
  known = set(macs.values()) - {old_mac}
  seen = {}
  while time.monotonic() - start < limit:
    seen = {a: neighbour(docker, a) for a in addrs}
    if all(m in known for m in seen.values()):
      return time.monotonic() - start, seen
    time.sleep(0.05)
  return None, seen

def events(run, name, reason):
  """The Events of `reason` on Service demo/<name>."""
  items = run.kj("get", "events", "-n", "demo", "--field-selector",
                 f"involvedObject.name={name},reason={reason}")["items"]
  return [e["message"] for e in items]

def pool_status(run):
  """The pool's status."""
  return run.kj("get", "loadbalancerpool", "kind").get("status") or {}

def kubectl_f(run, args, *argv):
  """`kubectl f` from this tree: (exit status, output)."""
  cmd = [sys.executable, "-m", "kubectl_f", "--kubectl", args.kubectl,
         "--kubeconfig", str(run.kubeconfig), *argv]
  env = dict(run.env(), PYTHONPATH=str(REPO / "kubectl-f"))
  r = subprocess.run(cmd, capture_output=True, text=True, env=env,
                     check=False)
  return r.returncode, r.stdout + r.stderr

def scenario(run, results, args, outside_ips):
  """Every check, into `results`."""
  docker = args.docker
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  workers = [n for n in nodes if "control-plane" not in n]
  macs = {n: mac_of(docker, n) for n in nodes}
  ranges, ends = pool_ranges(docker)
  first = (str(ends[4][0]), str(ends[6][0]))
  print(f"the pool: {ranges}; nodes {macs}")
  apply(run, *workloads(workers[0])["items"])
  base.wait("a server on every node and the lone one", lambda: (
    len(dual.pod_ips(run, "demo", "app=server")) == len(nodes)
    and dual.pod_ips(run, "demo", "app=lone")), timeout=300)

  # P1. The first Service.
  apply(run, pool(ranges), svc("web"))
  web = wait_ingress(run, "web")
  status = base.wait("the pool's counts", lambda: (
    lambda s: s if s.get("used") == 2 else None)(pool_status(run)),
    timeout=30, every=0.5)
  listing = run.k("get", "loadbalancerpools")
  results["P1. a Service of f's class gets the pool's first addresses; "
          "the pool counts them"] = (
    tuple(web) == first and status == {
      "total": 32, "used": 2, "free": 30, "problem": ""}
    and bool(re.search(r"\b2\s+30\b", listing)),
    f"ingress {web}; status {status}; kubectl get:\n{listing}")

  # P2. Reached from the outside; one announcer; its MAC.
  got = reach(docker, web)
  owner = one_announcer(run, web)
  held = {a: neighbour(docker, a) for a in web}
  results["P2. the outside reaches both addresses (ARP and neighbour "
          "solicitations are answered), by exactly one node, whose MAC "
          "the outside holds"] = (
    all(got.values()) and owner is not None
    and all(m == macs[owner] for m in held.values()),
    f"answers {got}; announcer {owner}; the outside's neighbours {held}")

  # P3. No class: not f's, until the pool is the default.
  apply(run, svc("plain", cls=None))
  time.sleep(10)
  before = ingress(run, "plain")
  apply(run, pool(ranges, default=True))
  plain = dual.settle(lambda: ingress(run, "plain"),
                      lambda a: len(a) == 2, timeout=30)
  results["P3. a Service with no class is left alone until the pool is "
          "the default, and then gets its addresses"] = (
    before == [] and len(plain) == 2 and all(reach(docker, plain).values()),
    f"before {before}; after {plain}")

  # P4. A requested address; no sharing.
  want = (str(ends[4][1]), str(ends[6][1]))
  note = {"f.einheit.dev/lb-address": ",".join(want)}
  apply(run, svc("asked", annotations=note))
  asked = wait_ingress(run, "asked")
  apply(run, svc("greedy", annotations=note))
  refused = dual.settle(lambda: events(run, "greedy", "AddressInUse"),
                        bool, timeout=30)
  results["P4. a requested address is given; a second Service asking "
          "for it gets none and an AddressInUse Event"] = (
    tuple(asked) == want and ingress(run, "greedy") == [] and bool(refused),
    f"asked {asked}; greedy {ingress(run, 'greedy')}; events {refused}")
  run.k("delete", "svc", "-n", "demo", "greedy", "plain", quiet=True)

  # P5. Local: where the endpoint is, and the client's address kept.
  apply(run, svc("local", app="lone", externalTrafficPolicy="Local"))
  local = wait_ingress(run, "local")
  local_owner = one_announcer(run, local)
  seen = reach(docker, local, path="clientip")
  kept = [dual.host_of(seen[a]) for a in local]
  results["P5. a Local Service is announced by the node with its "
          "endpoint, and the server sees the outside's own address"] = (
    local_owner == workers[0] and kept[0] == outside_ips[0]
    and ipaddress.ip_address(kept[1] or "::")
    == ipaddress.ip_address(outside_ips[1]),
    f"announcer {local_owner} (endpoint on {workers[0]}); server saw "
    f"{kept}; the outside is {outside_ips}")

  # P6. The announcer's agent goes: another node takes over.
  all_alive(run, nodes)
  owner = one_announcer(run, web)
  reach(docker, web)
  old_pod = f_pods(run)[owner]
  run.k("delete", "pod", "-n", "kube-system", old_pod, "--wait=false",
        quiet=True)
  took, held = takeover(docker, web, macs[owner], macs)
  again = reach(docker, web, timeout=20)
  base.wait("the deleted f pod replaced", lambda: f_pods(run).get(
    owner) not in (None, old_pod), timeout=300)
  all_alive(run, nodes)
  settled = one_announcer(run, web, timeout=90)
  print(f"failover, the announcer's f pod deleted: {took} s")
  results["P6. the announcer's f pod deleted: another node takes the "
          f"addresses over within {SOFT_FAILOVER_MAX} s of the delete, "
          "the outside is answered, and one node announces afterwards"] = (
    took is not None and took <= SOFT_FAILOVER_MAX and all(again.values())
    and settled is not None,
    f"measured {took} s; the outside's neighbours {held}; answers "
    f"{again}; announcer now {settled}")

  # P7. A worker that announces is killed.
  victim, name, addrs = None, None, None
  for i in range(8):
    name = f"hard{i}"
    apply(run, svc(name))
    addrs = wait_ingress(run, name)
    victim = one_announcer(run, addrs)
    if victim in workers[1:]:
      break
    run.k("delete", "svc", "-n", "demo", name, quiet=True)
    victim = None
  if victim is None:
    raise RuntimeError("no Service landed on the second worker")
  reach(docker, addrs)
  subprocess.run([docker, "kill", victim], check=True, capture_output=True)
  took, held = takeover(docker, addrs, macs[victim], macs)
  again = reach(docker, addrs, timeout=60)
  print(f"failover, the announcing node killed: {took} s")
  subprocess.run([docker, "start", victim], check=True, capture_output=True)
  all_alive(run, nodes)
  settled = one_announcer(run, addrs, timeout=120)
  results["P7. the announcing node killed: another node takes the "
          f"addresses over within {HARD_FAILOVER_MAX} s, the outside is "
          "answered, and one node announces after the node is back"] = (
    took is not None and took <= HARD_FAILOVER_MAX and all(again.values())
    and settled is not None,
    f"{name} on {victim}: measured {took} s; the outside's neighbours "
    f"{held}; answers {again}; announcer now {settled}")

  # P8. Deleted: free, silent, and given to the next.
  used = pool_status(run).get("used")
  run.k("delete", "svc", "-n", "demo", "web", quiet=True)
  silent = dual.settle(lambda: [a for a in web if a in announcers(run)],
                       lambda left: not left, timeout=30)
  subprocess.run([docker, "exec", OUTSIDE, "busybox", "ip", "neigh",
                  "flush", "dev", "eth0"], check=False, capture_output=True)
  unanswered = {a: from_outside(docker, a) for a in web}
  freed = dual.settle(lambda: pool_status(run).get("used"),
                      lambda n: n == used - 2, timeout=30)
  apply(run, svc("next"))
  nxt = wait_ingress(run, "next")
  results["P8. a deleted Service's addresses are announced by nobody, "
          "unanswered, counted free, and the next Service's"] = (
    not silent and not any(unanswered.values()) and freed == used - 2
    and tuple(nxt) == first and all(reach(docker, nxt).values()),
    f"still announced {silent}; answers {unanswered}; used {used} -> "
    f"{freed}; next got {nxt}")

  # P9. No longer a LoadBalancer.
  run.k("patch", "svc", "-n", "demo", "asked", "--type=json", "-p",
        json.dumps([
          {"op": "replace", "path": "/spec/type", "value": "ClusterIP"},
          {"op": "remove", "path": "/spec/loadBalancerClass"}]), quiet=True)
  gone = dual.settle(lambda: [a for a in asked if a in announcers(run)],
                     lambda left: not left, timeout=30)
  results["P9. a Service that stops being a LoadBalancer has no "
          "address and is not announced"] = (
    ingress(run, "asked") == [] and not gone,
    f"ingress {ingress(run, 'asked')}; still announced {gone}")

  # P10. kubectl f status.
  rc, text = 1, ""
  for _ in range(20):
    rc, text = kubectl_f(run, args, "status")
    if rc == 0:
      break
    time.sleep(3)
  results["P10. kubectl f status shows the pool, the addresses and "
          "their announcers, and is healthy"] = (
    rc == 0 and "ANNOUNCED BY" in text and "NOBODY" not in text
    and all(a in text for a in nxt + local),
    f"exit {rc}\n{text}")

def main():
  """Create the cluster and the outside, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-lbpool")
  ap.add_argument("--image", default="docker.io/library/f:lb-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:lb-dev")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the outside at the end")
  ap.add_argument("--docker", default="docker")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    (work / "kind.yaml").write_text(KIND_CONFIG)
    run.sh(args.kind, "create", "cluster", "--name", args.name,
           "--config", work / "kind.yaml", "--kubeconfig",
           work / "kubeconfig")
    run.sh(args.kind, "load", "docker-image", "--name", args.name,
           args.image.split("/")[-1], args.compiler_image.split("/")[-1])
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
      f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'))
    run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results, args, outside_ips)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
      run.sh(args.docker, "rm", "-f", OUTSIDE, check=False)
  print()
  ok = len(results) == CHECKS
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1

if __name__ == "__main__":
  os.environ.setdefault("PYTHONUNBUFFERED", "1")
  sys.exit(main())
