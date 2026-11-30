#!/usr/bin/env python3
"""f as the CNI of a dual-stack cluster: kind, two nodes, IPv4 and IPv6.

Creates a kind cluster with `ipFamily: dual` and no other CNI (or uses
one), deploys deploy/k8s/f-cni.yaml with `routing: native`, and checks,
printing a transcript:

  IPv4, as on a single-stack cluster: kind_cni.py's checks 1-8 (nodes
  Ready, pod -> pod by IP, ClusterIP and DNS, a NetworkPolicy with one
  compile per node, scaling with none, deletion, agent and fd restarts
  with no outage, egress through Services) on this cluster, unchanged.

  D1. every pod has an address of each family, each from its node's
      podCIDR of that family, CoreDNS included; fd holds both for
      every pod's endpoint, and the kubelet reports both;
  D2. pods reach each other over IPv6, on one node and across;
  D3. a NetworkPolicy is enforced on IPv6 exactly as on IPv4: the same
      pairs connect over both families, on the same node and across,
      and an agent restart under it changes nothing;
  D4. an IPv6 ipBlock: the servers admit the cluster's IPv6 range
      except other-0's /128. Over IPv6 every client but other-0
      connects; over IPv4 none does (an IPv6 block admits no IPv4);
  D5. a pod that sends from another pod's IPv6 address is dropped at
      its own veth and counted (`spoofed.src6`), while its own address
      connects;
  D6. an IPv6 ClusterIP is not f's: with kube-proxy in the cluster it
      answers a client no policy isolates, and a client whose egress
      policy names only DNS is refused it (fails closed, judged as an
      address outside the cluster);
  D7. uninstalling: kind_cni.py's check 9, and no route of the agent's
      (proto 249) is left in either family on either node.

`--no-kube-proxy` creates the cluster with `kubeProxyMode: none` and
deploys f with `api-host` and NodePorts on, so f alone serves every
Service of both families. D6 is then replaced by f's IPv6 Services:

  S1. no kube-proxy; every fd has its eight socket programs (connect4 ...
      getpeername6) on the node's root cgroup;
  S2. a pod reaches a dual-stack Service's IPv6 ClusterIP, every
      replica answering and seeing the pod's own IPv6 address, and its
      IPv4 ClusterIP alike;
  S3. each node itself (`docker exec` into the kind node, `curl -6`)
      reaches the IPv6 ClusterIP at its socket, every replica answering
      and seeing the node's IPv6 InternalIP; the IPv4 one alike;
  S4. a hostNetwork pod reaches the IPv6 ClusterIP, and the cluster DNS
      answers its AAAA query with it;
  S5. IPv6 NodePort, `externalTrafficPolicy: Local` and `Cluster`, from
      the other node: answered by a backend on the node addressed,
      which sees the client's own IPv6 address; the IPv4 NodePorts
      alike;
  S6. IPv6 NodePort `Cluster` to a Service whose only backend is on
      the other node: over IPv4 every node answers (sending it on from
      its own address), over IPv6 only the backend's node does -- no
      IPv6 source NAT yet (docs/kubernetes.md § IPv6), checked as
      documented;
  S7. IPv6 ClientIP affinity keeps a pod on one backend;
  S8. an IPv6 ClusterIP with no endpoint refuses the connection;
  S9. egress NetworkPolicy through an IPv6 Service is judged on its
      backends: a pod allowed only DNS is refused it, and allowed once
      the policy admits the server pods;
  S10. IPv6 hairpin: a pod reaches itself through its Service and sees
      the IPv6 ClusterIP as its peer.

Never touches the machine's own network: everything runs inside kind's
node containers. `--node-storage DIR` keeps each node's containerd in
DIR (written as root; `sudo rm -rf` it afterwards). `--delete` removes
the cluster at the end.
"""

import argparse
import ipaddress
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
NODEPORT_LOCAL = 30081
NODEPORT_CLUSTER = 30082
NODEPORT_LONE = 30083
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  ipFamily: dual
  podSubnet: 10.244.0.0/16,fd00:10:244::/56
  serviceSubnet: 10.96.0.0/16,fd00:10:96::/112
nodes:
  - role: control-plane
  - role: worker
"""
# The agent's route protocol (agent/f_agent/node.py ROUTE_PROTO).
ROUTE_PROTO = 249

def kind_config(node_storage=None, no_kube_proxy=False):
  """The cluster's config; with `node_storage`, each node's containerd
  in a directory of its own under it (kind_conformance.py's reason);
  with `no_kube_proxy`, no kube-proxy at all."""
  out = KIND_CONFIG
  if no_kube_proxy:
    out = out.replace("  ipFamily: dual\n",
                      "  ipFamily: dual\n  kubeProxyMode: \"none\"\n")
  if not node_storage:
    return out
  for role in ("control-plane", "worker"):
    out = out.replace(
      f"  - role: {role}\n",
      f"  - role: {role}\n    extraMounts:\n"
      f"      - hostPath: {pathlib.Path(node_storage) / role}\n"
      f"        containerPath: /var/lib/containerd\n")
  return out

def family_of(addr):
  """4 or 6."""
  return ipaddress.ip_address(addr).version

def pod_ips(run, ns, selector=None):
  """Running, ready pods: name -> {"4": ip, "6": ip, "node": node}."""
  args = ["get", "pods", "-n", ns]
  if selector:
    args += ["-l", selector]
  out = {}
  for p in run.kj(*args)["items"]:
    st = p.get("status", {})
    if (st.get("phase") != "Running" or p["metadata"].get("deletionTimestamp")
        or not all(c.get("ready") for c in st.get("containerStatuses", []))):
      continue
    entry = {"node": p["spec"]["nodeName"]}
    for a in st.get("podIPs") or []:
      entry[str(family_of(a["ip"]))] = a["ip"]
    out[p["metadata"]["name"]] = entry
  return out

def target(addr):
  """`addr` as agnhost connect takes it before `:port`."""
  return f"[{addr}]" if family_of(addr) == 6 else addr

def matrix(run, clients, servers, family):
  """{(client, server): connects} over the servers' `family` addresses."""
  return {(c, s): base.connects(run, c, target(ips[str(family)]))
          for c in clients for s, ips in servers.items()}

def node_cidrs(run):
  """node -> {"4": podCIDR, "6": podCIDR}."""
  out = {}
  for n in run.kj("get", "nodes")["items"]:
    out[n["metadata"]["name"]] = {
      str(family_of(c.split("/")[0])): c
      for c in n["spec"].get("podCIDRs") or []}
  return out

def fd_endpoints(run):
  """node -> fd's endpoint list, read by the agent's own client."""
  code = ("import json, sys; sys.path.insert(0, '/usr/lib/f/python'); "
          "from f_agent import fdctl; "
          "print(json.dumps(fdctl.FdClient('/run/f/control.sock')"
          ".endpoint_list()))")
  out = {}
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    text = run.k("exec", "-n", "kube-system", p["metadata"]["name"], "-c",
                 "agent", "--", "python3", "-I", "-c", code, quiet=True)
    out[p["spec"]["nodeName"]] = json.loads(text)
  return out

def apply_and_wait(run, doc, what):
  """Apply `doc` and wait for one compile on every node."""
  r0 = base.reloads(run)
  run.k("apply", "-f", "-", stdin=json.dumps(doc))
  base.wait(what, lambda: all(base.reloads(run)[n] >= r0[n] + 1 for n in r0),
            timeout=120)
  time.sleep(1)

def delete_and_wait(run, kind, ns, name):
  """Delete a NetworkPolicy and wait for its compile on every node."""
  r0 = base.reloads(run)
  run.k("delete", kind, "-n", ns, name)
  base.wait(f"{name} deleted on every node", lambda: all(
    base.reloads(run)[n] >= r0[n] + 1 for n in r0), timeout=120)
  time.sleep(1)

def addresses(run, results):
  """D1: both families on every pod, from the node's podCIDRs."""
  cidrs = node_cidrs(run)
  demo = pod_ips(run, "demo")
  dns = pod_ips(run, "kube-system", "k8s-app=kube-dns")
  everyone = {**demo, **{f"dns/{k}": v for k, v in dns.items()}}
  wrong = []
  print("\nnode podCIDRs:", cidrs)
  for name, ips in sorted(everyone.items()):
    print(f"  {name:28s} {ips.get('4', '-'):15s} {ips.get('6', '-'):26s} "
          f"{ips['node']}")
    for fam in ("4", "6"):
      net = cidrs[ips["node"]].get(fam)
      if (fam not in ips or not net or ipaddress.ip_address(ips[fam])
          not in ipaddress.ip_network(net)):
        wrong.append(f"{name}/{fam}")
  listed = fd_endpoints(run)
  held = {a for rows in listed.values() for r in rows["endpoints"]
          for a in r.get("addrs") or []}
  missing = [n for n, ips in demo.items()
             if ips.get("4") not in held or ips.get("6") not in held]
  results["D1. every pod has both families from its node's podCIDRs; fd "
          "holds both"] = (
    not wrong and not missing and len(dns) >= 1 and len(demo) >= 6,
    f"{len(everyone)} pods; outside their podCIDR or missing: {wrong}; "
    f"endpoints without both addresses in fd: {missing}")

def connectivity(run, results, clients):
  """D2 and D3."""
  servers = pod_ips(run, "demo", "app=server")
  open6 = matrix(run, clients, servers, 6)
  base.show("IPv6, no policy", open6)
  nodes = {**pod_ips(run, "demo")}
  cross = sum(1 for c, s in open6
              if nodes[c]["node"] != servers[s]["node"])
  results["D2. pod -> pod over IPv6, on one node and across"] = (
    all(open6.values()) and cross > 0,
    f"{sum(open6.values())}/{len(open6)} pairs ({cross} cross-node)")

  apply_and_wait(run, base.POLICY, "server-from-frontend compiled")
  m4 = matrix(run, clients, servers, 4)
  m6 = matrix(run, clients, servers, 6)
  base.show("server-from-frontend, IPv4", m4)
  base.show("server-from-frontend, IPv6", m6)
  want = {k: k[0].startswith("frontend") for k in m6}
  compiles = len(base.agent_lines(run, "policy: compiling"))
  base.restart(run, "agent")
  time.sleep(3)
  after = matrix(run, clients, servers, 6)
  recompiled = len(base.agent_lines(run, "policy: compiling"))
  results["D3. a NetworkPolicy holds on IPv6 exactly as on IPv4, and "
          "through an agent restart"] = (
    m6 == want and m4 == want and after == want and recompiled == 0,
    f"IPv6 {sum(m6.values())}/{len(m6)} allowed, IPv4 "
    f"{sum(m4.values())}/{len(m4)} allowed, the same pairs: {m4 == m6}; "
    f"after the restart {sum(after.values())}/{len(after)}, compiles "
    f"before it {compiles}, after it {recompiled}")
  delete_and_wait(run, "networkpolicy", "demo", "server-from-frontend")

def ip_block(run, results, clients):
  """D4: an IPv6 ipBlock with an except."""
  servers = pod_ips(run, "demo", "app=server")
  all_pods = pod_ips(run, "demo")
  excluded = all_pods["other-0"]["6"]
  policy = {
    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
    "metadata": {"name": "server-from-v6-block", "namespace": "demo"},
    "spec": {
      "podSelector": {"matchLabels": {"app": "server"}},
      "ingress": [{
        "from": [{"ipBlock": {"cidr": "fd00:10:244::/56",
                              "except": [f"{excluded}/128"]}}],
        "ports": [{"protocol": "TCP", "port": 80}]}]}}
  apply_and_wait(run, policy, "the IPv6 ipBlock policy compiled")
  m6 = matrix(run, clients, servers, 6)
  m4 = matrix(run, clients, servers, 4)
  base.show("ipBlock fd00:10:244::/56 except other-0, IPv6", m6)
  base.show("the same policy, IPv4", m4)
  warned = base.agent_lines(run, "matches nothing")
  results["D4. an IPv6 ipBlock with an except: IPv6 admitted but the "
          "except, IPv4 not at all"] = (
    m6 == {k: k[0] != "other-0" for k in m6} and not any(m4.values())
    and not warned,
    f"IPv6 {sum(m6.values())}/{len(m6)} allowed (other-0 "
    f"{[v for k, v in m6.items() if k[0] == 'other-0']}), IPv4 "
    f"{sum(m4.values())}/{len(m4)}; agent warnings {warned}")
  delete_and_wait(run, "networkpolicy", "demo", "server-from-v6-block")

SPOOF = r"""
import socket, sys
src, dst = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(3)
s.bind((src, 0))
try:
  s.connect((dst, 80))
  print("connected")
except OSError as exc:
  print("failed", type(exc).__name__)
"""

def spoofing(run, results, compiler_image):
  """D5: a forged IPv6 source is dropped at the sender's veth."""
  all_pods = pod_ips(run, "demo")
  servers = pod_ips(run, "demo", "app=server")
  node = all_pods["other-0"]["node"]
  victim = all_pods["frontend-0"]["6"]
  server = next(ips["6"] for ips in servers.values())
  pod = {"apiVersion": "v1", "kind": "Pod",
         "metadata": {"name": "spoofer", "namespace": "demo",
                      "labels": {"role": "spoofer"}},
         "spec": {"nodeName": node,
                  "tolerations": [{"operator": "Exists"}],
                  "containers": [{
                    "name": "c", "image": compiler_image,
                    "command": ["sleep", "3600"],
                    "securityContext": {"capabilities": {
                      "add": ["NET_ADMIN"]}}}]}}
  run.k("apply", "-f", "-", stdin=json.dumps(pod))
  base.wait("the spoofer running",
            lambda: "spoofer" in pod_ips(run, "demo"), timeout=180)
  own = pod_ips(run, "demo")["spoofer"]["6"]

  def guard():
    return fd_endpoints(run)[node].get("spoofed", {}).get("src6", 0)

  def attempt(src):
    return run.k("exec", "-n", "demo", "spoofer", "--", "python3", "-c",
                 SPOOF, src, server, quiet=True).strip()
  before = guard()
  honest = attempt(own)
  # Claim frontend-0's address: a second address on eth0, which the
  # pod's kernel then sends from.
  run.k("exec", "-n", "demo", "spoofer", "--", "ip", "-6", "addr", "add",
        f"{victim}/128", "dev", "eth0", "nodad")
  forged = attempt(victim)
  after = guard()
  run.k("delete", "pod", "-n", "demo", "spoofer", "--wait=false")
  print(f"\nspoofer on {node}: from its own {own}: {honest}; from "
        f"frontend-0's {victim}: {forged}; fd's src6 tally {before} -> "
        f"{after}")
  results["D5. a pod sending from another pod's IPv6 address is dropped "
          "and counted"] = (
    honest == "connected" and forged.startswith("failed")
    and after > before,
    f"own address {honest}, forged {forged}, spoofed.src6 {before} -> "
    f"{after}")

DNS_ONLY = json.loads(json.dumps(base.DNS_ONLY))

def services6(run, results):
  """D6: an IPv6 ClusterIP is kube-proxy's, and fails closed under an
  egress policy."""
  svc = {"apiVersion": "v1", "kind": "Service",
         "metadata": {"name": "server6", "namespace": "demo"},
         "spec": {"selector": {"app": "server"},
                  "ipFamilyPolicy": "RequireDualStack",
                  "ports": [{"port": 80, "targetPort": 80}]}}
  run.k("apply", "-f", "-", stdin=json.dumps(svc))
  ips = base.wait("server6's ClusterIPs", lambda: (run.kj(
    "get", "svc", "-n", "demo", "server6")["spec"].get("clusterIPs")
    or [None, None])[1] and run.kj("get", "svc", "-n", "demo",
                                   "server6")["spec"]["clusterIPs"])
  v4 = next(a for a in ips if family_of(a) == 4)
  v6 = next(a for a in ips if family_of(a) == 6)
  # kube-proxy programs the IPv6 ClusterIP once it has seen the IPv6
  # EndpointSlice; until then it rejects it. Wait for that, not for f.
  try:
    frontend = base.wait("kube-proxy to serve the IPv6 ClusterIP",
                         lambda: (lambda r: r if r[0] else None)(
                           base.connect(run, "frontend-0", target(v6))),
                         timeout=60)
  except RuntimeError:
    frontend = base.connect(run, "frontend-0", target(v6))
  frontend4 = base.connect(run, "frontend-0", v4)
  apply_and_wait(run, DNS_ONLY, "other's egress policy compiled")
  other = base.connect(run, "other-0", target(v6))
  delete_and_wait(run, "networkpolicy", "demo", "other-egress")
  run.k("delete", "svc", "-n", "demo", "server6")
  print(f"\nserver6 {v4} / {v6}: frontend-0 over IPv4 {frontend4}, over "
        f"IPv6 {frontend}; other-0 with egress to DNS only, over IPv6 "
        f"{other}")
  results["D6. an IPv6 ClusterIP is left to kube-proxy, and an egress "
          "policy refuses it"] = (
    frontend[0] and frontend4[0] and not other[0],
    f"frontend IPv4 {frontend4}, IPv6 {frontend}; other (DNS only) "
    f"IPv6 {other}")

# --- f's IPv6 Services, with no kube-proxy (S1-S10) --------------------

def _svc(name, selector, **spec):
  """A dual-stack Service on port 80 -> netexec's http."""
  return {"apiVersion": "v1", "kind": "Service",
          "metadata": {"name": name, "namespace": "demo"},
          "spec": {"selector": selector,
                   "ipFamilyPolicy": "RequireDualStack",
                   "ipFamilies": ["IPv4", "IPv6"],
                   "ports": [{"name": "web", "port": 80,
                              "targetPort": "http",
                              **({"nodePort": spec.pop("node_port")}
                                 if "node_port" in spec else {})}],
                   **spec}}

def _netexec(name, labels, node):
  return {"apiVersion": "v1", "kind": "Pod",
          "metadata": {"name": name, "namespace": "demo", "labels": labels},
          "spec": {"nodeName": node,
                   "tolerations": [{"operator": "Exists"}],
                   "containers": [{
                     "name": "netexec", "image": AGNHOST,
                     "args": ["netexec", "--http-port=80"],
                     "ports": [{"name": "http", "containerPort": 80}],
                     "readinessProbe": {"httpGet": {"path": "/healthz",
                                                    "port": 80},
                                        "periodSeconds": 2}}]}}

def services6_workloads(nodes):
  """Dual-stack Services over the demo servers, pinned NodePort
  backends, a hostNetwork pod per node, and a hairpin pod."""
  items = [
    _svc("server6", {"app": "server"}),
    _svc("sticky6", {"app": "server"}, sessionAffinity="ClientIP"),
    _svc("nobody6", {"app": "nobody"}),
    _svc("np6l", {"app": "np"}, type="NodePort",
         externalTrafficPolicy="Local", node_port=NODEPORT_LOCAL),
    _svc("np6c", {"app": "np"}, type="NodePort",
         externalTrafficPolicy="Cluster", node_port=NODEPORT_CLUSTER),
    _svc("lone6", {"app": "lone"}, type="NodePort",
         externalTrafficPolicy="Cluster", node_port=NODEPORT_LONE),
    _svc("solo6", {"app": "solo"}),
    _netexec("lone", {"app": "lone"}, nodes[-1]),
    _netexec("solo", {"app": "solo"}, nodes[0]),
  ]
  for i, node in enumerate(nodes):
    items.append(_netexec(f"np-{i}", {"app": "np"}, node))
    items.append({
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {"name": f"hostnet-{i}", "namespace": "demo"},
      "spec": {"nodeName": node, "hostNetwork": True,
               "dnsPolicy": "ClusterFirstWithHostNet",
               "tolerations": [{"operator": "Exists"}],
               "containers": [{"name": "c", "image": AGNHOST,
                               "args": ["pause"]}]}})
  return {"apiVersion": "v1", "kind": "List", "items": items}

def curl(docker, node, url, timeout=2):
  """`curl` from the kind node itself (IPv6 literals unglobbed): the
  body, or None."""
  r = subprocess.run([docker, "exec", node, "curl", "-g", "-s", "-m",
                      str(timeout), url], capture_output=True, text=True,
                     check=False)
  return r.stdout.strip() if r.returncode == 0 else None

def in_pod(run, pod, *argv):
  """A command in pod demo/<pod>: (ok, stdout)."""
  r = subprocess.run([run.kubectl, "exec", "-n", "demo", pod, "--",
                      *argv], capture_output=True, text=True,
                     env=run.env(), check=False)
  return r.returncode == 0, r.stdout.strip()

def wget(run, pod, url):
  """busybox wget from pod demo/<pod>: the body, or None."""
  ok, out = in_pod(run, pod, "busybox", "wget", "-qO-", "-T", "2", url)
  return out if ok else None

def host_of(clientip):
  """netexec's /clientip `addr:port` (`[addr6]:port`) -> the address."""
  return clientip.rsplit(":", 1)[0].strip("[]") if clientip else None

def cluster_ips(run, name):
  """(IPv4, IPv6) ClusterIPs of demo/<name>."""
  ips = base.wait(f"{name}'s ClusterIPs", lambda: (lambda c: c if len(c)
                  == 2 else None)(run.kj("get", "svc", "-n", "demo", name)[
                    "spec"].get("clusterIPs") or []))
  return (next(a for a in ips if family_of(a) == 4),
          next(a for a in ips if family_of(a) == 6))

def fd_status(run):
  """Each node's `fctl status`, by node."""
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

def node_addrs(run):
  """node -> {"4": InternalIP, "6": InternalIP}."""
  return {n["metadata"]["name"]: {
    str(family_of(a["address"])): a["address"]
    for a in n["status"]["addresses"] if a["type"] == "InternalIP"}
    for n in run.kj("get", "nodes")["items"]}

def settle(fetch, good, timeout=60):
  """`fetch()` until `good` of it, or the last answer after `timeout`:
  a check that never settles is reported, not raised."""
  deadline = time.monotonic() + timeout
  got = fetch()
  while not good(got) and time.monotonic() < deadline:
    time.sleep(2)
    got = fetch()
  return got

def services6_f(run, results, docker):
  """S1-S10: f's IPv6 Services, with no kube-proxy in the cluster."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  proxies = [p["metadata"]["name"] for p in run.kj(
    "get", "pods", "-n", "kube-system")["items"]
    if p["metadata"]["name"].startswith("kube-proxy")]
  socks = {n: s.get("sockets", {}) for n, s in fd_status(run).items()}
  hooks = ("connect4", "sendmsg4", "recvmsg4", "getpeername4", "connect6",
           "sendmsg6", "recvmsg6", "getpeername6")
  results["S1. no kube-proxy; every fd has its eight socket programs on "
          "the root cgroup"] = (
    not proxies and len(socks) == len(nodes)
    and all(s.get("attached") is True
            and all(s.get("hooks", {}).get(h) for h in hooks)
            for s in socks.values()),
    f"kube-proxy pods {proxies}; sockets {socks}")

  run.k("apply", "-f", "-", stdin=json.dumps(services6_workloads(nodes)))
  base.wait("the Services' pods", lambda: {"lone", "solo", "np-0",
                                           "np-1"} <= set(
    pod_ips(run, "demo")) and len(pod_ips(run, "demo", "app=server")) >= 2,
    timeout=300)
  base.wait("the hostNetwork pods", lambda: all(
    run.kj("get", "pod", "-n", "demo", f"hostnet-{i}").get(
      "status", {}).get("phase") == "Running" for i in range(len(nodes))),
    timeout=300)
  servers = pod_ips(run, "demo", "app=server")
  addrs = node_addrs(run)
  v4, v6 = cluster_ips(run, "server6")
  me6 = pod_ips(run, "demo")["frontend-0"]["6"]

  def answers(fetch, n):
    return {fetch() for _ in range(n)}
  got6 = settle(lambda: answers(
    lambda: wget(run, "frontend-0", f"http://[{v6}]/hostname"), 24),
    lambda a: a == set(servers))
  seen6 = {host_of(wget(run, "frontend-0", f"http://[{v6}]/clientip"))
           for _ in range(4)}
  got4 = answers(lambda: wget(run, "frontend-0", f"http://{v4}/hostname"),
                 24)
  results["S2. a pod reaches an IPv6 ClusterIP, every replica answering "
          "and seeing the pod; IPv4 alike"] = (
    got6 == set(servers) and got4 == set(servers)
    and seen6 == {me6},
    f"IPv6 {v6}: {sorted(got6 or ())}, seen {seen6} (pod {me6}); IPv4 "
    f"{v4}: {sorted(got4)}")

  node_ok = {}
  for n in nodes:
    a6 = answers(lambda n=n: curl(docker, n, f"http://[{v6}]/hostname"), 24)
    s6 = {host_of(curl(docker, n, f"http://[{v6}]/clientip"))
          for _ in range(4)}
    a4 = answers(lambda n=n: curl(docker, n, f"http://{v4}/hostname"), 24)
    node_ok[n] = (a6, s6, a4)
    print(f"  {n}: IPv6 {sorted(map(str, a6))} seen {s6}; IPv4 "
          f"{sorted(map(str, a4))}")
  results["S3. each node reaches the IPv6 ClusterIP at its socket, every "
          "replica answering and seeing the node; IPv4 alike"] = (
    all(a6 == set(servers) and s6 == {addrs[n]["6"]} and a4 == set(servers)
        for n, (a6, s6, a4) in node_ok.items()),
    "; ".join(f"{n}: IPv6 {len(a6)} answering, seen {s6}, IPv4 {len(a4)}"
              for n, (a6, s6, a4) in node_ok.items()))

  host_ok = {}
  for i, n in enumerate(nodes):
    pod = f"hostnet-{i}"
    by_ip = answers(lambda pod=pod: wget(run, pod, f"http://[{v6}]/hostname"),
                    8)
    look = in_pod(run, pod, "busybox", "nslookup", "-type=AAAA",
                  "server6.demo.svc.cluster.local")[1]
    host_ok[n] = (by_ip, v6 in look)
  results["S4. a hostNetwork pod reaches the IPv6 ClusterIP, and the "
          "cluster DNS gives it as the AAAA"] = (
    all(a <= set(servers) and len(a) >= 2 and b
        for a, b in host_ok.values()),
    "; ".join(f"{n}: {sorted(map(str, a))}, AAAA {'ok' if b else 'MISSING'}"
              for n, (a, b) in host_ok.items()))

  np_local = {n: f"np-{i}" for i, n in enumerate(nodes)}
  nport = {}
  for client in nodes:
    for target in nodes:
      if target == client:
        continue
      for port in (NODEPORT_LOCAL, NODEPORT_CLUSTER):
        for fam in ("4", "6"):
          ip = addrs[target][fam]
          host = f"[{ip}]" if fam == "6" else ip
          nport[(client, target, port, fam)] = (
            curl(docker, client, f"http://{host}:{port}/hostname"),
            host_of(curl(docker, client, f"http://{host}:{port}/clientip")))
  print(f"\nNodePorts: {nport}")
  results["S5. IPv6 NodePort, Local and Cluster: a backend on the node "
          "addressed, seeing the client; IPv4 alike"] = (
    all(name == np_local[t] and seen == addrs[c][fam]
        for (c, t, port, fam), (name, seen) in nport.items()
        if not (fam == "4" and port == NODEPORT_CLUSTER))
    and all(name in np_local.values()
            for (c, t, port, fam), (name, _s) in nport.items()
            if fam == "4" and port == NODEPORT_CLUSTER),
    f"{nport}")

  lone_node = nodes[-1]
  lone = {}
  for client in nodes:
    for target in nodes:
      if target == client:
        continue
      for fam in ("4", "6"):
        ip = addrs[target][fam]
        host = f"[{ip}]" if fam == "6" else ip
        lone[(client, target, fam)] = curl(
          docker, client, f"http://{host}:{NODEPORT_LONE}/hostname")
  print(f"\nNodePort Cluster, the backend on {lone_node} only: {lone}")
  results["S6. IPv6 NodePort Cluster reaches only the backend's own node "
          "(no IPv6 source NAT, as documented); IPv4 every node"] = (
    all(v == "lone" for (_c, _t, fam), v in lone.items() if fam == "4")
    and all((v == "lone") == (t == lone_node)
            for (_c, t, fam), v in lone.items() if fam == "6"),
    f"{lone}")

  _s4, s6 = cluster_ips(run, "sticky6")
  sticky = [wget(run, "frontend-0", f"http://[{s6}]/hostname")
            for _ in range(10)]
  results["S7. IPv6 ClientIP affinity keeps a pod on one backend"] = (
    None not in sticky and len(set(sticky)) == 1, f"{sorted(set(sticky))}")

  _n4, n6 = cluster_ips(run, "nobody6")
  t0 = time.monotonic()
  refused = base.connect(run, "frontend-0", f"[{n6}]")
  took = time.monotonic() - t0
  results["S8. an IPv6 ClusterIP with no endpoint refuses the "
          "connection"] = (
    not refused[0] and refused[1] == "REFUSED",
    f"[{n6}]:80 {refused} in {took:.1f}s")

  apply_and_wait(run, DNS_ONLY, "other's egress policy (DNS only)")
  dns_only = [base.connect(run, c, f"[{v6}]") for c in ("other-0",
                                                        "other-1")]
  front = [base.connect(run, c, f"[{v6}]") for c in ("frontend-0",
                                                     "frontend-1")]
  wider = json.loads(json.dumps(DNS_ONLY))
  wider["spec"]["egress"].append({
    "to": [{"podSelector": {"matchLabels": {"app": "server"}}}],
    "ports": [{"protocol": "TCP", "port": 80}]})
  apply_and_wait(run, wider, "other's egress policy (DNS and servers)")
  widened = [base.connect(run, c, f"[{v6}]") for c in ("other-0",
                                                       "other-1")]
  delete_and_wait(run, "networkpolicy", "demo", "other-egress")
  print(f"\nother, DNS only: {dns_only}; frontend: {front}; other, DNS and "
        f"the servers: {widened}")
  results["S9. egress policy through an IPv6 Service is judged on its "
          "backends"] = (
    all(not ok for ok, _ in dns_only) and all(ok for ok, _ in front)
    and all(ok for ok, _ in widened),
    f"DNS only {dns_only}, frontend {front}, widened {widened}")

  _o4, o6 = cluster_ips(run, "solo6")
  peer = host_of(wget(run, "solo", f"http://[{o6}]/clientip"))
  results["S10. IPv6 hairpin: a pod reaches itself through its Service, "
          "its peer the ClusterIP"] = (
    peer is not None and ipaddress.ip_address(peer)
    == ipaddress.ip_address(o6),
    f"solo via [{o6}]: peer {peer}")

def routes_left(run, docker):
  """node -> the agent's routes still present, both families."""
  nodes = sorted(n["metadata"]["name"] for n in
                 run.kj("get", "nodes")["items"])
  out = {}
  for n in nodes:
    left = []
    for fam in ("-4", "-6"):
      left += run.sh(docker, "exec", n, "ip", fam, "route", "show",
                     "proto", str(ROUTE_PROTO), quiet=True).split("\n")
    out[n] = [line for line in left if line.strip()]
  return out

def main():
  """Create or reuse the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-dual")
  ap.add_argument("--image", default="docker.io/library/f:dual-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:dual-dev")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role>")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--skip-ipv4", action="store_true",
                  help="skip kind_cni.py's IPv4 checks 1-8")
  ap.add_argument("--no-kube-proxy", action="store_true",
                  help="no kube-proxy: f serves every Service of both "
                       "families (S1-S10 replace D6)")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  ap.add_argument("--docker", default="docker")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
  manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                    args.compiler_image, manifest)
  if args.no_kube_proxy:
    anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
    assert anchor in manifest
  expected = (5 + 10 if args.no_kube_proxy else 6) + (
    0 if args.skip_ipv4 else 8)
  try:
    if not args.reuse:
      if args.node_storage:
        for role in ("control-plane", "worker"):
          (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                         exist_ok=True)
      (work / "kind.yaml").write_text(kind_config(args.node_storage,
                                                  args.no_kube_proxy))
      run.sh(args.kind, "create", "cluster", "--name", args.name,
             "--config", work / "kind.yaml", "--kubeconfig",
             work / "kubeconfig")
      run.sh(args.kind, "load", "docker-image", "--name", args.name,
             args.image.split("/")[-1], args.compiler_image.split("/")[-1])
      if args.no_kube_proxy:
        # Nothing translates the `kubernetes` Service before f does: the
        # agent seeds it from the API server's own address.
        cp = next(n for n in run.kj("get", "nodes")["items"]
                  if "node-role.kubernetes.io/control-plane"
                  in n["metadata"].get("labels", {}))
        api = next(a["address"] for a in cp["status"]["addresses"]
                   if a["type"] == "InternalIP" and family_of(
                     a["address"]) == 4)
        manifest = manifest.replace(anchor, anchor + (
          f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'))
      run.k("apply", "-f", "-", stdin=manifest)
    if args.skip_ipv4:
      nodes = sorted(n["metadata"]["name"] for n in
                     run.kj("get", "nodes")["items"])
      base.wait("every node Ready", lambda: all(
        any(c["type"] == "Ready" and c["status"] == "True"
            for c in n["status"]["conditions"])
        for n in run.kj("get", "nodes")["items"]), timeout=300)
      run.k("apply", "-f", "-", stdin=json.dumps(base.workloads(nodes)))
      base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 6,
                timeout=300)
    else:
      base.scenario(run, results)
      base.restarts(run, results, sorted(base.pods(run, "demo", "role")))
      base.services(run, results)
    clients = sorted(base.pods(run, "demo", "role"))
    addresses(run, results)
    connectivity(run, results, clients)
    ip_block(run, results, clients)
    spoofing(run, results, args.compiler_image)
    if args.no_kube_proxy:
      services6_f(run, results, args.docker)
    else:
      services6(run, results)
    base.uninstall(run, results, manifest, args.docker)
    left = routes_left(run, args.docker)
    results["D7. uninstalled: no agent route left in either family"] = (
      not any(left.values()), f"left: {left}")
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == expected + 2
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
