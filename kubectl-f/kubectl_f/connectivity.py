"""`kubectl f connectivity test`: what works on this cluster, said
check by check.

A small test set in a namespace of its own, `f-connectivity-<random>`,
removed afterwards: two servers (agnhost netexec), one on each of two
nodes, a client and an `other` pod beside the first server, and a
NodePort Service over both servers. From the client:

  * pod to pod on one node and across nodes, by address;
  * the Service's ClusterIP, and its name through the cluster's DNS;
  * the NodePort at the other node's address (skipped when neither f
    -- `nodeports: "1"` -- nor kube-proxy serves NodePorts);
  * IPv6 pod to pod and the IPv6 ClusterIP, when the pods have IPv6;
  * with `encryption: wireguard`, 1 MiB to the other node's server,
    seen in the sending node's WireGuard counters for that peer;
  * a NetworkPolicy admitting only the client to the servers: `other`
    is refused on its node and across, the client still admitted.

Each check prints one PASS, FAIL or SKIP line. `--conformance` then
runs the upstream NetworkPolicy and Services suites against the cluster
(conformance.run_suites), as docs/conformance.md publishes them.
"""

import dataclasses
import ipaddress
import os
import secrets
import shutil
import sys
import tempfile
import time

from kubectl_f import conformance
from kubectl_f import docs
from kubectl_f import render

AGNHOST = "registry.k8s.io/e2e-test-images/agnhost:2.53"
PREFIX = "f-connectivity-"
MANAGED = {"app.kubernetes.io/managed-by": "kubectl-f"}
# Taints a test pod tolerates: a control-plane node is a node too.
TOLERATED = ("node-role.kubernetes.io/control-plane",
             "node-role.kubernetes.io/master")
UPLOAD = 1 << 20

@dataclasses.dataclass
class Check:
  """One check's outcome: ok True (PASS), False (FAIL) or None (SKIP)."""
  name: str
  ok: object
  detail: str = ""

  def line(self):
    """The check as one line."""
    word = {True: "PASS", False: "FAIL", None: "SKIP"}[self.ok]
    return f"[{word}] {self.name}" + (f": {self.detail}" if self.detail
                                      else "")

def schedulable(node):
  """Whether a test pod can run on `node`: Ready, not cordoned, and no
  taint it does not tolerate."""
  spec = node.get("spec", {})
  if spec.get("unschedulable"):
    return False
  for t in spec.get("taints") or ():
    if t.get("effect") in ("NoSchedule", "NoExecute") and (
        t.get("key") not in TOLERATED):
      return False
  return any(c.get("type") == "Ready" and c.get("status") == "True"
             for c in node.get("status", {}).get("conditions", ()))

# Taints the node lifecycle controller and the cloud controller take
# away on their own once a node is up: a node that is Ready and still
# carries one has just become Ready, and is waited for.
SETTLING = ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable",
            "node.kubernetes.io/network-unavailable",
            "node.cloudprovider.kubernetes.io/uninitialized")

def settling(node):
  """Whether `node` is Ready but still carries a taint that goes away by
  itself (SETTLING): it is about to be schedulable."""
  ready = any(c.get("type") == "Ready" and c.get("status") == "True"
              for c in node.get("status", {}).get("conditions", ()))
  return ready and any(t.get("key") in SETTLING
                       for t in node.get("spec", {}).get("taints") or ())

def unschedulable_reason(node):
  """Why `node` takes no test pod, in a few words."""
  spec = node.get("spec", {})
  if spec.get("unschedulable"):
    return "cordoned"
  taints = [t.get("key") for t in spec.get("taints") or ()
            if t.get("effect") in ("NoSchedule", "NoExecute")
            and t.get("key") not in TOLERATED]
  if taints:
    return "tainted " + ", ".join(taints)
  return "not Ready"

def family(address):
  """4 or 6."""
  return ipaddress.ip_address(address).version

def url(address, port, path):
  """An HTTP URL, brackets around IPv6."""
  host = f"[{address}]" if ":" in address else address
  return f"http://{host}:{port}{path}"

def _pod(name, ns, node, labels, args, ready_path=None, image=AGNHOST):
  c = {"name": "agnhost", "image": image, "args": args,
       "imagePullPolicy": "IfNotPresent"}
  if ready_path:
    c["readinessProbe"] = {"httpGet": {"path": ready_path, "port": 8080},
                           "periodSeconds": 2}
  return {
    "apiVersion": "v1", "kind": "Pod",
    "metadata": {"name": name, "namespace": ns,
                 "labels": {**labels, **MANAGED}},
    "spec": {"nodeSelector": {"kubernetes.io/hostname": node},
             "tolerations": [{"key": k, "operator": "Exists",
                              "effect": "NoSchedule"} for k in TOLERATED],
             "terminationGracePeriodSeconds": 1,
             "containers": [c]}}

def objects(ns, node_a, node_b, image=AGNHOST):
  """The test set's objects."""
  server = ["netexec", "--http-port=8080", "--udp-port=8081"]
  return [
    {"apiVersion": "v1", "kind": "Namespace",
     "metadata": {"name": ns, "labels": dict(MANAGED)}},
    _pod("server-a", ns, node_a, {"app": "server"}, server, "/healthz",
         image),
    _pod("server-b", ns, node_b, {"app": "server"}, server, "/healthz",
         image),
    _pod("client", ns, node_a, {"role": "client"}, ["pause"],
         image=image),
    _pod("other", ns, node_a, {"role": "other"}, ["pause"], image=image),
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "server", "namespace": ns,
                  "labels": dict(MANAGED)},
     "spec": {"type": "NodePort", "ipFamilyPolicy": "PreferDualStack",
              "selector": {"app": "server"},
              "ports": [{"name": "http", "port": 80, "targetPort": 8080,
                         "protocol": "TCP"}]}},
  ]

def policy(ns):
  """Only role=client may reach the servers, on 8080."""
  return {
    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
    "metadata": {"name": "server-from-client", "namespace": ns,
                 "labels": dict(MANAGED)},
    "spec": {"podSelector": {"matchLabels": {"app": "server"}},
             "policyTypes": ["Ingress"],
             "ingress": [{"from": [{"podSelector": {"matchLabels": {
               "role": "client"}}}],
               "ports": [{"protocol": "TCP", "port": 8080}]}]}}

def parse_transfer(text):
  """{public key: (rx, tx)} from `wg show <dev> transfer`."""
  out = {}
  for line in text.splitlines():
    parts = line.split()
    if len(parts) == 3:
      out[parts[0]] = (int(parts[1]), int(parts[2]))
  return out

class Tester:
  """One run of the test set."""

  def __init__(self, kube, out=sys.stdout, namespace=None, image=AGNHOST,
               f_namespace=render.NAMESPACE, sleep=time.sleep,
               clock=time.monotonic, ready_timeout=300,
               policy_timeout=60, node_timeout=60):
    self.kube = kube
    self.out = out
    self.ns = namespace or PREFIX + secrets.token_hex(3)
    self.image = image
    self.f_ns = f_namespace
    self.sleep = sleep
    self.clock = clock
    self.ready_timeout = ready_timeout
    self.policy_timeout = policy_timeout
    self.node_timeout = node_timeout
    self.checks = []
    self.pods = {}

  def say(self, check):
    """Record and print one check."""
    self.checks.append(check)
    print(check.line(), file=self.out, flush=True)
    return check

  def curl(self, pod, target, timeout=5):
    """(ok, body) of GET `target` from `pod`."""
    r = self.kube.exec(self.ns, pod, ["curl", "-sS", "-g", "-m",
                                      str(timeout), target],
                       timeout=timeout + 30)
    return r.ok, (r.out.strip() if r.ok else (r.err or r.out).strip())

  def reach(self, pod, target, expect, tries=3):
    """(ok, detail): GET answered by a pod in `expect`, within `tries`."""
    body = ""
    for i in range(tries):
      ok, body = self.curl(pod, target)
      if ok and body in expect:
        return True, f"{target} answered by {body}"
      if i + 1 < tries:
        self.sleep(2)
    return False, f"{target}: {body[:160] or 'no answer'}"

  def refused(self, pod, target):
    """Whether `pod` cannot GET `target` (one try, short)."""
    ok, _ = self.curl(pod, target, timeout=3)
    return not ok

  def wait_pods(self):
    """Every test pod Ready; {name: pod}."""
    deadline = self.clock() + self.ready_timeout
    while True:
      pods = {p["metadata"]["name"]: p
              for p in self.kube.items("pods", self.ns)}
      ready = {n: p for n, p in pods.items() if any(
        c.get("type") == "Ready" and c.get("status") == "True"
        for c in p.get("status", {}).get("conditions", ()))}
      if len(ready) == 4:
        return ready
      if self.clock() >= deadline:
        missing = sorted(set(pods) - set(ready))
        raise RuntimeError(f"test pods not Ready after "
                           f"{self.ready_timeout} s: {', '.join(missing)}")
      self.sleep(3)

  def wait_nodes(self):
    """The schedulable nodes, once none is settling (Ready, with a taint
    that goes by itself), or after `node_timeout` seconds; with them,
    every node's that is not, as {name: reason}.

    A node is Ready a moment before the node lifecycle controller takes
    its `not-ready` taint away: run straight after `kubectl f status`
    on a new cluster, the test set found no node to run on, or one
    where there are two."""
    deadline = self.clock() + self.node_timeout
    while True:
      nodes = self.kube.items("nodes")
      ok = [n for n in nodes if schedulable(n)]
      if (ok and not any(settling(n) for n in nodes)) or (
          self.clock() >= deadline):
        return ok, {n["metadata"]["name"]: unschedulable_reason(n)
                    for n in nodes if not schedulable(n)}
      self.sleep(2)

  def run(self, keep=False):
    """Every check; the list of them."""
    nodes, others = self.wait_nodes()
    if not nodes:
      why = "; ".join(f"{n}: {r}" for n, r in sorted(others.items()))
      self.say(Check("test pods", False, "no schedulable, Ready node"
                     + (f" ({why})" if why else "")))
      return self.checks
    nodes.sort(key=lambda n: n["metadata"]["name"])
    node_a = nodes[0]
    node_b = nodes[1] if len(nodes) > 1 else nodes[0]
    a, b = node_a["metadata"]["name"], node_b["metadata"]["name"]
    two = a != b
    print(f"Test set in namespace {self.ns}: nodes {a}"
          + (f" and {b}" if two else " (one schedulable node)"),
          file=self.out, flush=True)
    try:
      self.kube.apply(objects(self.ns, a, b, self.image))
      self.pods = self.wait_pods()
      self._checks(node_a, node_b, two)
    except Exception as exc:  # noqa: BLE001 - said, then cleaned up
      self.say(Check("test set", False, str(exc)))
    finally:
      if keep:
        print(f"Kept namespace {self.ns}", file=self.out)
      else:
        self.kube.delete("namespace", self.ns, wait=True)
        print(f"Removed namespace {self.ns}", file=self.out, flush=True)
    return self.checks

  def _ips(self, name, fam):
    st = self.pods[name].get("status", {})
    ips = [p["ip"] for p in st.get("podIPs") or ()] or (
      [st["podIP"]] if st.get("podIP") else [])
    return [ip for ip in ips if family(ip) == fam]

  def _checks(self, node_a, node_b, two):
    cm = self.kube.get("configmap", render.CONFIGMAP, self.f_ns) or {}
    config = cm.get("data") or {}
    svc = self.kube.get("service", "server", self.ns)
    servers = {"server-a", "server-b"}
    sa4, sb4 = self._ips("server-a", 4), self._ips("server-b", 4)
    sa6, sb6 = self._ips("server-a", 6), self._ips("server-b", 6)
    first = (sa4 or sa6)[0]
    self.say(Check("pod to pod, same node",
                   *self.reach("client", url(first, 8080, "/hostname"),
                               {"server-a"})))
    across = (sb4 or sb6)[0]
    if two:
      self.say(Check("pod to pod, across nodes",
                     *self.reach("client", url(across, 8080, "/hostname"),
                                 {"server-b"})))
    else:
      self.say(Check("pod to pod, across nodes", None,
                     "one schedulable node"))
    spec = svc["spec"]
    ips = spec.get("clusterIPs") or [spec["clusterIP"]]
    cip4 = [ip for ip in ips if family(ip) == 4]
    cip6 = [ip for ip in ips if family(ip) == 6]
    cip = (cip4 or cip6)[0]
    self.say(Check("Service ClusterIP",
                   *self.reach("client", url(cip, 80, "/hostname"),
                               servers)))
    self._dns(cip, servers)
    self._nodeport(node_b, spec, config, servers)
    if sb6 and two:
      self.say(Check("IPv6 pod to pod, across nodes",
                     *self.reach("client", url(sb6[0], 8080, "/hostname"),
                                 {"server-b"})))
    elif sa6:
      self.say(Check("IPv6 pod to pod", *self.reach(
        "client", url(sa6[0], 8080, "/hostname"), {"server-a"})))
    else:
      self.say(Check("IPv6", None, "the pods have no IPv6 address"))
    if cip6 and cip4:
      self.say(Check("IPv6 Service ClusterIP",
                     *self.reach("client", url(cip6[0], 80, "/hostname"),
                                 servers)))
    if config.get("encryption") == "wireguard":
      if two:
        self._wireguard(node_a, node_b, across)
      else:
        self.say(Check("WireGuard between nodes", None,
                       "one schedulable node"))
    else:
      self.say(Check("encryption", None, "encryption is off on this "
                     "cluster (f-cni-config has no encryption: wireguard)"))
    self._policy(first, across, two)

  def _dns(self, cip, servers):
    name = f"server.{self.ns}.svc.cluster.local"
    r = self.kube.exec(self.ns, "client", ["nslookup", name], timeout=40)
    if not r.ok or cip not in r.out:
      self.say(Check("DNS", False, f"{name} did not resolve to {cip}: "
                     f"{(r.out + r.err).strip()[-160:]}"))
      return
    ok, detail = self.reach("client", url(name, 80, "/hostname"), servers)
    self.say(Check("DNS", ok, f"{name} is {cip}; " + detail))

  def _nodeport(self, node_b, spec, config, servers):
    port = spec["ports"][0].get("nodePort")
    served = (config.get("nodeports") == "1"
              or self.kube.get("daemonset", "kube-proxy", "kube-system"))
    if not served:
      self.say(Check("NodePort", None, "neither f (nodeports: \"1\") nor "
                     "kube-proxy serves NodePorts on this cluster"))
      return
    addrs = [a["address"] for a in node_b["status"].get("addresses", ())
             if a.get("type") == "InternalIP"]
    if not addrs or not port:
      self.say(Check("NodePort", False, "no node address or no nodePort"))
      return
    self.say(Check("NodePort", *self.reach(
      "client", url(addrs[0], port, "/hostname"), servers)))

  def _f_pod(self, node):
    for p in self.kube.items("pods", self.f_ns,
                             "app.kubernetes.io/name=f"):
      if p["spec"].get("nodeName") == node:
        return p["metadata"]["name"]
    return None

  def _transfer(self, pod):
    r = self.kube.exec(self.f_ns, pod, ["wg", "show", "f_wg", "transfer"],
                       container="agent", timeout=30)
    if not r.ok:
      raise RuntimeError(f"wg show f_wg transfer: {r.err.strip()[:160]}")
    return parse_transfer(r.out)

  def _wireguard(self, node_a, node_b, target):
    name = "WireGuard between nodes"
    key = (node_b["metadata"].get("annotations") or {}).get(
      "f.einheit.dev/wireguard-public-key")
    pod = self._f_pod(node_a["metadata"]["name"])
    if not key or pod is None:
      self.say(Check(name, False, "no WireGuard key on node "
                     f"{node_b['metadata']['name']}, or no f pod on "
                     f"{node_a['metadata']['name']}"))
      return
    try:
      before = self._transfer(pod).get(key, (0, 0))[1]
      r = self.kube.exec(self.ns, "client", [
        "sh", "-c", f"head -c {UPLOAD} /dev/zero > /tmp/blob && curl -sS "
        f"-g -m 30 -F file=@/tmp/blob {url(target, 8080, '/upload')}"],
        timeout=60)
      after = self._transfer(pod).get(key, (0, 0))[1]
    except RuntimeError as exc:
      self.say(Check(name, False, str(exc)))
      return
    sent = after - before
    ok = r.ok and sent >= UPLOAD
    self.say(Check(name, ok, f"1 MiB to server-b; {sent} bytes sent "
                   f"encrypted to peer {node_b['metadata']['name']}"
                   + ("" if r.ok else f"; upload failed: "
                      f"{r.err.strip()[:120]}")))

  def _policy(self, same, across, two):
    target = url(across, 8080, "/hostname")
    near = url(same, 8080, "/hostname")
    base_ok, _ = self.reach("other", target, {"server-a", "server-b"})
    if not base_ok:
      self.say(Check("NetworkPolicy", False, "`other` cannot reach the "
                     "server even before any policy"))
      return
    self.kube.apply([policy(self.ns)])
    deadline = self.clock() + self.policy_timeout
    t0 = self.clock()
    while not self.refused("other", target):
      if self.clock() >= deadline:
        self.say(Check("NetworkPolicy deny", False,
                       f"`other` still reaches {target} "
                       f"{self.policy_timeout} s after the policy"))
        return
      self.sleep(1)
    where = "across nodes" if two else "same node"
    self.say(Check(f"NetworkPolicy deny, {where}", True,
                   f"`other` refused within "
                   f"{self.clock() - t0:.0f} s of the policy"))
    if two:
      self.say(Check("NetworkPolicy deny, same node",
                     self.refused("other", near),
                     f"`other` -> {near}"))
    self.say(Check("NetworkPolicy allow",
                   *self.reach("client", target, {"server-b", "server-a"})))

def default_kubeconfig(environ=None):
  """The kubeconfig kubectl uses: --kubeconfig, $KUBECONFIG's first, or
  ~/.kube/config."""
  env = os.environ if environ is None else environ
  first = (env.get("KUBECONFIG") or "").split(os.pathsep)[0]
  return first or os.path.expanduser("~/.kube/config")

def run_conformance(kube, args, out, suites=conformance.run_suites):
  """The upstream suites against this cluster; an exit code."""
  kubectl = shutil.which(kube.kubectl) or kube.kubectl
  kubeconfig = kube.kubeconfig or default_kubeconfig()
  nodes = kube.items("nodes")
  families = {family(c.split("/")[0]) for n in nodes
              for c in n.get("spec", {}).get("podCIDRs") or ()}
  work = args.conformance_work or os.path.join(tempfile.gettempdir(),
                                               "f-conformance")
  print(f"\nUpstream conformance against this cluster (work in {work})",
        file=out, flush=True)
  try:
    summary, _rc = suites(
      kube.server_version(), len(nodes), kubeconfig, kubectl, work,
      {**os.environ, "KUBECONFIG": str(kubeconfig)}, procs=args.procs,
      focus=args.focus, dual_stack=families == {4, 6},
      ipv6_only=families == {6}, out=out)
  except Exception as exc:  # noqa: BLE001 - said, as the checks are
    print(f"[FAIL] conformance: {exc}", file=out)
    return 1
  return 1 if conformance.failed(summary) else 0

# Where a newcomer goes from here (the docs page this command ends on).
QUICKSTART = docs.url("quickstart-kind.md",
                      "4-a-networkpolicy-and-why-a-packet-was-dropped")

def next_steps(failed):
  """The line after the summary: what to try next."""
  if failed:
    return ("Next: kubectl f status for what each node's agent knows; "
            "kubectl f explain --from pod NS/NAME --to pod NS/NAME:PORT/tcp "
            "says why a connection is dropped")
  return ("Next: apply a NetworkPolicy, then ask f what it does to a "
          "packet: kubectl f explain --from pod NS/NAME --to pod "
          f"NS/NAME:PORT/tcp, as {QUICKSTART} walks through")

def run(kube, args, out, tester=Tester):
  """`kubectl f connectivity test`; an exit code."""
  t = tester(kube, out=out, image=args.image, f_namespace=args.namespace)
  checks = t.run(keep=args.keep)
  passed = sum(1 for c in checks if c.ok is True)
  failed = [c for c in checks if c.ok is False]
  skipped = sum(1 for c in checks if c.ok is None)
  print(f"\n{passed} passed, {len(failed)} failed, {skipped} skipped",
        file=out)
  rc = 1 if failed else 0
  print(next_steps(bool(failed)), file=out)
  if args.conformance:
    rc = max(rc, run_conformance(kube, args, out))
  return rc
