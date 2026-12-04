"""connectivity: the test set against a cluster simulated in the fake's
exec, which answers as the network would, policy included."""

import argparse
import io

from kubectl_f import connectivity
from kubectl_f import kube

from fakes import FakeKube, f_pod, node

NS = "f-connectivity-test"
IPS = {"server-a": ["10.244.0.10"], "server-b": ["10.244.1.10"],
       "client": ["10.244.0.11"], "other": ["10.244.0.12"]}

class Net:
  """The cluster's network, as the checks see it."""

  def __init__(self, kube_, dual=False, enforce=True, wg=False):
    self.kube = kube_
    self.dual = dual
    self.enforce = enforce
    self.wg = wg
    self.tx = 1000
    self.policy_seen = 0

  def backends(self):
    out = {}
    for name, ips in IPS.items():
      if name.startswith("server"):
        for ip in ips + ([f"fd00::{name[-1]}"] if self.dual else []):
          out[ip] = name
    return out

  def denied(self, pod, server):
    if not self.enforce or not self.kube.get(
        "networkpolicy", "server-from-client", NS):
      return False
    # The policy takes a pass to be in force.
    self.policy_seen += 1
    return pod == "other" and self.policy_seen > 1

  def __call__(self, ns, pod, argv, container):
    if container == "agent":
      assert argv == ["wg", "show", "f_wg", "transfer"]
      return kube.Result(0, f"KEYB\t5\t{self.tx}\nKEYC\t1\t2\n", "")
    assert ns == NS
    if argv[0] == "nslookup":
      return kube.Result(0, f"Name: {argv[1]}\nAddress: 10.96.0.50\n", "")
    if argv[0] == "sh":
      self.tx += 1100000
      return kube.Result(0, "/tmp/upload", "")
    target = argv[-1]
    host = target.split("//")[1].rsplit(":", 1)[0].strip("[]")
    backends = self.backends()
    if host in backends:
      server = backends[host]
    elif host in ("10.96.0.50", "fd00:96::50",
                  f"server.{NS}.svc.cluster.local", "172.18.0.3"):
      server = "server-b"
    else:
      return kube.Result(7, "", "connection refused")
    if self.denied(pod, server):
      return kube.Result(28, "", "timed out")
    return kube.Result(0, server, "")

def ready_pods(k, dual=False):
  for name, ips in IPS.items():
    ips = ips + ([f"fd00::{name[-1]}"] if dual else [])
    k.put({"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": name, "namespace": NS},
           "spec": {}, "status": {
             "podIP": ips[0], "podIPs": [{"ip": ip} for ip in ips],
             "conditions": [{"type": "Ready", "status": "True"}]}})

def make(nodes=None, dual=False, enforce=True, config=None):
  k = FakeKube(nodes or [
    node("a"), node("b", ips=("172.18.0.3",),
                    annotations={"f.einheit.dev/wireguard-public-key":
                                 "KEYB"})])
  k.put(f_pod("a"))
  k.put({"apiVersion": "v1", "kind": "ConfigMap",
         "metadata": {"name": "f-cni-config", "namespace": "kube-system"},
         "data": {"nodeports": "1"} if config is None else config})
  net = Net(k, dual=dual, enforce=enforce,
            wg=(config or {}).get("encryption") == "wireguard")
  k.on_exec = net
  real_apply = k.apply

  def apply(objects, server_side=False):
    out = real_apply(objects, server_side)
    if any(o["kind"] == "Pod" for o in objects):
      ready_pods(k, dual)
      svc = k.get("service", "server", NS)
      svc["spec"].update({
        "clusterIP": "10.96.0.50",
        "clusterIPs": ["10.96.0.50"] + (["fd00:96::50"] if dual else []),
        "ports": [{"port": 80, "nodePort": 30080}]})
      k.put(svc)
    return out
  k.apply = apply
  return k, net

def check_all(k, **kw):
  out = io.StringIO()
  t = connectivity.Tester(k, out=out, namespace=NS, sleep=lambda s: None,
                          **kw)
  checks = t.run()
  return {c.name: c for c in checks}, out.getvalue()

def test_everything_passes_on_a_good_cluster():
  k, _net = make()
  checks, text = check_all(k)
  failed = [c.line() for c in checks.values() if c.ok is False]
  assert failed == [], text
  for name in ("pod to pod, same node", "pod to pod, across nodes",
               "Service ClusterIP", "DNS", "NodePort",
               "NetworkPolicy deny, across nodes",
               "NetworkPolicy deny, same node", "NetworkPolicy allow"):
    assert checks[name].ok is True, (name, text)
  assert checks["IPv6"].ok is None and checks["encryption"].ok is None
  assert ("namespace", NS, None) in k.deleted
  assert not k.items("pods", NS)

def test_the_test_set_is_pinned_to_two_nodes():
  objs = connectivity.objects(NS, "a", "b")
  pods = {o["metadata"]["name"]: o for o in objs if o["kind"] == "Pod"}
  assert pods["server-b"]["spec"]["nodeSelector"] == {
    "kubernetes.io/hostname": "b"}
  assert {pods[n]["spec"]["nodeSelector"]["kubernetes.io/hostname"]
          for n in ("server-a", "client", "other")} == {"a"}

def test_dual_stack_checks_ipv6():
  k, _net = make(dual=True)
  checks, text = check_all(k)
  assert checks["IPv6 pod to pod, across nodes"].ok is True, text
  assert checks["IPv6 Service ClusterIP"].ok is True, text

def test_wireguard_counts_the_bytes():
  k, net = make(config={"nodeports": "1", "encryption": "wireguard"})
  checks, text = check_all(k)
  wg = checks["WireGuard between nodes"]
  assert wg.ok is True and "1100000 bytes" in wg.detail, text

def test_a_policy_never_enforced_fails():
  k, _net = make(enforce=False)
  clock = iter(range(0, 1000, 5))
  checks, text = check_all(k, clock=lambda: next(clock), policy_timeout=20)
  deny = checks["NetworkPolicy deny"]
  assert deny.ok is False and "still reaches" in deny.detail

def test_one_node_skips_what_needs_two():
  k, _net = make(nodes=[node("a")])
  checks, text = check_all(k)
  assert checks["pod to pod, across nodes"].ok is None
  assert checks["NetworkPolicy deny, same node"].ok is True, text

def test_nodeports_nobody_serves_are_skipped():
  k, _net = make(config={})
  checks, _text = check_all(k)
  assert checks["NodePort"].ok is None

def test_no_schedulable_node():
  k = FakeKube([node("a", taints=("x",))])
  clock = iter(range(0, 1000, 5))
  checks, _ = check_all(k, clock=lambda: next(clock))
  assert checks["test pods"].ok is False

def test_no_schedulable_node_says_why():
  k = FakeKube([node("a", taints=("x",)), node("b", ready=False)])
  clock = iter(range(0, 1000, 5))
  checks, _ = check_all(k, clock=lambda: next(clock))
  detail = checks["test pods"].detail
  assert "a: tainted x" in detail and "b: not Ready" in detail

def test_a_node_just_ready_is_waited_for():
  # Ready, and the not-ready taint not yet taken away: on kind, straight
  # after `kubectl f status` passed (the 0.10.0 release check).
  k, _net = make()
  b = k.get("node", "b")
  b["spec"]["taints"] = [{"key": "node.kubernetes.io/not-ready",
                          "effect": "NoSchedule"}]
  k.put(b)
  polls = []

  def sleep(_s):
    polls.append(1)
    if len(polls) == 3:
      b["spec"]["taints"] = []
      k.put(b)
  t = connectivity.Tester(k, out=io.StringIO(), namespace=NS, sleep=sleep)
  checks = {c.name: c for c in t.run()}
  assert len(polls) >= 3
  assert checks["pod to pod, across nodes"].ok is True

def test_settling_nodes_are_waited_for_no_longer_than_node_timeout():
  tainted = node("a")
  tainted["spec"]["taints"] = [{"key": "node.kubernetes.io/not-ready",
                                "effect": "NoSchedule"}]
  k = FakeKube([tainted])
  clock = iter(range(0, 1000, 5))
  checks, _ = check_all(k, clock=lambda: next(clock), node_timeout=30)
  assert checks["test pods"].ok is False
  assert "not-ready" in checks["test pods"].detail

def test_settling():
  n = node("a")
  assert not connectivity.settling(n)
  n["spec"]["taints"] = [{"key": "node.kubernetes.io/not-ready",
                          "effect": "NoSchedule"}]
  assert connectivity.settling(n)
  assert not connectivity.settling(node("b", ready=False))

def test_schedulable_tolerates_the_control_plane():
  cp = node("cp")
  cp["spec"]["taints"] = [{"key": "node-role.kubernetes.io/control-plane",
                           "effect": "NoSchedule"}]
  assert connectivity.schedulable(cp)
  cp["spec"]["taints"].append({"key": "x", "effect": "NoSchedule"})
  assert not connectivity.schedulable(cp)

def test_pods_that_never_start_fail_and_are_removed():
  k = FakeKube([node("a")], on_exec=lambda *a: kube.Result(1, "", ""))
  clock = iter(range(0, 10000, 50))
  checks, text = check_all(k, clock=lambda: next(clock), ready_timeout=100)
  assert checks["test set"].ok is False and "not Ready" in text
  assert ("namespace", NS, None) in k.deleted

def test_parse_transfer():
  assert connectivity.parse_transfer("K1\t1\t2\nbad\nK2\t3\t4\n") == {
    "K1": (1, 2), "K2": (3, 4)}

def test_run_counts_and_runs_the_suites_when_asked():
  class T:
    def __init__(self, kube_, out, image, f_namespace):
      self.out = out

    def run(self, keep=False):
      return [connectivity.Check("a", True), connectivity.Check("b", None)]
  out = io.StringIO()
  args = argparse.Namespace(image="x", namespace="kube-system", keep=False,
                            conformance=False)
  assert connectivity.run(FakeKube(), args, out, tester=T) == 0
  assert "1 passed, 0 failed, 1 skipped" in out.getvalue()
  last = out.getvalue().splitlines()[-1]
  assert last.startswith("Next: apply a NetworkPolicy")
  assert "kubectl f explain" in last and "docs/quickstart-kind.md" in last

def test_a_failed_check_points_at_status_and_explain():
  text = connectivity.next_steps(True)
  assert text.startswith("Next: kubectl f status")
  assert "kubectl f explain" in text

def test_the_suites_run_against_the_cluster(tmp_path):
  k = FakeKube([node("a", cidrs=("10.244.0.0/24", "fd00::/64"))])
  k.kubeconfig = tmp_path / "kc"
  got = {}

  def suites(version, nodes, kubeconfig, kubectl, work, env, **kw):
    got.update(version=version, nodes=nodes, kubeconfig=kubeconfig,
               env=env, **kw)
    return {"Services": {"failed": 1}}, 1
  args = argparse.Namespace(conformance_work=str(tmp_path), procs=2,
                            focus="")
  out = io.StringIO()
  assert connectivity.run_conformance(k, args, out, suites=suites) == 1
  assert got["version"] == "v1.37.0" and got["nodes"] == 1
  assert got["dual_stack"] is True and got["ipv6_only"] is False
  assert got["env"]["KUBECONFIG"] == str(tmp_path / "kc")
