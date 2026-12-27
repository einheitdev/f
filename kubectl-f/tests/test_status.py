"""status: the API's facts and each agent's /status, and the verdict."""

import argparse
import io
import json

from kubectl_f import kube
from kubectl_f import status

from fakes import FakeKube, daemonset, f_pod, node

def agent_doc(node_name, **over):
  doc = {"node": node_name, "version": "0.8.2", "healthy": True,
         "problems": [], "policy": {"in_force": True,
                                    "network_policies": 3},
         "services": {"total": 12, "unprogrammed": []}, "wireguard": None}
  doc.update(over)
  return doc

def answering(docs):
  def on_exec(ns, pod, argv, container):
    assert argv == ["f-agent", "status", "--json"]
    assert container == "agent" and ns == "kube-system"
    doc = docs[pod]
    if isinstance(doc, kube.Result):
      return doc
    return kube.Result(0 if doc["healthy"] else 1, json.dumps(doc), "")
  return on_exec

def cluster(docs, pods=None, nodes=None, config=None):
  objs = list(nodes or [node("a"), node("b")])
  objs += pods if pods is not None else [f_pod("a"), f_pod("b")]
  objs.append(daemonset("f", ready=2, desired=2))
  objs.append({"apiVersion": "v1", "kind": "ConfigMap",
               "metadata": {"name": "f-cni-config",
                            "namespace": "kube-system"},
               "data": {"fd.yaml": "x", **(config or {})}})
  return FakeKube(objs, on_exec=answering(docs))

def run(k, json_out=False):
  out = io.StringIO()
  rc = status.run(k, argparse.Namespace(namespace="kube-system",
                                        json=json_out), out)
  return rc, out.getvalue()

NETPOL = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
          "metadata": {"name": "a", "namespace": "web"},
          "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}}
FQDN = {"apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
        "metadata": {"name": "f", "namespace": "web"},
        "spec": {"egress": [{"names": ["example.com"]}]}}
FIREWALL = {"apiVersion": "f.einheit.dev/v1alpha1",
            "kind": "FirewallPolicy", "metadata": {"name": "guard"},
            "spec": {"policy": "allow"}}

def test_the_policies_digest_is_the_agents():
  # The value agent/tests/test_status.py pins for the same objects.
  assert status.policies_digest(
    {"web/a": NETPOL["spec"]}, {"web/f": FQDN["spec"]},
    {"guard": FIREWALL["spec"]}) == "6cbfd4b68da2cb7b"

def test_the_apis_digest_is_read_from_its_policies():
  k = FakeKube([NETPOL, FQDN, FIREWALL])
  assert status.api_digest(k) == "6cbfd4b68da2cb7b"

class Clock:
  def __init__(self):
    self.t = 0.0

  def __call__(self):
    return self.t

  def sleep(self, s):
    self.t += s

def test_wait_ends_when_every_agent_holds_the_apis_policies():
  docs = {"f-a": agent_doc("a", policy={"in_force": True,
                                        "digest": "old"}),
          "f-b": agent_doc("b", policy={"in_force": True,
                                        "digest": "6cbfd4b68da2cb7b"})}
  k = cluster(docs)
  for o in (NETPOL, FQDN, FIREWALL):
    k.put(o)
  clock = Clock()

  def later(s):
    clock.sleep(s)
    docs["f-a"]["policy"]["digest"] = "6cbfd4b68da2cb7b"
  report, late, took = status.wait(k, "kube-system", 30, clock=clock,
                                   sleep=later)
  assert late == [] and took == 1.0
  assert status.verdict(report) == 0

def test_wait_waits_while_a_node_says_a_policy_pending():
  # Agents since 0.19: the pass took the API's policies (the digest), and
  # the bundle, the tables or f-l7's ruleset with one are still loading.
  pending = [{"name": "demo/f", "reason": "f-l7 is taking the node's "
              "ruleset and tables with this version"}]
  docs = {"f-a": agent_doc("a", policy={"in_force": True,
                                        "digest": "6cbfd4b68da2cb7b"},
                           fqdn={"policies": 1, "enforced": [],
                                 "pending": pending, "refused": []}),
          "f-b": agent_doc("b", policy={"in_force": True,
                                        "digest": "6cbfd4b68da2cb7b"})}
  k = cluster(docs)
  for o in (NETPOL, FQDN, FIREWALL):
    k.put(o)
  clock = Clock()

  def later(s):
    clock.sleep(s)
    docs["f-a"]["fqdn"] = {"policies": 1, "enforced": ["demo/f"],
                           "pending": [], "refused": []}
  _report, late, took = status.wait(k, "kube-system", 30, clock=clock,
                                    sleep=later)
  assert late == [] and took == 1.0

def test_wait_gives_up_and_names_the_nodes_behind():
  docs = {"f-a": agent_doc("a", policy={"in_force": True,
                                        "digest": "old"}),
          "f-b": agent_doc("b", policy={"in_force": True,
                                        "digest": "old"})}
  k = cluster(docs)
  k.put(NETPOL)
  clock = Clock()
  out = io.StringIO()
  orig = status.wait
  rc = None
  try:
    status.wait = lambda kube, ns, timeout: orig(
      kube, ns, timeout, clock=clock, sleep=clock.sleep)
    rc = status.run(k, argparse.Namespace(namespace="kube-system",
                                          json=False, wait=True,
                                          timeout=5), out)
  finally:
    status.wait = orig
  assert rc == 1
  assert "not yet in force on a, b after 5 s" in out.getvalue()

def test_wait_with_older_agents_waits_for_health():
  k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")})
  report, late, _took = status.wait(k, "kube-system", 5, clock=Clock(),
                                    sleep=lambda s: None)
  assert late == [] and status.verdict(report) == 0

def test_a_healthy_cluster():
  k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")})
  rc, text = run(k)
  assert rc == 0, text
  assert "f is healthy on all 2 nodes" in text
  assert "in force (3)" in text and "0.8.2" in text

def test_the_agents_problems_are_the_nodes():
  doc = agent_doc("b", healthy=False, problems=["fd does not answer"],
                  policy={"in_force": False, "not_in_force": ["web/x"]},
                  services={"total": 5, "unprogrammed": ["web/s"]})
  k = cluster({"f-a": agent_doc("a"), "f-b": doc})
  rc, text = run(k)
  assert rc == 1
  assert "b:\n  - fd does not answer" in text
  assert "STALE (1)" in text and "5, 1 NOT" in text
  assert "PROBLEMS on 1 of 2 nodes" in text

def test_a_node_without_f_and_a_waiting_pod():
  k = cluster({"f-a": agent_doc("a")},
              pods=[f_pod("a"), f_pod("b", ready=False,
                                      waiting="CrashLoopBackOff")],
              nodes=[node("a"), node("b"), node("c", ready=False)])
  rc, text = run(k)
  assert rc == 1
  assert "container agent waits: CrashLoopBackOff" in text
  assert "c:\n  - the node is not Ready\n  - no f pod runs on this node" in (
    text)
  # The waiting agent was not asked.
  assert [e[1] for e in k.execs] == ["f-a"]

def test_an_agent_that_cannot_answer():
  old = kube.Result(2, "", "f-agent: error: unrecognized arguments: status")
  k = cluster({"f-a": agent_doc("a"), "f-b": old})
  rc, text = run(k)
  assert rc == 1 and "older than `f-agent status`" in text

def test_the_taint_and_wireguard_keys_are_checked():
  k = cluster({"f-a": agent_doc("a", wireguard={
                 "up": True, "peers": ["b"], "expected": ["b"]}),
               "f-b": agent_doc("b")},
              nodes=[node("a", annotations={
                       "f.einheit.dev/wireguard-public-key": "K"}),
                     node("b", taints=("f.einheit.dev/agent-not-ready",))],
              config={"encryption": "wireguard"})
  rc, text = run(k)
  assert rc == 1
  assert "the node still has the not-ready taint" in text
  assert "the node publishes no WireGuard key" in text
  assert "1/1" in text

def test_versions_that_differ_are_a_cluster_problem():
  k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")},
              pods=[f_pod("a", image_tag="0.8.2"),
                    f_pod("b", image_tag="0.8.1")])
  rc, text = run(k)
  assert rc == 1 and "different versions of f: 0.8.1, 0.8.2" in text

def test_not_installed():
  rc, text = run(FakeKube([node("a")]))
  assert rc == 2 and "f is not installed" in text

def test_json():
  k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")})
  rc, text = run(k, json_out=True)
  doc = json.loads(text)
  assert rc == 0 and [n["node"] for n in doc["nodes"]] == ["a", "b"]
  assert doc["nodes"][0]["agent"]["version"] == "0.8.2"

def test_an_init_container_that_fails_is_said():
  pod = f_pod("a")
  pod["status"]["phase"] = "Pending"
  pod["status"]["containerStatuses"] = []
  pod["status"]["initContainerStatuses"] = [
    {"name": "wireguard", "state": {"waiting": {
      "reason": "CrashLoopBackOff", "message": "no module"}}}]
  assert status.pod_problems(pod) == [
    "init container wireguard: CrashLoopBackOff (no module)"]

def test_firewall_and_fqdn_policies_are_counted_per_node():
  a = agent_doc("a", firewall={"policies": 2, "enforced": ["x", "y"],
                               "refused": []},
                fqdn={"policies": 1, "warnings": []})
  b = agent_doc("b", firewall={"policies": 2, "enforced": ["x"],
                               "refused": [{"name": "y"}]},
                fqdn={"policies": 1, "warnings": []},
                policy={"in_force": False, "not_in_force": ["web/x"]})
  rc, text = run(cluster({"f-a": a, "f-b": b}))
  head, row_a, row_b = text.splitlines()[:3]
  assert "FIREWALL" in head and "FQDN" in head
  assert "2 in force" in row_a and "1 in force" in row_a
  assert "1 in force, 1 REFUSED" in row_b and "1 STALE" in row_b
  # An agent older than the facts: not known, not zero.
  assert status._fqdn(agent_doc("c")) == "?"
  assert status._firewall(agent_doc("c")) == "-"

def test_fqdn_policies_are_counted_by_state_from_agents_since_0_19():
  doc = agent_doc("a", fqdn={"policies": 3, "enforced": ["d/x"],
                             "pending": [{"name": "d/y"}],
                             "refused": [{"name": "d/z"}]})
  assert status._fqdn(doc) == "1 in force, 1 pending, 1 REFUSED"
  # In force by version, not by the NetworkPolicies' outcome.
  doc = agent_doc("a", fqdn={"policies": 1, "enforced": ["d/x"],
                             "pending": [], "refused": []},
                  policy={"in_force": False, "not_in_force": ["d/n"]})
  assert status._fqdn(doc) == "1 in force"
  assert status._fqdn(agent_doc("a", fqdn={
    "policies": 0, "enforced": [], "pending": [], "refused": []})) == "-"

def test_a_policy_in_force_but_for_its_rules_by_name_is_partial():
  doc = agent_doc("a", firewall={"policies": 3, "enforced": ["x"],
                                 "refused": [
    {"name": "y", "in_force": "all of it but its rules by name"},
    {"name": "z", "in_force": "none"}]})
  assert status._firewall(doc) == "1 in force, 1 PARTIAL, 1 REFUSED"
  # The agent's words (f_agent.firewall.facts, test_firewall_l7.py).
  assert status.PARTIAL == "all of it but its rules by name"

def test_a_policy_whose_bundle_is_still_loading_is_pending():
  # Agents since 0.19 say a version in force only once fd runs the
  # bundle with it (f_agent.firewall.facts, test_firewall_inforce.py).
  doc = agent_doc("a", firewall={"policies": 2, "enforced": ["x"],
                                 "refused": [], "pending": [
    {"name": "y", "in_force": "none",
     "reason": "the node's policy with this version is being compiled "
     "and loaded"}]})
  assert status._firewall(doc) == "1 in force, 1 pending"
  doc = agent_doc("a", firewall={"policies": 0, "enforced": [],
                                 "refused": [], "pending": [
    {"name": "gone", "in_force": "the deleted version"}]})
  assert status._firewall(doc) == "0 in force, 1 pending"

def test_an_agent_of_another_release_is_noted():
  docs = {"f-a": agent_doc("a"), "f-b": agent_doc("b")}
  k = cluster(docs, pods=[f_pod("a", image_tag="0.11.0"),
                          f_pod("b", image_tag="0.11.0")])
  report = status.collect(k)
  assert report["notes"] and "the agents run 0.11.0" in report["notes"][0]
  rc, text = run(k)
  assert rc == 0 and "\nnote: kubectl-f is " in text

def test_the_settings_in_force_are_one_line_under_the_table():
  k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")},
              config={"routing": "tunnel", "nodeports": "1",
                      "nodeport-acceleration": "xdp", "drop-events": "on",
                      "flow-records": "500"})
  rc, text = run(k)
  assert rc == 0, text
  assert ("settings: routing tunnel, encryption none, NodePorts on (snat, "
          "XDP acceleration), drop events on, flow records on (500 a "
          "second)") in text
  rc, text = run(cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")}))
  assert ("settings: routing native, encryption none, NodePorts off, "
          "drop events off, flow records off") in text

def test_a_value_the_agents_refuse_is_a_cluster_problem():
  k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")},
              config={"routing": "tunel"})
  rc, text = run(k)
  assert rc == 1
  assert ('f-cni-config routing: "tunel" is not native or tunnel: the '
          'agents refuse to start on it') in text

def test_a_configmap_the_pods_were_not_made_with_is_said():
  def with_hash(live, made_with):
    k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")},
                config=live)
    ds = daemonset("f", ready=2, desired=2)
    ds["spec"] = {"template": {"metadata": {"annotations": {
      "f.einheit.dev/config-hash": status.install.config_hash(
        {"fd.yaml": "x", **made_with})}}}}
    k.put(ds)
    return k
  assert run(with_hash({"mtu": "1400"}, {"mtu": "1400"}))[0] == 0
  rc, text = run(with_hash({"mtu": "1450"}, {"mtu": "1400"}))
  assert rc == 1 and "its config hash differs" in text

def crd(name, annotations=None, labels=None):
  return {"apiVersion": "apiextensions.k8s.io/v1",
          "kind": "CustomResourceDefinition",
          "metadata": {"name": name, "annotations": annotations or {},
                       "labels": labels or {}}}

HELM = {"meta.helm.sh/release-name": "f",
        "meta.helm.sh/release-namespace": "kube-system"}

def test_a_helm_crd_without_keep_is_warned_of():
  # After `helm rollback` to the 0.13 chart (newcomer pass 4, #2).
  k = FakeKube([crd(status.CRDS[0], HELM),
                crd(status.CRDS[1], {**HELM, status.KEEP: "keep"})])
  got = status.unkept_crds(k)
  assert got.startswith("WARNING: CRD firewallpolicies.f.einheit.dev ")
  assert "fqdnpolicies" not in got.split("Put it back")[0]
  assert got.endswith("kubectl annotate crd firewallpolicies.f.einheit.dev "
                      "helm.sh/resource-policy=keep")

def test_every_crd_is_named_in_one_command():
  k = FakeKube([crd(n, labels={"app.kubernetes.io/managed-by": "Helm"})
                for n in status.CRDS])
  got = status.unkept_crds(k)
  assert ("kubectl annotate crd firewallpolicies.f.einheit.dev "
          "fqdnpolicies.f.einheit.dev loadbalancerpools.f.einheit.dev "
          "helm.sh/resource-policy=keep") in got

def test_kept_missing_or_not_helms_crds_are_quiet():
  assert status.unkept_crds(FakeKube()) is None
  kept = FakeKube([crd(n, {**HELM, status.KEEP: "keep"})
                   for n in status.CRDS])
  assert status.unkept_crds(kept) is None
  # kubectl f install's CRDs: not Helm's, so `helm uninstall` is moot.
  assert status.unkept_crds(FakeKube([crd(status.CRDS[0])])) is None

def test_crds_that_cannot_be_read_are_not_a_problem():
  class Forbidden(FakeKube):
    def get(self, kind, name, namespace=None):
      if kind == "customresourcedefinition":
        raise kube.KubectlError(["get", kind, name], 1, "forbidden")
      return super().get(kind, name, namespace)
  assert status.unkept_crds(Forbidden()) is None

def test_status_notes_the_unkept_crd_and_stays_healthy():
  docs = {"f-a": agent_doc("a"), "f-b": agent_doc("b")}
  k = cluster(docs)
  k.put(crd(status.CRDS[0], HELM))
  rc, text = run(k)
  # A warning, not a node problem: the cluster works, an uninstall
  # would not keep the policies.
  assert rc == 0
  assert "\nnote: WARNING: CRD firewallpolicies.f.einheit.dev" in text

def test_an_f_l7_that_cannot_work_is_said_so():
  pod = {"metadata": {"name": "f-x"}, "status": {"phase": "Running",
         "containerStatuses": [
           {"name": "fd", "ready": True, "state": {"running": {}}},
           {"name": "agent", "ready": True, "state": {"running": {}}},
           {"name": "l7", "ready": False, "state": {"running": {}}}]}}
  (problem,) = status.pod_problems(pod)
  assert problem.startswith("container l7 is not ready: f-l7 decides no "
                            "connection by name")
