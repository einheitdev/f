"""uninstall: the DaemonSet first, its pods gone, then the rest; never a
Helm install."""

import argparse
import io

from kubectl_f import cli
from kubectl_f import kube
from kubectl_f import platforms
from kubectl_f import render
from kubectl_f import uninstall

from fakes import FakeKube, daemonset, f_pod, node

def args(**kw):
  base = dict(namespace="kube-system", keep_crds=False, dry_run=False,
              timeout=30)
  base.update(kw)
  return argparse.Namespace(**base)

def installed():
  k = FakeKube(render.load())
  k.put(f_pod("a"))
  return k

class Clock:
  def __init__(self):
    self.t = 0.0

  def __call__(self):
    return self.t

  def sleep(self, s):
    self.t += s

def test_the_plan_is_the_manifest_daemonset_first_crds_last():
  ds, rest = uninstall.plan()
  assert ds == ("DaemonSet", "f", "kube-system")
  kinds = [k for k, _n, _ns in rest]
  assert kinds[-2:] == ["CustomResourceDefinition"] * 2
  assert ("ConfigMap", "f-cni-config", "kube-system") in rest
  assert ("ConfigMap", "f-identities", "kube-system") in rest
  assert ("ClusterRole", "f-agent", None) in rest
  assert ("ServiceAccount", "f-agent", "kube-system") in rest
  _ds, kept = uninstall.plan(keep_crds=True)
  assert "CustomResourceDefinition" not in [k for k, _n, _ns in kept]

def test_it_deletes_the_daemonset_waits_for_its_pods_then_the_rest():
  k = installed()
  clock = Clock()

  def sleep(s):
    clock.sleep(s)
    # The pods go once their preStop hooks have run.
    k.objects.pop(("pod", "kube-system", "f-a"), None)
  out = io.StringIO()
  rc = uninstall.run(k, args(), out, clock=clock, sleep=sleep)
  assert rc == 0, out.getvalue()
  assert k.deleted[0] == ("daemonset", "f", "kube-system")
  assert ("customresourcedefinition", "firewallpolicies.f.einheit.dev",
          None) in k.deleted
  assert ("configmap", "f-identities", "kube-system") in k.deleted
  assert ("namespace", "f-lb", None) in k.deleted
  assert ("role", "f-agent-lb", "f-lb") in k.deleted
  assert not [o for o in k.objects if o[0] != "pod"]
  assert "f is removed" in out.getvalue()
  assert "docs/kubernetes.md#switching-cnis" in out.getvalue()

def test_pods_that_do_not_go_keep_the_rbac():
  k = installed()
  clock = Clock()
  out = io.StringIO()
  rc = uninstall.run(k, args(timeout=10), out, clock=clock,
                     sleep=clock.sleep)
  assert rc == 1
  assert k.deleted == [("daemonset", "f", "kube-system")]
  assert "still there after 10 s" in out.getvalue()

def test_a_helm_install_is_refused_with_the_helm_command():
  ds = daemonset("f")
  ds["metadata"]["annotations"] = {
    "meta.helm.sh/release-name": "cni",
    "meta.helm.sh/release-namespace": "kube-system"}
  k = FakeKube([ds])
  out = io.StringIO()
  assert uninstall.run(k, args(), out) == 1
  assert k.deleted == []
  assert "helm uninstall cni --namespace kube-system" in out.getvalue()

def test_a_dry_run_lists_and_deletes_nothing():
  k = installed()
  out = io.StringIO()
  assert uninstall.run(k, args(dry_run=True), out) == 0
  assert k.deleted == []
  text = out.getvalue()
  assert "DaemonSet kube-system/f" in text.splitlines()[1]
  assert "deletes every FQDNPolicy, FirewallPolicy and LoadBalancerPool" in (
    text)
  # The Leases' namespace and its Role are the manifest's too, and are
  # deleted where they are, not in f's namespace.
  assert "Namespace f-lb" in text and "Role f-lb/f-agent-lb" in text

def test_the_cli_runs_it():
  k = installed()
  k.objects.pop(("pod", "kube-system", "f-a"))
  out = io.StringIO()
  assert cli.main(["uninstall", "--keep-crds"], out=out, kube=k) == 0
  assert ("customresourcedefinition", "fqdnpolicies.f.einheit.dev",
          None) not in k.deleted

def fwpol(name):
  return {"apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
          "metadata": {"name": name}, "spec": {}}

def fqdnpol(namespace, name):
  return {"apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
          "metadata": {"name": name, "namespace": namespace}, "spec": {}}

def test_a_dry_run_counts_and_names_the_policies_the_crds_take():
  k = installed()
  for i in range(5):
    k.put(fwpol(f"guard-{i}"))
  k.put(fqdnpol("demo", "client-to-example-com"))
  out = io.StringIO()
  assert uninstall.run(k, args(dry_run=True), out) == 0
  assert ("Deleting the CRDs deletes 5 FirewallPolicies (guard-0, guard-1, "
          "guard-2 and 2 more) and 1 FQDNPolicy "
          "(demo/client-to-example-com) with them (--keep-crds keeps "
          "them).") in out.getvalue()

def test_no_policies_is_said_too():
  assert "the cluster has none now" in uninstall.policies_text(
    {"FirewallPolicy": [], "FQDNPolicy": []})

def test_a_missing_crd_holds_no_policies():
  class NoCrd(FakeKube):
    def items(self, kind, namespace=None, selector=None):
      if kind == "fqdnpolicies":
        raise kube.KubectlError(["get", kind], 1, "doesn't have a resource")
      return super().items(kind, namespace, selector)
  k = NoCrd([fwpol("a")])
  assert uninstall.policies(k) == {"FirewallPolicy": ["a"],
                                   "FQDNPolicy": [],
                                   "LoadBalancerPool": []}

def test_without_kube_proxy_it_says_services_and_dns_stop_now():
  k = installed()
  out = io.StringIO()
  assert uninstall.run(k, args(dry_run=True), out) == 0
  assert ("once f's pods go, Services, including the cluster's DNS, stop "
          "working at once" in out.getvalue())
  k.put(daemonset("kube-proxy"))
  out = io.StringIO()
  assert uninstall.run(k, args(dry_run=True), out) == 0
  assert "stop working now" not in out.getvalue()
  assert "keep their old network" in out.getvalue()

def test_kept_crds_are_labelled_for_the_charts_release():
  k = installed()
  k.objects.pop(("pod", "kube-system", "f-a"))
  k.put(daemonset("kube-proxy"))
  out = io.StringIO()
  assert uninstall.run(k, args(keep_crds=True), out) == 0
  crd = k.get("customresourcedefinition", "firewallpolicies.f.einheit.dev")
  # What Helm checks before it adopts an object into release f.
  assert crd["metadata"]["labels"]["app.kubernetes.io/managed-by"] == "Helm"
  ann = crd["metadata"]["annotations"]
  assert ann["meta.helm.sh/release-name"] == "f"
  assert ann["meta.helm.sh/release-namespace"] == "kube-system"
  assert ann["helm.sh/resource-policy"] == "keep"
  assert platforms.helm_owner(crd) == ("f", "kube-system")
  assert "labelled for Helm release f in kube-system" in out.getvalue()
  assert "keep their old network" in out.getvalue()

def test_a_crd_another_release_owns_is_left_alone():
  k = installed()
  k.objects.pop(("pod", "kube-system", "f-a"))
  key = ("customresourcedefinition", None, "fqdnpolicies.f.einheit.dev")
  k.objects[key]["metadata"]["annotations"] = {
    "meta.helm.sh/release-name": "cni",
    "meta.helm.sh/release-namespace": "kube-system"}
  out = io.StringIO()
  assert uninstall.run(k, args(keep_crds=True), out) == 0
  assert [p[0][2] for p in k.patched] == [
    "firewallpolicies.f.einheit.dev", "loadbalancerpools.f.einheit.dev"]
  assert "(Helm release cni's)" in out.getvalue()

def test_a_node_whose_agent_never_untainted_it_is_untainted():
  k = installed()
  k.objects.pop(("pod", "kube-system", "f-a"), None)
  k.put(node("stuck", taints=(platforms.TAINT, "other")))
  k.put(node("fine", taints=("other",)))
  out = io.StringIO()
  rc = uninstall.run(k, args(), out, clock=Clock(), sleep=lambda s: None)
  assert rc == 0, out.getvalue()
  stuck = k.get("node", "stuck")
  assert stuck["spec"]["taints"] == [{"key": "other",
                                      "effect": "NoExecute"}]
  assert [p for p in k.patched if p[0][2] == "fine"] == []
  assert "removed the f.einheit.dev/agent-not-ready taint from stuck" in (
    out.getvalue())

def test_clear_taints_touches_nothing_when_no_node_has_it():
  k = FakeKube([node("a"), node("b")])
  assert uninstall.clear_taints(k, io.StringIO()) == []
  assert k.patched == []
