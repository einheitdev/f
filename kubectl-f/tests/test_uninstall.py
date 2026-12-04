"""uninstall: the DaemonSet first, its pods gone, then the rest; never a
Helm install."""

import argparse
import io

from kubectl_f import cli
from kubectl_f import render
from kubectl_f import uninstall

from fakes import FakeKube, daemonset, f_pod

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
  assert "deletes every FQDNPolicy and FirewallPolicy" in text

def test_the_cli_runs_it():
  k = installed()
  k.objects.pop(("pod", "kube-system", "f-a"))
  out = io.StringIO()
  assert cli.main(["uninstall", "--keep-crds"], out=out, kube=k) == 0
  assert ("customresourcedefinition", "fqdnpolicies.f.einheit.dev",
          None) not in k.deleted
