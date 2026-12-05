"""sysdump: one .tar.gz with what f knows, and no Secret."""

import argparse
import datetime
import io
import json
import tarfile

from kubectl_f import cli
from kubectl_f import kube
from kubectl_f import sysdump

from fakes import FakeKube, daemonset, f_pod, node

NOW = datetime.datetime(2026, 12, 5, 7, 17, 12,
                        tzinfo=datetime.timezone.utc)

class Recording(FakeKube):
  """A FakeKube that remembers every kind it was asked to list."""

  def __init__(self, *a, **kw):
    super().__init__(*a, **kw)
    self.listed = []

  def items(self, kind, namespace=None, selector=None):
    self.listed.append(kind)
    if kind == "ciliumnetworkpolicies":
      raise kube.KubectlError(["get", kind], 1, "no such resource type")
    return super().items(kind, namespace, selector)

def cluster():
  pod = f_pod("a")
  pod["spec"]["initContainers"] = [{"name": "bootstrap"}]
  pod["status"]["containerStatuses"][1]["lastState"] = {
    "terminated": {"exitCode": 1}}
  objs = [node("a"), pod, daemonset("f", ready=1, desired=1),
          {"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": "f-cni-config", "namespace": "kube-system",
                        "managedFields": [{"manager": "kubectl"}],
                        "annotations": {sysdump.LAST_APPLIED: "{...}"}},
           "data": {"routing": "native"}},
          {"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": "coredns", "namespace": "kube-system"},
           "data": {"Corefile": "."}},
          {"apiVersion": "v1", "kind": "Secret",
           "metadata": {"name": "token", "namespace": "kube-system"},
           "data": {"password": "aHVudGVyMg=="}},
          {"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": "web", "namespace": "shop"},
           "spec": {"nodeName": "a", "containers": [
             {"name": "web", "env": [{"name": "DB_PASSWORD",
                                      "value": "hunter2"}]}]},
           "status": {"phase": "Running", "podIPs": [{"ip": "10.244.0.5"}]}},
          {"apiVersion": "apiextensions.k8s.io/v1",
           "kind": "CustomResourceDefinition",
           "metadata": {"name": "firewallpolicies.f.einheit.dev"},
           "spec": {"group": "f.einheit.dev"}},
          {"apiVersion": "apiextensions.k8s.io/v1",
           "kind": "CustomResourceDefinition",
           "metadata": {"name": "widgets.example.com"},
           "spec": {"group": "example.com"}},
          {"apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
           "metadata": {"name": "guard"}, "spec": {"policy": "x"}}]

  def on_exec(ns, pod_name, argv, container):
    del ns, pod_name
    if argv[:2] == ["f-agent", "status"]:
      return kube.Result(0, json.dumps({"node": "a", "healthy": True,
                                        "problems": []}), "")
    assert container == "fd"
    if argv == ["einheit-f", "show", "endpoints"]:
      return kube.Result(0, "eth0 uplink\n", "")
    return kube.Result(1, "", "no such command")
  k = Recording(objs, on_exec=on_exec)
  k.log_texts[("f-a", "fd", False)] = "[07:17:10 +00:00] [I] fd up\n"
  k.log_texts[("f-a", "agent", False)] = "agent now\n"
  k.log_texts[("f-a", "agent", True)] = "agent before\n"
  k.log_texts[("f-a", "bootstrap", False)] = "bootstrap\n"
  return k

def test_the_dump_holds_what_a_report_needs():
  k = cluster()
  d = sysdump.collect(k)
  names = set(d.files)
  for want in ("README.txt", "version.json", "status.json", "status.txt",
               "f/daemonset.json", "f/pods.json",
               "f/configmaps/f-cni-config.json", "nodes.json",
               "events.json", "services.json", "pods.json", "crds.json",
               "daemonsets.json", "policies/firewallpolicies.json",
               "policies/networkpolicies.json",
               "nodes/a/logs/fd.log", "nodes/a/logs/agent.log",
               "nodes/a/logs/agent.previous.log",
               "nodes/a/logs/bootstrap.log", "nodes/a/fd/endpoints.txt"):
    assert want in names, want
  # Not f's, and not installed.
  assert "f/configmaps/coredns.json" not in names
  assert "policies/ciliumnetworkpolicies.json" not in names
  # fd never restarted: no previous log asked for.
  assert ("kube-system", "f-a", "fd", True) not in k.log_asks
  crds = json.loads(d.files["crds.json"])["items"]
  assert [c["metadata"]["name"] for c in crds] == [
    "firewallpolicies.f.einheit.dev"]
  cm = json.loads(d.files["f/configmaps/f-cni-config.json"])
  assert "managedFields" not in cm["metadata"]
  assert sysdump.LAST_APPLIED not in cm["metadata"]["annotations"]
  # What could not be read is said, not fatal.
  assert "einheit-f show tables on f-a: no such command" in d.files[
    "README.txt"]

def test_no_secret_is_read_or_written():
  k = cluster()
  d = sysdump.collect(k)
  assert "secrets" not in k.listed and "secret" not in k.listed
  blob = "".join(d.files.values())
  assert "hunter2" not in blob and "aHVudGVyMg==" not in blob
  pods = json.loads(d.files["pods.json"])
  web = next(p for p in pods if p["name"] == "web")
  assert web == {"namespace": "shop", "name": "web", "labels": {},
                 "node": "a", "hostNetwork": False,
                 "podIPs": ["10.244.0.5"], "phase": "Running",
                 "conditions": {}, "containers": []}

def test_run_writes_a_tarball(tmp_path):
  path = tmp_path / "dump.tar.gz"
  out = io.StringIO()
  rc = sysdump.run(cluster(), argparse.Namespace(
    namespace="kube-system", output=str(path)), out, now=NOW)
  assert rc == 0
  assert out.getvalue().startswith(f"wrote {path}: ")
  with tarfile.open(path) as tar:
    names = tar.getnames()
    assert "f-sysdump-20261205-071712/README.txt" in names
    status = json.load(tar.extractfile(
      "f-sysdump-20261205-071712/status.json"))
  assert status["installed"] is True

def test_the_command_line_has_it(tmp_path):
  path = tmp_path / "x.tar.gz"
  out = io.StringIO()
  rc = cli.main(["sysdump", "-o", str(path)], out=out, kube=cluster())
  assert rc == 0 and path.exists()
