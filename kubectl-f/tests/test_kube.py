"""kube.Kubectl: the one place kubectl is run."""

import json
import subprocess

import pytest

from kubectl_f import kube

class Runner:
  """subprocess.run, answering from a list."""

  def __init__(self, *answers):
    self.answers = list(answers)
    self.calls = []

  def __call__(self, argv, input=None, text=True, capture_output=True,
               timeout=None, check=False):
    self.calls.append((argv, input, timeout))
    code, out, err = self.answers.pop(0)
    if code == "timeout":
      raise subprocess.TimeoutExpired(argv, timeout)
    return subprocess.CompletedProcess(argv, code, out, err)

def test_the_cluster_flags_come_first():
  r = Runner((0, "{}", ""))
  k = kube.Kubectl("/bin/kubectl", "/k/config", "ctx", runner=r)
  k.json("get", "nodes")
  assert r.calls[0][0] == ["/bin/kubectl", "--kubeconfig", "/k/config",
                           "--context", "ctx", "get", "nodes", "-o", "json"]

def test_items_across_namespaces_and_by_label():
  r = Runner((0, json.dumps({"items": [{"a": 1}]}), ""))
  k = kube.Kubectl(runner=r)
  assert k.items("pods", "*", "app=x") == [{"a": 1}]
  assert r.calls[0][0][1:] == ["get", "pods", "--all-namespaces", "-l",
                               "app=x", "-o", "json"]

def test_get_says_none_for_a_missing_object():
  r = Runner((1, "", 'Error from server (NotFound): daemonsets "f" not '
              'found'), (0, '{"kind": "DaemonSet"}', ""))
  k = kube.Kubectl(runner=r)
  assert k.get("daemonset", "f", "kube-system") is None
  assert k.get("daemonset", "f", "kube-system") == {"kind": "DaemonSet"}

def test_any_other_failure_is_an_error():
  k = kube.Kubectl(runner=Runner((1, "", "Unauthorized")))
  with pytest.raises(kube.KubectlError, match="Unauthorized"):
    k.get("nodes", "a")

def test_apply_sends_one_list():
  r = Runner((0, "configured\n", ""))
  kube.Kubectl(runner=r).apply([{"kind": "ConfigMap"}])
  argv, stdin, _t = r.calls[0]
  assert argv[1:] == ["apply", "-f", "-"]
  assert json.loads(stdin) == {"apiVersion": "v1", "kind": "List",
                               "items": [{"kind": "ConfigMap"}]}

def test_exec_never_raises():
  r = Runner((7, "out", "err"), ("timeout", "", ""))
  k = kube.Kubectl(runner=r)
  res = k.exec("ns", "p", ["curl", "x"], container="c", timeout=3)
  assert (res.code, res.out, res.err) == (7, "out", "err")
  assert r.calls[0][0][1:] == ["exec", "-n", "ns", "p", "-c", "c", "--",
                               "curl", "x"]
  assert k.exec("ns", "p", ["sleep", "9"], timeout=1).code == -1

def test_a_missing_kubectl_is_said():
  def missing(*a, **kw):
    raise FileNotFoundError("kubectl")
  with pytest.raises(kube.KubectlError, match="not found"):
    kube.Kubectl("nope", runner=missing).run("version")

def test_server_and_version():
  r = Runner((0, json.dumps({"clusters": [{"cluster": {
    "server": "https://X.gr7.eu-central-1.eks.amazonaws.com"}}]}), ""),
             (0, json.dumps({"serverVersion": {
               "gitVersion": "v1.37.0-eks-1"}}), ""))
  k = kube.Kubectl(runner=r)
  assert k.server() == "https://X.gr7.eu-central-1.eks.amazonaws.com"
  assert k.server_version() == "v1.37.0-eks-1"
