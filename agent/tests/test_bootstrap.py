"""The bootstrap's own list of the cluster (agent.bootstrap_plan): the
node's settings from the mounted f-cni-config, one list of the API,
bounded in time, and the agent's translation of it."""

import json
import os
import threading

import pytest

from f_agent import agent
from f_agent import fqdn
from f_agent import kube

# The in-cluster environment's API address.
API = {"KUBERNETES_SERVICE_HOST": "10.96.0.1"}

NODE = {"metadata": {"name": "n1"},
        "spec": {"podCIDR": "10.244.1.0/24"},
        "status": {"addresses": [{"type": "InternalIP",
                                  "address": "172.18.0.2"}]}}
NAMESPACE = {"metadata": {"name": "web"}}

def pod(name, ip, labels=None):
  """A running pod on n1."""
  return {"metadata": {"namespace": "web", "name": name,
                       "labels": labels or {"app": "fe"}},
          "spec": {"nodeName": "n1"},
          "status": {"phase": "Running", "podIP": ip,
                     "podIPs": [{"ip": ip}]}}

POLICY = {"metadata": {"namespace": "web", "name": "fe"},
          "spec": {"podSelector": {"matchLabels": {"app": "fe"}},
                   "ingress": [{"from": [{"podSelector": {
                     "matchLabels": {"app": "fe"}}}]}]}}

TLS_POLICY = {"metadata": {"namespace": "web", "name": "out"},
              "spec": {"podSelector": {"matchLabels": {"app": "fe"}},
                       "egress": [{"names": ["www.example.com"],
                                   "ports": [{"port": 443}]}],
                       "tls": {"requireSNIMatch": True}}}

class FakeApi:
  """GET by path, paged in pages of one; the identity ConfigMap kept
  and written by compare-and-swap."""

  def __init__(self, collections, crds=True):
    self.collections = collections
    self.crds = crds
    self.gets = []
    self.configmap = None
    self.made = []

  def get(self, path, params=None):
    self.gets.append(path)
    if path.endswith("/configmaps/f-identities"):
      if self.configmap is None:
        raise kube.ApiError(404, "not found")
      return self.configmap
    if path.startswith("/apis/f.einheit.dev") and not self.crds:
      raise kube.ApiError(404, "not found")
    items = self.collections.get(path, [])
    start = int((params or {}).get("continue") or 0)
    meta = {"resourceVersion": "7"}
    if start + 1 < len(items):
      meta["continue"] = str(start + 1)
    return {"items": items[start:start + 1], "metadata": meta}

  def send(self, method, path, body, content_type="application/json"):
    self.made.append((method, path))
    self.configmap = dict(body, metadata=dict(body["metadata"],
                                              resourceVersion="8"))
    return self.configmap

def collections(*pods, policies=(POLICY,), fqdn_policies=()):
  return {"/api/v1/nodes": [NODE], "/api/v1/namespaces": [NAMESPACE],
          "/api/v1/pods": list(pods),
          "/apis/networking.k8s.io/v1/networkpolicies": list(policies),
          fqdn.API_PATH: list(fqdn_policies)}

def test_config_environ_reads_the_mounted_configmap(tmp_path):
  (tmp_path / "routing").write_text("tunnel")
  (tmp_path / "nodeports").write_text("1")
  (tmp_path / "fd.yaml").write_text("l7: {enabled: true}\n")
  env = agent.config_environ(str(tmp_path), {"F_NODEPORTS": "0",
                                             "NODE_NAME": "n1"})
  # What the container is handed wins; fd.yaml is no key of the agent's.
  assert env["F_ROUTING"] == "tunnel" and env["F_NODEPORTS"] == "0"
  assert env["NODE_NAME"] == "n1"
  assert "F_FD_YAML" not in env and "F_MTU" not in env

def test_config_environ_without_the_configmap_is_the_environment(tmp_path):
  env = {"NODE_NAME": "n1"}
  assert agent.config_environ(str(tmp_path / "none"), env) == env

def test_list_cluster_lists_every_collection_paged():
  api = FakeApi(collections(pod("a", "10.244.1.10"), pod("b", "10.244.1.11")))
  c = agent.list_cluster(api)
  assert set(c.pods) == {"web/a", "web/b"}
  assert set(c.nodes) == {"n1"} and set(c.policies) == {"web/fe"}
  assert api.gets.count("/api/v1/pods") == 2

def test_list_cluster_without_the_crds_has_none_of_them():
  api = FakeApi(collections(pod("a", "10.244.1.10")), crds=False)
  c = agent.list_cluster(api)
  assert not c.fqdn_policies and not c.firewall_policies
  assert set(c.pods) == {"web/a"}

def test_list_cluster_raises_what_a_required_collection_raises():
  class Refused(FakeApi):
    def get(self, path, params=None):
      raise kube.ApiError(403, "forbidden")
  with pytest.raises(kube.ApiError):
    agent.list_cluster(Refused({}))

def test_with_deadline_answers_raises_and_gives_up():
  assert agent.with_deadline(lambda: 3, 1) == 3

  def boom():
    raise OSError("refused")
  with pytest.raises(OSError):
    agent.with_deadline(boom, 1)
  hold = threading.Event()
  with pytest.raises(TimeoutError):
    agent.with_deadline(hold.wait, 0.05)
  hold.set()

@pytest.fixture
def node(tmp_path, monkeypatch):
  """A node's directories and its mounted f-cni-config."""
  config = tmp_path / "config"
  config.mkdir()
  (config / "fd.yaml").write_text("l7: {enabled: false}\n")
  state = tmp_path / "state"
  state.mkdir()
  argv = ["--node-name", "n1", "--bootstrap",
          f"--config-dir={config}", f"--state-dir={state}",
          f"--table-dir={tmp_path / 'tables'}",
          f"--record-dir={tmp_path / 'cni'}", "--namespace", "kube-system"]
  monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
  return argv, config, state

def _client(api, seen=None):
  def make(host, port, fallbacks=(), timeout=30.0):
    if seen is not None:
      seen.append((host, port, tuple(fallbacks), timeout))
    return api
  return make

def test_bootstrap_plan_is_the_agents_translation(node):
  argv, config, state = node
  (config / "nodeports").write_text("1")
  (config / "api-host").write_text("172.18.0.9")
  (config / "api-port").write_text("6443")
  api = FakeApi(collections(pod("a", "10.244.1.10"),
                            pod("x", "10.244.1.11", {"app": "x"})))
  seen = []
  env = {"F_IDENTITIES": "node", "KUBERNETES_SERVICE_HOST": "10.96.0.1"}
  plan = agent.bootstrap_plan(argv, env, {}, client_for=_client(api, seen))
  # The node's settings: NodePorts on; the API at the kubernetes
  # Service, then where api-host says.
  assert "uplink" in plan.text
  assert seen[0][:3] == ("10.96.0.1", "443", (("172.18.0.9", "6443"),))
  # The pods' identities and the policy's isolation are in its tables.
  assert set(plan.pod_idents) == {"web/a", "web/x"}
  assert len(set(plan.pod_idents.values())) == 2
  assert any(plan.tables[n] for n in plan.tables if plan.roles[n] == "iso")
  # The numberings the agent will read again, saved.
  assert os.path.exists(state / "identities.json")
  again = agent.bootstrap_plan(argv, env, {}, client_for=_client(api))
  assert again.pod_idents == plan.pod_idents
  assert again.text_hash == plan.text_hash

def test_bootstrap_plan_numbers_identities_in_the_cluster(node):
  argv, _config, _state = node
  api = FakeApi(collections(pod("a", "10.244.1.10")))
  plan = agent.bootstrap_plan(argv, dict(API), {}, client_for=_client(api))
  assert api.made and api.made[0][0] == "POST"
  data = api.configmap["data"]
  assert str(plan.pod_idents["web/a"]) in data.values()

def test_bootstrap_plan_with_layer7_off_has_no_rules_by_name(node):
  argv, config, _state = node
  api = FakeApi(collections(pod("a", "10.244.1.10"),
                            fqdn_policies=(TLS_POLICY,)))
  env = dict(API, F_IDENTITIES="node")
  off = agent.bootstrap_plan(argv, env, {}, client_for=_client(api))
  assert "tls.sni" not in off.text
  (config / "fd.yaml").write_text("l7: {enabled: true}\n")
  on = agent.bootstrap_plan(argv, env, {}, client_for=_client(api))
  assert "tls.sni" in on.text

def test_bootstrap_plan_refuses_a_bad_setting(node):
  argv, config, _state = node
  (config / "routing").write_text("tunel")
  with pytest.raises(ValueError, match="routing"):
    agent.bootstrap_plan(argv, dict(API), {}, client_for=_client(FakeApi({})))

def test_bootstrap_plan_gives_up_when_the_api_does_not_answer(node):
  argv, _config, state = node
  hold = threading.Event()

  class Silent(FakeApi):
    def get(self, path, params=None):
      hold.wait(5)
      raise OSError("timed out")
  with pytest.raises(TimeoutError):
    agent.bootstrap_plan(argv + ["--bootstrap-timeout", "0.1"], dict(API), {},
                         client_for=_client(Silent({})))
  hold.set()
  assert not os.path.exists(state / "services.json")

def test_bootstrap_plan_takes_f_cnis_records(node, tmp_path):
  argv, _config, _state = node
  cni = tmp_path / "cni"
  cni.mkdir()
  (cni / "veth1.json").write_text(json.dumps({
    "hostInterface": "veth1", "namespace": "web", "pod": "new",
    "address": "10.244.1.20", "mac": "02:00:00:00:00:01"}))
  fresh = pod("new", "")
  fresh["status"] = {"phase": "Pending"}
  api = FakeApi(collections(fresh))
  plan = agent.bootstrap_plan(argv, dict(API, F_IDENTITIES="node"), {},
                              client_for=_client(api))
  assert "web/new" in plan.pod_idents

def test_main_bootstrap_hands_the_reconciler_the_clusters_plan(
    monkeypatch, tmp_path):
  seen = {}

  class Rec:

    def __init__(self, _fd, config, *_a, **_k):
      seen["config"] = config

    def sizes(self):
      return {"svc": 64}

    def bootstrap(self, plan, cluster=None):
      seen["empty"] = plan
      seen["cluster"] = cluster
  monkeypatch.setattr(agent.reconcile, "Reconciler", Rec)
  monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
  monkeypatch.setattr(agent, "bootstrap_plan",
                      lambda argv, env, sizes: ("listed", argv, sizes))
  argv = ["--node-name", "n1", "--bootstrap",
          f"--config-dir={tmp_path}"]
  assert agent.main(argv) == 0
  assert seen["cluster"]() == ("listed", argv, {"svc": 64})
