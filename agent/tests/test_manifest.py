"""deploy/k8s/f-cni.yaml hands the agent the settings it reads."""

import pathlib

import pytest

from f_agent import agent
from f_agent import configspec
from f_agent import lbpool
from f_agent import lease

yaml = pytest.importorskip("yaml")

MANIFEST = (pathlib.Path(__file__).resolve().parents[2] / "deploy" / "k8s"
            / "f-cni.yaml")

def agent_env():
  """The agent container's env, by name."""
  for doc in yaml.safe_load_all(MANIFEST.read_text()):
    if doc and doc.get("kind") == "DaemonSet":
      for c in doc["spec"]["template"]["spec"]["containers"]:
        if c["name"] == "agent":
          return {e["name"]: e for e in c["env"]}
  raise AssertionError("no agent container in %s" % MANIFEST)

def test_every_configmap_setting_is_optional():
  for name, e in agent_env().items():
    ref = e.get("valueFrom", {}).get("configMapKeyRef")
    if ref:
      assert ref["name"] == "f-cni-config", name
      assert ref.get("optional") is True, name

def test_the_metrics_address_comes_from_the_configmap():
  env = agent_env()
  ref = env["F_METRICS_ADDRESS"]["valueFrom"]["configMapKeyRef"]
  assert ref["key"] == "metrics-address"
  assert (env["F_HOST_IP"]["valueFrom"]["fieldRef"]["fieldPath"]
          == "status.hostIP")

def test_the_configmap_documents_the_metrics_address():
  text = MANIFEST.read_text()
  assert '#   metrics-address: "node"' in text

def test_what_the_manifest_sets_the_agent_reads(monkeypatch):
  monkeypatch.setenv("F_METRICS_ADDRESS", "node")
  monkeypatch.setenv("F_HOST_IP", "172.18.0.4")
  args = agent.build_parser().parse_args([])
  assert agent.metrics_host(args.metrics_address,
                            args.host_ip) == "172.18.0.4"

def test_services_max_comes_from_the_configmap(monkeypatch):
  ref = agent_env()["F_SERVICES_MAX"]["valueFrom"]["configMapKeyRef"]
  assert ref["key"] == "services-max"
  assert '#   services-max: "65536"' in MANIFEST.read_text()
  assert agent.build_parser().parse_args([]).services_max == 65536
  monkeypatch.setenv("F_SERVICES_MAX", "16384")
  assert agent.build_parser().parse_args([]).services_max == 16384

def test_the_agent_may_post_events():
  for doc in yaml.safe_load_all(MANIFEST.read_text()):
    if doc and doc.get("kind") == "ClusterRole":
      rules = [r for r in doc["rules"] if "events" in r["resources"]]
      assert rules and "create" in rules[0]["verbs"]
      return
  raise AssertionError("no ClusterRole")

def _rules(kind, name):
  for doc in yaml.safe_load_all(MANIFEST.read_text()):
    if doc and doc.get("kind") == kind and doc["metadata"]["name"] == name:
      return doc
  raise AssertionError(f"no {kind} {name}")

def test_the_agent_may_do_what_loadbalancer_pools_need_and_no_more():
  # lb.py: read the pools, write their status and the Services' status
  # (never a Service itself: only gateway.py makes, changes and deletes
  # the Services of f's Gateways), and keep Leases in f-lb only.
  rules = _rules("ClusterRole", "f-agent")["rules"]

  def verbs(group, resource):
    return sorted(v for r in rules if group in r["apiGroups"]
                  and resource in r["resources"] for v in r["verbs"])
  assert verbs("f.einheit.dev", "loadbalancerpools") == [
    "get", "list", "watch"]
  assert verbs("f.einheit.dev", "loadbalancerpools/status") == ["patch"]
  assert verbs("", "services/status") == ["patch"]
  assert verbs("", "services") == [
    "create", "delete", "get", "list", "patch", "watch"]
  assert not verbs("coordination.k8s.io", "leases")
  role = _rules("Role", "f-agent-lb")
  assert role["metadata"]["namespace"] == lease.NAMESPACE
  assert role["rules"] == [{
    "apiGroups": ["coordination.k8s.io"], "resources": ["leases"],
    "verbs": ["get", "list", "watch", "create", "update"]}]
  binding = _rules("RoleBinding", "f-agent-lb")
  assert binding["metadata"]["namespace"] == lease.NAMESPACE
  assert binding["subjects"] == [{"kind": "ServiceAccount",
                                  "name": "f-agent",
                                  "namespace": "kube-system"}]
  assert _rules("Namespace", lease.NAMESPACE)

def test_the_agent_may_do_what_gateways_need_and_no_more():
  # gateway.py: read the Gateway API's objects f serves, write their
  # statuses, and the nodes' EndpointSlices of the Gateways' Services;
  # never a route, a Gateway or a grant itself.
  rules = _rules("ClusterRole", "f-agent")["rules"]

  def verbs(group, resource):
    return sorted(v for r in rules if group in r["apiGroups"]
                  and resource in r["resources"] for v in r["verbs"])
  group = "gateway.networking.k8s.io"
  for kind in ("gatewayclasses", "gateways", "tlsroutes", "referencegrants"):
    assert verbs(group, kind) == ["get", "list", "watch"], kind
  for kind in ("gatewayclasses", "gateways", "tlsroutes"):
    assert verbs(group, kind + "/status") == ["patch", "update"], kind
  assert not verbs(group, "referencegrants/status")
  assert verbs("discovery.k8s.io", "endpointslices") == [
    "create", "delete", "get", "list", "update", "watch"]

def test_the_agent_may_open_the_sockets_that_announce():
  # l2.py's packet sockets need NET_RAW; without it no node can
  # announce, and every pool address is unreachable.
  ds = next(d for d in yaml.safe_load_all(MANIFEST.read_text())
            if d and d.get("kind") == "DaemonSet")
  (c,) = [c for c in ds["spec"]["template"]["spec"]["containers"]
          if c["name"] == "agent"]
  caps = c["securityContext"]["capabilities"]
  assert caps["drop"] == ["ALL"]
  assert sorted(caps["add"]) == ["DAC_OVERRIDE", "NET_ADMIN", "NET_RAW"]

def test_the_pool_crd_holds_what_the_agent_reads():
  crd = _rules("CustomResourceDefinition",
               "loadbalancerpools.f.einheit.dev")
  assert crd["spec"]["scope"] == "Cluster"
  assert lbpool.API_PATH == (
    f"/apis/{crd['spec']['group']}/{crd['spec']['versions'][0]['name']}/"
    f"{crd['spec']['names']['plural']}")
  version = crd["spec"]["versions"][0]
  assert version["subresources"] == {"status": {}}
  schema = version["schema"]["openAPIV3Schema"]["properties"]
  spec = schema["spec"]["properties"]
  # Every field of the spec is one Pool.from_api reads, and the status
  # is what pool_status writes.
  assert sorted(spec) == ["addresses", "announce", "autoAssign", "default",
                          "namespaceSelector", "serviceSelector"]
  assert sorted(spec["announce"]["properties"]) == [
    "interface", "nodeSelector", "type"]
  assert spec["announce"]["properties"]["type"]["enum"] == ["l2"]
  pool = lbpool.Pool.from_api({"metadata": {"name": "p"}, "spec": {
    "addresses": ["192.0.2.1"]}})
  assert sorted(schema["status"]["properties"]) == sorted(
    lbpool.pool_status(pool, 0))
  assert (spec["default"]["default"], spec["autoAssign"]["default"]) == (
    pool.default, pool.auto_assign)
  columns = {c["name"]: c["jsonPath"]
             for c in version["additionalPrinterColumns"]}
  assert columns["Used"] == ".status.used"
  assert columns["Free"] == ".status.free"

def test_a_services_max_under_one_is_refused():
  assert agent.main(["--node-name", "a", "--services-max", "0"]) == 2

def daemonset():
  for doc in yaml.safe_load_all(MANIFEST.read_text()):
    if doc and doc.get("kind") == "DaemonSet":
      return doc
  raise AssertionError("no DaemonSet in %s" % MANIFEST)

def test_the_agent_knows_every_key_the_manifest_hands_out():
  spec = daemonset()["spec"]["template"]["spec"]
  keys = set()
  for c in spec["initContainers"] + spec["containers"]:
    for e in c.get("env") or ():
      ref = e.get("valueFrom", {}).get("configMapKeyRef")
      if ref:
        keys.add(ref["key"])
  assert keys == set(agent.CONFIG_KEYS)

def test_the_agent_sees_the_configmap_whole():
  spec = daemonset()["spec"]["template"]["spec"]
  volumes = {v["name"]: v for v in spec["volumes"]}
  a = next(c for c in spec["containers"] if c["name"] == "agent")
  mount = next(m for m in a["volumeMounts"]
               if m["mountPath"] == agent.build_parser().parse_args(
                 []).config_dir)
  assert volumes[mount["name"]]["configMap"]["name"] == "f-cni-config"
  assert mount.get("readOnly") is True

def test_bootstrap_reads_whether_layer7_is_on():
  # reconcile.Reconciler.bootstrap keeps no bundle that holds connections
  # for f-l7 when fd.yaml has Layer 7 off: it reads fd.yaml where the
  # agent does.
  spec = daemonset()["spec"]["template"]["spec"]
  volumes = {v["name"]: v for v in spec["volumes"]}
  b = next(c for c in spec["initContainers"] if c["name"] == "bootstrap")
  assert "--bootstrap" in b["command"]
  mount = next(m for m in b["volumeMounts"]
               if m["mountPath"] == agent.build_parser().parse_args(
                 []).config_dir)
  assert volumes[mount["name"]]["configMap"]["name"] == "f-cni-config"
  assert mount.get("readOnly") is True

def test_log_level_reaches_the_agent_and_fd():
  spec = daemonset()["spec"]["template"]["spec"]
  for c in spec["containers"]:
    env = {e["name"]: e for e in c.get("env") or ()}
    ref = env["F_LOG_LEVEL"]["valueFrom"]["configMapKeyRef"]
    assert ref == {"name": "f-cni-config", "key": "log-level",
                   "optional": True}, c["name"]

def test_every_key_is_handed_out_under_its_own_name():
  spec = daemonset()["spec"]["template"]["spec"]
  for c in spec["initContainers"] + spec["containers"]:
    for e in c.get("env") or ():
      ref = e.get("valueFrom", {}).get("configMapKeyRef")
      if ref:
        assert e["name"] == configspec.env_name(ref["key"]), e

def test_the_firewall_policy_crd_holds_spec_host_network():
  # The opt-in the agent reads (firewall.compile_policy): a boolean, with
  # no default the API server would write into every policy from before
  # it (which would change their digests, and recompile every node).
  crd = _rules("CustomResourceDefinition", "firewallpolicies.f.einheit.dev")
  spec = (crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
          ["properties"]["spec"]["properties"])
  assert sorted(spec) == ["hostNetwork", "namespaceSelector", "nodeSelector",
                          "podSelector", "policy", "tables", "tests",
                          "upstreams"]
  assert spec["hostNetwork"]["type"] == "boolean"
  assert "default" not in spec["hostNetwork"]
