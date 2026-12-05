"""deploy/k8s/f-cni.yaml hands the agent the settings it reads."""

import pathlib

import pytest

from f_agent import agent
from f_agent import configspec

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
