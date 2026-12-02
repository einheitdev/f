"""deploy/k8s/f-cni.yaml hands the agent the settings it reads."""

import pathlib

import pytest

from f_agent import agent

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
