"""deploy/helm/f renders deploy/k8s/f-cni.yaml, and kubectl f's installs.

With the default values `helm template` must give the manifest's
objects, object for object; and for each platform's settings
(kubectl-f's platforms.plan), `helm template` with the values kubectl f
prints must give the objects kubectl f applies. So the chart, the
manifest and the CLI cannot drift apart.

Needs a `helm` binary: $HELM, or `helm` on PATH. `ci/build.py chart`
fetches a pinned one and sets F_REQUIRE_HELM=1, under which a missing
helm fails rather than skips -- CI must never pass this file by not
running it.
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
CHART = REPO / "deploy" / "helm" / "f"
sys.path.insert(0, str(REPO / "kubectl-f"))
from kubectl_f import configspec  # noqa: E402
from kubectl_f import install  # noqa: E402
from kubectl_f import platforms  # noqa: E402
from kubectl_f import render  # noqa: E402

def helm_binary():
  """The helm to run, or None."""
  found = os.environ.get("HELM") or shutil.which("helm")
  if found:
    return found
  if os.environ.get("F_REQUIRE_HELM") == "1":
    pytest.fail("F_REQUIRE_HELM=1 and no helm ($HELM, PATH)")
  return None

HELM = helm_binary()
needs_helm = pytest.mark.skipif(HELM is None, reason="no helm binary")

def template(*args, namespace="kube-system", check=True):
  """`helm template f deploy/helm/f` with `args`; (exit, stdout, stderr)."""
  p = subprocess.run([HELM, "template", "f", str(CHART), "--namespace",
                      namespace, *args], capture_output=True, text=True,
                     check=False)
  if check and p.returncode:
    raise AssertionError(p.stderr)
  return p.returncode, p.stdout, p.stderr

def by_identity(objects):
  """{(kind, namespace, name): object}, every None document dropped."""
  out = {}
  for o in objects:
    if not o:
      continue
    key = (o["kind"], o["metadata"].get("namespace"), o["metadata"]["name"])
    assert key not in out, f"{key} twice"
    out[key] = o
  return out

def assert_same(rendered, expected):
  """`rendered` holds `expected`'s objects, `expected` stamped with its
  config hash as `kubectl f install` applies it."""
  expected = install.stamp_config(list(expected))
  got, want = by_identity(rendered), by_identity(expected)
  assert sorted(got) == sorted(want)
  for key in want:
    assert got[key] == want[key], key

def chart_yaml():
  return yaml.safe_load((CHART / "Chart.yaml").read_text())

def test_the_chart_is_this_release():
  version = (REPO / "VERSION").read_text().strip()
  doc = chart_yaml()
  assert doc["version"] == version and doc["appVersion"] == version

def test_the_values_name_every_configmap_key_and_no_other():
  values = yaml.safe_load((CHART / "values.yaml").read_text())
  assert tuple(values["config"]) == render.CONFIG_KEYS
  assert all(v is None for v in values["config"].values())
  helpers = (CHART / "templates" / "_helpers.tpl").read_text()
  listed = helpers.split('define "f.configKeys" -}}\n')[1].split("\n")[0]
  assert tuple(listed.split()) == render.CONFIG_KEYS

@needs_helm
def test_default_values_render_the_manifest():
  # The manifest's objects as kubectl f applies them: every f-cni-config
  # key in the data, "" for the default (render.render).
  _rc, out, _err = template()
  assert_same(yaml.safe_load_all(out), render.render(render.Settings()))

def test_render_adds_nothing_to_the_manifest_but_the_empty_keys():
  plain = by_identity(render.load())
  rendered = by_identity(render.render(render.Settings()))
  key = ("ConfigMap", "kube-system", "f-cni-config")
  data = rendered[key]["data"]
  assert {k: data[k] for k in render.CONFIG_KEYS} == dict.fromkeys(
    render.CONFIG_KEYS, "")
  rendered[key]["data"] = {k: v for k, v in data.items()
                           if k not in render.CONFIG_KEYS}
  assert rendered == plain

@needs_helm
def test_every_key_is_rendered_so_a_removed_one_is_overwritten():
  # Helm's three-way merge leaves a live key alone that neither the last
  # deployed release nor this one names: `mtu: 1500b` from a failed
  # upgrade survived the fixed upgrade and a rollback (newcomer pass 4,
  # #8). Named with "", it is overwritten.
  data = _configmap(template()[1])
  assert data["mtu"] == "" and data["routing"] == ""
  data = _configmap(template("--set-string", "config.mtu=1400")[1])
  assert data["mtu"] == "1400"

def helpers_spec():
  """The chart's f.configSpec, parsed."""
  helpers = (CHART / "templates" / "_helpers.tpl").read_text()
  block = helpers.split('define "f.configSpec" -}}\n')[1].split(
    "\n{{- end }}")[0]
  return json.loads(block)

def test_the_chart_checks_what_the_agent_checks():
  assert helpers_spec() == configspec.chart_spec()
  assert tuple(helpers_spec()) == render.CONFIG_KEYS

@needs_helm
@pytest.mark.parametrize("key, value", [
  ("routing", "tunel"), ("encryption", "wireguad"), ("mtu", "1500b"),
  ("mtu", "100"), ("nodeports", "true"), ("api-port", "70000"),
  ("drop-events", "sometimes"), ("log-level", "verbose"),
  ("metrics-address", "everywhere"), ("flow-otlp-endpoint", "c:4318")])
def test_a_bad_value_is_refused_with_its_key(key, value):
  rc, _out, err = template("--set-string", f"config.{key}={value}",
                           check=False)
  assert rc != 0
  assert f'config.{key}: "{value}" is not ' in err
  assert configspec.problem(key, value) is not None

@needs_helm
@pytest.mark.parametrize("key, value", [
  ("routing", "tunnel"), ("mtu", "1450"), ("nodeports", "1"),
  ("drop-events", "on"), ("drop-events", "500"), ("log-level", "debug"),
  ("metrics-address", "node"), ("metrics-port", "0"),
  ("cluster-cidrs", "10.96.0.0/12\\,fd00:10:96::/112")])
def test_a_good_value_is_taken(key, value):
  rc, _out, err = template("--set-string", f"config.{key}={value}",
                           check=False)
  assert rc == 0, err
  assert configspec.problem(key, value.replace("\\,", ",")) is None

@needs_helm
def test_a_number_given_as_one_is_checked_too():
  rc, _out, err = template("--set", "config.mtu=100", check=False)
  assert rc != 0 and 'config.mtu: "100"' in err
  assert template("--set", "config.mtu=1450", check=False)[0] == 0

@needs_helm
def test_flow_record_values_are_checked():
  rc, _out, err = template("--set", "flowRecords.enabled=true",
                           "--set-string", "flowRecords.rate=lots",
                           check=False)
  assert rc != 0 and "config.flow-records" in err

def plans():
  """Every platform's settings as kubectl f decides them, for a cluster
  of that platform."""
  out = []
  kind = platforms.Facts(nodes=[platforms.Node("k", pod_cidrs=(
    "10.244.0.0/24",))], api_endpoints=(("172.18.0.3", 6443),))
  out.append(("kind", platforms.plan("kind", kind)))
  out.append(("kind-wireguard", platforms.plan(
    "kind", kind, encryption="wireguard", image="f:dev",
    compiler_image="localhost:5000/f-compiler:dev")))
  gke = platforms.Facts(nodes=[platforms.Node(
    "g", pod_cidrs=("10.8.0.0/24",), taints=(platforms.TAINT,))])
  out.append(("gke", platforms.plan("gke", gke,
                                    config={"drop-events": "on"})))
  eks = platforms.Facts(
    nodes=[platforms.Node("e", internal_ips=("192.168.1.5",))],
    server="https://ABC.gr7.eu-central-1.eks.amazonaws.com")
  out.append(("eks", platforms.plan("eks", eks, config={
    "metrics-port": "9999", "metrics-address": "node"})))
  out.append(("metrics-off", platforms.plan("kind", kind, config={
    "metrics-port": "0"})))
  return out

@needs_helm
@pytest.mark.parametrize("name, plan", plans(), ids=[n for n, _ in plans()])
def test_kubectl_f_and_helm_install_the_same(name, plan):
  assert not plan.errors, plan.errors
  if name == "kind-wireguard":
    plan.settings.ready_taint = ""
  args = render.helm_set_args(plan.settings)
  _rc, out, _err = template(*args)
  assert_same(yaml.safe_load_all(out), render.render(plan.settings))

@needs_helm
def test_another_namespace_is_refused():
  rc, _out, err = template(namespace="default", check=False)
  assert rc != 0 and "kube-system" in err

@needs_helm
def test_an_unknown_setting_is_refused():
  rc, _out, err = template("--set-string", "config.rotes=0", check=False)
  assert rc != 0 and "config.rotes" in err

@needs_helm
def test_tolerations_and_resources_are_values():
  _rc, out, _err = template("--set", "tolerations=null",
                            "--set", "resources.fd=null",
                            "--set", "nodeSelector.pool=f")
  ds = by_identity(yaml.safe_load_all(out))[("DaemonSet", "kube-system",
                                            "f")]
  spec = ds["spec"]["template"]["spec"]
  assert "tolerations" not in spec
  assert spec["nodeSelector"] == {"pool": "f"}
  fd = next(c for c in spec["containers"] if c["name"] == "fd")
  assert "resources" not in fd

@needs_helm
def test_the_chart_lints():
  p = subprocess.run([HELM, "lint", str(CHART), "--namespace",
                      "kube-system", "--strict"], capture_output=True,
                     text=True, check=False)
  assert p.returncode == 0, p.stdout + p.stderr

def _configmap(out):
  return by_identity(yaml.safe_load_all(out))[("ConfigMap", "kube-system",
                                              "f-cni-config")]["data"]

@needs_helm
def test_flow_records_as_values():
  _rc, out, _err = template("--set", "flowRecords.enabled=true",
                            "--set", "flowRecords.sample=8",
                            "--set-string",
                            "flowRecords.otlpEndpoint=http://c:4318")
  data = _configmap(out)
  assert data["flow-records"] == "on"
  assert data["flow-sample"] == "8"
  assert data["flow-otlp-endpoint"] == "http://c:4318"
  _rc, out, _err = template("--set", "flowRecords.enabled=true",
                            "--set", "flowRecords.rate=500")
  assert _configmap(out)["flow-records"] == "500"
  # A config key set directly wins; and nothing without `enabled`.
  _rc, out, _err = template("--set", "flowRecords.enabled=true",
                            "--set-string", "config.flow-records=20")
  assert _configmap(out)["flow-records"] == "20"
  _rc, out, _err = template("--set", "flowRecords.sample=8")
  assert _configmap(out)["flow-sample"] == ""

@needs_helm
def test_the_agent_reads_the_flow_settings():
  _rc, out, _err = template()
  ds = by_identity(yaml.safe_load_all(out))[("DaemonSet", "kube-system",
                                            "f")]
  agent = next(c for c in ds["spec"]["template"]["spec"]["containers"]
               if c["name"] == "agent")
  keys = {e["name"]: e["valueFrom"]["configMapKeyRef"]["key"]
          for e in agent["env"]
          if "configMapKeyRef" in e.get("valueFrom", {})}
  assert keys["F_FLOW_RECORDS"] == "flow-records"
  assert keys["F_FLOW_SAMPLE"] == "flow-sample"
  assert keys["F_FLOW_OTLP_ENDPOINT"] == "flow-otlp-endpoint"

@needs_helm
def test_a_changed_setting_changes_the_pods_config_hash():
  def stamp(*args):
    _rc, out, _err = template(*args)
    ds = by_identity(yaml.safe_load_all(out))[
      ("DaemonSet", "kube-system", render.DAEMONSET)]
    return ds["spec"]["template"]["metadata"]["annotations"][
      install.CONFIG_HASH]
  base = stamp()
  assert stamp() == base
  assert stamp("--set", "config.encryption=wireguard") != base
  assert stamp("--set", "config.metrics-port=0") != base

def test_the_notes_point_at_pipx_and_say_when_api_host_is_needed():
  notes = (CHART / "templates" / "NOTES.txt").read_text()
  # pip install fails on distributions that mark their Python as
  # externally managed: the notes must not send a reader there.
  assert "pipx install" in notes and "pip-installable" not in notes
  assert 'lookup "apps/v1" "DaemonSet" "kube-system" "kube-proxy"' in notes
  assert "config.api-host" in notes and "config.api-port" in notes

def test_the_agent_is_ready_only_after_its_first_pass():
  # The file f-agent writes after its first pass (agent.READY_FILE); the
  # chart renders the same objects as the manifest (above).
  docs = render.load((REPO / "deploy" / "k8s" / "f-cni.yaml").read_text())
  ds = render.find(docs, "DaemonSet", "f")
  agent = next(c for c in ds["spec"]["template"]["spec"]["containers"]
               if c["name"] == "agent")
  assert agent["readinessProbe"]["exec"]["command"] == [
    "/usr/bin/test", "-e", "/tmp/f-agent-ready"]

@needs_helm
def test_the_crds_are_kept_by_helm_and_upgraded_with_the_chart():
  # In templates/ so `helm upgrade` changes them and an upgrade from a
  # chart that had them there never deletes them; `keep` so `helm
  # uninstall` leaves them and every policy (docs/kubernetes.md,
  # "Switching CNIs"). A crds/ directory would undo the first.
  assert not (CHART / "crds").exists()
  _rc, out, _err = template()
  crds = [o for o in yaml.safe_load_all(out)
          if o and o["kind"] == "CustomResourceDefinition"]
  assert sorted(o["metadata"]["name"] for o in crds) == [
    "firewallpolicies.f.einheit.dev", "fqdnpolicies.f.einheit.dev"]
  for o in crds:
    assert o["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
