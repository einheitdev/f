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
import re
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

def published_version():
  """The release the chart's Artifact Hub metadata names: VERSION at a
  release, and between releases (X.Y.Z-dev, which is never published,
  so its images and tag do not exist) the latest one in CHANGELOG.md."""
  version = (REPO / "VERSION").read_text().strip()
  if re.fullmatch(r"\d+\.\d+\.\d+", version):
    return version
  changelog = (REPO / "CHANGELOG.md").read_text()
  return re.search(r"^## \[(\d+\.\d+\.\d+)\] - ", changelog, re.M).group(1)

def annotation(name):
  """The chart's artifacthub.io/`name` annotation, parsed."""
  return yaml.safe_load(chart_yaml()["annotations"][f"artifacthub.io/{name}"])

def test_artifacthub_images_are_the_published_release():
  # Artifact Hub scans these images for the version's security report;
  # an old tag would report on the wrong images.
  values = yaml.safe_load((CHART / "values.yaml").read_text())
  version = published_version()
  images = {i["name"]: i["image"] for i in annotation("images")}
  assert images == {
    "f": f"{values['image']['repository']}:{version}",
    "f-compiler": f"{values['compilerImage']['repository']}:{version}"}

def test_a_release_names_its_own_images_and_tag():
  # At a release the metadata names VERSION itself (published_version),
  # which is the chart's appVersion: the images the chart runs.
  version = (REPO / "VERSION").read_text().strip()
  if version.endswith("-dev"):
    pytest.skip("between releases the metadata names the last release")
  assert published_version() == chart_yaml()["appVersion"] == version

_PINNED = re.compile(r"github\.com/einheitdev/f/(?:blob|tree)/([^/\s)]+)/")

def test_github_links_are_pinned_to_the_published_tag():
  # Chart.yaml cannot template, so the tag is written out in the links
  # and in the README; a release that forgot one would link the previous
  # release's docs.
  tag = f"v{published_version()}"
  for name in ("Chart.yaml", "README.md"):
    refs = _PINNED.findall((CHART / name).read_text())
    assert refs and set(refs) == {tag}, name
  urls = [link["url"] for link in annotation("links")]
  assert any(f"/blob/{tag}/" in u for u in urls)
  readme = (CHART / "README.md").read_text()
  assert set(re.findall(r"--version (\S+)", readme)) == {
    published_version()}

def test_artifacthub_crds_are_the_chart_s():
  crds = {}
  for path in (CHART / "templates").glob("crd-*.yaml"):
    doc = yaml.safe_load(path.read_text())
    crds[doc["spec"]["names"]["kind"]] = (
      doc["metadata"]["name"], [v["name"] for v in doc["spec"]["versions"]])
  listed = {c["kind"]: (c["name"], [c["version"]])
            for c in annotation("crds")}
  assert listed == crds

def test_artifacthub_crd_examples_are_the_documented_ones():
  # The examples are the ones the docs show, which the quickstart's
  # check runs as written (tests/e2e/kind_quickstart.py).
  guide = (REPO / "docs" / "kubernetes.md").read_text()
  fqdn = next(b for b in re.findall(r"```yaml\n(.*?)```", guide, re.S)
              if "kind: FQDNPolicy" in b)
  quickstart = (REPO / "docs" / "quickstart-kind.md").read_text()
  guard = re.search(r"cat > web-guard\.yaml <<'EOF'\n(.*?)\nEOF\n",
                    quickstart, re.S).group(1)
  assert annotation("crdsExamples") == [yaml.safe_load(fqdn),
                                        yaml.safe_load(guard)]

def test_the_chart_has_a_readme():
  # Artifact Hub's package page is the chart's README.md.
  readme = (CHART / "README.md").read_text()
  assert "oci://ghcr.io/einheitdev/charts/f" in readme

def test_the_values_name_every_configmap_key_and_no_other():
  values = yaml.safe_load((CHART / "values.yaml").read_text())
  assert tuple(values["config"]) == render.CONFIG_KEYS
  assert all(v is None for v in values["config"].values())
  helpers = (CHART / "templates" / "_helpers.tpl").read_text()
  listed = helpers.split('define "f.configKeys" -}}\n')[1].split("\n")[0]
  assert tuple(listed.split()) == render.CONFIG_KEYS

@needs_helm
def test_default_values_render_the_manifest():
  # The manifest less the wireguard init container, which the chart
  # renders only with encryption (below): what `kubectl f install`
  # applies with no settings.
  _rc, out, _err = template()
  assert_same(yaml.safe_load_all(out), render.render(render.Settings()))

def _init_names(objects):
  ds = render.find(list(objects), "DaemonSet", render.DAEMONSET)
  return [c["name"] for c in ds["spec"]["template"]["spec"][
    "initContainers"]]

def test_only_the_wireguard_init_container_is_left_out_without_encryption():
  manifest = render.load()
  assert _init_names(manifest) == ["install-cni", "mount-bpffs",
                                   "wireguard", "bootstrap"]
  plain = render.render(render.Settings())
  assert _init_names(plain) == ["install-cni", "mount-bpffs", "bootstrap"]
  ds = render.find(manifest, "DaemonSet", render.DAEMONSET)
  render.without_wireguard_init(ds["spec"]["template"]["spec"], {})
  data = render.find(plain, "ConfigMap", render.CONFIGMAP)["data"]
  assert all(data.pop(k) == "" for k in render.CONFIG_KEYS)
  assert manifest == plain
  wg = render.render(render.Settings(config={"encryption": "wireguard"}))
  assert "wireguard" in _init_names(wg)

@needs_helm
def test_the_privileged_wireguard_init_runs_only_with_encryption():
  # newcomer pass 4, #14: no privileged compiler-image container on a
  # cluster that does not encrypt.
  _rc, out, _err = template()
  assert "wireguard" not in _init_names(yaml.safe_load_all(out))
  _rc, out, _err = template("--set-string", "config.encryption=wireguard")
  assert _init_names(yaml.safe_load_all(out)) == [
    "install-cni", "mount-bpffs", "wireguard", "bootstrap"]

def test_render_adds_nothing_to_the_manifest_but_the_empty_keys():
  manifest = render.load()
  ds = render.find(manifest, "DaemonSet", render.DAEMONSET)
  render.without_wireguard_init(ds["spec"]["template"]["spec"], {})
  plain = by_identity(manifest)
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
  l7 = platforms.plan("kind", kind, image="f:dev")
  l7.settings.l7 = True
  out.append(("kind-l7", l7))
  l7w = platforms.plan("kind", kind, image="f:dev")
  l7w.settings.l7 = True
  l7w.settings.l7_workers = 4
  out.append(("kind-l7-workers", l7w))
  l7b = platforms.plan("kind", kind, image="f:dev")
  l7b.settings.l7 = True
  l7b.settings.l7_max_table_entries = 200000
  out.append(("kind-l7-max-table-entries", l7b))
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
  # values.schema.json refuses it before the templates would.
  assert rc != 0 and "'/config'" in err and "'rotes'" in err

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
    "firewallpolicies.f.einheit.dev", "fqdnpolicies.f.einheit.dev",
    "loadbalancerpools.f.einheit.dev"]
  for o in crds:
    assert o["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"

def _daemonset(out):
  return by_identity(yaml.safe_load_all(out))[("DaemonSet", "kube-system",
                                              render.DAEMONSET)]

def _container(pod_spec, name):
  return next(c for c in pod_spec["initContainers"] + pod_spec["containers"]
              if c["name"] == name)

@needs_helm
def test_the_platform_teams_values():
  # newcomer pass 4, #12: what a platform team sets on any DaemonSet.
  _rc, out, _err = template(
    "--set", "imagePullSecrets[0].name=reg",
    "--set", "podAnnotations.team=net",
    "--set", "podLabels.cost-centre=k8s",
    "--set", "updateStrategy.rollingUpdate.maxUnavailable=10%",
    "--set", "affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuring"
    "Execution.nodeSelectorTerms[0].matchExpressions[0].key=pool",
    "--set", "affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuring"
    "Execution.nodeSelectorTerms[0].matchExpressions[0].operator=Exists",
    "--set", "serviceAccount.annotations.owner=platform",
    "--set", "extraEnv.agent[0].name=HTTPS_PROXY",
    "--set", "extraEnv.agent[0].value=http://proxy:3128",
    "--set", "extraEnv.fd[0].name=TZ",
    "--set", "extraEnv.fd[0].value=UTC",
    "--set", "extraArgs.agent[0]=--verify-incremental=10",
    "--set", "extraVolumes[0].name=ca",
    "--set", "extraVolumes[0].configMap.name=ca-bundle",
    "--set", "extraVolumeMounts.agent[0].name=ca",
    "--set", "extraVolumeMounts.agent[0].mountPath=/etc/ssl/extra",
    "--set", "extraVolumeMounts.fd[0].name=ca",
    "--set", "extraVolumeMounts.fd[0].mountPath=/etc/ssl/extra",
    "--set", "resources.agent.limits.memory=1Gi",
    "--set", "resources.init.requests.cpu=10m")
  objects = by_identity(yaml.safe_load_all(out))
  ds = objects[("DaemonSet", "kube-system", "f")]
  pod = ds["spec"]["template"]
  spec = pod["spec"]
  assert spec["imagePullSecrets"] == [{"name": "reg"}]
  assert pod["metadata"]["annotations"]["team"] == "net"
  assert "f.einheit.dev/config-hash" in pod["metadata"]["annotations"]
  assert pod["metadata"]["labels"] == {"app.kubernetes.io/name": "f",
                                       "cost-centre": "k8s"}
  assert ds["spec"]["updateStrategy"] == {
    "type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": "10%"}}
  terms = spec["affinity"]["nodeAffinity"][
    "requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
  assert terms == [{"matchExpressions": [{"key": "pool",
                                          "operator": "Exists"}]}]
  sa = objects[("ServiceAccount", "kube-system", "f-agent")]
  assert sa["metadata"]["annotations"] == {"owner": "platform"}
  agent, fd = _container(spec, "agent"), _container(spec, "fd")
  assert agent["env"][-1] == {"name": "HTTPS_PROXY",
                              "value": "http://proxy:3128"}
  assert agent["args"] == ["--verify-incremental=10"]
  assert fd["env"][-1] == {"name": "TZ", "value": "UTC"}
  assert spec["volumes"][-1] == {"name": "ca",
                                 "configMap": {"name": "ca-bundle"}}
  for c in (agent, fd):
    assert c["volumeMounts"][-1] == {"name": "ca",
                                     "mountPath": "/etc/ssl/extra"}
  assert agent["resources"]["limits"] == {"memory": "1Gi"}
  for c in spec["initContainers"]:
    assert c["resources"] == {"requests": {"cpu": "10m"}}, c["name"]

@needs_helm
def test_images_by_digest():
  _rc, out, _err = template("--set", "image.digest=sha256:aaa",
                            "--set", "compilerImage.digest=sha256:bbb")
  spec = _daemonset(out)["spec"]["template"]["spec"]
  assert _container(spec, "fd")["image"] == "ghcr.io/einheitdev/f@sha256:aaa"
  assert _container(spec, "agent")["image"] == (
    "ghcr.io/einheitdev/f-compiler@sha256:bbb")
  _rc, out, _err = template("--set", "image.tag=1.2.3")
  spec = _daemonset(out)["spec"]["template"]["spec"]
  assert _container(spec, "fd")["image"] == "ghcr.io/einheitdev/f:1.2.3"

MONITORING = REPO / "deploy" / "monitoring"
OPERATOR = ("--api-versions", "monitoring.coreos.com/v1")

def test_the_chart_ships_deploy_monitorings_files():
  # One copy: the chart's files/monitoring is deploy/monitoring.
  linked = CHART / "files" / "monitoring"
  assert linked.is_symlink()
  assert linked.resolve() == MONITORING.resolve()

@needs_helm
def test_monitoring_is_off_by_default():
  _rc, out, _err = template(*OPERATOR)
  kinds = {o["kind"] for o in yaml.safe_load_all(out) if o}
  assert not kinds & {"PodMonitor", "ServiceMonitor", "PrometheusRule"}
  assert ("ConfigMap", "kube-system", "f-dashboard") not in by_identity(
    yaml.safe_load_all(out))

@needs_helm
def test_monitoring_objects_as_values():
  _rc, out, _err = template(
    *OPERATOR, "--set", "monitoring.serviceMonitor.enabled=true",
    "--set", "monitoring.podMonitor.enabled=true",
    "--set", "monitoring.prometheusRule.enabled=true",
    "--set", "monitoring.dashboards.enabled=true",
    "--set", "monitoring.dashboards.namespace=grafana",
    "--set", "monitoring.labels.release=kps",
    "--set-string", "config.metrics-port=9999")
  objs = by_identity(yaml.safe_load_all(out))
  rule = objs[("PrometheusRule", "kube-system", "f")]
  shipped = yaml.safe_load((MONITORING / "f-rules.yaml").read_text())
  assert rule["spec"] == shipped["spec"]
  assert rule["metadata"]["labels"] == {"app.kubernetes.io/name": "f",
                                        "release": "kps"}
  sm = objs[("ServiceMonitor", "kube-system", "f")]
  assert sm["metadata"]["labels"]["release"] == "kps"
  (ep,) = sm["spec"]["endpoints"]
  assert ep["port"] == "metrics" and ep["interval"] == "30s"
  assert ep["relabelings"] == [{
    "sourceLabels": ["__meta_kubernetes_pod_node_name"],
    "targetLabel": "instance"}]
  svc = objs[("Service", "kube-system", "f-metrics")]
  assert svc["spec"]["clusterIP"] == "None"
  assert svc["spec"]["ports"][0]["port"] == 9999
  pm = objs[("PodMonitor", "kube-system", "f")]
  assert pm["spec"]["podMetricsEndpoints"][0]["port"] == "metrics"
  cm = objs[("ConfigMap", "grafana", "f-dashboard")]
  assert cm["metadata"]["labels"]["grafana_dashboard"] == "1"
  assert json.loads(cm["data"]["f-dashboard.json"]) == json.loads(
    (MONITORING / "f-dashboard.json").read_text())

@needs_helm
def test_monitoring_without_the_operator_says_so():
  for value in ("serviceMonitor", "podMonitor", "prometheusRule"):
    rc, _out, err = template("--set", f"monitoring.{value}.enabled=true",
                             check=False)
    assert rc != 0 and "monitoring.coreos.com/v1" in err, value
  # The dashboard needs no Operator.
  template("--set", "monitoring.dashboards.enabled=true")

@needs_helm
def test_a_monitor_of_metrics_that_are_off_is_refused():
  rc, _out, err = template(*OPERATOR,
                           "--set", "monitoring.podMonitor.enabled=true",
                           "--set-string", "config.metrics-port=0",
                           check=False)
  assert rc != 0 and "metrics-port" in err

def schema():
  return json.loads((CHART / "values.schema.json").read_text())

def test_the_schema_names_every_value_and_configmap_key():
  values = yaml.safe_load((CHART / "values.yaml").read_text())
  props = schema()["properties"]
  assert set(values) <= set(props)
  assert tuple(props["config"]["properties"]) == render.CONFIG_KEYS
  for key in ("image", "compilerImage", "updateStrategy", "resources",
              "extraEnv", "extraArgs", "extraVolumeMounts", "monitoring",
              "serviceAccount", "flowRecords", "config", "l7"):
    assert props[key]["additionalProperties"] is False, key
    assert set(values[key]) <= set(props[key]["properties"]), key

@needs_helm
@pytest.mark.parametrize("args, where", [
  (("--set", "imagePullSecret[0].name=reg"), "'imagePullSecret'"),
  (("--set", "image.tg=x"), "'/image'"),
  (("--set", "compilerImage.pullPolicy=Sometimes"), "/compilerImage"),
  (("--set", "updateStrategy.type=Recreate"), "/updateStrategy"),
  (("--set", "resources.agnet.requests.cpu=1"), "'/resources'"),
  (("--set", "extraArgs.agent[0]=1"), "/extraArgs"),
  (("--set", "monitoring.serviceMonitor.enable=true"), "serviceMonitor"),
  (("--set", "monitoring.dashboards.enabled=yes"), "dashboards"),
  (("--set", "podLabels.a=1"), "/podLabels"),
  (("--set", "imagePullSecrets[0].nam=reg"), "imagePullSecrets")])
def test_the_schema_refuses_a_typo(args, where):
  rc, _out, err = template(*args, check=False)
  assert rc != 0 and "schema" in err and where in err, err

@needs_helm
def test_the_schema_takes_the_documented_values():
  rc, _out, err = template(
    "--set", "imagePullSecrets[0].name=reg",
    "--set-string", "image.digest=sha256:" + "a" * 64,
    "--set", "updateStrategy.rollingUpdate.maxUnavailable=10%",
    "--set", "updateStrategy.rollingUpdate.maxSurge=0",
    "--set", "extraArgs.agent[0]=--verify-incremental=10",
    "--set", "monitoring.dashboards.enabled=true",
    "--set-string", "monitoring.labels.release=prom",
    "--set", "config.mtu=1450", check=False)
  assert rc == 0, err

@needs_helm
def test_l7_is_off_by_default_and_on_is_one_value():
  _rc, out, _err = template()
  objs = by_identity(yaml.safe_load_all(out))
  ds = objs[("DaemonSet", "kube-system", "f")]["spec"]["template"]["spec"]
  cm = objs[("ConfigMap", "kube-system", "f-cni-config")]["data"]
  assert [c["name"] for c in ds["containers"]] == ["fd", "agent"]
  assert "l7:" not in cm["fd.yaml"]
  _rc, out, _err = template("--set", "l7.enabled=true")
  objs = by_identity(yaml.safe_load_all(out))
  ds = objs[("DaemonSet", "kube-system", "f")]["spec"]["template"]["spec"]
  cm = objs[("ConfigMap", "kube-system", "f-cni-config")]["data"]
  assert [c["name"] for c in ds["containers"]] == ["fd", "agent", "l7"]
  fd_yaml = yaml.safe_load(cm["fd.yaml"])
  assert fd_yaml["l7"] == {"enabled": True, "mark": 0x1000,
                           "terminate_mark": 0x2000,
                           "socket": "/run/f/l7.sock", "group": "f-l7"}

@needs_helm
def test_f_l7s_workers_are_its_own_default_or_the_value():
  def l7_args(*argv):
    _rc, out, _err = template("--set", "l7.enabled=true", *argv)
    objs = by_identity(yaml.safe_load_all(out))
    ds = objs[("DaemonSet", "kube-system", "f")]["spec"]["template"]
    return next(c for c in ds["spec"]["containers"]
                if c["name"] == "l7")["args"]
  assert "--workers" not in l7_args()
  assert l7_args("--set", "l7.workers=3")[-2:] == ["--workers", "3"]
  assert l7_args("--set-string", "l7.workers=2")[-2:] == ["--workers", "2"]
  rc, _out, err = template("--set", "l7.enabled=true", "--set",
                           "l7.workers=5", check=False)
  assert rc != 0 and "workers" in err

@needs_helm
def test_f_l7s_bound_on_table_entries_is_none_or_the_value():
  def l7_args(*argv):
    _rc, out, _err = template("--set", "l7.enabled=true", *argv)
    objs = by_identity(yaml.safe_load_all(out))
    ds = objs[("DaemonSet", "kube-system", "f")]["spec"]["template"]
    return next(c for c in ds["spec"]["containers"]
                if c["name"] == "l7")["args"]
  assert "--max-table-entries" not in l7_args()
  assert l7_args("--set", "l7.maxTableEntries=5000")[-2:] == [
    "--max-table-entries", "5000"]
  assert l7_args("--set-string", "l7.maxTableEntries=70")[-2:] == [
    "--max-table-entries", "70"]
  rc, _out, err = template("--set", "l7.enabled=true", "--set",
                           "l7.maxTableEntries=0", check=False)
  assert rc != 0 and "maxTableEntries" in err

def test_f_l7_runs_with_nothing():
  """The l7 container: no root, no capability, no way to gain one, a
  read-only root and the handoff socket's directory read-only; the
  runtime's seccomp profile left to f-l7's own filter (values.yaml)."""
  c = render.l7_container("f:dev", "IfNotPresent")
  sc = c["securityContext"]
  assert sc["runAsUser"] == 65532 and sc["runAsGroup"] == 65532
  assert sc["runAsNonRoot"] and not sc["allowPrivilegeEscalation"]
  assert sc["readOnlyRootFilesystem"]
  assert sc["capabilities"] == {"drop": ["ALL"]}
  assert "privileged" not in sc
  run = next(m for m in c["volumeMounts"] if m["name"] == "run")
  assert run["mountPath"] == "/run/f" and run["readOnly"]

def test_the_tunnel_stamp_and_kube_proxy_leave_the_l7_mark_alone():
  """fwd's f-l7 mark must be a bit no other writer of skb->mark sets:
  every @tc_egress skips its policy for a packet carrying it. The
  tunnel's stamp (fwl emitter.tunnel_mark) writes bits 0-11 and 16-31,
  kube-proxy 0x4000 and 0x8000."""
  mark = yaml.safe_load(render.L7_FD_YAML)["l7"]["mark"]
  assert mark and mark & (mark - 1) == 0
  assert mark & 0xFFFF0FFF == 0
  assert mark & 0xC000 == 0

def test_f_l7_is_ready_only_while_it_can_work():
  """The l7 container's probes judge f-l7's own state file (f-l7
  --probe, f/l7/health.h): ready while it is connected to fd and has
  read what fd handed over, alive while it writes the file. Both read
  the file f-l7 is told to write (--health)."""
  c = render.l7_container("f:dev", "IfNotPresent")
  stats = c["args"][c["args"].index("--health") + 1]
  ready = c["readinessProbe"]["exec"]["command"]
  alive = c["livenessProbe"]["exec"]["command"]
  assert ready == ["/usr/bin/f-l7", "--probe", "ready", "--health", stats]
  assert alive == ["/usr/bin/f-l7", "--probe", "alive", "--health", stats]
  # A hung f-l7 is restarted; one that cannot read its maps is not
  # restarted into the same failure (it stays alive and not ready).
  assert c["livenessProbe"]["failureThreshold"] * c["livenessProbe"][
    "periodSeconds"] >= 30
  mount = next(m for m in c["volumeMounts"] if m["name"] == "l7-run")
  assert stats.startswith(mount["mountPath"] + "/")
