"""render: the manifest with a cluster's settings, and the same as Helm
values. deploy/tests/test_helm_chart.py holds the two to each other
through the real chart."""

import pathlib

import pytest

from kubectl_f import __version__
from kubectl_f import manifest_text
from kubectl_f import render

REPO = pathlib.Path(__file__).resolve().parents[2]

def ds(objects):
  return render.find(objects, "DaemonSet", "f")

def images(objects):
  spec = ds(objects)["spec"]["template"]["spec"]
  return {c["name"]: c["image"]
          for c in spec["initContainers"] + spec["containers"]}

def test_the_package_carries_this_releases_manifest():
  assert manifest_text() == (REPO / "deploy" / "k8s" / "f-cni.yaml"
                             ).read_text()
  assert __version__ == (REPO / "VERSION").read_text().strip()

def test_nothing_set_is_the_manifest_without_the_wireguard_init():
  # And with every f-cni-config key, "" for the default.
  want = render.load()
  spec = ds(want)["spec"]["template"]["spec"]
  spec["initContainers"] = [c for c in spec["initContainers"]
                            if c["name"] != "wireguard"]
  got = render.render(render.Settings())
  data = render.find(got, "ConfigMap", "f-cni-config")["data"]
  assert all(data.pop(k) == "" for k in render.CONFIG_KEYS)
  assert got == want
def test_a_bad_value_is_refused_with_its_key():
  with pytest.raises(ValueError, match='routing: "tunel" is not native '
                     'or tunnel'):
    render.render(render.Settings(config={"routing": "tunel"}))
  with pytest.raises(ValueError, match='mtu: "1500b" is not a number'):
    render.helm_values(render.Settings(config={"mtu": "1500b"}))

def test_the_keys_are_the_agents():
  # kubectl_f/configspec.py is the agent's file, through a link.
  link = REPO / "kubectl-f" / "kubectl_f" / "configspec.py"
  assert link.is_symlink() and link.resolve() == (
    REPO / "agent" / "f_agent" / "configspec.py")
  assert render.CONFIG_KEYS[-1] == "log-level"

def test_every_image_is_this_release():
  for name, image in images(render.load()).items():
    assert image.endswith(f":{__version__}"), (name, image)

def test_images_go_to_their_containers():
  got = images(render.render(render.Settings(
    image="f:dev", compiler_image="f-compiler:dev",
    config={"encryption": "wireguard"})))
  assert got == {"install-cni": "f:dev", "mount-bpffs": "f:dev",
                 "wireguard": "f-compiler:dev", "bootstrap": "f-compiler:dev",
                 "fd": "f:dev", "agent": "f-compiler:dev"}

def test_settings_reach_the_configmap_and_the_volumes():
  objs = render.render(render.Settings(
    config={"routes": "0", "nodeports": 1}, cni_bin_dir="/home/k/bin"))
  data = render.find(objs, "ConfigMap", "f-cni-config")["data"]
  assert data["routes"] == "0" and data["nodeports"] == "1"
  assert "fd.yaml" in data
  vols = {v["name"]: v for v in ds(objs)["spec"]["template"]["spec"][
    "volumes"]}
  assert vols["cni-bin"]["hostPath"]["path"] == "/home/k/bin"

def test_the_metrics_port_moves_the_annotation_and_the_port():
  objs = render.render(render.Settings(config={"metrics-port": "9999"}))
  tpl = ds(objs)["spec"]["template"]
  assert tpl["metadata"]["annotations"]["prometheus.io/port"] == "9999"
  agent = tpl["spec"]["containers"][1]
  assert agent["ports"][0]["containerPort"] == 9999
  objs = render.render(render.Settings(config={"metrics-port": "0"}))
  tpl = ds(objs)["spec"]["template"]
  assert "annotations" not in tpl["metadata"]
  assert "ports" not in tpl["spec"]["containers"][1]

def test_the_ready_taint_is_an_env_after_the_daemonset():
  objs = render.render(render.Settings(ready_taint=""))
  env = ds(objs)["spec"]["template"]["spec"]["containers"][1]["env"]
  names = [e["name"] for e in env]
  at = names.index("F_DAEMONSET")
  assert env[at + 1] == {"name": "F_READY_TAINT", "value": ""}

def test_an_unknown_key_is_refused():
  with pytest.raises(ValueError, match="rotes"):
    render.render(render.Settings(config={"rotes": "0"}))

def test_the_configmap_documents_every_key():
  text = manifest_text()
  for key in render.CONFIG_KEYS:
    assert f"#   {key}: " in text, key

def test_helm_values_are_only_what_differs():
  assert render.helm_values(render.Settings()) == {}
  v = render.helm_values(render.Settings(
    config={"routes": "0"}, image="ghcr.io/x/f:dev",
    compiler_image="registry:5000/f-compiler", cni_bin_dir="/h",
    ready_taint=""))
  assert v == {"config": {"routes": "0"},
               "image": {"repository": "ghcr.io/x/f", "tag": "dev"},
               "compilerImage": {"repository": "registry:5000/f-compiler"},
               "cniBinDir": "/h", "readyTaint": ""}

def test_helm_arguments_escape_commas():
  args = render.helm_set_args(render.Settings(
    config={"cluster-cidrs": "10.0.0.0/8,172.16.0.0/12"}))
  assert args == ["--set-string",
                  "config.cluster-cidrs=10.0.0.0/8\\,172.16.0.0/12"]
  cmd = render.helm_command(render.Settings(), version="0.8.2")
  assert cmd[:4] == ["helm", "upgrade", "--install", "f"]
  assert "--version" in cmd and "kube-system" in cmd

def test_split_image():
  assert render.split_image("f:dev") == ("f", "dev")
  assert render.split_image("host:5000/f") == ("host:5000/f", "")
  assert render.split_image("host:5000/f:1") == ("host:5000/f", "1")

def test_an_image_by_digest_is_the_charts_digest_value():
  ref = "registry:5000/f@sha256:abc"
  assert render.split_image(ref) == ("registry:5000/f", "")
  assert render.split_image("r/f:1.0@sha256:abc") == ("r/f", "1.0")
  assert render.split_digest(ref) == ("registry:5000/f", "sha256:abc")
  v = render.helm_values(render.Settings(image=ref))
  assert v == {"image": {"repository": "registry:5000/f",
                         "digest": "sha256:abc"}}

def test_the_wireguard_init_container_comes_with_encryption_only():
  def inits(settings):
    ds = render.find(render.render(settings), "DaemonSet", "f")
    return [c["name"] for c in ds["spec"]["template"]["spec"][
      "initContainers"]]
  assert "wireguard" not in inits(render.Settings())
  assert "wireguard" in inits(render.Settings(
    config={"encryption": "wireguard"}))
