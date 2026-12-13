"""kind_l7.py's own parts: what it deploys, its scripts, its verdicts."""

import argparse
import pathlib
import sys

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_l7  # noqa: E402

def _args(**kw):
  base = dict(encryption="none", routing="native", image="f:x",
              compiler_image="f-compiler:x")
  base.update(kw)
  return argparse.Namespace(**base)

def _objects(text):
  return {(o["kind"], o["metadata"]["name"]): o
          for o in yaml.safe_load_all(text) if o}

def test_it_deploys_what_kubectl_f_install_l7_renders():
  objs = _objects(kind_l7.manifest(_args(encryption="wireguard")))
  spec = objs[("DaemonSet", "f")]["spec"]["template"]["spec"]
  assert [c["name"] for c in spec["containers"]] == ["fd", "agent", "l7"]
  l7 = spec["containers"][2]
  assert l7["image"] == "f:x"
  data = objs[("ConfigMap", "f-cni-config")]["data"]
  assert yaml.safe_load(data["fd.yaml"])["l7"]["enabled"] is True
  assert data["encryption"] == "wireguard"
  assert data["drop-events"] == "on" and data["flow-records"] == "on"
  assert "routing" not in data or data["routing"] == ""

def test_the_scripts_are_python():
  compile(kind_l7.SERVER, "server", "exec")
  compile(kind_l7.CLIENT, "client", "exec")

def test_the_workloads_pin_a_client_of_each_kind_to_each_node():
  items = kind_l7.workloads(["a", "b"], "f-compiler:x")["items"]
  pods = {i["metadata"]["name"]: i for i in items if i["kind"] == "Pod"}
  assert set(pods) == {"tls-0", "plain-0", "tls-1", "plain-1", "srv"}
  assert pods["tls-1"]["spec"]["nodeName"] == "b"
  assert pods["srv"]["spec"]["nodeName"] == "b"
  assert pods["tls-0"]["metadata"]["labels"] == {"role": "tls"}

def test_a_reset_must_come_within_a_second():
  results = {}
  kind_l7.judge(results, "x", [("a", ("RST", "1.2.3.4", 0.2), "RST"),
                               ("b", ("OK", "1.2.3.4", 0.1), "OK")])
  assert results["x"][0]
  kind_l7.judge(results, "y", [("a", ("RST", "1.2.3.4", 1.5), "RST")])
  assert not results["y"][0]
  kind_l7.judge(results, "z", [("a", ("TIMEOUT", "1.2.3.4", 3.0), "RST")])
  assert not results["z"][0]
