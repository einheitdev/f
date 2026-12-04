"""kind_ops.py's helm install: the values it sets beyond the defaults."""

import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_ops  # noqa: E402

SLICES = [{"ports": [{"name": "https", "port": 6443}],
           "endpoints": [{"addresses": ["172.18.0.3"]}]}]

class FakeRun:
  """Records commands; answers the EndpointSlice list."""

  kubeconfig = pathlib.Path("/w/kubeconfig")

  def __init__(self, slices=None):
    self.slices = SLICES if slices is None else slices
    self.argv = None
    self.asked = []

  def kj(self, *argv):
    self.asked.append(argv)
    return {"items": self.slices}

  def sh(self, *argv):
    self.argv = [str(a) for a in argv]

def _args(kube_proxy):
  return argparse.Namespace(
    helm="/h/helm", image="docker.io/library/f:rc",
    compiler_image="docker.io/library/f-compiler:rc", kube_proxy=kube_proxy)

def test_without_kube_proxy_the_documented_line():
  run = FakeRun()
  kind_ops.helm_install(run, _args(kube_proxy=False))
  assert run.argv[-6:] == ["--set-string", "config.api-host=172.18.0.3",
                           "--set-string", "config.api-port=6443",
                           "--set-string", "config.nodeports=1"]
  assert "image.tag=rc" in run.argv and "compilerImage.tag=rc" in run.argv

def test_with_kube_proxy_the_defaults_stand():
  run = FakeRun()
  kind_ops.helm_install(run, _args(kube_proxy=True))
  assert not any(a.startswith("config.") for a in run.argv)
  assert run.asked == []

def test_a_slice_without_an_address_seeds_nothing():
  assert kind_ops.api_seed([{"ports": [], "endpoints": []}]) == []
  assert kind_ops.api_seed([{"endpoints": [{"addresses": ["::1"]}]}]) == [
    "--set-string", "config.api-host=::1", "--set-string",
    "config.api-port=443"]
