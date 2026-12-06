"""docs/img/make_charts.py: the f-against-Cilium charts' data and names."""
import importlib.util
import pathlib

import pytest

pytest.importorskip("matplotlib")
SOURCE = (pathlib.Path(__file__).resolve().parents[2] / "docs" / "img"
          / "make_charts.py")
SPEC = importlib.util.spec_from_file_location("make_charts", SOURCE)
mc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mc)

def result(images, rr=None, crr=None):
  """A cni_bench.py cluster result with the cross-node medians given."""
  summary = {"cross_node": {
      "tcp_rr": {"p50_latency": {"median": rr, "failed": 0}},
      "tcp_crr": {"transaction_rate": {"median": crr, "failed": 0}}}}
  return {"cluster": {"agent_images": images}, "summary": summary}

F = ["ghcr.io/einheitdev/f-compiler:0.15.0", "ghcr.io/einheitdev/f:0.15.0"]
CILIUM = ["quay.io/cilium/cilium-envoy:v1.39.6@sha256:ab",
          "quay.io/cilium/cilium:v1.20.5@sha256:cd"]

def test_cilium_version_from_its_agent_image():
  """The agent's tag, without the digest or the v; not envoy's."""
  assert mc.cilium_version(result(CILIUM)) == "1.20.5"
  assert mc.cilium_version(result(F)) == "upstream"

def test_the_first_comparison_keeps_its_chart_name():
  """0.9.0's chart keeps the name the docs link; later ones get their
  own."""
  assert mc.cilium_chart_name("0.9.0") == "cni-vs-cilium.png"
  assert mc.cilium_chart_name("0.15.0") == "cni-vs-cilium-0.15.0.png"

def test_series_name_the_versions_measured():
  """Legends carry the versions; a run not in the file draws nothing."""
  by_label = {"f": result(F, rr=72, crr=4000),
              "cilium": result(CILIUM, rr=81, crr=3000)}
  version, rr, crr = mc.cilium_series(by_label)
  assert version == "0.15.0"
  assert [s[0] for s in rr] == [
      "f 0.15.0, pair 1", "Cilium 1.20.5, pair 1: Hubble on (its default)",
      "f 0.15.0, pair 2", "Cilium 1.20.5, pair 2: Hubble off"]
  cross = [p for p, _, _ in mc.CILIUM_PATHS].index("cross_node")
  assert rr[0][2][cross] == 72 and crr[1][2][cross] == 3000
  assert all(v is None for v in rr[2][2])
  # The WireGuard rows need the -wireguard runs, absent here.
  assert rr[0][2][-1] is None

def test_blog_copies_are_the_charts():
  """A post's copy of a chart is byte for byte the chart docs/img has."""
  for name, post in mc.BLOG_COPIES:
    assert (post / name).read_bytes() == (mc.OUT / name).read_bytes(), name
