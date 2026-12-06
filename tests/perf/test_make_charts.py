"""docs/img/make_charts.py: the charts' data, names, themes and fonts."""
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
  """A post's copy of a chart, light and dark, is byte for byte the
  chart docs/img has."""
  for name, post in mc.BLOG_COPIES:
    for theme in mc.THEMES:
      copy = mc.chart_file(name, theme)
      assert (post / copy).read_bytes() == (mc.OUT / copy).read_bytes(), copy

def test_light_is_the_plain_name_dark_has_a_suffix():
  """GitHub and the docs link <name>.png; the dark one is beside it."""
  assert mc.chart_file("cni-latency.png", mc.LIGHT) == "cni-latency.png"
  assert (mc.chart_file("cni-vs-cilium-0.15.0.png", mc.DARK)
          == "cni-vs-cilium-0.15.0-dark.png")

def test_every_chart_has_both_drawings():
  """Each light chart in docs/img has a dark one, and no dark one is
  left without its light one."""
  pngs = {p.name for p in mc.OUT.glob("*.png")}
  light = {n for n in pngs if not n.endswith("-dark.png")}
  assert light
  assert {mc.chart_file(n, mc.DARK) for n in light} == pngs - light

def test_themes_fill_every_slot_and_f_is_the_red():
  """Both themes colour every series slot; f wears the identity's red,
  the site's --e-red in each theme."""
  for theme in mc.THEMES:
    assert set(theme.series) == {mc.F, mc.F_2, mc.PEER, mc.PEER_2}
    assert len(set(theme.series.values())) == 4
  assert mc.LIGHT.series[mc.F] == "#e0312b"
  assert mc.DARK.series[mc.F] == "#ff5a4e"

def test_slots_name_the_series_in_order():
  """f first in both CNI charts, each series a slot both themes fill."""
  assert [s for _, _, s in mc.CNI_ORDER][0] == mc.F
  assert [s for _, s, _ in mc.CILIUM_SERIES] == [
      mc.F, mc.PEER, mc.F_2, mc.PEER_2]

def test_fonts_fall_back_without_the_files(tmp_path, capsys):
  """No fonts directory: DejaVu, and a line on stderr saying why."""
  assert mc.register_fonts(tmp_path / "none", tmp_path) == mc.FALLBACK
  assert "DejaVu" in capsys.readouterr().err

def test_fonts_fall_back_on_a_broken_file(tmp_path, capsys):
  """A file that is not a font: DejaVu, not a crash."""
  fonts = tmp_path / "fonts"
  fonts.mkdir()
  for name in mc.FONT_FILES:
    (fonts / f"{name}.woff2").write_bytes(b"not a font")
  work = tmp_path / "work"
  work.mkdir()
  assert mc.register_fonts(fonts, work) == mc.FALLBACK
  assert "cannot unpack" in capsys.readouterr().err

def test_the_site_fonts_register(tmp_path):
  """The repository's own Plex files unpack and register."""
  pytest.importorskip("fontTools")
  pytest.importorskip("brotli")
  assert mc.register_fonts(mc.FONTS, tmp_path) == (mc.SANS, mc.MONO)
  names = {f.name for f in mc.font_manager.fontManager.ttflist}
  assert {mc.SANS, mc.MONO} <= names
