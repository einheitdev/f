"""docs/img/make_charts.py: the charts' data, names and series."""
import importlib.util
import pathlib

import pytest

pytest.importorskip("matplotlib")
SOURCE = (pathlib.Path(__file__).resolve().parents[2] / "docs" / "img"
          / "make_charts.py")
SPEC = importlib.util.spec_from_file_location("make_charts", SOURCE)
mc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mc)
ps = mc.ps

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

def test_light_is_the_plain_name_dark_has_a_suffix():
  """GitHub and the docs link <name>.png; the dark one is beside it."""
  assert ps.chart_file("cni-latency.png", ps.LIGHT) == "cni-latency.png"
  assert (ps.chart_file("cni-vs-cilium-0.15.0.png", ps.DARK)
          == "cni-vs-cilium-0.15.0-dark.png")

def test_every_chart_has_both_drawings():
  """Each light chart in docs/img has a dark one, and no dark one is
  left without its light one."""
  pngs = {p.name for p in mc.OUT.glob("*.png")}
  light = {n for n in pngs if not n.endswith("-dark.png")}
  assert light
  assert {ps.chart_file(n, ps.DARK) for n in light} == pngs - light

def test_slots_name_the_series_in_order():
  """f first in both CNI charts; Cilium is Cilium in both, as GKE's
  Dataplane V2 and as upstream; every slot has a name the house style
  knows."""
  assert [s for _, _, s in mc.CNI_ORDER] == [mc.F, mc.CILIUM, mc.CALICO]
  assert [s for _, s, _ in mc.CILIUM_SERIES] == [
      mc.F, mc.CILIUM, mc.F_2, mc.CILIUM_2]
  for name, _ in mc.SERIES.values():
    for theme in ps.THEMES:
      assert ps.color_for(name, theme)

def test_a_slot_wears_the_colour_of_its_name():
  """f is the red and nobody else is; a second run has the first's
  colour, and is the one the job's repeat is for; the competitors each
  have their own."""
  for theme in ps.THEMES:
    red = theme.hues[ps.RED]
    assert mc.series_colour(mc.F, theme) == red
    assert mc.series_colour(mc.F_2, theme) == red
    assert mc.series_colour(mc.CILIUM, theme) == theme.hues["teal"]
    assert mc.series_colour(mc.CILIUM_2, theme) == theme.hues["teal"]
    firsts = [mc.series_colour(slot, theme)
              for slot, (_, again) in mc.SERIES.items() if not again]
    assert len(set(firsts)) == len(firsts)
    assert firsts.count(red) == 1
    assert (mc.series_colour(mc.REFERENCE, theme)
            == theme.hues["charcoal"])
  assert [slot for slot in mc.SERIES if mc.series_repeat(slot)] == [
      mc.F_2, mc.CILIUM_2]
  assert mc.series_repeat(mc.F_2) == mc.JOB.repeat == ps.REPEAT

def test_the_command_line_names_a_repeat_and_charts(tmp_path):
  """--repeat is one of the style's, --out a directory, the rest chart
  names; none of them means companions, here, everything."""
  args = mc.parse_args([])
  assert (args.repeat, args.out, args.charts) == ("companion", mc.OUT, [])
  args = mc.parse_args(["--repeat", "hatch", "--out", str(tmp_path),
                        "cni-latency.png"])
  assert (args.repeat, args.out, args.charts) == (
      "hatch", tmp_path, ["cni-latency.png"])
  with pytest.raises(SystemExit):
    mc.parse_args(["--repeat", "stripes"])

def test_a_job_draws_only_what_it_names_its_way(tmp_path, monkeypatch):
  """main() writes to --out, light and dark, nothing but the charts
  named, and the second runs are drawn as --repeat says."""
  seen = []
  bars = ps.bars

  def spy(*args, repeat=None, **kwargs):
    seen.append(repeat)
    return bars(*args, repeat=repeat, **kwargs)
  monkeypatch.setattr(ps, "bars", spy)
  monkeypatch.setattr(mc, "JOB", mc.JOB)
  mc.main(["--repeat", "hatch", "--out", str(tmp_path / "v"),
           "cni-latency.png"])
  assert sorted(f.name for f in (tmp_path / "v").iterdir()) == [
      "cni-latency-dark.png", "cni-latency.png"]
  assert set(seen) == {None, "hatch"}

def test_a_chart_reserves_its_footer(monkeypatch):
  """Drawn for real: no panel reaches into the footer band, the lockup
  is the figure's only image, at logo_box(), and no mark is outlined
  in anything but the surface."""
  saved = []
  monkeypatch.setattr(mc, "save", lambda fig, name, theme: saved.append(fig))
  theme = ps.dataclasses.replace(ps.LIGHT, sans=ps.FALLBACK[0],
                                 mono=ps.FALLBACK[1])
  ps.apply(theme)
  mc.appliances(theme)
  fig = saved[0]
  fig.canvas.draw()
  band = ps.footer(fig.get_figheight()) * fig.get_figheight() * fig.dpi
  for ax in fig.axes:
    assert ax.get_tightbbox().y0 >= band - 1
    for bar in ax.patches:
      edge = ps.matplotlib.colors.to_hex(bar.get_edgecolor())
      assert edge == theme.surface and not bar.get_hatch()
  if ps.rasterise(ps.LOGOS / theme.logo, 16) is not None:
    x, y, _, _ = ps.logo_box(fig.get_figwidth(), fig.dpi)
    assert [(im.ox, im.oy) for im in fig.images] == [(x, y)]
  mc.plt.close(fig)
