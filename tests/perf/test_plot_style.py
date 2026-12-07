"""docs/img/plot_style.py: the house palette, tints, fonts, footer and
logo."""
import importlib.util
import math
import pathlib

import pytest

pytest.importorskip("matplotlib")
SOURCE = (pathlib.Path(__file__).resolve().parents[2] / "docs" / "img"
          / "plot_style.py")
SPEC = importlib.util.spec_from_file_location("plot_style", SOURCE)
ps = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ps)

OWNER = ["#e0312b", "#2a9d8f", "#4a6fa5", "#e9a825", "#7d6b9a", "#6b8e6b",
         "#c4a484", "#3d3d3a", "#c44d4a", "#1f7a6e", "#5c7a9e", "#d4a017",
         "#8a6a8a", "#7a8c5a", "#a89f91", "#2c3e50"]

def rgb(colour):
  """(r, g, b), 0 to 255, of a #rrggbb colour."""
  return tuple(bytes.fromhex(colour.lstrip("#")))

def luminance(colour):
  """WCAG relative luminance of a #rrggbb colour."""
  lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
         for c in (v / 255 for v in rgb(colour))]
  return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

def contrast(a, b):
  """WCAG contrast ratio of two colours."""
  hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
  return (hi + 0.05) / (lo + 0.05)

def hue_angle(colour):
  """The OKLab hue of a colour, in degrees."""
  _, a, b = ps.oklab(colour)
  return math.degrees(math.atan2(b, a)) % 360

def chroma(colour):
  """The OKLab chroma of a colour."""
  _, a, b = ps.oklab(colour)
  return math.hypot(a, b)

def test_the_paper_palette_is_the_owners_verbatim():
  """Sixteen colours, in his order, unchanged, each with a name."""
  assert [c for _, c in ps.PALETTE] == OWNER
  assert list(ps.LIGHT.hues.values()) == OWNER
  assert list(ps.LIGHT.hues) == list(ps.HUES) == list(ps.DARK.hues)
  assert len(set(ps.HUES)) == 16
  assert ps.HUES[0] == ps.RED

def test_f_is_the_brand_red():
  """The palette's first on the paper, --e-red of the site's dark
  theme on the ink, under any spelling of f."""
  assert ps.color_for("f", ps.LIGHT) == "#e0312b"
  assert ps.color_for("f", ps.DARK) == "#ff5a4e"
  assert ps.color_for(" F ", ps.LIGHT) == "#e0312b"

def test_named_series_take_the_palettes_next_colours():
  """Cilium is 2, Calico 3, Netgate 4, under each of their names; a
  reference is 8, the charcoal, and a baseline 15, the taupe; nobody
  but f is the red, and nobody is the coral beside it."""
  for theme in ps.THEMES:
    colours = list(theme.hues.values())
    assert (ps.color_for("Cilium", theme)
            == ps.color_for("Dataplane V2", theme) == colours[1])
    assert (ps.color_for("calico", theme)
            == ps.color_for("kube-proxy", theme) == colours[2])
    assert (ps.color_for("Netgate", theme)
            == ps.color_for("pfSense", theme) == colours[3])
    assert ps.color_for("reference", theme) == colours[7]
    assert ps.color_for("baseline", theme) == colours[14]
    assert [n for n in ps.NAMED
            if ps.color_for(n, theme) == colours[0]] == ["f"]
  assert "coral" not in ps.NAMED.values()
  assert set(ps.NAMED.values()) <= set(ps.HUES)

def test_an_unnamed_series_is_refused_by_name():
  """color_for() does not guess: the error says where to turn."""
  with pytest.raises(KeyError, match="colors_for"):
    ps.color_for("somebody new", ps.LIGHT)

def test_the_cycle_continues_the_palette():
  """Unnamed series take 5, 6 and 7, in order: after the named ones
  and before the neutrals, never the red, the coral or a companion."""
  assert ps.CYCLE == ps.HUES[4:7]
  for theme in ps.THEMES:
    colours = list(theme.hues.values())
    assert ps.cycle(theme) == colours[4:7]
    assert ps.cycle(theme, {colours[4]}) == colours[5:7]

def test_colors_for_gives_the_unnamed_what_is_free():
  """Named series get their own; the rest the cycle's colours, in
  order, in the order asked; more than there are is refused."""
  for theme in ps.THEMES:
    colours = list(theme.hues.values())
    got = ps.colors_for(["ours", "f", "Cilium", "theirs"], theme)
    assert list(got) == ["ours", "f", "Cilium", "theirs"]
    assert got == {"ours": colours[4], "f": colours[0],
                   "Cilium": colours[1], "theirs": colours[5]}
    assert list(ps.colors_for(list("abc"), theme).values()) == colours[4:7]
    with pytest.raises(ValueError, match="colours left"):
      ps.colors_for(list("abcd"), theme)

def test_a_second_run_is_the_deeper_companion():
  """1 to 8 pair with 9 to 16, in order, in both themes: the coral is
  f's second run, the deep teal Cilium's, the slate Calico's, the
  mustard Netgate's."""
  assert list(ps.COMPANIONS.items()) == list(zip(ps.HUES[:8], ps.HUES[8:]))
  for theme in ps.THEMES:
    colours = list(theme.hues.values())
    for i in range(8):
      assert ps.companion(colours[i], theme) == colours[i + 8]
    for name, deeper in (("f", "coral"), ("cilium", "deep teal"),
                         ("calico", "slate"), ("netgate", "mustard")):
      assert (ps.companion(ps.color_for(name, theme), theme)
              == theme.hues[deeper])

def test_past_sixteen_a_second_run_is_a_tint():
  """A companion has no companion, nor has a colour from outside the
  palette: those fall back to a tint, the colour nearer the surface."""
  for theme in ps.THEMES:
    for colour in [*list(theme.hues.values())[8:], "#123456"]:
      tinted = ps.companion(colour, theme)
      assert tinted == ps.tint(colour, theme)
      assert tinted == ps.blend(colour, theme.surface, theme.tint)
      assert tinted not in (colour, theme.surface)
  assert luminance(ps.tint("#c44d4a", ps.LIGHT)) > luminance("#c44d4a")
  assert luminance(ps.tint("#c44d4a", ps.DARK)) < luminance("#c44d4a")

def test_the_dark_palette_reaches_the_contrast_floor():
  """On the ink every colour is at least 3:1 against it, the two dark
  neutrals 4.5:1; the red is the identity's dark red; a colour that
  was already there is the owner's, unchanged."""
  surface = ps.DARK.surface
  for (name, paper), colour in zip(ps.PALETTE, ps.DARK.hues.values()):
    floor = (ps.DARK_FLOOR_NEUTRAL if name in ps.DARK_NEUTRALS
             else ps.DARK_FLOOR)
    assert contrast(colour, surface) >= floor, name
    if name == ps.RED:
      assert colour == "#ff5a4e"
    elif contrast(paper, surface) >= floor:
      assert colour == paper, name
    else:
      assert colour != paper, name
  assert ps.DARK.hues["charcoal"] == "#7c7c79"
  assert ps.DARK.hues["navy"] == "#6a7e92"
  assert ps.DARK_FLOOR == 3.0

def test_lift_changes_lightness_only():
  """Just enough lighter to reach the floor, the hue kept and the
  chroma about kept; a colour already there comes back as it is."""
  for colour, floor in (("#2c3e50", 4.5), ("#3d3d3a", 4.5),
                        ("#1f7a6e", 7.0), ("#7d6b9a", 6.0)):
    lifted = ps.lift(colour, "#111111", floor)
    assert floor <= contrast(lifted, "#111111") < floor + 0.15
    assert ps.oklab(lifted)[0] > ps.oklab(colour)[0]
    assert chroma(lifted) == pytest.approx(chroma(colour), abs=0.01)
    if chroma(colour) > 0.02:
      assert hue_angle(lifted) == pytest.approx(hue_angle(colour), abs=4)
  assert ps.lift("#e9a825", "#111111", 3.0) == "#e9a825"

def test_oklab_goes_there_and_back():
  """from_oklab() undoes oklab(), and says None outside sRGB."""
  for colour in OWNER:
    assert ps.from_oklab(ps.oklab(colour)) == colour
  assert ps.from_oklab((0.9, 0.3, 0.0)) is None
  assert ps.contrast("#000000", "#ffffff") == pytest.approx(21)

def test_a_repeat_is_a_companion_a_hatch_or_a_tint():
  """The three ways to draw a second run: the deeper companion, the
  colour itself under a hatch in the surface's colour (the default),
  or its tint; anything else is refused."""
  assert ps.REPEATS == ("companion", "hatch", "tint")
  assert ps.REPEAT == "hatch"
  for theme in ps.THEMES:
    red = theme.hues[ps.RED]
    assert ps.repeat_style(red, theme) == ps.repeat_style(
        red, theme, "hatch")
    assert ps.repeat_style(red, theme, "companion") == {
        "color": theme.hues["coral"]}
    assert ps.repeat_style(red, theme, "tint") == {
        "color": ps.tint(red, theme)}
    assert ps.repeat_style(red, theme, "hatch") == {
        "color": red, "hatch": ps.HATCH, "edgecolor": theme.surface}
    with pytest.raises(ValueError, match="companion, hatch, tint"):
      ps.repeat_style(red, theme, "stripes")

def test_the_hatch_is_fine_diagonal_and_no_second_tone():
  """Forward diagonals only (45 degrees), dense, drawn thin; a hatched
  bar keeps the series' own colour and is hatched in the surface's,
  and its legend swatch is hatched the same."""
  assert set(ps.HATCH) == {"/"} and len(ps.HATCH) >= 5
  assert 0 < ps.HATCH_WIDTH < 1
  for theme in ps.THEMES:
    ps.apply(theme)
    assert ps.plt.rcParams["hatch.linewidth"] == ps.HATCH_WIDTH
    fig, ax = ps.plt.subplots()
    teal = theme.hues["teal"]
    (first,) = ps.bars(ax, [1], [5], 0.4, teal, theme, label="first")
    (again,) = ps.bars(ax, [0], [4], 0.4, teal, theme, repeat="hatch",
                       label="again")
    to_hex = ps.matplotlib.colors.to_hex
    assert to_hex(again.get_facecolor()) == to_hex(first.get_facecolor())
    assert to_hex(again.get_edgecolor()) == theme.surface
    assert again.get_hatch() == ps.HATCH and not first.get_hatch()
    swatches = ax.legend().get_patches()
    assert [s.get_hatch() for s in swatches] == [None, ps.HATCH]
    assert to_hex(swatches[1].get_facecolor()) == teal
    ps.plt.close(fig)

def test_bars_draw_a_repeat_as_asked():
  """repeat="companion" and "tint" change the fill and stay flat; no
  repeat is the colour as it is."""
  fig, ax = ps.plt.subplots()
  to_hex = ps.matplotlib.colors.to_hex
  for theme in ps.THEMES:
    red = theme.hues[ps.RED]
    for how, fill in ((None, red), ("companion", theme.hues["coral"]),
                      ("tint", ps.tint(red, theme))):
      (bar,) = ps.bars(ax, [0], [5], 0.4, red, theme, repeat=how)
      assert to_hex(bar.get_facecolor()) == fill
      assert to_hex(bar.get_edgecolor()) == theme.surface
      assert not bar.get_hatch()
  ps.plt.close(fig)

def test_blend_mixes_towards_the_surface():
  """All of the colour, none of it, and half way."""
  assert ps.blend("#855100", "#f6f6f3", 1) == "#855100"
  assert ps.blend("#855100", "#f6f6f3", 0) == "#f6f6f3"
  assert ps.blend("#000000", "#ffffff", 0.5) == "#808080"

def test_a_failure_is_not_red():
  """Red is f, so a drop or a failure is the ink, hatched."""
  for theme in ps.THEMES:
    look = ps.failure_style(theme)
    assert look["color"] == theme.text != theme.hues[ps.RED]
    assert look["hatch"]
    assert look["edgecolor"] == theme.surface
    fig, ax = ps.plt.subplots()
    (bar,) = ax.barh([0], [1], **look)
    assert bar.get_hatch() == look["hatch"]
    ps.plt.close(fig)

def test_the_text_and_the_red_are_legible():
  """Text, the axis and the red hold on the paper and on the ink; the
  grid is quieter than the axis."""
  for theme in ps.THEMES:
    assert contrast(theme.text, theme.surface) >= 7
    assert contrast(theme.text_2, theme.surface) >= 4.5
    assert contrast(theme.rule, theme.surface) >= 3
    assert contrast(theme.hues[ps.RED], theme.surface) >= 3
    grid = ps.grid_colour(theme)
    assert 1 < contrast(grid, theme.surface) < 1.5

def test_bars_are_flat_and_have_no_outline():
  """A bar's edge is a gap in the surface's colour, never a line in
  another, and it is not hatched."""
  fig, ax = ps.plt.subplots()
  for theme in ps.THEMES:
    for colour in theme.hues.values():
      (bar,) = ps.bars(ax, [0], [5], 0.4, colour, theme)
      edge = ps.matplotlib.colors.to_hex(bar.get_edgecolor())
      face = ps.matplotlib.colors.to_hex(bar.get_facecolor())
      assert (edge, face) == (theme.surface, colour)
      assert bar.get_height() == pytest.approx(0.4)
      assert not bar.get_hatch()
  ps.plt.close(fig)

def test_light_is_the_plain_name_dark_has_a_suffix():
  """The light chart keeps the name; the dark one is beside it."""
  assert ps.chart_file("a-chart.png", ps.LIGHT) == "a-chart.png"
  assert ps.chart_file("a-0.15.0.png", ps.DARK) == "a-0.15.0-dark.png"

def test_the_footer_holds_the_logo():
  """The band the layout keeps free is as tall as the lockup and its
  margins, in every figure, and the lockup is the same size and the
  same distance from the corner whatever the figure's size."""
  dpi = 160
  for width, height in ((11, 4.6), (11, 10.0), (8, 5.1)):
    x, y, w, h = ps.logo_box(width, dpi)
    assert (w, h) == ps.logo_box(11, dpi)[2:]
    assert w == round(ps.LOGO_WIDTH * dpi)
    assert y == round(ps.MARGIN * dpi)
    assert x + w == round((width - ps.MARGIN) * dpi)
    assert x > 0
    band = ps.footer(height) * height * dpi
    assert y + h + ps.MARGIN * dpi <= band + 1
    assert 0 < ps.footer(height) < 0.2

def test_the_logo_files_are_vendored():
  """Each theme's lockup is beside the module, an SVG of the shape
  LOGO_ASPECT says, in that theme's ink and its red."""
  for theme in ps.THEMES:
    svg = (ps.LOGOS / theme.logo).read_text()
    box = svg.split('viewBox="', 1)[1].split('"', 1)[0].split()
    assert float(box[2]) / float(box[3]) == pytest.approx(ps.LOGO_ASPECT)
    assert theme.text in svg and theme.hues[ps.RED] in svg

def test_the_logo_is_drawn_at_the_width_asked(tmp_path, capsys):
  """Rasterised at the figure's own pixels, on a clear background; a
  file that is not there draws nothing and says so."""
  logo = ps.rasterise(ps.LOGOS / ps.LIGHT.logo, 208)
  if logo is None:
    pytest.skip("neither cairosvg nor rsvg-convert")
  assert logo.shape[1] == 208 and logo.shape[2] == 4
  assert abs(logo.shape[0] - ps.logo_box(11, 160)[3]) <= 1
  # The corner is outside the letters: fully transparent.
  assert logo[0, 0, 3] == 0
  capsys.readouterr()
  assert ps.rasterise(tmp_path / "none.svg", 208) is None
  assert "no logo" in capsys.readouterr().err

def test_sign_puts_the_note_and_the_logo_in_the_footer():
  """The note starts at the margin, bottom left; the lockup is the
  figure's one image, at logo_box()."""
  fig = ps.plt.figure(figsize=(11, 5), dpi=160)
  ps.sign(fig, ps.LIGHT, "a note")
  (note,) = fig.texts
  assert note.get_text() == "a note"
  assert note.get_position() == pytest.approx(
      (ps.MARGIN / 11, ps.MARGIN / 5))
  if ps.rasterise(ps.LOGOS / ps.LIGHT.logo, 16) is not None:
    x, y, _, _ = ps.logo_box(11, 160)
    assert [(im.ox, im.oy) for im in fig.images] == [(x, y)]
  ps.plt.close(fig)

def test_apply_sets_the_surface_and_the_inks():
  """matplotlib's defaults follow the theme."""
  for theme in ps.THEMES:
    ps.apply(theme)
    rc = ps.plt.rcParams
    assert rc["figure.facecolor"] == theme.surface
    assert rc["text.color"] == theme.text
    assert rc["axes.edgecolor"] == theme.rule
    assert rc["font.family"] == [theme.sans]

def test_fonts_fall_back_without_the_files(tmp_path, capsys):
  """No fonts directory: DejaVu, and a line on stderr saying why."""
  assert ps.register_fonts(tmp_path / "none", tmp_path) == ps.FALLBACK
  assert "DejaVu" in capsys.readouterr().err
  themes = ps.themes(tmp_path, fonts=tmp_path / "none")
  assert [(t.sans, t.mono) for t in themes] == [ps.FALLBACK] * 2
  assert [t.suffix for t in themes] == ["", "-dark"]

def test_fonts_fall_back_on_a_broken_file(tmp_path, capsys):
  """A file that is not a font: DejaVu, not a crash."""
  fonts = tmp_path / "fonts"
  fonts.mkdir()
  for name in ps.FONT_FILES:
    (fonts / f"{name}.woff2").write_bytes(b"not a font")
  work = tmp_path / "work"
  work.mkdir()
  assert ps.register_fonts(fonts, work) == ps.FALLBACK
  assert "cannot unpack" in capsys.readouterr().err

def test_the_fonts_register(tmp_path):
  """The repository's own Plex files (docs/img/fonts) unpack and
  register."""
  pytest.importorskip("fontTools")
  pytest.importorskip("brotli")
  assert ps.register_fonts(ps.FONTS, tmp_path) == (ps.SANS, ps.MONO)
  names = {f.name for f in ps.font_manager.fontManager.ttflist}
  assert {ps.SANS, ps.MONO} <= names
