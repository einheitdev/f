"""einheit's house style for plots: colours, faces, footer and logo.

Every chart einheit publishes is drawn with this module, so that they
look like one set: docs/img/README.md has the rules and the palette.
In short: the colours are the owner's palette of sixteen, in order; f
is its first, the brand red, and nothing else is; fills are flat, with
no outline; a second run of a series is its colour's deeper companion;
the grid is quiet, the labels are ink, and the einheit f lockup sits
bottom right in a footer band the layout keeps free.

  import plot_style as ps

  with tempfile.TemporaryDirectory() as work:
    for theme in ps.themes(work):
      ps.apply(theme)
      fig, ax = plt.subplots(figsize=(11, 5), dpi=160)
      ps.bars(ax, [1], [3.2], 0.4, ps.color_for("f", theme), theme)
      ps.bars(ax, [0], [2.1], 0.4, ps.color_for("cilium", theme), theme)
      ps.sign(fig, theme, "Where the numbers are from.")
      fig.tight_layout(rect=(0, ps.footer(fig.get_figheight()), 1, 1))
      fig.savefig(ps.chart_file("my-chart.png", theme))

The text is IBM Plex Sans and the numbers Plex Mono, einheit.dev's
faces, read from the copies beside this file (fonts/, WOFF2, with their
licence, unpacked with fontTools and brotli). Without them it falls
back to DejaVu and says so on stderr. The lockup is drawn from logo/,
the SVGs, with cairosvg or rsvg-convert at the figure's DPI; without
either the footer stays empty, and stderr says so.
"""

import dataclasses
import io
import pathlib
import subprocess
import sys

import matplotlib

matplotlib.use("Agg")
# pylint: disable=wrong-import-position
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
FONTS = HERE / "fonts"
# The faces the charts use, of the files in FONTS.
FONT_FILES = ("IBMPlexSans-400-normal", "IBMPlexSans-600-normal",
              "IBMPlexMono-400-normal", "IBMPlexMono-600-normal")
SANS, MONO = "IBM Plex Sans", "IBM Plex Mono"
FALLBACK = ("DejaVu Sans", "DejaVu Sans Mono")

# The einheit f lockup, light and dark: copies of brand/out/lockup-light.svg
# and lockup-dark.svg of einheitdev/site (drawn by its brand/logo.py,
# outlines only, no font needed), so that drawing needs no other
# repository. Copy them again when the logo changes.
LOGOS = HERE / "logo"
# The lockup's width over its height (its viewBox).
LOGO_ASPECT = 1663.47 / 459.37
# Inches: the lockup's width, the gap between the figure's edge and the
# lockup or the note, and the band at the bottom of every figure that
# the layout keeps free for the two.
LOGO_WIDTH = 1.3
MARGIN = 0.12
FOOTER = 0.6

# The palette, as its owner gave it, in his order: these are the
# colours on the paper, verbatim. Do not adjust them. The second eight
# are the deeper companions of the first eight, in the same order.
PALETTE = (
    ("red", "#e0312b"), ("teal", "#2a9d8f"), ("steel blue", "#4a6fa5"),
    ("amber", "#e9a825"), ("purple", "#7d6b9a"), ("sage", "#6b8e6b"),
    ("sand", "#c4a484"), ("charcoal", "#3d3d3a"),
    ("coral", "#c44d4a"), ("deep teal", "#1f7a6e"), ("slate", "#5c7a9e"),
    ("mustard", "#d4a017"), ("mauve", "#8a6a8a"), ("olive", "#7a8c5a"),
    ("taupe", "#a89f91"), ("navy", "#2c3e50"),
)
HUES = tuple(name for name, _ in PALETTE)
# What f is drawn in, always and only.
RED = "red"
# {hue: its deeper companion}, for the second run of a series: red's
# is the coral, which is used for nothing else, as it sits next to the
# brand red.
COMPANIONS = dict(zip(HUES[:8], HUES[8:]))
# {series, lower case: its hue}, for the names that come back from
# chart to chart, in the palette's order after f. A competitor keeps
# its colour wherever it appears. A reference or a baseline, a line to
# read the others against, is one of the two neutrals.
NAMED = {
    "f": RED,
    "cilium": "teal", "dataplane v2": "teal",
    "calico": "steel blue", "kube-proxy": "steel blue",
    "netgate": "amber", "pfsense": "amber",
    "reference": "charcoal", "baseline": "taupe",
}
# The ways a second run of a series can be told from the first
# (repeat_style()), the one in use unless a chart says otherwise, and
# the hatch of "hatch": diagonal, at 45 degrees, six lines to matplotlib's
# hatch tile, which is 16 px at the charts' 160 dpi and 7 px where the
# website shows them 700 px wide: a texture there, not stripes.
REPEATS = ("companion", "hatch", "tint")
REPEAT = "companion"
HATCH = "//////"
HATCH_WIDTH = 0.7
# What series without a colour of their own take, in order: the
# palette's next colours after the named ones, up to the neutrals.
CYCLE = ("purple", "sage", "sand")
# On the ink a colour has to be this far from the background (WCAG
# contrast); the two dark neutrals, which become light ones there, a
# little further.
DARK_FLOOR = 3.0
DARK_FLOOR_NEUTRAL = 4.5
DARK_NEUTRALS = ("charcoal", "navy")

@dataclasses.dataclass(frozen=True)
class Theme:
  """One drawing of a chart: its file suffix, colours and faces.

  Attributes:
    suffix: Added to each chart's file name ("" for the default).
    surface: The chart's background, the site's paper or its ink.
    text: Ink: titles, values, the legend.
    text_2: Secondary ink: axis labels, ticks, notes.
    rule: The axis line; the grid is a tint of it (grid_colour()).
    hues: {each of HUES: colour}, in the palette's order.
    tint: How much of a colour its tint keeps (tint()), 0 to 1.
    logo: The lockup's file in LOGOS.
    sans: The family of the words.
    mono: The family of the numbers.
  """
  suffix: str
  surface: str
  text: str
  text_2: str
  rule: str
  hues: dict
  tint: float
  logo: str
  sans: str = SANS
  mono: str = MONO

def _linear(colour):
  """Linear-light (r, g, b), 0 to 1, of a #rrggbb colour."""
  return [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
          for c in (v / 255 for v in bytes.fromhex(colour.lstrip("#")))]

def contrast(a, b):
  """The WCAG contrast ratio of two #rrggbb colours, 1 to 21."""
  lums = sorted((0.2126 * r + 0.7152 * g + 0.0722 * b + 0.05
                 for r, g, b in (_linear(a), _linear(b))), reverse=True)
  return lums[0] / lums[1]

def oklab(colour):
  """(L, a, b) of a #rrggbb colour in OKLab."""
  r, g, b = _linear(colour)
  lms = [(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b),
         (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b),
         (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b)]
  lc, mc, sc = (v ** (1 / 3) for v in lms)
  return (0.2104542553 * lc + 0.7936177850 * mc - 0.0040720468 * sc,
          1.9779984951 * lc - 2.4285922050 * mc + 0.4505937099 * sc,
          0.0259040371 * lc + 0.7827717662 * mc - 0.8086757660 * sc)

def from_oklab(lab):
  """The #rrggbb colour at (L, a, b) in OKLab, or None outside sRGB."""
  big_l, a, b = lab
  lc = (big_l + 0.3963377774 * a + 0.2158037573 * b) ** 3
  mc = (big_l - 0.1055613458 * a - 0.0638541728 * b) ** 3
  sc = (big_l - 0.0894841775 * a - 1.2914855480 * b) ** 3
  rgb = (4.0767416621 * lc - 3.3077115913 * mc + 0.2309699292 * sc,
         -1.2684380046 * lc + 2.6097574011 * mc - 0.3413193965 * sc,
         -0.0041960863 * lc - 0.7034186147 * mc + 1.7076147010 * sc)
  if min(rgb) < -0.0005 or max(rgb) > 1.0005:
    return None
  srgb = [12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055
          for c in (min(1, max(0, c)) for c in rgb)]
  return "#" + bytes(round(255 * c) for c in srgb).hex()

def lift(colour, surface, floor):
  """`colour` for a dark `surface`: lightened just until it is `floor`
  to 1 against it (WCAG), the hue kept and the chroma too, as far as
  sRGB has it at that lightness. A colour already there is returned
  as it is."""
  if contrast(colour, surface) >= floor:
    return colour
  big_l, a, b = oklab(colour)
  while big_l < 1:
    big_l += 0.002
    keep = 1.0
    lifted = from_oklab((big_l, a, b))
    while lifted is None:
      keep -= 0.02
      lifted = from_oklab((big_l, a * keep, b * keep))
    if contrast(lifted, surface) >= floor:
      return lifted
  return "#ffffff"

def dark_hues(surface, red):
  """The palette on the ink: each colour lifted to DARK_FLOOR against
  `surface` (the dark neutrals to DARK_FLOOR_NEUTRAL), and the red the
  identity's own dark red, `red`."""
  hues = {}
  for name, colour in PALETTE:
    floor = DARK_FLOOR_NEUTRAL if name in DARK_NEUTRALS else DARK_FLOOR
    hues[name] = lift(colour, surface, floor)
  hues[RED] = red
  return hues

# Paper, ink and the reds are einheit.dev's (einheitdev/site's
# site/src/css/custom.css: --e-paper, --e-ink, --e-red), text_2 and the
# rule its op and comment tones (site/src/css/pages.css). On the paper
# the palette is the owner's, verbatim; on the ink it is derived from
# it (dark_hues()), since charcoal and navy vanish there and the deep
# tones go muddy.
LIGHT = Theme(
    suffix="", surface="#f6f6f3", text="#111111", text_2="#5a5a57",
    rule="#626260", tint=0.45, logo="lockup-light.svg",
    hues=dict(PALETTE))
DARK = Theme(
    suffix="-dark", surface="#111111", text="#f2f1ec", text_2="#b5b4ae",
    rule="#8f8e88", tint=0.55, logo="lockup-dark.svg",
    hues=dark_hues("#111111", "#ff5a4e"))
THEMES = (LIGHT, DARK)

def register_fonts(fonts, workdir):
  """Registers IBM Plex with matplotlib from WOFF2 files (fonts/).

  matplotlib's FreeType does not read WOFF2, so each file is unpacked
  to TrueType in `workdir` first; it must outlive the drawing.

  Args:
    fonts: The directory holding FONT_FILES, as .woff2.
    workdir: A directory for the unpacked .ttf files.

  Returns:
    (sans, mono) family names: Plex's, or FALLBACK's when the files,
    fontTools or brotli are missing.
  """
  paths = [pathlib.Path(fonts) / f"{n}.woff2" for n in FONT_FILES]
  missing = [p.name for p in paths if not p.is_file()]
  if missing:
    return fallback(f"no {', '.join(missing)} in {fonts}")
  try:
    # pylint: disable=import-outside-toplevel
    from fontTools.ttLib import TTFont
    ttfs = []
    for path in paths:
      font = TTFont(path)
      font.flavor = None
      ttf = pathlib.Path(workdir) / f"{path.stem}.ttf"
      font.save(ttf)
      ttfs.append(ttf)
  except Exception as e:  # pylint: disable=broad-except
    # fontTools or brotli not installed, or a file it cannot read.
    return fallback(f"cannot unpack the WOFF2 fonts: {e}")
  for ttf in ttfs:
    font_manager.fontManager.addfont(str(ttf))
  return SANS, MONO

def fallback(why):
  """FALLBACK's families, after saying why on stderr."""
  print(f"plot_style: {why}; drawing in {FALLBACK[0]}", file=sys.stderr)
  return FALLBACK

def themes(workdir, fonts=FONTS):
  """LIGHT and DARK in IBM Plex, or in FALLBACK's faces without it.

  Args:
    workdir: A directory for the unpacked fonts; it must outlive the
      drawing.
    fonts: The directory holding FONT_FILES, as .woff2.
  """
  sans, mono = register_fonts(fonts, workdir)
  return tuple(dataclasses.replace(t, sans=sans, mono=mono) for t in THEMES)

def blend(colour, surface, share):
  """`colour` laid over `surface` at `share` (0 to 1) opacity, as hex."""
  mixed = [round(share * c + (1 - share) * s) for c, s in zip(
      bytes.fromhex(colour.lstrip("#")), bytes.fromhex(surface.lstrip("#")))]
  return "#" + bytes(mixed).hex()

def grid_colour(theme):
  """The hairlines: the rule's tone, an eighth as strong."""
  return blend(theme.rule, theme.surface, 0.125)

def color_for(series, theme):
  """The colour of the series named `series` in `theme`.

  f is the red; a competitor in NAMED its colour, the same in every
  chart; "reference" and "baseline" a neutral. Case and outer spaces
  do not matter.

  Raises:
    KeyError: a series with no colour of its own. Give it one in NAMED
      if it will come back, or take colors_for() or cycle().
  """
  key = series.strip().lower()
  if key not in NAMED:
    raise KeyError(f"{series!r} has no colour of its own: add it to "
                   "plot_style.NAMED, or use colors_for() or cycle()")
  return theme.hues[NAMED[key]]

def cycle(theme, taken=()):
  """The colours of `theme` for series without one of their own, in
  CYCLE's order, without those in `taken`."""
  return [theme.hues[hue] for hue in CYCLE if theme.hues[hue] not in taken]

def colors_for(series, theme):
  """A colour for each of the series named in `series`, in `theme`.

  Those color_for() knows get theirs; the others take the colours of
  cycle() nobody in the chart has, in order. Never the red: it is f's.

  Returns:
    {name: colour}, in the order given.

  Raises:
    ValueError: more series than there are colours. Fold some into
      one, or draw several charts.
  """
  named = {}
  for name in series:
    try:
      named[name] = color_for(name, theme)
    except KeyError:
      pass
  free = cycle(theme, taken=set(named.values()))
  unnamed = [name for name in series if name not in named]
  if len(unnamed) > len(free):
    raise ValueError(f"{len(unnamed)} series without a colour of their "
                     f"own and {len(free)} colours left for them")
  named.update(zip(unnamed, free))
  return {name: named[name] for name in series}

def tint(colour, theme):
  """`colour` nearer the surface: paler on the paper, dimmer on the
  ink. Only for what has no companion() in the palette."""
  return blend(colour, theme.surface, theme.tint)

def companion(colour, theme):
  """`colour` for the second run of the same series in `theme`.

  One of the palette's first eight has its deeper companion among the
  second eight (COMPANIONS: the coral for the red, the deep teal for
  the teal, and so on). Anything else, a companion itself or a colour
  from outside the palette, falls back to its tint().
  """
  for hue, deeper in COMPANIONS.items():
    if theme.hues[hue] == colour:
      return theme.hues[deeper]
  return tint(colour, theme)

def failure_style(theme):
  """How a series that is a failure or a drop is drawn.

  Red is f in a chart, so a failure is never red: it is the ink,
  hatched in the surface's colour.

  Returns:
    Keyword arguments for bar() and barh().
  """
  return {"color": theme.text, "hatch": "////",
          "edgecolor": theme.surface, "linewidth": 0}

def repeat_style(colour, theme, how=REPEAT):
  """How the second run of the series drawn in `colour` is filled.

  Args:
    colour: The series' own colour in `theme`.
    theme: The Theme.
    how: One of REPEATS. "companion": the colour's deeper companion in
      the palette, a second tone (companion()). "hatch": the colour
      itself at full strength under a fine diagonal hatch in the
      surface's colour, so no second tone. "tint": the colour at
      theme.tint over the surface, flat (tint()).

  Returns:
    Keyword arguments for bars(), bar() and barh(): "color", and for
    the hatch "hatch" and "edgecolor" (matplotlib draws a hatch in the
    edge's colour; its width is apply()'s hatch.linewidth).

  Raises:
    ValueError: `how` is none of REPEATS.
  """
  if how == "companion":
    return {"color": companion(colour, theme)}
  if how == "hatch":
    return {"color": colour, "hatch": HATCH, "edgecolor": theme.surface}
  if how == "tint":
    return {"color": tint(colour, theme)}
  raise ValueError(f"repeat {how!r}: not one of {', '.join(REPEATS)}")

def bars(ax, ys, values, height, colour, theme, repeat=None, **kwargs):
  """Flat horizontal bars in `colour`, with a gap in the surface's
  colour between neighbours and no outline.

  With `repeat` (one of REPEATS) they are the second run of the series
  whose colour `colour` is, filled as repeat_style() says.
  """
  look = {"color": colour, "edgecolor": theme.surface, "linewidth": 2}
  if repeat is not None:
    look.update(repeat_style(colour, theme, repeat))
  look.update(kwargs)
  return ax.barh(ys, values, height=height, **look)

def footer(height):
  """The share of a figure `height` inches tall that FOOTER is: where
  its panels' layout has to stop, from the bottom."""
  return FOOTER / height

def logo_box(width, dpi):
  """Where the lockup goes in a figure `width` inches wide.

  Returns:
    (x, y, w, h) in pixels from the figure's bottom left: LOGO_WIDTH
    wide, MARGIN from the right and the bottom edge, whatever the
    figure's size.
  """
  w = round(LOGO_WIDTH * dpi)
  return (round((width - MARGIN) * dpi) - w, round(MARGIN * dpi), w,
          round(w / LOGO_ASPECT))

def rasterise(svg, width):
  """Draws the SVG file `svg` `width` pixels wide, background clear.

  Returns:
    An RGBA array, or None (and a line on stderr) when neither cairosvg
    nor rsvg-convert is there or the file is not.
  """
  try:
    try:
      # pylint: disable=import-outside-toplevel
      import cairosvg
      png = cairosvg.svg2png(url=str(svg), output_width=width)
    except ImportError:
      png = subprocess.run(
          ["rsvg-convert", "-w", str(width), "-b", "none", str(svg)],
          check=True, capture_output=True).stdout
    return plt.imread(io.BytesIO(png), format="png")
  except Exception as e:  # pylint: disable=broad-except
    print(f"plot_style: no logo, cannot draw {svg}: {e}", file=sys.stderr)
    return None
def sign(fig, theme, note=""):
  """Fills the figure's footer: `note` on the left, the lockup right.

  The layout has to leave the band free:
  fig.tight_layout(rect=(0, footer(fig.get_figheight()), 1, 1)).
  """
  if note:
    width, height = fig.get_size_inches()
    fig.text(MARGIN / width, MARGIN / height, note, color=theme.text_2,
             fontsize=9, va="bottom")
  x, y, w, _ = logo_box(fig.get_figwidth(), fig.dpi)
  logo = rasterise(LOGOS / theme.logo, w)
  if logo is not None:
    fig.figimage(logo, x, y, origin="upper")

def chart_file(name, theme):
  """The file `name` (light's, e.g. cni-latency.png) is in `theme`."""
  stem, dot, ext = name.rpartition(".")
  return f"{stem}{theme.suffix}{dot}{ext}"

def apply(theme):
  """Sets matplotlib's defaults to the house style, in `theme`."""
  plt.rcParams.update({
      "figure.facecolor": theme.surface,
      "axes.facecolor": theme.surface,
      "savefig.facecolor": theme.surface,
      "text.color": theme.text,
      "axes.titlecolor": theme.text,
      "axes.labelcolor": theme.text_2,
      "axes.edgecolor": theme.rule,
      "xtick.color": theme.text_2,
      "ytick.color": theme.text_2,
      "legend.labelcolor": theme.text,
      "font.family": theme.sans,
      "font.size": 11,
      "axes.titlesize": 12.5,
      "axes.titleweight": 600,
      "axes.titlelocation": "left",
      "axes.spines.top": False,
      "axes.spines.right": False,
      "axes.spines.left": False,
      "hatch.linewidth": HATCH_WIDTH,
  })
