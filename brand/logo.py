"""Builds einheit's logo, icon and favicons from outlines.

The wordmark is "einheit" as drawn by hand: source/wordmark.svg, traced
from the prototype by trace.py. The f is IBM Plex Serif SemiBold Italic
(SIL OFL 1.1, in fonts/ beside this file), placed so that the centre of
its crossbar is level with the centre of the t's, both measured from
the rasterised outlines, so a redrawn wordmark realigns by itself.
Every output is outlines: nothing needs the font to display it.

  python3 brand/logo.py

writes brand/out/ and copies what the website uses into
site/static/img/. brand/README.md has the setup.
"""
import argparse
import io
import math
import pathlib
import re
import shutil
import subprocess

from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.recordingPen import RecordingPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.svgLib.path import parse_path
from fontTools.ttLib import TTFont

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
WORDMARK = HERE / "source" / "wordmark.svg"
SERIF = HERE / "fonts" / "IBMPlexSerif-SemiBoldItalic.ttf"

INK = "#111111"
PAPER = "#f2f1ec"
RED = "#e0312b"
RED_DARK = "#ff5a4e"
WHITE = "#ffffff"

# The icon's side and corner radius: 44 of 512 is 8.6%.
ICON_SIDE = 512
ICON_RADIUS = 44
# How much of the icon's height the f's outline takes.
ICON_FILL = 0.70

# The f's size against the wordmark's height, and its origin's distance
# after the wordmark's right edge, in ems of the f.
F_SIZE = 150 / 140
F_GAP = 0.145 + 0.02

# Where the t's crossbar is measured: its right end, past the stem, as
# fractions of the wordmark's width in from its right edge.
T_BAR = (0.10, 0.0045)
# Pixels per unit of the outlines when a crossbar is measured.
RASTER = 4

# (file name, pixel size, corner radius of 512) of the PNG favicons.
# The apple-touch icon is square: iOS rounds its corners itself.
PNGS = (
    ("favicon-16.png", 16, ICON_RADIUS),
    ("favicon-32.png", 32, ICON_RADIUS),
    ("apple-touch-icon.png", 180, 0),
    ("icon-192.png", 192, ICON_RADIUS),
    ("icon-512.png", 512, ICON_RADIUS),
)
ICO_SIZES = (16, 32, 48)

# brand/out file -> site/static/img file.
SITE_FILES = {
    "lockup-light.svg": "logo-lockup-light.svg",
    "lockup-dark.svg": "logo-lockup-dark.svg",
    "wordmark-light.svg": "logo-wordmark-light.svg",
    "wordmark-dark.svg": "logo-wordmark-dark.svg",
    "icon-light.svg": "logo-icon.svg",
    "icon-dark.svg": "logo-icon-dark.svg",
    "favicon.ico": "favicon.ico",
    "favicon-16.png": "favicon-16.png",
    "favicon-32.png": "favicon-32.png",
    "apple-touch-icon.png": "apple-touch-icon.png",
    "icon-192.png": "icon-192.png",
    "icon-512.png": "icon-512.png",
}

def number(v):
  """Returns v for SVG path data: two decimals, no trailing zeros."""
  s = f"{v:.2f}".rstrip("0").rstrip(".")
  return "0" if s in ("-0", "") else s

class Contour:
  """One closed contour as recorded pen commands."""

  def __init__(self, value):
    """Keeps value, a list of (operator, arguments)."""
    self.value = value

  def replay(self, pen):
    """Draws the contour with pen."""
    for op, args in self.value:
      getattr(pen, op)(*args)

  def moved(self, transform):
    """Returns the contour under an affine transform (6-tuple)."""
    rec = RecordingPen()
    self.replay(TransformPen(rec, transform))
    return Contour(rec.value)

def contours(tt, name, dx, dy, scale):
  """Returns a glyph's contours, scaled and moved.

  Font units are y-up; the result is y-down, as SVG is.
  """
  rec = RecordingPen()
  tt.getGlyphSet()[name].draw(
      TransformPen(rec, (scale, 0, 0, -scale, dx, dy)))
  return split(rec)

def bounds(parts):
  """Returns (xmin, ymin, xmax, ymax) of contours."""
  pen = BoundsPen(None)
  for part in parts:
    part.replay(pen)
  return pen.bounds

def path_d(parts):
  """Returns the SVG path data of contours."""
  pen = SVGPathPen(None, ntos=number)
  for part in parts:
    part.replay(pen)
  return pen.getCommands()

def split(rec):
  """Returns recorded pen commands as one Contour per closed contour."""
  parts, cur = [], []
  for op, args in rec.value:
    cur.append((op, args))
    if op in ("closePath", "endPath"):
      parts.append(Contour(cur))
      cur = []
  if cur:
    parts.append(Contour(cur))
  return parts

def wordmark(path=WORDMARK):
  """Returns the contours of the wordmark SVG's paths, in its units."""
  rec = RecordingPen()
  for d in re.findall(r'\sd="([^"]+)"', pathlib.Path(path).read_text()):
    parse_path(d, rec)
  return split(rec)

def the_f(serif, origin_x, baseline, size):
  """Returns the f's contours, its origin at (origin_x, baseline)."""
  tt = TTFont(str(serif))
  name = tt.getBestCmap()[ord("f")]
  return contours(tt, name, origin_x, baseline,
                  size / tt["head"].unitsPerEm)

def svg(view, paths, width=None):
  """Returns an SVG document of (contours, fill[, fill rule]) in a box."""
  x0, y0, x1, y1 = view
  vw, vh = x1 - x0, y1 - y0
  size = (f' width="{width}" height="{width * vh / vw:.1f}"'
          if width else "")
  body = "".join(
      f'<path fill="{p[1]}"'
      + (f' fill-rule="{p[2]}"' if len(p) > 2 else "")
      + f' d="{path_d(p[0])}"/>' for p in paths)
  return (f'<svg xmlns="http://www.w3.org/2000/svg" '
          f'viewBox="{number(x0)} {number(y0)} {number(vw)} '
          f'{number(vh)}"{size}>{body}</svg>\n')

def pad(box, by):
  """Returns box grown by `by` on every side."""
  return (box[0] - by, box[1] - by, box[2] + by, box[3] + by)

def mask(parts, run=subprocess.run):
  """Returns (alpha mask, box) of contours rasterised at RASTER px/unit.

  The mask is a boolean array, True inside the outlines; box is the
  (xmin, ymin) of its top left corner, in units.
  """
  import numpy as np  # pylint: disable=import-outside-toplevel
  from PIL import Image  # pylint: disable=import-outside-toplevel
  x0, y0, x1, y1 = bounds(parts)
  w = math.ceil((x1 - x0) * RASTER)
  h = math.ceil((y1 - y0) * RASTER)
  doc = svg((x0, y0, x0 + w / RASTER, y0 + h / RASTER),
            [(parts, "#000", "evenodd")])
  png = run(["rsvg-convert", "-w", str(w), "-h", str(h)],
            input=doc.encode(), check=True, capture_output=True).stdout
  alpha = np.asarray(Image.open(io.BytesIO(png)).convert("RGBA"))[:, :, 3]
  return alpha > 128, (x0, y0)

def bar_centre(parts, x_from=None, x_to=None, run=subprocess.run):
  """Returns the y of the centre of a crossbar of contours, in units.

  The crossbar is the band of rows, between x_from and x_to (units;
  default the whole width), at least 0.8 as wide as the widest row.
  """
  m, (x0, y0) = mask(parts, run)
  lo = 0 if x_from is None else max(0, int((x_from - x0) * RASTER))
  hi = m.shape[1] if x_to is None else int((x_to - x0) * RASTER)
  widths = m[:, lo:hi].sum(axis=1)
  rows = (widths > widths.max() * 0.8).nonzero()[0]
  return y0 + (rows.min() + rows.max() + 1) / 2 / RASTER

def t_bar(word, run=subprocess.run):
  """Returns the y of the centre of the wordmark's t's crossbar."""
  x0, _, x1, _ = bounds(word)
  w = x1 - x0
  return bar_centre(word, x1 - T_BAR[0] * w, x1 - T_BAR[1] * w, run)

def lockup_f(serif, word, run=subprocess.run):
  """Returns the f's contours placed after the wordmark.

  F_SIZE of the wordmark's height, its origin F_GAP ems after the
  wordmark's right edge, and its baseline where the centre of its
  crossbar is level with the centre of the t's.
  """
  wb = bounds(word)
  size = (wb[3] - wb[1]) * F_SIZE
  f_bar = bar_centre(the_f(serif, 0, 0, size), run=run)
  baseline = t_bar(word, run) - f_bar
  return the_f(serif, wb[2] + F_GAP * size, baseline, size)

def icon_svg(f_parts, background, foreground, radius=ICON_RADIUS):
  """Returns the icon: the f centred by its outline's box on a square."""
  box = bounds(f_parts)
  k = ICON_SIDE * ICON_FILL / (box[3] - box[1])
  cx, cy = (box[0] + box[2]) / 2, (box[1] + box[3]) / 2
  half = ICON_SIDE / 2
  moved = [p.moved((k, 0, 0, k, half - k * cx, half - k * cy))
           for p in f_parts]
  return (f'<svg xmlns="http://www.w3.org/2000/svg" '
          f'viewBox="0 0 {ICON_SIDE} {ICON_SIDE}" width="{ICON_SIDE}" '
          f'height="{ICON_SIDE}"><rect width="{ICON_SIDE}" '
          f'height="{ICON_SIDE}" rx="{radius}" fill="{background}"/>'
          f'<path fill="{foreground}" d="{path_d(moved)}"/></svg>\n')

def svgs(serif=SERIF, word_path=WORDMARK, run=subprocess.run):
  """Returns {file name: SVG text} of every vector output."""
  word = wordmark(word_path)
  wb = bounds(word)
  margin = (wb[3] - wb[1]) * 0.06
  f_parts = lockup_f(serif, word, run)
  whole = pad(bounds(word + f_parts), margin)
  out = {}
  for theme, ink, red in (("light", INK, RED), ("dark", PAPER, RED_DARK)):
    out[f"wordmark-{theme}.svg"] = svg(pad(wb, margin),
                                       [(word, ink, "evenodd")],
                                       width=600)
    out[f"lockup-{theme}.svg"] = svg(
        whole, [(word, ink, "evenodd"), (f_parts, red)], width=700)
  out["icon-light.svg"] = icon_svg(f_parts, RED, WHITE)
  out["icon-dark.svg"] = icon_svg(f_parts, RED_DARK, INK)
  out["icon-square.svg"] = icon_svg(f_parts, RED, WHITE, radius=0)
  return out

def rasterise(svg_path, px, run=subprocess.run):
  """Returns PNG bytes of an SVG file at px by px, by rsvg-convert."""
  return run(["rsvg-convert", "-w", str(px), "-h", str(px), str(svg_path)],
             check=True, capture_output=True).stdout

def favicons(out, run=subprocess.run):
  """Writes the PNG favicons and favicon.ico from out's icon SVGs."""
  from PIL import Image  # pylint: disable=import-outside-toplevel
  for name, px, radius in PNGS:
    src = out / ("icon-light.svg" if radius else "icon-square.svg")
    (out / name).write_bytes(rasterise(src, px, run))
  images = [Image.open(io.BytesIO(rasterise(out / "icon-light.svg", px,
                                            run)))
            for px in ICO_SIZES]
  images[-1].save(out / "favicon.ico", format="ICO",
                  sizes=[(px, px) for px in ICO_SIZES],
                  append_images=images[:-1])

def install(out, site_img):
  """Copies the files the website uses from out into site_img."""
  site_img.mkdir(parents=True, exist_ok=True)
  for src, dst in SITE_FILES.items():
    shutil.copyfile(out / src, site_img / dst)

def build(serif, word_path, out, site_img=None):
  """Writes every output into out, and the site's into site_img."""
  out.mkdir(parents=True, exist_ok=True)
  for name, text in svgs(serif, word_path).items():
    (out / name).write_text(text)
  favicons(out)
  if site_img:
    install(out, site_img)

def main(argv=None):
  """Parses arguments and builds."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--wordmark", type=pathlib.Path, default=WORDMARK,
                  help="The wordmark's outlines, an SVG")
  ap.add_argument("--serif", type=pathlib.Path, default=SERIF)
  ap.add_argument("--out", type=pathlib.Path, default=HERE / "out")
  ap.add_argument("--site", type=pathlib.Path,
                  default=REPO / "site" / "static" / "img",
                  help="Where the website's copies go")
  ap.add_argument("--no-site", action="store_true",
                  help="Leave the website's copies alone")
  a = ap.parse_args(argv)
  build(a.serif, a.wordmark, a.out, None if a.no_site else a.site)

if __name__ == "__main__":
  main()
