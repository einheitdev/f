"""Builds einheit's logo, icon and favicons from the fonts' outlines.

The wordmark is "einheit" shaped by HarfBuzz in Dancing Script Bold,
with the font's own i-dots; the f is IBM Plex Serif SemiBold Italic.
Both fonts are SIL OFL 1.1 and live in fonts/ beside this file. Every
output is outlines: nothing needs the fonts to display it.

  python3 brand/logo.py

writes brand/out/ and copies what the website uses into
site/static/img/. brand/README.md has the setup.
"""
import argparse
import io
import pathlib
import shutil
import subprocess

from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.recordingPen import RecordingPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent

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

def shape(path, text):
  """Returns (font, [(glyph name, x, y)]) for text shaped in a font."""
  import uharfbuzz as hb  # pylint: disable=import-outside-toplevel
  font = hb.Font(hb.Face(hb.Blob.from_file_path(str(path))))
  buf = hb.Buffer()
  buf.add_str(text)
  buf.guess_segment_properties()
  hb.shape(font, buf, {})
  tt = TTFont(str(path))
  order = tt.getGlyphOrder()
  out, x = [], 0
  for info, pos in zip(buf.glyph_infos, buf.glyph_positions):
    out.append((order[info.codepoint], x + pos.x_offset, pos.y_offset))
    x += pos.x_advance
  return tt, out

def contours(tt, name, dx, dy, scale):
  """Returns a glyph's contours, scaled and moved.

  Font units are y-up; the result is y-down, as SVG is.
  """
  rec = RecordingPen()
  tt.getGlyphSet()[name].draw(
      TransformPen(rec, (scale, 0, 0, -scale, dx, dy)))
  parts, cur = [], []
  for op, args in rec.value:
    cur.append((op, args))
    if op in ("closePath", "endPath"):
      parts.append(Contour(cur))
      cur = []
  if cur:
    parts.append(Contour(cur))
  return parts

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

def wordmark(script, size=100.0):
  """Returns the contours of "einheit" in the script font."""
  tt, glyphs = shape(script, "einheit")
  scale = size / tt["head"].unitsPerEm
  out = []
  for name, x, y in glyphs:
    out.extend(contours(tt, name, x * scale, -y * scale, scale))
  return out

def the_f(serif, origin_x, baseline, size):
  """Returns the f's contours, its origin at (origin_x, baseline)."""
  tt = TTFont(str(serif))
  name = tt.getBestCmap()[ord("f")]
  return contours(tt, name, origin_x, baseline,
                  size / tt["head"].unitsPerEm)

def svg(view, paths, width=None):
  """Returns an SVG document of (contours, fill) in a view box."""
  x0, y0, x1, y1 = view
  vw, vh = x1 - x0, y1 - y0
  size = (f' width="{width}" height="{width * vh / vw:.1f}"'
          if width else "")
  body = "".join(f'<path fill="{fill}" d="{path_d(parts)}"/>'
                 for parts, fill in paths)
  return (f'<svg xmlns="http://www.w3.org/2000/svg" '
          f'viewBox="{number(x0)} {number(y0)} {number(vw)} '
          f'{number(vh)}"{size}>{body}</svg>\n')

def pad(box, by):
  """Returns box grown by `by` on every side."""
  return (box[0] - by, box[1] - by, box[2] + by, box[3] + by)

def lockup_f(serif, word_box, dx=0.05, dy=0.06):
  """Returns the f's contours placed after the wordmark.

  As on the approved board: the f 150 px beside a 140 px wordmark,
  0.145 em plus dx after it, its baseline dy em below where CSS's line
  box put it.
  """
  word_h = word_box[3] - word_box[1]
  size = word_h * 150 / 140
  plex = TTFont(str(serif))
  asc = plex["hhea"].ascent / plex["head"].unitsPerEm
  desc = -plex["hhea"].descent / plex["head"].unitsPerEm
  above_bottom = 0.9 - ((0.9 - (asc + desc)) / 2 + asc)
  baseline = word_box[3] - above_bottom * size + dy * size
  return the_f(serif, word_box[2] + (0.145 + dx) * size, baseline, size)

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

def svgs(script, serif):
  """Returns {file name: SVG text} of every vector output."""
  word = wordmark(script)
  wb = bounds(word)
  margin = (wb[3] - wb[1]) * 0.06
  f_parts = lockup_f(serif, wb)
  whole = pad(bounds(word + f_parts), margin)
  out = {}
  for theme, ink, red in (("light", INK, RED), ("dark", PAPER, RED_DARK)):
    out[f"wordmark-{theme}.svg"] = svg(pad(wb, margin), [(word, ink)],
                                       width=600)
    out[f"lockup-{theme}.svg"] = svg(
        whole, [(word, ink), (f_parts, red)], width=700)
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

def build(script, serif, out, site_img=None):
  """Writes every output into out, and the site's into site_img."""
  out.mkdir(parents=True, exist_ok=True)
  for name, text in svgs(script, serif).items():
    (out / name).write_text(text)
  favicons(out)
  if site_img:
    install(out, site_img)

def main(argv=None):
  """Parses arguments and builds."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--script", type=pathlib.Path,
                  default=HERE / "fonts" / "DancingScript-Bold.otf")
  ap.add_argument("--serif", type=pathlib.Path,
                  default=HERE / "fonts" / "IBMPlexSerif-SemiBoldItalic.ttf")
  ap.add_argument("--out", type=pathlib.Path, default=HERE / "out")
  ap.add_argument("--site", type=pathlib.Path,
                  default=REPO / "site" / "static" / "img",
                  help="Where the website's copies go")
  ap.add_argument("--no-site", action="store_true",
                  help="Leave the website's copies alone")
  a = ap.parse_args(argv)
  build(a.script, a.serif, a.out, None if a.no_site else a.site)

if __name__ == "__main__":
  main()
