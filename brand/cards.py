"""Builds einheit.dev's social cards: the default and one per blog post.

A card is 1200 x 630, paper and ink: the post's title in IBM Plex Sans
beside a field of glyph-built cubes in the site's motif (glyph clouds
on a lattice, as site/src/components/packets/glyph.ts draws them), the
lockup at the foot. The default card has the lockup, the tagline and a
larger field. Every field is deterministic: a post's is seeded by its
slug, so a rebuild draws the same card. Text and glyphs are outlines
from the site's own fonts (site/static/fonts, WOFF2), so nothing needs
the fonts installed; rsvg-convert rasterises them.

  python3 brand/cards.py

writes brand/out/cards/ (the SVGs) and the PNGs the site serves:
site/static/img/og-default.png, and for each post in site/blog/
site/static/img/blog/<slug>.png and <slug>-dark.png, light for the
og:image. brand/README.md has the setup.
"""
import argparse
import math
import pathlib
import random
import re
import subprocess
import zlib

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
FONTS = REPO / "site" / "static" / "fonts"
BLOG = REPO / "site" / "blog"
SITE_IMG = REPO / "site" / "static" / "img"

W, H = 1200, 630
MARGIN = 72

# The site's palette (site/src/css/custom.css) for each theme.
THEMES = {
    "light": {"paper": "#f6f6f3", "ink": "#111111", "muted": "#5a5a57",
              "red": "#e0312b"},
    "dark": {"paper": "#111111", "ink": "#f2f1ec", "muted": "#8f8e88",
             "red": "#ff5a4e"},
}

TAGLINE = "Network policy you can test before it runs"

# The density ramp, lightest to densest, as glyph.ts has it.
RAMP = "·:+×*#"
INSIDE, SIDE, TOP, EDGE = 0, 1, 2, 3
WEIGHT = (0.04, 0.3, 0.42, 0.98)

# The view: turned a little off the corner (the site's fields sway
# about it), so the lattice's columns along x and z do not coincide,
# and tilted to look down; where x, y (up) and z fall on screen.
VIEW, TILT = 0.62, math.pi / 6
ISO_X = (math.cos(VIEW), math.sin(VIEW) * math.sin(TILT))
ISO_Y = (0.0, -math.cos(TILT))
ISO_Z = (math.sin(VIEW), -math.cos(VIEW) * math.sin(TILT))

def num(v):
  """Returns v for SVG: two decimals, no trailing zeros."""
  s = f"{v:.2f}".rstrip("0").rstrip(".")
  return "0" if s in ("-0", "") else s

def hex_rgb(c):
  """Returns (r, g, b) of #rrggbb."""
  return tuple(int(c[i:i + 2], 16) for i in (1, 3, 5))

def mix(a, b, u):
  """Returns #rrggbb from a towards b by u."""
  ra, rb = hex_rgb(a), hex_rgb(b)
  return "#" + "".join(f"{round(x + (y - x) * u):02x}"
                       for x, y in zip(ra, rb))

class Face:
  """A font's outlines and advances, with its pair kerning."""

  def __init__(self, path):
    """Loads the font at path (TTF or WOFF2)."""
    self.tt = TTFont(str(path))
    self.upm = self.tt["head"].unitsPerEm
    self.cmap = self.tt.getBestCmap()
    self.hmtx = self.tt["hmtx"]
    self.glyphs = self.tt.getGlyphSet()
    self.kerns = self._kerning()

  def _kerning(self):
    """Returns {(left, right): x advance} from the GPOS kern lookups,
    pair by pair (format 1) and class by class (format 2)."""
    out = {}
    if "GPOS" not in self.tt:
      return out
    gpos = self.tt["GPOS"].table
    index = set()
    for fr in gpos.FeatureList.FeatureRecord:
      if fr.FeatureTag == "kern":
        index.update(fr.Feature.LookupListIndex)
    pairs = []
    for i in sorted(index):
      for st in gpos.LookupList.Lookup[i].SubTable:
        if getattr(st, "ExtSubTable", None) is not None:
          st = st.ExtSubTable
        if getattr(st, "LookupType", 2) == 2:
          pairs.append(st)
    self._class_pairs = []
    for st in pairs:
      if st.Format == 1:
        for first, ps in zip(st.Coverage.glyphs, st.PairSet):
          for rec in ps.PairValueRecord:
            v = getattr(rec.Value1, "XAdvance", 0) if rec.Value1 else 0
            out.setdefault((first, rec.SecondGlyph), v)
      elif st.Format == 2:
        self._class_pairs.append(st)
    return out

  def kern(self, left, right):
    """The kerning between two glyph names, in font units."""
    if (left, right) in self.kerns:
      return self.kerns[(left, right)]
    for st in self._class_pairs:
      if left not in st.Coverage.glyphs:
        continue
      c1 = st.ClassDef1.classDefs.get(left, 0)
      c2 = st.ClassDef2.classDefs.get(right, 0)
      rec = st.Class1Record[c1].Class2Record[c2]
      v = getattr(rec.Value1, "XAdvance", 0) if rec.Value1 else 0
      if v:
        return v
    return 0

  def names(self, text):
    """The glyph names of text (unknown characters as .notdef)."""
    return [self.cmap.get(ord(ch), ".notdef") for ch in text]

  def width(self, text, size, tracking=0.0):
    """The advance of text at size px, tracking in ems per glyph."""
    names = self.names(text)
    u = 0
    for i, n in enumerate(names):
      u += self.hmtx[n][0]
      if i + 1 < len(names):
        u += self.kern(n, names[i + 1])
    return u * size / self.upm + tracking * size * max(0, len(names) - 1)

  def path(self, text, x, y, size, tracking=0.0):
    """SVG path data of text with its baseline's left end at (x, y)."""
    pen = SVGPathPen(self.glyphs, ntos=num)
    k = size / self.upm
    names = self.names(text)
    for i, n in enumerate(names):
      self.glyphs[n].draw(TransformPen(pen, (k, 0, 0, -k, x, y)))
      x += self.hmtx[n][0] * k + tracking * size
      if i + 1 < len(names):
        x += self.kern(n, names[i + 1]) * k
    return pen.getCommands()

def wrap(face, text, size, width, tracking=0.0):
  """Splits text into lines no wider than width, at spaces."""
  lines, cur = [], ""
  for word in text.split():
    trial = f"{cur} {word}".strip()
    if cur and face.width(trial, size, tracking) > width:
      lines.append(cur)
      cur = word
    else:
      cur = trial
  if cur:
    lines.append(cur)
  return lines

def lattice(sx, sy, sz, g):
  """Points through a box centred on the origin, as glyph.ts samples
  it: [(x, y, z, kind)], its shell and one in three inside."""
  def steps(s):
    return 0 if s < g else max(1, round(s / g))
  nx, ny, nz = steps(sx), steps(sy), steps(sz)

  def at(k, n, s):
    return 0.0 if n == 0 else -s / 2 + s * k / n

  def edge(k, n):
    return 1 if n == 0 or k in (0, n) else 0

  out = []
  for i in range(nx + 1):
    for j in range(ny + 1):
      for k in range(nz + 1):
        ex, ey, ez = edge(i, nx), edge(j, ny), edge(k, nz)
        on = ((ex if nx else 0) + (ey if ny else 0) + (ez if nz else 0)
              + (0 if nx and ny and nz else 1))
        if on >= 2:
          kind = EDGE
        elif on == 1:
          kind = TOP if ey and (ny == 0 or j == ny) else SIDE
        elif (i + j + k) % 3 == 0:
          kind = INSIDE
        else:
          continue
        out.append((at(i, nx, sx), at(j, ny, sy), at(k, nz, sz), kind))
  return out

def level(kind, near):
  """The ramp index for a point, as glyph.ts level() picks it."""
  w = WEIGHT[kind] * 0.78 + near * 0.22
  return min(len(RAMP) - 1, max(0, math.floor(w * len(RAMP))))

def iso(x, y, z):
  """Screen offset (units) of a world point under the view."""
  return (x * ISO_X[0] + y * ISO_Y[0] + z * ISO_Z[0],
          x * ISO_X[1] + y * ISO_Y[1] + z * ISO_Z[1])

def field(seed, cols=4, rows=4, count=6):
  """A deterministic arrangement for a seed: cubes on a grid, some
  stacked, and a route between two of them with its packets.

  Returns ([(x, z, height)], (from, to), [(u, red)]).
  """
  r = random.Random(seed)
  cells = [(c, k) for c in range(cols) for k in range(rows)]
  picked = []
  while len(picked) < count:
    cell = cells[int(r.random() * len(cells))]
    if cell not in picked:
      picked.append(cell)
  cubes = [(c - (cols - 1) / 2, k - (rows - 1) / 2,
            2 if r.random() < 0.3 else 1) for c, k in picked]
  a = int(r.random() * count)
  b = (a + 1 + int(r.random() * (count - 1))) % count
  packets = [(0.2 + 0.18 * i + r.random() * 0.06, i == 2)
             for i in range(4)]
  return cubes, (a, b), packets

def field_svg(seed, theme, cx, cy, unit, glyph_px, mono, count=6):
  """SVG of a field centred at (cx, cy): glyph cubes, a dotted route
  and packets, the far side faded towards the paper."""
  t = THEMES[theme]
  cubes, (a, b), packets = field(seed, count=count)
  side = 0.62
  g = side / 4
  items = []
  for x, z, h in cubes:
    hy = side * h + 0.18 * (h - 1)
    for px, py, pz, kind in lattice(side, hy, side, g):
      items.append((x + px, hy / 2 + py, z + pz, kind))
  depth = [p[0] - p[2] + p[1] * 0.5 for p in items]
  lo, hi = min(depth), max(depth)
  parts = []
  order = sorted(range(len(items)), key=lambda i: depth[i])
  for i in order:
    x, y, z, kind = items[i]
    near = (depth[i] - lo) / (hi - lo or 1)
    sx, sy = iso(x, y, z)
    colour = mix(t["ink"], t["paper"], 0.62 * (1 - near))
    parts.append(f'<use href="#g{level(kind, near)}" x="{num(cx + sx * unit)}"'
                 f' y="{num(cy + sy * unit)}" fill="{colour}"/>')
  # The floor: a faint grid of dots under the cubes.
  floor = []
  for i in range(-9, 10):
    for k in range(-9, 10):
      sx, sy = iso(i * 0.25, -0.02, k * 0.25)
      floor.append(f'<rect x="{num(cx + sx * unit - 1)}" '
                   f'y="{num(cy + sy * unit - 1)}" width="2" height="2"/>')
  # The route: dots on the floor between two cubes, and its packets,
  # over everything.
  (ax, az, _), (bx, bz, _) = cubes[a], cubes[b]
  route = []
  for k in range(1, 24):
    u = k / 24
    sx, sy = iso(ax + (bx - ax) * u, 0, az + (bz - az) * u)
    route.append(f'<use href="#g0" x="{num(cx + sx * unit)}" '
                 f'y="{num(cy + sy * unit)}" fill="{t["muted"]}"/>')
  sq = glyph_px * 0.85
  for u, red in packets:
    sx, sy = iso(ax + (bx - ax) * u, 0.12, az + (bz - az) * u)
    route.append(f'<rect x="{num(cx + sx * unit - sq / 2)}" '
                 f'y="{num(cy + sy * unit - sq / 2)}" width="{num(sq)}" '
                 f'height="{num(sq)}" '
                 f'fill="{t["red"] if red else t["ink"]}"/>')
  return (f'<g fill="{t["ink"]}" opacity="0.2">{"".join(floor)}</g>'
          + "".join(parts) + "".join(route))

def glyph_defs(mono, px):
  """<defs> with each ramp glyph as a path centred on the origin."""
  out = []
  for i, ch in enumerate(RAMP):
    w = mono.width(ch, px)
    out.append(f'<path id="g{i}" d="{mono.path(ch, -w / 2, px * 0.36, px)}"/>')
  return "<defs>" + "".join(out) + "</defs>"

def lockup(theme, x, y, height):
  """The lockup SVG (brand/out) nested at (x, y), height px tall."""
  text = (HERE / "out" / f"lockup-{theme}.svg").read_text()
  view = re.search(r'viewBox="([^"]+)"', text).group(1)
  vw, vh = map(float, view.split()[2:])
  inner = text[text.index(">") + 1:text.rindex("</svg>")]
  width = height * vw / vh
  return (f'<svg x="{num(x)}" y="{num(y)}" width="{num(width)}" '
          f'height="{num(height)}" viewBox="{view}">{inner}</svg>')

class Fonts:
  """The faces a card uses, from the site's copies."""

  def __init__(self, fonts=FONTS):
    """Loads Plex Sans 500 and Plex Mono 400 and 500."""
    self.sans = Face(fonts / "IBMPlexSans-500-normal.woff2")
    self.mono = Face(fonts / "IBMPlexMono-400-normal.woff2")
    self.mono_mid = Face(fonts / "IBMPlexMono-500-normal.woff2")

def frame(theme, body):
  """A whole card's SVG document around body."""
  t = THEMES[theme]
  return (f'<svg xmlns="http://www.w3.org/2000/svg" '
          f'xmlns:xlink="http://www.w3.org/1999/xlink" '
          f'viewBox="0 0 {W} {H}" width="{W}" height="{H}">'
          f'<rect width="{W}" height="{H}" fill="{t["paper"]}"/>'
          f'{body}</svg>\n')

def post_card(fonts, title, date, slug, theme):
  """The SVG of a post's card: label, title, lockup, field."""
  t = THEMES[theme]
  glyph_px = 12
  body = [glyph_defs(fonts.mono_mid, glyph_px)]
  body.append(field_svg(zlib.crc32(slug.encode()), theme, 930, 330, 104,
                        glyph_px, fonts.mono_mid))
  label = f"einheit.dev/blog  {date}"
  body.append(f'<path fill="{t["muted"]}" '
              f'd="{fonts.mono.path(label, MARGIN, MARGIN + 18, 20)}"/>')
  body.append(f'<rect x="{MARGIN}" y="{MARGIN + 38}" width="40" height="3" '
              f'fill="{t["red"]}"/>')
  size, tracking = 54, -0.015
  lines = wrap(fonts.sans, title, size, 620, tracking)
  while len(lines) > 5 and size > 36:
    size -= 4
    lines = wrap(fonts.sans, title, size, 620, tracking)
  y = MARGIN + 38 + 30 + size
  for line in lines:
    body.append(f'<path fill="{t["ink"]}" '
                f'd="{fonts.sans.path(line, MARGIN, y, size, tracking)}"/>')
    y += size * 1.14
  body.append(lockup(theme, MARGIN - 6, H - MARGIN - 50, 50))
  return frame(theme, "".join(body))

def default_card(fonts, theme="light"):
  """The SVG of the site's default card: lockup, tagline, field."""
  t = THEMES[theme]
  glyph_px = 13
  body = [glyph_defs(fonts.mono_mid, glyph_px)]
  body.append(field_svg(0xE1F, theme, 900, 330, 104, glyph_px,
                        fonts.mono_mid, count=7))
  body.append(lockup(theme, MARGIN - 8, 170, 104))
  size, tracking = 40, -0.01
  y = 350
  for line in wrap(fonts.sans, TAGLINE, size, 520, tracking):
    body.append(f'<path fill="{t["ink"]}" '
                f'd="{fonts.sans.path(line, MARGIN, y, size, tracking)}"/>')
    y += size * 1.2
  body.append(f'<rect x="{MARGIN}" y="{H - MARGIN - 34}" width="40" '
              f'height="3" fill="{t["red"]}"/>')
  body.append(f'<path fill="{t["muted"]}" '
              f'd="{fonts.mono.path("einheit.dev", MARGIN, H - MARGIN, 22)}"/>')
  return frame(theme, "".join(body))

def posts(blog=BLOG):
  """Every post in blog/: [(slug, title, date)], drafts included."""
  out = []
  for f in sorted(blog.glob("*/index.md*")) + sorted(blog.glob("*.md*")):
    m = re.match(r"(\d{4}-\d{2}-\d{2})-(.+?)(?:\.mdx?)?$",
                 f.parent.name if f.stem == "index" else f.name)
    if not m:
      continue
    front = re.match(r"---\n(.*?)\n---", f.read_text(), re.S)
    fm = front.group(1) if front else ""

    def field_of(k, fm=fm):
      v = re.search(rf"^{k}:\s*(.*)$", fm, re.M)
      return v.group(1).strip().strip('"') if v else ""

    out.append((field_of("slug") or m.group(2), field_of("title"),
                m.group(1)))
  return out

def svgs(fonts=None, blog=BLOG):
  """Returns {file name: SVG text} of every card."""
  fonts = fonts or Fonts()
  out = {"og-default.svg": default_card(fonts)}
  for slug, title, date in posts(blog):
    for theme in THEMES:
      suffix = "" if theme == "light" else "-dark"
      out[f"blog-{slug}{suffix}.svg"] = post_card(fonts, title, date, slug,
                                                  theme)
  return out

def site_name(name):
  """The site's path (under static/img) of a card's PNG."""
  if name.startswith("blog-"):
    return "blog/" + name[len("blog-"):-len(".svg")] + ".png"
  return name[:-len(".svg")] + ".png"

def build(out, site_img=None, run=subprocess.run):
  """Writes the SVGs into out and their PNGs into site_img."""
  out.mkdir(parents=True, exist_ok=True)
  for name, text in svgs().items():
    (out / name).write_text(text)
    if site_img:
      dst = site_img / site_name(name)
      dst.parent.mkdir(parents=True, exist_ok=True)
      run(["rsvg-convert", "-w", str(W), "-h", str(H), "-o", str(dst),
           str(out / name)], check=True)

def main(argv=None):
  """Parses arguments and builds."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--out", type=pathlib.Path, default=HERE / "out" / "cards")
  ap.add_argument("--site", type=pathlib.Path, default=SITE_IMG)
  ap.add_argument("--no-site", action="store_true")
  a = ap.parse_args(argv)
  build(a.out, None if a.no_site else a.site)

if __name__ == "__main__":
  main()
