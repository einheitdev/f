"""Traces the hand-made wordmark prototype into an SVG of outlines.

The prototype is a raster image of light letters on black
(source/einheit-prototype.jpg). It is upscaled, softened a little,
thresholded and traced with potrace into one path, written as
source/wordmark.svg in the prototype's pixels, which logo.py reads.

  python3 brand/trace.py

The trace is a separate step so that building the logo does not need
potrace: rerun it only when the prototype changes, and commit its
output. brand/README.md has the setup.
"""
import argparse
import pathlib

import numpy as np
import potrace
from PIL import Image, ImageFilter

HERE = pathlib.Path(__file__).resolve().parent

# How much the prototype is upscaled before tracing, for smoother curves.
SCALE = 3
# The grey level (0 to 255) above which a pixel is part of a letter.
THRESHOLD = 128
# Margin kept around the letters, in the prototype's pixels.
PAD = 4
# Specks smaller than this many prototype pixels are dropped.
TURD = 8

def bitmap(image, scale=SCALE, threshold=THRESHOLD, pad=PAD):
  """Returns the letters of a PIL image as a boolean array.

  Upscaled by scale, softened, thresholded and cropped to the letters
  with pad (in the image's pixels) on every side.
  """
  im = image.convert("L")
  im = im.resize((im.width * scale, im.height * scale), Image.LANCZOS)
  im = im.filter(ImageFilter.GaussianBlur(scale * 0.6))
  a = np.asarray(im) > threshold
  ys, xs = np.nonzero(a)
  margin = pad * scale
  y0, y1 = max(0, ys.min() - margin), ys.max() + margin
  x0, x1 = max(0, xs.min() - margin), xs.max() + margin
  return a[y0:y1 + 1, x0:x1 + 1]

def path_d(plist, scale=SCALE):
  """Returns SVG path data of a potrace path list, in image pixels."""
  out = []
  f = 1.0 / scale

  def pt(p):
    """One point as "x y", two decimals."""
    return f"{p.x * f:.2f} {p.y * f:.2f}"

  for curve in plist:
    out.append(f"M{pt(curve.start_point)}")
    for seg in curve.segments:
      if seg.is_corner:
        out.append(f"L{pt(seg.c)}L{pt(seg.end_point)}")
      else:
        out.append(f"C{pt(seg.c1)} {pt(seg.c2)} {pt(seg.end_point)}")
    out.append("Z")
  return "".join(out)

def trace(image, scale=SCALE, threshold=THRESHOLD, fill="#111111"):
  """Returns the SVG document of the letters of a PIL image."""
  bm = bitmap(image, scale, threshold)
  plist = potrace.Bitmap(~bm).trace(
      turdsize=TURD * scale ** 2, alphamax=1.0, opticurve=True,
      opttolerance=0.3)
  h, w = bm.shape
  return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '
          f'{w / scale:.2f} {h / scale:.2f}">'
          f'<path fill="{fill}" fill-rule="evenodd" '
          f'd="{path_d(plist, scale)}"/></svg>\n')

def main(argv=None):
  """Parses arguments, traces, writes the SVG."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("src", type=pathlib.Path, nargs="?",
                  default=HERE / "source" / "einheit-prototype.jpg")
  ap.add_argument("out", type=pathlib.Path, nargs="?",
                  default=HERE / "source" / "wordmark.svg")
  ap.add_argument("--scale", type=int, default=SCALE)
  ap.add_argument("--threshold", type=int, default=THRESHOLD)
  a = ap.parse_args(argv)
  with Image.open(a.src) as im:
    a.out.write_text(trace(im, a.scale, a.threshold))

if __name__ == "__main__":
  main()
