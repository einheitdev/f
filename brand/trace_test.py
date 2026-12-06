"""brand/trace.py: the prototype's letters are found, cropped and
traced, and the committed wordmark is the trace of the prototype."""
import pathlib
import sys
import xml.etree.ElementTree as ET

import pytest

pytest.importorskip("potrace")
pytest.importorskip("numpy")

from PIL import Image, ImageDraw  # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import trace  # noqa: E402  pylint: disable=wrong-import-position

NS = "{http://www.w3.org/2000/svg}"

def letter():
  """A light square on black, 20 px, at (30, 10) of an 80 x 40 image."""
  im = Image.new("L", (80, 40), 0)
  ImageDraw.Draw(im).rectangle((30, 10, 49, 29), fill=235)
  return im

def test_bitmap_crops_to_the_letters_with_the_pad():
  """The square and PAD pixels round it, at SCALE."""
  bm = trace.bitmap(letter(), scale=2, pad=3)
  assert bm.shape[0] == pytest.approx((20 + 2 * 3) * 2, abs=3)
  assert bm.shape[1] == pytest.approx((20 + 2 * 3) * 2, abs=3)
  assert bm[bm.shape[0] // 2, bm.shape[1] // 2]
  assert not bm[0, 0]

def test_trace_draws_the_square():
  """One closed path the size of the square, in the image's pixels."""
  root = ET.fromstring(trace.trace(letter(), scale=2))
  w, h = map(float, root.get("viewBox").split()[2:])
  assert w == pytest.approx(20 + 2 * trace.PAD, abs=1.5)
  assert h == pytest.approx(20 + 2 * trace.PAD, abs=1.5)
  d = root.find(NS + "path").get("d")
  assert d.startswith("M") and d.endswith("Z")

def test_the_committed_wordmark_is_the_trace():
  """source/wordmark.svg is what trace.py makes of the prototype now."""
  with Image.open(trace.HERE / "source" / "einheit-prototype.jpg") as im:
    assert trace.trace(im) == (
        trace.HERE / "source" / "wordmark.svg").read_text()
