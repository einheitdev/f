"""brand/logo.py: the outputs are valid SVG, the f's crossbar is level
with the t's, the icon's f is centred, and the website's copies are the
current outputs."""
import filecmp
import io
import pathlib
import sys
import xml.etree.ElementTree as ET

import pytest

pytest.importorskip("numpy")

from fontTools.pens.boundsPen import BoundsPen  # noqa: E402
from fontTools.svgLib.path import parse_path  # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import logo  # noqa: E402

NS = "{http://www.w3.org/2000/svg}"

@pytest.fixture(scope="module", name="outputs")
def fixture_outputs():
  """Every SVG the script makes, as {name: text}."""
  return logo.svgs()

def path_bounds(d):
  """The (xmin, ymin, xmax, ymax) of SVG path data."""
  pen = BoundsPen(None)
  parse_path(d, pen)
  return pen.bounds

def test_number():
  """Two decimals at most, no trailing zeros, no negative zero."""
  assert logo.number(1.0) == "1"
  assert logo.number(1.236) == "1.24"
  assert logo.number(-0.001) == "0"
  assert logo.number(-12.5) == "-12.5"

def test_every_output_is_valid_svg(outputs):
  """Each parses as XML, is an <svg> with a view box, and every path's
  data parses and draws something."""
  assert set(outputs) == {
      "wordmark-light.svg", "wordmark-dark.svg", "lockup-light.svg",
      "lockup-dark.svg", "icon-light.svg", "icon-dark.svg",
      "icon-square.svg"}
  for name, text in outputs.items():
    root = ET.fromstring(text)
    assert root.tag == NS + "svg", name
    assert len(root.get("viewBox").split()) == 4, name
    paths = root.findall(NS + "path")
    assert paths, name
    for p in paths:
      assert path_bounds(p.get("d")) is not None, name

def contours_of(d):
  """The contours of SVG path data."""
  rec = logo.RecordingPen()
  parse_path(d, rec)
  return logo.split(rec)

@pytest.mark.parametrize("theme", ["light", "dark"])
def test_the_crossbars_are_level(outputs, theme):
  """In the lockup as drawn, the centre of the f's crossbar is level
  with the centre of the t's to within half a pixel at its size."""
  root = ET.fromstring(outputs[f"lockup-{theme}.svg"])
  word, f = (contours_of(p.get("d")) for p in root.findall(NS + "path"))
  px = float(root.get("width")) / float(root.get("viewBox").split()[2])
  t_y = logo.t_bar(word)
  f_y = logo.bar_centre(f)
  assert abs(t_y - f_y) * px <= 0.5
  # And measured at 4x the drawn size too, a quarter pixel.
  assert abs(t_y - f_y) <= 1 / logo.RASTER

def test_the_f_follows_the_wordmark(outputs):
  """F_SIZE of the wordmark's height, F_GAP ems after it."""
  word = logo.wordmark()
  wb = logo.bounds(word)
  size = (wb[3] - wb[1]) * logo.F_SIZE
  f = logo.lockup_f(logo.SERIF, word)
  origin = logo.the_f(logo.SERIF, 0, 0, size)
  dx = logo.bounds(f)[0] - logo.bounds(origin)[0]
  assert dx == pytest.approx(wb[2] + logo.F_GAP * size, abs=0.01)
  assert "lockup-light.svg" in outputs

def test_the_lockup_is_inside_its_view_box(outputs):
  """Nothing of the wordmark or the f is cut off."""
  for name in ("lockup-light.svg", "wordmark-dark.svg"):
    root = ET.fromstring(outputs[name])
    x, y, w, h = map(float, root.get("viewBox").split())
    for p in root.findall(NS + "path"):
      b = path_bounds(p.get("d"))
      assert x <= b[0] and b[2] <= x + w, name
      assert y <= b[1] and b[3] <= y + h, name

@pytest.mark.parametrize("name", ["icon-light.svg", "icon-dark.svg",
                                  "icon-square.svg"])
def test_the_icon_f_is_centred(outputs, name):
  """The f's outline box is centred on the square to within 0.5 of
  512, and takes ICON_FILL of its height."""
  root = ET.fromstring(outputs[name])
  xmin, ymin, xmax, ymax = path_bounds(root.find(NS + "path").get("d"))
  half = logo.ICON_SIDE / 2
  assert (xmin + xmax) / 2 == pytest.approx(half, abs=0.5)
  assert (ymin + ymax) / 2 == pytest.approx(half, abs=0.5)
  assert ymax - ymin == pytest.approx(
      logo.ICON_SIDE * logo.ICON_FILL, abs=0.5)

def test_the_icon_corner_radius(outputs):
  """8.6% of the side, except the apple-touch source, which is square."""
  rect = ET.fromstring(outputs["icon-light.svg"]).find(NS + "rect")
  assert int(rect.get("rx")) / logo.ICON_SIDE == pytest.approx(
      0.086, abs=0.001)
  square = ET.fromstring(outputs["icon-square.svg"]).find(NS + "rect")
  assert square.get("rx") == "0"

def test_the_committed_outputs_are_current(outputs):
  """brand/out holds what the script makes now, and the website's
  copies are the same files: rerun logo.py after changing it."""
  for name, text in outputs.items():
    assert (logo.HERE / "out" / name).read_text() == text, name
  site = logo.REPO / "site" / "static" / "img"
  for src, dst in logo.SITE_FILES.items():
    assert filecmp.cmp(logo.HERE / "out" / src, site / dst,
                       shallow=False), dst

def test_favicons_asks_rsvg_for_each_size(tmp_path):
  """Each PNG at its size, from the rounded or the square icon, and an
  .ico holding 16, 32 and 48."""
  from PIL import Image  # pylint: disable=import-outside-toplevel
  calls = []

  def run(cmd, check, capture_output):
    """Stands in for rsvg-convert: a blank PNG of the asked size."""
    assert check and capture_output
    calls.append((cmd[2], pathlib.Path(cmd[-1]).name))
    buf = io.BytesIO()
    Image.new("RGBA", (int(cmd[2]),) * 2).save(buf, format="PNG")
    return type("Done", (), {"stdout": buf.getvalue()})

  logo.favicons(tmp_path, run=run)
  assert ("180", "icon-square.svg") in calls
  assert ("16", "icon-light.svg") in calls
  for name, px, _ in logo.PNGS:
    assert Image.open(tmp_path / name).size == (px, px)
  ico = Image.open(tmp_path / "favicon.ico")
  assert {s[0] for s in ico.info["sizes"]} == set(logo.ICO_SIZES)
