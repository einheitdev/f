"""brand/cards.py: every card is a valid 1200 x 630 SVG, a post's is
the same on every build and differs from another post's, titles wrap
inside the card, and the committed cards and PNGs are current."""
import pathlib
import struct
import sys
import xml.etree.ElementTree as ET

import pytest

pytest.importorskip("brotli")

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cards  # noqa: E402  pylint: disable=wrong-import-position

NS = "{http://www.w3.org/2000/svg}"

@pytest.fixture(scope="module", name="fonts")
def fixture_fonts():
  """The site's fonts, loaded once."""
  return cards.Fonts()

@pytest.fixture(scope="module", name="outputs")
def fixture_outputs(fonts):
  """Every card the script makes, as {name: SVG text}."""
  return cards.svgs(fonts)

def test_a_default_card_and_two_per_post(outputs):
  """og-default, and each post light and dark."""
  assert "og-default.svg" in outputs
  for slug, title, date in cards.posts():
    assert title and len(date) == 10
    assert f"blog-{slug}.svg" in outputs
    assert f"blog-{slug}-dark.svg" in outputs

def test_every_card_is_a_valid_svg_of_the_card_size(outputs):
  """Parses, 1200 x 630, on the theme's paper."""
  for name, text in outputs.items():
    root = ET.fromstring(text)
    assert root.get("viewBox") == f"0 0 {cards.W} {cards.H}", name
    paper = root.find(NS + "rect").get("fill")
    theme = "dark" if name.endswith("-dark.svg") else "light"
    assert paper == cards.THEMES[theme]["paper"], name

def test_a_field_is_the_same_for_a_seed_and_differs_between(fonts):
  """Seeded by the slug: stable, and another post looks different."""
  a = cards.post_card(fonts, "A title", "2026-01-01", "one", "light")
  b = cards.post_card(fonts, "A title", "2026-01-01", "one", "light")
  c = cards.post_card(fonts, "A title", "2026-01-01", "two", "light")
  assert a == b
  assert a != c

def test_a_long_title_wraps_inside_the_card(fonts):
  """No line wider than the text column, at most five lines."""
  title = "A much longer title than any post should have " * 3
  lines = cards.wrap(fonts.sans, title, 54, 620)
  assert len(lines) > 2
  for line in lines:
    assert fonts.sans.width(line, 54) <= 620
  card = cards.post_card(fonts, title, "2026-01-01", "long", "light")
  ET.fromstring(card)

def test_kerning_is_read(fonts):
  """Plex Sans kerns some pair, so the titles are set as the site
  sets them, not glyph by glyph."""
  assert fonts.sans.kerns or fonts.sans._class_pairs  # noqa: SLF001

def test_the_lattice_matches_the_site(fonts):
  """The same shell and see-through inside as glyph.ts lattice()."""
  pts = cards.lattice(1, 1, 1, 0.25)
  kinds = [p[3] for p in pts]
  assert kinds.count(cards.EDGE) == 8 + 12 * 3
  assert kinds.count(cards.TOP) == 9
  assert kinds.count(cards.SIDE) == 5 * 9
  assert kinds.count(cards.INSIDE) == 9
  assert fonts.mono_mid.names(cards.RAMP)[0] != ".notdef"

def png_size(path):
  """(width, height) from a PNG's header."""
  with open(path, "rb") as f:
    head = f.read(24)
  return struct.unpack(">II", head[16:24])

def test_the_committed_cards_are_current(outputs):
  """brand/out/cards holds what the script makes now, and the site has
  a PNG of each, 1200 x 630: rerun cards.py after changing it or a
  post's title."""
  for name, text in outputs.items():
    assert (cards.HERE / "out" / "cards" / name).read_text() == text, name
    png = cards.SITE_IMG / cards.site_name(name)
    assert png_size(png) == (cards.W, cards.H), png
