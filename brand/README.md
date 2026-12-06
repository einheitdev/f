# einheit brand

einheit's logo, icon and favicons, generated from outlines by [logo.py](logo.py). Every output is outlines only: nothing needs a font installed to display it.

- **Wordmark**: "einheit", drawn by hand. The prototype is [source/einheit-prototype.jpg](source/einheit-prototype.jpg) (light letters on black); [trace.py](trace.py) traces it into [source/wordmark.svg](source/wordmark.svg), which `logo.py` reads.
- **Lockup**: the wordmark and the f, IBM Plex Serif SemiBold Italic, in signal red. The f is 150/140 of the wordmark's height, its origin 0.165 em after the wordmark's right edge (`F_SIZE`, `F_GAP`), and its baseline is set so the centre of its crossbar is level with the centre of the t's crossbar. Both are measured from the rasterised outlines (`bar_centre()`: the band of rows at least 0.8 as wide as the widest, the t's taken at its right end, past the stem), so a redrawn wordmark realigns by itself; the test checks they agree within half a pixel.
- **Icon**: the f, centred by its outline's box, on a red square with an 8.6% corner radius.

## Colours

| | light | dark |
|---|---|---|
| ink, the wordmark | `#111111` | `#f2f1ec` |
| red, the f and the icon | `#e0312b` | `#ff5a4e` |
| the icon's f | `#ffffff` | `#111111` |

The website's full palette and type are in [site/src/css/custom.css](../site/src/css/custom.css).

## Files

| file | what it is |
|---|---|
| `out/lockup-light.svg`, `out/lockup-dark.svg` | wordmark and f, for light and dark backgrounds |
| `out/wordmark-light.svg`, `out/wordmark-dark.svg` | the wordmark alone |
| `out/icon-light.svg`, `out/icon-dark.svg` | the icon, 512 x 512 |
| `out/icon-square.svg` | the icon without rounded corners, the source of the apple-touch icon (iOS rounds it itself) |
| `out/favicon.ico` | 16, 32 and 48 px |
| `out/favicon-16.png`, `out/favicon-32.png`, `out/icon-192.png`, `out/icon-512.png` | PNG icons |
| `out/apple-touch-icon.png` | 180 px, square |
| `source/einheit-prototype.jpg` | the hand-made prototype of the wordmark |
| `source/wordmark.svg` | its trace, the wordmark's outlines |
| `out/cards/` | the social cards, by [cards.py](cards.py): `og-default.svg` and `blog-<slug>.svg` and `-dark.svg` per post |
| `fonts/` | IBM Plex Serif SemiBold Italic, for the f, with its licence |

`logo.py` also copies the files the website uses into `site/static/img/` (named in `SITE_FILES`). The Helm chart's icon (`deploy/helm/f/Chart.yaml`) is `out/icon-light.svg` on `master`.

## Social cards

[cards.py](cards.py) draws the cards a link to einheit.dev shows when it is shared (`og:image`), 1200 x 630, paper and ink: the default card (the lockup, the tagline and a field of glyph cubes) and, for each post in `site/blog/`, a card with its title and date beside a field seeded by its slug, so every post gets its own and a rebuild draws the same one. The fields are the site's motif: cubes sampled on a lattice and drawn as Plex Mono glyphs (`· : + × * #`), edges densest, faded with depth, a dotted route with its packets, one red. Text and glyphs are outlines from the site's own fonts in `site/static/fonts` (Plex Sans set with its kerning), so nothing needs them installed. It writes the SVGs to `out/cards/` and the PNGs the site serves: `site/static/img/og-default.png` (the site's `themeConfig.image`) and `site/static/img/blog/<slug>.png` and `<slug>-dark.png`. A post's front matter names its light card as `image:`, and the post shows both at its head with GitHub's `#gh-light-mode-only` and `#gh-dark-mode-only`. After adding a post or changing a title, run it and commit what it writes; the test fails when they are stale.

```
/tmp/brand-venv/bin/python brand/cards.py
```

## Rebuilding

Python 3.11 or later, `rsvg-convert` (Debian: `librsvg2-bin`), and the packages in [requirements.txt](requirements.txt):

```
python3 -m venv /tmp/brand-venv
/tmp/brand-venv/bin/pip install -r brand/requirements.txt
/tmp/brand-venv/bin/python brand/logo.py
/tmp/brand-venv/bin/python -m pytest -q brand
```

Run from the repository's root. It rewrites `out/` and the website's copies; commit both. The test fails when either is stale, so a change to `logo.py` without a rebuild does not pass.

Tracing is a separate step, so that building does not need potrace: only when the prototype changes, run

```
/tmp/brand-venv/bin/python brand/trace.py
```

which rewrites `source/wordmark.svg` from `source/einheit-prototype.jpg` (`--threshold` and `--scale` tune it), then rebuild with `logo.py` and commit all three. A wordmark drawn as an SVG can replace `source/wordmark.svg` directly (or be named with `logo.py --wordmark`): every path in it is read, in its own units, and the f is placed and aligned from its outlines.

## Licences

The logo and the wordmark's prototype are einheit's. IBM Plex Serif is under the SIL Open Font License 1.1, which allows redistributing it with the licence ([fonts/PLEX-OFL.txt](fonts/PLEX-OFL.txt)); the f's outlines in `out/` are drawn from it.
