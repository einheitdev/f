# einheit brand

einheit's logo, icon and favicons, generated from font outlines by [logo.py](logo.py). Every output is outlines only: nothing needs the fonts installed to display it.

- **Wordmark**: "einheit" in Dancing Script Bold, with the font's own i-dots, shaped by HarfBuzz.
- **Lockup**: the wordmark and the f, IBM Plex Serif SemiBold Italic, in signal red.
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
| `fonts/` | the two fonts, each with its licence |

`logo.py` also copies the files the website uses into `site/static/img/` (named in `SITE_FILES`). The Helm chart's icon (`deploy/helm/f/Chart.yaml`) is `out/icon-light.svg` on `master`.

## Rebuilding

Python 3.11 or later, `rsvg-convert` (Debian: `librsvg2-bin`), and the packages in [requirements.txt](requirements.txt):

```
python3 -m venv /tmp/brand-venv
/tmp/brand-venv/bin/pip install -r brand/requirements.txt
/tmp/brand-venv/bin/python brand/logo.py
/tmp/brand-venv/bin/python -m pytest -q brand
```

Run from the repository's root. It rewrites `out/` and the website's copies; commit both. The test fails when either is stale, so a change to `logo.py` without a rebuild does not pass.

To redraw the wordmark, change `wordmark()` (or point `--script` at another font: `python logo.py --help`) and rebuild. The lockup places the f from the wordmark's outline box, so a new wordmark keeps the f's size and spacing. A hand-drawn wordmark as an SVG can replace `wordmark()`'s contours with the paths read by `fontTools.svgLib.path.parse_path`.

## Licences

The logo is einheit's. The fonts are under the SIL Open Font License 1.1, which allows redistributing them with the licence: Dancing Script ([fonts/DANCING-OFL.txt](fonts/DANCING-OFL.txt)) and IBM Plex Serif ([fonts/PLEX-OFL.txt](fonts/PLEX-OFL.txt)). The outlines in `out/` are drawn from them.
