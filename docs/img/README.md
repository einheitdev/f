# Charts

The charts in this directory are drawn by [make_charts.py](make_charts.py) in einheit's house style for plots, [plot_style.py](plot_style.py). Every plot einheit publishes uses that module, so that they read as one set. This note is the style: the rules, the palette, how to use the module and how to draw the charts again.

## Rules

- **The colours are the palette below, in its order.** On the paper it is the owner's palette, verbatim: do not adjust a value.
- **f is 1, the brand red**, always and only: `#e0312b` on the paper and `#ff5a4e` on the ink. Nothing else is ever red.
- **A named series takes the next colour and keeps it** wherever it appears: Cilium (and GKE's Dataplane V2, which is Cilium) is 2, the teal; Calico and kube-proxy 3, the steel blue; Netgate and pfSense 4, the amber. Add a name to `NAMED` in `plot_style.py` when a new one will come back.
- **Series without a name continue with 5, 6 and 7**: purple, sage, sand, in that order.
- **A reference or a baseline is a neutral**: 8, the charcoal, or 15, the taupe. It is a line to read the others against, not a competitor.
- **A second run of the same series is its colour's deeper companion**: 9 to 16 are the companions of 1 to 8, in order, so f's second run is 9, the coral, Cilium's 10, Calico's 11, Netgate's 12. The coral is used for nothing but f's second run, since it sits next to the brand red. Only past the sixteen (a third run, a colour from elsewhere) is a second run a computed tint.
- **A second run can instead be hatched, as a trial**: `repeat="hatch"` (`python3 docs/img/make_charts.py --repeat hatch`) draws it in the series' own colour at full strength under a fine diagonal hatch in the background's colour, so that a chart has no two tones of one colour. `repeat="tint"` is the colour paled towards the background. The charts in this directory are drawn with companions, the default.
- **Flat fills.** No outline around a bar, no hollow bars, no hatching (but see failures). Neighbouring bars are parted by a gap in the background's colour.
- **A failure or a drop is never red**, because red is f. It is drawn in the ink, hatched: `failure_style()`.
- **Quiet grid, labels in ink.** Every mark has its value beside it in the text colour, and a chart of several series has a legend in the order the series are drawn. Text is never in a series colour.
- **Light and dark.** Every chart is drawn twice, `<name>.png` on the paper and `<name>-dark.png` on the ink.
- **The einheit f lockup** sits bottom right on every chart, 1.3 in wide and 0.12 in from the corner, in a 0.6 in footer band the layout keeps free. A source note shares the band, on the left. Nothing else goes there.
- **IBM Plex Sans** for words and **IBM Plex Mono** for numbers.

## Palette

The paper column is the owner's palette, verbatim. The ink column is derived from it by `dark_hues()`: each colour is lightened in OKLCH, hue and chroma kept, only until it is 3 to 1 against `#111111` (4.5 to 1 for the two dark neutrals, which become light ones there), and the red is the identity's own dark red. Thirteen of the sixteen are already 3 to 1 on the ink and stay as they are.

| | | on the paper `#f6f6f3` | on the ink `#111111` | used for |
|---|---|---|---|---|
| 1 | brand red | `#e0312b` | `#ff5a4e` | f, always and only |
| 2 | muted teal | `#2a9d8f` | `#2a9d8f` | Cilium, Dataplane V2 |
| 3 | soft steel blue | `#4a6fa5` | `#4a6fa5` | Calico, kube-proxy |
| 4 | warm amber | `#e9a825` | `#e9a825` | Netgate, pfSense |
| 5 | dusty purple | `#7d6b9a` | `#7d6b9a` | the first series without a name |
| 6 | sage green | `#6b8e6b` | `#6b8e6b` | the second |
| 7 | warm sand | `#c4a484` | `#c4a484` | the third |
| 8 | charcoal | `#3d3d3a` | `#7c7c79` | a reference |
| 9 | deeper coral-red | `#c44d4a` | `#c44d4a` | f's second run, nothing else |
| 10 | deep teal | `#1f7a6e` | `#1f7a6e` | the second run of 2 |
| 11 | slate blue | `#5c7a9e` | `#5c7a9e` | of 3 |
| 12 | mustard | `#d4a017` | `#d4a017` | of 4 |
| 13 | mauve | `#8a6a8a` | `#8a6a8a` | of 5 |
| 14 | olive | `#7a8c5a` | `#7a8c5a` | of 6 |
| 15 | taupe | `#a89f91` | `#a89f91` | of 7, or a baseline |
| 16 | dark navy | `#2c3e50` | `#6a7e92` | of 8 |

The rest of a chart: text `#111111` and `#f2f1ec`, secondary text (axis labels, ticks, notes) `#5a5a57` and `#b5b4ae`, the axis line `#626260` and `#8f8e88`, the grid an eighth of the axis line's colour.

## What a colour-blind reader sees

The palette was chosen for its look. Measured with the dataviz validator's simulation (the smallest distance under protanopia, deuteranopia and tritanopia, in OKLab x 100, where 8 is a comfortable minimum), 33 of the 120 pairs are under 8 on the paper and 54 on the ink. What matters is which of them meet in one chart:

- **A colour and its companion are close, by design**, and for most of them to every reader: red and coral are 4.0 on the paper (6.1 with full colour vision) and 7.9 on the ink; steel blue and slate 4.1; amber and mustard 3.2; purple and mauve 2.7; sage and olive 2.3; sand and taupe 3.5; charcoal and navy 3.9. Only teal and deep teal are apart (10.5). A first and a second run are told apart by their order in the group and the legend, and by the value beside each bar, not by colour.
- **Among the first eight**, steel blue and purple are 2.0, teal and sage 5.0, teal and sand 7.0, purple and sage 7.4, amber and sand 7.6. On the ink the lifted charcoal is also near purple (3.0), sage (4.0) and teal (4.5), and the red is 4.5 from sage. So Calico next to the first unnamed series, or Cilium next to the second, leans on labels.
- **The red** is 8 or more from each of 2 to 8 on the paper (the sage is the nearest, 8.1); on the ink it is 4.5 from the sage, 6.4 from the charcoal and 6.8 from the sand.
- **In today's charts** the weak pairs that meet are red and coral (4.0 on the paper, 7.9 on the ink), coral and deep teal (6.1), and on the ink the red and the deep teal (6.9) and the red and the charcoal line (6.4); everything else is 9.6 or more.
- **Against the paper** amber (1.9 to 1), sand (2.2), mustard (2.2) and taupe (2.4) are below the 3 to 1 a mark should have; the others are 3.1 or more. The value in ink beside every bar is what keeps those legible, which is why it is a rule.

## Using the module

```python
import tempfile

import plot_style as ps
from plot_style import plt

with tempfile.TemporaryDirectory() as work:
  for theme in ps.themes(work):
    ps.apply(theme)
    fig, ax = plt.subplots(figsize=(11, 5), dpi=160)
    colours = ps.colors_for(["f", "Cilium", "somebody new"], theme)
    for y, (name, colour) in enumerate(colours.items()):
      ps.bars(ax, [y], [VALUES[name]], 0.4, colour, theme, label=name)
    ps.sign(fig, theme, "Where the numbers are from.")
    fig.tight_layout(rect=(0, ps.footer(fig.get_figheight()), 1, 1))
    fig.savefig(ps.chart_file("my-chart.png", theme))
```

- `themes(workdir)` gives the light and the dark `Theme` with the fonts registered; `apply(theme)` sets matplotlib's defaults.
- `color_for(name, theme)` is the colour of a named series (f, a competitor, a reference). `colors_for(names, theme)` colours a whole chart: named series get theirs, the others 5, 6 and 7 in order, and a fourth is refused. `cycle(theme)` is the bare list.
- `bars(..., repeat=how)` draws a second run in one of `REPEATS` (`repeat_style()` gives the fill).
- `companion(colour, theme)` is the colour of a second run: the deeper companion, or `tint(colour, theme)` where the palette has none. `failure_style(theme)` is how a failure is drawn. `grid_colour(theme)` is the hairline.
- `bars()` draws flat bars. `sign()` fills the footer, and `footer()` is the share of the figure the layout has to leave for it.

A script outside this directory puts it on `sys.path` first, as `make_charts.py` does for itself.

## Drawing the charts again

```sh
python3 docs/img/make_charts.py
python3 -m pytest tests/perf/test_make_charts.py tests/perf/test_plot_style.py
```

It needs matplotlib, fontTools and brotli for the fonts (DejaVu without them, with a line on stderr), and cairosvg or `rsvg-convert` for the lockup (no logo without either, with a line on stderr). The numbers are in the script and in `docs/perf-data/`. `fonts/` holds IBM Plex with its licence; `logo/` holds copies of `brand/out/lockup-light.svg` and `lockup-dark.svg` from [einheitdev/site](https://github.com/einheitdev/site), to be copied again when the logo changes.
