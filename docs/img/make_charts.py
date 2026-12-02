#!/usr/bin/env python3
"""Draws the README's charts, dark theme, from measured rig numbers.

Run from anywhere: python3 docs/img/make_charts.py. Writes PNGs next to
this file. Every number here is quoted from the measurement it came from:
f.planning/rig-evidence/RFC2544_10G_2026-08-23.md and
ACL_SCALING_2026-08-23.md for f, Netgate's published pfSense Plus
datasheets for the appliances.
"""

import pathlib

import matplotlib

matplotlib.use("Agg")
# pylint: disable=wrong-import-position
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import ticker  # noqa: E402

OUT = pathlib.Path(__file__).resolve().parent

# Surface and inks: the validated dark steps (dataviz reference palette).
SURFACE = "#191919"
TEXT = "#efefef"
TEXT_2 = "#9c9c9c"
GRID = "#383838"
BLUE = "#338ced"
ORANGE = "#e76624"
NEUTRAL = "#5c5c5c"

# Bidirectional L3 forwarding at IMIX, Gb/s: (label, price, no ACLs,
# 10,000 ACLs or prefixes). None where no figure is published.
APPLIANCES = [
    ("f", "~200 EUR board", 10.83, 10.70),
    ("Netgate 4200", "$599", 9.28, None),
    ("Netgate 6100", "$899", 6.08, 2.73),
    ("Netgate 8200 MAX", "$1,749", 11.76, 5.10),
]

# One direction, IMIX, RFC 2544 at 0.01% loss, packets per second.
RULES = [(250, 2986814), (500, 1418052), (1000, 994638), (1500, 629612),
         (2000, 385826)]
TABLE = [(1000, 3225815), (10000, 3244596), (50000, 3241561)]
# 10 GbE at IMIX (average frame 361.8 bytes): the empty policy's
# 3,226,454 pps is 98.6% of it.
LINE_RATE = 3226454 / 0.986


def style():
  """Sets the shared dark style."""
  plt.rcParams.update({
      "figure.facecolor": SURFACE,
      "axes.facecolor": SURFACE,
      "savefig.facecolor": SURFACE,
      "text.color": TEXT,
      "axes.labelcolor": TEXT_2,
      "axes.edgecolor": GRID,
      "xtick.color": TEXT_2,
      "ytick.color": TEXT_2,
      "font.family": "DejaVu Sans",
      "font.size": 11,
      "axes.titlesize": 12,
      "axes.titleweight": "bold",
      "axes.titlelocation": "left",
      "axes.spines.top": False,
      "axes.spines.right": False,
      "axes.spines.left": False,
  })


def bar_panel(ax, title, rows):
  """Draws one horizontal bar panel.

  Args:
    ax: The axes to draw on.
    title: Panel title.
    rows: (name, price, value) tuples, top to bottom.
  """
  names = [f"{n}\n{p}" for n, p, _ in rows]
  values = [v for _, _, v in rows]
  colors = [BLUE if n == "f" else NEUTRAL for n, _, _ in rows]
  ys = list(range(len(rows)))[::-1]
  ax.barh(ys, values, height=0.62, color=colors, edgecolor=SURFACE,
          linewidth=2)
  for y, v, (n, _, _) in zip(ys, values, rows):
    ax.text(v + 0.25, y, f"{v:.2f} Gb/s", va="center",
            color=TEXT, fontweight="bold" if n == "f" else "normal")
  ax.set_yticks(ys, names)
  ax.tick_params(axis="y", length=0)
  for label, (n, _, _) in zip(ax.get_yticklabels(), rows):
    if n == "f":
      label.set_color(TEXT)
      label.set_fontweight("bold")
  ax.set_xlim(0, 15)
  ax.xaxis.set_major_locator(ticker.MultipleLocator(5))
  ax.grid(axis="x", color=GRID, linewidth=0.8)
  ax.set_axisbelow(True)
  ax.set_xlabel("Gb/s, both directions")
  ax.set_title(title, pad=12)


def appliances():
  """f against pfSense appliances, with and without a big blocklist."""
  fig, (left, right) = plt.subplots(1, 2, figsize=(11, 4.2), dpi=160)
  bar_panel(left, "L3 forwarding, IMIX",
            [(n, p, a) for n, p, a, _ in APPLIANCES])
  bar_panel(right, "Through a 10,000-entry blocklist, IMIX",
            [(n, p, b) for n, p, _, b in APPLIANCES if b is not None])
  fig.text(0.01, 0.01,
           "f: Orange Pi 5 Plus + ConnectX 10 GbE, RFC 2544 at 0.01% loss. "
           "Netgate: published pfSense Plus figures.",
           color=TEXT_2, fontsize=9)
  fig.tight_layout(rect=(0, 0.04, 1, 1), w_pad=3)
  fig.savefig(OUT / "throughput-vs-appliances.png")
  plt.close(fig)


def rules_vs_table():
  """The same blocklist written as rules and as one table lookup."""
  fig, ax = plt.subplots(figsize=(11, 4.6), dpi=160)
  ax.axhline(LINE_RATE / 1e6, color=TEXT_2, linewidth=1, linestyle=(0, (4, 4)))
  ax.text(60000, LINE_RATE / 1e6 + 0.08, "10 GbE line rate", color=TEXT_2,
          ha="right", fontsize=10)
  rx, ry = zip(*RULES)
  tx, ty = zip(*TABLE)
  ax.plot(rx, [v / 1e6 for v in ry], color=ORANGE, linewidth=2, marker="o",
          markersize=7, markeredgecolor=SURFACE, markeredgewidth=2)
  ax.plot(tx, [v / 1e6 for v in ty], color=BLUE, linewidth=2, marker="o",
          markersize=7, markeredgecolor=SURFACE, markeredgewidth=2)
  ax.text(2300, ry[-1] / 1e6, "written as rules:\nevery packet walks "
          "all of them", color=TEXT, va="center", fontsize=10)
  ax.text(1000, ty[0] / 1e6 - 0.32, "written as one table: 227 "
          "instructions at any size", color=TEXT, fontsize=10)
  ax.set_xscale("log")
  ax.set_xlim(200, 70000)
  ax.set_ylim(0, 3.8)
  ax.xaxis.set_major_formatter(ticker.FuncFormatter(
      lambda v, _: f"{int(v):,}"))
  ax.set_xticks([250, 500, 1000, 2000, 10000, 50000])
  ax.minorticks_off()
  ax.grid(axis="y", color=GRID, linewidth=0.8)
  ax.set_axisbelow(True)
  ax.set_xlabel("blocklist entries")
  ax.set_ylabel("million packets/s, IMIX")
  ax.set_title("A 50,000-entry blocklist costs nothing, if it is a table",
               pad=12)
  fig.tight_layout()
  fig.savefig(OUT / "rules-vs-table.png")
  plt.close(fig)


def main():
  """Draws every chart."""
  style()
  appliances()
  rules_vs_table()


if __name__ == "__main__":
  main()
