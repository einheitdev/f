#!/usr/bin/env python3
"""Draws the README's charts, light and dark, from measured rig numbers.

Run from anywhere: python3 docs/img/make_charts.py. Writes PNGs next to
this file, each twice: <name>.png in the light theme (the default, what
GitHub shows unless the reader's theme is dark) and <name>-dark.png.
Every number here is quoted from the measurement it came from:
f.planning/rig-evidence/RFC2544_10G_2026-08-23.md and
ACL_SCALING_2026-08-23.md for f, Netgate's published pfSense Plus
datasheets for the appliances. The CNI charts read the newest
comparison, docs/perf-data/cni-gke-<date>.json, and the newest rerun of
f alone, docs/perf-data/cni-gke-f-<version>-<date>.json, beside it
(tests/perf/cni_bench.py's output, both). Each f-against-Cilium file,
docs/perf-data/cni-gke-cilium-<date>.json, gets a chart of its own:
cni-vs-cilium.png for f 0.9.0's, cni-vs-cilium-<f version>.png after.

The text is IBM Plex Sans and the numbers Plex Mono, read from the
site's own copies (site/static/fonts, WOFF2, unpacked with fontTools and
brotli). Without them it falls back to DejaVu and says so on stderr.
"""

import dataclasses
import json
import pathlib
import shutil
import statistics
import sys
import tempfile

import matplotlib

matplotlib.use("Agg")
# pylint: disable=wrong-import-position
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from matplotlib import ticker  # noqa: E402

OUT = pathlib.Path(__file__).resolve().parent
FONTS = OUT.parents[1] / "site" / "static" / "fonts"
# The faces the charts use, of the files in FONTS.
FONT_FILES = ("IBMPlexSans-400-normal", "IBMPlexSans-600-normal",
              "IBMPlexMono-400-normal", "IBMPlexMono-600-normal")
SANS, MONO = "IBM Plex Sans", "IBM Plex Mono"
FALLBACK = ("DejaVu Sans", "DejaVu Sans Mono")

# Series slots. f is always the identity's red; the others are quiet
# inks that sit beside it on paper.
F = "f"
# f again: an earlier release, or f's second pair of clusters.
F_2 = "f_2"
# What f is measured against: Dataplane V2, or Cilium's first pair.
PEER = "peer"
# The second one: Calico, or Cilium's second pair.
PEER_2 = "peer_2"

@dataclasses.dataclass(frozen=True)
class Theme:
  """One drawing of the charts: its file suffix, colours and faces.

  Attributes:
    suffix: Added to each chart's file name ("" for the default).
    surface: The chart's background, the site's paper.
    text: Ink: titles, values, the legend.
    text_2: Secondary ink: axis labels, ticks, notes.
    grid: Hairlines.
    neutral: The bars beside the one highlighted; not a series.
    series: {slot: colour}.
    sans: The family of the words.
    mono: The family of the numbers.
  """
  suffix: str
  surface: str
  text: str
  text_2: str
  grid: str
  neutral: str
  series: dict
  sans: str = SANS
  mono: str = MONO

# Paper and ink (site/src/css/custom.css). The four series colours are
# checked with the dataviz skill's validator against each theme's own
# surface, every pair (--pairs all), so any two may sit side by side:
#   validate_palette.js "#e0312b,#2a5397,#7c3253,#008666"
#     --mode light --surface "#f6f6f3" --pairs all
#   worst CVD pair dE 11.2 (protan), worst normal-vision pair dE 17.1
#   validate_palette.js "#ff5a4e,#6182d4,#a74a72,#3da887"
#     --mode dark --surface "#111111" --pairs all
#   worst CVD pair dE 10.6 (deutan), worst normal-vision pair dE 18.5
# Every series is at least 3:1 on its surface. Text is the site's ink
# steps: #5a5a57 is 6.4:1 on the paper, #b5b4ae 9.1:1 on the dark. The
# neutral is 3.0:1 and 3.5:1.
LIGHT = Theme(
    suffix="", surface="#f6f6f3", text="#111111", text_2="#5a5a57",
    grid="#d4d4cf", neutral="#8f8e88",
    series={F: "#e0312b", PEER: "#2a5397", F_2: "#7c3253",
            PEER_2: "#008666"})
DARK = Theme(
    suffix="-dark", surface="#111111", text="#f2f1ec", text_2="#b5b4ae",
    grid="#2c2c2a", neutral="#6a6a66",
    series={F: "#ff5a4e", PEER: "#6182d4", F_2: "#a74a72",
            PEER_2: "#3da887"})
THEMES = (LIGHT, DARK)

# The CNI comparison on GKE (docs/performance.md § Kubernetes CNI): the
# raw results of tests/perf/cni_bench.py, one file per day measured.
CNI_DATA = OUT.parent / "perf-data"
# (cni as detected, label, slot): f, then the eBPF peer, then iptables.
CNI_ORDER = [("f", "f", F),
             ("dataplane-v2", "Dataplane V2 (Cilium)", PEER),
             ("calico", "Calico + kube-proxy", PEER_2)]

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

def register_fonts(fonts, workdir):
  """Registers IBM Plex with matplotlib from the site's WOFF2 files.

  matplotlib's FreeType does not read WOFF2, so each file is unpacked
  to TrueType in `workdir` first; it must outlive the drawing.

  Args:
    fonts: The directory holding FONT_FILES, as .woff2.
    workdir: A directory for the unpacked .ttf files.

  Returns:
    (sans, mono) family names: Plex's, or FALLBACK's when the files,
    fontTools or brotli are missing.
  """
  paths = [pathlib.Path(fonts) / f"{n}.woff2" for n in FONT_FILES]
  missing = [p.name for p in paths if not p.is_file()]
  if missing:
    return fallback(f"no {', '.join(missing)} in {fonts}")
  try:
    # pylint: disable=import-outside-toplevel
    from fontTools.ttLib import TTFont
    ttfs = []
    for path in paths:
      font = TTFont(path)
      font.flavor = None
      ttf = pathlib.Path(workdir) / f"{path.stem}.ttf"
      font.save(ttf)
      ttfs.append(ttf)
  except Exception as e:  # pylint: disable=broad-except
    # fontTools or brotli not installed, or a file it cannot read.
    return fallback(f"cannot unpack the WOFF2 fonts: {e}")
  for ttf in ttfs:
    font_manager.fontManager.addfont(str(ttf))
  return SANS, MONO

def fallback(why):
  """FALLBACK's families, after saying why on stderr."""
  print(f"make_charts: {why}; drawing in {FALLBACK[0]}", file=sys.stderr)
  return FALLBACK

def chart_file(name, theme):
  """The file `name` (light's, e.g. cni-latency.png) is in `theme`."""
  stem, dot, ext = name.rpartition(".")
  return f"{stem}{theme.suffix}{dot}{ext}"

def save(fig, name, theme):
  """Writes `fig` as chart `name` in `theme`, and closes it."""
  fig.savefig(OUT / chart_file(name, theme))
  plt.close(fig)

def style(theme):
  """Sets the shared style for `theme`."""
  plt.rcParams.update({
      "figure.facecolor": theme.surface,
      "axes.facecolor": theme.surface,
      "savefig.facecolor": theme.surface,
      "text.color": theme.text,
      "axes.titlecolor": theme.text,
      "axes.labelcolor": theme.text_2,
      "axes.edgecolor": theme.grid,
      "xtick.color": theme.text_2,
      "ytick.color": theme.text_2,
      "legend.labelcolor": theme.text,
      "font.family": theme.sans,
      "font.size": 11,
      "axes.titlesize": 12.5,
      "axes.titleweight": 600,
      "axes.titlelocation": "left",
      "axes.spines.top": False,
      "axes.spines.right": False,
      "axes.spines.left": False,
  })

def bar_panel(ax, title, rows, theme):
  """Draws one horizontal bar panel.

  Args:
    ax: The axes to draw on.
    title: Panel title.
    rows: (name, price, value) tuples, top to bottom.
    theme: The Theme.
  """
  names = [f"{n}\n{p}" for n, p, _ in rows]
  values = [v for _, _, v in rows]
  colors = [theme.series[F] if n == "f" else theme.neutral
            for n, _, _ in rows]
  ys = list(range(len(rows)))[::-1]
  # The same thickness in either panel, whatever its row count: thin
  # bars, not blocks.
  height = 0.4 * len(rows) / len(APPLIANCES)
  ax.barh(ys, values, height=height, color=colors,
          edgecolor=theme.surface, linewidth=2)
  for y, v, (n, _, _) in zip(ys, values, rows):
    ax.text(v + 0.25, y, f"{v:.2f} Gb/s", va="center", color=theme.text,
            fontfamily=theme.mono, fontsize=10,
            fontweight=600 if n == "f" else "normal")
  ax.set_yticks(ys, names)
  ax.tick_params(axis="y", length=0)
  ax.tick_params(axis="x", labelfontfamily=theme.mono, labelsize=10)
  for label, (n, _, _) in zip(ax.get_yticklabels(), rows):
    if n == "f":
      label.set_color(theme.text)
      label.set_fontweight(600)
  ax.set_xlim(0, 15)
  ax.xaxis.set_major_locator(ticker.MultipleLocator(5))
  ax.grid(axis="x", color=theme.grid, linewidth=0.8)
  ax.set_axisbelow(True)
  ax.set_xlabel("Gb/s, both directions")
  ax.set_title(title, pad=12)

def appliances(theme):
  """f against pfSense appliances, with and without a big blocklist."""
  fig, (left, right) = plt.subplots(1, 2, figsize=(11, 4.2), dpi=160)
  bar_panel(left, "L3 forwarding, IMIX",
            [(n, p, a) for n, p, a, _ in APPLIANCES], theme)
  bar_panel(right, "Through a 10,000-entry blocklist, IMIX",
            [(n, p, b) for n, p, _, b in APPLIANCES if b is not None],
            theme)
  fig.text(0.01, 0.01,
           "f: Orange Pi 5 Plus + ConnectX 10 GbE, RFC 2544 at 0.01% loss. "
           "Netgate: published pfSense Plus figures.",
           color=theme.text_2, fontsize=9)
  fig.tight_layout(rect=(0, 0.04, 1, 1), w_pad=3)
  save(fig, "throughput-vs-appliances.png", theme)

def rules_vs_table(theme):
  """The same blocklist written as rules and as one table lookup."""
  fig, ax = plt.subplots(figsize=(11, 4.6), dpi=160)
  ax.axhline(LINE_RATE / 1e6, color=theme.text_2, linewidth=1,
             linestyle=(0, (4, 4)))
  ax.text(60000, LINE_RATE / 1e6 + 0.08, "10 GbE line rate",
          color=theme.text_2, ha="right", fontsize=10)
  rx, ry = zip(*RULES)
  tx, ty = zip(*TABLE)
  ax.plot(rx, [v / 1e6 for v in ry], color=theme.series[PEER],
          linewidth=2, marker="o", markersize=7,
          markeredgecolor=theme.surface, markeredgewidth=2)
  ax.plot(tx, [v / 1e6 for v in ty], color=theme.series[F], linewidth=2,
          marker="o", markersize=7, markeredgecolor=theme.surface,
          markeredgewidth=2)
  ax.text(2300, ry[-1] / 1e6, "written as rules:\nevery packet walks "
          "all of them", color=theme.text, va="center", fontsize=10)
  ax.text(1000, ty[0] / 1e6 - 0.32, "written as one table: 227 "
          "instructions at any size", color=theme.text, fontsize=10)
  ax.set_xscale("log")
  ax.set_xlim(200, 70000)
  ax.set_ylim(0, 3.8)
  ax.xaxis.set_major_formatter(ticker.FuncFormatter(
      lambda v, _: f"{int(v):,}"))
  ax.set_xticks([250, 500, 1000, 2000, 10000, 50000])
  ax.minorticks_off()
  ax.tick_params(labelfontfamily=theme.mono, labelsize=10)
  ax.grid(axis="y", color=theme.grid, linewidth=0.8)
  ax.set_axisbelow(True)
  ax.set_xlabel("blocklist entries")
  ax.set_ylabel("million packets/s, IMIX")
  ax.set_title("A 50,000-entry blocklist costs nothing, if it is a table",
               pad=12)
  fig.tight_layout()
  save(fig, "rules-vs-table.png", theme)

def cni_data():
  """The newest GKE CNI comparison, as written by tests/perf/cni_bench.py.

  A rerun of f alone (cni-gke-f-<version>-<date>.json, on a cluster made
  the same way) goes first, and the comparison's f is labelled with the
  version it measured.

  Returns:
    [(label, slot, results)], or [] when there is no comparison.
  """
  files = sorted(CNI_DATA.glob("cni-gke-2*.json"))
  if not files:
    return []
  clusters = json.loads(files[-1].read_text())["clusters"]
  by_cni = {c["cluster"]["cni"]: c for c in clusters}
  out = [(label, slot, by_cni[cni]) for cni, label, slot in CNI_ORDER
         if cni in by_cni]
  reruns = sorted(CNI_DATA.glob("cni-gke-f-*.json"),
                  key=lambda f: f.stem.rsplit("-", 3)[-3:])
  if reruns and out and out[0][0] == "f":
    version = reruns[-1].stem.split("-")[3]
    rerun = json.loads(reruns[-1].read_text())["clusters"][0]
    old = version_of(out[0][2])
    out[0] = (f"f {old}", F_2, out[0][2])
    out.insert(0, (f"f {version}", F, rerun))
  return out

def cni_control():
  """The rerun's same-VM control: the earlier release on the rerun's own
  cluster (its second entry), or None."""
  reruns = sorted(CNI_DATA.glob("cni-gke-f-*.json"),
                  key=lambda f: f.stem.rsplit("-", 3)[-3:])
  if not reruns:
    return None
  clusters = json.loads(reruns[-1].read_text())["clusters"]
  return clusters[1] if len(clusters) > 1 else None

def version_of(result):
  """The f release a comparison measured, from its agent image's tag."""
  for image in result["cluster"].get("agent_images", []):
    if "einheitdev/f:" in image:
      return image.rsplit(":", 1)[1]
  return "earlier"

def median(result, path, test, metric):
  """One summarized median from a cluster's results.

  Returns:
    The median; "no connection" when every run of it failed; None when
    it was not measured.
  """
  try:
    s = result["summary"][path][test][metric]
  except KeyError:
    return None
  if s["median"] is None:
    return "no connection" if s["failed"] else None
  return s["median"]

def grouped_bars(ax, groups, series, fmt, xlabel, title, theme):
  """Horizontal bars, one group per row label, one bar per CNI.

  Args:
    ax: The axes.
    groups: Row labels, top to bottom.
    series: [(label, slot, [value per group])]; a value is a number, a
      string (written where the bar would be, for a failure) or None
      (not measured: nothing drawn).
    fmt: Formats a value for its direct label.
    xlabel: Axis label.
    title: Panel title.
    theme: The Theme.
  """
  n = len(series)
  height = 0.8 / n
  top = max((v for _, _, vs in series for v in vs
             if isinstance(v, (int, float))), default=1)
  for i, (label, slot, values) in enumerate(series):
    ys = [len(groups) - 1 - g + (n - 1 - i - (n - 1) / 2) * height
          for g in range(len(groups))]
    vs = [v if isinstance(v, (int, float)) else 0 for v in values]
    ax.barh(ys, vs, height=height, color=theme.series[slot],
            edgecolor=theme.surface, linewidth=2, label=label)
    weight = 600 if label.startswith("f") and i == 0 else "normal"
    for y, v in zip(ys, values):
      if isinstance(v, str):
        ax.text(top * 0.01, y, v, va="center", fontsize=9,
                color=theme.text, fontweight=weight)
      elif v:
        ax.text(v + top * 0.01, y, fmt(v), va="center", fontsize=8.5,
                color=theme.text, fontfamily=theme.mono, fontweight=weight)
  ax.set_yticks(range(len(groups)), groups[::-1])
  ax.tick_params(axis="y", length=0)
  ax.tick_params(axis="x", labelfontfamily=theme.mono, labelsize=10)
  ax.set_xlim(0, top * 1.22)
  # At most six steps: the five-digit rates ran into each other at eight.
  ax.xaxis.set_major_locator(ticker.MaxNLocator(nbins=6))
  ax.xaxis.set_major_formatter(ticker.FuncFormatter(
      lambda v, _: f"{v:,.0f}" if v >= 10 else f"{v:g}"))
  ax.grid(axis="x", color=theme.grid, linewidth=0.8)
  ax.set_axisbelow(True)
  ax.set_xlabel(xlabel)
  ax.set_title(title, pad=12)

def legend_on_top(fig, ax, ncol=None):
  """One legend for the figure, above the panels."""
  handles, labels = ax.get_legend_handles_labels()
  fig.legend(handles, labels, loc="upper center", ncol=ncol or len(labels),
             frameon=False, bbox_to_anchor=(0.5, 1.0))

CNI_PATHS = [("same_node", "same node"), ("cross_node", "across nodes"),
             ("service", "ClusterIP,\nacross nodes"),
             ("policy_20", "across nodes,\n21 policies"),
             ("policy_100", "across nodes,\n101 policies"),
             ("policy_1000", "across nodes,\n1,001 policies")]

def cni_latency(data, theme):
  """TCP_RR p50 latency and TCP_CRR rate per path, every CNI."""
  fig, (left, right) = plt.subplots(1, 2, figsize=(11, 8.0), dpi=160)
  groups = [g for _, g in CNI_PATHS]
  rr = [(label, slot, [median(r, p, "tcp_rr", "p50_latency")
                       for p, _ in CNI_PATHS]) for label, slot, r in data]
  crr = [(label, slot, [median(r, p, "tcp_crr", "transaction_rate")
                        for p, _ in CNI_PATHS]) for label, slot, r in data]
  grouped_bars(left, groups, rr, lambda v: f"{v:.0f} µs",
               "µs, median of 5 runs (lower is better)",
               "TCP request/response, p50 latency", theme)
  grouped_bars(right, groups, crr, lambda v: f"{v:,.0f}",
               "connections/s, median of 5 runs (higher is better)",
               "TCP connect/request/close rate", theme)
  right.set_yticklabels([])
  legend_on_top(fig, left)
  note = ("GKE 1.36, 3 x n2-standard-8 (gVNIC), europe-west1-b. netperf, "
          "1-byte messages, one flow.")
  control = cni_control()
  if control is not None and len(data) > 1:
    rr = median(control, "cross_node", "tcp_rr", "p50_latency")
    crr = median(control, "cross_node", "tcp_crr", "transaction_rate")
    note += (f"\n{data[0][0]} on a cluster of its own, made the same way: "
             f"across nodes, {data[1][0]} on that cluster's VMs ran at "
             f"{rr:.0f} µs and {crr:,.0f} connections/s.")
  fig.text(0.01, 0.01, note, color=theme.text_2, fontsize=9)
  fig.tight_layout(rect=(0, 0.06, 1, 0.94), w_pad=2)
  save(fig, "cni-latency.png", theme)

def cni_services(data, theme):
  """A new Service's creation to its first connection, by Service count."""
  fig, ax = plt.subplots(figsize=(11, 4.4), dpi=160)
  totals = sorted({s["total"] for _, _, r in data
                   for s in r.get("scale", {}).get("steps", [])})
  series = []
  for label, slot, r in data:
    steps = {s["total"]: s for s in r.get("scale", {}).get("steps", [])}
    values = []
    for total in totals:
      s = steps.get(total)
      if s is None:
        values.append(None)
        continue
      t = [x.get("create_to_connect_s") for x in s["probe"]["reps"]]
      ok = [x for x in t if x is not None]
      if len(ok) == len(t) and ok:
        values.append(statistics.median(ok))
      else:
        timeout = s["probe"].get("timeout_s", 60)
        values.append(f"{len(t) - len(ok)} of {len(t)} never answered "
                      f"(waited {timeout:.0f} s)")
    series.append((label, slot, values))
  groups = [f"{t:,} Services" if t else "no other Services" for t in totals]
  grouped_bars(ax, groups, series, lambda v: f"{v:.2f} s",
               "seconds, median of 5 (lower is better)",
               "A new Service: created to first connection through it",
               theme)
  legend_on_top(fig, ax)
  fig.tight_layout(rect=(0, 0, 1, 0.93))
  save(fig, "cni-services.png", theme)

# f against upstream Cilium (docs/performance.md § f 0.9.0 and § f 0.15.0
# against upstream Cilium): (path, row label, which run: "" plain,
# "wireguard").
CILIUM_PATHS = [("same_node", "same node", ""),
                ("cross_node", "across nodes", ""),
                ("service", "ClusterIP,\nacross nodes", ""),
                ("policy_20", "across nodes,\n21 policies", ""),
                ("policy_100", "across nodes,\n101 policies", ""),
                ("cross_node", "across nodes,\nWireGuard", "wireguard"),
                ("service", "ClusterIP,\nWireGuard", "wireguard")]
# The two rounds, each two clusters measured at the same time:
# (legend, slot, {run: label in the results file}). The legend's {f}
# and {cilium} are the versions the file's images say.
CILIUM_SERIES = [
    ("f {f}, pair 1", F, {"": "f", "wireguard": "f-wireguard"}),
    ("Cilium {cilium}, pair 1: Hubble on (its default)", PEER,
     {"": "cilium", "wireguard": "cilium-wireguard"}),
    ("f {f}, pair 2", F_2, {"": "f-round2"}),
    ("Cilium {cilium}, pair 2: Hubble off", PEER_2,
     {"": "cilium-hubble-off"}),
]
# The first comparison's chart, which docs/performance.md links by name.
CILIUM_FIRST = "0.9.0"
# Charts a blog post shows from beside itself, as Docusaurus wants: the
# copies, light and dark, are rewritten from the charts on every run.
BLOG = OUT.parents[1] / "site" / "blog"
BLOG_COPIES = [("cni-vs-cilium-0.15.0.png",
                BLOG / "2026-12-06-f-kubernetes-cni")]

def cilium_data():
  """Every f-against-Cilium file, oldest first, by label.

  Returns:
    [{label: results}], one per docs/perf-data/cni-gke-cilium-*.json.
  """
  files = sorted(CNI_DATA.glob("cni-gke-cilium-*.json"))
  return [{c["label"]: c for c in json.loads(f.read_text())["clusters"]}
          for f in files]

def cilium_version(result):
  """The Cilium release a comparison measured, from its agent image."""
  for image in result["cluster"].get("agent_images", []):
    name = image.split("@", 1)[0]
    if name.startswith("quay.io/cilium/cilium:"):
      return name.rsplit(":", 1)[1].lstrip("v")
  return "upstream"

def cilium_chart_name(f_version):
  """The PNG a comparison of f `f_version` against Cilium is drawn to
  (the light one; chart_file() gives the dark one's)."""
  if f_version == CILIUM_FIRST:
    return "cni-vs-cilium.png"
  return f"cni-vs-cilium-{f_version}.png"

def cilium_series(by_label):
  """TCP_RR p50 and TCP_CRR series for one comparison.

  Returns:
    (f version, [(legend, slot, [p50 per path])],
     [(legend, slot, [rate per path])]).
  """
  versions = {"f": version_of(by_label["f"]),
              "cilium": cilium_version(by_label["cilium"])}
  series_rr, series_crr = [], []
  for legend, slot, labels in CILIUM_SERIES:
    legend = legend.format(**versions)
    rr, crr = [], []
    for path, _, run in CILIUM_PATHS:
      r = by_label.get(labels.get(run))
      rr.append(median(r, path, "tcp_rr", "p50_latency") if r else None)
      crr.append(median(r, path, "tcp_crr", "transaction_rate")
                 if r else None)
    series_rr.append((legend, slot, rr))
    series_crr.append((legend, slot, crr))
  return versions["f"], series_rr, series_crr

def cni_vs_cilium(by_label, theme):
  """TCP_RR p50 and TCP_CRR per path, f against upstream Cilium."""
  fig, (left, right) = plt.subplots(1, 2, figsize=(11, 10.0), dpi=160)
  groups = [g for _, g, _ in CILIUM_PATHS]
  f_version, series_rr, series_crr = cilium_series(by_label)
  grouped_bars(left, groups, series_rr, lambda v: f"{v:.0f} µs",
               "µs, median of 5 runs (lower is better)",
               "TCP request/response, p50 latency", theme)
  grouped_bars(right, groups, series_crr, lambda v: f"{v:,.0f}",
               "connections/s, median of 5 runs (higher is better)",
               "TCP connect/request/close rate", theme)
  right.set_yticklabels([])
  legend_on_top(fig, left, ncol=2)
  fig.text(0.01, 0.01,
           "GKE 1.36, 3 x n2-standard-8 (gVNIC), europe-west1-b. Each pair "
           "of clusters measured at the same time, the pairs one after the "
           "other.\nnetperf, 1-byte messages, one flow. Cilium: its Helm "
           "chart per its GKE guide, native routing, kube-proxy "
           "replacement.",
           color=theme.text_2, fontsize=9)
  fig.tight_layout(rect=(0, 0.05, 1, 0.93), w_pad=2)
  save(fig, cilium_chart_name(f_version), theme)

def draw(theme):
  """Draws every chart in `theme`."""
  style(theme)
  appliances(theme)
  rules_vs_table(theme)
  data = cni_data()
  if data:
    cni_latency(data, theme)
    cni_services(data, theme)
  for by_label in cilium_data():
    cni_vs_cilium(by_label, theme)
  for name, post in BLOG_COPIES:
    shutil.copyfile(OUT / chart_file(name, theme),
                    post / chart_file(name, theme))

def main():
  """Draws every chart, light and dark."""
  with tempfile.TemporaryDirectory(prefix="make_charts-") as work:
    sans, mono = register_fonts(FONTS, work)
    for theme in THEMES:
      draw(dataclasses.replace(theme, sans=sans, mono=mono))

if __name__ == "__main__":
  main()
