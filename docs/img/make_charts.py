#!/usr/bin/env python3
"""Draws the performance charts, light and dark, from measured rig numbers.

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

How they look (the colours, the faces, the footer with the einheit f
lockup) is the house style, plot_style.py beside this file; README.md
there describes it.
"""

import argparse
import dataclasses
import json
import pathlib
import statistics
import sys
import tempfile

OUT = pathlib.Path(__file__).resolve().parent
# plot_style.py is beside this file, wherever it is run or loaded from.
sys.path.insert(0, str(OUT))
# pylint: disable=wrong-import-position
import plot_style as ps  # noqa: E402
from plot_style import plt  # noqa: E402
from matplotlib import ticker  # noqa: E402

# Series slots: {slot: (its name in the house style, whether it is the
# second run of it)}. A second run is the first's colour's companion.
F = "f"
# f again: an earlier release, or f's second pair of clusters.
F_2 = "f_2"
# Cilium: upstream's first pair of clusters, or GKE's Dataplane V2.
CILIUM = "cilium"
# Cilium again: its second pair.
CILIUM_2 = "cilium_2"
CALICO = "calico"
NETGATE = "netgate"
# Not a competitor: the same blocklist, written the slow way.
REFERENCE = "reference"
SERIES = {F: ("f", False), F_2: ("f", True),
          CILIUM: ("cilium", False), CILIUM_2: ("cilium", True),
          CALICO: ("calico", False), NETGATE: ("netgate", False),
          REFERENCE: ("reference", False)}

# The CNI comparison on GKE (docs/performance.md § Kubernetes CNI): the
# raw results of tests/perf/cni_bench.py, one file per day measured.
CNI_DATA = OUT.parent / "perf-data"
# (cni as detected, label, slot): f, then the eBPF peer, then iptables.
CNI_ORDER = [("f", "f", F),
             ("dataplane-v2", "Dataplane V2 (Cilium)", CILIUM),
             ("calico", "Calico + kube-proxy", CALICO)]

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

@dataclasses.dataclass(frozen=True)
class Job:
  """One run of this script.

  Attributes:
    out: The directory the charts are written to.
    only: The charts to write, by their light file names; None for all.
    repeat: How a second run is drawn, one of ps.REPEATS.
  """
  out: pathlib.Path = OUT
  only: frozenset | None = None
  repeat: str = ps.REPEAT

# The run under way; main() sets it from the command line.
JOB = Job()

def series_colour(slot, theme):
  """The colour of the series in `slot` in `theme`: its name's in the
  house style, whichever run of it the slot is."""
  return ps.color_for(SERIES[slot][0], theme)

def series_repeat(slot):
  """How the series in `slot` is filled if it is a second run (the
  job's way, for ps.bars()), or None for a first."""
  return JOB.repeat if SERIES[slot][1] else None

def save(fig, name, theme):
  """Writes `fig` as chart `name` in `theme`, if the job asks for it,
  and closes it."""
  if JOB.only is None or name in JOB.only:
    fig.savefig(JOB.out / ps.chart_file(name, theme))
  plt.close(fig)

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
  ys = list(range(len(rows)))[::-1]
  # The same thickness in either panel, whatever its row count: thin
  # bars, not blocks.
  height = 0.4 * len(rows) / len(APPLIANCES)
  for y, v, (n, _, _) in zip(ys, values, rows):
    ps.bars(ax, [y], [v], height,
            series_colour(F if n == "f" else NETGATE, theme), theme)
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
  ax.grid(axis="x", color=ps.grid_colour(theme), linewidth=0.8)
  ax.set_axisbelow(True)
  ax.set_xlabel("Gb/s, both directions")
  ax.set_title(title, pad=12)

def appliances(theme):
  """f against pfSense appliances, with and without a big blocklist."""
  fig, (left, right) = plt.subplots(1, 2, figsize=(11, 4.6), dpi=160)
  bar_panel(left, "L3 forwarding, IMIX",
            [(n, p, a) for n, p, a, _ in APPLIANCES], theme)
  bar_panel(right, "Through a 10,000-entry blocklist, IMIX",
            [(n, p, b) for n, p, _, b in APPLIANCES if b is not None],
            theme)
  ps.sign(fig, theme,
          "f: Orange Pi 5 Plus + ConnectX 10 GbE, RFC 2544 at 0.01% loss. "
          "Netgate: published pfSense Plus figures.")
  fig.tight_layout(rect=(0, ps.footer(fig.get_figheight()), 1, 1), w_pad=3)
  save(fig, "throughput-vs-appliances.png", theme)

def rules_vs_table(theme):
  """The same blocklist written as rules and as one table lookup."""
  fig, ax = plt.subplots(figsize=(11, 5.1), dpi=160)
  ax.axhline(LINE_RATE / 1e6, color=theme.text_2, linewidth=1,
             linestyle=(0, (4, 4)))
  ax.text(60000, LINE_RATE / 1e6 + 0.08, "10 GbE line rate",
          color=theme.text_2, ha="right", fontsize=10)
  rx, ry = zip(*RULES)
  tx, ty = zip(*TABLE)
  for xs, ys, slot in ((rx, ry, REFERENCE), (tx, ty, F)):
    ax.plot(xs, [v / 1e6 for v in ys], color=series_colour(slot, theme),
            linewidth=2,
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
  ax.grid(axis="y", color=ps.grid_colour(theme), linewidth=0.8)
  ax.set_axisbelow(True)
  ax.set_xlabel("blocklist entries")
  ax.set_ylabel("million packets/s, IMIX")
  ax.set_title("A 50,000-entry blocklist costs nothing, if it is a table",
               pad=12)
  ps.sign(fig, theme)
  fig.tight_layout(rect=(0, ps.footer(fig.get_figheight()), 1, 1))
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
    ps.bars(ax, ys, vs, height, series_colour(slot, theme), theme,
            repeat=series_repeat(slot), label=label)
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
  ax.grid(axis="x", color=ps.grid_colour(theme), linewidth=0.8)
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
  ps.sign(fig, theme, note)
  fig.tight_layout(rect=(0, ps.footer(fig.get_figheight()), 1, 0.94), w_pad=2)
  save(fig, "cni-latency.png", theme)

def cni_services(data, theme):
  """A new Service's creation to its first connection, by Service count."""
  fig, ax = plt.subplots(figsize=(11, 4.9), dpi=160)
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
  ps.sign(fig, theme)
  fig.tight_layout(rect=(0, ps.footer(fig.get_figheight()), 1, 0.93))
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
    ("Cilium {cilium}, pair 1: Hubble on (its default)", CILIUM,
     {"": "cilium", "wireguard": "cilium-wireguard"}),
    ("f {f}, pair 2", F_2, {"": "f-round2"}),
    ("Cilium {cilium}, pair 2: Hubble off", CILIUM_2,
     {"": "cilium-hubble-off"}),
]
# The first comparison's chart, which docs/performance.md links by name.
CILIUM_FIRST = "0.9.0"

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
  ps.sign(fig, theme,
          "GKE 1.36, 3 x n2-standard-8 (gVNIC), europe-west1-b. Each pair "
          "of clusters measured at the same time, the pairs one after the "
          "other.\nnetperf, 1-byte messages, one flow. Cilium: its Helm "
          "chart per its GKE guide, native routing, kube-proxy "
          "replacement.")
  fig.tight_layout(rect=(0, ps.footer(fig.get_figheight()), 1, 0.93), w_pad=2)
  save(fig, cilium_chart_name(f_version), theme)

def draw(theme):
  """Draws every chart in `theme`."""
  ps.apply(theme)
  appliances(theme)
  rules_vs_table(theme)
  data = cni_data()
  if data:
    cni_latency(data, theme)
    cni_services(data, theme)
  for by_label in cilium_data():
    cni_vs_cilium(by_label, theme)
def parse_args(argv):
  """The command line: --repeat, --out and the charts to draw."""
  parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  parser.add_argument("--repeat", default=ps.REPEAT, choices=ps.REPEATS,
                      help="how a second run of a series is drawn "
                      "(default: %(default)s)")
  parser.add_argument("--out", type=pathlib.Path, default=OUT,
                      help="where to write (default: beside this file)")
  parser.add_argument("charts", nargs="*", metavar="NAME.png",
                      help="draw only these (their light names)")
  return parser.parse_args(argv)

def main(argv=None):
  """Draws the charts asked for, light and dark."""
  global JOB  # pylint: disable=global-statement
  args = parse_args(argv)
  args.out.mkdir(parents=True, exist_ok=True)
  JOB = Job(out=args.out, only=frozenset(args.charts) or None,
            repeat=args.repeat)
  with tempfile.TemporaryDirectory(prefix="make_charts-") as work:
    for theme in ps.themes(work):
      draw(theme)

if __name__ == "__main__":
  main()
