"""What `rate_limit`'s `precision=` costs per packet, on this machine.

Loads three XDP programs that differ only in their limiter and runs each
with BPF_PROG_TEST_RUN, `--repeat` times per CPU, on 1, 2, 4 ... CPUs at
once (`bpf_runner.run_parallel`):

  floor    `count` and `default allow`: what every packet costs anyway
  per_cpu  + `drop limited by rate_limit(..., precision=per_cpu)`
  exact    + `drop limited by rate_limit(...)` (the default, exact)

in two shapes: every CPU counting the SAME bucket key (one source
flooding from every receive queue -- the worst case for a shared count)
and each CPU its OWN key (the common case: RSS keeps a source on one
CPU). The limit is never reached, so every run does the same work.

The figure is the kernel's own mean time of one run on each CPU, test
harness included; the difference from `floor` is the limiter's price.
It is not a line-rate figure: no NIC, no driver, no DMA. It is the part
of a packet's cost the choice of `precision=` changes.

Needs CAP_BPF; run it in a network namespace (it attaches nothing):

  sudo unshare --net --mount sh -c \\
    'mount -t bpf bpf /sys/fs/bpf && python3 -m fwl.tools.rl_cost'
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys

from fwl import analyzer, bpf_runner, emitter, parser, pkt

KINDS = ("floor", "per_cpu", "exact")
SHAPES = ("one_key", "own_key")
# Never reached: every run counts and none fires.
_LIMIT = 4000000000


def policy_source(kind: str) -> str:
  """The FWL text of one of KINDS."""
  if kind not in KINDS:
    raise ValueError(f"unknown kind {kind!r}")
  limiter = ""
  if kind != "floor":
    option = ", precision=per_cpu" if kind == "per_cpu" else ""
    limiter = (f"drop if pkt.proto == udp "
               f"limited by rate_limit({_LIMIT}, per=src_ip{option})\n")
  return f"@xdp(eth0)\n{limiter}count seen\ndefault allow\n"


def packets(shape: str, n_cpus: int) -> list[bytes]:
  """One UDP frame per CPU: one source for all, or one source each."""
  if shape not in SHAPES:
    raise ValueError(f"unknown shape {shape!r}")
  out = []
  for cpu in range(n_cpus):
    last = 1 if shape == "one_key" else cpu + 1
    spec = pkt.parse_builder(
      f'udp(src_ip="10.1.0.{last}", dst_ip="10.2.0.1", dst_port=9)')
    out.append(pkt.build_packet(spec).raw)
  return out


def cpu_counts(available: int, wanted: list[int]) -> list[int]:
  """The counts of `wanted` this machine has CPUs for, ascending."""
  return sorted({n for n in wanted if 1 <= n <= available})


def summarise(samples: list[dict[int, int]]) -> float:
  """ns per packet of one configuration: the median over rounds of the
  mean over CPUs."""
  return statistics.median(
    statistics.fmean(s.values()) for s in samples)


def mpps(ns: float) -> float:
  """Million packets per second one core manages at `ns` per packet."""
  return 1000.0 / ns if ns > 0 else 0.0


def format_table(rows: list[dict]) -> str:
  """The results as a markdown table, the limiter's price beside each."""
  floor = {(r["shape"], r["cpus"]): r["ns"] for r in rows
           if r["kind"] == "floor"}
  lines = ["| shape | CPUs | kind | ns/packet | Mpps/core | Mpps, all "
           "CPUs | over floor |",
           "|---|---|---|---|---|---|---|"]
  for r in rows:
    base = floor.get((r["shape"], r["cpus"]))
    over = "" if r["kind"] == "floor" or base is None else (
      f"+{r['ns'] - base:.0f} ns")
    lines.append(
      f"| {r['shape']} | {r['cpus']} | {r['kind']} | {r['ns']:.0f} | "
      f"{mpps(r['ns']):.2f} | {r['cpus'] * mpps(r['ns']):.1f} | "
      f"{over} |")
  return "\n".join(lines)


def measure(kinds, shapes, counts, repeat: int, rounds: int,
            run=bpf_runner.run_parallel) -> list[dict]:
  """Every configuration, `rounds` times; `run` is the injection seam."""
  rows = []
  for shape in shapes:
    for n in counts:
      frames = packets(shape, n)
      for kind in kinds:
        c_source = emitter.emit(
          analyzer.analyze(parser.parse(policy_source(kind))))
        samples = [run(c_source, frames, n, repeat).ns_per_run
                   for _ in range(rounds)]
        rows.append({"shape": shape, "cpus": n, "kind": kind,
                     "ns": summarise(samples), "samples": samples})
  return rows


def main(argv=None) -> int:
  """Command line entry point."""
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  ap.add_argument("--repeat", type=int, default=1000000)
  ap.add_argument("--rounds", type=int, default=5)
  ap.add_argument("--cpus", default="1,2,4,8,16")
  ap.add_argument("--json", help="write the raw results here")
  args = ap.parse_args(argv)
  counts = cpu_counts(len(os.sched_getaffinity(0)),
                      [int(x) for x in args.cpus.split(",")])
  rows = measure(KINDS, SHAPES, counts, args.repeat, args.rounds)
  print(format_table(rows))
  if args.json:
    with open(args.json, "w", encoding="utf-8") as fh:
      json.dump({"repeat": args.repeat, "rounds": args.rounds,
                 "rows": rows}, fh, indent=1, default=str)
  return 0


if __name__ == "__main__":
  sys.exit(main())
