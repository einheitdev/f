"""What `flow_records` costs per packet, on this machine.

Loads the same pods' `@tc_ingress` program -- conntrack, a drop rule,
`default allow` -- once per configuration:

  off        no flow records: what every packet costs anyway
  every      `flow_records = 1000000`: every new flow recorded
  limited    `flow_records = 100`: past the second's budget, every new
             flow counted as suppressed (the cheap path under churn)
  sampled    `flow_records = 1000000 flow_sample = 8`: the hash on every
             new flow, one in eight recorded

and runs it with BPF_PROG_TEST_RUN in two shapes:

  established  one flow, opened first, then `--repeat` packets of it in
               one run (the kernel's mean per packet): the steady state
               of a connection;
  new          `--flows` SYNs of as many distinct flows, one run each
               (the kernel's own time of each, summed and divided): the
               cost of opening a connection. The ring is drained between
               batches, outside the timing, as fd drains it.

The figure is the kernel's own time of a run, test harness included: no
NIC, no driver. The difference from `off` is flow records' price.

Needs CAP_BPF; run it in a network namespace (it attaches nothing):

  sudo unshare --net --mount sh -c \\
    'mount -t bpf bpf /sys/fs/bpf && python3 -m fwl.tools.flow_cost'
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys

from fwl import analyzer, bpf_runner, emitter, parser, pkt

KINDS = {
  "off": "",
  "every": "flow_records = 1000000",
  "limited": "flow_records = 100",
  "sampled": "flow_records = 1000000 flow_sample = 8",
}


def policy_source(kind: str) -> str:
  """The FWL text of one of KINDS."""
  attrs = KINDS[kind]
  return (f"endpoints pods {{ {attrs} source_check = off }}\n"
          "@tc_ingress(pods)\n"
          "allow if conntrack(pkt).state in [established, related]\n"
          "drop if pkt.proto == tcp and pkt.dst_port == 22\n"
          "default allow\n")


def frame(sport: int, syn: bool) -> bytes:
  """A TCP frame from a pod, SYN or ACK, from source port `sport`."""
  flag = "syn=true" if syn else "ack=true"
  spec = pkt.parse_builder(
    f'tcp(src_ip="10.244.0.10", dst_ip="10.244.1.20", src_port={sport}, '
    f'dst_port=80, {flag})')
  return pkt.build_packet(spec).raw


class Loaded:
  """One configuration's object, loaded, with its ring drained on
  demand."""

  def __init__(self, c_source: str):
    self.libbpf = bpf_runner._open_libbpf()
    self._compiled = bpf_runner.compile_c(c_source)
    self._compiled.__enter__()
    self.obj = bpf_runner._open_onto(self.libbpf, self._compiled.obj_path,
                                     None, frozenset())
    self.prog_fd, _ = bpf_runner._resolve_entry_prog(self.libbpf, self.obj)
    self.ring = None
    self.drained = 0
    ring_map = self.libbpf.bpf_object__find_map_by_name(
      self.obj, b"fwl_flow_events")
    if ring_map:

      @bpf_runner._RING_BUFFER_SAMPLE_FN
      def callback(ctx, data, size):
        self.drained += 1
        return 0
      self._callback = callback
      self.ring = self.libbpf.ring_buffer__new(
        self.libbpf.bpf_map__fd(ring_map), callback, None, None)

  def run(self, packet: bytes, repeat: int) -> int:
    """The kernel's mean ns of one run of `packet`."""
    return bpf_runner.test_run_repeat(self.prog_fd, packet, repeat)

  def drain(self) -> None:
    """Consume the ring, as fd does every turn of its loop."""
    if self.ring:
      self.libbpf.ring_buffer__consume(self.ring)

  def stats(self) -> dict[int, int]:
    """`fwl_flow_stats`, by slot."""
    return bpf_runner.read_percpu_slots(self.libbpf, self.obj,
                                        b"fwl_flow_stats")

  def close(self) -> None:
    """Free everything."""
    if self.ring:
      self.libbpf.ring_buffer__free(self.ring)
    self.libbpf.bpf_object__close(self.obj)
    self._compiled.__exit__(None, None, None)


def measure_kind(kind: str, repeat: int, flows: int, batch: int,
                 base_port: int) -> dict:
  """Both shapes for one configuration."""
  c_source = emitter.emit(analyzer.analyze(parser.parse(
    policy_source(kind))))
  lo = Loaded(c_source)
  try:
    # Established: open the flow, then its packets.
    lo.run(frame(1000, True), 1)
    lo.drain()
    est = lo.run(frame(1000, False), repeat)
    # New: one SYN per flow, each its own run.
    costs = []
    for i in range(flows):
      costs.append(lo.run(frame(base_port + i, True), 1))
      if (i + 1) % batch == 0:
        lo.drain()
    lo.drain()
    stats = lo.stats()
  finally:
    lo.close()
  return {"kind": kind, "established_ns": est,
          "new_ns": statistics.fmean(costs),
          "new_median_ns": statistics.median(costs),
          "drained": lo.drained, "stats": stats}


def format_table(rows: list[dict]) -> str:
  """The results as a markdown table, the price over `off` beside each."""
  off = next(r for r in rows if r["kind"] == "off")
  lines = ["| configuration | established, ns/packet | over off | "
           "new flow, ns (mean) | over off | records |",
           "|---|---|---|---|---|---|"]
  for r in rows:
    d_est = r["established_ns"] - off["established_ns"]
    d_new = r["new_ns"] - off["new_ns"]
    over_est = "" if r is off else f"{d_est:+.0f}"
    over_new = "" if r is off else f"{d_new:+.0f}"
    lines.append(
      f"| {r['kind']} | {r['established_ns']:.0f} | {over_est} | "
      f"{r['new_ns']:.0f} | {over_new} | {r['drained']} |")
  return "\n".join(lines)


def main(argv=None) -> int:
  """Command line entry point."""
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  ap.add_argument("--repeat", type=int, default=1000000)
  ap.add_argument("--flows", type=int, default=20000)
  ap.add_argument("--batch", type=int, default=1000)
  ap.add_argument("--rounds", type=int, default=3)
  ap.add_argument("--json", help="write the raw results here")
  args = ap.parse_args(argv)
  rows = []
  for kind in KINDS:
    runs = [measure_kind(kind, args.repeat, args.flows, args.batch,
                         10000 + r * args.flows)
            for r in range(args.rounds)]
    best = {
      "kind": kind,
      "established_ns": statistics.median(
        x["established_ns"] for x in runs),
      "new_ns": statistics.median(x["new_ns"] for x in runs),
      "drained": runs[-1]["drained"],
      "stats": runs[-1]["stats"],
      "runs": runs,
    }
    rows.append(best)
  print(format_table(rows))
  if args.json:
    with open(args.json, "w", encoding="utf-8") as fh:
      json.dump({"repeat": args.repeat, "flows": args.flows,
                 "rounds": args.rounds, "rows": rows}, fh, indent=1,
                default=str)
  return 0


if __name__ == "__main__":
  sys.exit(main())
