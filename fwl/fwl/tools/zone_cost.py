"""What `stats` and `drop_events` cost an XDP zone per packet, on this
machine.

Loads the same `@xdp` program once per configuration:

  off          neither: what every packet costs anyway
  stats        `stats = on`: the verdict counters
  drops        `drop_events = on` (100 a second): a flood of drops is
               past the budget after the first hundred
  drops_every  `drop_events = 1000000`: every drop recorded
  both         `stats = on drop_events = on`

of one of two policies:

  gateway  a WAN zone as a gateway writes it: established and related
           traffic allowed (conntrack), a blocklist table, two port
           rules, `default drop`
  minimal  `default drop` after one port rule: the smallest program
           that still parses a packet

and runs it with BPF_PROG_TEST_RUN in two shapes:

  allowed  a packet the policy allows (in `gateway`, a packet of an
           established flow, opened first), `--repeat` times in one run:
           the kernel's mean per packet
  dropped  a packet the default drops, `--drops` times. In one run
           where at most a hundred of them are recorded -- with `drops`
           that is the path past the rate: all but the first hundred are
           suppressed. With `drops_every` every one is recorded, so the
           runs are of `--batch` (what the ring holds), the ring drained
           between them, outside the timing, as fd drains it, and the
           figure is the mean of the runs' means.

The figure is the kernel's own time of a run, test harness included: no
NIC, no driver. The difference from `off` is the price.

Needs CAP_BPF; run it in a network namespace (it attaches nothing):

  sudo unshare --net --mount sh -c \\
    'mount -t bpf bpf /sys/fs/bpf && python3 -m fwl.tools.zone_cost'
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys

from fwl import analyzer, bpf_runner, drop_abi, emitter, parser, pkt

KINDS = {
  "off": "",
  "stats": "stats = on",
  "drops": "drop_events = on",
  "drops_every": "drop_events = 1000000",
  "both": "stats = on drop_events = on",
}

POLICIES = {
  "gateway": (
    'table blocked {{ kind = cidr4 max = 1024 source = "/x" }}\n'
    "zone wan = [wan0]{attrs}\n"
    "@xdp(wan)\n"
    "allow if conntrack(pkt).state in [established, related]\n"
    "drop if pkt.src_ip in blocked\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 443\n"
    "allow if pkt.proto == udp and pkt.dst_port == 51820\n"
    "default drop\n"),
  "minimal": (
    "zone wan = [wan0]{attrs}\n"
    "@xdp(wan)\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 443\n"
    "default drop\n"),
}


def policy_source(policy: str, kind: str) -> str:
  """The FWL text of one of POLICIES in one of KINDS."""
  attrs = KINDS[kind]
  return POLICIES[policy].format(
    attrs=f" {{ {attrs} }}" if attrs else "")


def frame(dport: int, syn: bool) -> bytes:
  """A TCP frame from outside to `dport`, SYN or ACK."""
  flag = "syn=true" if syn else "ack=true"
  spec = pkt.parse_builder(
    f'tcp(src_ip="203.0.113.7", dst_ip="192.0.2.10", src_port=40000, '
    f'dst_port={dport}, {flag})')
  return pkt.build_packet(spec).raw


class Loaded:
  """One configuration's object, loaded, its ring drained on demand."""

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
      self.obj, b"fwl_drop_events")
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

  def drop_stats(self) -> dict[str, int]:
    """`fwl_drop_stats`, by name."""
    slots = bpf_runner.read_percpu_slots(self.libbpf, self.obj,
                                         b"fwl_drop_stats")
    return {drop_abi.STATS[k]: v for k, v in slots.items()}

  def verdicts(self) -> dict[str, dict[str, int]]:
    """The verdict counters, by verdict."""
    return bpf_runner.read_verdicts(self.libbpf, self.obj)

  def close(self) -> None:
    """Free everything."""
    if self.ring:
      self.libbpf.ring_buffer__free(self.ring)
    self.libbpf.bpf_object__close(self.obj)
    self._compiled.__exit__(None, None, None)


def measure_kind(policy: str, kind: str, repeat: int, drops: int,
                 batch: int) -> dict:
  """Both shapes for one configuration of one policy."""
  c_source = emitter.emit(analyzer.analyze(parser.parse(
    policy_source(policy, kind))))
  lo = Loaded(c_source)
  try:
    # Allowed: open the flow (a no-op where nothing tracks one), then
    # its packets.
    lo.run(frame(443, True), 1)
    allowed = lo.run(frame(443, False), repeat)
    # Dropped: in one run, unless every drop is a record, and then in
    # batches the ring can hold, drained between them.
    if kind != "drops_every":
      batch = drops
    costs = []
    for _ in range(max(drops // batch, 1)):
      costs.append(lo.run(frame(23, True), batch))
      lo.drain()
    stats = lo.drop_stats()
    verdicts = lo.verdicts()
  finally:
    lo.close()
  return {"policy": policy, "kind": kind, "allowed_ns": allowed,
          "dropped_ns": statistics.fmean(costs), "drained": lo.drained,
          "drop_stats": stats, "verdicts": verdicts}


def format_table(rows: list[dict]) -> str:
  """One policy's results as a markdown table, the price over `off`
  beside each."""
  off = next(r for r in rows if r["kind"] == "off")
  lines = ["| configuration | allowed, ns/packet | over off | "
           "dropped, ns/packet | over off | records written |",
           "|---|---|---|---|---|---|"]
  for r in rows:
    d_ok = r["allowed_ns"] - off["allowed_ns"]
    d_drop = r["dropped_ns"] - off["dropped_ns"]
    over_ok = "" if r is off else f"{d_ok:+.0f}"
    over_drop = "" if r is off else f"{d_drop:+.0f}"
    lines.append(
      f"| {r['kind']} | {r['allowed_ns']:.0f} | {over_ok} | "
      f"{r['dropped_ns']:.0f} | {over_drop} | {r['drained']} |")
  return "\n".join(lines)


def main(argv=None) -> int:
  """Command line entry point."""
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  ap.add_argument("--repeat", type=int, default=2000000)
  ap.add_argument("--drops", type=int, default=600000)
  ap.add_argument("--batch", type=int, default=3000)
  ap.add_argument("--rounds", type=int, default=5)
  ap.add_argument("--policy", choices=sorted(POLICIES), action="append")
  ap.add_argument("--json", help="write the raw results here")
  args = ap.parse_args(argv)
  out = {}
  for policy in args.policy or sorted(POLICIES):
    rows = []
    for kind in KINDS:
      runs = [measure_kind(policy, kind, args.repeat, args.drops,
                           args.batch)
              for _ in range(args.rounds)]
      rows.append({
        "policy": policy, "kind": kind,
        "allowed_ns": statistics.median(x["allowed_ns"] for x in runs),
        "dropped_ns": statistics.median(x["dropped_ns"] for x in runs),
        "allowed_range": [min(x["allowed_ns"] for x in runs),
                          max(x["allowed_ns"] for x in runs)],
        "dropped_range": [min(x["dropped_ns"] for x in runs),
                          max(x["dropped_ns"] for x in runs)],
        "drained": runs[-1]["drained"],
        "drop_stats": runs[-1]["drop_stats"],
        "verdicts": runs[-1]["verdicts"],
        "runs": runs,
      })
    out[policy] = rows
    print(f"### {policy}\n")
    print(format_table(rows))
    print()
  if args.json:
    with open(args.json, "w", encoding="utf-8") as fh:
      json.dump({"repeat": args.repeat, "drops": args.drops,
                 "batch": args.batch, "rounds": args.rounds,
                 "policies": out}, fh, indent=1, default=str)
  return 0


if __name__ == "__main__":
  sys.exit(main())
