"""Where does the 30% go when the frames are broadcast?

`l13_05` found seven of eight traffic shapes within +-9% of the
uniform baseline and one outlier: broadcast at 70.3%. Multicast is
fine at 104%, so "anything not unicast lands on one queue" is not the
explanation, and a ratio on its own does not say what to fix.

This drives ONE fixed rate -- no binary search, so both shapes see
identical offered load -- and samples the DUT's per-queue receive
counters and per-CPU time around each run. If broadcast collapses
onto fewer queues the distribution shows it; if it costs more per
packet on the same spread of queues, the CPU time shows that instead.
Those are different bugs with different fixes.
"""
import argparse
import importlib.util
import json
import pathlib
import statistics
import sys

HERE = pathlib.Path(__file__).resolve().parent

def _load(name, filename):
  spec = importlib.util.spec_from_file_location(name, HERE / filename)
  module = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(module)
  return module

rfc = _load("rfc2544", "l13_02_rfc2544_throughput.py")

def per_queue(dut, iface):
  """{queue index: xdp redirect count} for one interface."""
  out = dut.sh(f"ethtool -S {iface} 2>/dev/null | "
               "grep -E '^ *rx[0-9]+_xdp_redirect:'")
  got = {}
  for line in out.stdout.splitlines():
    name, _, value = line.strip().partition(":")
    got[int(name[2:].split("_")[0])] = int(value)
  return got

def cpu_jiffies(dut):
  """{cpu: (busy, total)} from /proc/stat."""
  out = dut.sh("grep '^cpu[0-9]' /proc/stat")
  got = {}
  for line in out.stdout.splitlines():
    f = line.split()
    v = [int(x) for x in f[1:]]
    got[f[0]] = (sum(v) - v[3] - v[4], sum(v))
  return got

def spread(counts):
  """How unevenly the load landed: 1.0 is perfectly even."""
  live = [c for c in counts.values() if c > 0]
  if not live:
    return 0.0, 0
  return (statistics.mean(live) / max(live)), len(live)

def main():
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--dut-host", required=True)
  ap.add_argument("--rx-iface", required=True)
  ap.add_argument("--tx-iface", required=True)
  ap.add_argument("--gen-iface", required=True)
  ap.add_argument("--dst-mac", required=True)
  ap.add_argument("--gen-cpus", default="0,1,2,3,4,5")
  ap.add_argument("--pps", type=int, default=1500000,
                  help="fixed offered rate, identical for every shape")
  ap.add_argument("--seconds", type=float, default=15)
  ap.add_argument("--frames", default="imix")
  ap.add_argument("--out", default="/tmp/broadcast-probe")
  args = ap.parse_args()

  mix = rfc.parse_mixes(args.frames)[0]
  cpus = [int(c) for c in args.gen_cpus.split(",")]
  dut = rfc.Dut(args.dut_host)
  out = pathlib.Path(args.out)
  out.mkdir(parents=True, exist_ok=True)

  shapes = [("uniform", []),
            ("broadcast", ["dst_mac ff:ff:ff:ff:ff:ff"]),
            ("multicast", ["dst_mac 01:00:5e:00:00:01"])]

  print(f"{args.pps:,} pps fixed, {mix.label} frames, "
        f"{args.seconds:g}s per shape\n")
  results = []
  for label, extra in shapes:
    direction = rfc.Direction(args.gen_iface, cpus, args.dst_mac,
                              args.rx_iface, args.tx_iface,
                              extra=extra)
    gen = rfc.Generator([direction], mix)
    gen.configure(args.pps)

    q0 = per_queue(dut, args.rx_iface)
    c0 = cpu_jiffies(dut)
    before = dut.counters(args.rx_iface, args.tx_iface)
    sent, elapsed = gen.run_for(args.seconds)
    after = dut.counters(args.rx_iface, args.tx_iface)
    q1 = per_queue(dut, args.rx_iface)
    c1 = cpu_jiffies(dut)
    gen.cleanup()

    delta = {q: q1.get(q, 0) - v for q, v in q0.items()}
    even, live = spread(delta)
    busy = {}
    for cpu, (b1, t1) in c1.items():
      b0, t0 = c0.get(cpu, (b1, t1))
      if t1 > t0:
        busy[cpu] = 100.0 * (b1 - b0) / (t1 - t0)
    delivered = after.get("tx_xdp", 0) - before.get("tx_xdp", 0)
    missed = after["missed"] - before["missed"]
    offered = sum(sent.values())
    cycles = sum(busy.values())
    per_pkt = (cycles / (delivered / elapsed)) if delivered else 0

    print(f"{label:>10}: delivered {delivered:>11,}  missed {missed:>9,}  "
          f"queues {live}  evenness {even:.2f}  "
          f"cpu {sum(busy.values()) / len(busy):5.1f}%  "
          f"cpu-per-Mpps {per_pkt * 1e6:6.1f}")
    print(f"{'':>12}per-queue: "
          f"{[delta.get(q, 0) for q in sorted(delta)]}")
    results.append({"shape": label, "offered": offered,
                    "delivered": delivered, "missed": missed,
                    "elapsed_s": round(elapsed, 2),
                    "queues_live": live, "evenness": round(even, 3),
                    "per_queue": {str(k): v for k, v in delta.items()},
                    "cpu_busy_pct": {k: round(v, 1)
                                     for k, v in busy.items()}})

  (out / "broadcast-probe.json").write_text(json.dumps(results, indent=2))
  print(f"\nraw: {out / 'broadcast-probe.json'}")
  return 0

if __name__ == "__main__":
  sys.exit(main())
