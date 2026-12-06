#!/usr/bin/env python3
"""What a FirewallPolicy in front of ingress-nginx costs, on kind.

Small, and not a benchmark of record: one workstation runs the load
generator, both nodes, nginx and the backends, so the numbers say what
the policy costs relative to the same path without it, and nothing
about what nginx or f do on real machines. docs/ingress.md,
"Measured", has a run.

Runs against the cluster tests/e2e/kind_ingress.py leaves without
`--delete` (ingress-nginx behind a LoadBalancer address of f's own,
host `blue.example.test` routed to a backend). The load generator is
fortio, as containers on kind's docker network, so every request takes
the whole path: ARP for the address, the node's uplink, f's
translation, the controller pod's veth (where the FirewallPolicy's
rules run), nginx, the backend.

  rate     `--rounds` times, alternating: the policy absent, then in
           force. Each time, `--seconds` of requests as fast as
           `--connections` kept-alive connections carry them, then the
           same at `--qps` for the latency. With the policy every
           packet of every connection passes its rules (the ban
           lookup, the SYN tests); none fires.
  ban      a second fortio opens a new connection for every request,
           as fast as it can, from its own address, while the first
           measures at `--qps`. Without the policy nginx serves both;
           with it the hammering source is banned at its 21st
           connection and its packets are dropped at the veth. Printed:
           what the measured client saw and how many requests the
           hammering one got answered.

nginx closes a kept-alive connection after 1000 requests by default,
which at these rates is hundreds of new connections a second from one
source: a hammer, to the policy. The script sets the controller's
`keep-alive-requests` high for the run (and leaves it so).

The medians and ranges are printed, and with `--json FILE` every run
is written.
"""

import argparse
import json
import os
import pathlib
import statistics
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
FORTIO = "fortio/fortio:1.77.0"
POLICY = REPO / "deploy" / "examples" / "ingress" / "ingress-guard.yaml"
HAMMER = "f-ingress-bench-hammer"

def parse_fortio(text):
  """A fortio `-json -` result: requests a second, the mean and the
  percentiles in microseconds, and the answers by status code (fortio
  writes -1 for a request that got none)."""
  doc = json.loads(text[text.index("{"):])
  hist = doc["DurationHistogram"]
  pct = {float(p["Percentile"]): p["Value"] * 1e6
         for p in hist.get("Percentiles") or ()}
  return {"qps": doc["ActualQPS"], "mean_us": hist["Avg"] * 1e6,
          "p50_us": pct.get(50.0), "p99_us": pct.get(99.0),
          "codes": {str(k): v for k, v in doc["RetCodes"].items()}}

def summary(runs, key):
  """(median, least, most) of `key` over `runs`."""
  values = [r[key] for r in runs]
  return statistics.median(values), min(values), max(values)

def answered(run):
  """How many of a run's requests got a 200."""
  return run["codes"].get("200", 0)

def fortio_argv(args, qps, seconds, keepalive=True, name=None):
  """The docker command line of one fortio run."""
  argv = [args.docker, "run", "--rm", "--network", "kind"]
  if name:
    argv += ["--name", name]
  argv += [FORTIO, "load", "-quiet", "-json", "-", "-r", "0.00001",
           "-qps", str(qps), "-c", str(args.connections), "-t",
           f"{seconds}s", "-timeout", "2s", "-allow-initial-errors",
           "-H", f"Host: {args.host}"]
  if not keepalive:
    argv += ["-keepalive=false"]
  return argv + [f"http://{args.address}/hostname"]

def fortio(args, qps, seconds=None):
  """One measured run."""
  r = subprocess.run(fortio_argv(args, qps, seconds or args.seconds),
                     capture_output=True, text=True, check=True)
  return parse_fortio(r.stdout)

def kubectl(args, *argv, stdin=None, check=True):
  """kubectl against the cluster under test."""
  return subprocess.run(
    [args.kubectl, "--kubeconfig", args.kubeconfig, *argv], input=stdin,
    capture_output=True, text=True, check=check).stdout

def kubectl_f(args, *argv):
  """`kubectl f` from this tree."""
  env = dict(os.environ, PYTHONPATH=str(REPO / "kubectl-f"))
  return subprocess.run(
    [sys.executable, "-m", "kubectl_f", "--kubectl", args.kubectl,
     "--kubeconfig", args.kubeconfig, *argv], capture_output=True,
    text=True, env=env, check=False).stdout

def policy(args, on):
  """Put the FirewallPolicy in force on every node, or remove it."""
  if on:
    kubectl(args, "apply", "-f", str(args.policy))
  else:
    kubectl(args, "delete", "--ignore-not-found", "-f", str(args.policy))
  kubectl_f(args, "status", "--wait")
  time.sleep(2)

def rate(args, out):
  """The path with and without the policy, alternating."""
  for rnd in range(args.rounds):
    for on in (False, True):
      policy(args, on)
      for qps in (0, args.qps):
        run = fortio(args, qps)
        run.update(policy=on, asked_qps=qps, round=rnd)
        out.append(run)
        print(f"  round {rnd} {'policy' if on else 'none  '} "
              f"qps={qps or 'max':>5}: {run['qps']:9.0f}/s mean "
              f"{run['mean_us']:6.0f} us p99 {run['p99_us']:6.0f} us "
              f"{run['codes']}", flush=True)

def ban(args, out):
  """A hammering source beside the measured client, with and without
  the policy."""
  for on in (False, True):
    policy(args, on)
    subprocess.run([args.docker, "rm", "-f", HAMMER], capture_output=True,
                   check=False)
    hammer = subprocess.Popen(
      fortio_argv(args, 0, args.seconds + 6, keepalive=False, name=HAMMER),
      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(3)
    run = fortio(args, args.qps)
    got = parse_fortio(hammer.communicate()[0])
    run.update(policy=on, asked_qps=args.qps, hammer=got)
    out.append(run)
    print(f"  {'policy' if on else 'none  '}: the measured client "
          f"{run['qps']:7.0f}/s mean {run['mean_us']:6.0f} us p99 "
          f"{run['p99_us']:6.0f} us {run['codes']}; the hammering one got "
          f"{answered(got)} answers ({got['codes']})", flush=True)
    if on:
      print(kubectl_f(args, "bans").rstrip())
      for line in kubectl_f(args, "bans").splitlines():
        words = line.split()
        if len(words) > 3:
          kubectl_f(args, "unban", words[3])

def report(rates):
  """The rate phase's medians."""
  for on in (False, True):
    for asked in sorted({r["asked_qps"] for r in rates}):
      runs = [r for r in rates if r["policy"] is on
              and r["asked_qps"] == asked]
      if not runs:
        continue
      q, m, p = (summary(runs, k) for k in ("qps", "mean_us", "p99_us"))
      print(f"{'with the policy' if on else 'without it     '} "
            f"{'at ' + str(asked) + '/s' if asked else 'flat out':>10}: "
            f"{q[0]:8.0f} requests/s ({q[1]:.0f}-{q[2]:.0f}), mean "
            f"{m[0]:.0f} us ({m[1]:.0f}-{m[2]:.0f}), p99 {p[0]:.0f} us "
            f"({p[1]:.0f}-{p[2]:.0f})")

def main():
  """Run the phases and print the summary."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--kubeconfig", required=True)
  ap.add_argument("--address", required=True,
                  help="the controller Service's LoadBalancer address")
  ap.add_argument("--host", default="blue.example.test")
  ap.add_argument("--policy", type=pathlib.Path, default=POLICY)
  ap.add_argument("--rounds", type=int, default=5)
  ap.add_argument("--seconds", type=int, default=15)
  ap.add_argument("--connections", type=int, default=8)
  ap.add_argument("--qps", type=int, default=5000)
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--json", type=pathlib.Path)
  ap.add_argument("phases", nargs="*", default=["rate", "ban"])
  args = ap.parse_args()
  kubectl(args, "-n", "ingress-nginx", "patch", "configmap",
          "ingress-nginx-controller", "--type", "merge", "-p",
          json.dumps({"data": {"keep-alive-requests": "100000000"}}))
  time.sleep(10)
  rates, bans = [], []
  try:
    if "rate" in args.phases:
      print("rate: the same path without and with the policy")
      rate(args, rates)
    if "ban" in args.phases:
      print("ban: a source opening connections as fast as it can")
      ban(args, bans)
  finally:
    policy(args, False)
  print()
  report(rates)
  if args.json:
    args.json.write_text(json.dumps({"rate": rates, "ban": bans}, indent=1)
                         + "\n")
  return 0

if __name__ == "__main__":
  os.environ.setdefault("PYTHONUNBUFFERED", "1")
  sys.exit(main())
