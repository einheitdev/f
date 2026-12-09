#!/usr/bin/env python3
"""What XDP NodePort acceleration buys a node, in network namespaces, as
root.

The topology of tests/system/test_xdp_nodeport.py (two nodes and a
client on one L2 of veths, real fd, the agent's policy for
`nodeports: "1"`, `nodeport-mode: snat`): an iperf3 server in pb, a pod
on node B, behind a NodePort on node A, so every packet of the flow
crosses node A's uplink twice -- in, translated, and back out. Node A
runs one of two bundles, switched by a reload between rounds: the
agent's policy with `accelerate = xdp` (the XDP object on its uplink in
driver mode) and the same without it (the tc programs alone). Both
rounds have everything else the same: the XDP program that passes
everything on the switch's port to node A (which a veth's XDP_TX
needs), every sender filling in its checksums.

Per mode and direction it reports iperf3's throughput, the host's CPU
time per GB moved (all of /proc/stat's busy time: client, server, both
nodes and the switch share this machine's CPUs), and node A's BPF
programs' runs and mean ns per run (`BPF_ENABLE_STATS`, held on a file
descriptor for the run only). Then UDP at 64-byte payloads, unlimited:
datagrams per second the server received.

What it does not say: what a NIC's driver-mode XDP saves. On a veth the
frame arrives as an skb whatever runs, and XDP converts it to an XDP
buffer and the peer builds an skb again -- the costs real XDP avoids
are paid here either way. docs/performance.md has the numbers and says
so.

  sudo unshare -m --propagation private \\
    env PYTHONPATH=agent:fwl python3 tests/perf/nodeport_xdp_cost.py \\
      --fd build/fwd --fwl fwl --rounds 3 --seconds 10
"""

import argparse
import ctypes
import dataclasses
import json
import os
import pathlib
import shlex
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "system"))
sys.path.insert(0, str(REPO / "tests" / "perf"))

import nodeport_dsr_cost as cost  # noqa: E402
import test_xdp_nodeport as xnp  # noqa: E402

from f_agent import identity as ids  # noqa: E402
from f_agent import model  # noqa: E402
from f_agent import translate  # noqa: E402

topo = xnp.topo
IPERF_PORT = 5201
IPERF_NODEPORT = 30521
_STAT_BUSY = (0, 1, 2, 5, 6, 7)


def cluster():
  """test_dsr's cluster with an iperf3 port on the Service, snat."""
  c = topo.cluster()
  for n in list(c.nodes):
    c.nodes[n] = model.Node(n, (topo.ADDR[n],), topo.CIDR[n])
  svc = c.services["x/web"]
  c.services["x/web"] = dataclasses.replace(svc, ports=svc.ports + (
      model.ServicePort("iperf", IPERF_PORT, "TCP", IPERF_PORT,
                        node_port=IPERF_NODEPORT),
      model.ServicePort("iperfu", IPERF_PORT, "UDP", IPERF_PORT,
                        node_port=IPERF_NODEPORT)))
  sl = c.slices["x/web-4"]
  c.slices["x/web-4"] = dataclasses.replace(sl, ports=sl.ports + (
      ("iperf", IPERF_PORT, "TCP"), ("iperfu", IPERF_PORT, "UDP")))
  return c


def setup_node(work, n, c):
  """Stage node `n`'s bundles: v1 accelerated, v2 not."""
  (work / "bpffs").mkdir(parents=True)
  topo.sh("mount", "-t", "bpf", "bpf", work / "bpffs")
  (work / "bundles").mkdir()
  config = translate.Config(node_name=n, nodeports=True,
                            nodeport_acceleration="xdp", masquerade=False,
                            sockets=False, table_dir=str(work / "tables"))
  plan = translate.translate(c, ids.Allocator(), config)
  (work / "fd.yaml").write_text(
      "watch:\n  enabled: false\n"
      f"  source: {work}/rules.fw\n"
      f"  compiled_dir: {work}/bundles\n"
      "endpoints:\n  tc: tcx\n  xdp_on_veth: true\n")
  texts = {"v1": plan.text,
           "v2": plan.text.replace(" accelerate = xdp", "")}
  assert texts["v1"] != texts["v2"]
  for v, text in texts.items():
    (work / f"{v}.fw").write_text(text)
    topo.sh(*topo.FWL, "compile", work / f"{v}.fw", "--bundle",
            work / "bundles" / v)
  (work / "rules.fw").write_text(plan.text)
  os.symlink("v1", work / "bundles" / "current")
  return plan


def busy_jiffies():
  """The host's busy CPU time so far, in clock ticks."""
  with open("/proc/stat", encoding="utf-8") as fh:
    fields = fh.readline().split()[1:]
  return sum(int(fields[i]) for i in _STAT_BUSY)


def iperf(args):
  """iperf3 from the client to node A's NodePort; its JSON report."""
  out = topo.in_ns(topo.CLIENT, "import subprocess, sys; "
                   "sys.stdout.write(subprocess.run(sys.argv[1:], "
                   "capture_output=True, text=True).stdout)",
                   "iperf3", "-c", topo.A_IP, "-p", str(IPERF_NODEPORT),
                   "-J", *args, timeout=120)
  return json.loads(out)


def measure(lib, fd_a, seconds):
  """One round of each test; per test the numbers."""
  hz = os.sysconf("SC_CLK_TCK")
  ids_a = cost.prog_ids(fd_a.proc.pid)
  out = {}
  tests = {
    "tcp_download": ["-t", str(seconds), "-R"],
    "tcp_upload": ["-t", str(seconds)],
    "udp_64": ["-t", str(seconds), "-u", "-b", "0", "-l", "64"],
  }
  for name, argv in tests.items():
    before = cost.prog_stats(lib, ids_a)
    b0 = busy_jiffies()
    t0 = time.monotonic()
    rep = iperf(argv)
    wall = time.monotonic() - t0
    busy = (busy_jiffies() - b0) / hz
    after = cost.prog_stats(lib, ids_a)
    end = rep.get("end", {})
    if name.startswith("udp"):
      s = end.get("sum", {})
      packets = s.get("packets", 0) - s.get("lost_packets", 0)
      res = {"received_pps": round(packets / max(s.get("seconds", 1), 1e-9)),
             "lost_percent": round(s.get("lost_percent", 0.0), 2)}
      moved = s.get("bytes", 0)
    else:
      s = end.get("sum_received", {})
      moved = s.get("bytes", 0)
      res = {"gbit_s": round(s.get("bits_per_second", 0) / 1e9, 3)}
    res["cpu_s_per_gb"] = round(busy / max(moved / 1e9, 1e-9), 2)
    res["host_busy_cpu_s"] = round(busy, 2)
    res["wall_s"] = round(wall, 1)
    res["node_a_programs"] = cost.delta(after, before)
    out[name] = res
  return out


def run(rounds, seconds):
  """Every round, both modes: the measurements."""
  base = pathlib.Path(tempfile.mkdtemp(prefix="fdxperf-"))
  fds = {topo.NODE_A: topo.Fd(base / "a", topo.NODE_A),
         topo.NODE_B: topo.Fd(base / "b", topo.NODE_B)}
  servers = []
  lib = cost._libbpf()
  stats_fd = lib.bpf_enable_stats(cost._BPF_STATS_RUN_TIME)
  if stats_fd < 0:
    raise OSError(ctypes.get_errno(), "BPF_ENABLE_STATS")
  out = {"xdp": [], "tc": []}
  try:
    servers = topo.build_network()
    topo.sh("ip", "-n", topo.SWITCH, "link", "set", "dev", "sa", "xdpdrv",
            "obj", xnp.peer_pass(base), "sec", "xdp")
    for ns, dev in ((topo.CLIENT, "up0"), (topo.POD_A, "eth0"),
                    (topo.POD_B, "eth0"), (topo.NODE_A, "up0"),
                    (topo.NODE_B, "up0")):
      topo.sh("ip", "netns", "exec", ns, "ethtool", "-K", dev, "tx", "off")
    servers.append(topo.subprocess.Popen(
        ["ip", "netns", "exec", topo.POD_B, "iperf3", "-s", "-B",
         topo.PODS["pb"][3], "-p", str(IPERF_PORT)],
        stdout=topo.subprocess.DEVNULL, stderr=topo.subprocess.DEVNULL))
    c = cluster()
    plans = {n: setup_node(fd.work, n, c) for n, fd in fds.items()}
    if not all(fd.start() for fd in fds.values()):
      raise RuntimeError("fd did not start")
    time.sleep(0.5)
    if not all(topo.attach(fd, n, plans[n]) for n, fd in fds.items()):
      raise RuntimeError("attach failed")
    if xnp.xdp_on(topo.NODE_A)[0] != "fwl_xdp_accel":
      raise RuntimeError(
          f"no XDP object on node A: {xnp.accel(fds[topo.NODE_A])}")
    time.sleep(1)
    a = fds[topo.NODE_A]
    for _ in range(rounds):
      for mode, version in (("xdp", "v1"), ("tc", "v2")):
        r = a.ask("load", {"version": version})
        if r.get("status") != "loaded":
          raise RuntimeError(f"load {version}: {r}")
        on = xnp.xdp_on(topo.NODE_A)[0] == "fwl_xdp_accel"
        if on != (mode == "xdp"):
          raise RuntimeError(f"{mode}: XDP object on={on}")
        # Warm the neighbours and the flow paths.
        topo.in_ns(topo.CLIENT, topo.FETCH, topo.A_IP, topo.NODEPORT)
        out[mode].append(measure(lib, a, seconds))
  finally:
    os.close(stats_fd)
    for fd in fds.values():
      fd.stop()
    for s in servers:
      s.terminate()
      s.wait()
    for ns in (topo.NODE_A, topo.NODE_B, topo.SWITCH, topo.CLIENT,
               topo.POD_A, topo.POD_B):
      topo.sh("ip", "netns", "del", ns, check=False, quiet=True)
    for fd in fds.values():
      topo.sh("umount", fd.work / "bpffs", check=False, quiet=True)
  return out


def main():
  """Parse arguments and print the measurements."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd")
  ap.add_argument("--fwl", default="fwl")
  ap.add_argument("--rounds", type=int, default=3)
  ap.add_argument("--seconds", type=int, default=10)
  ap.add_argument("--out", default="")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("needs root", file=sys.stderr)
    return 2
  topo.FD = pathlib.Path(args.fd).resolve()
  topo.FWL = shlex.split(args.fwl)
  doc = run(args.rounds, args.seconds)
  text = json.dumps(doc, indent=1)
  if args.out:
    pathlib.Path(args.out).write_text(text)
  print(text)
  return 0


if __name__ == "__main__":
  sys.exit(main())
