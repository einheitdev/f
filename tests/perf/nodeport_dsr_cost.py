#!/usr/bin/env python3
"""What a NodePort costs each node, snat_remote against direct server
return, as root.

The topology and the policy of tests/system/test_dsr.py (two nodes and a
client on one L2, real fd, the agent's policy with `nodeport-mode: dsr`):
the client downloads through node A's NodePort from the backend on node
B, `--rounds` times 1 MB, first with node B in node A's `dsr_peers` (DSR)
and then without (snat_remote). For each mode it reads, from the kernel's
own statistics, how many times each node's tc programs ran and how long
they took (`BPF_ENABLE_STATS`, held on a file descriptor for the run
only, so nothing is left switched on), and the bytes each node sent
(counted on the switch).

  sudo unshare -m --propagation private \\
    env PYTHONPATH=agent:fwl python3 tests/perf/nodeport_dsr_cost.py \\
      --fd build/fwd --fwl fwl

Prints (or writes to `--out`) one JSON document: per mode, per node,
per program, `runs` and `ns_per_run`, and `bytes_sent` per node.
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

import test_dsr as topo  # noqa: E402

from f_agent import translate  # noqa: E402

# struct bpf_prog_info (include/uapi/linux/bpf.h): the offsets read.
_INFO_SIZE = 232
_NAME_OFF = 64
_RUN_TIME_OFF = 192
_RUN_CNT_OFF = 200
_BPF_STATS_RUN_TIME = 0


def _libbpf():
  lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
  lib.bpf_enable_stats.argtypes = [ctypes.c_int]
  lib.bpf_prog_get_fd_by_id.argtypes = [ctypes.c_uint32]
  lib.bpf_obj_get_info_by_fd.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
  return lib


def prog_ids(pid):
  """The ids of the BPF programs process `pid` holds open."""
  out = set()
  fdinfo = pathlib.Path(f"/proc/{pid}/fdinfo")
  for f in fdinfo.iterdir():
    try:
      text = f.read_text()
    except OSError:
      continue
    for line in text.splitlines():
      if line.startswith("prog_id:"):
        out.add(int(line.split()[1]))
  return out


def prog_stats(lib, ids):
  """{name: (runs, run_time_ns)} of programs `ids`, summed by name."""
  out = {}
  for pid in ids:
    fd = lib.bpf_prog_get_fd_by_id(pid)
    if fd < 0:
      continue
    buf = ctypes.create_string_buffer(_INFO_SIZE)
    size = ctypes.c_uint32(_INFO_SIZE)
    rc = lib.bpf_obj_get_info_by_fd(fd, buf, ctypes.byref(size))
    os.close(fd)
    if rc:
      continue
    raw = buf.raw
    name = raw[_NAME_OFF:_NAME_OFF + 16].split(b"\0")[0].decode()
    ns = int.from_bytes(raw[_RUN_TIME_OFF:_RUN_TIME_OFF + 8], "little")
    cnt = int.from_bytes(raw[_RUN_CNT_OFF:_RUN_CNT_OFF + 8], "little")
    runs, total = out.get(name, (0, 0))
    out[name] = (runs + cnt, total + ns)
  return out


def delta(after, before):
  """Per program: runs and ns per run between two readings."""
  out = {}
  for name, (runs, ns) in after.items():
    r0, n0 = before.get(name, (0, 0))
    if runs - r0:
      out[name] = {"runs": runs - r0,
                   "ns_per_run": round((ns - n0) / (runs - r0), 1)}
  return out


def measure(lib, fds, rounds):
  """Run `rounds` 1 MB downloads; per node the programs' deltas and
  the bytes it sent."""
  ids = {n: prog_ids(fd.proc.pid) for n, fd in fds.items()}
  before = {n: prog_stats(lib, ids[n]) for n in fds}
  seen = topo.sniff(2 + rounds * 0.5)
  got = [topo.in_ns(topo.CLIENT, topo.BULK, topo.A_IP, topo.NODEPORT + 2)
         for _ in range(rounds)]
  frames = seen()
  after = {n: prog_stats(lib, ids[n]) for n in fds}
  sent = {n: sum(f["len"] for f in frames
                 if f["dev"] == ("sa" if n == topo.NODE_A else "sb"))
          for n in fds}
  return {
    "downloads_ok": sum(g == "1000000" for g in got),
    "nodes": {n: {"programs": delta(after[n], before[n]),
                  "bytes_sent": sent[n]} for n in fds},
  }


def run(rounds, mode):
  """Both modes, one attach mode: the measurements."""
  base = pathlib.Path(tempfile.mkdtemp(prefix="fdsperf-"))
  fds = {topo.NODE_A: topo.Fd(base / "a", topo.NODE_A),
         topo.NODE_B: topo.Fd(base / "b", topo.NODE_B)}
  servers = []
  lib = _libbpf()
  stats_fd = lib.bpf_enable_stats(_BPF_STATS_RUN_TIME)
  if stats_fd < 0:
    raise OSError(ctypes.get_errno(), "BPF_ENABLE_STATS")
  out = {}
  try:
    servers = topo.build_network()
    c = topo.cluster()
    plans = {n: topo.setup_node(fd.work, n, mode, c)
             for n, fd in fds.items()}
    if not all(fd.start() for fd in fds.values()):
      raise RuntimeError("fd did not start")
    time.sleep(0.5)
    if not all(topo.attach(fd, n, plans[n]) for n, fd in fds.items()):
      raise RuntimeError("attach failed")
    # Warm the neighbour entries and the flow paths.
    topo.in_ns(topo.CLIENT, topo.FETCH, topo.A_IP, topo.NODEPORT)
    out["dsr"] = measure(lib, fds, rounds)
    peers = sorted(plans[topo.NODE_A].tables["dsr_peers"])
    c.nodes[topo.NODE_B] = dataclasses.replace(c.nodes[topo.NODE_B], dsr="")
    gone = sorted(set(peers) - translate.dsr_ranges(c))
    fds[topo.NODE_A].ask("batch", {"ops": [
      {"op": "del", "table": "dsr_peers", "entries": gone}]})
    topo.in_ns(topo.CLIENT, topo.FETCH, topo.A_IP, topo.NODEPORT)
    out["snat"] = measure(lib, fds, rounds)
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
  ap.add_argument("--mode", choices=("tcx", "clsact"), default="tcx")
  ap.add_argument("--rounds", type=int, default=20)
  ap.add_argument("--out", help="write the JSON here (stdout carries the "
                  "commands run)")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("needs root", file=sys.stderr)
    return 2
  topo.FD = pathlib.Path(args.fd).resolve()
  topo.FWL = shlex.split(args.fwl)
  doc = json.dumps(run(args.rounds, args.mode), indent=1)
  if args.out:
    pathlib.Path(args.out).write_text(doc + "\n")
  else:
    print(doc)
  return 0


if __name__ == "__main__":
  sys.exit(main())
