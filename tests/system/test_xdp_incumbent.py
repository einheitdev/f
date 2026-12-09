#!/usr/bin/env python3
"""fd never evicts an XDP program it did not attach, and still restarts.

An XDP attachment outlives the process that made it. So the program on
an interface at fd's start is either fd's own, left by a previous run
that died, or somebody else's -- on a Kubernetes node, the CNI's. fd
used to attach with XDP_FLAGS_DRV_MODE alone, which replaces whatever
is there, so a cold start silently evicted Cilium. It now replaces only
a program fwl emitted and refuses anything else, naming it.

Three scenarios against the real fd and the real kernel, in a netns:

  1. A foreign program is on the zone's interface: fd refuses to start,
     names the program, and leaves it attached.
  2. The interface is empty: fd attaches.
  3. fd is SIGKILLed -- its program stays attached and its instance
     lock file stays behind -- and a new fd starts over both. This is
     the container restart that used to refuse forever when the lock
     was a pid in /tmp (RELEASE_GAP_MAP.md I-A3).

`ip netns exec` remounts /sys, which hides the host bpffs, so fd is
given a bpffs of its own in that private mount namespace; nothing is
pinned on the host. Needs root.
"""

import argparse
import os
import pathlib
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

FD = None
FWL = None
NS = "fxdp"
IFACE = "vt0"
PIN = pathlib.Path(f"/sys/fs/bpf/fxdp-check-{os.getpid()}")

FOREIGN_C = """
#include <linux/bpf.h>
#define SEC(n) __attribute__((section(n), used))
SEC("xdp") int foreign_prog(struct xdp_md *ctx) { return XDP_PASS; }
char _license[] SEC("license") = "GPL";
"""

POLICY = f"""zone lan = [{IFACE}]

@xdp(lan)
default allow
"""


def sh(*args, check=True, **kw):
  """Run a command, echoing it; returns CompletedProcess."""
  print("+", " ".join(map(str, args)))
  return subprocess.run(list(map(str, args)), check=check, text=True,
                        capture_output=True, **kw)


def xdp_prog_name():
  """Name of the XDP program on IFACE in NS, or '' if none."""
  out = sh("ip", "-n", NS, "-d", "link", "show", IFACE).stdout
  for line in out.splitlines():
    words = line.split()
    if words[:1] == ["prog/xdp"] and "name" in words:
      return words[words.index("name") + 1]
  return ""


def run_fd(work, seconds):
  """Start fd in NS; return (Popen, log path)."""
  log = work / f"fd-{time.monotonic_ns()}.log"
  fh = open(log, "w")
  proc = subprocess.Popen(
      # `ip netns exec` remounts /sys, which hides the host bpffs; give
      # fd a bpffs of its own in that private mount namespace.
      ["ip", "netns", "exec", NS, "sh", "-c",
       "mount -t bpf bpf /sys/fs/bpf && exec \"$0\" \"$@\"",
       str(FD),
       "-s", f"ipc://{work}/fd.sock", "--pin-path", str(PIN),
       "--bundle-dir", str(work / "bundles"), "run"],
      stdout=fh, stderr=subprocess.STDOUT)
  deadline = time.time() + seconds
  while time.time() < deadline and proc.poll() is None:
    if "armed" in log.read_text() or "READY" in log.read_text():
      break
    time.sleep(0.2)
  return proc, log


def main():
  """Run the three checks and print a verdict per check."""
  results = {}
  work = pathlib.Path(tempfile.mkdtemp(prefix="fxdp-"))
  try:
    sh("ip", "netns", "add", NS)
    sh("ip", "-n", NS, "link", "add", IFACE, "type", "veth", "peer",
       "name", "vt1")
    for d in (IFACE, "vt1", "lo"):
      sh("ip", "-n", NS, "link", "set", d, "up")
    (work / "foreign.c").write_text(FOREIGN_C)
    sh("clang", "-O2", "-target", "bpf",
       "-I/usr/include/x86_64-linux-gnu", "-c", work / "foreign.c", "-o",
       work / "foreign.o")
    (work / "rules.fw").write_text(POLICY)
    (work / "bundles").mkdir()
    sh(*FWL, "compile", work / "rules.fw", "--bundle",
       work / "bundles" / "b1")
    os.symlink("b1", work / "bundles" / "current")

    # 1. Foreign program present: fd must refuse and name it.
    sh("ip", "-n", NS, "link", "set", "dev", IFACE, "xdpgeneric", "obj",
       work / "foreign.o", "sec", "xdp")
    before = xdp_prog_name()
    proc, log = run_fd(work, 15)
    try:
      rc = proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
      proc.kill()
      rc = "still running"
    text = log.read_text()
    after = xdp_prog_name()
    results["refuses foreign program"] = (
        rc not in (0, "still running") and "foreign_prog" in text
        and after == before == "foreign_prog",
        f"rc={rc} before={before} after={after} "
        f"msg={[ln for ln in text.splitlines() if 'refus' in ln][:1]}")

    # 2. Empty interface: fd attaches.
    sh("ip", "-n", NS, "link", "set", "dev", IFACE, "xdpgeneric", "off")
    proc, log = run_fd(work, 20)
    attached = xdp_prog_name()
    alive = proc.poll() is None
    results["attaches to an empty interface"] = (
        alive and attached.startswith("fwl_"),
        f"alive={alive} prog={attached}")

    # 3. SIGKILL leaves its program and its lock file; a new fd starts.
    proc.send_signal(signal.SIGKILL)
    proc.wait()
    left = xdp_prog_name()
    proc2, log2 = run_fd(work, 20)
    alive2 = proc2.poll() is None
    attached2 = xdp_prog_name()
    text2 = log2.read_text()
    results["restarts over its own leftovers"] = (
        alive2 and attached2.startswith("fwl_") and left.startswith("fwl_")
        and "already running" not in text2,
        f"left={left} alive={alive2} prog={attached2}")
    proc2.terminate()
    try:
      proc2.wait(timeout=15)
    except subprocess.TimeoutExpired:
      proc2.kill()
  finally:
    sh("ip", "netns", "del", NS, check=False)
    shutil.rmtree(PIN, ignore_errors=True)
    print("logs in", work)
  ok = True
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


def cli():
  """Parse arguments, check for root, and run."""
  global FD, FWL
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd", help="path to the fwd binary")
  ap.add_argument(
    "--fwl", default=shutil.which("fwl") or "fwl",
    help="the compiler, as a command; split like a shell word list, so "
         "--fwl 'fwl/.venv/bin/fwl' or 'python3 -m fwl.cli' both work")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("this test attaches real XDP programs and needs root",
          file=sys.stderr)
    return 2
  FD = pathlib.Path(args.fd).resolve()
  if not FD.exists():
    print(f"no fd binary at {args.fd}", file=sys.stderr)
    return 2
  FWL = shlex.split(args.fwl)
  return main()


if __name__ == "__main__":
  sys.exit(cli())
