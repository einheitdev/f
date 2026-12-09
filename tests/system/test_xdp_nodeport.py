#!/usr/bin/env python3
"""XDP NodePort acceleration between two nodes, as root.

The topology of tests/system/test_dsr.py: two network namespaces for
two nodes, A and B, a third for a client X outside the cluster, all on
one L2 (a bridge in a namespace of its own), each node running the real
fd with the policy f-agent generates -- here for `nodeports: "1"` and
`nodeport-acceleration: xdp` (`--nodeport-mode snat` by default, or
`dsr`). A NodePort Service has one backend, pb, on node B.

The uplinks are veths, whose XDP_TX hands a frame to the peer, which
takes it only with NAPI on (GRO, or an XDP program of its own), and
delivers it at once only with an XDP program: the switch's port to node
A runs one that passes everything, the port to node B has none. A veth
also hands on its sender's partial checksum, which XDP cannot see, so fd
accelerates a veth only when fd.yaml says `endpoints.xdp_on_veth: true`,
as here, and every sender here fills in its checksums (`tx off`). So:

  0. both fds up, pods and uplinks attached; node A's uplink carries
     the XDP object in driver mode, node B's says why it does not (a
     veth whose peer takes no XDP frames) and runs the tc programs;
  1. X reaches the NodePort on node A, answered (pb sees node A under
     snat, X under dsr);
  2. node A's XDP object sent the flow on and (snat) its replies back:
     `forwarded` and `replied` moved, nothing fell back;
  3. 1 MB through the NodePort, whole, and the replies at XDP;
  4. a UDP datagram to the NodePort is answered;
  5. fd's listing says it: node A's uplink `driver`, node B's
     `unsupported: ...`;
  6. a reload into a policy whose uplink egress block could drop (a
     FirewallPolicy's, say) takes the object off node A's uplink, the
     NodePort still answers (the tc programs), and the listing says
     `inactive: ...`;
  7. a reload back puts it on again, and it sends again;
  8. detaching node A's uplink takes the object off.

Needs root. Run it in a mount namespace of its own, so the bpffs it
mounts is private:

  sudo unshare -m --propagation private \\
    env PYTHONPATH=agent:fwl python3 tests/system/test_xdp_nodeport.py \\
      --fd build/fwd --fwl fwl

Attaches to nothing outside the namespaces it creates.
"""

import argparse
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests" / "system"))

import test_dsr as topo  # noqa: E402

from f_agent import identity as ids  # noqa: E402
from f_agent import translate  # noqa: E402

topo.OPS.update({"list": 27, "detach": 26, "load": 28})

# What a reload into a policy with an uplink egress rule looks like.
EGRESS_RULE = ("@tc_egress(uplink)\n"
               "drop if pkt.proto == tcp and pkt.dst_port == 25\n")


# What runs on the switch's port to node A: XDP_PASS.
PEER_PASS = """
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
SEC("xdp")
int xdp_pass(struct xdp_md *ctx) { return XDP_PASS; }
char _license[] SEC("license") = "GPL";
"""


def peer_pass(work):
  """Compile PEER_PASS into `work`; the object's path."""
  src = work / "peer_pass.c"
  obj = work / "peer_pass.o"
  src.write_text(PEER_PASS)
  arch = subprocess.run(["uname", "-m"], capture_output=True, text=True,
                        check=True).stdout.strip()
  topo.sh("clang", "-O2", "-target", "bpf",
          f"-I/usr/include/{arch}-linux-gnu", "-c", src, "-o", obj)
  return obj


def setup_node(work, n, c, mode):
  """Compile the agent's policy for node `n` (accelerated) and stage it
  as v1; v2 is the same with an uplink egress rule, v3 v1 again."""
  (work / "bpffs").mkdir(parents=True)
  topo.sh("mount", "-t", "bpf", "bpf", work / "bpffs")
  (work / "bundles").mkdir()
  config = translate.Config(node_name=n, nodeports=True,
                            nodeport_mode=mode, nodeport_acceleration="xdp",
                            masquerade=False, sockets=False,
                            table_dir=str(work / "tables"))
  plan = translate.translate(c, ids.Allocator(), config)
  assert "accelerate = xdp" in plan.text
  (work / "fd.yaml").write_text(
      "watch:\n  enabled: false\n"
      f"  source: {work}/rules.fw\n"
      f"  compiled_dir: {work}/bundles\n"
      "endpoints:\n  tc: tcx\n  xdp_on_veth: true\n")
  texts = {"v1": plan.text,
           "v2": plan.text.replace("@tc_egress(uplink)\n", EGRESS_RULE, 1),
           "v3": plan.text}
  assert texts["v2"] != plan.text
  for v, text in texts.items():
    (work / f"{v}.fw").write_text(text)
    topo.sh(*topo.FWL, "compile", work / f"{v}.fw", "--bundle",
            work / "bundles" / v)
  (work / "rules.fw").write_text(plan.text)
  os.symlink("v1", work / "bundles" / "current")
  return plan


def xdp_on(node, dev="up0"):
  """The XDP program on `dev` in `node`'s namespace: (name, mode)."""
  r = topo.sh("ip", "-n", node, "-j", "-d", "link", "show", dev,
              quiet=True)
  link = json.loads(r.stdout)[0]
  xdp = link.get("xdp") or {}
  prog = (xdp.get("prog") or {}) if isinstance(xdp, dict) else {}
  return prog.get("name"), xdp.get("mode") if isinstance(xdp, dict) else None


def accel(fd):
  """fd's listing's `accelerate` section for the uplink zone."""
  return (fd.ask("list").get("accelerate") or {}).get(
      translate.UPLINK_ZONE) or {}


def stats(fd):
  """The uplink zone's XDP tally."""
  return accel(fd).get("stats") or {}


def moved(before, after):
  """What each slot of the tally moved by."""
  return {k: v - before.get(k, 0) for k, v in after.items()
          if v - before.get(k, 0)}


def run(mode):
  """Every check. Returns {name: (ok, detail)}."""
  results = {}
  base = pathlib.Path(tempfile.mkdtemp(prefix=f"fdx-{mode}-"))
  fds = {topo.NODE_A: topo.Fd(base / "a", topo.NODE_A),
         topo.NODE_B: topo.Fd(base / "b", topo.NODE_B)}
  servers = []
  try:
    servers = topo.build_network()
    # An XDP program on the switch's port to node A, so node A's XDP_TX
    # frames are taken and delivered at once (with GRO alone the peer
    # queues them until other traffic wakes it).
    topo.sh("ip", "-n", topo.SWITCH, "link", "set", "dev", "sa", "xdpdrv",
            "obj", peer_pass(base), "sec", "xdp")
    # Every sender fills in its checksums, as a NIC's frames carry them:
    # a veth hands on the stack's CHECKSUM_PARTIAL, which XDP cannot see
    # (fd.yaml `endpoints.xdp_on_veth`, f/endpoints.h).
    for ns, dev in ((topo.CLIENT, "up0"), (topo.POD_A, "eth0"),
                    (topo.POD_B, "eth0"), (topo.NODE_A, "up0"),
                    (topo.NODE_B, "up0")):
      topo.sh("ip", "netns", "exec", ns, "ethtool", "-K", dev, "tx", "off")
    c = topo.cluster()
    if mode == "snat":
      for n in list(c.nodes):
        c.nodes[n] = c.nodes[n].__class__(n, (topo.ADDR[n],), topo.CIDR[n])
    plans = {n: setup_node(fd.work, n, c, mode) for n, fd in fds.items()}

    # 0. Up.
    started = all(fd.start() for fd in fds.values())
    time.sleep(0.5)
    attached = all(topo.attach(fd, n, plans[n]) for n, fd in fds.items())
    a_xdp, b_xdp = xdp_on(topo.NODE_A), xdp_on(topo.NODE_B)
    results["0. both up; node A's uplink has the XDP object in driver "
            "mode, node B's (no NAPI on its peer) has none"] = (
        started and attached and a_xdp == ("fwl_xdp_accel", 1)
        and b_xdp[0] is None,
        f"started={started} attached={attached} A={a_xdp} B={b_xdp}")

    # 1-2. One fetch through node A's NodePort.
    a = fds[topo.NODE_A]
    s0 = stats(a)
    got = topo.in_ns(topo.CLIENT, topo.FETCH, topo.A_IP, topo.NODEPORT)
    want = topo.A_IP if mode == "snat" else topo.X_IP
    results["1. X reaches the NodePort on node A"] = (
        got == want, f"pb saw {got!r}, want {want!r}")
    d = moved(s0, stats(a))
    replies_here = mode == "snat"
    results["2. node A's XDP object sent the flow on, and its replies "
            "back, and nothing fell back"] = (
        d.get("forwarded", 0) >= 3 and not d.get("fallback")
        and (d.get("replied", 0) >= 3 if replies_here
             else not d.get("replied")),
        f"tally moved {d}")

    # 3. Bulk.
    s0 = stats(a)
    n = topo.in_ns(topo.CLIENT, topo.BULK, topo.A_IP, topo.NODEPORT + 2)
    d = moved(s0, stats(a))
    results["3. 1 MB through the NodePort, the replies at XDP"] = (
        n == "1000000" and not d.get("fallback")
        and (d.get("replied", 0) >= 600 if replies_here
             else d.get("forwarded", 0) >= 10),
        f"bytes={n}; tally moved {d}")

    # 4. UDP.
    s0 = stats(a)
    got = topo.in_ns(topo.CLIENT, topo.UDP, topo.A_IP, topo.UDP_NODEPORT)
    d = moved(s0, stats(a))
    results["4. a UDP datagram is answered from the NodePort"] = (
        got.endswith(f"{topo.A_IP}:{topo.UDP_NODEPORT}")
        and d.get("forwarded", 0) >= 1, f"answer={got!r}; tally {d}")

    # 5. What fd says.
    ea = accel(a).get("endpoints", {})
    eb = accel(fds[topo.NODE_B]).get("endpoints", {})
    results["5. fd says it: node A driver, node B unsupported"] = (
        ea.get("up0") == "driver"
        and str(eb.get("up0", "")).startswith("unsupported: a veth"),
        f"A={ea} B={eb}")

    # 6. A reload into an uplink egress rule: no object.
    r = a.ask("load", {"version": "v2"})
    gone = xdp_on(topo.NODE_A)
    got = topo.in_ns(topo.CLIENT, topo.FETCH, topo.A_IP, topo.NODEPORT)
    ea = accel(a)
    results["6. an uplink egress rule takes the object off; the tc "
            "programs answer"] = (
        r.get("status") == "loaded" and gone[0] is None and got == want
        and ea.get("active") is False
        and str(ea.get("endpoints", {}).get("up0", "")).startswith(
            "inactive: "),
        f"load={r.get('status')} {r.get('error', '')}; xdp={gone}; "
        f"fetch={got!r}; listing={ea}")

    # 7. And back.
    r = a.ask("load", {"version": "v3"})
    s0 = stats(a)
    got = topo.in_ns(topo.CLIENT, topo.FETCH, topo.A_IP, topo.NODEPORT)
    d = moved(s0, stats(a))
    results["7. a reload back puts it on again, and it sends"] = (
        r.get("status") == "loaded"
        and xdp_on(topo.NODE_A)[0] == "fwl_xdp_accel"
        and got == want and d.get("forwarded", 0) >= 3,
        f"load={r.get('status')}; fetch={got!r}; tally {d}")

    # 8. Detach.
    r = a.ask("detach", {"ifname": "up0"})
    results["8. detaching the uplink takes the object off"] = (
        r.get("detached") is True and xdp_on(topo.NODE_A)[0] is None,
        f"detach={r}; xdp={xdp_on(topo.NODE_A)}")
  finally:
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
    print("logs in", base)
  return results


def main(modes):
  """Run each mode and print a verdict per check."""
  ok = True
  for mode in modes:
    results = run(mode)
    print(f"\n== {mode} ==")
    for name, (passed, detail) in results.items():
      print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
      ok &= passed
    # Nine checks, 0 to 8. Fewer means one never ran.
    ok &= len(results) == 9
  return 0 if ok else 1


def cli():
  """Parse arguments, check for root, and run."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--fd", default="build/fwd", help="path to the fwd binary")
  ap.add_argument(
    "--fwl", default=shutil.which("fwl") or "fwl",
    help="the compiler, as a command; split like a shell word list")
  ap.add_argument("--nodeport-mode", choices=("snat", "dsr", "both"),
                  default="both")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("this test attaches real XDP and tc programs, and needs root",
          file=sys.stderr)
    return 2
  topo.FD = pathlib.Path(args.fd).resolve()
  if not topo.FD.exists():
    print(f"no fd binary at {args.fd}", file=sys.stderr)
    return 2
  topo.FWL = shlex.split(args.fwl)
  modes = (["snat", "dsr"] if args.nodeport_mode == "both"
           else [args.nodeport_mode])
  return main(modes)


if __name__ == "__main__":
  sys.exit(cli())
