#!/usr/bin/env python3
"""The XDP NAT on a real interface, through tags and IPv4 options.

FWL_V04_SPEC.md § Parse-through, as root. Three network namespaces, an
inside, a router and an outside, joined by veths; the router forwards,
and one `@xdp` object of port forwards sits on both of its veths in
driver mode, one program and one set of maps (`fwl_nat`, `conntrack`).
The inside reaches the router over six paths, each its own subnet:
untagged, under one 802.1Q tag, one 802.1ad tag, an 802.1ad tag over an
802.1Q tag, two 802.1Q tags, and under one 802.1Q tag with IPv4 options
(`IP_OPTIONS`). The kernel's own stacks check every checksum the NAT
rewrote: a connection only completes when each translated segment, both
ways, is one its receiver accepts. Checks:

  1. outbound, on every path: an inside client connects to a forwarded
     address (10.70.0.9:8443); the router translates its segments
     behind the path's tags and options to the outside server, which
     sees the client's own address, and translates the replies back on
     the untagged side;
  2. inbound, on every path without options: an outside client connects
     to a forwarded address (10.62.0.9, a port per path) translated to
     an inside server behind the path's tags; the server's replies
     arrive tagged and are translated back there (`fwl_nat_denat`);
  3. hairpin, on every path: an inside host connects to a forward
     (10.70.0.10, a port per path) whose server is on its own path,
     itself; the router translates the destination to the server and
     the source to 10.70.0.11, so the server answers through the
     router, which undoes both translations on the reply
     (FWL_V04_SPEC.md § NAT, "A port forward from its own segment"),
     behind the path's tags and options;
  4. the controls: the same object with the NAT reading as it read
     before parse-through (one 802.1Q tag, no options) fails every
     path it no longer reads, while its rules still match there, which
     is what checks 1 to 3 would miss were the NAT's read-through gone;
     and the object with a reply undone through one translation only
     (no chain) fails every hairpin, as f's NAT did before it, while
     checks 1 and 2 pass.

Needs root, the veth and 8021q modules, and a kernel that runs XDP on a
veth (5.9+). It creates the namespaces it uses and attaches to nothing
outside them; run it in mount and network namespaces of its own, with
a private /run for `ip netns`:

  sudo unshare -n -m -p --fork --mount-proc sh -c \\
    'mount --make-rprivate / && mount -t tmpfs none /run &&
     mount -t bpf bpf /sys/fs/bpf &&
     PYTHONPATH=fwl python3 tests/system/test_nat_parse_through.py'
"""

import argparse
import ctypes
import dataclasses
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "fwl"))

from fwl import analyzer, emitter, l7_bench, parser  # noqa: E402

# XDP_FLAGS_DRV_MODE: the driver's own XDP, as fwd attaches on a box.
_XDP_DRV = 4
# The forwarded addresses: neither is the router's own, so a translated
# reply is forwarded, not taken for a martian.
_OUT_VIP = "10.70.0.9"
_OUT_PORT = 8443
_IN_VIP = "10.62.0.9"
_IN_PORT0 = 9000
# The hairpin forwards (check 3), a port per path, and the source they
# are given: an address the inside routes to the router and the router
# does not own.
_HP_VIP = "10.70.0.10"
_HP_PORT0 = 9100
_HP_SRC = "10.70.0.11"


@dataclasses.dataclass(frozen=True)
class Path:
  """One way from the inside to the router: its tags and subnet."""
  name: str
  net: int
  # (kind, id) per tag, outermost first: "8021q" or "8021ad".
  tags: tuple = ()
  # IPv4 options on the inside's sockets.
  ipopt: bool = False


PATHS = (
  Path("untagged", 0),
  Path("802.1Q", 1, (("8021q", 100),)),
  Path("802.1ad", 2, (("8021ad", 200),)),
  Path("802.1ad+802.1Q", 3, (("8021ad", 300), ("8021q", 30))),
  Path("802.1Q+802.1Q", 4, (("8021q", 400), ("8021q", 40))),
  Path("IPv4 options", 5, (("8021q", 500),), ipopt=True),
)


def sh(cmd: str, check: bool = True) -> str:
  """Run a shell command; its output."""
  r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
  if check and r.returncode != 0:
    raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
  return r.stdout


def policy() -> str:
  """The router's object: the forwards of checks 1 to 3."""
  lines = ["@xdp(lan)",
           f"dnat to 10.62.0.2:443 if pkt.proto == tcp and "
           f"pkt.dst_ip == {_OUT_VIP} and pkt.dst_port == {_OUT_PORT}"]
  for p in PATHS:
    lines.append(f"dnat to 10.61.{p.net}.2:443 if pkt.proto == tcp and "
                 f"pkt.dst_ip == {_IN_VIP} and "
                 f"pkt.dst_port == {_IN_PORT0 + p.net}")
    lines.append(f"dnat to 10.61.{p.net}.2:443 if pkt.proto == tcp and "
                 f"pkt.dst_ip == {_HP_VIP} and "
                 f"pkt.dst_port == {_HP_PORT0 + p.net}")
  # The hairpin's source NAT, after its forward: the server answers the
  # router, not the client beside it.
  lines.append(f"snat to {_HP_SRC} if pkt.proto == tcp and "
               f"pkt.dst_ip == {_HP_VIP}")
  lines.append("allow")
  return "\n".join(lines) + "\n"


def source(shallow: bool = False, no_chain: bool = False) -> str:
  """The object's C. `shallow` is a control: the NAT finds its header
  as it did before parse-through, after one 802.1Q tag at most and with
  no options, while the rules still read through. `no_chain` is the
  other: a reply is undone through one translation only."""
  src = emitter.emit(analyzer.analyze(parser.parse(policy())))
  if no_chain:
    old = "if (done == 2) fwl_nat_chain(ctx, l3, icmp);"
    assert src.count(old) == 1, old
    return src.replace(old, "")
  if not shallow:
    return src
  for old, new in (
      ("  if ((__u16)(l2 >> 16) != bpf_htons(ETH_P_IP)) return 0;\n",
       "  if ((__u16)(l2 >> 16) != bpf_htons(ETH_P_IP)) return 0;\n"
       "  void *data = (void *)(long)ctx->data;\n"
       "  void *data_end = (void *)(long)ctx->data_end;\n"
       "  if ((l2 & 0x1F) > 18) return 0;\n"
       "  if ((l2 & 0x1F) == 18) {\n"
       "    if ((void *)((__u8 *)data + 14) > data_end) return 0;\n"
       "    if (((__u8 *)data)[12] != 0x81) return 0;\n"
       "  }\n"),
      ("  if (hl < sizeof(struct iphdr)) return 0;\n",
       "  if (hl != sizeof(struct iphdr)) return 0;\n")):
    assert old in src, old
    src = src.replace(old, new)
  return src


class Topology:
  """ins -- rtr -- out, each a network namespace of its own."""

  def __init__(self, tag: str):
    self.ins, self.rtr, self.out = (f"{n}{tag}" for n in ("i", "r", "o"))

  def ns(self, name: str, cmd: str, check: bool = True) -> str:
    return sh(f"ip netns exec {name} {cmd}", check)

  def up(self) -> None:
    for n in (self.ins, self.rtr, self.out):
      sh(f"ip netns add {n}")
      self.ns(n, "ip link set lo up")
      self.ns(n, "sysctl -qw net.ipv4.conf.all.rp_filter=0")
      self.ns(n, "sysctl -qw net.ipv4.conf.default.rp_filter=0")
    sh(f"ip link add c0 netns {self.ins} type veth peer r0 netns {self.rtr}")
    sh(f"ip link add s0 netns {self.out} type veth peer r1 netns {self.rtr}")
    # Tags in the frame, not in skb metadata: XDP reads the frame.
    off = ("tso off gso off gro off txvlan off rxvlan off "
           "tx-vlan-stag-hw-insert off rx-vlan-stag-hw-parse off")
    for n, dev in ((self.ins, "c0"), (self.rtr, "r0"), (self.rtr, "r1"),
                   (self.out, "s0")):
      self.ns(n, f"ethtool -K {dev} {off}", check=False)
      self.ns(n, f"ip link set {dev} up")
    self.ns(self.rtr, "sysctl -qw net.ipv4.ip_forward=1")
    self.ns(self.out, "ip addr add 10.62.0.2/24 dev s0")
    self.ns(self.out, "ip route add default via 10.62.0.1")
    self.ns(self.out, f"ip route add {_IN_VIP}/32 via 10.62.0.1")
    self.ns(self.rtr, "ip addr add 10.62.0.1/24 dev r1")
    for p in PATHS:
      idev, rdev = self._stack(p)
      self.ns(self.ins, f"ip addr add 10.61.{p.net}.2/24 dev {idev}")
      self.ns(self.rtr, f"ip addr add 10.61.{p.net}.1/24 dev {rdev}")
      t = 100 + p.net
      self.ns(self.ins, f"ip rule add from 10.61.{p.net}.0/24 table {t}")
      self.ns(self.ins, f"ip route add default via 10.61.{p.net}.1 "
                        f"dev {idev} table {t}")
      for n, dev in ((self.ins, idev), (self.rtr, rdev)):
        self.ns(n, f"sysctl -qw net.ipv4.conf.{dev}.rp_filter=0",
                check=False)

  def _stack(self, p: Path) -> tuple[str, str]:
    """The path's tag devices on both ends; the innermost of each."""
    idev, rdev = "c0", "r0"
    for kind, vid in p.tags:
      proto = "802.1ad" if kind == "8021ad" else "802.1Q"
      for n, parent in ((self.ins, idev), (self.rtr, rdev)):
        child = f"{parent[0]}{p.net}{len(parent)}"
        self.ns(n, f"ip link add link {parent} name {child} type vlan "
                   f"proto {proto} id {vid}")
        self.ns(n, f"ethtool -K {child} tso off gso off", check=False)
        self.ns(n, f"ip link set {child} up")
      idev = f"{idev[0]}{p.net}{len(idev)}"
      rdev = f"{rdev[0]}{p.net}{len(rdev)}"
    return idev, rdev

  def down(self) -> None:
    for n in (self.ins, self.rtr, self.out):
      sh(f"ip netns del {n}", check=False)


# A server: answers each connection's first bytes with "ok", and writes
# the peer's address and what it got, one line per connection.
_SERVER = r"""
import socket, sys, threading
log = open(sys.argv[1], "a", buffering=1)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 443)); s.listen(64)
def answer(c, peer):
  c.settimeout(5)
  try:
    data = c.recv(65536)
    if data:
      log.write(peer[0] + " " + data.hex() + "\n")
      c.sendall(b"ok")
  except OSError:
    pass
  c.close()
while True:
  c, peer = s.accept()
  threading.Thread(target=answer, args=(c, peer), daemon=True).start()
"""

# A client: connects from an address (any, when "-"), with IPv4 options
# when asked, sends its bytes, says whether "ok" came back in time.
_CLIENT = r"""
import socket, sys
s = socket.socket()
if sys.argv[3] == "1":
  s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x01\x01\x01\x00")
if sys.argv[1] != "-":
  s.bind((sys.argv[1], 0))
s.settimeout(float(sys.argv[6]))
try:
  s.connect((sys.argv[2], int(sys.argv[5])))
  s.sendall(bytes.fromhex(sys.argv[4]))
  print("ok" if s.recv(16) == b"ok" else "short")
except OSError as e:
  print("timeout" if isinstance(e, socket.timeout) else type(e).__name__)
"""


def payload(label: str) -> bytes:
  return f"through {label};".encode() + bytes(64)


class Router:
  """The object on both of the router's veths, one program."""

  def __init__(self, topo: Topology, src: str):
    self.bench = l7_bench.L7Bench(src)
    lib = self.bench._lib
    lib.bpf_xdp_attach.restype = ctypes.c_int
    lib.bpf_xdp_attach.argtypes = [ctypes.c_int, ctypes.c_int,
                                   ctypes.c_uint32, ctypes.c_void_p]
    self.lib = lib
    self.here = os.open("/proc/self/ns/net", os.O_RDONLY)
    self.there = os.open(f"/run/netns/{topo.rtr}", os.O_RDONLY)
    self.ifindexes = []
    try:
      os.setns(self.there, os.CLONE_NEWNET)
      fd, _ = self.bench._progs[0]
      for dev in ("r0", "r1"):
        ifindex = socket.if_nametoindex(dev)
        if lib.bpf_xdp_attach(ifindex, fd, _XDP_DRV, None) != 0:
          raise OSError(ctypes.get_errno(), f"bpf_xdp_attach {dev}")
        self.ifindexes.append(ifindex)
    finally:
      os.setns(self.here, os.CLONE_NEWNET)

  def close(self) -> None:
    os.setns(self.there, os.CLONE_NEWNET)
    for ifindex in self.ifindexes:
      self.lib.bpf_xdp_attach(ifindex, -1, _XDP_DRV, None)
    os.setns(self.here, os.CLONE_NEWNET)
    os.close(self.there)
    os.close(self.here)
    self.bench.close()


def connect(topo: Topology, ns: str, src: str, dst: str, port: int,
            ipopt: bool, data: bytes, timeout: float) -> str:
  return topo.ns(ns, f"python3 -c '{_CLIENT}' {src} {dst} "
                     f"{int(ipopt)} {data.hex()} {port} {timeout}").strip()


def seen(log: pathlib.Path, data: bytes) -> list[str]:
  """The peers that sent `data` whole."""
  out = []
  for line in log.read_text().splitlines():
    peer, hexdata = line.split()
    if bytes.fromhex(hexdata) == data:
      out.append(peer)
  return out


def run(topo: Topology, src: str, run_name: str, logs, timeout: float,
        check, expect_ok) -> None:
  """Checks 1 to 3 with the object `src`; `expect_ok(path, check)` says
  whether a path's connections of that check ("out", "in", "hairpin")
  should complete."""
  router = Router(topo, src)
  try:
    for p in PATHS:
      want = expect_ok(p, "hairpin")
      data = payload(f"{run_name} {p.name} hairpin")
      got = connect(topo, topo.ins, f"10.61.{p.net}.2", _HP_VIP,
                    _HP_PORT0 + p.net, p.ipopt, data, timeout)
      peers = seen(logs["ins"], data)
      ok = got == "ok" and peers == [_HP_SRC]
      check(f"hairpin {p.name}: "
            f"{'translated twice both ways' if want else 'not'}",
            ok == want, f"(client {got}, server saw {peers})")
      want = expect_ok(p, "out")
      data = payload(f"{run_name} {p.name} out")
      got = connect(topo, topo.ins, f"10.61.{p.net}.2", _OUT_VIP,
                    _OUT_PORT, p.ipopt, data, timeout)
      peers = seen(logs["out"], data)
      ok = got == "ok" and peers == [f"10.61.{p.net}.2"]
      check(f"outbound {p.name}: {'translated both ways' if want else 'not'}",
            ok == want, f"(client {got}, server saw {peers})")
      if p.ipopt:
        continue
      want = expect_ok(p, "in")
      data = payload(f"{run_name} {p.name} in")
      got = connect(topo, topo.out, "-", _IN_VIP, _IN_PORT0 + p.net,
                    False, data, timeout)
      peers = seen(logs["ins"], data)
      ok = got == "ok" and peers == ["10.62.0.2"]
      check(f"inbound {p.name}: {'translated both ways' if want else 'not'}",
            ok == want, f"(client {got}, server saw {peers})")
  finally:
    router.close()


def main() -> int:
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  ap.add_argument("--timeout", type=float, default=3.0,
                  help="how long a client waits for an answer")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("needs root", file=sys.stderr)
    return 2
  sh("modprobe 8021q", check=False)
  topo = Topology(f"natpt{os.getpid() % 100000}")
  results: list[tuple[str, bool, str]] = []

  def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}", flush=True)

  tmp = pathlib.Path(tempfile.mkdtemp(prefix="natpt-"))
  logs = {"ins": tmp / "ins.log", "out": tmp / "out.log"}
  servers = []
  try:
    topo.up()
    for name, ns in (("ins", topo.ins), ("out", topo.out)):
      logs[name].touch()
      servers.append(subprocess.Popen(
        ["ip", "netns", "exec", ns, "python3", "-c", _SERVER,
         str(logs[name])]))
    time.sleep(0.5)
    # 1 to 3.
    run(topo, source(), "main", logs, args.timeout, check,
        lambda p, kind: True)
    # 4: before parse-through the NAT read one 802.1Q tag and no
    # options; every other path's connections fail.
    shallow_ok = {"untagged", "802.1Q"}
    run(topo, source(shallow=True), "control", logs, args.timeout,
        lambda name, ok, detail="": check(f"control {name}", ok, detail),
        lambda p, kind: p.name in shallow_ok)
    # ...and before the chain a hairpin's reply was undone once: it
    # reached the client from the server's own address, and failed.
    run(topo, source(no_chain=True), "nochain", logs, args.timeout,
        lambda name, ok, detail="": check(f"no chain {name}", ok, detail),
        lambda p, kind: kind != "hairpin")
  finally:
    for s in servers:
      s.kill()
      s.wait()
    topo.down()
  failed = [r for r in results if not r[1]]
  print(f"{len(results) - len(failed)}/{len(results)} passed")
  return 1 if failed else 0


if __name__ == "__main__":
  sys.exit(main())
