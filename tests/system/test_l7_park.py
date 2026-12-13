#!/usr/bin/env python3
"""The Layer 7 park on a real interface, through what it parses past.

LAYER7_PHASE1.md milestone 6, as root. Three network namespaces, a
client, a router and a server, joined by veths; the router forwards, and
the `@xdp` object of a block holding TCP/443 sits on its client-facing
veth in driver mode. f-l7 does not exist yet (milestone 4), so this
script stands in for it with `fwl/fwl/l7_bench.py`: it drains the copy
rings, decides a flow by the name in its first bytes (one name blocked,
any other allowed) and writes the verdict, and keeps the heartbeat
fresh. There is no re-injection either: an allowed flow's first data
segment was held, and the client's own retransmission carries it.

The client reaches the server over seven paths, each its own subnet:
untagged, under one 802.1Q tag, one 802.1ad tag, an 802.1ad tag over an
802.1Q tag, two 802.1Q tags, with IPv4 options (`IP_OPTIONS`), and with
IPv6 hop-by-hop and destination options headers (`IPV6_HOPOPTS`,
`IPV6_DSTOPTS`), in both families where the path has both. Checks:

  1. on every path, an allowed name reaches the server whole, and the
     copy f-l7 was given has the TCP header where the path put it;
  2. on every path, the blocked name never reaches the server;
  3. first fragments to the held port, IPv4's and IPv6's (one behind a
     hop-by-hop header), sent as raw frames, are dropped and counted;
     a segment behind six extension headers is dropped as unreachable;
  4. the control: the same object with a prelude that reads as every
     block read before parse-through (the IPv6 fixed header, no second
     tag) lets the blocked name through behind a hop-by-hop header and
     two tags, which is what checks 1 and 2 would miss were parse-through
     gone.

Needs root, the veth and 8021q modules, and a kernel that runs XDP on a
veth (5.9+). It creates the namespaces it uses and attaches to nothing
outside them; run it in a mount namespace of its own, so the bpffs the
objects pin into is private, or in a VM:

  sudo unshare -m --propagation private \\
    env PYTHONPATH=fwl python3 tests/system/test_l7_park.py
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
import threading
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "fwl"))

from fwl import analyzer, ast, emitter, l7_abi, l7_bench  # noqa: E402
from fwl import parser  # noqa: E402

# XDP_FLAGS_DRV_MODE: the driver's own XDP, as fwd attaches on a box.
_XDP_DRV = 4
_PORT = 443
_BLOCKED = b"blocked.example"
_HOLD = "pkt.proto == tcp and pkt.dst_port == 443"


@dataclasses.dataclass(frozen=True)
class Path:
  """One way from the client to the router: its devices and subnet."""
  name: str
  net: int
  # (kind, id) per tag, outermost first: "8021q" or "8021ad".
  tags: tuple = ()
  v6: bool = True
  # Socket options the client sets: "ipopt", "hbh", "dst".
  opts: tuple = ()
  # The TCP header's offset from the IP header, per family.
  l4_off4: int = 20
  l4_off6: int = 40


PATHS = (
  Path("untagged", 0),
  Path("802.1Q", 1, (("8021q", 100),)),
  Path("802.1ad", 2, (("8021ad", 200),)),
  Path("802.1ad+802.1Q", 3, (("8021ad", 300), ("8021q", 30))),
  Path("802.1Q+802.1Q", 4, (("8021q", 400), ("8021q", 40))),
  Path("IPv4 options", 5, (("8021q", 500),), v6=False, opts=("ipopt",),
       l4_off4=24),
  Path("hop-by-hop", 6, (("8021q", 600),), opts=("hbh",), l4_off6=48),
  Path("hop-by-hop+dstopts", 7, (("8021q", 700),), opts=("hbh", "dst"),
       l4_off6=56),
)


def sh(cmd: str, check: bool = True) -> str:
  """Run a shell command; its output."""
  r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
  if check and r.returncode != 0:
    raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
  return r.stdout


class Topology:
  """cli -- rtr -- srv, each a network namespace of its own."""

  def __init__(self, tag: str):
    self.cli, self.rtr, self.srv = (f"{n}{tag}" for n in ("c", "r", "s"))

  def ns(self, name: str, cmd: str, check: bool = True) -> str:
    return sh(f"ip netns exec {name} {cmd}", check)

  def up(self) -> None:
    for n in (self.cli, self.rtr, self.srv):
      sh(f"ip netns add {n}")
      self.ns(n, "ip link set lo up")
    sh(f"ip link add c0 netns {self.cli} type veth peer r0 netns {self.rtr}")
    sh(f"ip link add s0 netns {self.srv} type veth peer r1 netns {self.rtr}")
    # Tags in the frame, not in skb metadata: XDP reads the frame.
    off = ("tso off gso off gro off txvlan off rxvlan off "
           "tx-vlan-stag-hw-insert off rx-vlan-stag-hw-parse off")
    for n, dev in ((self.cli, "c0"), (self.rtr, "r0")):
      self.ns(n, f"ethtool -K {dev} {off}", check=False)
      self.ns(n, f"ip link set {dev} up")
    self.ns(self.srv, "ip link set s0 up")
    self.ns(self.rtr, "ip link set r1 up")
    self.ns(self.rtr, "sysctl -qw net.ipv4.ip_forward=1")
    self.ns(self.rtr, "sysctl -qw net.ipv6.conf.all.forwarding=1")
    self.ns(self.srv, "ip addr add 10.62.0.2/24 dev s0")
    self.ns(self.srv, "ip addr add fd62::2/64 dev s0 nodad")
    self.ns(self.srv, "ip route add default via 10.62.0.1")
    self.ns(self.srv, "ip -6 route add default via fd62::1")
    self.ns(self.rtr, "ip addr add 10.62.0.1/24 dev r1")
    self.ns(self.rtr, "ip addr add fd62::1/64 dev r1 nodad")
    for p in PATHS:
      cdev, rdev = self._stack(p)
      self.ns(self.cli, f"ip addr add 10.61.{p.net}.2/24 dev {cdev}")
      self.ns(self.rtr, f"ip addr add 10.61.{p.net}.1/24 dev {rdev}")
      t = 100 + p.net
      self.ns(self.cli, f"ip rule add from 10.61.{p.net}.0/24 table {t}")
      self.ns(self.cli, f"ip route add default via 10.61.{p.net}.1 "
                        f"dev {cdev} table {t}")
      if p.v6:
        self.ns(self.cli, f"ip addr add fd61:{p.net}::2/64 dev {cdev} nodad")
        self.ns(self.rtr, f"ip addr add fd61:{p.net}::1/64 dev {rdev} nodad")
        self.ns(self.cli, f"ip -6 rule add from fd61:{p.net}::/64 table {t}")
        self.ns(self.cli, f"ip -6 route add default via fd61:{p.net}::1 "
                          f"dev {cdev} table {t}")

  def _stack(self, p: Path) -> tuple[str, str]:
    """The path's tag devices on both ends; the innermost of each."""
    cdev, rdev = "c0", "r0"
    for kind, vid in p.tags:
      proto = "802.1ad" if kind == "8021ad" else "802.1Q"
      for n, parent in ((self.cli, cdev), (self.rtr, rdev)):
        child = f"{parent[0]}{p.net}{len(parent)}"
        self.ns(n, f"ip link add link {parent} name {child} type vlan "
                   f"proto {proto} id {vid}")
        self.ns(n, f"ethtool -K {child} tso off gso off", check=False)
        self.ns(n, f"ip link set {child} up")
      cdev = f"{cdev[0]}{p.net}{len(cdev)}"
      rdev = f"{rdev[0]}{p.net}{len(rdev)}"
    return cdev, rdev

  def down(self) -> None:
    for n in (self.cli, self.rtr, self.srv):
      sh(f"ip netns del {n}", check=False)


# The server: answers each connection's first bytes with "ok", and
# writes what it got, one line of hex per connection.
_SERVER = r"""
import socket, sys, threading
log = open(sys.argv[1], "a", buffering=1)
def serve(fam, addr):
  s = socket.socket(fam, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  if fam == socket.AF_INET6:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
  s.bind((addr, 443)); s.listen(64)
  while True:
    c, _ = s.accept()
    threading.Thread(target=answer, args=(c,), daemon=True).start()
def answer(c):
  c.settimeout(5)
  try:
    data = c.recv(65536)
    if data:
      log.write(data.hex() + "\n")
      c.sendall(b"ok")
  except OSError:
    pass
  c.close()
threading.Thread(target=serve, args=(socket.AF_INET6, "::"),
                 daemon=True).start()
serve(socket.AF_INET, "0.0.0.0")
"""

# The client: connects from a path's address, sets the path's options,
# sends its bytes, says whether "ok" came back within the timeout.
_CLIENT = r"""
import socket, sys
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
pad = bytes([0, 0, 1, 4, 0, 0, 0, 0])
for o in sys.argv[3].split(",") if sys.argv[3] else []:
  if o == "ipopt":
    s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x01\x01\x01\x00")
  elif o == "hbh":
    s.setsockopt(socket.IPPROTO_IPV6, 54, pad)
  elif o == "dst":
    s.setsockopt(socket.IPPROTO_IPV6, 59, pad)
s.bind((sys.argv[1], 0))
s.settimeout(float(sys.argv[5]))
try:
  s.connect((sys.argv[2], 443))
  s.sendall(bytes.fromhex(sys.argv[4]))
  print("ok" if s.recv(16) == b"ok" else "short")
except OSError as e:
  print("timeout" if isinstance(e, socket.timeout) else type(e).__name__)
"""


def hello(name: bytes) -> bytes:
  """Bytes that start like a TLS record and carry `name`."""
  return b"\x16\x03\x01\x00\x80" + b"name=" + name + b";" + bytes(100)


class StandIn:
  """f-l7 for this test: decides each pending flow by its first copy."""

  def __init__(self, bench: l7_bench.L7Bench):
    self.b = bench
    self.lock = threading.Lock()
    self.events: list = []
    self.stop = threading.Event()
    self.thread = threading.Thread(target=self._run, daemon=True)

  def start(self) -> None:
    self.thread.start()

  def _run(self) -> None:
    beat = 0.0
    while not self.stop.is_set():
      with self.lock:
        if time.monotonic() - beat > 0.1:
          self.b.heartbeat(l7_bench.now_ns())
          beat = time.monotonic()
        for ev in self.b.events():
          self.events.append(ev)
          if ev.kind != l7_abi.KIND_PENDING:
            continue
          d = ev.data
          doff = (d[ev.l4_off + 12] >> 4) * 4
          payload = d[ev.l4_off + doff:ev.pkt_len]
          k = ev.key
          state = l7_abi.L7_DENY if _BLOCKED in payload else l7_abi.L7_ALLOW
          self.b.verdict(k.saddr, k.daddr, k.sport, k.dport, state)
      time.sleep(0.005)

  def stats(self) -> dict:
    with self.lock:
      return self.b.stats()

  def close(self) -> None:
    self.stop.set()
    self.thread.join()


def park_source(deep: bool = True) -> str:
  """The router's object: one block holding TCP/443, allowing the rest.
  `deep=False` is the control: a prelude that reads the IPv6 fixed
  header only and no second tag, as every block without a park read
  before parse-through held for every block, and no unreachable drop."""
  prog = analyzer.analyze(parser.parse(f"@xdp(lan)\nallow if {_HOLD}\n"))
  hold = prog.programs[0].rules[0].condition
  prog = analyzer.analyze(parser.parse("@xdp(lan)\nallow\n"))
  park = ast.L7Park(position=0, hold=hold, fail_open=False)
  prog = dataclasses.replace(prog, programs=[
    dataclasses.replace(prog.programs[0], l7_park=park)])
  if deep:
    return emitter.emit(prog)
  real = emitter._emit_parse_prelude

  def shallow(program, *a, **kw):
    text = real(program, *a, **kw)
    for old, new in (
        ("fwl_ip6_chain(ctx, (__u32)((void *)ip6 - data))",
         "(((__u64)ip6->nexthdr << 16) | 40)"),
        ("__u64 fwl_l2 = fwl_l3_of(ctx);",
         "__u64 fwl_l2 = fwl_l3_of(ctx);\n"
         "    if ((fwl_l2 & 0x1F) > 18) fwl_l2 = 0;")):
      text = text.replace(old, new)
    return text
  try:
    emitter._emit_parse_prelude = shallow
    src = emitter.emit(prog)
  finally:
    emitter._emit_parse_prelude = real
  return src.replace("if (fwl_l4_lost(ctx)) {", "if (0) {")


class Router:
  """The object on the router's r0, with f-l7 stood in for."""

  def __init__(self, topo: Topology, src: str):
    self.bench = l7_bench.L7Bench(src)
    lib = self.bench._lib
    lib.bpf_xdp_attach.restype = ctypes.c_int
    lib.bpf_xdp_attach.argtypes = [ctypes.c_int, ctypes.c_int,
                                   ctypes.c_uint32, ctypes.c_void_p]
    self.lib = lib
    here = os.open("/proc/self/ns/net", os.O_RDONLY)
    there = os.open(f"/run/netns/{topo.rtr}", os.O_RDONLY)
    try:
      os.setns(there, os.CLONE_NEWNET)
      self.ifindex = socket.if_nametoindex("r0")
      fd, _ = self.bench._progs[0]
      if lib.bpf_xdp_attach(self.ifindex, fd, _XDP_DRV, None) != 0:
        raise OSError(ctypes.get_errno(), "bpf_xdp_attach r0")
      self.here, self.there = here, there
    finally:
      os.setns(here, os.CLONE_NEWNET)
    self.standin = StandIn(self.bench)
    self.standin.start()

  def close(self) -> None:
    self.standin.close()
    os.setns(self.there, os.CLONE_NEWNET)
    self.lib.bpf_xdp_attach(self.ifindex, -1, _XDP_DRV, None)
    os.setns(self.here, os.CLONE_NEWNET)
    os.close(self.there)
    os.close(self.here)
    self.bench.close()


def connect(topo: Topology, p: Path, family: int, name: bytes,
            timeout: float) -> str:
  """One connection over `p`; "ok" when the server answered."""
  if family == 4:
    src, dst = f"10.61.{p.net}.2", "10.62.0.2"
    opts = tuple(o for o in p.opts if o == "ipopt")
  else:
    src, dst = f"fd61:{p.net}::2", "fd62::2"
    opts = tuple(o for o in p.opts if o != "ipopt")
  return topo.ns(topo.cli, f"python3 -c '{_CLIENT}' {src} {dst} "
                           f"'{','.join(opts)}' {hello(name).hex()} "
                           f"{timeout}").strip()


def received(log: pathlib.Path) -> list[bytes]:
  return [bytes.fromhex(x) for x in log.read_text().split()]


def raw_frames(topo: Topology) -> dict[str, bytes]:
  """Frames the client's stack would never send, sent raw on c0."""
  c4, s4, c6, s6 = "10.61.0.2", "10.62.0.2", "fd61:0::2", "fd62::2"
  seg = dict(flags="PA", seq=2, payload=hello(_BLOCKED))
  return {
    "frag_drop IPv4 first fragment": l7_bench.frame(
      c4, s4, 41000, _PORT, more_fragments=True, **seg),
    "frag_drop IPv6 first fragment behind hop-by-hop": l7_bench.frame(
      c6, s6, 41001, _PORT, ext=("hbh", "frag"), frag6=(0, True), **seg),
    "unreachable six extension headers": l7_bench.frame(
      c6, s6, 41002, _PORT, ext=("dst",) * 6, **seg),
  }


def send_raw(topo: Topology, frame: bytes) -> None:
  topo.ns(topo.cli, "python3 -c 'import socket,sys; "
                    "s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); "
                    "s.bind((\"c0\",0)); s.send(bytes.fromhex(sys.argv[1]))'"
                    f" {frame.hex()}")


def main() -> int:
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  ap.add_argument("--timeout", type=float, default=3.0,
                  help="how long a blocked client waits for an answer")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("needs root", file=sys.stderr)
    return 2
  sh("modprobe 8021q", check=False)
  topo = Topology(f"l7m6{os.getpid() % 100000}")
  results: list[tuple[str, bool, str]] = []

  def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'ok  ' if ok else 'FAIL'} {name} {detail}", flush=True)

  tmp = pathlib.Path(tempfile.mkdtemp(prefix="l7m6-"))
  log = tmp / "server.log"
  log.touch()
  server = None
  router = None
  try:
    topo.up()
    server = subprocess.Popen(
      ["ip", "netns", "exec", topo.srv, "python3", "-c", _SERVER, str(log)])
    time.sleep(0.5)
    router = Router(topo, park_source())
    # 1 and 2: every path, both families where it has both.
    for p in PATHS:
      for fam in (4, 6) if p.v6 else (4,):
        # A path for an IPv4 option has no IPv6 to speak of, and one for
        # IPv6 headers runs IPv4 untouched (the untagged path's).
        if (fam == 6 and "ipopt" in p.opts) or (
            fam == 4 and {"hbh", "dst"} & set(p.opts)):
          continue
        label = f"{p.name} IPv{fam}"
        before = len(router.standin.events)
        got = connect(topo, p, fam, b"allowed.example", 10.0)
        evs = [e for e in router.standin.events[before:]
               if e.kind == l7_abi.KIND_PENDING]
        whole = any(r == hello(b"allowed.example") for r in received(log))
        want_off = p.l4_off4 if fam == 4 else p.l4_off6
        offs = sorted({e.l4_off for e in evs})
        check(f"1 {label}: an allowed name reaches the server",
              got == "ok" and whole and offs == [want_off],
              f"(client {got}, copies {len(evs)}, l4_off {offs})")
        n = len(received(log))
        got = connect(topo, p, fam, _BLOCKED, args.timeout)
        leaked = any(_BLOCKED in r for r in received(log)[n:])
        check(f"2 {label}: the blocked name does not",
              got != "ok" and not leaked, f"(client {got})")
        log.write_text("")
    # 3: what the park drops as it parses.
    for name, frame in raw_frames(topo).items():
      stat = name.split()[0]
      s0 = router.standin.stats()[stat]
      send_raw(topo, frame)
      time.sleep(0.3)
      s1 = router.standin.stats()[stat]
      check(f"3 {name[len(stat) + 1:]}: dropped, counted {stat}",
            s1 - s0 == 1, f"({s0} -> {s1})")
    router.close()
    router = None
    # 4: the control.
    router = Router(topo, park_source(deep=False))
    for p, fam in ((PATHS[6], 6), (PATHS[3], 4)):
      log.write_text("")
      got = connect(topo, p, fam, _BLOCKED, 10.0)
      leaked = any(_BLOCKED in r for r in received(log))
      check(f"4 control, {p.name} IPv{fam}: without parse-through the "
            f"blocked name gets through", got == "ok" and leaked,
            f"(client {got})")
  finally:
    if router is not None:
      router.close()
    if server is not None:
      server.kill()
      server.wait()
    topo.down()
  failed = [r for r in results if not r[1]]
  print(f"{len(results) - len(failed)}/{len(results)} checks passed")
  return 1 if failed else 0


if __name__ == "__main__":
  sys.exit(main())
