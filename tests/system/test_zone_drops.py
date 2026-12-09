#!/usr/bin/env python3
"""An ordinary zone's drop events and verdict counters, end to end.

`zone <name> = [...] { drop_events = on  stats = on }` has the zone's
XDP program record what its rules drop and count every verdict it
returns (docs/FWL_V04_SPEC.md § Drop events, § Verdict counters). The
compiler's three oracles hold the program to that; this holds the rest
of the path: a real `fd` loads the bundle, attaches real XDP to a veth,
finds the ring and the per-zone counter map in the zone's object, names
each record from the loaded rule table, and `einheit-f` puts it on the
screen.

Every scenario carries its control. A dropped packet is recorded
beside an allowed one that must not be; a counting zone sits beside one
that does not count and must read `-`, never `0`; and the policy
without either attribute is loaded last and must say that it records
nothing, which is not the screen a recording policy with no drops
shows.

Five scenarios, on a real `fd` with real XDP over two veths into a
netns:

  1. the counters count what the zone allowed and dropped, in packets
     and bytes, and a zone without `stats` shows no number.
  2. a rule's drop and the default's are recorded with the rule as the
     policy writes it, its line, the packet and its TCP flags; allowed
     packets are not.
  3. past the rate, drops are suppressed and counted, and the verdict
     counter still has every one of them.
  4. a policy that asks for neither says so: no columns, and "records
     no drop events" rather than "no drops recorded".
  5. a reload starts the counters again and keeps the events it held,
     each still named by the rule of the policy that dropped it.

Run as root, in a container or a network namespace of its own (it
creates veths and attaches XDP to them):
  sudo ./test_zone_drops.py --fd ../../build/fwd --cli ../../build/einheit-f
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

PASS = 0
FAIL = 0

WAN_IF = "fwlzd0"
WAN_PEER = "fwlzd0p"
LAN_IF = "fwlzd1"
LAN_PEER = "fwlzd1p"
NETNS = "fwlzdns"
WAN_HOST = "10.79.0.1"
WAN_PEER_ADDR = "10.79.0.2"
LAN_HOST = "10.79.1.1"
LAN_PEER_ADDR = "10.79.1.2"

ALLOWED_PORT = 9201
RULE_DROP_PORT = 9202
DEFAULT_DROP_PORT = 9203
TCP_DROP_PORT = 9204

# A UDP datagram of one byte of payload: Ethernet 14, IPv4 20, UDP 8.
UDP_FRAME = 43

RULE_DROP = f"drop if pkt.proto == udp and pkt.dst_port == {RULE_DROP_PORT}"

# `wan` records and counts; `lan` does neither, and is the control for
# both. ARP and the rest that is not IP leave before the rules.
POLICY = f"""zone wan = [{WAN_IF}] {{ drop_events = on stats = on }}
zone lan = [{LAN_IF}]

@xdp(wan)

allow if pkt.proto == udp and pkt.dst_port == {ALLOWED_PORT}
{RULE_DROP}
default drop

@xdp(lan)

default drop
"""
# The line of each in POLICY, as `show drops` names it.
RULE_DROP_LINE = 7
DEFAULT_LINE = 8

PLAIN = POLICY.replace(" { drop_events = on stats = on }", "")


def check(name, ok, detail=""):
  """Count and print one assertion."""
  global PASS, FAIL
  if ok:
    PASS += 1
    print(f"  ok   {name}")
  else:
    FAIL += 1
    print(f"  FAIL {name}{(': ' + detail) if detail else ''}")


def run(argv, **kw):
  """Run a command, capturing its output."""
  return subprocess.run(argv, capture_output=True, text=True, **kw)


def sh(cmd):
  """Run a shell line, capturing its output."""
  return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def topo_up():
  """Two veths into one namespace, addressed, neighbours pinned."""
  topo_down()
  sh(f"ip netns add {NETNS}")
  # No IPv6 in the namespace: a veth coming up sends neighbour and
  # router solicitations, which are IP, reach `default drop`, and would
  # be counted and recorded beside the packets a scenario sent.
  for conf in ("all", "default"):
    sh(f"ip netns exec {NETNS} sh -c "
       f"'echo 1 > /proc/sys/net/ipv6/conf/{conf}/disable_ipv6'")
  for host_if, peer_if, host_addr, peer_addr in (
      (WAN_IF, WAN_PEER, WAN_HOST, WAN_PEER_ADDR),
      (LAN_IF, LAN_PEER, LAN_HOST, LAN_PEER_ADDR)):
    sh(f"ip link add {host_if} type veth peer name {peer_if}")
    sh(f"ip link set {peer_if} netns {NETNS}")
    sh(f"ip addr add {host_addr}/24 dev {host_if}")
    sh(f"ip link set {host_if} up")
    sh(f"ip -n {NETNS} addr add {peer_addr}/24 dev {peer_if}")
    sh(f"ip -n {NETNS} link set {peer_if} up")
    host_mac = sh(f"cat /sys/class/net/{host_if}/address").stdout.strip()
    peer_mac = sh(
        f"ip netns exec {NETNS} cat /sys/class/net/{peer_if}/address"
    ).stdout.strip()
    sh(f"ip neigh replace {peer_addr} lladdr {peer_mac} dev {host_if}")
    sh(f"ip -n {NETNS} neigh replace {host_addr} lladdr {host_mac} "
       f"dev {peer_if}")
  sh(f"ip -n {NETNS} link set lo up")


def topo_down():
  """Remove what topo_up made."""
  sh(f"ip netns del {NETNS}")
  sh(f"ip link del {WAN_IF}")
  sh(f"ip link del {LAN_IF}")


def python_path(fwl_root):
  """PYTHONPATH for the in-tree compiler."""
  parts = [fwl_root]
  if os.environ.get("PYTHONPATH"):
    parts.append(os.environ["PYTHONPATH"])
  return os.pathsep.join(parts)


def compile_bundle(fwl_root, source_text, bundle_dir, work):
  """Compile with the IN-TREE compiler, never the one on PATH."""
  src = os.path.join(work, "policy.fw")
  with open(src, "w", encoding="utf-8") as f:
    f.write(source_text)
  shutil.rmtree(bundle_dir, ignore_errors=True)
  env = dict(os.environ, PYTHONPATH=python_path(fwl_root))
  r = run([sys.executable, "-c", "from fwl.cli import main; main()",
           "compile", src, "--bundle", bundle_dir], env=env)
  return src, r


class Daemon:
  """A real `fd`, cold-booting a real bundle, on its own pin root."""

  def __init__(self, fd_bin, work):
    self.fd_bin = fd_bin
    self.work = work
    self.root = os.path.join(work, "fdroot")
    self.pin = "/sys/fs/bpf/ftzonedrops"
    self.sock = f"ipc://{work}/fd.sock"
    self.log = os.path.join(work, "fd.log")
    self.proc = None

  def start(self, bundle_dir, source=None, fwl_root=None):
    """Start fd on `bundle_dir`; with `source`, able to reload it."""
    os.makedirs(self.root, exist_ok=True)
    link = os.path.join(self.root, "current")
    if os.path.islink(link) or os.path.exists(link):
      os.remove(link)
    os.symlink(bundle_dir, link)
    cfg = os.path.join(self.root, "fd.yaml")
    lines = [f"pin_path: {self.pin}\n", f"socket: {self.sock}\n",
             "log_level: debug\n", "watch:\n  enabled: false\n"]
    if source is not None:
      shim = os.path.join(self.work, "fwl-shim")
      with open(shim, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\n"
                f"exec env PYTHONPATH='{python_path(fwl_root)}' "
                f"{sys.executable} "
                f"-c 'from fwl.cli import main; main()' \"$@\"\n")
      os.chmod(shim, 0o755)
      lines.append(f"  source: {source}\n")
      lines.append(f"  compiled_dir: {self.root}\n")
      lines.append(f"  fwl: {shim}\n")
    with open(cfg, "w", encoding="utf-8") as f:
      f.writelines(lines)
    logf = open(self.log, "w", encoding="utf-8")
    self.proc = subprocess.Popen(
        [self.fd_bin, "-c", cfg, "--bundle-dir", self.root, "run"],
        stdout=logf, stderr=subprocess.STDOUT)
    for _ in range(60):
      if self.proc.poll() is not None:
        break
      if "zone program(s)" in self.text() or "efus" in self.text():
        break
      time.sleep(0.25)
    time.sleep(0.5)
    return self

  def text(self):
    """fd's log so far."""
    try:
      with open(self.log, encoding="utf-8", errors="replace") as f:
        return f.read()
    except OSError:
      return ""

  def alive(self):
    """Whether fd is still running."""
    return self.proc is not None and self.proc.poll() is None

  def stop(self):
    """Stop fd and take its programs and pins away."""
    if self.proc is not None and self.proc.poll() is None:
      self.proc.terminate()
      try:
        self.proc.wait(timeout=10)
      except subprocess.TimeoutExpired:
        self.proc.kill()
    for iface in (WAN_IF, LAN_IF):
      sh(f"ip link set dev {iface} xdp off")
    shutil.rmtree(self.pin, ignore_errors=True)


class Cli:
  """`einheit-f`, pointed at a scratch tree and at this fd."""

  def __init__(self, binary, work, fd_sock):
    self.binary = binary
    self.work = work
    self.fd_sock = fd_sock

  def __call__(self, *args, fmt="table"):
    argv = [
        self.binary, "--color", "never", "--format", fmt,
        "--system-config", os.path.join(self.work, "system.yaml"),
        "--source", os.path.join(self.work, "policy.fw"),
        "--networkd-dir", os.path.join(self.work, "net"),
        "--dnsmasq-conf", os.path.join(self.work, "dnsmasq.conf"),
        "--sysctl-dir", os.path.join(self.work, "sysctl"),
        "--socket", self.fd_sock,
    ] + list(args)
    return run(argv)

  def rows(self, *args):
    """`--format json` output as a list of table rows."""
    r = self(*args, fmt="json")
    try:
      return json.loads(r.stdout)
    except ValueError:
      return []


def send_udp(port, count, dst=WAN_HOST):
  """Send `count` one-byte UDP datagrams from inside the netns."""
  code = (
      "import socket;"
      "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
      f"[s.sendto(b'x',('{dst}',{port})) for _ in range({count})]"
  )
  r = run(["ip", "netns", "exec", NETNS, sys.executable, "-c", code])
  # The datapath counts on ingress; give the frames time to land.
  time.sleep(0.5)
  return r


def send_syn(port, dst=WAN_HOST):
  """One TCP connection attempt from inside the netns: SYNs that the
  policy drops, so the attempt times out."""
  code = (
      "import socket;"
      "s=socket.socket();s.settimeout(0.3);\n"
      "try:\n"
      f"  s.connect(('{dst}',{port}))\n"
      "except OSError:\n"
      "  pass\n"
  )
  r = run(["ip", "netns", "exec", NETNS, sys.executable, "-c", code])
  time.sleep(0.5)
  return r


def zone_rows(cli):
  """{zone: row} from `show zones`."""
  return {row.get("ZONE", ""): row for row in cli.rows("show", "zones")}


def leading_count(cell):
  """The packet count a `N (bytes)` cell opens with, or None."""
  m = re.match(r"\s*(\d+) \(", cell or "")
  return int(m.group(1)) if m else None


def scenario_counters(fd_bin, cli_bin, fwl_root, work):
  """1: the verdict counters."""
  print("\n1. a zone counts what it allowed and dropped")
  bundle = os.path.join(work, "bundle-1")
  _, r = compile_bundle(fwl_root, POLICY, bundle, work)
  check("compiles", r.returncode == 0, r.stderr.strip())
  if r.returncode != 0:
    return
  with open(os.path.join(bundle, "manifest.json"), encoding="utf-8") as f:
    programs = {p["zone"]: p for p in json.load(f)["programs"]}
  check("the manifest names the counting zone's map, and only its",
        programs["wan"].get("verdicts") == "fwl_verdicts_wan"
        and "verdicts" not in programs["lan"], json.dumps(programs["wan"]))
  d = Daemon(fd_bin, work).start(bundle)
  cli = Cli(cli_bin, work, d.sock)
  try:
    check("fd is running", d.alive(), d.text()[-800:])
    base = zone_rows(cli)
    check("the counting zone has both columns before any traffic",
          leading_count(base.get("wan", {}).get("ALLOWED")) is not None
          and leading_count(base.get("wan", {}).get("DROPPED")) is not None,
          json.dumps(base))
    check("the zone that does not count shows no number",
          base.get("lan", {}).get("ALLOWED") == "-"
          and base.get("lan", {}).get("DROPPED") == "-", json.dumps(base))
    allowed0 = leading_count(base["wan"]["ALLOWED"]) or 0
    dropped0 = leading_count(base["wan"]["DROPPED"]) or 0

    send_udp(ALLOWED_PORT, 6)
    after = zone_rows(cli)
    check("allowed packets move ALLOWED by exactly their number",
          leading_count(after["wan"]["ALLOWED"]) == allowed0 + 6,
          f"{base['wan']['ALLOWED']!r} -> {after['wan']['ALLOWED']!r}")
    check("and leave DROPPED where it was",
          leading_count(after["wan"]["DROPPED"]) == dropped0,
          after["wan"]["DROPPED"])

    send_udp(RULE_DROP_PORT, 4)
    send_udp(DEFAULT_DROP_PORT, 3)
    more = zone_rows(cli)
    check("a rule's drops and the default's move DROPPED by their sum",
          leading_count(more["wan"]["DROPPED"]) == dropped0 + 7,
          f"{after['wan']['DROPPED']!r} -> {more['wan']['DROPPED']!r}")
    check("and leave ALLOWED where it was",
          leading_count(more["wan"]["ALLOWED"]) == allowed0 + 6,
          more["wan"]["ALLOWED"])

    # The bytes, from fd's own answer: nothing but these seven frames
    # was dropped on wan, each a 43-byte frame.
    raw = fd_zones(d)
    wan = next((z for z in raw if z.get("zone") == "wan"), {})
    lan = next((z for z in raw if z.get("zone") == "lan"), {})
    dropped = wan.get("stats", {}).get("dropped", {})
    check("fd reports the dropped packets, and their bytes frame by frame",
          dropped.get("packets") == dropped0 + 7
          and (dropped0 != 0 or dropped.get("bytes") == 7 * UDP_FRAME),
          json.dumps(wan.get("stats")))
    check("fd says the other zone does not count, not that it saw nothing",
          lan.get("stats") == {"enabled": False}, json.dumps(lan))
    check("fd reports each zone's drop-event rate",
          wan.get("drop_events") == 100 and lan.get("drop_events") == 0,
          json.dumps([wan.get("drop_events"), lan.get("drop_events")]))

    # The control zone drops everything and counts none of it.
    send_udp(ALLOWED_PORT, 5, dst=LAN_HOST)
    still = zone_rows(cli)
    check("traffic on the zone that does not count moves nothing",
          still["lan"]["DROPPED"] == "-"
          and still["wan"]["DROPPED"] == more["wan"]["DROPPED"]
          and still["wan"]["ALLOWED"] == more["wan"]["ALLOWED"],
          json.dumps(still))
  finally:
    d.stop()


def fd_zones(daemon):
  """fd's `zones` answer (opcode 9), asked over its control socket."""
  code = (
      "import sys, zmq\n"
      "s = zmq.Context().socket(zmq.REQ)\n"
      "s.setsockopt(zmq.RCVTIMEO, 3000)\n"
      "s.connect(sys.argv[1])\n"
      "s.send(bytes([9]))\n"
      "print(s.recv().decode())\n"
  )
  r = run([sys.executable, "-c", code, daemon.sock])
  try:
    return json.loads(r.stdout)
  except ValueError:
    return []


def drop_rows(cli):
  """`show drops` as table rows (the last screenful)."""
  return [r for r in cli.rows("show", "drops") if "RULE" in r]


def scenario_drops(fd_bin, cli_bin, fwl_root, work):
  """2: the drop events."""
  print("\n2. a drop is recorded with its rule and its packet")
  bundle = os.path.join(work, "bundle-2")
  _, r = compile_bundle(fwl_root, POLICY, bundle, work)
  if r.returncode != 0:
    check("compiles", False, r.stderr.strip())
    return
  d = Daemon(fd_bin, work).start(bundle)
  cli = Cli(cli_bin, work, d.sock)
  try:
    quiet = cli("show", "drops").stdout
    check("a recording policy with no drops says so",
          "no drops recorded" in quiet
          and "records no drop events" not in quiet, quiet)

    send_udp(ALLOWED_PORT, 5)
    rows = drop_rows(cli)
    check("allowed packets record nothing", rows == [], json.dumps(rows))

    send_udp(RULE_DROP_PORT, 1)
    rows = drop_rows(cli)
    check("a rule's drop is one record", len(rows) == 1, json.dumps(rows))
    row = rows[0] if rows else {}
    check("it names the rule as the policy writes it, with its line",
          row.get("RULE") == f"{RULE_DROP} (line {RULE_DROP_LINE})",
          row.get("RULE", ""))
    check("and the zone, the interface and the packet",
          row.get("ZONE") == "wan" and row.get("IF") == WAN_IF
          and row.get("PROTO") == "udp"
          and row.get("SOURCE", "").startswith(WAN_PEER_ADDR + ":")
          and row.get("DESTINATION") == f"{WAN_HOST}:{RULE_DROP_PORT}",
          json.dumps(row))
    check("a UDP drop has no TCP flags", row.get("FLAGS") == "-",
          row.get("FLAGS", ""))

    send_udp(DEFAULT_DROP_PORT, 1)
    rows = drop_rows(cli)
    check("the default's drop is named as the default, with its line",
          len(rows) == 2
          and rows[-1].get("RULE") == f"default drop (line {DEFAULT_LINE})",
          json.dumps(rows[-1:] if rows else rows))

    before = len(rows)
    send_syn(TCP_DROP_PORT)
    rows = drop_rows(cli)
    syns = [x for x in rows[before:]
            if x.get("DESTINATION") == f"{WAN_HOST}:{TCP_DROP_PORT}"]
    check("a dropped TCP SYN is recorded with its flag",
          bool(syns) and all(x.get("FLAGS") == "syn" for x in syns)
          and all(x.get("PROTO") == "tcp" for x in syns), json.dumps(syns))

    screen = cli("show", "drops").stdout
    m = re.search(r"(\d+) recorded, (\d+) past the rate", screen)
    check("the tally counts what was recorded and nothing suppressed",
          m is not None and int(m.group(1)) == len(rows)
          and int(m.group(2)) == 0, screen[-300:])

    # The control zone drops and records nothing.
    send_udp(RULE_DROP_PORT, 3, dst=LAN_HOST)
    check("a zone without drop_events records nothing",
          len(drop_rows(cli)) == len(rows))
  finally:
    d.stop()


def scenario_rate(fd_bin, cli_bin, fwl_root, work):
  """3: past the rate."""
  print("\n3. past the rate, drops are counted and not recorded")
  bundle = os.path.join(work, "bundle-3")
  _, r = compile_bundle(fwl_root, POLICY, bundle, work)
  if r.returncode != 0:
    check("compiles", False, r.stderr.strip())
    return
  d = Daemon(fd_bin, work).start(bundle)
  cli = Cli(cli_bin, work, d.sock)
  try:
    base = leading_count(zone_rows(cli)["wan"]["DROPPED"]) or 0
    # 400 in one burst: well past 100 a second, well inside one or two
    # windows.
    send_udp(RULE_DROP_PORT, 400)
    time.sleep(0.5)
    screen = cli("show", "drops").stdout
    m = re.search(r"(\d+) recorded, (\d+) past the rate \(dropped, not "
                  r"recorded\), (\d+) lost", screen)
    check("the tally is on the screen", m is not None, screen[-300:])
    if m is None:
      return
    recorded, suppressed, lost = (int(x) for x in m.groups())
    check("some were recorded and at most two windows' worth",
          100 <= recorded <= 200, f"recorded {recorded}")
    check("the rest were suppressed, none lost",
          suppressed > 0 and lost == 0, f"{suppressed}, {lost}")
    check("recorded and suppressed add up to every drop",
          recorded + suppressed == 400,
          f"{recorded} + {suppressed}")
    dropped = leading_count(zone_rows(cli)["wan"]["DROPPED"])
    check("the verdict counter has every one of them",
          dropped == base + 400, f"{base} -> {dropped}")
    check("the screen shows the last fifty and says so",
          "the last 50 of" in screen, screen[-300:])
  finally:
    d.stop()


def scenario_neither(fd_bin, cli_bin, fwl_root, work):
  """4: a policy that asks for neither."""
  print("\n4. a policy that asks for neither says so")
  bundle = os.path.join(work, "bundle-4")
  _, r = compile_bundle(fwl_root, PLAIN, bundle, work)
  if r.returncode != 0:
    check("compiles", False, r.stderr.strip())
    return
  d = Daemon(fd_bin, work).start(bundle)
  cli = Cli(cli_bin, work, d.sock)
  try:
    send_udp(RULE_DROP_PORT, 3)
    zones = cli("show", "zones").stdout
    check("`show zones` has no counter columns",
          "wan" in zones and "ALLOWED" not in zones
          and "DROPPED" not in zones, zones)
    drops = cli("show", "drops").stdout
    check("`show drops` says the policy records none, and how to",
          "records no drop events" in drops
          and "drop_events = on" in drops
          and "no drops recorded" not in drops, drops)
    raw = fd_zones(d)
    check("fd says no zone counts or records",
          all(z.get("stats") == {"enabled": False}
              and z.get("drop_events") == 0 for z in raw) and len(raw) == 2,
          json.dumps(raw))
  finally:
    d.stop()


def scenario_reload(fd_bin, cli_bin, fwl_root, work):
  """5: across a reload."""
  print("\n5. a reload starts the counters and keeps the drops' names")
  bundle = os.path.join(work, "bundle-5")
  src, r = compile_bundle(fwl_root, POLICY, bundle, work)
  if r.returncode != 0:
    check("compiles", False, r.stderr.strip())
    return
  d = Daemon(fd_bin, work).start(bundle, source=src, fwl_root=fwl_root)
  cli = Cli(cli_bin, work, d.sock)
  try:
    send_udp(RULE_DROP_PORT, 2)
    rows = drop_rows(cli)
    check("two drops recorded under the first policy",
          len(rows) == 2 and RULE_DROP in rows[0].get("RULE", ""),
          json.dumps(rows))
    # The same policy with a rule put in front: the old rule 1 is now
    # rule 2, and rule 1 is another rule.
    moved = POLICY.replace(
        "@xdp(wan)\n\n",
        "@xdp(wan)\n\nallow if pkt.proto == udp and pkt.dst_port == 9299\n")
    with open(src, "w", encoding="utf-8") as f:
      f.write(moved)
    out = cli("reload", "firewall")
    check("the reload is accepted", out.returncode == 0,
          out.stdout + out.stderr)
    time.sleep(1.0)
    zones = zone_rows(cli)
    check("the counters start again with the new policy",
          leading_count(zones.get("wan", {}).get("DROPPED")) == 0,
          json.dumps(zones.get("wan")))
    rows = drop_rows(cli)
    check("the earlier drops are still held",
          len(rows) == 2, json.dumps(rows))
    # fd named them when it read them, under the policy that dropped
    # them: rule 1 then, at its line then, not the new policy's rule 1.
    check("and still name the rule that dropped them, at its old line",
          all(x.get("RULE") == f"{RULE_DROP} (line {RULE_DROP_LINE})"
              for x in rows), json.dumps([x.get("RULE") for x in rows]))
    send_udp(RULE_DROP_PORT, 1)
    rows = drop_rows(cli)
    check("a drop under the new policy names its rule at its new line",
          len(rows) == 3
          and rows[-1].get("RULE") == f"{RULE_DROP} "
          f"(line {RULE_DROP_LINE + 1})", json.dumps(rows[-1:]))
  finally:
    d.stop()


def main():
  """Command line entry point."""
  ap = argparse.ArgumentParser()
  here = os.path.dirname(os.path.abspath(__file__))
  ap.add_argument("--fd", default=os.path.join(here, "../../build/fwd"))
  ap.add_argument("--cli",
                  default=os.path.join(here, "../../build/einheit-f"))
  ap.add_argument("--fwl-root", default=os.path.join(here, "../../fwl"))
  ap.add_argument("--only", nargs="*", default=None)
  args = ap.parse_args()

  if os.geteuid() != 0:
    print("must run as root (real XDP)")
    return 2
  for path in (args.fd, args.cli, args.fwl_root):
    if not os.path.exists(path):
      print(f"missing: {path}")
      return 2

  scenarios = {
      "1": scenario_counters,
      "2": scenario_drops,
      "3": scenario_rate,
      "4": scenario_neither,
      "5": scenario_reload,
  }
  wanted = list(scenarios) if not args.only else sorted(args.only)

  work = tempfile.mkdtemp(prefix="ftzonedrops-")
  topo_up()
  try:
    for key in wanted:
      scenarios[key](os.path.abspath(args.fd), os.path.abspath(args.cli),
                     os.path.abspath(args.fwl_root), work)
  finally:
    topo_down()
    shutil.rmtree(work, ignore_errors=True)

  print(f"\n{PASS} passed, {FAIL} failed")
  return 1 if FAIL else 0


if __name__ == "__main__":
  sys.exit(main())
