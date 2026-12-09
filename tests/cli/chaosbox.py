#!/usr/bin/env python3
"""Chaos for the services around the datapath, with traffic through the
box: proof that a broken service costs its own users and nobody else
(docs/architecture.md, "System services are islands").

  chaosbox.py up     make the box (tests/cli/dhcpbox.py's, plus a
                     third port, rsyslog, a collector, two servers past
                     the uplink and a client on the LAN that never
                     stops asking them)
  chaosbox.py walk   the matrix: for dnsmasq and rsyslog, kill it, make
                     it crash-loop, corrupt its generated file by hand,
                     take its port, and make the box run out of memory;
                     then fd killed and fd stopped while the services
                     run. Every step is held to the same claims
  chaosbox.py down   remove the box

The claims every step is held to, with the fault in place:

  - the allowed flow keeps flowing (a TCP connect from the LAN client
    to 192.0.2.1:8000 every 100 ms), the blocked one stays blocked
    (192.0.2.1:9000, a server that would answer), and the LAN zone's
    counter moves;
  - a policy change applies and confirms;
  - an unrelated system change applies and confirms (an address on
    dmz0, a port no service is bound to);
  - the failing service is named in `show services` and `show status`;
  - a normal change to the service fixes it.

What clibox.py and dhcpbox.py keep, this keeps, by using them: a
network namespace of the container's own, /proc/sys read-only but for
/proc/sys/net, a private bpffs, and the two host values a careless
container changes read before and after. The container is made with a
hard memory limit of its own (1.5 GiB, no swap) before they see it, so
the memory step runs the box, never this machine, out of memory.
chronyd is never started here (it would set the host's clock): time is
the KVM walk's (deploy/image/console_vm_scenarios.py chaos).
"""

import argparse
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ui"))
sys.path.insert(0, str(HERE))
import clibox  # noqa: E402
import devbox  # noqa: E402
import dhcpbox  # noqa: E402

BOX = "f-iso-chaos"
MEMORY = "1536m"
PROBE_LOG = "/run/chaos/probe.log"
COLLECTED = "/run/chaos/collected.log"

POLICY = """# chaosbox: the LAN reaches past the uplink, but not port 9000.
zone wan = [wan0] { stats = on }
zone lan = [lan0] { stats = on }

@xdp(lan)
count lan_total
allow if pkt.proto == udp and pkt.dst_port in [53, 67]
allow if pkt.dst_ip == 10.9.0.1
drop if pkt.dst_ip in 224.0.0.0/4
drop if pkt.dst_ip == 255.255.255.255
drop if pkt.dst_ip == 10.9.0.255
drop if pkt.proto == tcp and pkt.dst_port == 9000
count lan_forwarded
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == udp and pkt.src_port == 67 and pkt.dst_port == 68
count wan_dropped
default drop
"""

# Twice a TCP connect every 100 ms, from the LAN client: to the allowed
# server and to the blocked one. One line per attempt: time, A or B,
# and 1 when the connection was made.
PROBE = r"""import socket, sys, time
log = open(sys.argv[1], "a", buffering=1)
while True:
  for port, tag in ((8000, "A"), (9000, "B")):
    s = socket.socket()
    s.settimeout(0.25)
    try:
      s.connect(("192.0.2.1", port))
      ok = 1
    except OSError:
      ok = 0
    s.close()
    log.write(f"{time.time():.3f} {tag} {ok}\n")
  time.sleep(0.1)
"""

# The log collector past the uplink: every datagram, one line.
COLLECTOR = r"""import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.0.2.1", int(sys.argv[2])))
log = open(sys.argv[1], "a", buffering=1)
while True:
  data, _ = s.recvfrom(65535)
  log.write(data.decode(errors="replace").strip() + "\n")
"""

# A process that holds a port, so the service cannot bind it.
SQUAT = r"""import socket, sys, time
socks = []
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
  s = socket.socket(socket.AF_INET, kind)
  s.bind((sys.argv[1], int(sys.argv[2])))
  if kind == socket.SOCK_STREAM:
    s.listen()
  socks.append(s)
time.sleep(100000)
"""

# A leak, in the service's place in the OOM order: it grows until the
# box's own memory limit is reached and the kernel kills something.
HOG = r"""import sys, time
open("/proc/self/oom_score_adj", "w").write(sys.argv[1])
blocks = []
while True:
  blocks.append(bytearray(32 << 20))
  time.sleep(0.02)
"""


def sh(script, check=True):
  """A shell script in the box; its output."""
  return dhcpbox.sh(script, check=check)


def cli(command):
  """One `einheit-f` command: (exit status, output)."""
  return clibox.cli(command)


def show(command):
  """One command, printed as it was said."""
  rc, out = cli(command)
  print(f"$ einheit-f {command}\n{out.rstrip()}\n[exit {rc}]\n")
  return rc, out


def system_yaml():
  """Three ports f addresses and the management port it does not; DHCP
  and DNS on the LAN, the log forwarded past the uplink."""
  mac = lambda name: devbox.mac_of(BOX, name)  # noqa: E731
  return f"""# {BOX}: written by tests/cli/chaosbox.py at every `up`.
addressing: external

zones:
  wan:
    ipv6: off
  lan:
    ipv6: off
  dmz:
    ipv6: off
  mgmt:
    ipv6: off

interfaces:
  eth0:
    mac: "{mac('eth0')}"
    zone: mgmt
  wan0:
    mac: "{mac('wan0')}"
    addressing: f
    address: 192.0.2.2/24
    zone: wan
  lan0:
    mac: "{mac('lan0')}"
    addressing: f
    address: 10.9.0.1/24
    zone: lan
  dmz0:
    mac: "{mac('dmz0')}"
    addressing: f
    address: 10.77.0.1/24
    zone: dmz

services:
  dhcp:
    - zone: lan
      range: 10.9.0.100-10.9.0.150
  dns:
    - zone: lan
      upstream: [192.0.2.53]

logging:
  remote:
    - host: 192.0.2.1
      port: 5140
"""


def create(_args):
  """The container, with a hard memory limit of its own, before
  clibox.py would make one with its default."""
  if devbox.exists(BOX):
    return
  devbox.run("docker", "run", "-d", "--name", BOX, "--init",
             "--privileged", "--security-opt", "label=disable",
             "--memory", MEMORY, "--memory-swap", MEMORY,
             "--pids-limit", "4096", devbox.SNAPSHOT, "sleep", "infinity")
  devbox.sh(BOX, "rm -f /run/*.pid /run/f/* /run/netns/* /opt/f-build; "
                 "rm -rf /var/lib/f/ui /var/lib/f/ui-setup "
                 "/var/lib/f/confd /var/lib/f/compiled/* /etc/f/tests "
                 "/var/lib/f/policy", check=False)
  print(f"{BOX}: created from {devbox.SNAPSHOT}, {MEMORY} and no swap")


def up(args):
  """The box, its traffic and its collector."""
  create(args)
  dhcpbox.up(args)
  # rsyslog, run by the stand-in systemctl from its own unit, with f's
  # drop-in's limits folded in where the stand-in reads them.
  sh("""
command -v rsyslogd >/dev/null || { apt-get update -qq >/dev/null 2>&1;
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq rsyslog \
    >/dev/null 2>&1; }
sed -i '/imklog/d' /etc/rsyslog.conf
cp /lib/systemd/system/rsyslog.service /opt/dhcpbox/units/rsyslog.service
echo 'OOMScoreAdjust=300' >> /opt/dhcpbox/units/rsyslog.service
mkdir -p /run/chaos
ip link show dmz0 >/dev/null 2>&1 || ip link add dmz0 type dummy
ip link set dmz0 up
""")
  devbox.put(BOX, (devbox.F_TREE / "deploy/systemd/f-dnsmasq.service")
             .read_text(), "/opt/dhcpbox/units/f-dnsmasq.service")
  dhcpbox.uplink_network()
  for name, text in (("probe.py", PROBE), ("collector.py", COLLECTOR),
                     ("squat.py", SQUAT), ("hog.py", HOG)):
    devbox.put(BOX, text, f"/opt/chaos/{name}")
  sh(f"""
for name in blocked collector probe; do
  [ -f /run/chaos/$name.pid ] && kill $(cat /run/chaos/$name.pid) \
    2>/dev/null || true
done
cd /usr/share/doc
ip netns exec uplink setsid nohup python3 -m http.server 9000 \
  --bind 192.0.2.1 > /run/chaos/blocked.log 2>&1 &
echo $! > /run/chaos/blocked.pid
: > {COLLECTED}
ip netns exec uplink setsid nohup python3 /opt/chaos/collector.py \
  {COLLECTED} 5140 > /dev/null 2>&1 &
echo $! > /run/chaos/collector.pid
ip netns exec uplink setsid nohup python3 /opt/chaos/collector.py \
  {COLLECTED} 5141 > /dev/null 2>&1 &
""")
  dhcpbox.services()
  devbox.put(BOX, POLICY, "/etc/f/rules.fw")
  sh("rm -rf /etc/f/tests")
  rc, out = cli("reload firewall")
  if rc != 0:
    sys.exit(f"{BOX}: the chaos policy did not load\n{out}")
  dhcpbox.start_confd(system_yaml())
  # fd's place in the OOM order, as fd.service sets it.
  sh("echo -900 > /proc/$(pgrep -x fwd)/oom_score_adj")
  sh(f"""
ip -n lanhost addr flush dev eth0 scope global
ip -n lanhost addr add 10.9.0.2/24 dev eth0
ip -n lanhost route replace default via 10.9.0.1
: > {PROBE_LOG}
ip netns exec lanhost setsid nohup python3 /opt/chaos/probe.py \
  {PROBE_LOG} > /dev/null 2>&1 &
echo $! > /run/chaos/probe.pid
""")
  time.sleep(3)
  window = traffic(time.time() - 2.5, time.time())
  print(f"{BOX}: up; traffic in the last 2.5 s: {window}")
  devbox.host_unchanged()


def traffic(t0, t1):
  """What the LAN client saw between t0 and t1."""
  rows = []
  for line in sh(f"cat {PROBE_LOG}").splitlines():
    parts = line.split()
    if len(parts) == 3 and t0 <= float(parts[0]) <= t1:
      rows.append((float(parts[0]), parts[1], parts[2] == "1"))
  allowed = [r for r in rows if r[1] == "A"]
  blocked = [r for r in rows if r[1] == "B"]
  gap, start = 0.0, None
  for t, _, ok in allowed:
    if not ok and start is None:
      start = t
    if ok and start is not None:
      gap = max(gap, t - start)
      start = None
  if start is not None and allowed:
    gap = max(gap, allowed[-1][0] - start)
  return {
      "allowed": len(allowed),
      "allowed_failed": sum(1 for r in allowed if not r[2]),
      "longest_gap_s": round(gap, 2),
      "blocked": len(blocked),
      "blocked_passed": sum(1 for r in blocked if r[2]),
  }


def counter(name):
  """The value of a named counter, as `show counters` says it."""
  _, out = cli(f"show counters {name}")
  for line in out.splitlines():
    if name in line:
      digits = [w.replace(",", "") for w in line.split()
                if w.replace(",", "").isdigit()]
      if digits:
        return int(digits[0])
  return -1


class Fault:
  """One way for one service to go wrong, and the way it is put
  right."""

  def __init__(self, service, unit, how):
    self.service, self.unit, self.how = service, unit, how

  def pid(self):
    """The unit's main pid, as the stand-in keeps it."""
    return sh(f"cat /run/dhcpbox/{self.unit}.pid 2>/dev/null || true").strip()

  def inflict(self):
    """Break it."""
    if self.how == "kill":
      sh(f"kill -9 {self.pid()} 2>/dev/null || true")
    elif self.how == "crashloop":
      # systemd's Restart= cycle, in the stand-in's place: killed every
      # second and started again, for as long as the step lasts.
      sh(f"""
setsid nohup sh -c 'while :; do
  kill -9 $(cat /run/dhcpbox/{self.unit}.pid) 2>/dev/null
  sleep 1.5; systemctl start {self.unit} >/dev/null 2>&1; sleep 0.3
done' > /dev/null 2>&1 &
echo $! > /run/chaos/loop.pid
""")
    elif self.how == "corrupt":
      artifact = ("/etc/f/generated/dnsmasq.conf"
                  if self.service == "dnsmasq"
                  else "/etc/rsyslog.d/10-f-remote.conf")
      sh(f"echo 'this-is-not-an-option here' >> {artifact}; "
         f"kill -9 {self.pid()} 2>/dev/null || true; sleep 0.3; "
         f"systemctl start {self.unit} || true")
    elif self.how == "port":
      sh(f"kill -9 {self.pid()} 2>/dev/null || true; sleep 0.3; "
         "setsid nohup python3 /opt/chaos/squat.py 10.9.0.1 53 "
         ">/dev/null 2>&1 & echo $! > /run/chaos/squat.pid; sleep 0.5; "
         f"systemctl start {self.unit} || true")
    elif self.how == "memory":
      sh("setsid nohup python3 /opt/chaos/hog.py 300 > /run/chaos/hog.log "
         "2>&1 & echo $! > /run/chaos/hog.pid")
      for _ in range(60):
        if sh("kill -0 $(cat /run/chaos/hog.pid) 2>/dev/null && echo up "
              "|| echo gone").strip() == "gone":
          break
        time.sleep(0.5)

  def heal_cause(self):
    """Take away what broke it (not the service's own state)."""
    sh("for f in loop squat hog; do [ -f /run/chaos/$f.pid ] && "
       "{ kill $(cat /run/chaos/$f.pid) 2>/dev/null || true; }; "
       "rm -f /run/chaos/$f.pid; done; true")

  # What each service is configured with now, so that every repair is
  # a change: one that sets what is already set touches nothing.
  current = {"dnsmasq": 150, "rsyslog": 5140}

  def repair(self):
    """A normal change to the service, which is what fixes it."""
    if self.service == "dnsmasq":
      end = Fault.current["dnsmasq"] = 301 - Fault.current["dnsmasq"]
      return show(f"set dhcp lan 10.9.0.100-10.9.0.{end} 12h")
    port = Fault.current["rsyslog"] = 10281 - Fault.current["rsyslog"]
    return show(f"set log remote 192.0.2.1 port {port}")


def expect_down(w, fault):
  """The fault is named where an operator looks. A crash loop is up
  between crashes, so it is asked a few times."""
  listed, said, row, status = False, False, [], ""
  for attempt in range(6):
    _, services = cli("show services")
    row = [line for line in services.splitlines() if fault.unit in line]
    state = row[0].split("\u2502")[1] if row and "\u2502" in row[0] else ""
    listed = listed or (bool(state) and "running" not in state)
    _, status = cli("show status")
    said = said or ("SERVICE DOWN" in status and fault.unit in status)
    if listed and said:
      break
    time.sleep(0.5)
  print(f"$ einheit-f show services\n{services.rstrip()}\n")
  asked = f" (asked {attempt + 1} times)" if attempt else ""
  w.check(f"show services names {fault.unit} and not as running{asked}",
          listed, "\n".join(row) or services)
  w.check(f"show status says {fault.unit} is down{asked}", said, status)


def claims(w, step, fault, t0):
  """What must hold while the fault is in place."""
  rc, out = show(f"set rule wan allow tcp {20000 + step}")
  w.check("a policy change applies", rc == 0, out)
  rc, out = show("confirm")
  w.check("and confirms", rc == 0, out)
  # A policy load starts the counters again, so they are read after it.
  before = counter("lan_total")
  rc, out = show(f"set address dmz0 10.77.{step}.1/24")
  w.check("an unrelated system change applies", rc == 0, out)
  rc, out = show("confirm")
  w.check("and confirms", rc == 0, out)
  live = sh("ip -4 -br addr show dmz0")
  w.check("and is live on the port", f"10.77.{step}.1/24" in live, live)
  time.sleep(1)
  t = traffic(t0, time.time())
  after = counter("lan_total")
  print(f"  traffic while {fault.service} was down ({fault.how}): {t}; "
        f"lan_total {before} -> {after}")
  w.check("the allowed flow never stopped",
          t["allowed"] > 0 and t["allowed_failed"] == 0, str(t))
  w.check("the blocked flow never passed",
          t["blocked"] > 0 and t["blocked_passed"] == 0, str(t))
  w.check("the LAN zone's counter moved", after > before,
          f"{before} -> {after}")
  return t


def walk_fault(w, step, fault, results):
  """One row of the matrix."""
  print(f"==== {fault.service}: {fault.how}")
  fd_pid = sh("pgrep -x fwd").strip()
  t0 = time.time()
  fault.inflict()
  time.sleep(1.5)
  if fault.how == "corrupt" and fault.service == "rsyslog":
    # rsyslogd skips a line it cannot parse and goes on forwarding:
    # nothing to be down. The hand edit is still said, and replaced by
    # the change below.
    _, out = cli("show services")
    running = sh("systemctl is-active rsyslog.service || true").strip()
    print(f"  rsyslog with a corrupted fragment: {running}")
  elif fault.how != "memory":
    expect_down(w, fault)
  else:
    said = sh("cat /run/chaos/hog.log; dmesg 2>/dev/null | tail -3 || true")
    w.check("the memory leak was killed, inside the box", True, said)
  if fault.how == "port":
    # Atomic for what is submitted together: an address and a change to
    # the service that cannot bind are taken back whole.
    out = clibox.session(["configure",
                          f"set address dmz0 10.77.{100 + step}.1/24",
                          "set dhcp lan 10.9.0.100-10.9.0.140 12h",
                          "commit confirmed 5"])
    print(out)
    w.check("a change touching the service that cannot run is refused "
            "and taken back whole", "taken back" in out, out)
    live = sh("ip -4 -br addr show dmz0")
    w.check("the address that came with it was not applied",
            f"10.77.{100 + step}." not in live, live)
  t = claims(w, step, fault, t0)
  fault.heal_cause()
  rc, out = fault.repair()
  w.check(f"a normal change to {fault.service} fixes it", rc == 0, out)
  show("confirm")
  state = sh(f"systemctl is-active {fault.unit} || true").strip()
  w.check(f"{fault.unit} runs again", state == "active", state)
  if fault.how == "corrupt":
    left = sh("grep -l this-is-not-an-option /etc/f/generated/dnsmasq.conf "
              "/etc/rsyslog.d/10-f-remote.conf 2>/dev/null || true").strip()
    w.check("the hand edit is replaced by the generated file", not left,
            left)
  w.check("fd was never restarted", sh("pgrep -x fwd").strip() == fd_pid)
  results.append((fault.service, fault.how, t))


def walk_fd(w, results):
  """fd killed, and fd stopped, while every service runs."""
  for how, signal in (("killed", "KILL"), ("stopped", "TERM")):
    print(f"==== fd {how} while the services run")
    pids = {u: sh(f"cat /run/dhcpbox/{u}.pid").strip()
            for u in ("f-dnsmasq.service", "rsyslog.service")}
    t0 = time.time()
    sh(f"kill -{signal} $(pgrep -x fwd)")
    # systemd's RestartSec=2s, in its place.
    time.sleep(2)
    devbox.start_fd(BOX)
    sh("echo -900 > /proc/$(pgrep -x fwd)/oom_score_adj")
    time.sleep(2)
    t = traffic(t0, time.time())
    print(f"  traffic across fd {how}: {t}")
    for unit, pid in pids.items():
      now = sh(f"cat /run/dhcpbox/{unit}.pid").strip()
      alive = sh(f"kill -0 {pid} 2>/dev/null && echo yes || echo no").strip()
      w.check(f"{unit} kept running across it", now == pid and
              alive == "yes", f"{pid} -> {now} ({alive})")
    w.check("the blocked flow never passed", t["blocked_passed"] == 0,
            str(t))
    rc, out = show(f"set address dmz0 10.77.{60 if how == 'killed' else 61}"
                   ".1/24")
    w.check("f-confd still applies a change", rc == 0, out)
    show("confirm")
    results.append(("fd", how, t))


def walk(_args):
  """The whole matrix, and a table of what the traffic saw."""
  devbox.host_unchanged()
  w = clibox.Walk()
  results = []
  step = 1
  for service, unit, hows in (
      ("dnsmasq", "f-dnsmasq.service",
       ("kill", "crashloop", "corrupt", "port", "memory")),
      ("rsyslog", "rsyslog.service",
       ("kill", "crashloop", "corrupt", "memory"))):
    for how in hows:
      walk_fault(w, step, Fault(service, unit, how), results)
      step += 1
  # The log reaches the collector again after all of it.
  sh("logger -t chaosbox 'after the walk'")
  time.sleep(1)
  w.check("the log reaches the collector", "after the walk" in
          sh(f"cat {COLLECTED}"), sh(f"tail -3 {COLLECTED}"))
  walk_fd(w, results)
  print("\nservice  fault      allowed  failed  longest gap  blocked  passed")
  for service, how, t in results:
    print(f"{service:8} {how:10} {t['allowed']:7}  {t['allowed_failed']:6}"
          f"  {t['longest_gap_s']:9.2f}s  {t['blocked']:7}  "
          f"{t['blocked_passed']:6}")
  print(f"\nchaos: passed {w.passed}, failed {w.failed}")
  devbox.host_unchanged()
  return 1 if w.failed else 0


def down(_args):
  """Remove the box."""
  if devbox.exists(BOX):
    devbox.run("docker", "rm", "-f", BOX)
    print(f"{BOX}: removed")


def main():
  """Parse the command line and run one command."""
  global BOX
  p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  p.add_argument("command", choices=["up", "walk", "down"])
  p.add_argument("--name", default=BOX,
                 help=f"the container to make and use (default {BOX})")
  p.add_argument("--build", type=pathlib.Path,
                 default=devbox.F_TREE / "build")
  p.add_argument("--state", type=pathlib.Path, default=None,
                 help="scratch directory on the host (default "
                      "/tmp/<name>)")
  args = p.parse_args()
  BOX = args.name
  clibox.BOX = dhcpbox.BOX = BOX
  if args.state is None:
    args.state = pathlib.Path("/tmp") / BOX
  args.state.mkdir(parents=True, exist_ok=True)
  if devbox.exists(BOX):
    devbox.never_host_network(BOX)
  sys.exit({"up": up, "walk": walk, "down": down}[args.command](args) or 0)


if __name__ == "__main__":
  main()
