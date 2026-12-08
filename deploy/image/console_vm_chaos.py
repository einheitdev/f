#!/usr/bin/env python3
"""Chaos for the services around the datapath, on a KVM guest from the
real package under real systemd, with traffic flowing through the box
(docs/architecture.md, "System services are islands"). What
tests/cli/chaosbox.py does in a container, where no unit limit, restart
or start limit is real; and chrony, which may set only a guest's clock.

  console_vm_chaos.py --deb FILE --ssh-port P --console-port Q [--state DIR]

A throwaway guest (see console_vm.py for what it may never do to this
machine), the .deb installed with apt and provisioned by firstboot.
Inside the guest: a client in a LAN namespace behind a port f owns, two
servers past an uplink port f owns (8000 allowed, 9000 blocked by the
policy), a dummy port for the unrelated change, DHCP and DNS (dnsmasq),
an NTP server (chrony), log forwarding (rsyslog) to a collector past
the uplink, and the console.

For each of f-dnsmasq, f-chrony, rsyslog and einheit-f-ui: killed,
made to crash-loop, its generated file corrupted by hand, its port
taken, and made to eat memory inside its own unit. Every step holds to:
the allowed flow keeps flowing and the blocked one stays blocked; a
policy change applies and confirms; an unrelated system change applies
and confirms; the failing service is named in `show services`, `show
status` and the console's overview; a normal change fixes it. Then fd
killed, and fd stopped, while the services run: every service keeps
its pid, and the time the box did not forward is measured.
"""

import argparse
import json
import pathlib
import shlex
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import console_vm  # noqa: E402  pylint: disable=wrong-import-position
import console_vm_walk as walk  # noqa: E402  pylint: disable=C0413

ADMIN = "chaos-admin"

TOPOLOGY = r"""
set -e
command -v ethtool >/dev/null || { apt-get install -y -q ethtool \
  >/dev/null 2>&1 || true; }
for ns in lanc upc; do ip netns del $ns 2>/dev/null || true; done
ip link del tl0 2>/dev/null || true
ip link del tu0 2>/dev/null || true
ip link del dmz0 2>/dev/null || true
ip netns add lanc
ip netns add upc
ip link add tl0 type veth peer name eth0 netns lanc
ip link add tu0 type veth peer name eth0 netns upc
ip link add dmz0 type dummy
for l in tl0 tu0 dmz0; do ip link set $l up; done
ip -n lanc addr add 10.50.0.2/24 dev eth0
ip -n upc addr add 198.51.100.1/24 dev eth0
for ns in lanc upc; do
  ip -n $ns link set eth0 up
  ip -n $ns link set lo up
  ip netns exec $ns ethtool -K eth0 gro on tx off >/dev/null 2>&1 || true
done
ip -n lanc route replace default via 10.50.0.1
mkdir -p /run/chaos
cd /usr/share/doc
for p in 8000 9000; do
  ip netns exec upc setsid nohup python3 -m http.server $p \
    --bind 198.51.100.1 > /run/chaos/http-$p.log 2>&1 &
done
"""

SYSTEM = r"""
import sys, yaml
macs = dict(a.split("=") for a in sys.argv[1:])
d = yaml.safe_load(open("/etc/f/system.yaml")) or {}
d.setdefault("zones", {})
for z in ("tlan", "tup", "dmz"):
  d["zones"][z] = {"ipv6": "off"}
d.setdefault("interfaces", {})
for name, zone, addr in (("tl0", "tlan", "10.50.0.1/24"),
                         ("tu0", "tup", "198.51.100.2/24"),
                         ("dmz0", "dmz", "10.77.0.1/24")):
  d["interfaces"][name] = {"mac": macs[name], "addressing": "f",
                           "address": addr, "zone": zone}
s = d.setdefault("services", {}) or {}
d["services"] = s
s["dhcp"] = [{"zone": "tlan", "range": "10.50.0.100-10.50.0.150"}]
s["dns"] = [{"zone": "tlan", "upstream": ["198.51.100.53"]}]
s["ntp"] = [{"zone": "tlan", "upstream": ["pool.ntp.org"],
             "serve": True}]
d["logging"] = {"remote": [{"host": "198.51.100.1", "port": 5140}]}
# sshd handed to f: root keeps its key (cloud-init put it there), so
# passwords default to off and nobody is locked out.
d["ssh"] = {"enabled": True}
# PyYAML's default shape (sequences at their key's column), which the
# CLI's editor used to refuse (f/sysconfig/yaml_shape.h).
yaml.safe_dump(d, open("/etc/f/system.yaml", "w"), sort_keys=False)
"""

ZONES = """zone tlan = [tl0] { stats = on }
zone tup = [tu0]
"""

BLOCKS = """
@xdp(tlan)
count tlan_total
allow if pkt.proto == udp and pkt.dst_port in [53, 67, 123]
allow if pkt.dst_ip == 10.50.0.1
drop if pkt.dst_ip in 224.0.0.0/4
drop if pkt.dst_ip == 255.255.255.255
drop if pkt.dst_ip == 10.50.0.255
drop if pkt.proto == tcp and pkt.dst_port == 9000
masquerade
redirect to tup

@xdp(tup)
allow if conntrack(pkt).state in [established, related]
default drop
"""

PROBE = r"""import socket, sys, time
log = open(sys.argv[1], "a", buffering=1)
while True:
  for port, tag in ((8000, "A"), (9000, "B")):
    s = socket.socket()
    s.settimeout(0.25)
    try:
      s.connect(("198.51.100.1", port))
      ok = 1
    except OSError:
      ok = 0
    s.close()
    log.write(f"{time.time():.3f} {tag} {ok}\n")
  time.sleep(0.05)
"""

COLLECTOR = r"""import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.51.100.1", int(sys.argv[2])))
log = open(sys.argv[1], "a", buffering=1)
while True:
  data, _ = s.recvfrom(65535)
  log.write(data.decode(errors="replace").strip() + "\n")
"""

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

# Joins the unit's own cgroup and grows until the unit's MemoryMax.
HOG = r"""import sys, time
open(sys.argv[1] + "/cgroup.procs", "w").write("0")
blocks = []
while True:
  blocks.append(bytearray(16 << 20))
  time.sleep(0.02)
"""

# Each service: its unit, its generated file, the address and port it
# binds, and the change that touches it (two values, alternated).
SERVICES = {
    "dnsmasq": {
        "unit": "f-dnsmasq.service",
        "artifact": "/etc/f/generated/dnsmasq.conf",
        "port": ("10.50.0.1", 53),
        "changes": ("set dhcp tlan 10.50.0.100-10.50.0.151 12h",
                    "set dhcp tlan 10.50.0.100-10.50.0.150 12h"),
    },
    "chrony": {
        "unit": "f-chrony.service",
        "artifact": "/etc/chrony/f-generated.conf",
        "port": ("10.50.0.1", 123),
        "changes": ("set ntp tlan 0.debian.pool.ntp.org serve",
                    "set ntp tlan pool.ntp.org serve"),
    },
    "rsyslog": {
        "unit": "rsyslog.service",
        "artifact": "/etc/rsyslog.d/10-f-remote.conf",
        "port": None,
        "changes": ("set log remote 198.51.100.1 port 5141",
                    "set log remote 198.51.100.1 port 5140"),
    },
    "ssh": {
        "unit": "ssh.service",
        "artifact": "/etc/ssh/sshd_config.d/10-f.conf",
        "port": ("0.0.0.0", 22),
        "changes": ("set ssh password on", "set ssh password off"),
        "faults": ("kill", "corrupt", "port"),
    },
    "console": {
        "unit": "einheit-f-ui.service",
        "artifact": None,
        "port": (console_vm.LAN_ADDRESS, 443),
        "changes": None,
    },
}


class Box:
  """The guest, as the walk talks to it."""

  def __init__(self, state, ssh_port, console_port):
    self.state, self.ssh_port = state, ssh_port
    self.console_port = console_port
    self.password = "chaos-" + str(int(time.time()))
    self.flip = {}

  def ssh_argv(self, command, shared=True):
    """ssh into the guest. Shared: over one connection kept open, so the
    walk still reaches the guest while it takes sshd down."""
    argv = console_vm.ssh_argv(self.state, self.ssh_port, command)
    if shared:
      argv[1:1] = ["-o", "ControlMaster=auto", "-o",
                   f"ControlPath={self.state}/cm-%p", "-o",
                   "ControlPersist=1200"]
    return argv

  def sh(self, script, check=False, stdin=None):
    """A script in the guest, as root."""
    r = subprocess.run(self.ssh_argv(["sh", "-c", shlex.quote(script)]),
                       text=True, capture_output=True, check=False,
                       input=stdin)
    if check and r.returncode != 0:
      sys.exit(f"in the guest: {script}\nexit {r.returncode}\n"
               f"{r.stdout}{r.stderr}")
    return r

  def close(self):
    """End the shared connection."""
    argv = self.ssh_argv([])
    argv[-1:-1] = ["-O", "exit"]
    subprocess.run(argv, capture_output=True, check=False)

  def cli(self, command):
    """One `einheit-f` command: (exit status, output)."""
    r = self.sh(f"einheit-f --color never --width 160 {command} 2>&1")
    print(f"$ einheit-f {command}\n{r.stdout.rstrip()}\n[exit "
          f"{r.returncode}]\n")
    return r.returncode, r.stdout

  def put(self, text, path):
    """A file in the guest."""
    self.sh(f"mkdir -p $(dirname {path}); cat > {path}", check=True,
            stdin=text)

  def traffic(self, t0, t1):
    """What the LAN client saw between t0 and t1 (guest clock)."""
    rows = []
    for line in self.sh("cat /run/chaos/probe.log").stdout.splitlines():
      parts = line.split()
      if len(parts) == 3 and t0 <= float(parts[0]) <= t1:
        rows.append((float(parts[0]), parts[1], parts[2] == "1"))
    allowed = [r for r in rows if r[1] == "A"]
    gap, start = 0.0, None
    for t, _, ok in allowed:
      if not ok and start is None:
        start = t
      if ok and start is not None:
        gap = max(gap, t - start)
        start = None
    if start is not None and allowed:
      gap = max(gap, allowed[-1][0] - start)
    return {"allowed": len(allowed),
            "allowed_failed": sum(1 for r in allowed if not r[2]),
            "longest_gap_s": round(gap, 2),
            "blocked": sum(1 for r in rows if r[1] == "B"),
            "blocked_passed": sum(1 for r in rows if r[1] == "B" and r[2])}

  def now(self):
    """The guest's clock."""
    return float(self.sh("date +%s.%N").stdout.strip())

  def counter(self, name):
    """A named counter's packets."""
    out = self.sh(f"einheit-f --color never show counters {name}").stdout
    for line in out.splitlines():
      if name in line:
        digits = [w.replace(",", "") for w in line.split()
                  if w.replace(",", "").isdigit()]
        if digits:
          return int(digits[0])
    return -1

  def overview_faults(self):
    """The console's service banner, as a logged-in browser gets it."""
    web = walk.Console(f"https://127.0.0.1:{self.console_port}",
                       walk._unverified())  # pylint: disable=W0212
    try:
      if not web.login(ADMIN, self.password):
        return None
      reply = web.get("/overview/part?part=services")
      return reply[1] if isinstance(reply, tuple) else reply
    except OSError:
      return None


def set_up(box, deb):
  """Install, provision, and build the chaos around the box."""
  console_vm.boot(box.state, box.ssh_port, box.console_port)
  # rsyslog before f: f-confd may write /etc/rsyslog.d only if it existed
  # when f-confd started (deploy/systemd/f-confd.service).
  box.sh("export DEBIAN_FRONTEND=noninteractive; apt-get update -q "
         ">/dev/null 2>&1; apt-get install -y -q rsyslog ethtool "
         ">/dev/null 2>&1; systemctl enable --now rsyslog")
  console_vm.install(box.state, box.ssh_port, deb)
  wan, lan = console_vm.port_names(box.sh("ip -br link").stdout)
  done = box.sh("/usr/share/f/firstboot.py --non-interactive --provision -",
                stdin=console_vm.provision_document(wan, lan))
  if done.returncode != 0:
    sys.exit(f"firstboot: {done.stdout[-600:]}{done.stderr[-600:]}")
  box.sh(f"einheit-f set ui user {ADMIN} role admin",
         stdin=box.password + "\n" + box.password + "\n")
  # A key on an account sshd admits, so that handing sshd to f locks
  # nobody out (ssh's lockout check refuses it otherwise).
  key = (box.state / "id_ed25519.pub").read_text().strip()
  box.sh(f"einheit-f add ssh key {ADMIN} {shlex.quote(key)}", check=True)
  box.sh(TOPOLOGY, check=True)
  for name, text in (("probe.py", PROBE), ("collector.py", COLLECTOR),
                     ("squat.py", SQUAT), ("hog.py", HOG),
                     ("system.py", SYSTEM)):
    box.put(text, f"/opt/chaos/{name}")
  macs = " ".join(
      f"{n}=" + box.sh(f"cat /sys/class/net/{n}/address").stdout.strip()
      for n in ("tl0", "tu0", "dmz0"))
  box.sh(f"python3 /opt/chaos/system.py {macs}", check=True)
  rc, out = box.cli("apply system")
  if rc != 0:
    sys.exit("the chaos system configuration did not apply")
  # The policy: the zones in front, the blocks behind, whatever
  # firstboot generated in between.
  box.put(ZONES, "/opt/chaos/zones")
  box.put(BLOCKS, "/opt/chaos/blocks")
  box.sh("f=/etc/f/rules.fw; { cat /opt/chaos/zones; cat $f; "
         "cat /opt/chaos/blocks; } > $f.new && mv $f.new $f", check=True)
  rc, out = box.cli("reload firewall")
  if rc != 0:
    sys.exit("the chaos policy did not load")
  box.sh("""
: > /run/chaos/collected.log
for p in 5140 5141; do
  ip netns exec upc setsid nohup python3 /opt/chaos/collector.py \
    /run/chaos/collected.log $p > /dev/null 2>&1 &
done
: > /run/chaos/probe.log
ip netns exec lanc setsid nohup python3 /opt/chaos/probe.py \
  /run/chaos/probe.log > /dev/null 2>&1 &
""", check=True)
  time.sleep(3)
  t1 = box.now()
  print(f"traffic at the start: {box.traffic(t1 - 2.5, t1)}")
  print(box.sh("systemctl show -p MemoryMax,MemoryLow,MemoryMin,"
               "OOMScoreAdjust,CPUWeight,TasksMax fd f-confd f-dnsmasq "
               "f-chrony rsyslog einheit-f-ui").stdout)


def inflict(box, name, how):
  """Break one service one way."""
  svc = SERVICES[name]
  unit = svc["unit"]
  if how == "kill":
    # The main process only: sshd's sessions, the walk's own among them,
    # are processes of the same unit.
    box.sh(f"systemctl kill --kill-whom=main -s KILL {unit}")
  elif how == "crashloop":
    # A runtime drop-in: the daemon dies a second after every start,
    # as a daemon with a fatal bug does. Gone at reboot.
    box.sh(f"""
mkdir -p /run/systemd/system/{unit}.d
cat > /run/systemd/system/{unit}.d/chaos.conf <<'EOF'
[Service]
ExecStartPost=/bin/sh -c 'sleep 1; kill -SEGV $MAINPID'
EOF
systemctl daemon-reload; systemctl restart {unit}""")
  elif how == "corrupt":
    box.sh(f"echo 'this-is-not-an-option here' >> {svc['artifact']}; "
           f"systemctl restart {unit}")
  elif how == "port":
    addr, port = svc["port"]
    box.sh(f"systemctl stop {unit}; setsid nohup python3 "
           f"/opt/chaos/squat.py {addr} {port} > /dev/null 2>&1 & "
           f"echo $! > /run/chaos/squat.pid; sleep 0.5; "
           f"systemctl start {unit}")
  elif how == "memory":
    cg = box.sh(f"systemctl show -p ControlGroup --value {unit}").stdout
    box.sh(f"setsid nohup python3 /opt/chaos/hog.py /sys/fs/cgroup"
           f"{cg.strip()} > /run/chaos/hog.log 2>&1 & "
           "echo $! > /run/chaos/hog.pid")
    for _ in range(60):
      if box.sh("kill -0 $(cat /run/chaos/hog.pid) 2>/dev/null && "
                "echo up").stdout.strip() != "up":
        break
      time.sleep(0.5)


def heal_cause(box, name):
  """Take away what broke it; not the service's own state."""
  unit = SERVICES[name]["unit"]
  box.sh(f"rm -rf /run/systemd/system/{unit}.d; systemctl daemon-reload; "
         "for f in squat hog; do [ -f /run/chaos/$f.pid ] && "
         "{ kill $(cat /run/chaos/$f.pid) 2>/dev/null || true; }; "
         "rm -f /run/chaos/$f.pid; done; true")


def repair(box, name, how):
  """A normal change to the service. The console has no configuration
  in system.yaml, so it is started again as an operator would."""
  svc = SERVICES[name]
  if how == "port" and name != "console":
    # The cause is gone and the configuration is fine: what an operator
    # runs then (f/confd/service_verb.h).
    return box.cli(f"restart service {name}")
  if svc["changes"] is None:
    if how == "corrupt":
      return 0, "nothing of the console's is generated"
    box.sh(f"systemctl reset-failed {svc['unit']}; "
           f"systemctl start {svc['unit']}")
    return 0, "started again"
  i = box.flip.get(name, 0)
  box.flip[name] = 1 - i
  rc, out = box.cli(svc["changes"][i])
  box.cli("confirm")
  return rc, out


def step(box, c, n, name, how, results):
  """One row of the matrix."""
  svc = SERVICES[name]
  unit = svc["unit"]
  print(f"==== {name}: {how}")
  if how == "corrupt" and svc["artifact"] is None:
    print("  (the console writes no generated file: nothing to corrupt)")
    return
  if how == "port" and svc["port"] is None:
    print("  (rsyslog binds no port here: nothing to take)")
    return
  fd_pid = box.sh("systemctl show -p MainPID --value fd").stdout.strip()
  t0 = box.now()
  inflict(box, name, how)
  time.sleep(2)
  if how == "memory":
    # The kernel says where it found the memory exhausted: in the
    # unit's own cgroup (CONSTRAINT_MEMCG, oom_memcg=<the unit>), never
    # the whole box.
    said = box.sh("journalctl -k --no-pager -o cat --since=-60s | "
                  "grep 'oom-kill:' | tail -3").stdout
    print(f"  kernel: {said.strip()}")
    c.that("CONSTRAINT_MEMCG" in said and unit in said,
           f"the leak met {unit}'s own MemoryMax and nothing else", said)
    c.that("CONSTRAINT_NONE" not in said, "the box never ran out of memory",
           said)
  elif how == "corrupt" and name == "rsyslog":
    # rsyslogd skips a line it cannot parse and goes on: nothing is
    # down. The hand edit is replaced by the change below.
    print("  rsyslog runs on with a corrupted fragment: "
          + box.sh(f"systemctl is-active {unit}").stdout.strip())
  elif how == "port" and name in ("console", "ssh"):
    # The console's own listener, and sshd's: each runs on beside a
    # squatter on one of its addresses (sshd keeps its other listening
    # socket), so this is reported as observed.
    print(f"  {name} with its port taken: "
          + box.sh(f"systemctl is-active {unit}").stdout.strip())
  else:
    listed = said = False
    services = status = ""
    for _ in range(8):
      services = box.sh("einheit-f --color never --width 200 show services"
                        ).stdout
      row = [x for x in services.splitlines() if unit in x and "│" in x]
      state = row[0].split("│")[1] if row else ""
      # Down, or up and answering nowhere (chronyd runs on when its
      # bind address is taken): either way named as broken.
      cells = row[0].split("\u2502") if row else []
      answers = cells[4] if len(cells) > 4 else ""
      down = bool(state) and "running" not in state
      listed = listed or down or "nothing" in answers
      status = box.sh("einheit-f --color never --width 200 show status"
                      ).stdout
      said = said or ("SERVICE DOWN" in status and unit in status)
      if listed and said:
        break
      time.sleep(1)
    healed = how == "kill" and not (listed and said) and box.sh(
        f"systemctl is-active {unit}").stdout.strip() == "active"
    if healed:
      # Restart= brought it back before anybody could look: the whole
      # point of it, and nothing to report.
      print(f"  systemd restarted {unit} before it was seen down")
    else:
      c.that(listed, f"show services names {unit} as not running",
             services)
      c.that(said, f"show status says {unit} is down", status)
    # The console runs as www-data and cannot read a root daemon's
    # sockets, so it names a service that is down, not one that is up
    # and answering nowhere.
    if name != "console" and not healed and how != "port":
      page = box.overview_faults()
      c.that(page is not None and unit in page,
             f"the console's overview names {unit}", str(page)[:300])
  rc, out = box.cli(f"set rule tup allow tcp {20000 + n}")
  c.that(rc == 0, "a policy change applies", out[-300:])
  rc, out = box.cli("confirm")
  c.that(rc == 0, "and confirms", out[-300:])
  before = box.counter("tlan_total")
  rc, out = box.cli(f"set address dmz0 10.77.{n}.1/24")
  c.that(rc == 0, "an unrelated system change applies", out[-400:])
  rc, out = box.cli("confirm")
  c.that(rc == 0, "and confirms", out[-300:])
  live = box.sh("ip -4 -br addr show dmz0").stdout
  c.that(f"10.77.{n}.1/24" in live, "and is live on the port", live)
  time.sleep(1)
  t = box.traffic(t0, box.now())
  after = box.counter("tlan_total")
  print(f"  traffic while {name} was down ({how}): {t}; tlan_total "
        f"{before} -> {after}")
  c.that(t["allowed"] > 0 and t["allowed_failed"] == 0,
         "the allowed flow never stopped", str(t))
  c.that(t["blocked"] > 0 and t["blocked_passed"] == 0,
         "the blocked flow never passed", str(t))
  c.that(after > before, "the LAN zone's counter moved",
         f"{before} -> {after}")
  heal_cause(box, name)
  rc, out = repair(box, name, how)
  c.that(rc == 0, f"a normal change to {name} fixes it", out[-400:])
  for _ in range(20):
    active = box.sh(f"systemctl is-active {unit}").stdout.strip()
    if active == "active":
      break
    time.sleep(1)
  c.that(active == "active", f"{unit} runs again", active)
  if how == "corrupt":
    left = box.sh(f"grep -c this-is-not-an-option {svc['artifact']}"
                  ).stdout.strip()
    c.that(left in ("", "0"), "the hand edit is gone", left)
  c.that(box.sh("systemctl show -p MainPID --value fd").stdout.strip() ==
         fd_pid, "fd was never restarted")
  results.append((name, how, t))


def fd_steps(box, c, results):
  """fd stopped, then killed five times in a row, while every service
  runs."""
  units = [s["unit"] for s in SERVICES.values()]
  kills = [("stopped", "systemctl stop fd; sleep 2; systemctl start fd")]
  kills += [(f"killed {i}", "systemctl kill --kill-whom=main -s KILL fd")
            for i in range(1, 6)]
  for how, command in kills:
    print(f"==== fd {how} while the services run")
    pids = {u: box.sh(f"systemctl show -p MainPID --value {u}"
                      ).stdout.strip() for u in units}
    fd_pid = box.sh("systemctl show -p MainPID --value fd").stdout.strip()
    t0 = box.now()
    box.sh(command)
    # Back: a new fd, active, forwarding. f-fd-retry waits up to a
    # minute once systemd has given up.
    back = False
    for _ in range(240):
      now_pid = box.sh("systemctl show -p MainPID --value fd").stdout.strip()
      if (box.sh("systemctl is-active fd").stdout.strip() == "active" and
          now_pid not in ("0", fd_pid) and
          box.sh("cat /proc/sys/net/ipv4/ip_forward").stdout.strip() == "1"):
        back = True
        break
      time.sleep(0.5)
    time.sleep(3)
    t = box.traffic(t0, box.now())
    print(f"  traffic across fd {how}: {t}")
    print("  " + box.sh("journalctl -u fd -u f-fd-retry --since=-90s -o cat "
                        "--no-pager | grep -E 'adopting|retry|repeated' | "
                        "tail -3").stdout.strip().replace("\n", "\n  "))
    c.that(back, f"fd is back after it was {how}")
    for u, pid in pids.items():
      now = box.sh(f"systemctl show -p MainPID --value {u}").stdout.strip()
      c.that(now == pid, f"{u} kept running", f"{pid} -> {now}")
    c.that(t["blocked_passed"] == 0, "the blocked flow never passed", str(t))
    c.that(t["allowed"] > 0 and t["allowed_failed"] < t["allowed"],
           "the allowed flow is back", str(t))
    results.append(("fd", how, t))
  rc, out = box.cli("set address dmz0 10.77.70.1/24")
  c.that(rc == 0, "f-confd applies a change afterwards", out[-300:])
  box.cli("confirm")


def ssh_sessions(box, c, n):
  """An SSH session open across an unrelated change, and a new one
  after it: sshd is neither restarted nor reloaded by a change that
  does not touch `ssh:`."""
  print("==== ssh: a session across an unrelated change")
  pid = box.sh("systemctl show -p MainPID --value ssh").stdout.strip()
  held = subprocess.Popen(  # pylint: disable=consider-using-with
      box.ssh_argv(["sh", "-c", "'echo open; sleep 120'"], shared=False),
      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
  first = held.stdout.readline().strip()
  c.that(first == "open", "a separate SSH session is open")
  rc, out = box.cli(f"set address dmz0 10.77.{n}.1/24")
  c.that(rc == 0, "an unrelated system change applies", out[-300:])
  rc, out = box.cli("confirm")
  c.that(rc == 0, "and confirms", out[-300:])
  c.that(held.poll() is None, "the open SSH session is still there")
  fresh = subprocess.run(box.ssh_argv(["true"], shared=False),
                         capture_output=True, check=False)
  c.that(fresh.returncode == 0, "a new SSH session opens after it",
         fresh.stderr.decode()[-200:])
  c.that(box.sh("systemctl show -p MainPID --value ssh").stdout.strip() ==
         pid, "sshd was not restarted")
  held.kill()


def main():
  """Parse the command line and walk."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("--deb", type=pathlib.Path, required=True)
  ap.add_argument("--state", type=pathlib.Path,
                  default=console_vm.default_state())
  ap.add_argument("--ssh-port", type=int, required=True)
  ap.add_argument("--console-port", type=int, required=True)
  ap.add_argument("--keep", action="store_true",
                  help="leave the guest running afterwards")
  ap.add_argument("--only", default="",
                  help="services to walk, comma separated (default all)")
  args = ap.parse_args()
  args.state.mkdir(parents=True, exist_ok=True)
  box = Box(args.state, args.ssh_port, args.console_port)
  c = walk.Checks()
  results = []
  try:
    set_up(box, args.deb)
    n = 1
    wanted = args.only.split(",") if args.only else list(SERVICES)
    for name in wanted:
      for how in SERVICES[name].get(
          "faults", ("kill", "crashloop", "corrupt", "port", "memory")):
        step(box, c, n, name, how, results)
        n += 1
      if name == "ssh":
        ssh_sessions(box, c, n)
        n += 1
    box.sh("logger -t chaos 'after the walk'")
    time.sleep(1)
    c.that("after the walk" in box.sh("cat /run/chaos/collected.log").stdout,
           "the log reaches the collector")
    fd_steps(box, c, results)
  finally:
    print("\nservice  fault      allowed  failed  longest gap  blocked  passed")
    for name, how, t in results:
      print(f"{name:8} {how:10} {t['allowed']:7}  {t['allowed_failed']:6}  "
            f"{t['longest_gap_s']:9.2f}s  {t['blocked']:7}  "
            f"{t['blocked_passed']:6}")
    print(json.dumps({"passed": c.passed, "failed": c.failed}))
    box.close()
    if not args.keep:
      console_vm.down(args.state)
  return 0 if not c.failed else 1


if __name__ == "__main__":
  sys.exit(main())
