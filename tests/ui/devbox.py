#!/usr/bin/env python3
"""A box to look at the console on: fd, f-confd and this tree's
einheit-f-ui in a container of their own, with traffic.

  devbox.py dev      f-ui-dev at its base state: this build's fd,
                     f-confd and compiler, the dev policy, traffic, and
                     the console on http://127.0.0.1:8444
  devbox.py ui       only redeploy and restart the console in f-ui-dev
  devbox.py scale    f-ui-scale: the same on a box with 48 ports, 30
                     zones and 300 VLAN sub-interfaces, on
                     http://127.0.0.1:8446 (made from f-ui-dev if it
                     does not exist yet)
  devbox.py scale-ui only redeploy and restart the console in f-ui-scale
  devbox.py status   what is running and where
  devbox.py session  log in from the host on the dev box's LAN (with
                     --user and --password-file) and print where the
                     console says that session arrives

What it may never do, and how that is kept:

- Nothing of f runs outside a container. Every interface, address,
  route and BPF program is made inside the container's own network
  namespace; a container is never run with the host's network.
- /proc/sys is read-only in the container before anything of f starts
  (only /proc/sys/net, which is the namespace's own, stays writable),
  and bpffs is a private mount. `safety()` does this first and stops
  if it did not hold.
- It loads no kernel module. Ports are veth pairs (docker already
  uses veth); VLAN sub-interfaces are declared in the system
  configuration and stood in for by veth devices, because creating a
  real one would load 8021q into the host's kernel.
- The two host values a careless container changes
  (kernel.core_pattern, fs.inotify.max_user_instances) are read before
  and after, and the run stops if it changed them.

f-ui-dev itself is a debian:trixie container (`--privileged
--security-opt label=disable`, bridge network, `sleep infinity`) with
the f-firewall package installed in it by hand, behind a policy-rc.d
that starts no service and a diverted sysctl. This script checks for
both and does not create that container; it creates f-ui-scale from a
snapshot of it.

The console is reached through a socat listener on the host's loopback
that pipes into the container, so the console itself only ever binds
the container's loopback. Listener pids and logs are under --state.

A second set of boxes beside the first, for work that must leave
f-ui-dev and f-ui-scale as they are: `--prefix NAME` names the
containers NAME-dev, NAME-scale and NAME-gen, with `--dev-port` and
`--scale-port` for their listeners and a `--state` of their own. Such
a dev box is created here, from the image f-ui-scale is made from
(f-ui-devbox:snapshot, which is only read), with the same caps; its
own snapshot is NAME-devbox:snapshot.

The console runs as the package runs it (`--as shipped`, the default):
as `www-data` with the group `f-control`, in a file system it may not
write but for its state directory, with a /tmp of its own and no
capability but binding its port. The restrictions are read from
`deploy/systemd/einheit-f-ui.service` (tests/ui/shipped.py), so the
unit is the one list of them. fd and f-confd stay root's, as their
units have them. `--as root` runs the console as root, which is how
every test ran until a packaged box turned out to be read-only; it
is for looking at something, never for calling a test passed.

`--features FILE` puts FILE in the box as /etc/f/features.yaml before
the console is (re)started, and `--features none` takes it away again:
the box's feature switches (docs/reference/features.md), for looking at
the console of a host firewall or of a box with a feature turned off.
"""

import argparse
import json
import os
import pathlib
import socket
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import shipped  # noqa: E402  pylint: disable=wrong-import-position

HERE = pathlib.Path(__file__).resolve().parent
F_TREE = HERE.parents[1]
FILES = HERE / "devbox"
DEV = "f-ui-dev"
SCALE = "f-ui-scale"
GEN = "f-ui-gen"
SNAPSHOT = "f-ui-devbox:snapshot"
# The image a box with another prefix is made from: never written by
# such a run.
BASE_SNAPSHOT = SNAPSHOT
DEFAULT_PREFIX = "f-ui"
# The features file to put in a box before its console starts: None
# leaves the box as it is, "none" removes the file.
FEATURES = None
# Whether the console runs as the packaged unit runs it (tests/ui/
# shipped.py), or as root.
AS_SHIPPED = True
DEV_PORT = 8444
SCALE_PORT = 8446
# The dev box's address on its LAN, and the port the LAN's policy lets
# through: a third console listens there, for a session that arrives
# on a port instead of through the loopback listener.
LAN_ADDRESS = "10.9.0.1"
LAN_PORT = 443

# The scale box: ports, the ports that carry VLANs, VLANs on each.
SCALE_PORTS = 48
SCALE_TRUNKS = 6
SCALE_VLANS_EACH = 50
SCALE_ZONES = 30


def run(*argv, check=True, **kw):
  """Run a command, stopping with its output if it fails."""
  r = subprocess.run([str(a) for a in argv], capture_output=True, text=True,
                     check=False, **kw)
  if check and r.returncode != 0:
    sys.exit(f"FAILED {' '.join(str(a) for a in argv)}\n"
             f"{r.stdout}{r.stderr}")
  return r


def sh(container, script, check=True):
  """Run a shell script inside a container."""
  return run("docker", "exec", container, "sh", "-ec", script, check=check)


def put(container, text, path, mode="644"):
  """Write `text` to `path` inside a container."""
  r = subprocess.run(
      ["docker", "exec", "-i", container, "sh", "-c",
       f"mkdir -p $(dirname {path}) && cat > {path} && chmod {mode} {path}"],
      input=text, text=True, capture_output=True, check=False)
  if r.returncode != 0:
    sys.exit(f"FAILED writing {container}:{path}\n{r.stderr}")


def host_values():
  """The two host values a careless container would change."""
  core = pathlib.Path("/proc/sys/kernel/core_pattern").read_text().strip()
  ino = pathlib.Path(
      "/proc/sys/fs/inotify/max_user_instances").read_text().strip()
  return core, ino


BASELINE = host_values()


def host_unchanged():
  """Stop if this run changed the host."""
  now = host_values()
  if now != BASELINE:
    sys.exit(f"THIS RUN CHANGED THE HOST: {BASELINE} -> {now}")
  print(f"host unchanged by this run: core_pattern={now[0]} "
        f"max_user_instances={now[1]}")


def exists(container):
  """True if docker knows a container of that name."""
  return run("docker", "inspect", container, check=False).returncode == 0


def never_host_network(container):
  """Stop unless the container has a network namespace of its own."""
  mode = run("docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}",
             container).stdout.strip()
  if mode == "host":
    sys.exit(f"{container} runs with the host's network: refusing to "
             "start anything of f in it")


def safety(container):
  """Start the container and make it safe to run fd in."""
  never_host_network(container)
  run("docker", "start", container)
  sh(container, """
grep -q ' /proc/sys ro' /proc/self/mountinfo || {
  mount -o remount,ro /proc/sys 2>/dev/null ||
    { mount --bind /proc/sys /proc/sys;
      mount -o remount,ro,bind /proc/sys; }
}
grep -q ' /proc/sys/net rw' /proc/self/mountinfo || {
  mount --bind /proc/sys/net /proc/sys/net
  mount -o remount,rw,bind /proc/sys/net
}
mount | grep -q 'bpf on /sys/fs/bpf' || mount -t bpf bpf /sys/fs/bpf
test -x /usr/sbin/policy-rc.d
test -x /usr/sbin/sysctl.distrib
if echo x > /proc/sys/kernel/core_pattern 2>/dev/null; then
  echo '/proc/sys is writable'; exit 1
fi
mkdir -p /run/f /var/log/f /etc/f/tables
""")
  print(f"{container}: /proc/sys read-only, private bpffs")


def stop_by_pidfile(container, name):
  """Stop what a pid file in the container names, and wait for it."""
  sh(container, f"""
if [ -f /run/{name}.pid ]; then
  pid=$(cat /run/{name}.pid)
  kill $pid 2>/dev/null || true
  for i in $(seq 1 40); do kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  rm -f /run/{name}.pid
fi
""", check=False)


def service_shim(container):
  """A systemctl that runs f-dnsmasq.service, so DHCP and DNS apply.

  The box has no systemd. Without this, f-confd asks the image's
  systemctl, which cannot answer, and refuses every apply that binds
  dnsmasq ("systemd did not answer ... UNKNOWN"). The shim is
  tests/cli/dhcpbox/systemctl: it runs the unit's own lines, its
  ExecCondition included, which is `f-sysconf gate` of this build.
  """
  shim = F_TREE / "tests" / "cli" / "dhcpbox"
  sh(container, "mkdir -p /opt/dhcpbox/units /run/dhcpbox")
  run("docker", "cp", shim / "systemctl",
      f"{container}:/opt/dhcpbox/systemctl")
  run("docker", "cp", F_TREE / "deploy" / "systemd" / "f-dnsmasq.service",
      f"{container}:/opt/dhcpbox/units/f-dnsmasq.service")
  sh(container, "chmod 755 /opt/dhcpbox/systemctl; "
                "ln -sf /opt/dhcpbox/systemctl /usr/local/bin/systemctl")

def deploy_f(container, build, state):
  """Put this tree's daemons, CLI and compiler in place of the package's."""
  service_shim(container)
  marker = run("git", "-C", F_TREE, "rev-parse", "HEAD").stdout.strip()
  have = run("docker", "exec", container, "cat", "/opt/f-build",
             check=False).stdout.strip()
  if have == marker:
    print(f"{container}: fd, f-confd and fwl already of {marker[:7]}")
    return
  # Staged on the host first, with links followed: fwl's VERSION is a
  # link out of its directory, which docker will not copy.
  stage = state / "stage-f"
  run("rm", "-rf", stage)
  stage.mkdir(parents=True)
  # f-sysconf too: the units' ExecCondition is `f-sysconf gate`, and an
  # image's older copy has no such command.
  # f-ssh-sync: f-confd runs it for the SSH accounts (no systemd here).
  for name in ("fwd", "einheit-f", "fctl", "f-confd", "f-sysconf",
               "f-ssh-sync", "f-l7"):
    run("cp", build / name, stage / name)
  run("cp", "-rL", F_TREE / "fwl" / "fwl", stage / "fwl")
  # f-metrics: f-agent's package with its own launcher.
  run("cp", "-rL", F_TREE / "agent" / "f_agent", stage / "f_agent")
  run("cp", F_TREE / "deploy" / "f_metrics_launcher.py", stage / "f-metrics")
  sh(container, "rm -rf /opt/stage-f")
  run("docker", "cp", stage, f"{container}:/opt/stage-f")
  stop_by_pidfile(container, "confd")
  sh(container, f"""
pid=$(pgrep -x 'fwd|fd' || true)
if [ -n "$pid" ]; then
  kill $pid
  for i in $(seq 1 40); do
    pgrep -x 'fwd|fd' >/dev/null || break; sleep 0.25
  done
fi
pid=$(cat /run/f-l7.pid 2>/dev/null || true)
[ -z "$pid" ] || kill "$pid" 2>/dev/null || true
install -m 755 /opt/stage-f/fwd /opt/stage-f/einheit-f /opt/stage-f/fctl \
  /opt/stage-f/f-confd /opt/stage-f/f-sysconf /opt/stage-f/f-ssh-sync \
  /opt/stage-f/f-l7 /usr/bin/
rm -rf /usr/lib/f/python/fwl /usr/lib/f/python/f_agent
cp -r /opt/stage-f/fwl /usr/lib/f/python/fwl
cp -r /opt/stage-f/f_agent /usr/lib/f/python/f_agent
install -m 755 /opt/stage-f/f-metrics /usr/bin/f-metrics
find /usr/lib/f/python/fwl -name __pycache__ -prune -exec rm -rf {{}} +
rm -rf /opt/stage-f
echo {marker} > /opt/f-build
""")
  print(f"{container}: fwd, f-confd, einheit-f, fctl, f-sysconf, fwl and "
        "f-metrics of "
        f"{marker[:7]}")


def start_fd(container):
  """Start fd if it is not answering, and wait until it is.

  As shipped, the control group is made first, as the package's
  postinst makes it, and an fd that started before the group existed
  (its socket is root's alone) is started again: the socket is granted
  when fd binds it.
  """
  if AS_SHIPPED:
    sh(container, """
getent group f-control >/dev/null || groupadd --system f-control
[ -S /run/f/control.sock ] || exit 0
[ "$(stat -c %G:%a /run/f/control.sock)" = f-control:660 ] && exit 0
pid=$(pgrep -x 'fwd|fd' || true)
[ -n "$pid" ] || exit 0
kill $pid
for i in $(seq 1 40); do pgrep -x 'fwd|fd' >/dev/null || break; sleep 0.25; done
""")
  sh(container, """
fctl status >/dev/null 2>&1 ||
  setsid nohup /usr/bin/fwd -c /etc/f/fd.yaml run \
    > /var/log/f/fd.log 2>&1 &
for i in $(seq 1 80); do
  [ -S /run/f/control.sock ] && fctl status >/dev/null 2>&1 && exit 0
  sleep 0.5
done
tail -20 /var/log/f/fd.log; exit 1
""")
  # f-l7, as its unit runs it: with no capability, in the group fwd
  # hands the handoff socket to, waiting for fwd whether filtering by
  # name is on or not (deploy/systemd/f-l7.service).
  sh(container, """
getent group f-l7 >/dev/null || groupadd --system f-l7
if ! { [ -f /run/f-l7.pid ] && kill -0 $(cat /run/f-l7.pid) 2>/dev/null; }
then
  setsid nohup setpriv --reuid=nobody --regid=nogroup --groups=f-l7 \
    --inh-caps=-all --bounding-set=-all /usr/bin/f-l7 \
    --socket /run/f/l7.sock > /var/log/f/f-l7.log 2>&1 &
  echo $! > /run/f-l7.pid
fi
""")
  print(f"{container}: fd is answering, f-l7 is running")


def start_confd(container, system_yaml):
  """f-confd from a base system configuration, with a clean history.

  The box's system configuration is written new and f-confd's state
  with it: `dev` is the base state. The shim stands in for networkd.
  """
  stop_by_pidfile(container, "confd")
  put(container, (FILES / "networkctl").read_text(),
      "/opt/devbox/bin/networkctl", "755")
  put(container, system_yaml, "/etc/f/system.yaml")
  sh(container, """
rm -rf /var/lib/f/confd /var/lib/f/ui/system /run/f/confd.sock \
  /run/f/confd.pub
rm -f /etc/systemd/network/10-f-*
: > /run/f-devbox-vlans
PATH=/opt/devbox/bin:$PATH setsid nohup /usr/bin/f-confd \
  --config /etc/f/system.yaml --state-dir /var/lib/f/confd \
  --control ipc:///run/f/confd.sock --events ipc:///run/f/confd.pub \
  --fd-socket ipc:///run/f/control.sock --ssh-sync /usr/bin/f-ssh-sync \
  > /var/log/f/confd.log 2>&1 &
echo $! > /run/confd.pid
for i in $(seq 1 40); do
  [ -S /run/f/confd.sock ] && exit 0
  sleep 0.25
done
tail -20 /var/log/f/confd.log; exit 1
""")
  print(f"{container}: f-confd is listening, system.yaml at its base")


def mac_of(container, iface):
  """The MAC of an interface in the container."""
  return run("docker", "exec", container, "cat",
             f"/sys/class/net/{iface}/address").stdout.strip()


def dev_network():
  """The dev box's own ports: a LAN and a guest, each with a host."""
  sh(DEV, """
command -v ethtool >/dev/null && command -v ping >/dev/null || {
  apt-get update -qq >/dev/null 2>&1
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ethtool \
    iputils-ping >/dev/null 2>&1
}
# What Diagnostics runs: the package recommends them.
command -v nmap >/dev/null && command -v dig >/dev/null &&
  command -v mtr >/dev/null && command -v tracepath >/dev/null &&
  command -v arping >/dev/null && command -v curl >/dev/null || {
  apt-get update -qq >/dev/null 2>&1
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    --no-install-recommends \
    nmap bind9-dnsutils mtr-tiny iputils-tracepath iputils-arping curl \
    >/dev/null 2>&1
}
# rsyslog and its TLS driver, which the package recommends: f-confd
# checks a log collector's fragment with `rsyslogd -N1` before it
# writes it, and refuses the change without rsyslogd.
# The service shim (tests/cli/dhcpbox/systemctl) runs its unit.
command -v rsyslogd >/dev/null &&
  [ -e /usr/lib/x86_64-linux-gnu/rsyslog/lmnsd_gtls.so ] || {
  apt-get update -qq >/dev/null 2>&1
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    --no-install-recommends rsyslog rsyslog-gnutls >/dev/null 2>&1
}
mkdir -p /opt/dhcpbox/units
cp /usr/lib/systemd/system/rsyslog.service /opt/dhcpbox/units/
ip link show lan0 >/dev/null 2>&1 || {
  ip netns del lanhost 2>/dev/null || true
  rm -f /run/netns/lanhost
  ip netns add lanhost
  ip link add lan0 type veth peer name eth0 netns lanhost
  ip link set lan0 up
  ip -n lanhost addr add 10.9.0.2/24 dev eth0
  ip -n lanhost addr add 10.9.0.66/24 dev eth0
  ip -n lanhost link set eth0 up; ip -n lanhost link set lo up
  ip -n lanhost route add default via 10.9.0.1
}
# The base address, whatever a change left on the link.
ip addr flush dev lan0 scope global
ip addr add 10.9.0.1/24 dev lan0
ip link show g1 >/dev/null 2>&1 || {
  ip netns del guest1 2>/dev/null || true
  rm -f /run/netns/guest1
  ip netns add guest1
  ip link add g1 type veth peer name eth0 netns guest1
  ip addr add 10.9.1.1/24 dev g1; ip link set g1 up
  ip -n guest1 addr add 10.9.1.2/24 dev eth0
  ip -n guest1 addr add 10.9.1.7/24 dev eth0
  ip -n guest1 addr add 10.9.1.23/24 dev eth0
  ip -n guest1 link set eth0 up; ip -n guest1 link set lo up
  ip -n guest1 route add default via 10.9.1.1
}
# Native XDP on a veth hands the stack frames whose checksums the
# sender left to an offload that never happens: the senders compute
# their own. Their interfaces, in their namespaces.
ip netns exec lanhost ethtool -K eth0 tx off >/dev/null 2>&1 || true
ip -n lanhost addr show dev eth0 | grep -q 10.9.0.66 ||
  ip -n lanhost addr add 10.9.0.66/24 dev eth0
# A network behind the LAN host, which routes to it: a trace from the
# box has two hops, and 10.99.0.1 is an address outside every network
# of the box's own, for Diagnostics' scan to be asked about. All of it
# in namespaces of this container.
ip netns list | grep -q '^remote' || {
  ip netns add remote
  ip -n lanhost link add r0 type veth peer name eth0 netns remote
  ip -n lanhost addr add 10.98.0.1/30 dev r0
  ip -n lanhost link set r0 up
  ip -n remote addr add 10.98.0.2/30 dev eth0
  ip -n remote addr add 10.99.0.1/32 dev lo
  ip -n remote link set eth0 up; ip -n remote link set lo up
  ip -n remote route add default via 10.98.0.1
  ip -n lanhost route add 10.99.0.0/24 via 10.98.0.2
  ip netns exec lanhost sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
}
ip route replace 10.98.0.0/30 via 10.9.0.2 dev lan0
ip route replace 10.99.0.0/24 via 10.9.0.2 dev lan0
""")
  print(f"{DEV}: lan0 and g1 with their namespaces")


def dev_system_yaml():
  """The dev box's system configuration at its base.

  The uplink is docker's and stays the host's (`addressing: external`);
  lan0 is f's, so its address can be changed from the console and the
  change, and its revert, seen on the link.
  """
  return f"""# f-ui-dev: written by tests/ui/devbox.py at every `dev`.
#
# The uplink is the container's own (docker gave it its address), so
# the box leaves it alone. lan0 is f's: Network, Interfaces can give it
# another address through f-confd, with a confirm window.
addressing: external

zones:
  wan:
    ipv6: off
  lan:
    ipv6: off

interfaces:
  eth0:
    mac: "{mac_of(DEV, 'eth0')}"
    zone: wan
  lan0:
    mac: "{mac_of(DEV, 'lan0')}"
    addressing: f
    address: 10.9.0.1/24
    zone: lan

services: {{}}
"""


TRAFFIC = r"""#!/bin/sh
# Something for the dashboard to show, forever: a LAN host that is
# served, guests that are mostly refused, and now and then a scan.
g() { ip netns exec guest1 "$@"; }
l() { ip netns exec lanhost "$@"; }
( while :; do l ping -q -i 0.05 -w 30 10.9.0.1; sleep 1; done ) \
  >/dev/null 2>&1 &
( while :; do g ping -q -i 0.2 -w 30 -I 10.9.1.2 10.9.1.1; sleep 1; done ) \
  >/dev/null 2>&1 &
while :; do
  pids=""
  g curl -s -m1 --interface 10.9.1.2 10.9.1.1:22 -o /dev/null &
  pids="$pids $!"
  g curl -s -m1 --interface 10.9.1.7 10.9.1.1:8080 -o /dev/null &
  pids="$pids $!"
  g curl -s -m1 --interface 10.9.1.23 10.9.0.2:5432 -o /dev/null &
  pids="$pids $!"
  l curl -s -m1 http://10.9.0.1:8080/ -o /dev/null &
  pids="$pids $!"
  l curl -s -m1 10.9.0.1:9999 -o /dev/null &
  pids="$pids $!"
  n=$(( $(date +%s) % 60 ))
  if [ $n -lt 8 ]; then
    for p in 23 25 110 143 445 3389 5900 8443; do
      g curl -s -m1 --interface 10.9.1.7 10.9.1.1:$p -o /dev/null &
      pids="$pids $!"
    done
  fi
  if [ $n -ge 30 ] && [ $n -lt 32 ]; then
    l curl -s -m1 --interface 10.9.0.66 10.9.0.1:23 -o /dev/null &
    pids="$pids $!"
  fi
  wait $pids
  sleep 0.3
done
"""

# The LAN host's services, for a scan: what is open is known, and the
# rest of the ports are closed (they answer with a reset). 443 is HTTPS
# with a certificate the box made for it (LAN_TLS), for an HTTP check.
LAN_PORTS = (22, 80, 443, 5432)
LAN_TLS = r"""
[ -f /root/lan-tls.key ] ||
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout /root/lan-tls.key -out /root/lan-tls.crt -days 30 \
    -subj /CN=www.lab.test -addext subjectAltName=DNS:www.lab.test,IP:10.9.0.2 \
    >/dev/null 2>&1
"""
LAN_LISTEN = r"""#!/usr/bin/env python3
# Accepts on the LAN host's known ports. 22 says an SSH banner, 80 and
# 443 answer one HTTP response, the rest close at once.
import selectors, socket, ssl, threading
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain("/root/lan-tls.crt", "/root/lan-tls.key")
PAGE = (b"HTTP/1.1 200 OK\r\nServer: lanhost\r\nContent-Length: 3\r\n"
        b"Connection: close\r\n\r\nok\n")
def serve(c, port):
  try:
    c.settimeout(3)
    if port == 443:
      c = TLS.wrap_socket(c, server_side=True)
    if port in (80, 443):
      c.recv(4096)
      c.sendall(PAGE)
    elif port == 22:
      c.sendall(b"SSH-2.0-lanhost\r\n")
  except (OSError, ssl.SSLError):
    pass
  finally:
    c.close()
sel = selectors.DefaultSelector()
for port in (%s):
  s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("0.0.0.0", port))
  s.listen(16)
  sel.register(s, selectors.EVENT_READ, port)
while True:
  for key, _ in sel.select():
    try:
      c, _ = key.fileobj.accept()
    except OSError:
      continue
    threading.Thread(target=serve, args=(c, key.data), daemon=True).start()
""" % ", ".join(str(p) for p in LAN_PORTS)

# The LAN host's own name server, with records Diagnostics can ask for
# and compare: the box's forwarder may be pointed at it. Nothing it is
# asked leaves the box: it knows its records and nothing else.
LAN_DNS_RECORDS = {
    "www.lab.test": "10.9.0.80",
    "mail.lab.test": "10.9.0.25",
}
LAN_DNS = r"""
if ! { [ -f /run/lan-dns.pid ] && kill -0 $(cat /run/lan-dns.pid) 2>/dev/null; }
then
  ip netns exec lanhost dnsmasq --no-resolv --no-hosts --no-poll \
    --port=53 --listen-address=10.9.0.2 --bind-interfaces \
    --pid-file=/run/lan-dns.pid --user=root \
    %s \
    --mx-host=lab.test,mail.lab.test,10 \
    --txt-record=lab.test,"v=spf1 -all" \
    --srv-host=_sip._tcp.lab.test,www.lab.test,5060,10,60 \
    --caa-record=lab.test,0,issue,letsencrypt.org \
    --ptr-record=80.0.9.10.in-addr.arpa,www.lab.test \
    --local=/lab.test/ --local=/0.9.10.in-addr.arpa/
fi
""" % " ".join(f"--host-record={n},{a}" for n, a in LAN_DNS_RECORDS.items())

GEN_LOOP = r"""#!/bin/sh
# The other machine on the uplink: pings, a page that is served, a port
# that is not.
( while :; do ping -q -i 0.1 -w 30 $1; sleep 1; done ) >/dev/null 2>&1 &
while :; do
  curl -s -m1 http://$1:8080/ -o /dev/null
  curl -s -m1 http://$1:9999/ -o /dev/null
  sleep 0.5
done
"""

BLOCKED = """# Kept by hand: Policy, Tables, or `einheit-f table add`.
198.51.100.0/24
203.0.113.66/32
"""


def gen_container():
  """A second container on the bridge that talks to the dev box's eth0."""
  if not exists(GEN):
    run("docker", "run", "-d", "--name", GEN, "--cap-add", "NET_ADMIN",
        "debian:trixie", "sleep", "infinity")
    sh(GEN, "apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND="
            "noninteractive apt-get install -y -qq curl iputils-ping "
            "ethtool >/dev/null 2>&1")
  never_host_network(GEN)
  run("docker", "start", GEN)
  ip = run("docker", "inspect", "-f",
           "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
           DEV).stdout.strip()
  put(GEN, GEN_LOOP, "/root/gen.sh", "755")
  sh(GEN, f"""
ethtool -K eth0 tx off >/dev/null 2>&1 || true
[ -f /run/gen.pid ] && kill -- -$(cat /run/gen.pid) 2>/dev/null || true
setsid nohup /root/gen.sh {ip} >/dev/null 2>&1 &
echo $! > /run/gen.pid
""", check=False)
  print(f"{GEN}: talking to {DEV} at {ip}")


def load_policy(container, rules, tests):
  """Install a policy and its tests, and have fd load them."""
  # The base state: no tests of an earlier policy, and no candidate of
  # one, which would be a candidate of a policy that is gone.
  sh(container, "rm -rf /etc/f/tests /var/lib/f/ui/candidates")
  if tests is not None:
    run("docker", "cp", tests, f"{container}:/etc/f/tests")
  put(container, rules, "/etc/f/rules.fw")
  put(container, BLOCKED, "/etc/f/tables/blocked.txt")
  r = sh(container, "einheit-f reload firewall 2>&1 | tail -5", check=False)
  if "error" in r.stdout.lower():
    sys.exit(f"{container}: the policy did not load\n{r.stdout}")
  print(f"{container}: policy loaded")


def dev_policy_and_traffic():
  """The dev policy, the guest endpoint, a web server and traffic."""
  load_policy(DEV, (FILES / "rules.fw").read_text(), FILES / "tests")
  sh(DEV, """
sleep 1
einheit-f show endpoints 2>/dev/null | grep -q g1 ||
  einheit-f endpoint attach g1 100 guests
# By pid file: a pgrep -f for the command would match this very shell.
if ! { [ -f /run/http8080.pid ] &&
       kill -0 $(cat /run/http8080.pid) 2>/dev/null; }; then
  setsid nohup python3 -m http.server 8080 --directory /usr/share/doc \
    >/dev/null 2>&1 &
  echo $! > /run/http8080.pid
fi
""")
  sh(DEV, LAN_TLS)
  put(DEV, LAN_LISTEN, "/root/lan-listen.py", "755")
  sh(DEV, """
# The LAN host answers on known ports, for a scan from Diagnostics, and
# so does the remote network behind it.
for ns in lanhost remote; do
  if ! { [ -f /run/listen-$ns.pid ] &&
         kill -0 $(cat /run/listen-$ns.pid) 2>/dev/null; }; then
    setsid nohup ip netns exec $ns python3 /root/lan-listen.py \
      >/dev/null 2>&1 &
    echo $! > /run/listen-$ns.pid
  fi
done
""")
  sh(DEV, LAN_DNS)
  put(DEV, TRAFFIC, "/root/traffic.sh", "755")
  sh(DEV, """
# By name, exactly: every earlier copy of the loop, and only that.
pkill -x traffic.sh 2>/dev/null || true
setsid nohup /root/traffic.sh >/dev/null 2>&1 &
echo $! > /run/traffic.pid
""")
  print(f"{DEV}: g1 attached to guests, traffic running")


def shipped_ready(container, users_file):
  """What the package and its daemons give a packaged console, checked
  and where it is a file's owner made so: the control group, the
  sockets granted to it, and an accounts file its user may read."""
  r = sh(container, f"""
getent group f-control >/dev/null || groupadd --system f-control
getent passwd www-data >/dev/null || exit 3
[ ! -e {users_file} ] || {{ chown root:www-data {users_file};
                            chmod 640 {users_file}; }}
for s in /run/f/control.sock /run/f/confd.sock; do
  [ -S $s ] || continue
  [ "$(stat -c %G:%a $s)" = f-control:660 ] || {{
    echo "$s is $(stat -c %U:%G:%a $s), not root:f-control:660"; exit 4; }}
done
""", check=False)
  if r.returncode == 3:
    sys.exit(f"{container} has no www-data account: the package's "
             "dependencies are not installed in it")
  if r.returncode == 4:
    sys.exit(f"{container}: {r.stdout.strip()}. fd and f-confd grant "
             "their sockets to f-control when the group exists as they "
             "start: restart them (devbox.py dev)")
  if r.returncode != 0:
    sys.exit(f"{container}: {r.stdout}{r.stderr}")


def start_console(container, name, argv, state_dir, users_file,
                  wait_url=""):
  """Start one console in the container, as shipped or as root, with
  its log in /var/log/f/<name>.log and its pid in /run/<name>.pid."""
  log = f"/var/log/f/{name}.log"
  pidfile = f"/run/{name}.pid"
  command = list(argv) + ["--users-file", users_file,
                          "--state-dir", state_dir]
  if AS_SHIPPED:
    shipped_ready(container, users_file)
    held = shipped.from_unit()
    script = shipped.launcher(held, command, log, pidfile,
                              extra_state=[state_dir])
  else:
    script = (f"setsid nohup {' '.join(command)} > {log} 2>&1 &\n"
              f"echo $! > {pidfile}\n")
  if wait_url:
    script += f"""
for i in $(seq 1 40); do
  curl -s -o /dev/null {wait_url} && exit 0
  sleep 0.3
done
tail -20 {log}; exit 1
"""
  r = sh(container, script, check=False)
  if r.returncode != 0:
    sys.exit(f"{container}: the console did not start:\n"
             f"{r.stdout}{r.stderr}")


def start_terminal(container):
  """f-terminal, root's, on the socket the console asks: where the
  package has systemd's f-terminal.socket start one per connection,
  here one listener forks one. As the unit has it, it runs einheit-f
  --locked for the console's user (include/f/terminal.h)."""
  stop_by_pidfile(container, "terminal")
  sh(container, """
install -m 755 /opt/console/f-terminal /usr/bin/f-terminal
getent group f-control >/dev/null || groupadd --system f-control
setsid nohup /usr/bin/f-terminal listen /run/f/terminal.sock \
  --group f-control > /var/log/f/terminal.log 2>&1 &
echo $! > /run/terminal.pid
for i in $(seq 1 40); do [ -S /run/f/terminal.sock ] && exit 0; sleep 0.1; done
tail -5 /var/log/f/terminal.log; exit 1
""")
  print(f"{container}: f-terminal listening on /run/f/terminal.sock")


def ui_tree(build):
  """The einheit-ui tree this build used."""
  return pathlib.Path(
      json.loads((build / "frameworks.json").read_text())["ui_dir"])


def deploy_ui(container, port, build, state, setup=False, lan=False):
  """Copy this tree's console in and (re)start it on the container's
  loopback; `setup` adds an instance with no account on port + 1, and
  `lan` one on the box's LAN address, inside the container only."""
  ui = ui_tree(build)
  stage = state / f"stage-{container}"
  run("rm", "-rf", stage)
  (stage / "templates").mkdir(parents=True)
  run("cp", "-r", f"{ui}/templates/.", stage / "templates")
  run("cp", "-r", f"{F_TREE}/adapters/ui/templates/.",
      stage / "templates")
  run("cp", "-r", ui / "assets", stage / "assets")
  run("cp", "-r", F_TREE / "adapters" / "ui" / "assets", stage / "brand")
  run("cp", build / "fwl-vocab.json", stage / "brand")
  run("cp", build / "einheit-f-ui", stage / "einheit-f-ui")
  # The console's own tools, where the package puts them, and the
  # terminal's spawner.
  run("cp", build / "f-probe", stage / "f-probe")
  run("cp", build / "f-terminal", stage / "f-terminal")
  stop_by_pidfile(container, "console-ui")
  if FEATURES == "none":
    sh(container, "rm -f /etc/f/features.yaml")
    print(f"{container}: no features.yaml: an appliance, every feature on")
  elif FEATURES is not None:
    put(container, pathlib.Path(FEATURES).read_text(),
        "/etc/f/features.yaml")
    print(f"{container}: /etc/f/features.yaml is {FEATURES}")
  stop_by_pidfile(container, "console-setup")
  stop_by_pidfile(container, "console-lan")
  sh(container, "rm -rf /opt/console")
  run("docker", "cp", stage, f"{container}:/opt/console")
  sh(container, "install -m 755 /opt/console/f-probe /usr/bin/f-probe")
  start_terminal(container)
  common = ("--socket ipc:///run/f/control.sock "
            "--confd-socket ipc:///run/f/confd.sock "
            "--system-config /etc/f/system.yaml "
            "--templates /opt/console/templates "
            "--assets /opt/console/assets "
            "--brand-assets /opt/console/brand")
  console = ["/opt/console/einheit-f-ui"] + common.split()
  start_console(container, "console-ui",
                console + ["--bind", "127.0.0.1", "--port", str(port)],
                "/var/lib/f/ui", "/etc/f/ui-users",
                wait_url=f"http://127.0.0.1:{port}/login")
  forwarder(container, port, port, state)
  if setup:
    # A second instance with no account, for the setup page's test.
    # With the form, as the unit starts it: f-confd holds the code.
    start_console(container, "console-setup",
                  console + ["--bind", "127.0.0.1", "--port", str(port + 1),
                             "--setup-code"],
                  "/var/lib/f/ui-setup", "/nonexistent/ui-users")
    forwarder(container, port + 1, port + 1, state)
  if lan:
    # Plain HTTP on a network that exists only inside this container.
    # A state directory of its own: one process owns one.
    start_console(container, "console-lan",
                  console + ["--bind", LAN_ADDRESS, "--port", str(LAN_PORT),
                             "--insecure-http"],
                  "/var/lib/f/ui-lan", "/etc/f/ui-users")
  how = ("as www-data, held as the unit holds it" if AS_SHIPPED
         else "AS ROOT: not how it ships")
  print(f"{container}: the console runs {how}")
  print(f"{container}: the console of this tree on http://127.0.0.1:{port}")


def forwarder(container, host_port, inner_port, state):
  """A host listener on loopback that pipes into the container."""
  name = f"forwarder-{host_port}"
  pidfile = state / f"{name}.pid"
  if pidfile.exists():
    pid = pidfile.read_text().strip()
    cmdline = pathlib.Path(f"/proc/{pid}/cmdline")
    if cmdline.exists() and b"socat" in cmdline.read_bytes():
      print(f"{name} already running, pid {pid}")
      return
  # One left by an earlier run, with its files elsewhere: the port is
  # taken, and whoever holds it is asked no further.
  with socket.socket() as probe:
    probe.settimeout(1)
    if probe.connect_ex(("127.0.0.1", host_port)) == 0:
      print(f"127.0.0.1:{host_port} is already listened on: left as it is")
      return
  pipe = state / f"{name}-pipe.sh"
  pipe.write_text(f"#!/bin/sh\nexec docker exec -i {container} "
                  f"socat - TCP:127.0.0.1:{inner_port}\n")
  pipe.chmod(0o755)
  with open(state / f"{name}.log", "ab") as log:
    p = subprocess.Popen(  # pylint: disable=consider-using-with
        ["socat", f"TCP-LISTEN:{host_port},bind=127.0.0.1,reuseaddr,fork",
         f"EXEC:{pipe}"],
        stdout=log, stderr=log, stdin=subprocess.DEVNULL,
        start_new_session=True)
  pidfile.write_text(str(p.pid))
  print(f"{name}: 127.0.0.1:{host_port} -> {container}:{inner_port}, "
        f"pid {p.pid} ({pidfile})")


def base_settings(container):
  """No change rule set and no preference stored: the box as it comes.

  The rules are fd's file and the preferences the console's; a run
  that set either would otherwise hand the next one a box whose applies
  are refused, or a console in another theme.
  """
  sh(container, "rm -f /etc/f/change-rules.yaml; rm -rf /var/lib/f/ui/prefs")
  print(f"{container}: no change rule set, no preference stored")

def dev(args):
  """f-ui-dev at its base state."""
  if not exists(DEV):
    if DEV == f"{DEFAULT_PREFIX}-dev":
      sys.exit(f"there is no container {DEV}: see the top of this file "
               "for what it is")
    dev_create()
  host_unchanged()
  safety(DEV)
  dev_network()
  deploy_f(DEV, args.build, args.state)
  start_fd(DEV)
  dev_policy_and_traffic()
  start_confd(DEV, dev_system_yaml())
  gen_container()
  base_settings(DEV)
  deploy_ui(DEV, DEV_PORT, args.build, args.state, setup=True, lan=True)
  host_unchanged()


# ---- the scale box --------------------------------------------------------


def scale_names():
  """The scale box's ports and its stand-ins for VLAN sub-interfaces:
  ([port], [(name, parent, vlan id)])."""
  ports = [f"eth{n}" for n in range(1, SCALE_PORTS + 1)]
  vlans = []
  for t in range(1, SCALE_TRUNKS + 1):
    for v in range(SCALE_VLANS_EACH):
      vid = 100 * t + v
      vlans.append((f"eth{t}v{vid}", f"eth{t}", vid))
  return ports, vlans


def scale_mac(index):
  """A locally administered MAC for the index-th device."""
  return f"02:f0:{index >> 16 & 0xff:02x}:{index >> 8 & 0xff:02x}:" \
         f"{index & 0xff:02x}:01"


def scale_zones(ports):
  """Thirty zones over the ports: [(zone, [port])]. The uplink is
  docker's eth0; the first zones are a few ports wide."""
  names = ["core", "mgmt", "dmz", "storage", "voice", "cameras", "guest",
           "printers", "backup"]
  names += [f"lab{n:02d}" for n in range(1, SCALE_ZONES - len(names))]
  sizes = [4, 2, 2, 4, 2, 4, 2, 1, 1]
  zones, at = [("wan", ["eth0"])], 0
  left = len(ports) - sum(sizes)
  for i, name in enumerate(names):
    rest = len(names) - len(sizes)
    n = sizes[i] if i < len(sizes) else (
        left // rest + (1 if i - len(sizes) < left % rest else 0))
    zones.append((name, ports[at:at + n]))
    at += n
  return zones


def scale_network_batch(ports, vlans):
  """`ip -batch` lines that make the scale box's devices: every port
  and every VLAN stand-in a veth pair whose other end is in the
  namespace `wire`."""
  lines = []
  index = 1
  for n, port in enumerate(ports, start=1):
    lines.append(f"link add {port} address {scale_mac(index)} type veth "
                 f"peer name p{n} netns wire")
    lines.append(f"link set {port} up")
    index += 1
  for name, _parent, vid in vlans:
    lines.append(f"link add {name} address {scale_mac(index)} type veth "
                 f"peer name w{index} netns wire")
    # One in ten is down, as on a real box.
    if vid % 10 != 7:
      lines.append(f"link set {name} up")
    index += 1
  for n in range(1, 5):
    lines.append(f"addr add 10.20.{n}.1/24 dev eth{n}")
  wire = ["link set lo up"]
  for n in range(1, len(ports) + 1):
    # A few ports have nothing plugged in.
    if n % 12 != 11:
      wire.append(f"link set p{n} up")
  for index in range(len(ports) + 1, len(ports) + len(vlans) + 1):
    wire.append(f"link set w{index} up")
  for n in range(1, 5):
    wire.append(f"addr add 10.20.{n}.2/24 dev p{n}")
  return "\n".join(lines) + "\n", "\n".join(wire) + "\n"


def scale_policy(zones):
  """A policy with a block per zone, a few of them observed."""
  out = ["# f-ui-scale: 30 zones over 49 ports. Written by "
         "tests/ui/devbox.py.", "",
         "table banned {", "  kind = ipv4", "  max = 65536", "  ttl = 600",
         "}", "",
         "table blocked {", "  kind = cidr4", "  max = 4096",
         '  source = "/etc/f/tables/blocked.txt"', "  writable = true",
         "}", ""]
  for i, (zone, ports) in enumerate(zones):
    watch = " { drop_events = on  stats = on }" if i < 8 else ""
    out.append(f"zone {zone} = [{', '.join(ports)}]{watch}")
  for i, (zone, _ports) in enumerate(zones):
    out += ["", f"@xdp({zone})", f"count {zone}_total",
            "drop if pkt.src_ip6 in ::/0",
            "drop if pkt.src_ip in banned",
            "drop if pkt.src_ip in blocked",
            "allow if conntrack(pkt).state in [established, related]"]
    if zone == "wan":
      out += ["allow if pkt.proto == tcp and pkt.dst_port == 22",
              "allow if pkt.proto == tcp and pkt.dst_port == 443"]
    else:
      out += ["allow if pkt.proto == udp and pkt.dst_port in [53, 67, 123]",
              f"allow if pkt.proto == tcp and pkt.dst_port in "
              f"[22, 80, 443, {8000 + i}]"]
      for extra in range(i % 5):
        out.append(f"allow if pkt.proto == tcp and pkt.src_ip in "
                   f"10.{i}.{extra}.0/24 and pkt.dst_port == {9000 + extra}")
    out += ["allow if pkt.proto == icmp", f"count {zone}_dropped",
            "default drop"]
  return "\n".join(out) + "\n"


def scale_system_yaml(zones, vlans, eth0_mac):
  """The scale box's system configuration: f owns its ports, the
  uplink stays docker's."""
  out = ["# f-ui-scale: written by tests/ui/devbox.py at every `scale`.",
         "addressing: f", "", "zones:"]
  for zone, _ports in zones:
    out += [f"  {zone}:", "    ipv6: off"]
  out += ["", "interfaces:", "  eth0:", f'    mac: "{eth0_mac}"',
          "    addressing: external", "    zone: wan"]
  index = 1
  for zone, ports in zones[1:]:
    for port in ports:
      n = int(port[3:])
      out += [f"  {port}:", f'    mac: "{scale_mac(index)}"']
      if n <= 4:
        out.append(f"    address: 10.20.{n}.1/24")
      out.append(f"    zone: {zone}")
      index += 1
  for name, parent, vid in vlans:
    out += [f"  {name}:", f"    vlan: {vid}", f"    parent: {parent}"]
    if vid % 5 == 0:
      out.append(f"    address: 10.{100 + vid // 100}.{vid % 100}.1/24")
  out += ["", "services: {}", ""]
  return "\n".join(out)


SCALE_TRAFFIC = r"""#!/bin/sh
# A little for the scale box to show: hosts on the first four ports
# that are served, refused, and scanning.
w() { ip netns exec wire "$@"; }
for n in 1 2 3 4; do
  ( while :; do w ping -q -i 0.2 -w 30 10.20.$n.1; sleep 1; done ) \
    >/dev/null 2>&1 &
done
while :; do
  for n in 1 2 3 4; do
    w curl -s -m1 10.20.$n.1:$((9990 + n)) -o /dev/null &
    w curl -s -m1 10.20.$n.1:23 -o /dev/null &
  done
  wait
  sleep 0.5
done
"""


def box_from(image, container, keep_compiled=False):
  """A box made from a snapshot image: the same package, the same
  accounts, a network namespace of its own, capped memory."""
  run("docker", "run", "-d", "--name", container, "--init", "--privileged",
      "--security-opt", "label=disable", "--memory", "4g",
      "--memory-swap", "4g", "--pids-limit", "4096", image,
      "sleep", "infinity")
  # What the snapshot carried of the run it was taken from.
  sh(container,
     "rm -f /run/*.pid /run/f/* /run/netns/* /opt/f-build; "
     "rm -rf /var/lib/f/ui /var/lib/f/ui-setup /var/lib/f/ui-lan "
     "/var/lib/f/confd /etc/f/tests" +
     ("" if keep_compiled else " /var/lib/f/compiled/*"), check=False)


def dev_create():
  """Make a dev box with a prefix of its own from the base snapshot."""
  if run("docker", "image", "inspect", BASE_SNAPSHOT,
         check=False).returncode != 0:
    sys.exit(f"{DEV} is made from the image {BASE_SNAPSHOT}, which does "
             "not exist: `devbox.py scale` without --prefix makes it")
  box_from(BASE_SNAPSHOT, DEV, keep_compiled=True)
  print(f"{DEV}: created from {BASE_SNAPSHOT}")


def scale_create():
  """Make the scale box from a snapshot of the dev box."""
  if not exists(DEV):
    sys.exit(f"{SCALE} is made from {DEV}, which does not exist")
  run("docker", "commit", DEV, SNAPSHOT)
  box_from(SNAPSHOT, SCALE)
  print(f"{SCALE}: created from a snapshot of {DEV}")


def first_bundle(container, rules):
  """Compile a policy into the bundle fd starts from, where the box
  has none yet: fd refuses to start without a compiled policy."""
  put(container, rules, "/etc/f/rules.fw")
  put(container, BLOCKED, "/etc/f/tables/blocked.txt")
  sh(container, """
[ -e /var/lib/f/compiled/current ] && exit 0
d=/var/lib/f/compiled/$(date -u +%Y%m%dT%H%M%SZ)
fwl compile /etc/f/rules.fw --bundle $d > /var/log/f/first-bundle.log 2>&1 ||
  { tail -20 /var/log/f/first-bundle.log; exit 1; }
ln -sfn $d /var/lib/f/compiled/current
""")
  print(f"{container}: a first bundle is compiled")


def scale_network(ports, vlans):
  """The scale box's devices, made once per start of the container."""
  if sh(SCALE, "ip link show eth1 >/dev/null 2>&1", check=False) \
      .returncode == 0:
    print(f"{SCALE}: its ports are there")
    return
  box, wire = scale_network_batch(ports, vlans)
  put(SCALE, box, "/root/net.batch")
  put(SCALE, wire, "/root/wire.batch")
  sh(SCALE, """
command -v ethtool >/dev/null || {
  apt-get update -qq >/dev/null 2>&1
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ethtool \
    iputils-ping >/dev/null 2>&1
}
ip netns del wire 2>/dev/null || true
rm -f /run/netns/wire
ip netns add wire
ip -batch /root/net.batch
ip -n wire -batch /root/wire.batch
for n in 1 2 3 4; do
  ip netns exec wire ethtool -K p$n tx off >/dev/null 2>&1 || true
done
""")
  print(f"{SCALE}: {len(ports)} ports and {len(vlans)} VLAN stand-ins, "
        "all veth, their other ends in the namespace `wire`")


def scale(args):
  """f-ui-scale at its base state."""
  host_unchanged()
  if not exists(SCALE):
    scale_create()
  safety(SCALE)
  ports, vlans = scale_names()
  zones = scale_zones(ports)
  scale_network(ports, vlans)
  deploy_f(SCALE, args.build, args.state)
  first_bundle(SCALE, scale_policy(zones))
  start_fd(SCALE)
  load_policy(SCALE, scale_policy(zones), None)
  start_confd(SCALE, scale_system_yaml(zones, vlans, mac_of(SCALE, "eth0")))
  put(SCALE, SCALE_TRAFFIC, "/root/traffic.sh", "755")
  sh(SCALE, """
# By name, exactly: every earlier copy of the loop, and only that.
pkill -x traffic.sh 2>/dev/null || true
setsid nohup /root/traffic.sh >/dev/null 2>&1 &
echo $! > /run/traffic.pid
""")
  base_settings(SCALE)
  deploy_ui(SCALE, SCALE_PORT, args.build, args.state)
  host_unchanged()


def status(_args):
  """What is running, and where the console answers."""
  for container, port in ((DEV, DEV_PORT), (SCALE, SCALE_PORT)):
    if not exists(container):
      print(f"{container}: no such container")
      continue
    up = run("docker", "inspect", "-f", "{{.State.Running}}",
             container).stdout.strip() == "true"
    print(f"{container}: {'running' if up else 'stopped'}")
    if not up:
      continue
    r = sh(container, """
# Not the defunct ones: the container's first process is a sleep that
# reaps nothing, so every daemon an earlier run stopped is still listed.
for n in fd f-confd einheit-f-ui; do
  printf '  %-13s %s\n' $n "$(ps -eo pid=,stat=,comm= |
    awk -v n=$n '$3 == n && $2 !~ /^Z/ {printf "%s ", $1}')"
done
printf '  %-13s %s\n' build "$(cut -c1-7 /opt/f-build 2>/dev/null)"
printf '  %-13s %s\n' interfaces "$(ls /sys/class/net | wc -l)"
""", check=False)
    print(r.stdout, end="")
    code = run("curl", "-s", "-o", "/dev/null", "-m", "3", "-w",
               "%{http_code}", f"http://127.0.0.1:{port}/login",
               check=False).stdout
    print(f"  http://127.0.0.1:{port}/login answers {code or 'nothing'}")


def session(args):
  """Log in from the LAN host and print where the session arrives."""
  if not args.user or not args.password_file:
    sys.exit("session needs --user and --password-file")
  script = (FILES / "session_check.py").read_text()
  put(DEV, script, "/root/session_check.py")
  r = subprocess.run(
      ["docker", "exec", "-i", DEV, "ip", "netns", "exec", "lanhost",
       "python3", "/root/session_check.py",
       f"http://{LAN_ADDRESS}:{LAN_PORT}", args.user],
      input=args.password_file.read_text().strip() + "\n", text=True,
      capture_output=True, check=False)
  print(r.stdout, end="")
  if r.returncode != 0:
    sys.exit(f"the console did not name lan0 as the session's port\n"
             f"{r.stderr[-400:]}")
  print("a session from the LAN is said to arrive on lan0")


def name_boxes(prefix, dev_port, scale_port):
  """Name the containers, the snapshot and the ports of this run.

  With the default prefix they are what they always were. Any other
  prefix is a set of boxes of its own, and may not take the ports of
  the first set.
  """
  # pylint: disable-next=global-statement
  global DEV, SCALE, GEN, SNAPSHOT, DEV_PORT, SCALE_PORT
  taken = {8443, 8444, 8445, 8446}
  if prefix != DEFAULT_PREFIX:
    if not dev_port or not scale_port:
      sys.exit("--prefix needs --dev-port and --scale-port: the ports of "
               f"{DEFAULT_PREFIX}-dev and {DEFAULT_PREFIX}-scale are theirs")
    # The setup console listens on the dev port + 1.
    if {dev_port, dev_port + 1, scale_port} & taken or \
        scale_port in (dev_port, dev_port + 1):
      sys.exit(f"ports {sorted(taken)} belong to the {DEFAULT_PREFIX} "
               "boxes, and the three ports of a set must differ")
    SNAPSHOT = f"{prefix}-devbox:snapshot"
  DEV, SCALE, GEN = f"{prefix}-dev", f"{prefix}-scale", f"{prefix}-gen"
  DEV_PORT = dev_port or DEV_PORT
  SCALE_PORT = scale_port or SCALE_PORT


def main():
  """Parse the command line and do what it names."""
  ap = argparse.ArgumentParser(
      description=__doc__.split("\n", 1)[0],
      epilog="See the top of this file for what each command does.")
  ap.add_argument("what", choices=["dev", "ui", "scale", "scale-ui",
                                   "status", "session"])
  ap.add_argument("--user", default="",
                  help="for `session`: the account to log in as")
  ap.add_argument("--password-file", type=pathlib.Path,
                  help="for `session`: the file holding its password")
  ap.add_argument("--build", type=pathlib.Path, default=F_TREE / "build",
                  help="the build directory to deploy from")
  ap.add_argument(
      "--state", type=pathlib.Path,
      default=pathlib.Path(os.environ.get(
          "XDG_STATE_HOME", pathlib.Path.home() / ".local" / "state")) /
      "f-ui-devbox",
      help="where the staged files and the listeners' pids and logs go")
  ap.add_argument("--prefix", default=DEFAULT_PREFIX,
                  help="name the containers <prefix>-dev, -scale and -gen: "
                       "a set of boxes beside the first")
  ap.add_argument("--dev-port", type=int, default=0,
                  help="host port of the dev box's console (and + 1 for "
                       "its setup console); required with --prefix")
  ap.add_argument("--scale-port", type=int, default=0,
                  help="host port of the scale box's console; required "
                       "with --prefix")
  ap.add_argument("--as", dest="run_as", choices=["shipped", "root"],
                  default="shipped",
                  help="run the console as the packaged unit does "
                       "(www-data, read-only file system; the default) "
                       "or as root")
  ap.add_argument("--features", default=None,
                  help="a features.yaml to put in the box before its "
                       "console starts, or `none` to remove the box's")
  args = ap.parse_args()
  global FEATURES, AS_SHIPPED  # pylint: disable=global-statement
  FEATURES = args.features
  AS_SHIPPED = args.run_as == "shipped"
  name_boxes(args.prefix, args.dev_port, args.scale_port)
  if args.prefix != DEFAULT_PREFIX and \
      args.state.name == f"{DEFAULT_PREFIX}-devbox":
    args.state = args.state.with_name(f"{args.prefix}-devbox")
  args.state.mkdir(parents=True, exist_ok=True)
  if args.what == "dev":
    dev(args)
  elif args.what == "ui":
    deploy_ui(DEV, DEV_PORT, args.build, args.state, setup=True, lan=True)
  elif args.what == "scale":
    scale(args)
  elif args.what == "scale-ui":
    deploy_ui(SCALE, SCALE_PORT, args.build, args.state)
  elif args.what == "session":
    session(args)
  else:
    status(args)
  return 0


if __name__ == "__main__":
  sys.exit(main())
