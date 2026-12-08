#!/usr/bin/env python3
"""DHCP for real: this tree's fd, f-confd and CLI in a container of
their own, a dnsmasq that f-confd really starts, and real clients.

  dhcpbox.py up      make f-dhcp-box (tests/cli/clibox.py's box, plus a
                     systemctl that runs the unit and a DHCP client)
  dhcpbox.py lan     the LAN side: `set dhcp` on a zone, a client in
                     another namespace that takes a lease, a
                     reservation it then gets, every option the server
                     can hand out read back from the client, lease
                     names in the DNS forwarder, static-only, and the
                     server stopped again
  dhcpbox.py prefix  a pool written as a network: the LAN a /23 served
                     as `192.168.0.0/23`, what dnsmasq is told, a lease
                     from each half of it and a reservation in the
                     second, and what is refused in which words
  dhcpbox.py uplink  the uplink side: an upstream DHCP server in a
                     third namespace, the box as its client through
                     systemd-networkd, and traffic from the LAN leaving
                     with the leased address, before and after the
                     lease changes
  dhcpbox.py howto   the command sequences the documents quote, printed
                     as the box said them
  dhcpbox.py console this tree's web console in the box, on this
                     machine's loopback, for tests/ui/console_e2e.py
                     --only dhcp: real leases to list and make static
  dhcpbox.py down    remove the box

What tests/cli/clibox.py keeps, this keeps, by using its functions: a
network namespace of the container's own (never the host's), /proc/sys
read-only but for /proc/sys/net, a private bpffs, no kernel module, and
the two host values a careless container changes read before and after.
Every DHCP server and client here runs inside that container, in
namespaces made inside it.

The box has no systemd. f-confd's `systemctl` is tests/cli/dhcpbox/
systemctl, which runs f-dnsmasq.service's own ExecStart lines and
answers from whether the process lives; chronyd is never started (it
would set the clock, and a privileged container's clock is the
host's). For the uplink, systemd-networkd itself is started by hand in
the container and reads the units f-confd wrote.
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

BOX = "f-dhcp-box"
F_TREE = HERE.parents[1]
FILES = HERE / "dhcpbox"
CLIENT_ENV = "/run/dhcpbox/client.env"


def sh(script, check=True):
  """Run a shell script in the box; its output."""
  r = devbox.sh(BOX, script, check=check)
  return r.stdout + r.stderr


def cli(command):
  """One `einheit-f` command in the box: (exit status, output)."""
  return clibox.cli(command)


def show(command):
  """Run one command and print it as a document would show it."""
  rc, out = cli(command)
  print(f"$ einheit-f {command}\n{out.rstrip()}\n[exit {rc}]\n")
  return rc, out


def session(lines):
  """A `configure` session, printed; its output."""
  out = clibox.session(lines)
  print(out.rstrip() + "\n")
  return out


def lan_mac():
  """The MAC of the LAN client's interface."""
  return sh("ip netns exec lanhost cat /sys/class/net/eth0/address").strip()


def client(hostname="alpha", tries=4):
  """Run a DHCP client once in the LAN host's namespace.

  Returns:
    (True, what the server sent as a dict) or (False, {}) when nobody
    answered.
  """
  r = devbox.sh(BOX, f"""
rm -f {CLIENT_ENV}
ip netns exec lanhost busybox udhcpc -i eth0 -f -q -n -t {tries} -T 2 \
  -x hostname:{hostname} -O ntpsrv -O search -O domain -O staticroutes \
  -O tftp -O bootfile -s /opt/dhcpbox/udhcpc_script 2>&1
""", check=False)
  env = {}
  if r.returncode == 0:
    for line in sh(f"cat {CLIENT_ENV}").splitlines():
      key, sep, value = line.partition("=")
      if sep:
        env[key] = value
  return r.returncode == 0, env


def lookup(name, server="10.9.0.1"):
  """Ask the box's forwarder for `name` from the LAN host."""
  r = devbox.sh(BOX, f"ip netns exec lanhost busybox nslookup {name} "
                     f"{server} 2>&1", check=False)
  return r.stdout + r.stderr


def services():
  """A system bus and systemd-networkd, started by hand.

  networkd reads the units f-confd writes, as on an appliance, and
  `networkctl reload` reaches it over the bus. It runs in a mount
  namespace of its own with /sys read-only: with /sys writable it
  waits for a udev that a container does not have.
  """
  sh("""
mkdir -p /run/dbus /run/dhcpbox /run/systemd/netif/links \
  /run/systemd/netif/leases
[ -S /run/dbus/system_bus_socket ] ||
  dbus-daemon --system --fork --nopidfile
if [ -f /run/dhcpbox/networkd.pid ]; then
  kill $(cat /run/dhcpbox/networkd.pid) 2>/dev/null || true
  sleep 0.5
fi
rm -f /run/systemd/netif/leases/*
setsid nohup unshare -m sh -c 'mount --bind /sys /sys &&
  mount -o remount,ro,bind /sys && exec /lib/systemd/systemd-networkd' \
  > /var/log/f/networkd.log 2>&1 &
echo $! > /run/dhcpbox/networkd.pid
for i in $(seq 1 40); do
  networkctl list >/dev/null 2>&1 && exit 0
  sleep 0.25
done
tail -5 /var/log/f/networkd.log; exit 1
""")


def start_confd(system_yaml):
  """f-confd from `system_yaml`, with the box's own networkctl (the
  real one, talking to the networkd `services` started) and the
  systemctl that runs units."""
  sh("systemctl stop f-dnsmasq.service; rm -rf /run/dhcpbox/units.json "
     "/var/lib/f/dnsmasq.leases /var/lib/f/devices.json "
     "/etc/f/generated/dnsmasq.conf")
  devbox.stop_by_pidfile(BOX, "confd")
  devbox.put(BOX, system_yaml, "/etc/f/system.yaml")
  sh("""
rm -rf /var/lib/f/confd /run/f/confd.sock /run/f/confd.pub
rm -f /etc/systemd/network/10-f-*
setsid nohup /usr/bin/f-confd \
  --config /etc/f/system.yaml --state-dir /var/lib/f/confd \
  --control ipc:///run/f/confd.sock --events ipc:///run/f/confd.pub \
  --fd-socket ipc:///run/f/control.sock > /var/log/f/confd.log 2>&1 &
echo $! > /run/confd.pid
for i in $(seq 1 40); do
  [ -S /run/f/confd.sock ] && exit 0
  sleep 0.25
done
tail -20 /var/log/f/confd.log; exit 1
""")
  # The units of this configuration, and networkd told to read them.
  rc, out = cli("apply system")
  if rc != 0:
    sys.exit(f"{BOX}: the base configuration did not apply\n{out}")
  print(f"{BOX}: f-confd is listening, system.yaml at its base")


def up(args):
  """The box at its base state, with this build and the shims."""
  clibox.BOX = BOX
  clibox.up(args)
  for name in ("systemctl", "udhcpc_script"):
    devbox.put(BOX, (FILES / name).read_text(),
               f"/opt/dhcpbox/{name}", "755")
  sh("ln -sf /opt/dhcpbox/systemctl /usr/local/bin/systemctl; "
     "mkdir -p /opt/dhcpbox/units /run/dhcpbox")
  devbox.put(BOX, (F_TREE / "deploy/systemd/f-dnsmasq.service").read_text(),
             "/opt/dhcpbox/units/f-dnsmasq.service")
  devbox.run("docker", "cp", str(args.build / "f-sysconf"),
             f"{BOX}:/usr/bin/f-sysconf")
  sh("command -v busybox >/dev/null || { apt-get update -qq >/dev/null "
     "2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq busybox "
     ">/dev/null 2>&1; }; busybox udhcpc --help >/dev/null 2>&1 || true; "
     "ip netns exec lanhost ethtool -K eth0 tx off >/dev/null 2>&1 || true")
  services()
  print(f"{BOX}: a systemctl that runs f-dnsmasq.service, a system bus, "
        "systemd-networkd, and udhcpc")
  devbox.host_unchanged()


def lan(_args):
  """The LAN side, walked and checked."""
  devbox.host_unchanged()
  w = clibox.Walk()
  mac = lan_mac()
  sh("ip -n lanhost addr flush dev eth0 scope global")
  start_confd(clibox.system_yaml())

  print("==== a server on a zone, and a client that asks")
  rc, out = show("set dhcp lan 10.9.0.100-10.9.0.150 12h")
  w.check("set dhcp is applied", rc == 0, out)
  show("confirm")
  got, env = client()
  w.check("the client has a lease from the pool",
          got and env.get("ip", "").startswith("10.9.0.1"), str(env))
  w.check("the router is the box", env.get("router") == "10.9.0.1",
          str(env))
  w.check("no DNS server is handed out while the box forwards none",
          "dns" not in env, str(env))
  rc, out = show("show leases")
  w.has("show leases lists the client", out, mac, env.get("ip", "?"),
        "alpha")
  rc, out = show("show services")
  w.check("a DHCP-only dnsmasq that serves is not called failed",
          "[FAIL]" not in out and "answering nobody" not in out, out)
  rc, out = show("show dhcp")
  w.has("show dhcp says what is handed out", out, "10.9.0.100-10.9.0.150",
        "12h", "10.9.0.1 (this box)", "none handed out")

  print("==== a reservation, and the client gets that address")
  rc, out = show(f"set reservation {mac} 10.9.0.50 alpha")
  w.check("set reservation is applied", rc == 0, out)
  show("confirm")
  got, env = client()
  w.check("the client now has the reserved address",
          got and env.get("ip") == "10.9.0.50", str(env))
  rc, out = show("show leases")
  w.has("show leases marks the reservation", out, "10.9.0.50", f"{mac} *")
  rc, out = show("show device alpha")
  w.has("show device knows the reservation", out, "10.9.0.50",
        "reservation")

  print("==== the forwarder, and lease names in it")
  rc, out = show("set dns lan 192.0.2.53")
  w.check("set dns is applied", rc == 0, out)
  show("confirm")
  got, env = client()
  w.check("the box is now the DNS server handed out",
          env.get("dns") == "10.9.0.1", str(env))
  said = lookup("alpha")
  print(f"$ nslookup alpha 10.9.0.1   (on the client)\n{said}")
  w.has("the lease's name resolves through the forwarder", said,
        "10.9.0.50")

  print("==== everything else a client can be handed, in one window")
  session(["configure",
           "set dhcp lan 10.9.0.100-10.9.0.120,10.9.0.140-10.9.0.150 30m",
           "set dhcp domain lan lab.example",
           "set dhcp search lan lab.example example.com",
           "set dhcp ntp lan 10.9.0.7 10.9.0.8",
           "set dhcp gateway lan 10.9.0.254",
           "set dhcp dns lan 10.9.0.1 9.9.9.9",
           "set dhcp option lan 66 10.9.0.5",
           "set dhcp option lan 67 pxelinux.0",
           "set dhcp option lan 121 10.20.0.0/16,10.9.0.254",
           "show diff system", "commit confirmed"])
  show("confirm")
  got, env = client()
  print("what the client was handed:\n" +
        "\n".join(f"  {k}={v}" for k, v in sorted(env.items())) + "\n")
  w.check("lease time 30m", env.get("lease") == "1800", str(env))
  w.check("gateway override", env.get("router") == "10.9.0.254", str(env))
  w.check("two DNS servers", env.get("dns") == "10.9.0.1 9.9.9.9", str(env))
  w.check("two NTP servers", env.get("ntpsrv") == "10.9.0.7 10.9.0.8",
          str(env))
  w.check("domain", env.get("domain") == "lab.example", str(env))
  w.check("search list", env.get("search") == "lab.example example.com",
          str(env))
  w.check("option 66", env.get("tftp") == "10.9.0.5", str(env))
  w.check("option 67", env.get("bootfile") == "pxelinux.0", str(env))
  w.check("option 121", "10.20.0.0/16 10.9.0.254" in
          env.get("staticroutes", ""), str(env))
  said = lookup("alpha.lab.example")
  w.has("the name resolves under the domain too", said, "10.9.0.50")
  show("show dhcp lan")
  print(sh("sed -n '/--- dhcp/,$p' /etc/f/generated/dnsmasq.conf"))

  print("==== reserved devices only")
  show(f"no reservation {mac}")
  show("confirm")
  rc, out = show("set dhcp static-only lan on")
  w.check("static-only is applied", rc == 0, out)
  show("confirm")
  sh("ip -n lanhost addr flush dev eth0 scope global")
  got, env = client(tries=3)
  w.check("a device with no reservation gets no answer", not got, str(env))
  show(f"set reservation {mac} 10.9.0.50 alpha")
  show("confirm")
  got, env = client()
  w.check("the reserved device still gets its address",
          got and env.get("ip") == "10.9.0.50", str(env))

  print("==== what is refused, and by whom")
  rc, out = show("set dhcp option lan 6 9.9.9.9")
  w.check("an option the model owns is refused by number",
          rc != 0 and "SC035" in out, out)
  rc, out = show("set dhcp gateway lan 10.77.0.1")
  w.check("a gateway off the segment is refused",
          rc != 0 and "SC033" in out, out)
  rc, out = show("set dhcp lan 10.9.0.100-10.9.0.120,10.9.0.110-10.9.0.130")
  w.check("overlapping pools are refused", rc != 0 and "SC036" in out, out)

  print("==== and off again")
  show("no dhcp option lan 66")
  show("confirm")
  rc, out = show("no dhcp lan")
  w.check("no dhcp is applied", rc == 0, out)
  show("confirm")
  running = sh("systemctl is-active f-dnsmasq.service || true").strip()
  w.check("dnsmasq still runs: it forwards DNS", running == "active",
          running)
  sh("ip -n lanhost addr flush dev eth0 scope global")
  got, env = client(tries=2)
  w.check("nobody answers DHCP any more", not got, str(env))
  show("no dns lan")
  show("confirm")
  running = sh("systemctl is-active f-dnsmasq.service || true").strip()
  w.check("with nothing bound, the unit is stopped", running == "inactive",
          running)

  print(f"\nlan: passed {w.passed}, failed {w.failed}")
  devbox.host_unchanged()
  return 1 if w.failed else 0


def prefix_yaml():
  """The base, with the LAN a /23 and the box at its first address."""
  return clibox.system_yaml().replace("address: 10.9.0.1/24",
                                      "address: 192.168.0.1/23")


def set_mac(mac):
  """Give the LAN client's interface `mac`, and no address."""
  sh(f"ip -n lanhost link set eth0 down; "
     f"ip -n lanhost link set eth0 address {mac}; "
     f"ip -n lanhost link set eth0 up; "
     f"ip -n lanhost addr flush dev eth0 scope global")


def prefix(_args):
  """A pool written as a network: `set dhcp lan 192.168.0.0/23` on a
  LAN that is a /23, what dnsmasq is told, a client that takes a lease
  from each half of it, and what is refused."""
  devbox.host_unchanged()
  w = clibox.Walk()
  mac = lan_mac()
  sh("ip addr flush dev lan0 scope global; "
     "ip addr add 192.168.0.1/23 dev lan0; "
     "ip -n lanhost addr flush dev eth0 scope global")
  start_confd(prefix_yaml())
  try:
    print("==== the whole /23, as a prefix")
    rc, out = show("set dhcp lan 192.168.0.0/23 12h")
    w.check("set dhcp takes a prefix", rc == 0, out)
    show("confirm")
    yaml = sh("cat /etc/f/system.yaml")
    w.check("system.yaml keeps the prefix as written",
            "range: 192.168.0.0/23\n" in yaml, yaml)
    conf = sh("cat /etc/f/generated/dnsmasq.conf")
    print(sh("sed -n '/^# zone lan/,/^dhcp-option=tag:zone_lan,option:"
             "router/p' /etc/f/generated/dnsmasq.conf"))
    w.check("dnsmasq is told every host address but the box's",
            "dhcp-range=set:zone_lan,192.168.0.2,192.168.1.254,"
            "255.255.254.0,43200\n" in conf, conf)
    rc, out = show("show dhcp lan")
    w.has("show dhcp says it as written and what it hands out", out,
          "192.168.0.0/23", "hands out", "192.168.0.2-192.168.1.254")

    print("==== clients: one lease in each half of the /23")
    halves = {}
    for i in range(12):
      want = f"52:54:00:dc:{i:02x}:{(i * 37) % 256:02x}"
      set_mac(want)
      got, env = client(hostname=f"p{i}")
      address = env.get("ip", "")
      print(f"  client {want}: {address or 'no lease'} "
            f"(mask {env.get('subnet', '?')}, router "
            f"{env.get('router', '?')})")
      w.check(f"client {want} has a lease from the pool",
              got and address.startswith("192.168."), str(env))
      if not got:
        break
      w.check(f"client {want} is told the /23's mask",
              env.get("subnet") == "255.255.254.0", str(env))
      halves.setdefault(".".join(address.split(".")[:3]), address)
      if len(halves) == 2:
        break
    print(f"  leases by half: {halves}")
    w.check("an address of the first /24 is handed out",
            "192.168.0" in halves, str(halves))
    w.check("an address of the second /24 is handed out",
            "192.168.1" in halves, str(halves))
    w.check("the box's own address is never handed out",
            "192.168.0.1" not in halves.values(), str(halves))
    rc, out = show("show leases")
    for address in halves.values():
      w.has(f"show leases lists {address}", out, address)

    print("==== a reservation in the second half")
    set_mac(mac)
    rc, out = show(f"set reservation {mac} 192.168.1.200 beta")
    w.check("set reservation is applied", rc == 0, out)
    show("confirm")
    got, env = client(hostname="beta")
    w.check("the client has the reserved address in the second /24",
            got and env.get("ip") == "192.168.1.200", str(env))

    print("==== a prefix and a pair on one line")
    rc, out = show("set dhcp lan 192.168.0.0/24,192.168.1.100-192.168.1.150")
    w.check("a mixed list is applied", rc == 0, out)
    show("confirm")
    conf = sh("cat /etc/f/generated/dnsmasq.conf")
    w.check("both pools are in dnsmasq's file",
            "192.168.0.2,192.168.0.254,255.255.254.0" in conf and
            "192.168.1.100,192.168.1.150,255.255.254.0" in conf, conf)

    print("==== what is refused, and the words for it")
    before = sh("cat /etc/f/system.yaml")
    for range_, says in (
        ("192.168.0.4/31", "192.168.0.4/31 is too small to hand addresses "
                           "out of: a prefix needs to be /30 or wider"),
        ("192.168.0.7/32", "192.168.0.7/32 is too small to hand addresses "
                           "out of: a prefix needs to be /30 or wider"),
        ("192.168.0.5/23", "192.168.0.5/23 has host bits set: the network "
                           "is 192.168.0.0/23"),
        ("192.168.0.0/24,192.168.0.100-192.168.0.150",
         "dhcp ranges on zone 'lan' overlap: 192.168.0.0/24 and "
         "192.168.0.100-192.168.0.150"),
        ("192.168.0.0/22", "dhcp range 192.168.0.0/22 is outside zone "
                           "'lan' subnet 192.168.0.0/23"),
    ):
      rc, out = show(f"set dhcp lan {range_}")
      # The sentence as one line: an error box wraps it inside borders.
      said = " ".join(out.replace("│", " ").split())
      w.check(f"{range_} is refused, saying why", rc != 0 and says in said,
              out)
    w.check("nothing refused reached system.yaml",
            sh("cat /etc/f/system.yaml") == before)
  finally:
    sh("ip addr flush dev lan0 scope global; "
       "ip addr add 10.9.0.1/24 dev lan0; "
       "ip -n lanhost addr flush dev eth0 scope global", check=False)
    set_mac(mac)

  print(f"\nprefix: passed {w.passed}, failed {w.failed}")
  devbox.host_unchanged()
  return 1 if w.failed else 0


UPLINK_POLICY = """zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
allow if pkt.proto == udp and pkt.dst_port in [53, 67]
allow if pkt.dst_ip == 10.9.0.1
drop if pkt.dst_ip in 224.0.0.0/4
drop if pkt.dst_ip == 255.255.255.255
drop if pkt.dst_ip == 10.9.0.255
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == udp and pkt.src_port == 67 and pkt.dst_port == 68
default drop
"""


def uplink_yaml():
  """The box with an uplink port f owns and has not addressed yet."""
  return f"""# f-dhcp-box: written by tests/cli/dhcpbox.py for `uplink`.
addressing: external

zones:
  wan:
  lan:
  mgmt:

interfaces:
  eth0:
    mac: "{devbox.mac_of(BOX, 'eth0')}"
    zone: mgmt
  wan0:
    mac: "{devbox.mac_of(BOX, 'wan0')}"
    addressing: f
    zone: wan
  lan0:
    mac: "{devbox.mac_of(BOX, 'lan0')}"
    addressing: f
    address: 10.9.0.1/24
    zone: lan

services: {{}}
"""


def uplink_network():
  """A third namespace on the other end of wan0: the provider's side,
  with a web server that logs who it is talked to by."""
  sh("""
ip link show wan0 >/dev/null 2>&1 || {
  ip netns del uplink 2>/dev/null || true
  rm -f /run/netns/uplink
  ip netns add uplink
  ip link add wan0 type veth peer name eth0 netns uplink
  ip link set wan0 up
  ip -n uplink addr add 192.0.2.1/24 dev eth0
  ip -n uplink link set eth0 up; ip -n uplink link set lo up
}
ip addr flush dev wan0 scope global
# A frame XDP redirects into a veth is delivered only where the other
# end has NAPI: GRO gives it one. And no checksum is left to an
# offload that never happens.
ip netns exec uplink ethtool -K eth0 gro on tx off >/dev/null 2>&1
ip netns exec lanhost ethtool -K eth0 gro on tx off >/dev/null 2>&1
if [ -f /run/dhcpbox/http.pid ]; then
  kill $(cat /run/dhcpbox/http.pid) 2>/dev/null || true
fi
: > /run/dhcpbox/http.log
cd /usr/share/doc
ip netns exec uplink setsid nohup python3 -m http.server 8000 \
  --bind 192.0.2.1 > /run/dhcpbox/http.log 2>&1 &
echo $! > /run/dhcpbox/http.pid
""")


def upstream(address):
  """The provider's DHCP server (dnsmasq, in the uplink namespace),
  started again so that the box's port is given `address`."""
  mac = devbox.mac_of(BOX, "wan0")
  devbox.put(BOX, f"""interface=eth0
bind-interfaces
port=0
dhcp-authoritative
dhcp-range=192.0.2.100,192.0.2.150,255.255.255.0,2m
dhcp-option=option:router,192.0.2.1
dhcp-option=option:dns-server,192.0.2.53,192.0.2.54
dhcp-leasefile=/run/dhcpbox/upstream.leases
dhcp-host={mac},{address}
""", "/run/dhcpbox/upstream.conf")
  sh("""
if [ -f /run/dhcpbox/upstream.pid ]; then
  kill $(cat /run/dhcpbox/upstream.pid) 2>/dev/null || true
  sleep 0.5
fi
rm -f /run/dhcpbox/upstream.leases
ip netns exec uplink dnsmasq --conf-file=/run/dhcpbox/upstream.conf \
  --pid-file=/run/dhcpbox/upstream.pid \
  --log-facility=/run/dhcpbox/upstream.log
""")


def wait_for(what, script, seconds):
  """Run `script` in the box until it exits 0; how long it took, or -1."""
  start = time.monotonic()
  while time.monotonic() - start < seconds:
    if devbox.sh(BOX, script, check=False).returncode == 0:
      took = time.monotonic() - start
      print(f"  ({what}: after {took:.0f}s)")
      return took
    time.sleep(2)
  return -1


def fetch():
  """One request from the LAN host to the provider's web server; the
  source address that server logged for it."""
  sh("ip netns exec lanhost curl -s -m 4 -o /dev/null "
     "http://192.0.2.1:8000/ || true")
  line = sh("tail -1 /run/dhcpbox/http.log").strip()
  return line.split()[0] if "GET" in line else f"no request seen ({line})"


def uplink(_args):
  """The uplink side, walked and checked."""
  devbox.host_unchanged()
  w = clibox.Walk()
  uplink_network()
  upstream("192.0.2.110")
  services()
  start_confd(uplink_yaml())
  sh("ip -n lanhost addr flush dev eth0 scope global; "
     "ip -n lanhost addr add 10.9.0.2/24 dev eth0; "
     "ip -n lanhost route replace default via 10.9.0.1")

  print("==== the policy is loaded before the uplink has an address")
  devbox.put(BOX, UPLINK_POLICY, "/etc/f/rules.fw")
  sh("rm -rf /etc/f/tests; : > /var/log/f/fd.mark; "
     "wc -l < /var/log/f/fd.log > /run/dhcpbox/fd.lines")
  show("reload firewall")
  said = sh("tail -n +$(($(cat /run/dhcpbox/fd.lines) + 1)) "
            "/var/log/f/fd.log | grep -i masquerade || true")
  print(said)
  w.has("fd says nothing is translated yet", said, "will not translate")

  print("==== the uplink becomes a DHCP client")
  rc, out = show("set address wan0 dhcp")
  w.check("set address dhcp is applied", rc == 0, out)
  show("confirm")
  took = wait_for("wan0 has its lease",
                  "ip -4 -br addr show wan0 | grep -q 192.0.2.110", 30)
  w.check("networkd took a lease from the provider", took >= 0,
          sh("tail -5 /var/log/f/networkd.log"))
  print(sh("ip -4 -br addr show wan0; ip route show default dev wan0"))
  # Either fd read the address again by itself, or the apply had it
  # load the policy once more after the lease was there: both end
  # with the leased address as the source, and the log says which.
  since = ("tail -n +$(($(cat /run/dhcpbox/fd.lines) + 1)) "
           "/var/log/f/fd.log | grep 'masquerade address'")
  took = wait_for("fd follows",
                  since + " | grep -q -e 'none -> 192.0.2.110' "
                          "-e 'address 192.0.2.110 (zone'", 10)
  w.check("fd takes the leased address as the masquerade source",
          took >= 0, sh(since + " || true"))
  print(sh(since + " || true"))
  rc, out = show("show nat")
  w.has("show nat names it", out, "masquerade source: 192.0.2.110")
  source = fetch()
  print(f"the provider's web server saw the LAN host as: {source}\n")
  w.check("the LAN leaves as the leased address", source == "192.0.2.110",
          source)

  print("==== the lease comes back with another address")
  # Only what fd logs from here on counts: an earlier run's line says
  # nothing about this one.
  sh("wc -l < /var/log/f/fd.log > /run/dhcpbox/fd.lines")
  upstream("192.0.2.120")
  # No shortcut: the client finds out when its lease runs out, as it
  # would behind a provider (two minutes is dnsmasq's shortest lease).
  took = wait_for("wan0 has the new lease",
                  "ip -4 -br addr show wan0 | grep -q 192.0.2.120", 200)
  w.check("networkd took the new address", took >= 0,
          sh("tail -5 /var/log/f/networkd.log"))
  took = wait_for("fd follows",
                  since + " | grep -q '192.0.2.110 -> 192.0.2.120'", 10)
  w.check("fd follows the lease", took >= 0, sh(since + " || true"))
  print(sh(since + " || true"))
  source = fetch()
  print(f"the provider's web server saw the LAN host as: {source}\n")
  w.check("the LAN leaves as the new address", source == "192.0.2.120",
          source)
  rc, out = show("show nat")
  w.has("show nat names the new one", out,
        "masquerade source: 192.0.2.120")

  print(f"\nuplink: passed {w.passed}, failed {w.failed}")
  devbox.host_unchanged()
  return 1 if w.failed else 0


HOWTO_MAC = "52:54:00:f1:00:aa"


def howto_yaml(zone):
  """The box as the howtos have it: one inside zone on 10.10.0.1/24."""
  return f"""# f-dhcp-box: written by tests/cli/dhcpbox.py for `howto`.
addressing: external

zones:
  wan:
  {zone}:

interfaces:
  eth0:
    mac: "{devbox.mac_of(BOX, 'eth0')}"
    zone: wan
  lan0:
    mac: "{devbox.mac_of(BOX, 'lan0')}"
    addressing: f
    address: 10.10.0.1/24
    zone: {zone}

services: {{}}
"""


def howto(_args):
  """The command sequences the documents quote, run on the box and
  printed: what a document shows is what the box said. The client is
  given the MAC the documents use, for the length of this run."""
  devbox.host_unchanged()
  services()
  was = lan_mac()
  sh("ip -n lanhost addr flush dev eth0 scope global; "
     "ip -n lanhost link set eth0 down; "
     f"ip -n lanhost link set eth0 address {HOWTO_MAC}; "
     "ip -n lanhost link set eth0 up")
  devbox.put(BOX, UPLINK_POLICY, "/etc/f/rules.fw")
  sh("rm -rf /etc/f/tests")
  cli("reload firewall")
  try:
    print("==== give-a-zone-internet-access: the services are already on")
    start_confd(howto_yaml("lan"))
    show("set dhcp lan 10.10.0.100-10.10.0.150 12h")
    show("confirm")
    show("show services")

    print("==== first-hour and identify-a-device: a board is plugged in")
    start_confd(howto_yaml("testnet"))
    session(["configure", "set dhcp testnet 10.10.0.100-10.10.0.200 12h",
             "set dns testnet 9.9.9.9 1.1.1.1", "show diff system",
             "commit confirmed"])
    show("confirm")
    print("client:", client(hostname="bench-3"))
    show("show leases")
    show("show services")
    show("show dhcp")

    print("==== pin-an-address-to-a-board")
    show(f"set reservation {HOWTO_MAC} 10.10.0.55 bench-3")
    show(f"show device {HOWTO_MAC}")
    show("confirm")
    print("client:", client(hostname="bench-3"))
    show(f"show device {HOWTO_MAC}")
    show("show leases")
    print(lookup("bench-3", "10.10.0.1"))

    print("==== serve-dhcp-on-a-zone: what else a client is handed")
    session(["configure",
             "set dhcp testnet 10.10.0.100-10.10.0.149,"
             "10.10.0.160-10.10.0.200 8h",
             "set dhcp domain testnet bench.example",
             "set dhcp search testnet bench.example example.com",
             "set dhcp ntp testnet 10.10.0.7",
             "set dhcp option testnet 66 10.10.0.5",
             "set dhcp option testnet 67 pxelinux.0",
             "show diff system", "commit confirmed"])
    show("confirm")
    show("show dhcp testnet")
    print("client:", client(hostname="bench-3"))
    print(lookup("bench-3.bench.example", "10.10.0.1"))
    show("set dhcp static-only testnet on")
    show("confirm")
    show("set dhcp option testnet 6 9.9.9.9")
    show("set dhcp gateway testnet 10.77.0.1")
    show("no dhcp option testnet 67")
    show("confirm")
    show(f"no reservation {HOWTO_MAC}")
    show("confirm")
    show("no reservation 52:54:00:f1:00:ff")
    print(sh("cat /etc/f/system.yaml"))
    print(sh("sed -n '/--- dhcp/,$p' /etc/f/generated/dnsmasq.conf"))
  finally:
    sh("ip -n lanhost addr flush dev eth0 scope global; "
       "ip -n lanhost link set eth0 down; "
       f"ip -n lanhost link set eth0 address {was}; "
       "ip -n lanhost link set eth0 up")
  devbox.host_unchanged()


CONSOLE_ACCOUNTS = (("dhcp-op", "operator"), ("dhcp-view", "viewer"))


def console_yaml():
  """The box for the console's DHCP page: a LAN to serve, and an
  uplink on which the box is itself a DHCP client."""
  return uplink_yaml().replace(
      "    addressing: f\n    zone: wan\n",
      "    addressing: f\n    address: dhcp\n    zone: wan\n")


def console(args):
  """This tree's console in the box, reachable from this machine's
  loopback, at the base the browser test starts from: no DHCP server,
  a LAN with a client that has no address yet, and an uplink that is
  leased 192.0.2.110 by the provider's server.

  Two accounts are made, an operator and a viewer. Their passwords
  are made here, kept in --state (mode 600) and in the box, and never
  printed.
  """
  devbox.host_unchanged()
  uplink_network()
  upstream("192.0.2.110")
  services()
  sh("ip -n lanhost addr flush dev eth0 scope global")
  start_confd(console_yaml())
  devbox.put(BOX, UPLINK_POLICY, "/etc/f/rules.fw")
  sh("rm -rf /etc/f/tests")
  cli("reload firewall")
  if wait_for("wan0 has its lease",
              "ip -4 -br addr show wan0 | grep -q 192.0.2.110", 30) < 0:
    sys.exit(f"{BOX}: the uplink took no lease\n" +
             sh("tail -5 /var/log/f/networkd.log"))

  ui = devbox.ui_tree(args.build)
  stage = args.state / "stage-console"
  devbox.run("rm", "-rf", stage)
  (stage / "templates").mkdir(parents=True)
  devbox.run("cp", "-r", f"{ui}/templates/.", stage / "templates")
  devbox.run("cp", "-r", f"{F_TREE}/adapters/ui/templates/.",
             stage / "templates")
  devbox.run("cp", "-r", ui / "assets", stage / "assets")
  devbox.run("cp", "-r", F_TREE / "adapters" / "ui" / "assets",
             stage / "brand")
  devbox.run("cp", args.build / "fwl-vocab.json", stage / "brand")
  devbox.run("cp", args.build / "einheit-f-ui", stage / "einheit-f-ui")
  devbox.stop_by_pidfile(BOX, "console-dhcp")
  sh("rm -rf /opt/console /var/lib/f/ui-dhcp /etc/f/ui-users-dhcp")
  devbox.run("docker", "cp", stage, f"{BOX}:/opt/console")
  for user, role in CONSOLE_ACCOUNTS:
    secret = args.state / f"{user}.pw"
    if not secret.exists():
      secret.touch(mode=0o600)
      secret.write_text(devbox.run(
          "python3", "-c",
          "import secrets; print(secrets.token_urlsafe(18))").stdout)
    devbox.run("docker", "exec", "-i", BOX, "sh", "-c",
               f"einheit-f --ui-users /etc/f/ui-users-dhcp set ui user "
               f"{user} role {role} >/dev/null",
               input=secret.read_text())
  if args.features != "keep":
    if args.features == "none":
      sh("rm -f /etc/f/features.yaml")
    else:
      devbox.put(BOX, pathlib.Path(args.features).read_text(),
                 "/etc/f/features.yaml")
  port = args.port
  # As the package runs it, unless the caller says otherwise.
  devbox.AS_SHIPPED = args.run_as == "shipped"
  devbox.start_console(
      BOX, "console-dhcp",
      ["/opt/console/einheit-f-ui", "--bind", "127.0.0.1",
       "--port", str(port),
       "--socket", "ipc:///run/f/control.sock",
       "--confd-socket", "ipc:///run/f/confd.sock",
       "--system-config", "/etc/f/system.yaml",
       "--templates", "/opt/console/templates",
       "--assets", "/opt/console/assets",
       "--brand-assets", "/opt/console/brand"],
      "/var/lib/f/ui-dhcp", "/etc/f/ui-users-dhcp",
      wait_url=f"http://127.0.0.1:{port}/login")
  devbox.forwarder(BOX, port, port, args.state)
  print(f"{BOX}: the console on http://127.0.0.1:{port}; accounts "
        f"{', '.join(u for u, _ in CONSOLE_ACCOUNTS)}, passwords in "
        f"{args.state}/<account>.pw")
  devbox.host_unchanged()


def down(_args):
  """Remove the box."""
  if devbox.exists(BOX):
    devbox.never_host_network(BOX)
    devbox.run("docker", "rm", "-f", BOX)
    print(f"{BOX}: removed")


def main():
  """Parse the command line and run one command."""
  global BOX
  p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  p.add_argument("command", choices=["up", "lan", "prefix", "uplink",
                                     "console", "howto", "down"])
  p.add_argument("--name", default=BOX,
                 help=f"the container to make and use (default {BOX})")
  p.add_argument("--build", type=pathlib.Path, default=F_TREE / "build")
  p.add_argument("--state", type=pathlib.Path, default=None,
                 help="scratch directory on the host (default "
                      "/tmp/<name>)")
  p.add_argument("--port", type=int, default=8464,
                 help="for `console`: the port it listens on, in the box "
                      "and on this machine's loopback")
  p.add_argument("--as", dest="run_as", choices=["shipped", "root"],
                 default="shipped",
                 help="for `console`: run it as the packaged unit does "
                      "(the default) or as root")
  p.add_argument("--features", default="keep",
                 help="for `console`: a features.yaml to put in the box "
                      "first, or `none` to take the box's away")
  args = p.parse_args()
  BOX = args.name
  clibox.BOX = BOX
  if args.state is None:
    args.state = pathlib.Path("/tmp") / BOX
  args.state.mkdir(parents=True, exist_ok=True)
  if devbox.exists(BOX):
    devbox.never_host_network(BOX)
  sys.exit({"up": up, "lan": lan, "prefix": prefix, "uplink": uplink,
            "console": console, "howto": howto,
            "down": down}[args.command](args) or 0)


if __name__ == "__main__":
  main()
