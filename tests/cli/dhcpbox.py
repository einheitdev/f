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
  dhcpbox.py uplink  the uplink side: an upstream DHCP server in a
                     third namespace, the box as its client through
                     systemd-networkd, and traffic from the LAN leaving
                     with the leased address, before and after the
                     lease changes
  dhcpbox.py howto   the command sequences the documents quote, printed
                     as the box said them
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


def start_confd(system_yaml):
  """f-confd from `system_yaml`, over the systemctl that runs units."""
  sh("systemctl stop f-dnsmasq.service; rm -rf /run/dhcpbox/units.json "
     "/var/lib/f/dnsmasq.leases /var/lib/f/devices.json "
     "/etc/f/generated/dnsmasq.conf")
  devbox.start_confd(BOX, system_yaml)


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
  print(f"{BOX}: a systemctl that runs f-dnsmasq.service, and udhcpc")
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
  p.add_argument("command", choices=["up", "lan", "down"])
  p.add_argument("--name", default=BOX,
                 help=f"the container to make and use (default {BOX})")
  p.add_argument("--build", type=pathlib.Path, default=F_TREE / "build")
  p.add_argument("--state", type=pathlib.Path, default=None,
                 help="scratch directory on the host (default "
                      "/tmp/<name>)")
  args = p.parse_args()
  BOX = args.name
  clibox.BOX = BOX
  if args.state is None:
    args.state = pathlib.Path("/tmp") / BOX
  args.state.mkdir(parents=True, exist_ok=True)
  if devbox.exists(BOX):
    devbox.never_host_network(BOX)
  sys.exit({"up": up, "lan": lan, "down": down}[args.command](args) or 0)


if __name__ == "__main__":
  main()
