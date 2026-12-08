#!/usr/bin/env python3
"""Two more walks in throwaway KVM guests (see console_vm.py for what
these may never do to this machine: they keep to it).

  console_vm_scenarios.py upgrade --old-deb OLD --deb NEW
      Install OLD, provision it, make a console account the old way
      (`einheit-f set ui user`), then install NEW over it with apt and
      check what the upgrade did: the policy stayed loaded (and for
      how long it was off the ports while fd restarted), the console
      answers on the LAN over HTTPS, the old account logs in, and a
      policy change applies.

  console_vm_scenarios.py factory --deb NEW
      An appliance nobody provisioned, and a laptop: a second guest
      whose only wire to the box is the box's LAN port (a QEMU socket
      between the two processes). The laptop takes a lease from the
      box, opens https://192.168.0.1/ and completes the setup with the
      code from the box's serial console.

  console_vm_scenarios.py clash --deb NEW
      The same box on an uplink whose network is 192.168.0.0/24 too:
      the box says so on its console.
"""

import argparse
import json
import pathlib
import re
import secrets
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import console_vm  # noqa: E402  pylint: disable=wrong-import-position
import console_vm_walk as walk  # noqa: E402  pylint: disable=C0413

OLD_ADMIN = "old-admin"
FACTORY_LAN = "192.168.0.1"
CODE = r"\b([A-Z2-9]{5}(?:-[A-Z2-9]{5}){3})\b"

def _xdp_ports(sh):
  """How many ports have an XDP program on them."""
  return int(sh("ip -o link show | grep -c 'xdp' || true").stdout.strip()
             or 0)

def upgrade(state, old_deb, new_deb, ssh_port, console_port):
  """The upgrade walk; 0 when every check held."""
  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  console_vm.boot(state, ssh_port, console_port)
  console_vm.install(state, ssh_port, old_deb, "old.deb")
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  c.that(done.returncode == 0, "the old version is installed and "
         "provisioned", done.stdout[-300:])
  password = secrets.token_urlsafe(18)
  made = sh(f"einheit-f set ui user {OLD_ADMIN} role admin", check=False,
            stdin=password + "\n" + password + "\n")
  c.that(made.returncode == 0, "a console account is made the old way")
  old = sh("curl -s -o /dev/null -w '%{http_code}' "
           "http://127.0.0.1:443/login", check=False).stdout
  c.that(old in ("200", "503"), "the old console answers on loopback, in "
         "plain HTTP", old)
  before = {
      "bundle": sh("readlink /var/lib/f/compiled/current").stdout.strip(),
      "fd": sh("systemctl show -p MainPID --value fd").stdout.strip(),
      "ports": _xdp_ports(sh),
      "policy": sh("sha256sum /etc/f/rules.fw").stdout.split()[0],
  }
  c.that(before["ports"] == 2, "the policy is on both ports before the "
         "upgrade", str(before["ports"]))
  # Watched from inside, ten times a second: is the firewall on the LAN
  # port, and does the box forward?
  sh(f"systemd-run -q --unit f-watch sh -c 'while :; do echo \"$(date "
     f"+%s.%N) $(ip -o link show {lan} | grep -c xdp) $(cat "
     "/proc/sys/net/ipv4/ip_forward)\" >> /run/f-watch.log; sleep 0.1; "
     "done'")
  time.sleep(1)
  said = console_vm.install(state, ssh_port, new_deb, "new.deb")
  time.sleep(8)
  sh("systemctl stop f-watch", check=False)
  c.that("restarting fd so that it may write /etc/f" in said,
         "the package says it restarts fd, and what that costs")
  rows = [line.split() for line in
          sh("cat /run/f-watch.log").stdout.splitlines()]
  off = [float(r[0]) for r in rows if len(r) == 3 and r[1] == "0"]
  open_unfiltered = [r for r in rows
                     if len(r) == 3 and r[1] == "0" and r[2] == "1"]
  gap = (max(off) - min(off) + 0.1) if off else 0.0
  print(f"       the firewall was off the LAN port for about {gap:.1f} s "
        f"({len(off)} of {len(rows)} samples)")
  c.that(not open_unfiltered,
         "at no sample did the box forward without the firewall on the "
         "port: it failed closed", str(open_unfiltered[:3]))
  c.that(gap < 15, "and the policy was back within seconds", f"{gap:.1f}")
  after_fd = sh("systemctl show -p MainPID --value fd").stdout.strip()
  c.that(after_fd != before["fd"], "fd was restarted")
  c.that(sh("readlink /var/lib/f/compiled/current").stdout.strip() ==
         before["bundle"] and _xdp_ports(sh) == 2,
         "the same bundle is loaded on both ports again")
  c.that(sh("sha256sum /etc/f/rules.fw").stdout.split()[0] ==
         before["policy"], "the policy file is untouched")
  for unit in ("fd", "f-confd", "einheit-f-ui"):
    c.that(sh(f"systemctl is-active {unit}", check=False).stdout.strip()
           == "active", f"{unit} is active after the upgrade")
  c.that("/etc/f" in sh("systemctl show -p ReadWritePaths --value fd")
         .stdout, "the running fd may write /etc/f")
  # The console moved to the LAN, over HTTPS, by itself.
  lan_addr = console_vm.LAN_ADDRESS
  for _ in range(40):
    if f"{lan_addr}:443" in sh("ss -Hltn", check=False).stdout:
      break
    time.sleep(1)
  where = sorted({line.split()[3] for line in sh(
      "ss -Hltnp | grep einheit-f-ui", check=False).stdout.splitlines()})
  c.that(where == [f"{lan_addr}:443", f"{lan_addr}:80"],
         "the console listens on the LAN address, over HTTPS",
         " ".join(where))
  c.that(sh("test -e /var/lib/f/confd/ui-setup-code && echo yes || echo no")
         .stdout.strip() == "no",
         "no setup code was made: the box has an account")
  web = walk.Console(f"https://127.0.0.1:{console_port}", walk._unverified())
  status, page, _ = web.get("/login")
  c.that(status == 200 and "setup-form" not in page,
         "the console serves its login, not the setup form")
  if c.that(web.login(OLD_ADMIN, password),
            "the account made before the upgrade logs in"):
    walk.ADMIN = OLD_ADMIN
    print("a policy change after the upgrade")
    walk.policy_change(c, web, sh)
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  for what in c.failed:
    print(f"  failed: {what}")
  return 0 if not c.failed else 1

FACTORY_FIRSTBOOT = (
    "touch /usr/share/f/appliance-image; "
    # The image's own network configuration would fight f's for the
    # ports; an appliance image has none.
    "rm -f /etc/netplan/*.yaml /run/systemd/network/*netplan*; "
    "systemd-run -q --unit f-factory /usr/share/f/firstboot.py "
    "--non-interactive")

CLIENT_SETUP = r'''
import http.cookiejar, json, re, ssl, sys, urllib.parse, urllib.request
import hashlib
code, user, password = sys.argv[1:4]
url = "https://192.168.0.1"
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar),
    urllib.request.HTTPSHandler(context=ctx))
out = {}
pem = ssl.get_server_certificate(("192.168.0.1", 443))
digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
out["fingerprint"] = ":".join(digest[i:i + 2] for i in range(0, 64, 2))
try:
  page = op.open(url + "/", timeout=20).read().decode()
  out["first"] = 200
except urllib.error.HTTPError as e:
  page = e.read().decode()
  out["first"] = e.code
out["form"] = 'id="setup-form"' in page
token = re.search(r'name="csrf" value="([^"]*)"', page).group(1)
form = urllib.parse.urlencode({
    "csrf": token, "code": code, "user": user, "password": password,
    "password2": password}).encode()
r = op.open(urllib.request.Request(url + "/setup", data=form,
                                   headers={"Origin": url}), timeout=60)
out["after_setup"] = r.geturl()
login = r.read().decode()
token = re.search(r'name="csrf" value="([^"]*)"', login).group(1)
form = urllib.parse.urlencode({
    "csrf": token, "user": user, "password": password,
    "next": "/"}).encode()
op.open(urllib.request.Request(url + "/login", data=form,
                               headers={"Origin": url}), timeout=30).read()
home = op.open(url + "/", timeout=30)
out["home"] = home.status
out["logged_in"] = 'name="csrf-token"' in home.read().decode()
print(json.dumps(out))
'''

def _serial(state):
  text = (state / "serial.log").read_text(errors="replace")
  return re.sub(r"\x1b\[[0-9;]*m", "", text).replace("\r", "")

def factory(state, deb, ssh_port, console_port):
  """The factory walk; 0 when every check held."""
  box = state
  laptop = state.with_name(state.name + "-laptop")
  laptop.mkdir(parents=True, exist_ok=True)
  wire = console_port + 3
  c = walk.Checks()

  def on_box(script, check=True):
    return console_vm.guest(box, ssh_port, script, check=check)

  def on_laptop(script, check=True, stdin=None):
    return console_vm.guest(laptop, ssh_port + 4, script, check=check,
                            stdin=stdin)

  console_vm.boot(box, ssh_port, console_port,
                  lan_socket=f"listen=127.0.0.1:{wire}")
  console_vm.install(box, ssh_port, deb)
  names = console_vm.port_names(on_box("ip -br link").stdout)
  print(f"the box's ports, by name: {names[0]} then {names[1]}")
  on_box(FACTORY_FIRSTBOOT)
  # From here the box admits nothing on its uplink: this run can no
  # longer reach it over SSH, and does not need to.
  for key in ("id_ed25519", "id_ed25519.pub"):
    (laptop / key).write_bytes((box / key).read_bytes())
    (laptop / key).chmod(0o600)
  console_vm.boot(laptop, ssh_port + 4, console_port + 4,
                  image=box / console_vm.IMAGE,
                  lan_socket=f"connect=127.0.0.1:{wire}")
  serial = ""
  for _ in range(60):
    serial = _serial(box)
    if re.search(CODE, serial):
      break
    time.sleep(3)
  code = re.search(CODE, serial)
  c.that(code is not None, "the box prints a setup code on its console")
  c.that(f"https://{FACTORY_LAN}/" in serial,
         "and the address to browse to", "no URL in the serial log")
  halves = re.findall(r"\b((?:[0-9A-F]{2}:){15}[0-9A-F]{2})\b", serial)
  # The laptop: its second port asks for an address, as a laptop does.
  on_laptop(
      f"printf '[Match]\\nMACAddress={console_vm.LAN_MAC}\\n[Network]\\n"
      "DHCP=ipv4\\n[DHCPv4]\\nUseRoutes=false\\nUseDNS=true\\n' > "
      "/etc/systemd/network/20-lan.network; networkctl reload")
  lease = ""
  for _ in range(40):
    lease = on_laptop("ip -4 -o addr show | grep -o '192\\.168\\.0\\.[0-9]*"
                      "/[0-9]*' | head -1", check=False).stdout.strip()
    if lease:
      break
    time.sleep(2)
  last = int(lease.split("/")[0].rsplit(".", 1)[1]) if lease else 0
  c.that(100 <= last <= 199 and lease.endswith("/24"),
         "the laptop got a lease from the box, in the factory range",
         lease or "no address")
  lease_file = on_laptop("networkctl status --no-pager 2>/dev/null | "
                         "grep -iE 'dns|gateway' | head -4",
                         check=False).stdout
  c.that(FACTORY_LAN in lease_file,
         "the lease names the box as its DNS server",
         lease_file.strip()[:200])
  name = on_laptop("resolvectl query deb.debian.org 2>&1 | head -3",
                   check=False).stdout
  c.that("deb.debian.org:" in name and "192.168.0.1" not in
         name.split("\n")[0],
         "a name resolves through the box's DNS forwarder",
         name.strip()[:200])
  redirect = on_laptop(f"curl -s -m 8 -D - -o /dev/null http://{FACTORY_LAN}"
                       "/ | head -3", check=False).stdout
  c.that("308" in redirect and f"https://{FACTORY_LAN}/" in redirect,
         "http://192.168.0.1 is redirected to HTTPS",
         redirect.strip()[:120])
  password = secrets.token_urlsafe(18)
  done = on_laptop(
      f"python3 - {code.group(1) if code else 'NONE'} laptop-admin "
      f"{password}", check=False, stdin=CLIENT_SETUP)
  try:
    got = json.loads(done.stdout.strip().splitlines()[-1])
  except (ValueError, IndexError):
    got = {}
  c.that(got.get("first") == 503 and got.get("form"),
         "https://192.168.0.1 is the setup form", done.stderr[-300:])
  c.that(len(halves) >= 2 and got.get("fingerprint") ==
         ":".join(halves[:2]),
         "its certificate has the fingerprint the box printed",
         str(got.get("fingerprint")))
  c.that(str(got.get("after_setup", "")).endswith("/login"),
         "the code from the console makes the administrator")
  c.that(got.get("home") == 200 and got.get("logged_in"),
         "who then logs in, from the laptop")
  out = on_laptop("ping -c 2 -W 2 -I 192.168.0.1 10.0.2.2 >/dev/null 2>&1; "
                  f"curl -sk -m 8 -o /dev/null -w '%{{http_code}}' "
                  f"https://{FACTORY_LAN}/login", check=False).stdout
  c.that(out.endswith("200"), "the console now serves its login", out)
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  for what in c.failed:
    print(f"  failed: {what}")
  console_vm.down(laptop)
  return 0 if not c.failed else 1

def clash(state, deb, ssh_port, console_port):
  """An uplink whose network is the factory LAN's; 0 when the box
  said so."""
  c = walk.Checks()
  console_vm.boot(state, ssh_port, console_port,
                  wan_net="192.168.0.0/24")
  console_vm.install(state, ssh_port, deb)
  console_vm.guest(state, ssh_port, FACTORY_FIRSTBOOT)
  serial = ""
  for _ in range(60):
    serial = _serial(state)
    if "one network" in serial:
      break
    time.sleep(3)
  flat = " ".join(serial.split())
  c.that("the LAN and the uplink are one network" in flat,
         "the box says on its console that the LAN and the uplink are "
         "one network")
  c.that("192.168.1.1/24" in flat,
         "and what to run to move the LAN")
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  return 0 if not c.failed else 1

def main():
  """Parse the command line and run one walk."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("what", choices=["upgrade", "factory", "clash"])
  ap.add_argument("--state", type=pathlib.Path,
                  default=console_vm.default_state())
  ap.add_argument("--deb", type=pathlib.Path, required=True)
  ap.add_argument("--old-deb", type=pathlib.Path)
  ap.add_argument("--ssh-port", type=int, required=True)
  ap.add_argument("--console-port", type=int, required=True)
  args = ap.parse_args()
  args.state.mkdir(parents=True, exist_ok=True)
  try:
    if args.what == "upgrade":
      if not args.old_deb:
        sys.exit("--old-deb is required")
      return upgrade(args.state, args.old_deb, args.deb, args.ssh_port,
                     args.console_port)
    if args.what == "factory":
      return factory(args.state, args.deb, args.ssh_port, args.console_port)
    return clash(args.state, args.deb, args.ssh_port, args.console_port)
  finally:
    console_vm.down(args.state)

if __name__ == "__main__":
  sys.exit(main())
