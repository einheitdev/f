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

  console_vm_scenarios.py update --deb OLD [--new-debs NEW] --pool DIR
                          --repo DIR --repo-url URL --key-state DIR
                          --apt-repo-tool SITE/tools/apt_repo.py
      The box updating itself from a local APT repository signed with a
      throwaway key (update_test_repo.py), served from this machine's
      loopback and reached through QEMU's user-mode gateway. Install OLD
      (built with the test key as its repository key), provision it,
      point f's source at URL, then four walks: an update refused while
      a policy change waits to be confirmed; the policy split by zone
      from the console and confirmed, then an update installed from
      the console, the console back on the LAN over HTTPS with the
      confirm banner, and confirmed; a new version whose fd does not
      start, rolled back by the health check; and one nobody confirms,
      rolled back by its deadline with /etc/f as it was and the policy
      loaded. The firewall's time off the ports is measured as the
      upgrade walk measures it. The versions in the repository are NEW
      repacked (a .deb, or a directory of f's packages since 0.17; OLD
      itself without it): OLD f-firewall from before 0.17 and NEW the
      directory is the walk from one package to the set, with the
      daemon's new name. OLD may be a directory too (a release's set),
      and the versions repacked are the ones above it (walk_versions).
      --from-deb FIRST installs and provisions FIRST, a version from
      before the updater such as 0.16.0, and upgrades it to OLD with
      apt before the walks; --key-by-hand puts the test key where the
      package's goes, for packages built without one (a release before
      the repository's key exists).

  console_vm_scenarios.py backups --deb NEW
      The box's own backups under a real systemd: a daily schedule a
      minute ahead set from the console, the timer firing and a backup
      appearing root's alone, downloaded through the console, then a
      policy change confirmed and the backup restored into the
      candidates (staged, nothing applied); then `change`, a change
      confirmed and the backup it takes, and one rolled back that
      takes none.

  console_vm_scenarios.py history --deb NEW --git-port PORT
      The configuration's history in git: two changes from the console
      by two users and one from the CLI become three commits with
      those authors (and a change left to run out becomes none), pushed
      to a git server in a container (git_server.py, on this machine's
      loopback, reached as 10.0.2.2:PORT), and the first commit
      restored into the candidates.
  console_vm_scenarios.py policydir --deb NEW
      A box from the package provisioned as an appliance, whose policy
      firstboot writes as the directory /etc/f/policy (main.fw and one
      file per zone): two zone files changed from the console and one
      from the CLI (`insert rule`), each confirmed, and a change to a
      zone file left to its deadline, which fd puts back by itself.
  console_vm_scenarios.py ssh --deb NEW --alt-port PORT
      SSH as f runs it. Two console users, an admin and an operator,
      add their keys in the console; sshd is handed to f from the
      console and applied with a window; each signs in over the
      guest's SSH port into einheit-f with their own role, and the
      operator's admin-only commands are refused. Passwords are turned
      off; the port is moved to 2222 (admitted in the policy first,
      reached on PORT) and left unconfirmed until it goes back by
      itself; the host keys the console and the CLI show are the ones
      the SSH client is shown; a demoted operator's account goes.

  console_vm_scenarios.py owner --deb OLD --repo-url URL
                          --password-file FILE [--admin NAME]
      The same box, left running for somebody to try the update on:
      OLD installed and provisioned, f's source pointing at URL, an
      admin with FILE's password, nothing checked or pending, and no
      lifetime (`console_vm.py down --state STATE` stops it).

  console_vm_scenarios.py leftover --deb OLD --new-debs NEW --pool DIR
                          --repo DIR --repo-url URL --key-state DIR
                          --apt-repo-tool SITE/tools/apt_repo.py
      The owner's box of 2026-12-13: two single-queue virtio-net ports,
      the LAN one running generic XDP after a cold start. OLD is a
      version whose stop left the LAN's generic program on the port
      and removed its record, so the next fwd refused the port. Install
      OLD, then `einheit-f update apply` NEW (repacked above it) over
      it: NEW's start must reclaim and adopt what OLD's stop left, and
      the box come up healthy. Then NEW's own stop must leave both
      ports bare, and a forced failed update from NEW (its fwd's starts
      counted by the bundle guard until the bundle is quarantined) must
      roll back to NEW healthy, the guard's record of the failed starts
      cleared. The firewall's time off the LAN port is measured as the
      update walk measures it.
"""

import argparse
import json
import pathlib
import re
import secrets
import subprocess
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
  c.that("restarting fd so that it" in said and "does not forward" in said,
         "the package says it restarts fd, why, and what that costs")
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
  wire = console_port + 5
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

UPDATE_ADMIN = "upd-admin"

def _repo(args, add=None, break_fd=False, changes=""):
  """Add a repacked version to the pool (if `add`) and build the
  repository again."""
  sys.path.insert(0, str(HERE))
  import update_test_repo as utr  # pylint: disable=import-outside-toplevel
  if add:
    new = getattr(args, "new_debs", None) or args.deb
    utr.repack_set(console_vm.package_files(new), add, args.pool, changes,
                   break_fd)
  utr.build(args.pool, args.repo, args.key_state, args.apt_repo_tool)

def _state(sh):
  """f-update's state file in the guest."""
  text = sh("cat /var/lib/f/update/state.json 2>/dev/null || echo '{}'",
            check=False).stdout
  try:
    return json.loads(text)
  except ValueError:
    return {}

def _wait_phase(sh, phases, limit=600):
  """Wait until f-update is in one of `phases`; its state."""
  end = time.time() + limit
  st = {}
  while time.time() < end:
    st = _state(sh)
    if st.get("phase") in phases and st.get("phase") != "queued":
      return st
    time.sleep(3)
  return st

def _watch(sh, lan, name):
  """Sample, ten times a second, whether the firewall is on the LAN
  port and whether the box forwards."""
  sh(f"rm -f /run/{name}.log; systemd-run -q --unit {name} sh -c 'while :; "
     f"do echo \"$(date +%s.%N) $(ip -o link show {lan} | grep -c xdp) "
     f"$(cat /proc/sys/net/ipv4/ip_forward)\" >> /run/{name}.log; "
     "sleep 0.1; done'")

def _gap(sh, name):
  """Stop a watch; (seconds off the port, samples off, samples, rows
  that forwarded unfiltered)."""
  sh(f"systemctl stop {name}", check=False)
  rows = [line.split() for line in
          sh(f"cat /run/{name}.log", check=False).stdout.splitlines()]
  off = [float(r[0]) for r in rows if len(r) == 3 and r[1] == "0"]
  open_unfiltered = [r for r in rows
                     if len(r) == 3 and r[1] == "0" and r[2] == "1"]
  # The longest run of consecutive samples off, not first to last: a
  # rollback restarts fd twice.
  longest, run_start = 0.0, None
  for r in rows:
    if len(r) != 3:
      continue
    t = float(r[0])
    if r[1] == "0":
      run_start = t if run_start is None else run_start
      longest = max(longest, t - run_start + 0.1)
    else:
      run_start = None
  return longest, len(off), len(rows), open_unfiltered

def _tree(sh, path="/etc/f"):
  """One digest of every file under `path`."""
  return sh(f"cd {path} && find . -type f -print0 | sort -z | "
            "xargs -0 sha256sum | sha256sum", check=False).stdout.split()[0]

def _policy(sh):
  """What says the policy is loaded: the bundle and the ports."""
  return (sh("readlink /var/lib/f/compiled/current").stdout.strip(),
          _xdp_ports(sh))

def _fd_bundle(sh):
  """The `bundle` section of fd's status: what runs, current,
  last-known-good."""
  out = sh("fctl status", check=False).stdout.strip().splitlines()
  try:
    return json.loads(out[-1]).get("bundle") or {}
  except (ValueError, IndexError):
    return {}

def _console_back(console_port, password, limit=180, user=UPDATE_ADMIN):
  """The console answering HTTPS on its LAN address again; a session."""
  end = time.time() + limit
  while time.time() < end:
    web = walk.Console(f"https://127.0.0.1:{console_port}",
                       walk._unverified())  # pylint: disable=W0212
    try:
      if web.login(user, password):
        return web
    except OSError:
      pass
    time.sleep(3)
  return None

def _the_set_runs(c, sh, args, version):
  """With f's packages of 0.17 and after: each is installed at
  `version` and held, and fd.service runs the daemon by its new name."""
  new = getattr(args, "new_debs", None)
  if not new or not pathlib.Path(new).is_dir():
    return
  names = [utr_name(deb) for deb in console_vm.package_files(new)]
  got = sh("dpkg-query -W -f '${Package} ${Version}\\n' " + " ".join(names),
           check=False).stdout.split("\n")
  c.that(sorted(line for line in got if line) ==
         sorted(f"{n} {version}" for n in names),
         f"every package of the set is installed at {version}",
         "; ".join(got))
  c.that("ExecStart={ path=/usr/bin/fwd" in sh(
      "systemctl show -p ExecStart fd.service").stdout,
         "fd.service runs /usr/bin/fwd")
  exe = sh("readlink /proc/$(systemctl show -p MainPID --value fd)/exe",
           check=False).stdout.strip()
  c.that(exe == "/usr/bin/fwd", "and the running fd is that program", exe)
  c.that(sh("test -e /usr/bin/fd && echo there || echo gone",
            check=False).stdout.strip() == "gone",
         "/usr/bin/fd, the old name, is gone")

def _back_to_one_package(c, sh, lan, new, old, console_port, password):
  """The set installed over f-firewall from before 0.17, then rolled
  back by an admin: the one package again, fd on its old program, the
  console back, and the policy loaded throughout. A new console
  session, since the rollback restarted the console."""
  print(f"install {new} and roll it back to {old}, one package again")
  before_policy = _policy(sh)
  _watch(sh, lan, "f-upd-watch0")
  out = sh(f"einheit-f update apply {new} 2>&1", check=False)
  c.that(out.returncode == 0, "`update apply` starts it", out.stdout[-300:])
  st = _wait_phase(sh, ("confirming", "idle"))
  c.that(st.get("phase") == "confirming", f"{new} waits to be confirmed",
         str(st.get("last"))[:300])
  exe = sh("readlink /proc/$(systemctl show -p MainPID --value fd)/exe",
           check=False).stdout.strip()
  c.that(exe == "/usr/bin/fwd", "fd runs /usr/bin/fwd", exe)
  out = sh("einheit-f update rollback 2>&1", check=False)
  c.that(out.returncode == 0, "`update rollback` starts", out.stdout[-300:])
  st = _wait_phase(sh, ("idle",), 600)
  time.sleep(3)
  gap, _, _, unfiltered = _gap(sh, "f-upd-watch0")
  print(f"       the firewall was off the LAN port for about {gap:.1f} s at "
        "its longest")
  c.that((st.get("last") or {}).get("outcome") == "rolled-back",
         "it is rolled back", str(st.get("last"))[:400])
  c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == old,
         f"{old} is installed again")
  gone = sh("dpkg-query -W -f '${Package} ${Status}\\n' f-firewall-core "
            "f-cli f-console f-appliance f-kubernetes 2>/dev/null | "
            "grep -c ' installed$' || true", check=False).stdout.strip()
  c.that(gone == "0", "and the packages of the set are gone", gone)
  exe = sh("readlink /proc/$(systemctl show -p MainPID --value fd)/exe",
           check=False).stdout.strip()
  c.that(exe == "/usr/bin/fd", "fd runs /usr/bin/fd again", exe)
  c.that(sh("systemctl is-active fd f-confd einheit-f-ui",
            check=False).stdout.split() == ["active"] * 3 and
         _policy(sh) == before_policy,
         "fd, f-confd and the console run, the policy on both ports")
  c.that(not unfiltered, "the box never forwarded unfiltered",
         str(unfiltered[:3]))
  web = _console_back(console_port, password)
  c.that(web is not None, "the console answers and the admin signs in")
  return web

def utr_name(deb):
  """A .deb's Package field."""
  return subprocess.run(["dpkg-deb", "-f", str(deb), "Package"],
                        check=True, capture_output=True,
                        text=True).stdout.strip()

def walk_versions(old):
  """The three versions the update walk repacks, each above `old`: the
  release of a development version (0.17.0~dev-2 is followed by
  0.17.0-1), else the next patch releases (0.17.0-1 by 0.17.1-1)."""
  upstream = old.split(":", 1)[-1].rsplit("-", 1)[0]
  release, dev, _ = upstream.partition("~")
  major, minor, patch = (int(n) for n in release.split(".")[:3])
  first = patch if dev else patch + 1
  return tuple(f"{major}.{minor}.{first + i}-1" for i in range(3))

def meta_package(deb):
  """f-firewall's .deb among `deb` (a .deb, or a directory of f's
  packages): the package whose version is the set's."""
  files = console_vm.package_files(deb)
  for path in files:
    if path.name.startswith("f-firewall_"):
      return path
  return files[0]

def update(state, args, ssh_port, console_port):
  """The update walks; 0 when every check held."""
  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  results = {}
  sys.path.insert(0, str(HERE))
  import update_test_repo as utr  # pylint: disable=import-outside-toplevel
  old = utr.run(["dpkg-deb", "-f", meta_package(args.deb),
                 "Version"]).stdout.strip()
  new, broken, late = walk_versions(old)
  for deb in pathlib.Path(args.pool).glob("*.deb"):
    deb.unlink()
  pathlib.Path(args.pool).mkdir(parents=True, exist_ok=True)
  utr.run(["cp", *console_vm.package_files(args.deb), args.pool])
  _repo(args, add=new, changes="### Added\n\n- **Settings, Updates**: "
        "the box updates itself, with a confirm window.\n\n### Fixed\n\n"
        "- a version made for the update walk")

  console_vm.boot(state, ssh_port, console_port)
  from_deb = getattr(args, "from_deb", None)
  console_vm.install(state, ssh_port, from_deb or args.deb, "old.deb")
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  first = sh("dpkg-query -W -f '${Version}' f-firewall").stdout
  c.that(done.returncode == 0, f"{first} is installed and provisioned",
         done.stdout[-300:])
  password = secrets.token_urlsafe(18)
  sh(f"einheit-f set ui user {UPDATE_ADMIN} role admin", check=False,
     stdin=password + "\n" + password + "\n")
  if from_deb:
    # A box from before the updater: the way to the version that has
    # one is apt, as the release notes say.
    print(f"{first} upgraded to {old} with apt")
    said = console_vm.install(state, ssh_port, args.deb, "set.deb")
    c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == old,
           f"apt upgraded {first} to {old}", said[-300:])
    c.that(sh("systemctl is-active fd f-confd einheit-f-ui",
              check=False).stdout.split() == ["active"] * 3 and
           _xdp_ports(sh) == 2,
           "fd, f-confd and the console run, the policy on both ports")

  def key_by_hand():
    # The walk's own key where the packages' goes: a release built
    # before the repository's key existed carries none, and one built
    # after carries the real key, which an update installs again over
    # the walk's (docs/install.md).
    if getattr(args, "key_by_hand", False):
      key = (pathlib.Path(args.key_state) / "repo-key" / "key.asc")
      sh("cat > /usr/share/keyrings/einheit-archive-keyring.asc",
         stdin=key.read_text())
  key_by_hand()
  c.that(sh("test -s /usr/share/keyrings/einheit-archive-keyring.asc && "
            "echo yes", check=False).stdout.strip() == "yes",
         "the box has the repository's key")
  sh(f"printf 'repository: {args.repo_url}\\n' > /etc/f/update.yaml")
  web = _console_back(console_port, password)
  if not c.that(web is not None, "the admin logs in to the console"):
    return 1

  print("check")
  out = sh("einheit-f --width 200 update check 2>&1", check=False)
  c.that(out.returncode == 0 and new in out.stdout,
         f"`update check` finds {new}", out.stdout[-400:])
  c.that("Settings, Updates" in out.stdout,
         "with what it changes, from the signed index",
         out.stdout[-400:])
  src = sh("cat /etc/apt/sources.list.d/einheit-f.sources").stdout
  c.that("Signed-By: /usr/share/keyrings/einheit-archive-keyring.asc" in src
         and args.repo_url in src, "the source is written, its key pinned",
         src)
  c.that("f-firewall" in sh("apt-mark showhold").stdout,
         "f is held: apt upgrade leaves it alone")
  c.that("f-firewall" in sh("cat /etc/apt/apt.conf.d/51einheit-f").stdout,
         "and unattended-upgrades is told to")
  _, page, _ = web.get("/settings/updates")
  c.that(new in page and 'id="upd-install"' in page,
         "Settings, Updates offers it", "")
  security = _state(sh).get("security") or {}
  results["security"] = security
  print(f"       Debian security updates on this image: {security}")

  print("refusal while a policy change waits")
  rules = sh("cat /etc/f/rules.fw").stdout
  anchor = "@xdp(lan)\n"
  web.post("/policy/editor/save",
           {"text": rules.replace(anchor, anchor + walk.RULE + "\n", 1)})
  web.get("/policy/review")
  status, applied = web.post("/policy/apply", {"minutes": 5})
  c.that(status == 200 and "error" not in applied,
         "a policy change is applied with a window", str(applied)[:200])
  status, refused = web.post("/settings/updates/apply",
                             {"version": new, "window": "10"})
  c.that(status != 200 and "policy change" in refused.get("error", ""),
         "the console's Install is refused, and says why",
         str(refused)[:300])
  out = sh(f"einheit-f update apply {new} 2>&1", check=False)
  c.that(out.returncode != 0 and "policy change" in out.stdout,
         "so is the CLI's", out.stdout[-300:])
  c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == old,
         "nothing was installed")
  c.that('"policy_unconfirmed":true' in
         sh("fctl status").stdout.replace(" ", ""),
         "and fd's window is still open")
  web.post("/policy/revert", {})
  web.post("/policy/discard", {})
  time.sleep(2)

  # What the owner's box did before an update was rolled back for a
  # stale expectation: fd's status named the bundle fd had started with,
  # and the restarted fd ran the split's.
  print("a policy change confirmed before the update: split by zone")
  web.post("/policy/split", {})
  web.get("/policy/review")
  status, applied = web.post("/policy/apply", {"minutes": 5})
  c.that(status == 200 and "error" not in applied,
         "the split is applied with a window", str(applied)[:200])
  lkg_on_trial = sh("readlink /var/lib/f/compiled/last-known-good",
                    check=False).stdout.strip()
  c.that(lkg_on_trial != _policy(sh)[0],
         "on trial, the split is not the last-known-good",
         f"{lkg_on_trial} vs {_policy(sh)[0]}")
  time.sleep(2)
  status, _ = web.post("/policy/confirm", {})
  c.that(status == 200, "and confirmed")
  # Autoreload looks every 5 s; let it see the directory.
  time.sleep(8)
  c.that(sh("test -d /etc/f/policy && echo dir", check=False).stdout.strip()
         == "dir", "the policy is a directory now")
  split_bundle = _policy(sh)[0]
  guard = _fd_bundle(sh)
  c.that(guard.get("running") == split_bundle,
         "fd's status names the split's bundle as running", str(guard))
  c.that(sh("readlink /var/lib/f/compiled/last-known-good",
            check=False).stdout.strip() == split_bundle,
         "confirmed, it is the last-known-good", str(guard))

  if getattr(args, "new_debs", None) and \
      pathlib.Path(args.new_debs).is_dir() and \
      not pathlib.Path(args.deb).is_dir():
    web = _back_to_one_package(c, sh, lan, new, old, console_port,
                               password) or web

  print(f"install {new} from the console, and confirm it")
  before_policy = _policy(sh)
  _watch(sh, lan, "f-upd-watch")
  time.sleep(1)
  status, asked = web.post("/settings/updates/apply",
                           {"version": new, "window": "10"})
  c.that(status == 200 and asked.get("ok"), "Install is accepted",
         str(asked)[:200])
  st = _wait_phase(sh, ("confirming", "idle"))
  time.sleep(5)
  gap, off, rows, unfiltered = _gap(sh, "f-upd-watch")
  results["confirm_gap_s"] = round(gap, 1)
  print(f"       the firewall was off the LAN port for about {gap:.1f} s "
        f"({off} of {rows} samples)")
  c.that(st.get("phase") == "confirming",
         "it is installed, checked, and waits to be confirmed",
         str(st.get("last"))[:300])
  c.that(not unfiltered, "at no sample did the box forward without the "
         "firewall on the port", str(unfiltered[:3]))
  c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == new,
         f"{new} is installed")
  _the_set_runs(c, sh, args, new)
  c.that(_policy(sh) == before_policy, "the same policy is loaded on both "
         "ports", f"{_policy(sh)} vs {before_policy}")
  c.that("OnCalendar=" in sh("cat /etc/systemd/system/"
                             "f-update-deadline.timer", check=False).stdout,
         "the deadline is armed in systemd")
  c.that(sh("systemctl is-enabled f-update-deadline.timer",
            check=False).stdout.strip() == "enabled",
         "and survives a reboot")
  web = _console_back(console_port, password)
  if c.that(web is not None, "the console is back on the LAN over HTTPS "
            "(the update restarted it), and the admin signs in"):
    _, page, _ = web.get("/settings/updates")
    c.that('id="upd-confirm"' in page and "goes back to" in page,
           "Settings, Updates shows the confirm banner with its countdown")
    _, home, _ = web.get("/")
    c.that("goes back to" in home and "/settings/updates/confirm" in home,
           "and so does every page's bar")
    status, kept = web.post("/settings/updates/confirm", {})
    c.that(status == 200 and kept.get("ok"), "Confirm is accepted",
           str(kept)[:200])
    st = _wait_phase(sh, ("idle",), 180)
    c.that((st.get("last") or {}).get("outcome") == "confirmed",
           "the update is confirmed", str(st.get("last"))[:300])
  c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == new,
         f"{new} stays")
  c.that(sh("test -e /etc/systemd/system/f-update-deadline.timer && echo "
            "armed || echo gone", check=False).stdout.strip() == "gone",
         "the deadline is gone")
  kept_debs = sh("ls /var/lib/f/update/keep/").stdout.split()
  c.that(f"f-firewall_{new}.deb" in kept_debs,
         "its package is kept as the way back", " ".join(kept_debs))
  new_debs = getattr(args, "new_debs", None)
  if new_debs and pathlib.Path(new_debs).is_dir():
    names = [utr_name(d) for d in console_vm.package_files(new_debs)]
    c.that(sorted(kept_debs) == sorted([f"{n}_{new}.deb" for n in names]
                                       + ["f-update"]),
           "every package of the set is kept", " ".join(kept_debs))
    held = sh("apt-mark showhold").stdout.split()
    c.that(set(names) <= set(held), "and, confirmed, every one is held",
           " ".join(held))

  print(f"{broken}: a new version whose fd does not start")
  key_by_hand()
  _repo(args, add=broken, break_fd=True)
  out = sh("einheit-f --width 200 update check 2>&1", check=False)
  c.that(broken in out.stdout, f"`update check` finds {broken}",
         out.stdout[-300:])
  _watch(sh, lan, "f-upd-watch2")
  out = sh(f"einheit-f update apply {broken} 2>&1", check=False)
  c.that(out.returncode == 0, "`update apply` starts it", out.stdout[-300:])
  st = _wait_phase(sh, ("idle", "confirming"), 900)
  time.sleep(3)
  gap, off, rows, unfiltered = _gap(sh, "f-upd-watch2")
  results["broken_gap_s"] = round(gap, 1)
  print(f"       the firewall was off the LAN port for about {gap:.1f} s at "
        f"its longest ({off} of {rows} samples)")
  last = st.get("last") or {}
  c.that(last.get("outcome") == "rolled-back" and
         "check after the install failed" in last.get("message", ""),
         "the health check failed and the box rolled itself back",
         str(last)[:400])
  c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == new,
         f"{new} is installed again")
  c.that(sh("systemctl is-active fd", check=False).stdout.strip() ==
         "active" and _policy(sh) == before_policy,
         "fd runs the same policy on both ports")
  c.that(not unfiltered, "the box never forwarded unfiltered",
         str(unfiltered[:3]))
  c.that(gap < 60, "and was down for less than a minute: the check ends "
         "when systemd gives up on fd", f"{gap:.1f} s")

  print(f"{late}: installed and never confirmed")
  key_by_hand()
  _repo(args, add=late)
  sh("einheit-f update check >/dev/null 2>&1", check=False)
  etc_before = _tree(sh)
  _watch(sh, lan, "f-upd-watch3")
  out = sh(f"einheit-f update apply {late} window 2 2>&1", check=False)
  c.that(out.returncode == 0, "`update apply ... window 2` starts it",
         out.stdout[-300:])
  st = _wait_phase(sh, ("confirming", "idle"))
  c.that(st.get("phase") == "confirming", f"{late} waits to be confirmed",
         str(st.get("last"))[:300])
  # What the new version might have done to the configuration.
  sh("echo '# changed while the window was open' >> /etc/f/fd.yaml; "
     "touch /etc/f/left-by-the-new-version")
  print("       (waiting for the two minute window to run out)")
  st = _wait_phase(sh, ("idle",), 400)
  time.sleep(3)
  gap, off, rows, unfiltered = _gap(sh, "f-upd-watch3")
  results["expiry_gap_s"] = round(gap, 1)
  last = st.get("last") or {}
  c.that(last.get("outcome") == "rolled-back" and
         "nobody confirmed it" in last.get("message", ""),
         "nobody confirmed it, and the box rolled itself back",
         str(last)[:400])
  c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == new,
         f"{new} is installed again")
  c.that(_tree(sh) == etc_before, "/etc/f is exactly as it was before the "
         "update")
  c.that(sh("systemctl is-active fd f-confd einheit-f-ui",
            check=False).stdout.split() == ["active"] * 3 and
         _policy(sh) == before_policy, "the policy is loaded on both ports")
  c.that(not unfiltered, "the box never forwarded unfiltered",
         str(unfiltered[:3]))
  hist = sh("tail -n 30 /var/lib/f/update/history.jsonl").stdout
  c.that(hist.count('"verb": "rollback"') >= 2,
         "the history has every step")
  journal = sh("journalctl -t f-update --no-pager | tail -n 400",
               check=False).stdout
  c.that("rolled back" in journal, "and so does the journal")
  results["journal_lines"] = len(journal.splitlines())
  print(f"results: {json.dumps(results)}")
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  for what in c.failed:
    print(f"  failed: {what}")
  return 0 if not c.failed else 1

def xdp_modes(links):
  """Each port's XDP attachment from `ip -o link` output: `xdp` (native),
  `xdpgeneric`, `xdpoffload` or `xdpmulti`; ports without one absent."""
  out = {}
  for line in links.splitlines():
    m = re.match(r"\d+:\s+([^:@]+)[^>]*>\s.*?\b(xdp(?:generic|offload|"
                 r"multi)?)\b", line)
    if m:
      out[m.group(1)] = m.group(2)
  return out

def leftover(state, args, ssh_port, console_port):
  """The owner's box of 2026-12-13, and the update that broke it; 0 when
  every check held."""
  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  sys.path.insert(0, str(HERE))
  import update_test_repo as utr  # pylint: disable=import-outside-toplevel
  old = utr.run(["dpkg-deb", "-f", meta_package(args.deb),
                 "Version"]).stdout.strip()
  new, broken, _ = walk_versions(old)
  pool = pathlib.Path(args.pool)
  pool.mkdir(parents=True, exist_ok=True)
  for deb in pool.glob("*.deb"):
    deb.unlink()
  utr.run(["cp", *console_vm.package_files(args.deb), pool])
  fixed = console_vm.package_files(args.new_debs)
  utr.repack_set(fixed, new, pool,
                 "### Fixed\n\n- fwd reclaims the XDP program an earlier "
                 "stop left on a generic port")
  utr.repack_set(fixed, broken, pool, trip_guard=True)
  utr.build(pool, args.repo, args.key_state, args.apt_repo_tool)

  # console_vm's own NIC shape is the owner's: two virtio-net ports of
  # one queue each on a guest of two vCPUs.
  console_vm.boot(state, ssh_port, console_port)
  console_vm.install(state, ssh_port, args.deb, "old.deb")
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  c.that(done.returncode == 0, f"{old} is installed and provisioned",
         done.stdout[-300:])
  key = pathlib.Path(args.key_state) / "repo-key" / "key.asc"
  sh("cat > /usr/share/keyrings/einheit-archive-keyring.asc",
     stdin=key.read_text())
  sh(f"printf 'repository: {args.repo_url}\\n' > /etc/f/update.yaml")
  channels = sh(f"ethtool -l {lan} | grep -A4 '^Current' | "
                "awk '/Combined/ {print $2}'", check=False).stdout.strip()
  c.that(channels == "1", f"the LAN port {lan} has a single queue",
         channels)

  def cold_start(leaky=False):
    # What fd runs after an upgrade or a boot: a hot reload moves the
    # LAN port to native, and its stop then never showed the fault.
    # OLD's own stop would leave the program it is about to be tested
    # on (`leaky`): it is taken off by hand, in its mode, first. The
    # walk starts fd more often than fd.service's start limit allows
    # (three in five minutes), and only the walk does: reset it first.
    if leaky:
      sh(f"systemctl stop fd; ip link set dev {lan} xdpgeneric off; "
         f"ip link set dev {wan} xdpgeneric off; systemctl reset-failed "
         "fd; systemctl start fd; sleep 3", check=False)
    else:
      sh("systemctl reset-failed fd; systemctl restart fd; sleep 3",
         check=False)
    return xdp_modes(sh("ip -o link show").stdout)

  modes = cold_start(leaky=True)
  c.that(modes.get(lan) == "xdpgeneric" and modes.get(wan) == "xdp",
         f"cold, {lan} runs generic XDP and {wan} native: the incident's "
         "shape", str(modes))
  out = sh("einheit-f --width 200 update check 2>&1", check=False)
  c.that(out.returncode == 0 and broken in out.stdout,
         f"`update check` reaches the repository and finds {broken}",
         out.stdout[-300:])

  print(f"{old} to {new}: the old stop leaves the generic program")
  since = sh("date +%s").stdout.strip()
  _watch(sh, lan, "f-lo-watch1")
  out = sh(f"einheit-f update apply {new} 2>&1", check=False)
  c.that(out.returncode == 0, "`update apply` starts it", out.stdout[-300:])
  st = _wait_phase(sh, ("confirming", "idle"), 900)
  time.sleep(3)
  gap, off, rows, unfiltered = _gap(sh, "f-lo-watch1")
  print(f"       the firewall was off the LAN port for about {gap:.1f} s "
        f"({off} of {rows} samples)")
  c.that(st.get("phase") == "confirming",
         f"{new} is installed, checked, and waits to be confirmed",
         str(st.get("last"))[:400])
  fd_log = sh(f"journalctl -t fd --since @{since} --no-pager",
              check=False).stdout
  c.that(re.search(rf"reclaim-xdp: {lan}: program id \d+ 'fwl_prog'",
                   fd_log) is not None,
         f"the old fwd's stop left fwl_prog on {lan} unrecorded, and the "
         "new fwd's reclaim recorded it",
         "\n".join(fd_log.splitlines()[-15:]))
  c.that("adopting program id" in fd_log,
         "and the new fwd adopted it instead of refusing the port")
  c.that("refusing to replace it" not in fd_log,
         "no start refused the port")
  c.that(sh("systemctl is-active fd f-confd einheit-f-ui",
            check=False).stdout.split() == ["active"] * 3,
         "fd, f-confd and the console run")
  modes = xdp_modes(sh("ip -o link show").stdout)
  c.that(lan in modes and wan in modes, "the policy is on both ports",
         str(modes))
  c.that(sh("test -e /var/lib/f/compiled/.load-attempt.json && echo yes "
            "|| echo no", check=False).stdout.strip() == "no",
         "the bundle guard counts no failed start")
  c.that(not unfiltered, "the box never forwarded unfiltered",
         str(unfiltered[:3]))
  out = sh("einheit-f update confirm 2>&1", check=False)
  st = _wait_phase(sh, ("idle",), 180)
  c.that((st.get("last") or {}).get("outcome") == "confirmed",
         f"{new} is confirmed", str(st.get("last"))[:300])

  print(f"{new}'s own stop, with {lan} generic")
  modes = cold_start()
  c.that(modes.get(lan) == "xdpgeneric", f"{lan} runs generic again",
         str(modes))
  sh("systemctl stop fd", check=False)
  bare = xdp_modes(sh("ip -o link show").stdout)
  c.that(not bare, "a stop leaves both ports bare", str(bare))
  records = sh("ls /sys/fs/bpf/f/attached 2>/dev/null", check=False).stdout
  c.that(not records.split(), "and no record of an attachment",
         records)
  sh("systemctl reset-failed fd; systemctl start fd; sleep 3", check=False)
  c.that(sh("systemctl is-active fd", check=False).stdout.strip() ==
         "active" and len(xdp_modes(sh("ip -o link show").stdout)) == 2,
         "fd starts again, the policy on both ports")

  print(f"{broken}: a forced failed update, its starts counted by the "
        "bundle guard")
  cold_start()
  sh("einheit-f update check >/dev/null 2>&1", check=False)
  before_policy = _policy(sh)
  since = sh("date +%s").stdout.strip()
  _watch(sh, lan, "f-lo-watch2")
  out = sh(f"einheit-f update apply {broken} 2>&1", check=False)
  c.that(out.returncode == 0, "`update apply` starts it", out.stdout[-300:])
  st = _wait_phase(sh, ("idle", "confirming"), 900)
  time.sleep(3)
  gap, off, rows, unfiltered = _gap(sh, "f-lo-watch2")
  print(f"       the firewall was off the LAN port for about {gap:.1f} s at "
        f"its longest ({off} of {rows} samples)")
  last = st.get("last") or {}
  c.that(last.get("outcome") == "rolled-back",
         "the box rolled itself back, healthy", str(last)[:500])
  c.that(sh("dpkg-query -W -f '${Version}' f-firewall").stdout == new,
         f"{new} is installed again")
  c.that(sh("systemctl is-active fd f-confd einheit-f-ui",
            check=False).stdout.split() == ["active"] * 3 and
         _policy(sh) == before_policy,
         "fd, f-confd and the console run, the same policy on both ports",
         f"{_policy(sh)} vs {before_policy}")
  c.that(sh("test -e /var/lib/f/compiled/.load-attempt.json && echo yes "
            "|| echo no", check=False).stdout.strip() == "no",
         "the guard's record of the failed starts is gone")
  upd_log = sh(f"journalctl -t f-update --since @{since} --no-pager",
               check=False).stdout
  c.that("cleared fd's bundle guard record" in upd_log,
         "f-update says it cleared it", "\n".join(upd_log.splitlines()[-10:]))
  fd_log = sh(f"journalctl -t fd --since @{since} --no-pager",
              check=False).stdout
  c.that("recorded as fd's" not in fd_log and
         "refusing to replace it" not in fd_log,
         f"{new}'s stop left nothing to reclaim",
         "\n".join(fd_log.splitlines()[-15:]))
  c.that(not unfiltered, "the box never forwarded unfiltered",
         str(unfiltered[:3]))
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  for what in c.failed:
    print(f"  failed: {what}")
  return 0 if not c.failed else 1

BACKUP_ADMIN = "backup-admin"

def _backups(sh):
  """f-backup's status in the guest."""
  out = sh("f-backup status", check=False).stdout
  try:
    return json.loads(out)
  except ValueError:
    return {}

def _wait_backups(sh, n, limit):
  """Wait for the store to hold `n` backups; the status."""
  end = time.time() + limit
  st = {}
  while time.time() < end:
    st = _backups(sh)
    if len(st.get("backups", [])) >= n:
      return st
    time.sleep(3)
  return st

def backups(state, args, ssh_port, console_port):
  """The backups walk; 0 when every check held."""
  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  console_vm.boot(state, ssh_port, console_port)
  console_vm.install(state, ssh_port, args.deb, "new.deb")
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  c.that(done.returncode == 0, "installed and provisioned",
         done.stdout[-300:])
  password = secrets.token_urlsafe(18)
  sh(f"einheit-f set ui user {BACKUP_ADMIN} role admin", check=False,
     stdin=password + "\n" + password + "\n")
  web = _console_back(console_port, password, user=BACKUP_ADMIN)
  if not c.that(web is not None, "the admin logs in to the console"):
    return 1

  print("a daily schedule, a minute ahead, from the console")
  # The guest's own clock and zone: the schedule is the box's time.
  at = sh("date -d '+2 min' +%H:%M").stdout.strip()
  status, saved = web.post("/settings/backup/schedule",
                           {"mode": "daily", "at": at, "keep_last": "5",
                            "keep_days": "0"})
  c.that(status == 200 and saved.get("ok") and not saved.get("warning"),
         f"daily at {at} is saved and the timer set", str(saved)[:300])
  timers = sh("systemctl list-timers --all --no-pager f-backup.timer",
              check=False).stdout
  c.that("f-backup.timer" in timers and "f-backup@schedule" in timers,
         "f-backup.timer is enabled and names its service", timers)
  dropin = sh("cat /etc/systemd/system/f-backup.timer.d/schedule.conf",
              check=False).stdout
  c.that(f"OnCalendar=*-*-* {at}:00" in dropin, "its drop-in has the time",
         dropin)
  _, page, _ = web.get("/settings/backup")
  c.that("daily at " + at in page and 'id="backup-next"' in page,
         "the page says the schedule and when it fires next", "")
  print("       (waiting for the timer)")
  st = _wait_backups(sh, 1, 200)
  got = st.get("backups", [])
  if not c.that(len(got) == 1 and got[0]["trigger"] == "schedule",
                "the timer fired and a scheduled backup is on the box",
                json.dumps(got)[:300]):
    print(sh("journalctl -t f-backup --no-pager | tail -20",
             check=False).stdout)
    return 1
  ident = got[0]["id"]
  c.that(sh("stat -c '%a %U' /var/lib/f/backups").stdout.strip() ==
         "700 root", "the store is root's alone")
  modes = sh("stat -c '%a %U %n' /var/lib/f/backups/*").stdout
  c.that(all(line.startswith("600 root") for line in modes.splitlines()),
         "every file in it 0600 root", modes)
  c.that(sh(f"runuser -u www-data -- cat /var/lib/f/backups/{ident}"
            ".f-backup 2>&1 >/dev/null; echo $?", check=False)
         .stdout.strip().endswith("1"), "the console's user cannot read one")
  ran = sh("journalctl -u f-backup@schedule.service --no-pager",
           check=False).stdout
  c.that("Finished" in ran or "Deactivated successfully" in ran,
         "systemd ran f-backup@schedule.service", ran[-300:])

  print("download it through the console")
  status, text, headers = web.get(f"/settings/backup/stored/{ident}"
                                  "/download")
  c.that(status == 200 and text.startswith("# f appliance configuration "
                                           "backup.") and
         f"-{ident}.f-backup" in headers.get("Content-Disposition", ""),
         "the document, as an attachment", f"{status} {text[:80]}")
  rules = sh("cat /etc/f/rules.fw").stdout
  c.that("default" in text and rules.splitlines()[0] in text,
         "it holds the policy as it is on the box")
  log = sh("journalctl -t f-backup --no-pager", check=False).stdout
  c.that("f-confd" not in sh(f"journalctl -t f-confd --no-pager | grep "
                             f"'backup {ident} read' || true",
                             check=False).stdout,
         "under its own name, not f-confd's")
  c.that(f"backup {ident} read by {BACKUP_ADMIN}" in log,
         "the read is in the journal, with who", log[-300:])

  print("a policy change confirmed, then the backup restored")
  anchor = "@xdp(lan)\n"
  web.post("/policy/editor/save",
           {"text": rules.replace(anchor, anchor + walk.RULE + "\n", 1)})
  web.get("/policy/review")
  web.post("/policy/apply", {"minutes": 5})
  web.post("/policy/confirm", {})
  c.that(walk.RULE in sh("cat /etc/f/rules.fw").stdout,
         "the box runs the changed policy")
  status, plan = web.post(f"/settings/backup/stored/{ident}/check", {})
  c.that(status == 200 and plan.get("plan", {}).get("clean"),
         "the stored backup fits this box", str(plan)[:300])
  status, staged = web.post(f"/settings/backup/stored/{ident}/restore", {})
  c.that(status == 200 and staged.get("staged", {}).get("policy"),
         "Restore staged its policy into the admin's candidate",
         str(staged)[:300])
  c.that(walk.RULE in sh("cat /etc/f/rules.fw").stdout,
         "and applied nothing: the box still runs the change")
  _, review, _ = web.get("/policy/review")
  c.that("18080" in review, "the review shows the rule going away", "")
  web.post("/policy/discard", {})

  print("after every change")
  status, saved = web.post("/settings/backup/schedule",
                           {"mode": "change", "keep_last": "5"})
  c.that(status == 200 and saved.get("ok"), "the schedule is `change`",
         str(saved)[:200])
  c.that(sh("systemctl is-enabled f-backup-change.path",
            check=False).stdout.strip() == "enabled" and
         sh("systemctl is-enabled f-backup.timer",
            check=False).stdout.strip() != "enabled",
         "the path is watched and the timer is off")
  # A policy no backup holds yet: the rule on another port.
  with_rule = sh("cat /etc/f/rules.fw").stdout
  web.post("/policy/editor/save",
           {"text": with_rule.replace("18080", "18082", 1)})
  web.get("/policy/review")
  web.post("/policy/apply", {"minutes": 5})
  time.sleep(12)
  c.that(len(_backups(sh)["backups"]) == 1,
         "while the window is open, nothing is taken")
  web.post("/policy/confirm", {})
  st = _wait_backups(sh, 2, 90)
  newest = st.get("backups", [{}])[0]
  if not c.that(newest.get("trigger") == "change" and
                len(st["backups"]) == 2,
                "once confirmed, a backup after the change",
                json.dumps(newest)):
    print(sh("systemctl status --no-pager f-backup-change.path "
             "'f-backup@change.service' 2>&1; journalctl --no-pager -n 40 "
             "-u f-backup-change.path -u 'f-backup@change.service' -t "
             "f-backup", check=False).stdout)
  c.that("18082" in sh(f"cat /var/lib/f/backups/{newest.get('id')}"
                       ".f-backup", check=False).stdout,
         "and it holds the confirmed policy")
  # One that runs out puts the policy back: nothing new is kept.
  now = sh("cat /etc/f/rules.fw").stdout
  web.post("/policy/editor/save",
           {"text": now.replace("18082", "18083", 1)})
  web.get("/policy/review")
  web.post("/policy/apply", {"minutes": 1})
  print("       (waiting 80 s for fd's deadline)")
  time.sleep(80)
  st = _wait_backups(sh, 3, 30)
  c.that(len(st.get("backups", [])) == 2,
         "a change that was rolled back takes no backup",
         json.dumps([b["trigger"] for b in st.get("backups", [])]))
  web.post("/policy/discard", {})
  print("done")
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  return 0 if not c.failed else 1

HIST_ADMIN = "hist-admin"
HIST_OTHER = "hist-other"
GIT_NAME = "f-bak-git"

def _log(sh, n=20):
  """f-history's log in the guest."""
  try:
    return json.loads(sh(f"f-history log --limit {n}",
                         check=False).stdout).get("commits", [])
  except ValueError:
    return []

def _wait_commits(sh, n, limit):
  """Wait for `n` commits; the log."""
  end = time.time() + limit
  got = []
  while time.time() < end:
    got = _log(sh)
    if len(got) >= n:
      return got
    time.sleep(3)
  return got

def history(state, args, ssh_port, console_port):
  """The history walk; 0 when every check held."""
  sys.path.insert(0, str(HERE))
  import git_server  # pylint: disable=import-outside-toplevel

  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  fingerprints = git_server.up(GIT_NAME, args.git_port)
  console_vm.boot(state, ssh_port, console_port)
  console_vm.install(state, ssh_port, args.deb, "new.deb")
  c.that(sh("command -v git && command -v ssh", check=False).returncode
         == 0, "git and ssh came with the package (Recommends)")
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  c.that(done.returncode == 0, "installed and provisioned",
         done.stdout[-300:])
  passwords = {}
  for user in (HIST_ADMIN, HIST_OTHER):
    passwords[user] = secrets.token_urlsafe(18)
    sh(f"einheit-f set ui user {user} role admin", check=False,
       stdin=passwords[user] + "\n" + passwords[user] + "\n")
  # The import: f-confd's start recorded the configuration as it was.
  sh("systemctl restart f-confd")
  log = _wait_commits(sh, 1, 60)
  c.that(len(log) == 1 and log[0]["author"] == "the box",
         "the configuration was imported as the first commit",
         json.dumps(log)[:300])
  c.that(sh("stat -c '%a %U' /var/lib/f/config.git /var/lib/f/history")
         .stdout.split() == ["700", "root", "700", "root"],
         "the repository and its state are root's alone")
  tree = sh("git --git-dir=/var/lib/f/config.git ls-tree -r --name-only "
            "HEAD").stdout.split()
  c.that("system.yaml" in tree and "policy/rules.fw" in tree and
         not any("ui-users" in t or "tls" in t for t in tree),
         "it holds the configuration and no account or key", str(tree))
  web = _console_back(console_port, passwords[HIST_ADMIN], user=HIST_ADMIN)
  other = _console_back(console_port, passwords[HIST_OTHER],
                        user=HIST_OTHER)
  if not c.that(web is not None and other is not None,
                "both admins log in"):
    return 1

  print("the remote, from the console")
  url = f"ssh://git@10.0.2.2:{args.git_port}/srv/git/config.git"
  status, said = web.post("/settings/history/remote",
                          {"url": url, "branch": "gw-walk"})
  c.that(status == 200 and said.get("ok"), "the remote is saved",
         str(said)[:200])
  _, page, _ = web.get("/settings/history")
  key = re.search(r"(ssh-ed25519 [A-Za-z0-9+/=]+ f-history@[^<\s]+)", page)
  if not c.that(key is not None, "the page shows the box's deploy key"):
    return 1
  git_server.key(GIT_NAME, key.group(1))

  def applied(session, comment="", minutes=5):
    """Review, apply with a window and confirm the candidate."""
    session.get("/policy/review")
    status, out = session.post("/policy/apply",
                               {"minutes": minutes, "comment": comment})
    time.sleep(2)
    status2, _ = session.post("/policy/confirm", {})
    return status == 200 and status2 == 200 and "error" not in out

  def tree():
    """The policy's paths in the history's newest commit."""
    return sorted(p for p in sh(
        "git --git-dir=/var/lib/f/config.git ls-tree -r --name-only HEAD"
    ).stdout.split() if p.startswith("policy/") and p.endswith(".fw"))

  base = 1
  if sh("test -d /etc/f/policy && echo dir", check=False).stdout.strip():
    print("join the directory policy from the console")
    web.post("/policy/join", {})
    c.that(applied(web, "one file for the walk"), "the join is confirmed")
    log = _wait_commits(sh, 2, 90)
    c.that(len(log) == 2 and tree() == ["policy/rules.fw"],
           "the join is one commit: the files go, rules.fw comes",
           json.dumps(log[:1]) + str(tree()))
    base = 2

  print("two changes from the console, one from the CLI")
  rules = sh("cat /etc/f/rules.fw").stdout
  anchor = "@xdp(lan)\n"

  def console_change(session, text, comment):
    session.post("/policy/editor/save", {"text": text})
    return applied(session, comment)

  ok = console_change(web, rules.replace(anchor, anchor + walk.RULE + "\n",
                                         1), "open 18080 for the walk")
  c.that(ok, f"{HIST_ADMIN} applies and confirms a policy change")
  log = _wait_commits(sh, base + 1, 90)
  c.that(len(log) >= base + 1 and log[0]["author"] == HIST_ADMIN and
         log[0]["email"] == f"{HIST_ADMIN}@{sh('hostname').stdout.strip()}",
         "it is a commit by its author, at this box", json.dumps(log[:1]))
  now = sh("cat /etc/f/rules.fw").stdout
  ok = console_change(other, now.replace("18080", "18081", 1),
                      "move it to 18081")
  c.that(ok, f"{HIST_OTHER} applies and confirms another")
  log = _wait_commits(sh, base + 2, 90)
  c.that(len(log) >= base + 2 and log[0]["author"] == HIST_OTHER and
         log[0]["subject"] == "move it to 18081",
         "a commit by the second author, the comment its subject",
         json.dumps(log[:1]))
  out = sh("einheit-f set dns lan 9.9.9.9 2>&1", check=False)
  time.sleep(2)
  out = sh("einheit-f confirm system 2>&1", check=False)
  log = _wait_commits(sh, base + 3, 120)
  c.that(len(log) >= base + 3 and log[0]["author"] == "root" and
         "system.yaml" in log[0]["files"],
         "the CLI's system change is a commit by root",
         json.dumps(log[:1]) + out.stdout[-200:])
  dns_commit = log[0]["sha"]
  print("a change that runs out")
  now = sh("cat /etc/f/rules.fw").stdout
  web.post("/policy/editor/save", {"text": now.replace("18081", "18089", 1)})
  web.get("/policy/review")
  web.post("/policy/apply", {"minutes": 1})
  print("       (waiting 80 s for fd's deadline)")
  time.sleep(90)
  c.that(len(_log(sh)) == base + 3, "a change rolled back is no commit")
  web.post("/policy/discard", {})

  print("split from the console")
  web.post("/policy/split", {})
  c.that(applied(web, "a file per zone"), "the split is confirmed")
  log = _wait_commits(sh, base + 4, 90)
  files = tree()
  c.that(len(log) == base + 4 and log[0]["subject"] == "a file per zone" and
         log[0]["author"] == HIST_ADMIN and "policy/main.fw" in files and
         any(f.startswith("policy/zones/") for f in files) and
         "policy/rules.fw" not in files,
         "the split is one commit: rules.fw goes, main.fw and the zone "
         "files come", json.dumps(log[:1]) + str(files))
  total = base + 4

  print("pushed")
  end = time.time() + 120
  landed = []
  while time.time() < end:
    landed = git_server.log(GIT_NAME, "config.git", "gw-walk",
                            "%an|%s")
    if len(landed) >= total:
      break
    sh("systemctl start f-history-push.service", check=False)
    time.sleep(5)
  c.that(len(landed) == total and landed[2].startswith(f"{HIST_OTHER}|") and
         landed[3].startswith(f"{HIST_ADMIN}|"),
         f"the {total} commits are on the server's gw-walk branch",
         json.dumps(landed))
  _, page, _ = web.get("/settings/history")
  pinned = re.findall(r"SHA256:[A-Za-z0-9+/]+", page)
  c.that(pinned and any(p in " ".join(fingerprints) for p in pinned),
         "the host key pinned is the server's, shown for comparison",
         str(pinned))
  c.that("up to date" in page, "the push is up to date")

  print("restore the first commit")
  first = _log(sh)[-1]
  _, shown, _ = web.get(f"/settings/history/{dns_commit}")
  c.that("system.yaml" in shown and "9.9.9.9" in shown,
         "a commit's page shows its diff")
  status, staged = web.post(f"/settings/history/{first['sha']}/restore",
                            {})
  c.that(status == 200 and staged.get("staged", {}).get("policy") and
         staged.get("staged", {}).get("system"),
         "the first commit is staged into the admin's candidates",
         str(staged)[:300])
  live = sh("cat /etc/f/policy/zones/*.fw /etc/f/rules.fw 2>/dev/null",
            check=False).stdout
  c.that("18081" in live, "and nothing is applied")
  _, review, _ = web.get("/policy/review")
  c.that("18081" in review, "the policy review shows the way back")
  web.post("/policy/discard", {})
  git_server.down(GIT_NAME)
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  return 0 if not c.failed else 1

def owner(state, args, ssh_port, console_port):
  """A guest left running for somebody to try the update on: OLD
  installed and provisioned as the walk's box, f's source pointing at
  the repository (which holds a newer version), an admin whose password
  is in `--password-file`, nothing checked and nothing pending. No
  lifetime: `console_vm.py down --state STATE` stops it."""
  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  console_vm.boot(state, ssh_port, console_port, lifetime=0)
  console_vm.install(state, ssh_port, args.deb, "old.deb")
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  c.that(done.returncode == 0, "installed and provisioned",
         done.stdout[-300:])
  password = args.password_file.read_text().strip()
  sh(f"einheit-f set ui user {args.admin} role admin", check=False,
     stdin=password + "\n" + password + "\n")
  sh(f"printf 'repository: {args.repo_url}\\n' > /etc/f/update.yaml")
  web = _console_back(console_port, password, user=args.admin)
  c.that(web is not None, f"{args.admin} logs in over HTTPS")
  ok = sh(f"curl -fsS -o /dev/null {args.repo_url}/dists/stable/InRelease"
          " && echo yes", check=False).stdout.strip()
  c.that(ok == "yes", "the guest reaches the repository")
  c.that(sh("fctl status").stdout.replace(" ", "").find(
      '"policy_unconfirmed":false') >= 0, "nothing is pending")
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  return 0 if not c.failed else 1

POLICY_DIR = "/etc/f/policy"

def policydir(state, deb, ssh_port, console_port):
  """A box from the package whose policy is a directory: two zone files
  changed from the console and one from the CLI, each confirmed, and
  one change left to revert by itself. 0 when every check held."""
  c = walk.Checks()

  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)

  console_vm.boot(state, ssh_port, console_port)
  print("\n".join(console_vm.install(state, ssh_port, deb)
                  .strip().splitlines()[-2:]))
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  # An appliance image: the policy firstboot writes is a directory.
  sh("touch /usr/share/f/appliance-image")
  provisioned = sh("/usr/share/f/firstboot.py --non-interactive "
                   "--provision -", check=False,
                   stdin=console_vm.provision_document(wan, lan))
  print("\n".join(line for line in provisioned.stdout.splitlines()
                  if "policy" in line or "compile" in line))
  c.that(provisioned.returncode == 0, "firstboot provisioned the box",
         provisioned.stdout[-400:])

  print("the policy as firstboot wrote it")
  files = sh(f"cd {POLICY_DIR} && find . -name '*.fw' | sort").stdout.split()
  c.that(files == ["./main.fw", "./zones/lan.fw", "./zones/wan.fw"],
         "main.fw and one file per zone", " ".join(files))
  c.that(sh("test -e /etc/f/rules.fw && echo yes || echo no").stdout.strip()
         == "no", "and no rules.fw beside it")
  c.that(f"source: {POLICY_DIR}" in sh("cat /etc/f/fd.yaml").stdout,
         "fd.yaml's watch.source is the directory")
  status = sh("fctl status").stdout.replace(" ", "")
  c.that('"policy_form":"directory"' in status and
         f'"autoreload_source":"{POLICY_DIR}"' in status,
         "fd runs the directory", status[:200])
  shown = sh("einheit-f show files 2>&1").stdout
  c.that(shown.find("main.fw") < shown.find("zones/wan.fw") <
         shown.find("zones/lan.fw") and shown.find("main.fw") >= 0,
         "einheit-f lists the files in the order they are compiled",
         shown[-300:])
  loaded = sh("einheit-f show policy 2>&1").stdout
  c.that("is the policy that is loaded" in loaded,
         "and says the directory on disk is the policy that is loaded",
         loaded[-300:])

  print("first run, then two zone files from the console")
  walk.listening(c, sh, state, console_port)
  password = secrets.token_urlsafe(18)
  web = walk.Console(f"https://127.0.0.1:{console_port}", walk._unverified())
  if not walk.first_run(c, web, sh, state, password):
    return 1
  status, cand, _ = web.get("/policy/editor")
  c.that(status == 200 and 'data-file' in cand, "the editor opens")
  main_before = sh(f"cat {POLICY_DIR}/main.fw").stdout
  wan_text = sh(f"cat {POLICY_DIR}/zones/wan.fw").stdout
  lan_text = sh(f"cat {POLICY_DIR}/zones/lan.fw").stdout
  rule_wan = "allow if pkt.proto == tcp and pkt.dst_port == 18081"
  anchor = "@xdp(lan)\n"
  for name, text in (("zones/lan.fw",
                      lan_text.replace(anchor, anchor + walk.RULE + "\n",
                                       1)),
                     ("zones/wan.fw",
                      wan_text.replace("@xdp(wan)\n",
                                       "@xdp(wan)\n" + rule_wan + "\n",
                                       1))):
    status, saved = web.post("/policy/editor/save",
                             {"file": name, "text": text})
    c.that(status == 200 and saved.get("ok") and
           saved.get("check", {}).get("ok"),
           f"{name} saved into the candidate, and it compiles",
           str(saved)[:300])
  status, page, _ = web.get("/policy/review")
  c.that('data-file="zones/lan.fw"' in page and
         'data-file="zones/wan.fw"' in page and
         'data-file="main.fw"' not in page,
         "the review's diff is the two zone files")
  status, applied = web.post("/policy/apply", {"minutes": 5})
  c.that(status == 200 and "error" not in applied,
         "applied with a window", str(applied)[:200])
  c.that(walk.RULE in sh(f"cat {POLICY_DIR}/zones/lan.fw").stdout and
         rule_wan in sh(f"cat {POLICY_DIR}/zones/wan.fw").stdout and
         sh(f"cat {POLICY_DIR}/main.fw").stdout == main_before,
         "fd wrote the two zone files and left main.fw as it was")
  status, confirmed = web.post("/policy/confirm", {})
  c.that(status == 200 and "error" not in confirmed, "confirmed",
         str(confirmed)[:200])

  print("one zone file from the CLI")
  cli_rule = "drop if pkt.proto == udp and pkt.dst_port in 6000..6010"
  out = sh(f"einheit-f insert rule wan at 1 '{cli_rule}' 2>&1",
           check=False)
  c.that(out.returncode == 0 and "NOT CONFIRMED" in out.stdout.upper(),
         "einheit-f insert rule applies it with a window",
         out.stdout[-300:])
  c.that(cli_rule in sh(f"cat {POLICY_DIR}/zones/wan.fw").stdout and
         walk.RULE in sh(f"cat {POLICY_DIR}/zones/lan.fw").stdout,
         "into zones/wan.fw, the console's rules still where they were")
  out = sh("einheit-f confirm 2>&1", check=False)
  c.that(out.returncode == 0, "confirmed from the CLI", out.stdout[-200:])
  shown = sh("einheit-f show policy wan 2>&1").stdout
  c.that("zones/wan.fw" in shown and "6000..6010" in shown,
         "show policy shows the rule in its file", shown[-300:])

  print("a change left to revert by itself")
  # The console learns of the CLI's confirm from fd's status, on its
  # next sample.
  for _ in range(30):
    _, page, _ = web.get("/policy/review")
    if "another change is live" not in page:
      break
    time.sleep(1)
  lan_kept = sh(f"cat {POLICY_DIR}/zones/lan.fw").stdout
  status, saved = web.post(
      "/policy/editor/save",
      {"file": "zones/lan.fw",
       "text": lan_kept.replace(walk.RULE + "\n", "", 1)})
  web.get("/policy/review")
  status, applied = web.post("/policy/apply", {"minutes": 1})
  c.that(status == 200 and "error" not in applied,
         "a change to zones/lan.fw applied for one minute",
         str(applied)[:200])
  c.that(walk.RULE not in sh(f"cat {POLICY_DIR}/zones/lan.fw").stdout,
         "it is live")
  print("       (waiting 70 s for fd's deadline)")
  time.sleep(70)
  c.that(sh(f"cat {POLICY_DIR}/zones/lan.fw").stdout == lan_kept,
         "not confirmed: fd put zones/lan.fw back by itself")
  status = sh("fctl status").stdout.replace(" ", "")
  c.that('"policy_unconfirmed":false' in status and
         '"policy_form":"directory"' in status,
         "nothing waits, and the policy is still the directory")
  last = sh("journalctl -u fd --no-pager -n 40 2>&1").stdout
  c.that("never confirmed" in last, "fd's journal says it reverted",
         last[-300:])
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  for what in c.failed:
    print(f"  failed: {what}")

SSH_ADMIN = "ana"
SSH_OPERATOR = "bo"

def _user_ssh(state, port, key, user, command, extra=(), timeout=60):
  """`ssh <user>@guest <command>` with this run's key for `user` only:
  never an agent, never another identity."""
  argv = ["ssh", "-i", str(key), "-p", str(port),
          "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
          "-o", "StrictHostKeyChecking=no",
          # A new guest each run, with new host keys: the host keys
          # are checked by their own step (_fingerprints_seen).
          "-o", "UserKnownHostsFile=/dev/null",
          "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
          "-o", "LogLevel=ERROR", *extra, f"{user}@127.0.0.1"]
  try:
    return subprocess.run(argv + list(command), capture_output=True,
                          text=True, timeout=timeout, check=False)
  except subprocess.TimeoutExpired:
    return subprocess.CompletedProcess(argv, 124, "", "timed out")

def _fingerprints_seen(state, port):
  """The SHA-256 fingerprints an SSH client is shown on `port`."""
  scan = subprocess.run(["ssh-keyscan", "-p", str(port), "127.0.0.1"],
                        capture_output=True, text=True, timeout=30,
                        check=False).stdout
  path = state / "keyscan"
  path.write_text(scan)
  listed = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f",
                           str(path)], capture_output=True, text=True,
                          check=False).stdout
  return {line.split()[1] for line in listed.splitlines()
          if len(line.split()) > 1}

def _wait(what, limit=240, step=3):
  """Call `what` until it is true; whether it became so."""
  end = time.time() + limit
  while time.time() < end:
    if what():
      return True
    time.sleep(step)
  return what()

def ssh(state, args, ssh_port, console_port):
  """The SSH walk; 0 when every check held."""
  alt = args.alt_port

  def sh(script, check=True, stdin=None, port=None):
    return console_vm.guest(state, port or ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  keys = state / "user-keys"
  keys.mkdir(exist_ok=True)
  for name, kind in ((SSH_ADMIN, ["-t", "ed25519"]),
                     (SSH_OPERATOR, ["-t", "ecdsa", "-b", "256"])):
    if not (keys / name).exists():
      console_vm.run(["ssh-keygen", "-q", "-N", "", "-C", f"{name}@walk",
                      "-f", keys / name] + kind)
  console_vm.boot(state, ssh_port, console_port, extra_fwd=[(alt, 2222)])
  console_vm.install(state, ssh_port, args.deb)
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  c.that(done.returncode == 0, "installed and provisioned",
         done.stdout[-300:])
  password = secrets.token_urlsafe(12)
  for user, role in ((SSH_ADMIN, "admin"), (SSH_OPERATOR, "operator")):
    sh(f"einheit-f set ui user {user} role {role}",
       stdin=password + "\n" + password + "\n")
  # A short window, so that the walk can let one run out.
  sh("einheit-f set change-rule confirm-default 2")
  before = sh("einheit-f --format json show ssh").stdout
  c.that("f writes nothing for sshd" in before,
         "before: f does not run sshd", before[:300])

  print("ssh: keys added in the console")
  ana = _console_back(console_port, password, user=SSH_ADMIN)
  bo = _console_back(console_port, password, user=SSH_OPERATOR)
  c.that(ana is not None and bo is not None, "both log in over HTTPS")
  status, got = ana.post("/settings/ssh/keys", {
      "op": "add", "keys": (keys / f"{SSH_ADMIN}.pub").read_text()})
  c.that(status == 200 and got.get("ok"), "the admin adds her key", got)
  status, got = bo.post("/settings/ssh/keys", {
      "op": "add", "keys": (keys / f"{SSH_OPERATOR}.pub").read_text()})
  c.that(status == 200 and got.get("ok"), "the operator adds his", got)
  status, got = bo.post("/settings/ssh/keys", {
      "op": "add", "who": SSH_ADMIN,
      "keys": (keys / f"{SSH_OPERATOR}.pub").read_text()})
  c.that(status == 403, "but not to the admin's list", got)
  status, got = ana.post("/settings/ssh/keys", {
      "op": "add", "keys": (keys / SSH_ADMIN).read_text()})
  c.that(status != 200 and "private key" in str(got),
         "a private key is refused as one", got)
  c.that("PRIVATE" not in sh("cat /etc/f/ssh/keys.json").stdout,
         "and is not kept")

  print("ssh: sshd handed to f from the console, with a window")
  status, got = bo.post("/settings/ssh", {"enabled": "on"})
  c.that(status == 403, "an operator may not change sshd", got)
  status, got = ana.post("/settings/ssh", {"enabled": "on", "port": "22"})
  c.that(status == 200 and got.get("next") == "/network/review",
         "the admin stages it", got)
  ana.get("/network/review")
  status, got = ana.post("/network/apply", {"minutes": 2, "ack": "yes",
                                            "comment": "ssh by f"})
  c.that(status == 200 and got.get("ok"), "and applies it", got)
  status, got = ana.post("/network/confirm", {})
  c.that(status == 200 and got.get("ok"), "and confirms it", got)
  dropin = sh("stat -c '%U %a' /etc/ssh/sshd_config.d/10-f.conf; "
              "sshd -T | grep -E '^(allowgroups|passwordauthentication|"
              "permitrootlogin|port) '", check=False).stdout
  c.that("root 644" in dropin and "allowgroups f-admin" in dropin and
         "permitrootlogin without-password" in dropin,
         "the drop-in is root's, 0644, and sshd reads it", dropin)
  accounts = sh(f"getent passwd {SSH_ADMIN} {SSH_OPERATOR}; "
                f"id {SSH_ADMIN}; id {SSH_OPERATOR}; "
                f"stat -c '%U %a %n' /etc/f/ssh/authorized_keys/*",
                check=False).stdout
  c.that(f"{SSH_ADMIN}:" in accounts and "/usr/bin/einheit-f" in accounts
         and "(f-admin)" in accounts and "(f-operator)" in accounts and
         f"root 644 /etc/f/ssh/authorized_keys/{SSH_ADMIN}" in accounts,
         "each has an account in their role's group, with the CLI as its "
         "shell, and a key file only root writes", accounts)

  print("ssh: each signs in with their own role")
  r = _user_ssh(state, ssh_port, keys / SSH_ADMIN, SSH_ADMIN,
                ["einheit-f", "show", "status"])
  c.that(r.returncode == 0 and "forwarding" in r.stdout,
         "the admin runs `einheit-f show status` over SSH",
         r.stdout[-200:] + r.stderr[-200:])
  r = _user_ssh(state, ssh_port, keys / SSH_OPERATOR, SSH_OPERATOR,
                ["show", "status"])
  c.that(r.returncode == 0, "so does the operator",
         r.stdout[-200:] + r.stderr[-200:])
  r = _user_ssh(state, ssh_port, keys / SSH_OPERATOR, SSH_OPERATOR,
                ["set", "ssh", "port", "2200"])
  c.that(r.returncode != 0 and "requires admin role" in r.stdout + r.stderr,
         "the operator's `set ssh` is refused for his role",
         r.stdout[-200:] + r.stderr[-200:])
  r = _user_ssh(state, ssh_port, keys / SSH_OPERATOR, SSH_OPERATOR,
                ["show", "ui", "users"])
  c.that(r.returncode != 0 and "requires admin role" in r.stdout + r.stderr,
         "and so is `show ui users`", r.stdout[-200:] + r.stderr[-200:])
  r = _user_ssh(state, ssh_port, keys / SSH_ADMIN, SSH_ADMIN,
                ["show", "ui", "users"])
  c.that("requires admin role" not in r.stdout + r.stderr,
         "which the admin's role passes", r.stdout[-200:] + r.stderr[-200:])
  # -W opens the forwarded channel at once: refused, or a TLS byte.
  r = _user_ssh(state, ssh_port, keys / SSH_OPERATOR, SSH_OPERATOR, [],
                extra=["-W", "127.0.0.1:443"], timeout=10)
  c.that(r.returncode == 255 and "forwarding failed" in r.stderr,
         "the operator forwards nothing", r.stderr[-200:])

  print("ssh: the host keys")
  seen = _fingerprints_seen(state, ssh_port)
  shown = sh("einheit-f --format json show ssh").stdout
  notice = sh("einheit-f --width 80 show setup-code").stdout
  status, page, _ = ana.get("/settings")
  c.that(len(seen) >= 2 and all(fp in shown and fp in page and fp in notice
                                for fp in seen),
         "every fingerprint the client is shown is in `show ssh`, Settings "
         "and the local console's notice", sorted(seen))

  print("ssh: passwords off")
  r = sh("einheit-f set ssh password off && einheit-f confirm system",
         check=False)
  c.that(r.returncode == 0, "set and confirmed", r.stdout[-300:])
  r = _user_ssh(state, ssh_port, keys / SSH_ADMIN, SSH_ADMIN, ["true"],
                extra=["-o", "PubkeyAuthentication=no",
                       "-o", "PreferredAuthentications=password,"
                       "keyboard-interactive"])
  c.that(r.returncode != 0 and "Permission denied (publickey)" in r.stderr,
         "sshd offers keys alone", r.stderr[-200:])

  print("ssh: the port, moved and left to go back by itself")
  r = sh("einheit-f set rule wan allow tcp 2222 && einheit-f confirm",
         check=False)
  c.that(r.returncode == 0, "the policy admits 2222 on the uplink first",
         r.stdout[-300:])
  r = sh("einheit-f set ssh port 2222", check=False)
  c.that(r.returncode == 0, "the port is set, with a two-minute window",
         r.stdout[-300:])
  moved = _wait(lambda: _user_ssh(state, alt, keys / SSH_ADMIN, SSH_ADMIN,
                                  ["show", "status"]).returncode == 0, 60)
  c.that(moved, "the admin signs in on 2222")
  old = _user_ssh(state, ssh_port, keys / SSH_ADMIN, SSH_ADMIN,
                  ["show", "status"])
  c.that(old.returncode != 0, "and no longer on 22")
  started = time.time()
  back = _wait(lambda: _user_ssh(state, ssh_port, keys / SSH_ADMIN,
                                 SSH_ADMIN,
                                 ["show", "status"]).returncode == 0, 300, 5)
  c.that(back, f"nobody confirmed: SSH is back on 22 by itself, after "
               f"{time.time() - started:.0f} s")
  gone = _user_ssh(state, alt, keys / SSH_ADMIN, SSH_ADMIN, ["true"])
  c.that(gone.returncode != 0, "and 2222 is closed again")
  c.that("Port 22\n" in sh("cat /etc/ssh/sshd_config.d/10-f.conf").stdout,
         "the drop-in says 22")

  print("ssh: turned off, and back by itself")
  # Nobody confirms, and the way back starts an sshd that was stopped:
  # its drop-in is checked with the privilege separation directory
  # sshd's own unit would have made.
  r = sh("einheit-f set ssh enabled off", check=False)
  c.that(r.returncode == 0, "SSH is turned off, with a window",
         r.stdout + r.stderr)
  off = _wait(lambda: _user_ssh(state, ssh_port, keys / SSH_ADMIN,
                                SSH_ADMIN, ["true"]).returncode != 0, 60, 2)
  c.that(off, "nobody signs in while it is off")
  started = time.time()
  back = _wait(lambda: _user_ssh(state, ssh_port, keys / SSH_ADMIN,
                                 SSH_ADMIN,
                                 ["show", "status"]).returncode == 0, 300, 5)
  c.that(back, f"unconfirmed, SSH is on again by itself, after "
               f"{time.time() - started:.0f} s")
  print("ssh: a demoted operator")
  sh(f"einheit-f set ui user {SSH_OPERATOR} role viewer",
     stdin=password + "\n" + password + "\n")
  removed = _wait(lambda: sh(f"getent passwd {SSH_OPERATOR}",
                             check=False).returncode != 0, 30, 1)
  c.that(removed, "a viewer has no account any more")
  r = _user_ssh(state, ssh_port, keys / SSH_OPERATOR, SSH_OPERATOR,
                ["show", "status"])
  c.that(r.returncode != 0, "and signs in no more")
  log = sh("journalctl -u f-confd -u f-ssh-sync --no-pager",
           check=False).stdout
  c.that(f"ssh key added to {SSH_ADMIN} by {SSH_ADMIN}" in log and
         "BEGIN OPENSSH" not in log and "AAAA" not in log,
         "the log says who added which key, and no key's text")
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  return 0 if not c.failed else 1

def main():
  """Parse the command line and run one walk."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("what", choices=["upgrade", "factory", "clash", "update",
                                   "owner", "backups", "history",
                                   "policydir", "ssh", "leftover"])
  ap.add_argument("--state", type=pathlib.Path,
                  default=console_vm.default_state())
  ap.add_argument("--deb", type=pathlib.Path, required=True)
  ap.add_argument("--old-deb", type=pathlib.Path)
  ap.add_argument("--from-deb", type=pathlib.Path,
                  help="for `update`: install and provision this first "
                       "(a version without the updater, such as 0.16.0), "
                       "then --deb over it with apt")
  ap.add_argument("--key-by-hand", action="store_true",
                  help="for `update`: put the test key where the "
                       "package's goes, for packages built without one")
  ap.add_argument("--new-debs", type=pathlib.Path,
                  help="for `update`: what the repository's versions are "
                       "made of, a .deb or a directory of f's packages "
                       "(default: --deb)")
  ap.add_argument("--ssh-port", type=int, required=True)
  ap.add_argument("--console-port", type=int, required=True)
  ap.add_argument("--pool", type=pathlib.Path)
  ap.add_argument("--repo", type=pathlib.Path)
  ap.add_argument("--repo-url")
  ap.add_argument("--key-state", type=pathlib.Path)
  ap.add_argument("--apt-repo-tool", type=pathlib.Path)
  ap.add_argument("--password-file", type=pathlib.Path,
                  help="for `owner`: the admin's password")
  ap.add_argument("--admin", default="admin",
                  help="for `owner`: the admin's name")
  ap.add_argument("--git-port", type=int, default=25311,
                  help="for `history`: the git server's port on loopback")
  ap.add_argument("--alt-port", type=int, default=0,
                  help="for `ssh`: a loopback port forwarded to the "
                       "guest's 2222")
  ap.add_argument("--keep", action="store_true",
                  help="leave the guest running afterwards")
  args = ap.parse_args()
  args.state.mkdir(parents=True, exist_ok=True)
  try:
    if args.what == "upgrade":
      if not args.old_deb:
        sys.exit("--old-deb is required")
      return upgrade(args.state, args.old_deb, args.deb, args.ssh_port,
                     args.console_port)
    if args.what == "owner":
      args.keep = True
      return owner(args.state, args, args.ssh_port, args.console_port)
    if args.what == "history":
      return history(args.state, args, args.ssh_port, args.console_port)
    if args.what == "backups":
      return backups(args.state, args, args.ssh_port, args.console_port)
    if args.what == "update":
      return update(args.state, args, args.ssh_port, args.console_port)
    if args.what == "leftover":
      if not args.new_debs:
        sys.exit("--new-debs is required: the fixed version's packages")
      return leftover(args.state, args, args.ssh_port, args.console_port)
    if args.what == "ssh":
      if not args.alt_port:
        sys.exit("--alt-port is required")
      return ssh(args.state, args, args.ssh_port, args.console_port)
    if args.what == "factory":
      return factory(args.state, args.deb, args.ssh_port, args.console_port)
    if args.what == "policydir":
      return policydir(args.state, args.deb, args.ssh_port,
                       args.console_port)
    return clash(args.state, args.deb, args.ssh_port, args.console_port)
  finally:
    if not args.keep:
      console_vm.down(args.state)

if __name__ == "__main__":
  sys.exit(main())
