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

  console_vm_scenarios.py update --deb OLD --pool DIR --repo DIR
                          --repo-url URL --key-state DIR
                          --apt-repo-tool SITE/tools/apt_repo.py
      The box updating itself from a local APT repository signed with a
      throwaway key (update_test_repo.py), served from this machine's
      loopback and reached through QEMU's user-mode gateway. Install OLD
      (built with the test key as its repository key), provision it,
      point f's source at URL, then four walks: an update refused while
      a policy change waits to be confirmed; an update installed from
      the console, the console back on the LAN over HTTPS with the
      confirm banner, and confirmed; a new version whose fd does not
      start, rolled back by the health check; and one nobody confirms,
      rolled back by its deadline with /etc/f as it was and the policy
      loaded. The firewall's time off the ports is measured as the
      upgrade walk measures it.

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

  console_vm_scenarios.py owner --deb OLD --repo-url URL
                          --password-file FILE [--admin NAME]
      The same box, left running for somebody to try the update on:
      OLD installed and provisioned, f's source pointing at URL, an
      admin with FILE's password, nothing checked or pending, and no
      lifetime (`console_vm.py down --state STATE` stops it).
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
    utr.repack(args.deb, add, args.pool, changes, break_fd)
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

def update(state, args, ssh_port, console_port):
  """The update walks; 0 when every check held."""
  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)
  c = walk.Checks()
  results = {}
  sys.path.insert(0, str(HERE))
  import update_test_repo as utr  # pylint: disable=import-outside-toplevel
  old = utr.run(["dpkg-deb", "-f", args.deb, "Version"]).stdout.strip()
  new, broken, late = "0.17.0-1", "0.17.1-1", "0.17.2-1"
  for deb in pathlib.Path(args.pool).glob("*.deb"):
    deb.unlink()
  pathlib.Path(args.pool).mkdir(parents=True, exist_ok=True)
  utr.run(["cp", args.deb, args.pool])
  _repo(args, add=new, changes="### Added\n\n- **Settings, Updates**: "
        "the box updates itself, with a confirm window.\n\n### Fixed\n\n"
        "- a version made for the update walk")

  console_vm.boot(state, ssh_port, console_port)
  console_vm.install(state, ssh_port, args.deb, "old.deb")
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=console_vm.provision_document(wan, lan))
  c.that(done.returncode == 0, f"{old} is installed and provisioned",
         done.stdout[-300:])
  password = secrets.token_urlsafe(18)
  sh(f"einheit-f set ui user {UPDATE_ADMIN} role admin", check=False,
     stdin=password + "\n" + password + "\n")
  c.that(sh("test -s /usr/share/keyrings/einheit-archive-keyring.asc && "
            "echo yes", check=False).stdout.strip() == "yes",
         "the package carries its repository key")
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

  print(f"{broken}: a new version whose fd does not start")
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

  print("two changes from the console, one from the CLI")
  rules = sh("cat /etc/f/rules.fw").stdout
  anchor = "@xdp(lan)\n"

  def console_change(session, text, comment):
    session.post("/policy/editor/save", {"text": text})
    session.get("/policy/review")
    status, applied = session.post("/policy/apply",
                                   {"minutes": 5, "comment": comment})
    time.sleep(2)
    status2, kept = session.post("/policy/confirm", {})
    return status == 200 and status2 == 200 and "error" not in applied

  ok = console_change(web, rules.replace(anchor, anchor + walk.RULE + "\n",
                                         1), "open 18080 for the walk")
  c.that(ok, f"{HIST_ADMIN} applies and confirms a policy change")
  log = _wait_commits(sh, 2, 90)
  c.that(len(log) >= 2 and log[0]["author"] == HIST_ADMIN and
         log[0]["email"] == f"{HIST_ADMIN}@{sh('hostname').stdout.strip()}",
         "it is a commit by its author, at this box", json.dumps(log[:1]))
  now = sh("cat /etc/f/rules.fw").stdout
  ok = console_change(other, now.replace("18080", "18081", 1),
                      "move it to 18081")
  c.that(ok, f"{HIST_OTHER} applies and confirms another")
  log = _wait_commits(sh, 3, 90)
  c.that(len(log) >= 3 and log[0]["author"] == HIST_OTHER and
         log[0]["subject"] == "move it to 18081",
         "a commit by the second author, the comment its subject",
         json.dumps(log[:1]))
  out = sh("einheit-f set dns lan 9.9.9.9 2>&1", check=False)
  time.sleep(2)
  out = sh("einheit-f confirm system 2>&1", check=False)
  log = _wait_commits(sh, 4, 120)
  c.that(len(log) >= 4 and log[0]["author"] == "root" and
         "system.yaml" in log[0]["files"],
         "the CLI's system change is a commit by root",
         json.dumps(log[:1]) + out.stdout[-200:])
  print("a change that runs out")
  now = sh("cat /etc/f/rules.fw").stdout
  web.post("/policy/editor/save", {"text": now.replace("18081", "18089", 1)})
  web.get("/policy/review")
  web.post("/policy/apply", {"minutes": 1})
  print("       (waiting 80 s for fd's deadline)")
  time.sleep(90)
  c.that(len(_log(sh)) == 4, "a change rolled back is no commit")
  web.post("/policy/discard", {})

  print("pushed")
  end = time.time() + 120
  landed = []
  while time.time() < end:
    landed = git_server.log(GIT_NAME, "config.git", "gw-walk",
                            "%an|%s")
    if len(landed) >= 4:
      break
    sh("systemctl start f-history-push.service", check=False)
    time.sleep(5)
  c.that(len(landed) == 4 and landed[1].startswith(f"{HIST_OTHER}|") and
         landed[2].startswith(f"{HIST_ADMIN}|"),
         "the four commits are on the server's gw-walk branch",
         json.dumps(landed))
  _, page, _ = web.get("/settings/history")
  pinned = re.findall(r"SHA256:[A-Za-z0-9+/]+", page)
  c.that(pinned and any(p in " ".join(fingerprints) for p in pinned),
         "the host key pinned is the server's, shown for comparison",
         str(pinned))
  c.that("up to date" in page, "the push is up to date")

  print("restore the first commit")
  first = _log(sh)[-1]
  _, shown, _ = web.get(f"/settings/history/{log[0]['sha']}")
  c.that("system.yaml" in shown and "9.9.9.9" in shown,
         "a commit's page shows its diff")
  status, staged = web.post(f"/settings/history/{first['sha']}/restore",
                            {})
  c.that(status == 200 and staged.get("staged", {}).get("policy") and
         staged.get("staged", {}).get("system"),
         "the first commit is staged into the admin's candidates",
         str(staged)[:300])
  c.that("18081" in sh("cat /etc/f/rules.fw").stdout,
         "and nothing is applied")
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

def main():
  """Parse the command line and run one walk."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("what", choices=["upgrade", "factory", "clash", "update",
                                   "owner", "backups", "history"])
  ap.add_argument("--state", type=pathlib.Path,
                  default=console_vm.default_state())
  ap.add_argument("--deb", type=pathlib.Path, required=True)
  ap.add_argument("--old-deb", type=pathlib.Path)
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
    if args.what == "factory":
      return factory(args.state, args.deb, args.ssh_port, args.console_port)
    return clash(args.state, args.deb, args.ssh_port, args.console_port)
  finally:
    if not args.keep:
      console_vm.down(args.state)

if __name__ == "__main__":
  sys.exit(main())
