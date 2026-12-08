#!/usr/bin/env python3
"""What the packaged console must do on a box with a real systemd,
checked in the guest `console_vm.py up` made.

Everything is asked of the guest itself or of its console over HTTP as
a browser would ask it: the units systemd started, the process systemd
made of the console's unit (its user, its groups, its capabilities,
its system call filter, the file system it sees), then a login, a
policy change and a system change applied through fd and f-confd, each
confirmed once and left to run out once, a backup, and a diagnostic.

`walk()` prints one line per check and returns 0 when every one held.
"""

import http.cookiejar
import json
import re
import secrets
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

import console_vm

ADMIN = "walk-admin"
# What the walk adds to the policy: a rule nothing matches, in the LAN
# zone's block.
RULE = "allow if pkt.proto == tcp and pkt.dst_port == 18080"

class Checks:
  """A tally: one line per check."""

  def __init__(self):
    self.passed = 0
    self.failed = []

  def that(self, ok, what, detail=""):
    """Record one check."""
    if ok:
      self.passed += 1
      print(f"  ok   {what}")
    else:
      self.failed.append(what)
      print(f"  FAIL {what}" + (f": {detail}" if detail else ""))
    return ok

class Console:
  """An HTTP session with the console, as a browser holds one."""

  def __init__(self, url, context=None):
    self.url = url
    self.jar = http.cookiejar.CookieJar()
    handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
    if context is not None:
      handlers.append(urllib.request.HTTPSHandler(context=context))
    self.opener = urllib.request.build_opener(*handlers)
    self.csrf = ""

  def get(self, path):
    """GET a page; (status, text, headers)."""
    try:
      with self.opener.open(self.url + path, timeout=40) as r:
        text = r.read().decode("utf-8", "replace")
        status, headers = r.status, r.headers
    except urllib.error.HTTPError as e:
      return e.code, e.read().decode("utf-8", "replace"), e.headers
    token = re.search(r'<meta name="csrf-token" content="([^"]*)"', text)
    if token:
      self.csrf = token.group(1)
    return status, text, headers

  def post(self, path, body):
    """POST JSON as a page's script does; (status, parsed reply)."""
    req = urllib.request.Request(
        self.url + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "X-CSRF-Token": self.csrf, "Origin": self.url})
    try:
      with self.opener.open(req, timeout=90) as r:
        status, text = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
      status, text = e.code, e.read().decode("utf-8", "replace")
    try:
      return status, json.loads(text)
    except ValueError:
      return status, {"raw": text[:300]}

  def login(self, user, password):
    """Log in through the form; True when the console let us in."""
    _, page, _ = self.get("/login")
    token = re.search(r'name="csrf" value="([^"]*)"', page)
    if not token:
      return False
    form = urllib.parse.urlencode({
        "user": user, "password": password, "next": "/",
        "csrf": token.group(1)}).encode()
    req = urllib.request.Request(self.url + "/login", data=form,
                                 headers={"Origin": self.url})
    try:
      self.opener.open(req, timeout=20).read()
    except urllib.error.HTTPError:
      return False
    status, page, _ = self.get("/")
    return status == 200 and 'name="csrf-token"' in page

def units_and_process(c, sh):
  """What systemd started, and what it made of the console's unit."""
  for unit in ("fd.service", "f-confd.service", "einheit-f-ui.service"):
    state = sh(f"systemctl is-active {unit}", check=False).stdout.strip()
    c.that(state == "active", f"{unit} is active", state)
  failed = sh("systemctl --failed --no-legend --plain | awk '{print $1}'",
              check=False).stdout.split()
  ours = [u for u in failed if u.startswith(("f", "einheit"))]
  c.that(not ours, "no unit of f is failed", " ".join(ours))
  pid = sh("systemctl show -p MainPID --value einheit-f-ui").stdout.strip()
  status = sh(f"cat /proc/{pid}/status").stdout
  field = dict(line.split(":", 1) for line in status.splitlines()
               if ":" in line)
  uid = sh("id -u www-data").stdout.strip()
  gid = sh("getent group f-control | cut -d: -f3").stdout.strip()
  c.that(field["Uid"].split() == [uid] * 4, "the console runs as www-data",
         field["Uid"])
  # systemd lists the primary group among them too.
  c.that(set(field["Groups"].split()) == {gid, uid} or
         field["Groups"].split() == [gid],
         "its groups are www-data's own and f-control, and no other",
         field["Groups"])
  c.that(field["NoNewPrivs"].strip() == "1", "it can gain no privilege")
  # CAP_NET_BIND_SERVICE is bit 10.
  c.that(int(field["CapBnd"], 16) == 1 << 10 and
         int(field["CapEff"], 16) == 1 << 10,
         "its one capability is binding its port",
         f"bounding {field['CapBnd'].strip()}")
  c.that(field["Seccomp"].strip() == "2",
         "systemd's system call filters are on it (which no test "
         "without systemd applies)", field["Seccomp"])
  probe = sh(f"nsenter -t {pid} -m -S {uid} -G {uid} sh -c '"
             "touch /etc/f/probe 2>&1; touch /usr/probe 2>&1; "
             "touch /var/lib/f/ui/probe && echo STATE-OK; "
             "rm -f /var/lib/f/ui/probe'", check=False).stdout
  c.that(probe.count("Read-only file system") == 2 and "STATE-OK" in probe,
         "in its mount namespace /etc/f and /usr are read-only and its "
         "state directory is not", probe.strip())
  socks = sh("stat -c '%n %U:%G %a' /run/f/control.sock "
             "/run/f/confd.sock").stdout
  c.that(socks.count("root:f-control 660") == 2,
         "both control sockets are root:f-control 0660", socks.strip())
  # The gate lines: a service the configuration does not ask for is
  # not started, and systemd says the condition said so.
  for unit in ("f-dnsmasq.service", "f-chrony.service"):
    cond = sh(f"systemctl cat {unit} | grep -c '^ExecCondition=.*f-sysconf "
              "gate'", check=False).stdout.strip()
    c.that(cond == "1", f"{unit} has its ExecCondition gate")
  # fd under its own unit keeps what it is asked to keep.
  level = sh("einheit-f set log level info 2>&1", check=False).stdout
  c.that("NOT persisted" not in level and "cannot write" not in level,
         "fd persists a log level in /etc/f/fd.yaml", level.strip()[-200:])
  sh("einheit-f set change-rule comment on >/dev/null 2>&1", check=False)
  rules = sh("cat /etc/f/change-rules.yaml 2>&1", check=False).stdout
  c.that("comment: on" in rules, "fd writes the change rules file",
         rules.strip()[-200:])
  sh("einheit-f set change-rule comment off >/dev/null 2>&1", check=False)

def policy_change(c, web, sh):
  """A rule added, applied with a window, confirmed; another left to
  run out. The console writes none of it."""
  owner = sh("stat -c '%U:%G %a' /etc/f/rules.fw").stdout.strip()
  before = sh("cat /etc/f/rules.fw").stdout
  c.that(RULE not in before, "the rule is not in the policy yet")
  anchor = "@xdp(lan)\n"
  c.that(anchor in before, "the generated policy has a LAN block")

  def apply(text, minutes):
    status, saved = web.post("/policy/editor/save", {"text": text})
    if not c.that(status == 200 and saved.get("ok") and
                  saved.get("check", {}).get("ok"),
                  "the candidate is saved and compiles", str(saved)[:300]):
      return False
    web.get("/policy/review")
    status, applied = web.post("/policy/apply", {"minutes": minutes})
    return c.that(status == 200 and applied.get("ok", True) and
                  "error" not in applied,
                  f"applied with a {minutes} minute window, through fd",
                  str(applied)[:300])

  if not apply(before.replace(anchor, anchor + RULE + "\n", 1), 1):
    return
  c.that(RULE in sh("cat /etc/f/rules.fw").stdout,
         "fd wrote the policy file (the console may not)")
  c.that(sh("stat -c '%U:%G %a' /etc/f/rules.fw").stdout.strip() == owner,
         "the file kept its owner and mode", owner)
  st = sh("fctl status").stdout
  c.that('"policy_unconfirmed":true' in st.replace(" ", ""),
         "fd holds the window")
  c.that(ADMIN in st, "and names who applied it")
  status, kept = web.post("/policy/confirm", {})
  c.that(status == 200 and "error" not in kept, "confirmed in the console",
         str(kept)[:200])
  c.that('"policy_unconfirmed":false' in
         sh("fctl status").stdout.replace(" ", ""), "fd's window is closed")
  loaded = sh("einheit-f show policy 2>&1 | head -40", check=False).stdout
  c.that("18080" in loaded, "the rule is in the loaded policy")
  # The second change runs out: fd puts the bundle and the file back.
  with_rule = sh("cat /etc/f/rules.fw").stdout
  if not apply(with_rule.replace(RULE + "\n", "", 1), 1):
    return
  c.that(RULE not in sh("cat /etc/f/rules.fw").stdout,
         "the second change is live")
  print("       (waiting 70 s for fd's deadline)")
  time.sleep(70)
  c.that(sh("cat /etc/f/rules.fw").stdout == with_rule,
         "not confirmed: fd put the policy file back by itself")
  c.that('"policy_unconfirmed":false' in
         sh("fctl status").stdout.replace(" ", ""),
         "and its window is closed")
  web.get("/policy/changes")
  _, changes, _ = web.get("/policy/changes")
  c.that("expired" in changes.lower() or "not confirmed" in changes.lower(),
         "the console's change log records the expiry")
  web.post("/policy/discard", {})

def system_change(c, web, sh):
  """A DNS forwarder for the LAN, applied by f-confd with a window:
  reverted by the deadline once, then applied again and confirmed."""
  before = sh("cat /etc/f/system.yaml").stdout
  owner = sh("stat -c '%U:%G %a' /etc/f/system.yaml").stdout.strip()

  def apply(minutes):
    status, edited = web.post("/network/edit", {
        "op": "dns", "zone": "lan", "upstreams": "9.9.9.9"})
    if not c.that(status == 200 and edited.get("ok"),
                  "the DNS forwarder is in the candidate",
                  str(edited)[:300]):
      return False
    web.get("/network/review")
    status, applied = web.post("/network/apply", {"minutes": minutes})
    return c.that(status == 200 and "error" not in applied,
                  f"applied with a {minutes} minute window, through f-confd",
                  str(applied)[:300])

  if not apply(1):
    return
  after = sh("cat /etc/f/system.yaml").stdout
  c.that(after != before and "9.9.9.9" in after,
         "f-confd wrote system.yaml (the console may not)")
  c.that(sh("stat -c '%U:%G %a' /etc/f/system.yaml").stdout.strip() == owner,
         "the file kept its owner and mode", owner)
  c.that(sh("systemctl is-active f-dnsmasq.service",
            check=False).stdout.strip() == "active",
         "f-dnsmasq runs, started by f-confd")
  ran = sh("systemctl show f-dnsmasq.service -p ExecCondition").stdout
  c.that("f-sysconf" in ran and "status=0" in ran,
         "systemd ran its ExecCondition gate, and the gate let it start",
         ran.strip()[-200:])
  print("       (waiting 70 s for f-confd's deadline)")
  time.sleep(70)
  c.that(sh("cat /etc/f/system.yaml").stdout == before,
         "not confirmed: f-confd put system.yaml back by itself")
  c.that(sh("systemctl is-active f-dnsmasq.service",
            check=False).stdout.strip() != "active",
         "and stopped the service the revert no longer asks for")
  web.get("/network/interfaces")
  if not apply(5):
    return
  status, kept = web.post("/network/confirm", {})
  c.that(status == 200 and "error" not in kept, "confirmed in the console",
         str(kept)[:200])
  c.that("9.9.9.9" in sh("cat /etc/f/system.yaml").stdout,
         "the confirmed configuration stays")
  # Nothing is left to confirm: f-confd says so itself.
  status, again = web.post("/network/confirm", {})
  c.that(status != 200 or "error" in again,
         "f-confd's window is closed: a second confirm finds nothing",
         str(again)[:200])

def backup_and_diagnostics(c, web, sh):
  """A backup holds the files as they are; a ping runs as www-data."""
  status, text, headers = web.get("/settings/backup/download")
  c.that(status == 200 and "attachment" in
         (headers.get("Content-Disposition") or ""),
         "a backup downloads", f"status {status}")
  c.that("9.9.9.9" in text and "18080" in text,
         "it holds the system configuration and the policy as they run")
  web.get("/network/diagnostics")
  status, run = web.post("/network/diagnostics/run", {
      "tool": "ping", "target": "127.0.0.1", "count": "2", "wait": "1"})
  if not c.that(status == 200 and run.get("ok"), "a ping is started",
                str(run)[:300]):
    return
  out = {}
  for _ in range(20):
    time.sleep(1)
    _, text, _ = web.get("/network/diagnostics/job?id=" + run["id"])
    out = json.loads(text)
    if out.get("done") or out.get("state") in ("done", "ended"):
      break
  said = json.dumps(out)
  c.that("2 received" in said or "bytes from 127.0.0.1" in said,
         "it ran and was answered (no capability, no setuid)", said[:300])
  status, text, _ = web.get("/network/diagnostics/neighbours")
  c.that(status == 200, "the neighbour table is read")
  journal = sh("journalctl -u einheit-f-ui -u fd -u f-confd --no-pager "
               "| grep -ciE 'password|argon2|\\$2[aby]\\$' || true").stdout
  c.that(journal.strip() == "0", "no secret is in the three journals",
         journal.strip())

def walk(state, ssh_port, console_port):
  """Run every check; 0 when all held."""
  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, ssh_port, script, check=check,
                            stdin=stdin)

  c = Checks()
  print("the guest: " + sh(
      "systemctl --version | head -1; systemd-detect-virt; "
      "dpkg-query -W f-firewall").stdout.replace("\n", "; "))
  print("units, and the console's process")
  units_and_process(c, sh)
  # An account, as the documentation says, with the password on
  # standard input and nowhere else.
  password = secrets.token_urlsafe(18)
  made = sh(f"einheit-f set ui user {ADMIN} role admin", check=False,
            stdin=password + "\n" + password + "\n")
  c.that(made.returncode == 0, "an admin account is made with einheit-f",
         (made.stdout + made.stderr)[-200:])
  # As shipped the console is on the guest's loopback: a tunnel, as
  # the unit's own comment says to reach it.
  tunnel = subprocess.Popen(  # pylint: disable=consider-using-with
      console_vm.ssh_argv(state, ssh_port, [],
                          forward=f"127.0.0.1:{console_port + 1}:"
                                  "127.0.0.1:443"),
      stdin=subprocess.DEVNULL)
  try:
    time.sleep(2)
    web = Console(f"http://127.0.0.1:{console_port + 1}",
                  ssl.create_default_context())
    print("login")
    if c.that(web.login(ADMIN, password), "the admin logs in"):
      print("a policy change, through fd")
      policy_change(c, web, sh)
      print("a system change, through f-confd")
      system_change(c, web, sh)
      print("backup and diagnostics")
      backup_and_diagnostics(c, web, sh)
  finally:
    tunnel.terminate()
    tunnel.wait(timeout=10)
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  for what in c.failed:
    print(f"  failed: {what}")
  return 0 if not c.failed else 1
