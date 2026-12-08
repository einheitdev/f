#!/usr/bin/env python3
"""What the packaged console must do on a box with a real systemd,
checked in the guest `console_vm.py up` made.

Everything is asked of the guest itself or of its console over HTTP as
a browser on the LAN would ask it: the units systemd started, the
process systemd made of the console's unit (its user, its groups, its
capabilities, its system call filter, the file system it sees), where
it listens and with which certificate, the first-run setup with the
code the box printed on its serial console, then a policy change and
a system change applied through fd and f-confd, each confirmed once
and left to run out once, a backup, a diagnostic, and the user's own
certificate installed through f-confd.

`walk()` prints one line per check and returns 0 when every one held.
"""

import hashlib
import html
import http.cookiejar
import json
import re
import secrets
import ssl
import subprocess
import tempfile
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

  def post_form(self, path, fields):
    """POST a form as a browser does; (status, text, headers)."""
    req = urllib.request.Request(
        self.url + path, data=urllib.parse.urlencode(fields).encode(),
        headers={"Origin": self.url})
    try:
      with self.opener.open(req, timeout=60) as r:
        return r.status, r.read().decode("utf-8", "replace"), r.headers
    except urllib.error.HTTPError as e:
      return e.code, e.read().decode("utf-8", "replace"), e.headers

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
  out = finished_run(web, run["id"])
  said = json.dumps(out)
  c.that("2 received" in said or "bytes from 127.0.0.1" in said,
         "it ran and was answered (no capability, no setuid)", said[:300])
  status, text, _ = web.get("/network/diagnostics/neighbours")
  c.that(status == 200, "the neighbour table is read")
  journal = sh("journalctl -u einheit-f-ui -u fd -u f-confd --no-pager "
               "| grep -ciE 'password|argon2|\\$2[aby]\\$' || true").stdout
  c.that(journal.strip() == "0", "no secret is in the three journals",
         journal.strip())

def finished_run(web, run_id, seconds=120):
  """A run of a network tool once it ended, as the console keeps it:
  {run, state, entries}."""
  out = {}
  for _ in range(seconds):
    time.sleep(1)
    _, text, _ = web.get(f"/network/diagnostics/runs?id={run_id}&from=1")
    out = json.loads(text)
    if out.get("state", {}).get("done"):
      break
  return out

def events(run, kind):
  """The events of one kind in a run."""
  return [e["e"] for e in run.get("entries", [])
          if e.get("type") == "event" and e["e"].get("type") == kind]

def tools(c, web, sh):
  """Network, Diagnostics as shipped: a ping, a DNS query at the box's
  forwarder, an nmap connect scan of the LAN, all as www-data under the
  unit. The LAN is QEMU's own and isolated (restrict=on): nothing here
  leaves the guest, and the DNS name is one the box answers itself."""
  for line in ("set dns lan 10.9.8.3", "confirm",
               f"set dns host router.lab.test {console_vm.LAN_ADDRESS}",
               "confirm"):
    sh(f"einheit-f {line} >/dev/null 2>&1 || true", check=False)
  web.get("/network/diagnostics")
  lan = console_vm.LAN_ADDRESS
  forms = (
      ("ping", {"tool": "ping", "target": lan, "count": "3",
                "interval": "0.2"}),
      ("dns", {"tool": "dns", "name": "router.lab.test",
               "server": "forwarder"}),
      ("scan", {"tool": "scan", "target": "10.9.8.0/28",
                "profile": "ports", "ports": "22,53,443,8081"}))
  got = {}
  for name, form in forms:
    time.sleep(3.2)
    status, run = web.post("/network/diagnostics/run", form)
    if not c.that(status == 200 and run.get("ok"), f"a {name} is started",
                  str(run)[:300]):
      continue
    got[name] = finished_run(web, run["id"])
  ping = got.get("ping", {})
  stats = [e for e in events(ping, "stats") if e.get("final")]
  c.that(stats and stats[-1].get("received") == 3,
         "the ping's view counts three replies, as ping said",
         json.dumps(stats[-1:])[:300])
  dns = events(got.get("dns", {}), "dns")
  c.that(dns and dns[0]["rcode"] == "NOERROR" and
         [r["data"] for r in dns[0]["answer"]] == [lan],
         "dig at the box's forwarder answers its own record",
         json.dumps(dns)[:300])
  hosts = events(got.get("scan", {}), "host")
  box = [h for h in hosts if h.get("addr") == lan]
  ports = sorted(p["port"] for p in (box[0]["ports"] if box else [])
                 if p["state"] == "open")
  c.that(ports == [22, 53, 443],
         "nmap's connect scan finds the box's ssh, DNS and console, and "
         "8081 closed", json.dumps(hosts)[:400])
  raw = " ".join(e.get("t", "") for e in got.get("scan", {})
                 .get("entries", []))
  c.that("-sT" in raw and "443/tcp" in raw,
         "it was a connect scan, unprivileged", raw[:200])

def plain(text):
  """What a terminal shows of `text`: its colour and cursor sequences
  taken out."""
  return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)

def terminal(c, web, sh, url, user=ADMIN):
  """The terminal as shipped: f-terminal.socket starts f-terminal as
  root, which runs einheit-f --locked as the console's user; a change
  made in it is that user's."""
  # pylint: disable-next=import-outside-toplevel
  from websockets.sync.client import connect
  web.get("/")
  cookie = "; ".join(f"{k.name}={k.value}" for k in web.jar)
  ws_url = url.replace("https", "wss", 1) + "/terminal/stream"
  screen = []

  def read_until(sock, needle, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
      try:
        m = sock.recv(timeout=1)
      except TimeoutError:
        continue
      if isinstance(m, bytes):
        screen.append(m[8:].decode("utf-8", "replace"))
      if needle in plain("".join(screen)[-4000:]):
        return True
    return False

  def typed(sock, line, needle):
    mark = len("".join(screen))
    sock.send(json.dumps({"op": "input", "d": line + "\r"}))
    end = time.time() + 40
    while time.time() < end:
      read_until(sock, needle, 2)
      if needle in plain("".join(screen)[mark:]):
        return plain("".join(screen)[mark:])
    return plain("".join(screen)[mark:])

  # A name of this run's own: a record already there would be no change.
  name = f"vmterm-{secrets.token_hex(3)}.lab.test"
  with connect(ws_url, ssl=_unverified(),
               additional_headers={"Cookie": cookie, "Origin": url}) as ws:
    ws.send(json.dumps({"op": "hello", "csrf": web.csrf}))
    ws.send(json.dumps({"op": "open", "cols": 120, "rows": 40}))
    c.that(read_until(ws, f"{user}@f >"),
           "the terminal opens with the console user's prompt",
           "".join(screen)[-300:])
    out = typed(ws, "shell", "@f >")
    c.that("shell escape disabled by --locked" in out,
           "a shell is refused", out[-200:])
    out = typed(ws, f"set dns host {name} 10.9.8.77", "@f >")
    # The console asks f-confd every few seconds, not on every page.
    said = ""
    for _ in range(15):
      _, page, _ = web.get("/")
      line = re.search(r'class="c-pending-text"[^>]*>([^<]*)<', page)
      said = html.unescape(line.group(1)) if line else ""
      if said:
        break
      time.sleep(1)
    c.that(said.startswith(f"{user}'s network change"),
           "the console says the pending change is the console user's",
           said[:120])
    out = typed(ws, "confirm", "@f >")
    c.that(f"system change by {user}" in out,
           "f-confd records it as the console user's", out[-300:])
    pid = sh("pgrep -f '^/usr/bin/einheit-f --locked' | head -1",
             check=False).stdout.strip()
    proc = sh(f"ps -o user= -p {pid}; tr '\\0' '\\n' < /proc/{pid}/environ"
              " | grep -E '^EINHEIT_(USER|ROLE)='", check=False).stdout
    c.that(proc.split()[:1] == ["root"] and
           f"EINHEIT_USER={user}" in proc and "EINHEIT_ROLE=admin" in proc,
           "einheit-f runs as root, told the user and the role by "
           "f-terminal", proc.strip())
    units = sh("systemctl list-units --no-legend 'f-terminal@*' "
               "f-terminal.socket", check=False).stdout
    c.that("f-terminal.socket" in units and "f-terminal@" in units,
           "systemd's socket started one f-terminal for the session",
           units.strip())
    typed(ws, f"no dns host {name}", "@f >")
    typed(ws, "confirm", "@f >")
    ws.send(json.dumps({"op": "close"}))
    time.sleep(2)
  journal = sh("journalctl -t f-terminal --no-pager | tail -5",
               check=False).stdout
  c.that(f"session for {user} (admin)" in journal and "ended after" in
         journal, "f-terminal's journal has the session, with its end",
         journal.strip()[-300:])

def _unverified():
  """A TLS context that checks nothing: the walk compares the
  certificate's fingerprint itself, as the documentation tells a
  person to."""
  context = ssl.create_default_context()
  context.check_hostname = False
  context.verify_mode = ssl.CERT_NONE
  return context

def served_fingerprint(port):
  """SHA-256 of the certificate served on this machine's `port`, as
  `AB:CD:...`."""
  pem = ssl.get_server_certificate(("127.0.0.1", port), timeout=20)
  digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
  return ":".join(digest[i:i + 2] for i in range(0, 64, 2)).upper()

def listening(c, sh, state, console_port):
  """The console is on the LAN's address over HTTPS, and nowhere
  else; the certificate is the one the box says it has."""
  lan = console_vm.LAN_ADDRESS
  for _ in range(30):
    if f"{lan}:443" in sh("ss -Hltn", check=False).stdout:
      break
    time.sleep(1)
  socks = sh("ss -Hltnp | grep einheit-f-ui", check=False).stdout
  where = sorted({line.split()[3] for line in socks.splitlines()})
  c.that(where == [f"{lan}:443", f"{lan}:80"],
         "the console listens on the LAN zone's address, 443 and 80, and "
         "on no other", " ".join(where))
  wan = sh("ip -4 -br addr show | awk '$1 != \"lo\" {print $3}' | "
           "cut -d/ -f1 | grep -v '^10\\.9\\.8\\.'").stdout.split()[0]
  refused = sh(f"curl -sk -m 5 -o /dev/null -w '%{{http_code}}' "
               f"https://{wan}/; echo \" rc=$?\"", check=False).stdout
  c.that("rc=7" in refused,
         f"nothing answers on the uplink's address {wan}", refused.strip())
  key = sh("stat -c '%U:%G %a' /etc/f/tls/console.key").stdout.strip()
  c.that(key == "root:www-data 640", "the key is root:www-data 0640", key)
  shown = sh("einheit-f show setup-code").stdout
  # 32 bytes, printed as two rows of 16.
  halves = re.findall(r"\b((?:[0-9A-F]{2}:){15}[0-9A-F]{2})\b", shown)
  served = served_fingerprint(console_port)
  c.that(":".join(halves) == served,
         "the certificate served on the LAN has the fingerprint `einheit-f "
         "show setup-code` prints", f"served {served}")
  redirect = sh(f"curl -s -m 5 -D - -o /dev/null http://{lan}/policy/rules",
                check=False).stdout
  c.that("308" in redirect.split("\n", 1)[0] and
         f"Location: https://{lan}/policy/rules" in redirect,
         "plain HTTP answers with a redirect to HTTPS and nothing else",
         redirect.strip()[:200])
  serial = (state / "serial.log").read_text(errors="replace")
  code = re.search(r"\b([A-Z2-9]{5}(?:-[A-Z2-9]{5}){3})\b", shown)
  c.that(code is not None and code.group(1) in serial,
         "the setup code is on the box's serial console")
  c.that(len(halves) == 2 and all(h in serial for h in halves),
         "and the certificate's fingerprint with it")
  journal = sh("journalctl --no-pager -b | grep -c -- "
               f"'{code.group(1) if code else 'no-code'}' || true").stdout
  c.that(journal.strip() == "0", "the setup code is not in the journal",
         journal.strip())
  return served

def first_run(c, web, sh, state, password):
  """While no account exists the console is the setup form and
  nothing else; the code makes the first administrator, once."""
  del state
  status, page, headers = web.get("/policy/rules")
  c.that(status == 503 and 'id="setup-form"' in page and
         "@xdp" not in page,
         "with no account every page is the setup form, and shows "
         "nothing of the firewall", f"status {status}")
  c.that(not headers.get("Strict-Transport-Security"),
         "no HSTS with the self-signed certificate")
  token = re.search(r'name="csrf" value="([^"]*)"', page)
  if not c.that(token is not None, "the form carries its token"):
    return False
  fields = {"csrf": token.group(1), "user": ADMIN, "password": password,
            "password2": password}
  status, page, _ = web.post_form("/setup", dict(
      fields, code="AAAAA-AAAAA-AAAAA-AAAAA"))
  c.that(status == 403 and "not this box" in page,
         "a wrong code is refused", f"status {status}")
  c.that(sh("test -e /etc/f/ui-users && echo yes || echo no").stdout.strip()
         == "no", "and made no account")
  shown = sh("einheit-f show setup-code").stdout
  code = re.search(r"\b([A-Z2-9]{5}(?:-[A-Z2-9]{5}){3})\b", shown).group(1)
  status, page, _ = web.post_form("/setup", dict(fields, code=code))
  # urllib follows the 303 to /login.
  c.that(status == 200 and 'name="password"' in page,
         "the box's code makes the administrator and lands on the login",
         f"status {status}")
  users = sh("stat -c '%U:%G %a' /etc/f/ui-users; cut -d: -f1,2 "
             "/etc/f/ui-users | grep -v '^#'").stdout
  c.that("root:www-data 640" in users and f"{ADMIN}:admin" in users,
         "f-confd wrote the account file, root:www-data 0640",
         users.strip())
  c.that(sh("test -e /var/lib/f/confd/ui-setup-code && echo yes || echo no")
         .stdout.strip() == "no", "the code is gone: it worked once")
  status, page, _ = web.post_form("/setup", dict(fields, code=code,
                                                 user="second"))
  c.that("second:" not in sh("cat /etc/f/ui-users").stdout,
         "a second use of the code makes nothing", f"status {status}")
  ok = c.that(web.login(ADMIN, password), "the administrator logs in")
  # Its name carries a prefix when it is Secure.
  session = next((k for k in web.jar
                  if k.name.endswith("einheit_session")), None)
  c.that(session is not None and session.secure and
         session.has_nonstandard_attr("HttpOnly") and
         session.get_nonstandard_attr("SameSite") == "Strict",
         "the session cookie is Secure, HttpOnly and SameSite=Strict")
  return ok

def own_certificate(c, web, sh, console_port, before, password):
  """An admin installs a certificate of their own through the console:
  f-confd checks and writes it, the console starts again with it, and
  only then is HSTS sent."""
  with tempfile.TemporaryDirectory(prefix="f-walk-") as tmp:
    made = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
         "-subj", "/CN=fw.walk.example", "-keyout", f"{tmp}/key.pem",
         "-out", f"{tmp}/cert.pem"],
        capture_output=True, text=True, check=False)
    if not c.that(made.returncode == 0, "a certificate of our own is made "
                  "(openssl, on this machine)", made.stderr[-200:]):
      return
    with open(f"{tmp}/cert.pem", encoding="ascii") as f:
      cert = f.read()
    with open(f"{tmp}/key.pem", encoding="ascii") as f:
      key = f.read()
    other = subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"],
        capture_output=True, text=True, check=False).stdout
  web.get("/settings")
  status, no = web.post("/settings/certificate",
                        {"certificate": cert, "key": other})
  c.that(status == 400 and "not the key of this certificate" in
         no.get("error", ""),
         "a key that is not the certificate's is refused by f-confd",
         str(no)[:200])
  c.that(served_fingerprint(console_port) == before,
         "and the certificate is still the box's own")
  status, done = web.post("/settings/certificate",
                          {"certificate": cert, "key": key})
  if not c.that(status == 200 and done.get("ok"),
                "our own pair is accepted", str(done)[:200]):
    return
  want = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest().upper()
  want = ":".join(want[i:i + 2] for i in range(0, 64, 2))
  served = ""
  for _ in range(30):
    time.sleep(1)
    try:
      served = served_fingerprint(console_port)
    except OSError:
      continue
    if served == want:
      break
  c.that(served == want,
         "the console started again and serves the new certificate",
         served)
  c.that(sh("stat -c '%U:%G %a' /etc/f/tls/console.key").stdout.strip()
         == "root:www-data 640", "its key is root:www-data 0640")
  c.that(sh("systemctl is-active einheit-f-ui").stdout.strip() == "active",
         "einheit-f-ui.service is active again")
  again = Console(web.url, _unverified())
  c.that(again.login(ADMIN, password), "the administrator logs in again")
  _, _, headers = again.get("/settings")
  c.that(headers.get("Strict-Transport-Security") == "max-age=15552000",
         "HSTS is sent now that the certificate is the user's own",
         str(headers.get("Strict-Transport-Security")))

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
  url = f"https://127.0.0.1:{console_port}"
  print("where the console listens, and with what")
  fingerprint = listening(c, sh, state, console_port)
  print("first run: the setup code")
  password = secrets.token_urlsafe(18)
  web = Console(url, _unverified())
  if first_run(c, web, sh, state, password):
    print("a policy change, through fd")
    policy_change(c, web, sh)
    print("a system change, through f-confd")
    system_change(c, web, sh)
    print("backup and diagnostics")
    backup_and_diagnostics(c, web, sh)
    print("network tools: ping, dig, an nmap connect scan")
    tools(c, web, sh)
    print("the terminal")
    terminal(c, web, sh, url)
    print("the user's own certificate")
    own_certificate(c, web, sh, console_port, fingerprint, password)
  print(f"{c.passed} checks passed, {len(c.failed)} failed")
  for what in c.failed:
    print(f"  failed: {what}")
  return 0 if not c.failed else 1
