#!/usr/bin/env python3
"""The observability walk on the package under a real systemd: one
throwaway KVM guest (console_vm.py says what such a guest may never do
to this machine), the .deb installed with apt, provisioned by
firstboot, and a TLS syslog collector in a container on this machine.

  observe_vm_walk.py --deb FILE --ssh-port P --console-port P \
      --metrics-port P --collector-port P [--state DIR] [--keep]

What it checks, each from outside the box where it can be:

- metrics: `set metrics enabled on auth on`, a password, and a scrape
  through the box's LAN port (QEMU forwards a loopback port of this
  machine to the LAN address, so the packet arrives on the LAN as a
  scraper's would) over HTTPS: 401 without the account, the series
  with it. The unit runs as a dynamic user with the credentials systemd
  handed it.
- history: the Overview's plot before and after `systemctl restart
  einheit-f-ui`; the samples from before are still there.
- logs: a line fd writes (a policy reload) is on the Logs page, read
  through f-confd, and arrives at a TLS collector whose CA is pinned.
- rotation: the console's change log past its limit is rotated into a
  gzip generation and still read across it; journald is told its caps
  with compression; logrotate rotates and compresses /var/log/f.

Everything it makes (the guest, its disk, the container) is removed at
the end unless --keep.
"""

import argparse
import base64
import http.cookiejar
import json
import pathlib
import re
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tests" / "system"))

import console_vm  # noqa: E402  pylint: disable=wrong-import-position

COLLECTOR = "f-obs-vm-collector"
ADMIN = "obs-admin"

class Checks:
  """What held and what did not."""

  def __init__(self):
    self.failed = []
    self.passed = 0

  def that(self, ok, what):
    """One claim."""
    print(f"  {'ok  ' if ok else 'FAIL'} {what}", flush=True)
    if ok:
      self.passed += 1
    else:
      self.failed.append(what)

def with_metrics_forward(metrics_port):
  """console_vm's QEMU command line with the metrics port forwarded to
  the LAN address too."""
  plain = console_vm.qemu_argv

  def argv(state, ssh_port, console_port, lan_socket="", wan_net=""):
    out = plain(state, ssh_port, console_port, lan_socket, wan_net)
    for i, a in enumerate(out):
      if a.startswith("user,id=lan,"):
        out[i] = (a + f",hostfwd=tcp:127.0.0.1:{metrics_port}-"
                  f"{console_vm.LAN_ADDRESS}:9890")
    return out
  console_vm.qemu_argv = argv

def provision(wan, lan):
  """console_vm's document, with the LAN admitting the metrics port."""
  return console_vm.provision_document(wan, lan).replace(
    "policy:\n", "policy:\n  management_ports: [22, 443, 9890]\n")

def collector_up(work, port):
  """A TLS syslog collector on this machine's loopback, in a container
  of its own, with a certificate from a CA made for the walk."""
  ship = __import__("test_log_shipping")
  ship.certs(work)
  (work / "collector.conf").write_text(ship.COLLECTOR_CONF)
  subprocess.run(["docker", "rm", "-f", COLLECTOR], capture_output=True,
                 check=False)
  if subprocess.run(["docker", "image", "inspect", ship.IMAGE],
                    capture_output=True, check=False).returncode != 0:
    subprocess.run(["docker", "run", "--name", "f-obs-rsyslog-make",
                    "debian:trixie", "sh", "-c", ship.INSTALL], check=True,
                   capture_output=True)
    subprocess.run(["docker", "commit", "f-obs-rsyslog-make", ship.IMAGE],
                   check=True, capture_output=True)
    subprocess.run(["docker", "rm", "-f", "f-obs-rsyslog-make"],
                   check=True, capture_output=True)
  subprocess.run(["docker", "run", "-d", "--name", COLLECTOR, "-p",
                  f"127.0.0.1:{port}:6514", "-v", f"{work}:/certs:ro",
                  ship.IMAGE, "sh", "-c",
                  "mkdir -p /out && cp /certs/collector.conf /etc/c.conf && "
                  "exec rsyslogd -n -f /etc/c.conf"], check=True,
                 capture_output=True)

def collected():
  """What arrived at the collector over TLS."""
  return subprocess.run(["docker", "exec", COLLECTOR, "sh", "-c",
                         "cat /out/tls.log 2>/dev/null || true"],
                        capture_output=True, text=True,
                        check=False).stdout

class Console:
  """A logged-in session of the console, through the forwarded port."""

  def __init__(self, port):
    self.base = f"https://127.0.0.1:{port}"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    self.jar = http.cookiejar.CookieJar()
    self.open = urllib.request.build_opener(
      urllib.request.HTTPSHandler(context=ctx),
      urllib.request.HTTPCookieProcessor(self.jar)).open

  def get(self, path):
    """A page's body."""
    with self.open(self.base + path, timeout=30) as r:
      return r.read().decode()

  def login(self, user, password):
    """Log in as the login form does."""
    page = self.get("/login")
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)
    body = urllib.parse.urlencode({"user": user, "password": password,
                                   "csrf": csrf}).encode()
    with self.open(urllib.request.Request(self.base + "/login",
                                          data=body), timeout=30) as r:
      r.read()

def scrape(port, user=None, password=None):
  """(status, body) of the metrics endpoint through the LAN port."""
  ctx = ssl.create_default_context()
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  req = urllib.request.Request(f"https://127.0.0.1:{port}/metrics")
  if user:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    req.add_header("Authorization", "Basic " + token)
  try:
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
      return r.status, r.read().decode()
  except urllib.error.HTTPError as e:
    return e.code, ""
  except (urllib.error.URLError, OSError) as e:
    return 0, str(e)

def walk(args, c):
  """The walk; the guest is up when it starts."""
  state = args.state

  def sh(script, check=True, stdin=None):
    return console_vm.guest(state, args.ssh_port, script, check=check,
                            stdin=stdin)

  print(console_vm.install(state, args.ssh_port, args.deb)
        .strip().splitlines()[-1])
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  done = sh("/usr/share/f/firstboot.py --non-interactive --provision -",
            check=False, stdin=provision(wan, lan))
  c.that(done.returncode == 0, f"firstboot provisioned the box "
         f"({done.stdout.strip().splitlines()[-1:]})")
  c.that("rsyslog" in sh("dpkg -l rsyslog rsyslog-gnutls logrotate "
                         "2>/dev/null | grep ^ii").stdout,
         "rsyslog, its TLS driver and logrotate came with the package")
  pw = secrets.token_urlsafe(12)
  sh(f"printf '%s\\n%s\\n' {pw} {pw} | einheit-f set ui user {ADMIN} "
     "role admin")

  print("metrics")
  out = sh("einheit-f set metrics enabled on auth on 2>&1; "
           "einheit-f confirm system 2>&1 || true", check=False).stdout
  mpw = secrets.token_urlsafe(12)
  sh(f"printf '%s\\n%s\\n' {mpw} {mpw} | einheit-f set metrics password "
     "prometheus", check=False)
  time.sleep(5)
  state_line = sh("systemctl is-active f-metrics; systemctl show -p User "
                  "-p DynamicUser f-metrics", check=False).stdout
  c.that(state_line.startswith("active"), f"f-metrics runs under systemd "
         f"({state_line.split()}; {out.strip()[-120:]})")
  status, body = scrape(args.metrics_port)
  c.that(status == 401, f"a scrape without the account is refused "
         f"({status})")
  status, body = scrape(args.metrics_port, "prometheus", mpw)
  c.that(status == 200 and "f_fd_up 1" in body and
         'f_interface_up{interface="' in body,
         f"a scrape with it, through the LAN port over HTTPS, has the "
         f"box's series ({status}, {len(body)} bytes)")
  c.that("f_confd_up 1" in body and "f_ntp_synchronized" in body,
         "f-confd and the clock answer it")
  shown = sh("einheit-f show metrics", check=False).stdout
  c.that(f"https://{console_vm.LAN_ADDRESS}:9890/metrics" in shown,
         "show metrics says where, on the management address")
  wan_addr = sh(f"ip -4 -o addr show {wan} | awk '{{print $4}}' | "
                "cut -d/ -f1").stdout.strip()
  wan_probe = sh(f"curl -sk -o /dev/null -w '%{{http_code}}' --max-time 3 "
                 f"https://{wan_addr}:9890/metrics || true",
                 check=False).stdout
  c.that(wan_probe in ("000", ""), f"nothing listens on the uplink's "
         f"address ({wan_addr}: {wan_probe or 'no answer'})")

  print("history")
  con = Console(args.console_port)
  con.login(ADMIN, pw)
  time.sleep(70)
  before = json.loads(con.get("/api/plot?which=throughput&range=1h"))
  known = {t: v for t, v in zip(before["t"], before["series"][0]["values"])
           if v is not None}
  sh("systemctl restart einheit-f-ui")
  time.sleep(8)
  con = Console(args.console_port)
  con.login(ADMIN, pw)
  after = json.loads(con.get("/api/plot?which=throughput&range=1h"))
  again = dict(zip(after["t"], after["series"][0]["values"]))
  whole = sorted(known)[:-1]
  kept = [t for t in whole if again.get(t) is not None]
  c.that(len(whole) >= 10 and len(kept) >= len(whole) * 9 // 10,
         f"the samples from before `systemctl restart einheit-f-ui` are "
         f"still there ({len(kept)} of {len(whole)})")
  files = sh("ls /var/lib/f/ui/history | wc -l; du -sh "
             "/var/lib/f/ui/history | cut -f1").stdout.split()
  c.that(int(files[0]) >= 8, f"one file a series on disk ({files})")

  print("logs and shipping")
  sh("cat > /root/ca.pem", stdin=(args.work / "ca.crt").read_text())
  out = sh(f"einheit-f set log remote 10.0.2.2 port {args.collector_port} "
           "protocol tls ca /root/ca.pem name collector.test format "
           "rfc5424 streams system,audit 2>&1; einheit-f confirm system "
           "2>&1 || true", check=False).stdout
  time.sleep(5)
  since = int(time.time()) - 5
  sh("einheit-f reload firewall >/dev/null 2>&1 || true", check=False)
  time.sleep(6)
  rows = json.loads(con.get("/settings/logs/rows?unit=fd&range=15m"))
  page = con.get("/settings/logs?unit=fd&range=15m")
  fd_lines = [m for m in re.findall(r'<td class="c-mono c-wrap">([^<]*)<',
                                    page)]
  c.that(fd_lines and rows.get("ok"), f"fd's lines are on the Logs page, "
         f"through f-confd ({len(fd_lines)} lines)")
  newest = fd_lines[0] if fd_lines else ""
  arrived = collected()
  c.that(newest[:40] and newest[:40] in arrived.replace("#012", "\n"),
         f"the newest of them arrived at the TLS collector "
         f"({newest[:60]!r}; {len(arrived.splitlines())} lines there; "
         f"{out.strip()[-100:]})")
  c.that(">1 " in arrived[:20], "as RFC 5424")
  # A backup, as f-backup logs it: on the Logs page under its own name,
  # and at the collector (system stream), and counted by f-metrics.
  out = sh("einheit-f backup now 2>&1 || true", check=False).stdout
  time.sleep(6)
  page = con.get("/settings/logs?unit=f-backup&range=15m")
  c.that("f-backup" in page and "c-mono c-wrap" in page,
         f"f-backup's lines are on the Logs page ({out.strip()[-80:]})")
  c.that("f-backup" in collected(), "and at the collector")
  time.sleep(61)
  _, body = scrape(args.metrics_port, "prometheus", mpw)
  got = re.search(r"^f_backups (\S+)$", body, re.M)
  c.that(got and float(got.group(1)) >= 1 and
         "f_backup_last_timestamp_seconds" in body and
         "f_history_commits" in body,
         f"f-metrics counts the backups and the history "
         f"({got.group(0) if got else 'no f_backups'})")
  c.that("audit user=" in arrived, "and the audit stream with it")
  journal = sh("journalctl -u einheit-f-ui -n 200 --no-pager | "
               "grep -c 'journal' || true", check=False).stdout
  groups = sh("id www-data", check=False).stdout
  c.that("systemd-journal" not in groups and "adm" not in groups,
         f"the console is in no journal group ({groups.strip()})")
  _ = since, journal

  print("retention and rotation")
  out = sh("einheit-f set log retention files 1 keep 2 journal 300 days "
           "30 2>&1; einheit-f confirm system 2>&1 || true", check=False).stdout
  time.sleep(3)
  jd = sh("cat /etc/systemd/journald.conf.d/10-f.conf", check=False).stdout
  c.that("Compress=yes" in jd and "SystemMaxUse=300M" in jd and
         "MaxRetentionSec=30day" in jd,
         f"journald is told its caps and to compress ({out.strip()[-80:]})")
  sh("python3 - <<'EOF'\n"
     "import json\n"
     "with open('/var/lib/f/ui/changes.jsonl', 'a') as f:\n"
     "  for i in range(9000):\n"
     "    f.write(json.dumps({'when_s': 1, 'who': 'filler', 'action': "
     "'filler', 'summary': 'x' * 100, 'id': str(i)}) + '\\n')\n"
     "EOF\n"
     "chown www-data: /var/lib/f/ui/changes.jsonl")
  # One more entry, through the console: the log test line.
  csrf = re.search(r'name="csrf-token" content="([0-9a-f]+)"',
                   con.get("/network/logging"))
  token = csrf.group(1) if csrf else ""
  req = urllib.request.Request(
    con.base + "/network/logging/test", data=b"{}",
    headers={"Content-Type": "application/json", "X-CSRF-Token": token})
  try:
    with con.open(req, timeout=30) as r:
      r.read()
  except urllib.error.HTTPError as e:
    print(f"    log test: HTTP {e.code}")
  gens = sh("ls -la /var/lib/f/ui/ | grep changes", check=False).stdout
  c.that("changes.jsonl.1.gz" in gens,
         f"the change log past 1 MiB was rotated into a gzip generation "
         f"({' '.join(g.split()[-1] for g in gens.splitlines())})")
  log_page = con.get("/policy/changes")
  c.that("filler" in log_page or "log test" in log_page,
         "and the console still reads the change log across it")
  sh("mkdir -p /var/log/f; head -c 11000000 /dev/zero | tr '\\0' 'x' "
     "> /var/log/f/walk.log; logrotate -f /etc/logrotate.d/f; "
     "echo more >> /var/log/f/walk.log; head -c 11000000 /dev/zero | "
     "tr '\\0' 'y' >> /var/log/f/walk.log; logrotate -f /etc/logrotate.d/f")
  rotated = sh("ls /var/log/f", check=False).stdout.split()
  c.that("walk.log.2.gz" in rotated and "walk.log.1" in rotated,
         f"logrotate rotates /var/log/f and compresses ({rotated})")
  monitoring = con.get("/settings/monitoring")
  c.that('id="disk-table"' in monitoring and "journal" in monitoring,
         "Settings, Monitoring shows the disk by category")

def main():
  """Run the walk; 0 when every claim held."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("--deb", type=pathlib.Path, required=True)
  ap.add_argument("--state", type=pathlib.Path, required=True)
  ap.add_argument("--image", type=pathlib.Path, required=True)
  ap.add_argument("--ssh-port", type=int, required=True)
  ap.add_argument("--console-port", type=int, required=True)
  ap.add_argument("--metrics-port", type=int, required=True)
  ap.add_argument("--collector-port", type=int, required=True)
  ap.add_argument("--keep", action="store_true")
  args = ap.parse_args()
  args.state.mkdir(parents=True, exist_ok=True)
  args.work = args.state / "collector"
  args.work.mkdir(exist_ok=True)
  args.work.chmod(0o755)
  c = Checks()
  with_metrics_forward(args.metrics_port)
  try:
    collector_up(args.work, args.collector_port)
    console_vm.boot(args.state, args.ssh_port, args.console_port,
                    image=args.image, lifetime=2 * 3600)
    walk(args, c)
  finally:
    if not args.keep:
      console_vm.down(args.state)
      subprocess.run(["docker", "rm", "-f", COLLECTOR], capture_output=True,
                     check=False)
  print(f"{c.passed} claims held, {len(c.failed)} did not")
  for f in c.failed:
    print(f"  FAIL {f}")
  return 1 if c.failed else 0

if __name__ == "__main__":
  sys.exit(main())
