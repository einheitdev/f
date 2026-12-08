#!/usr/bin/env python3
"""Log shipping, end to end: f's rsyslog drop-in in one container, a
collector in another, lines sent with `logger` and found at the
collector.

What it proves, each against the collector's own files:

- UDP with the `system` stream carries f's units' lines and not a
  stranger's (`cron`), nor a drop.
- TCP with the `drops` stream, as JSON lines, carries the drops and
  nothing else, one JSON object a line; and a flood of them is held to
  the collector's `rate`, the rest arriving later from the queue.
- TLS with the collector's CA pinned and its name checked carries every
  line, as RFC 5424; a second TLS collector pinned to another CA is
  never sent a line (the collector receives each line once).

Containers only, on a network of their own (never the host's); built
from debian:trixie with Debian's rsyslog and rsyslog-gnutls. The drop-in
is what `f-sysconf render rsyslog` prints for the system.yaml below, so
it is the generator under test, not a copy of it. Everything it makes
is removed at the end.

  test_log_shipping.py --build build [--keep]
"""

import argparse
import json
import pathlib
import subprocess
import sys
import tempfile
import time

IMAGE = "f-obs-rsyslog:test"
NET = "f-obs-logs"
COLLECTOR = "f-obs-collector"
SENDER = "f-obs-sender"
REPO = pathlib.Path(__file__).resolve().parents[2]

# Made with `docker run` and `docker commit` rather than `docker build`,
# which needs a builder this machine's user may not lock.
INSTALL = ("apt-get update && apt-get install -y --no-install-recommends "
           "rsyslog rsyslog-gnutls bsdutils openssl ca-certificates && "
           "rm -rf /var/lib/apt/lists/*")

COLLECTOR_CONF = """
global(DefaultNetstreamDriverCAFile="/certs/ca.crt"
       DefaultNetstreamDriverCertFile="/certs/server.crt"
       DefaultNetstreamDriverKeyFile="/certs/server.key")
module(load="imudp")
module(load="imtcp" MaxSessions="50")
template(name="raw" type="string" string="%rawmsg%\\n")
ruleset(name="udp") { action(type="omfile" file="/out/udp.log"
                             template="raw") }
ruleset(name="tcp") { action(type="omfile" file="/out/tcp.log"
                             template="raw") }
ruleset(name="tls") { action(type="omfile" file="/out/tls.log"
                             template="raw") }
input(type="imudp" port="514" ruleset="udp")
input(type="imtcp" port="1514" ruleset="tcp" StreamDriver.Name="ptcp")
input(type="imtcp" port="6514" ruleset="tls" StreamDriver.Name="gtls"
      StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
"""

SENDER_CONF = """
module(load="imuxsock" SysSock.RateLimit.Interval="0")
$IncludeConfig /etc/rsyslog.d/*.conf
"""

SYSTEM_YAML = """zones:
  lan: {}
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:02"
    zone: lan
    address: 192.168.0.1/24
logging:
  remote:
    - host: collector.test
      port: 514
      protocol: udp
      streams: [system]
    - host: collector.test
      port: 1514
      protocol: tcp
      format: json
      streams: [drops]
      rate: 50
    - host: collector.test
      port: 6514
      protocol: tls
      format: rfc5424
      ca: /etc/f/logging/collector.pem
      server_name: collector.test
    - host: impostor.test
      port: 6514
      protocol: tls
      ca: /etc/f/logging/other.pem
"""

def run(*argv, check=True, **kw):
  """A command; its completed process."""
  return subprocess.run([str(a) for a in argv], check=check,
                        capture_output=True, text=True, **kw)

def sh(container, script):
  """A script in a container; its stdout."""
  return run("docker", "exec", container, "sh", "-c", script).stdout

def certs(d):
  """A CA, the collector's certificate from it, and another CA."""
  ossl = ["openssl"]
  for name in ("ca", "other"):
    run(*ossl, "req", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
        "-subj", f"/CN=f test {name} CA", "-keyout", d / f"{name}.key",
        "-out", d / f"{name}.crt")
  run(*ossl, "req", "-newkey", "ec", "-pkeyopt",
      "ec_paramgen_curve:prime256v1", "-nodes", "-subj",
      "/CN=collector.test", "-keyout", d / "server.key",
      "-out", d / "server.csr")
  (d / "san.ext").write_text("subjectAltName=DNS:collector.test,"
                             "DNS:impostor.test\n")
  run(*ossl, "x509", "-req", "-in", d / "server.csr", "-CA", d / "ca.crt",
      "-CAkey", d / "ca.key", "-CAcreateserial", "-days", "2",
      "-extfile", d / "san.ext", "-out", d / "server.crt")
  for f in d.iterdir():
    f.chmod(0o644)

def up(work, build):
  """The image, the network, the collector and the sender."""
  if run("docker", "image", "inspect", IMAGE, check=False).returncode != 0:
    run("docker", "rm", "-f", "f-obs-rsyslog-make", check=False)
    run("docker", "run", "--name", "f-obs-rsyslog-make", "debian:trixie",
        "sh", "-c", INSTALL)
    run("docker", "commit", "f-obs-rsyslog-make", IMAGE)
    run("docker", "rm", "-f", "f-obs-rsyslog-make")
  run("docker", "network", "create", NET, check=False)
  certs(work)
  (work / "collector.conf").write_text(COLLECTOR_CONF)
  (work / "sender.conf").write_text(SENDER_CONF)
  (work / "system.yaml").write_text(SYSTEM_YAML)
  dropin = run(build / "f-sysconf", "-c", work / "system.yaml", "render",
               "rsyslog").stdout
  (work / "10-f-remote.conf").write_text(dropin)
  (work / "10-f-remote.conf").chmod(0o644)
  run("docker", "run", "-d", "--name", COLLECTOR, "--network", NET,
      "--network-alias", "collector.test", "--network-alias",
      "impostor.test", "-v", f"{work}:/certs:ro", IMAGE, "sh", "-c",
      "mkdir -p /out && cp /certs/collector.conf /etc/c.conf && "
      "exec rsyslogd -n -f /etc/c.conf")
  run("docker", "run", "-d", "--name", SENDER, "--network", NET, "-v",
      f"{work}:/w:ro", IMAGE, "sh", "-c",
      "mkdir -p /etc/f/logging /etc/rsyslog.d && "
      "cp /w/ca.crt /etc/f/logging/collector.pem && "
      "cp /w/other.crt /etc/f/logging/other.pem && "
      "cp /w/10-f-remote.conf /etc/rsyslog.d/ && "
      "cp /w/sender.conf /etc/s.conf && exec rsyslogd -n -f /etc/s.conf")
  time.sleep(3)

def down():
  """Everything up() made."""
  for c in (SENDER, COLLECTOR):
    run("docker", "rm", "-f", c, check=False)
  run("docker", "network", "rm", NET, check=False)

def collected(name):
  """The lines of one of the collector's files."""
  text = sh(COLLECTOR, f"cat /out/{name}.log 2>/dev/null || true")
  return text.splitlines()

class Check:
  """Counts what held and what did not."""

  def __init__(self):
    self.failed = []
    self.passed = 0

  def that(self, ok, what):
    """One claim."""
    if ok:
      self.passed += 1
      print(f"  ok   {what}")
    else:
      self.failed.append(what)
      print(f"  FAIL {what}")

def scenario(c):
  """Send, then read what arrived where."""
  t = f"{int(time.time())}"
  for ident, word in (("fd", "sys"), ("sshd", "ssh"), ("cron", "cron"),
                      ("f-drops", "drop")):
    sh(SENDER, f"logger -t {ident} 'token-{word}-{t}'")
  time.sleep(4)
  udp, tcp, tls = collected("udp"), collected("tcp"), collected("tls")
  has = lambda lines, w: [x for x in lines if f"token-{w}-{t}" in x]  # noqa
  c.that(has(udp, "sys") and has(udp, "ssh"),
         "udp, stream system: fd's and sshd's lines arrive")
  c.that(not has(udp, "cron") and not has(udp, "drop"),
         "udp, stream system: a stranger's line and a drop do not")
  drops = has(tcp, "drop")
  c.that(len(drops) == 1 and not has(tcp, "sys"),
         "tcp, stream drops: the drop arrives and nothing else")
  try:
    j = json.loads(drops[0])
    c.that(j["ident"] == "f-drops" and "time" in j and "host" in j,
           f"tcp, format json: one JSON object a line ({sorted(j)})")
  except (IndexError, ValueError, KeyError) as exc:
    c.that(False, f"tcp, format json: not JSON ({exc})")
  everything = [has(tls, w) for w in ("sys", "ssh", "cron", "drop")]
  c.that(all(len(x) == 1 for x in everything),
         "tls, CA pinned and name checked: every line arrives, once (the "
         "collector pinned to another CA is sent none)")
  c.that(all(x[0].startswith("<") and ">1 " in x[0][:8]
             for x in everything if x),
         "tls, format rfc5424: <PRI>1 lines")
  # The rate: a flood of drops, 50 a second to the tcp collector.
  before = len(collected("tcp"))
  sh(SENDER, f"for i in $(seq 1 2000); do echo flood-{t}-$i; done | "
             f"logger -t f-drops")
  time.sleep(4)
  mid = len(collected("tcp")) - before
  c.that(20 <= mid <= 400,
         f"a flood of 2000 drops is held to the rate: {mid} in 4 s at 50 "
         f"a second")
  time.sleep(6)
  later = len(collected("tcp")) - before
  c.that(later > mid, f"and the queue goes on sending ({later} after 10 s)")
  sender_log = run("docker", "logs", SENDER, check=False)
  return sender_log.stdout + sender_log.stderr

def main():
  """Run it; 0 when every claim held."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("--build", type=pathlib.Path, default=REPO / "build")
  ap.add_argument("--work", type=pathlib.Path, default=None)
  ap.add_argument("--keep", action="store_true")
  args = ap.parse_args()
  work = pathlib.Path(tempfile.mkdtemp(prefix="f-logship-",
                                       dir=args.work))
  work.chmod(0o755)
  c = Check()
  down()
  try:
    up(work, args.build.resolve())
    said = scenario(c)
    if c.failed:
      print(said[-3000:])
  finally:
    if not args.keep:
      down()
  print(f"{c.passed} claims held, {len(c.failed)} did not")
  return 1 if c.failed else 0

if __name__ == "__main__":
  sys.exit(main())
