#!/usr/bin/env python3
"""HTTP/3 through a real fwd and f-l7 gateway, with real browsers.

LAYER7_REDESIGN.md § 4 (QUIC): f-l7 reads the ClientHello in QUIC
Initials and decides the connection by name. tests/system/
test_l7_gateway.py's `quic` scenario holds it to aioquic and curl; this
holds it to the clients people use: headless Chromium and Firefox
(neqo), with curl --http3 as the baseline, connecting for real.

The bench is test_l7_gateway.py's gateway, cut down to a client and a
server: a real `fwd` with a policy that drops by `tls.sni` (no protocol
named, so it holds TCP and UDP 443 alike) masquerades for the client
and hands the park to a real `f-l7`, as nobody with no capability.

  client 10.0.0.2 --cl0==lan0-- box --wan0==sv0-- server 203.0.113.2-5
  (browsers, curl)           (fwd, f-l7)          (origins, DNS)

The server namespace runs l7_browser_peer.py: HTTPS and HTTP/3 origins
with certificates from a CA made for the run, which the browsers'
NSS databases trust, and a DNS server whose HTTPS records tell the
browsers which names speak HTTP/3 (and, for one, an Encrypted Client
Hello key). Every ClientHello that reaches a server, every request and
the browsers' own results are in its log. The names:

  203.0.113.2  *.good.example   allowed; ctl.good.example:8443 is the
                                driver page (a port no rule holds)
  203.0.113.3  *.bad.example    denied (`tls.sni ends_with`)
  203.0.113.4  *.cdn.example    one certificate for every name:
                                a.cdn.example allowed,
                                blocked.cdn.example denied
  203.0.113.5  *.ech.example    hidden.ech.example denied; its HTTPS
                                record carries an ECH key whose public
                                name, public.ech.example, is allowed
  203.0.113.6  alt.good.example allowed, no HTTPS record: HTTP/3 by
                                Alt-Svc alone (an address and a
                                certificate of its own, so no browser
                                pools it with another name's connection)

The browsers run from a container image (tests/e2e/l7_browsers/
Dockerfile: Debian's chromium, firefox-esr and certutil), never with
docker's network: its file system is exported once and each browser
runs chrooted inside the bench's client namespace, in mount and pid
namespaces of its own, as nobody. A browser loads the driver page,
whose script fetches the plan's URLs one after another and posts, for
each, the outcome, the time and Resource Timing's nextHopProtocol (the
protocol the browser says it used); the server's log says the same
from the other end. Chromium's NetLog and Firefox's HTTP log are kept
in the work directory (`--keep`).

Scenarios (`--only` picks):

  curl      the baseline: curl --http3-only to an allowed name (h3), a
            denied name with --http3 (QUIC, then TCP, both refused: how
            long until it gives up) and with --http3-only.
  browse    per browser: a name whose HTTPS record says h3 loads over
            HTTP/3 at once, and the next request reuses the connection;
            a name with only Alt-Svc loads over TCP, then over HTTP/3;
            a denied name never reaches a server over QUIC or TCP, how
            long the browser takes to give up and what it tried; a
            denied name under one certificate with an allowed name the
            browser already has a connection to (connection
            coalescing); the post-quantum (X25519MLKEM768) hello's
            size and groups as the server read it, and the denied ones'
            drop events (two-Initial hellos decided by name); Encrypted
            Client Hello: the GREASE extension every hello carries, and
            a real ECH attempt to hidden.ech.example.
  flip      per browser: a name allowed, loaded over HTTP/3, then added
            to a name table at runtime (no reload): the open connection
            goes on (its decision stands), and once the server closes
            it the next connection is denied.
  timing    per browser: N new HTTP/3 connections (the server closes
            each), their handshake times by Resource Timing with the
            rules by name holding them and with a policy that has none.
  failmode  per browser: f-l7 stopped, the zone failing closed: what
            the browser does with a name over HTTP/3 and TCP, and how
            long until it gives up; f-l7 back, the name loads again.

Run as root; it puts itself in network, mount and pid namespaces of its
own (nothing of the host's network, /run or bpffs is touched):

  docker build -t f-l7-browsers:test tests/e2e/l7_browsers
  sudo tests/e2e/l7_browsers.py --fwd build/fwd --f-l7 build/f-l7 \\
      --quic-python <a python with aioquic> [--rootfs DIR] [--keep]

Exits 0 when every check passes, 1 otherwise, 77 (skipped) when not
root, when no Python with aioquic is given, or when neither `--rootfs`
nor the image (`--image`, built from the Dockerfile above) is there:
nothing is downloaded.
"""
import argparse
import base64
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SYSTEM = os.path.join(REPO, "tests", "system")
PEER = os.path.join(HERE, "l7_browser_peer.py")
IMAGE = "f-l7-browsers:test"
SKIP = 77

SERVER = "203.0.113.2"
BAD = "203.0.113.3"
CDN = "203.0.113.4"
ECH = "203.0.113.5"
ALT = "203.0.113.6"
SITES = {SERVER: ["*.good.example"], BAD: ["*.bad.example"],
         CDN: ["*.cdn.example"], ECH: ["*.ech.example"],
         ALT: ["alt.good.example"]}
CTL_PORT = 8443
CTL = f"https://ctl.good.example:{CTL_PORT}"
ALT_SVC = 'h3=":443"; ma=86400'
# The browsers' user, and where the run directory appears in the root.
NOBODY = 65534
OUT = "/out"

POLICY = """\
table blocked { kind = fqdn max = 100 source = "@WORK@/blocked.txt" \
writable = true }
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port == 443 and tls.sni ends_with ".bad.example"
drop if pkt.dst_port == 443 and tls.sni == "blocked.cdn.example"
drop if pkt.dst_port == 443 and tls.sni == "hidden.ech.example"
drop if pkt.dst_port == 443 and tls.sni in blocked
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
# The same box with no rule by name: what a held handshake is timed
# against.
NOL7_POLICY = "".join(
    line for line in POLICY.splitlines(keepends=True)
    if "tls." not in line and not line.startswith("table"))


def zone(ech_config):
  """The DNS server's zone: the names of the module docstring, an HTTPS
  record saying h3 for all but alt.good.example (which a browser learns
  of by Alt-Svc alone) and ctl.good.example, and the ECH key on
  hidden.ech.example's."""
  h3 = {"alpn": ["h3"]}
  return {
      "ctl.good.example": {"a": SERVER},
      "alt.good.example": {"a": ALT},
      "*.good.example": {"a": SERVER, "https": h3},
      "*.bad.example": {"a": BAD, "https": h3},
      "*.cdn.example": {"a": CDN, "https": h3},
      "public.ech.example": {"a": ECH, "https": h3},
      "hidden.ech.example": {"a": ECH, "https": {
          "alpn": ["h3"],
          "ech": base64.b64encode(ech_config).decode()}},
  }


def site_config(work, log, ech_config):
  """l7_browser_peer.py's configuration for the run in `work`."""
  return {
      "log": log, "alt_svc": ALT_SVC, "ctl_port": CTL_PORT,
      "sites": [{"addr": addr, "cert": os.path.join(work, f"{addr}.pem"),
                 "key": os.path.join(work, f"{addr}.key")}
                for addr in SITES],
      "dns": {"addr": SERVER, "zone": zone(ech_config)},
  }


def encode_plan(run, steps):
  """The driver page's query value for `steps` (URL-safe base64)."""
  raw = json.dumps({"run": run, "steps": steps}).encode()
  return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_plan(text):
  """`encode_plan`'s inverse."""
  pad = "=" * (-len(text) % 4)
  return json.loads(base64.urlsafe_b64decode(text + pad))


def driver_url(run, steps):
  """The URL a browser is started on."""
  return f"{CTL}/drive.html?plan={encode_plan(run, steps)}"


def step(label, url, timeout_ms=15000, wait_ms=0):
  """One fetch of the plan."""
  return {"label": label, "url": url, "timeout_ms": timeout_ms,
          "wait_ms": wait_ms}


def chromium_argv(run_dir, url, force_quic=()):
  """Chromium's command line, in the root, for a run whose directory
  is `run_dir` there. Headless with no sandbox (it runs as nobody in
  namespaces the bench made); QUIC is on by default, and what it
  learns from Alt-Svc and HTTPS records is what it uses, except for
  the origins `force_quic` names (host:port): Chromium refuses a
  certificate from a root it does not ship over QUIC
  (QUIC_CERT_ROOT_NOT_KNOWN; over TCP it accepts it), unless the
  origin is one it is told to use QUIC for, and then it uses nothing
  else. Its NetLog goes to the run directory."""
  force = ([f"--origin-to-force-quic-on={','.join(force_quic)}"]
           if force_quic else [])
  return ["chromium", "--headless=new", "--no-sandbox", "--disable-gpu",
          "--no-first-run", "--no-default-browser-check",
          "--disable-background-networking", "--disable-component-update",
          "--disable-sync", "--disable-features=OptimizationHints",
          f"--user-data-dir={run_dir}/profile",
          f"--log-net-log={run_dir}/netlog.json",
          "--net-log-capture-mode=Default"] + force + [url]


# Firefox's preferences: HTTP/3 kept on with a CA of the run's own (it
# turns HTTP/3 off where it finds roots beside its own), HTTPS records
# asked of the system's resolver, no background traffic.
FIREFOX_PREFS = {
    "network.http.http3.enable": True,
    "network.http.http3.disable_when_third_party_roots_found": False,
    "network.dns.native_https_query": True,
    "network.dns.use_https_rr_as_altsvc": True,
    "network.dns.echconfig.enabled": True,
    "network.dns.http3_echconfig.enabled": True,
    "network.dns.disableIPv6": True,
    "network.trr.mode": 5,
    "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
    "network.proxy.type": 0,
    "browser.shell.checkDefaultBrowser": False,
    "browser.startup.homepage_override.mstone": "ignore",
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.reportingpolicy.firstRun": False,
    "app.update.enabled": False,
    "app.normandy.enabled": False,
    "extensions.update.enabled": False,
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "security.OCSP.enabled": 0,
    "services.settings.server": "https://settings.invalid/v1",
}


def firefox_user_js(prefs=None):
  """user.js text for `prefs` (FIREFOX_PREFS by default)."""
  out = []
  for k, v in sorted((prefs or FIREFOX_PREFS).items()):
    out.append(f"user_pref({json.dumps(k)}, {json.dumps(v)});")
  return "\n".join(out) + "\n"


def firefox_argv(run_dir, url):
  """Firefox's command line, in the root, for a run in `run_dir`."""
  return ["firefox-esr", "--headless", "--no-remote", "--profile",
          f"{run_dir}/profile", url]


# Firefox's HTTP log: nsHttp at 3 names each connection's protocol and
# its failures, neqo's transport says what QUIC did.
FIREFOX_LOG = "timestamp,sync,nsHttp:3,nsHostResolver:3,neqo_transport::*:3"


def records(log, ev=None):
  """The server's log lines (of kind `ev`)."""
  try:
    with open(log, encoding="utf-8") as f:
      out = [json.loads(line) for line in f if line.strip()]
  except OSError:
    return []
  return [r for r in out if ev is None or r.get("ev") == ev]


def result_of(recs, run):
  """The driver page's result for `run` among `recs`, or None."""
  for r in recs:
    if r.get("ev") == "result" and r.get("body", {}).get("run") == run:
      return r["body"]
  return None


def by_label(result):
  """The result's steps by label."""
  return {s["label"]: s for s in (result or {}).get("steps", [])}


def hellos_for(recs, name, proto=None):
  """The ClientHellos the servers read for `name` (over `proto`)."""
  return [r for r in recs if r.get("ev") == "hello" and
          r.get("sni") == name and (proto is None or r.get("proto") == proto)]


def requests_for(recs, host):
  """The requests the servers answered for `host`."""
  return [r for r in recs if r.get("ev") == "request" and
          (r.get("authority") or "").split(":")[0] == host]


def is_h3(s):
  """Whether a step got its answer over HTTP/3, by the browser's word
  and the server's (the answer's body names the protocol)."""
  return (s or {}).get("proto") == "h3" and "proto=h3" in (s or {}).get(
      "body", "")


def conn_of(s):
  """The server's number of the connection a step's answer came by."""
  for part in (s or {}).get("body", "").split():
    if part.startswith("conn="):
      return int(part[5:])
  return None


def percentile(values, q):
  """The `q` quantile of `values` (nearest rank), or None."""
  if not values:
    return None
  s = sorted(values)
  return s[min(len(s) - 1, max(0, round(q * (len(s) - 1))))]


def find_rootfs(args, run=subprocess.run):
  """The browsers' root: (path, made_here) or (None, why not). With
  `--rootfs` and a tree there, that tree; else the image, if docker has
  it, exported into `--rootfs` (kept) or a temporary directory (removed
  afterwards). Nothing is pulled or built."""
  if args.rootfs and os.path.isfile(
      os.path.join(args.rootfs, "usr", "bin", "chromium")):
    return args.rootfs, False
  if shutil.which("docker") is None:
    return None, "no docker, and no --rootfs with the browsers"
  r = run(["docker", "image", "inspect", args.image], capture_output=True,
          text=True)
  if r.returncode != 0:
    return None, (f"no image {args.image} (docker build -t {args.image} "
                  f"tests/e2e/l7_browsers), and no --rootfs")
  dest = args.rootfs or tempfile.mkdtemp(prefix="f-l7-browsers-root-",
                                         dir=args.tmp)
  os.makedirs(dest, exist_ok=True)
  r = run(["docker", "create", args.image], capture_output=True, text=True)
  if r.returncode != 0:
    return None, f"docker create: {r.stderr.strip()}"
  cid = r.stdout.strip()
  try:
    exp = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
    tar = run(["tar", "-x", "-C", dest], stdin=exp.stdout)
    exp.wait()
  finally:
    run(["docker", "rm", cid], capture_output=True)
  if tar.returncode != 0 or exp.returncode != 0:
    return None, "exporting the image failed"
  return dest, not args.rootfs


# --- the bench (root, inside the namespaces) -----------------------------

def load_gateway():
  """tests/system/test_l7_gateway.py, whose bench this reuses."""
  sys.path.insert(0, SYSTEM)
  import test_l7_gateway as gw  # pylint: disable=import-outside-toplevel
  return gw


class Bench:
  """The gateway bench with the browsers' client, origins and DNS."""

  def __init__(self, gw, args):
    self.gw = gw
    self.args = args
    # test_l7_gateway's bench, its namespaces made here.
    self.b = make_gateway(gw)(args)
    self.root = args.rootfs
    self.log = None
    self.peer = None
    self.blocked = 0
    self.updates_before = 0

  @property
  def work(self):
    """The run's work directory."""
    return self.b.work

  def up(self):
    """The namespaces, the certificates, the origins and fwd + f-l7."""
    self.b.up()
    self.certs()
    ech = self.ech_config()
    self.log = os.path.join(self.work, "origins.jsonl")
    cfg = os.path.join(self.work, "origins.json")
    with open(cfg, "w", encoding="utf-8") as f:
      json.dump(site_config(self.work, self.log, ech), f)
    self.peer = self.b.server.popen([self.args.quic_python, PEER, cfg],
                                    stdout=subprocess.PIPE, text=True)
    line = self.peer.stdout.readline()
    if "ready" not in line:
      raise RuntimeError(f"the origins did not start: {line!r}")
    self.b.quic_srvs.append(self.peer)
    with open(os.path.join(self.work, "resolv.conf"), "w",
              encoding="ascii") as f:
      f.write(f"nameserver {SERVER}\n")
    with open(os.path.join(self.work, "hosts"), "w", encoding="ascii") as f:
      f.write("127.0.0.1 localhost\n")
    with open(os.path.join(self.work, "blocked.txt"), "w",
              encoding="ascii") as f:
      f.write("")
    os.makedirs(os.path.join(self.work, "out"), mode=0o777)
    os.chmod(os.path.join(self.work, "out"), 0o777)
    shutil.copy(os.path.join(self.work, "ca.pem"),
                os.path.join(self.work, "out", "ca.pem"))
    return self.use(POLICY, "bundle")

  def use(self, policy, name):
    """fwd and f-l7 on `policy`."""
    return self.gw.use_policy(self.b, policy.replace("@WORK@", self.work),
                              name)

  def certs(self):
    """A CA, and a certificate from it for each site's names."""
    w = self.work
    sh = self.gw.sh
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    sh(["openssl", "req", "-x509"] + ec + [
        "-days", "3", "-subj", "/CN=f-l7 browsers test CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", f"{w}/ca.key", "-out", f"{w}/ca.pem"], check_rc=True)
    for addr, names in SITES.items():
      ext = os.path.join(w, f"{addr}.ext")
      with open(ext, "w", encoding="ascii") as f:
        f.write("subjectAltName=" + ",".join(f"DNS:{n}" for n in names) +
                "\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
                "extendedKeyUsage=serverAuth\n")
      sh(["openssl", "req", "-new"] + ec + [
          "-subj", f"/CN={names[0][2:]}", "-keyout", f"{w}/{addr}.key",
          "-out", f"{w}/{addr}.csr"], check_rc=True)
      sh(["openssl", "x509", "-req", "-in", f"{w}/{addr}.csr", "-CA",
          f"{w}/ca.pem", "-CAkey", f"{w}/ca.key", "-CAcreateserial",
          "-days", "3", "-extfile", ext, "-out", f"{w}/{addr}.pem"],
         check_rc=True)

  def ech_config(self):
    """An ECHConfigList for hidden.ech.example, its public name
    public.ech.example. The origin cannot decrypt it (aioquic has no
    ECH): what is tested is what crosses the box."""
    sys.path.insert(0, HERE)
    import l7_browser_peer  # pylint: disable=import-outside-toplevel
    return l7_browser_peer.ech_config_list("public.ech.example",
                                           os.urandom(32))

  def down(self):
    """Everything the bench started."""
    self.b.down()

  # --- browsers ---------------------------------------------------------

  def in_root(self, argv, env):
    """`argv` as run in the browsers' root, in the client namespace,
    in mount and pid namespaces of its own, as nobody."""
    r = self.root
    w = self.work
    envs = " ".join(f"{k}={shell_quote(v)}" for k, v in env.items())
    script = (
        f"mount -t proc proc {r}/proc && mount --rbind /dev {r}/dev && "
        f"mount --rbind /sys {r}/sys && "
        f"mount -t tmpfs tmpfs {r}/dev/shm && "
        f"mount -t tmpfs tmpfs {r}/tmp && "
        f"mount --bind {w}/resolv.conf {r}/etc/resolv.conf && "
        f"mount --bind {w}/hosts {r}/etc/hosts && "
        f"mkdir -p {r}{OUT} 2>/dev/null; mount --bind {w}/out {r}{OUT} && "
        # Not exec'd: sh stays the namespace's first process, so the
        # browser gets the signal that asks it to end.
        f"chroot {r} setpriv --reuid={NOBODY} --regid={NOBODY} "
        f"--clear-groups env -i PATH=/usr/bin:/bin {envs} "
        + " ".join(shell_quote(a) for a in argv))
    return self.b.client.argv(
        ["unshare", "-m", "-p", "--fork", "--kill-child", "--propagation",
         "private", "sh", "-c", script])

  def prepare(self, browser, run):
    """The run's directory, its home and profile, trusting the CA."""
    run_dir = f"{OUT}/{run}"
    host_dir = os.path.join(self.work, "out", run)
    os.makedirs(os.path.join(host_dir, "home"))
    os.makedirs(os.path.join(host_dir, "profile"))
    for d in ("", "home", "profile"):
      os.chown(os.path.join(host_dir, d), NOBODY, NOBODY)
    db = (f"{run_dir}/home/.pki/nssdb" if browser == "chromium"
          else f"{run_dir}/profile")
    if browser == "firefox":
      with open(os.path.join(host_dir, "profile", "user.js"), "w",
                encoding="utf-8") as f:
        f.write(firefox_user_js())
    setup = (f"mkdir -p {db} && certutil -N -d sql:{db} --empty-password && "
             f"certutil -A -d sql:{db} -n f-l7-test-ca -t C,, -i {OUT}/ca.pem")
    r = subprocess.run(self.in_root(["sh", "-c", setup],
                                    {"HOME": f"{run_dir}/home"}),
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
      raise RuntimeError(f"certutil: {r.stderr.strip()}")
    return run_dir, host_dir

  def browse(self, browser, run, steps, during=None, timeout=None):
    """`browser` on the driver page with `steps`: (its result or None,
    the server's log lines of the run, the run's directory). `during`,
    if given, runs on a thread beside it with the log's length at the
    start. Chromium is told to use QUIC for FORCE_QUIC."""
    run_dir, host_dir = self.prepare(browser, run)
    url = driver_url(run, steps)
    env = {"HOME": f"{run_dir}/home"}
    if browser == "chromium":
      argv = chromium_argv(run_dir, url, FORCE_QUIC)
    else:
      argv = firefox_argv(run_dir, url)
      env.update({"MOZ_LOG": FIREFOX_LOG,
                  "MOZ_LOG_FILE": f"{run_dir}/http.log",
                  "MOZ_HEADLESS": "1"})
    start = len(records(self.log))
    t = None
    if during is not None:
      t = threading.Thread(target=during, args=(start,), daemon=True)
      t.start()
    if timeout is None:
      timeout = sum((s["timeout_ms"] + s["wait_ms"]) / 1000
                    for s in steps) + 45
    with open(os.path.join(host_dir, "stdout.log"), "w",
              encoding="utf-8") as out:
      p = subprocess.Popen(self.in_root(argv, env), stdout=out,
                           stderr=subprocess.STDOUT, start_new_session=True)
      result = None
      deadline = time.monotonic() + timeout
      while time.monotonic() < deadline and p.poll() is None:
        result = result_of(records(self.log)[start:], run)
        if result is not None:
          break
        time.sleep(0.2)
      # The browser asked to end first, so its logs are whole.
      try:
        os.killpg(p.pid, signal.SIGTERM)
      except ProcessLookupError:
        pass
      try:
        p.wait(timeout=8)
      except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    if t is not None:
      t.join(timeout=30)
    return result, records(self.log)[start:], host_dir

  def l7_counters(self):
    """f-l7's counters."""
    return self.b.counters()

  def drops_named(self, name):
    """fwd's drop events by f-l7 that name `name`."""
    return [e for e in self.b.drops()
            if e.get("hook") == "l7" and e.get("name") == name]

  def table_add(self, name):
    """`name` into the `blocked` table, at runtime; True once f-l7 has
    taken the write."""
    self.blocked += 1
    r = self.b.control(19, json.dumps({"table": "blocked",
                                       "entries": [f"{name}=1"]}).encode())
    took = self.gw.wait_log(self.b.l7_text, "table update taken",
                            self.blocked + self.updates_before, timeout=5)
    return r.get("added") == 1 and took is not None

  def mark_updates(self):
    """Counts the table updates f-l7 took so far (a new f-l7 logs from
    zero)."""
    self.updates_before = self.b.l7_text().count("table update taken")
    self.blocked = 0

  def curl(self, url, opts, timeout=10):
    """curl from the client: (exit code, http version, seconds, body)."""
    host = url.split("/")[2]
    addr = {"good": SERVER, "bad": BAD, "cdn": CDN, "ech": ECH}[
        host.split(".")[-2]]
    t0 = time.monotonic()
    r = self.b.client.run(
        f"curl -s --cacert {self.work}/ca.pem {opts} --max-time {timeout} "
        f"--resolve {host}:443:{addr} -w '\\n%{{http_version}} "
        f"%{{time_appconnect}}' {url}")
    took = time.monotonic() - t0
    lines = r.stdout.splitlines()
    tail = lines[-1].split() if lines else ["0", "0"]
    return r.returncode, tail[0], took, "\n".join(lines[:-1]), float(
        tail[1]) if len(tail) > 1 else 0.0


def shell_quote(s):
  """`s` quoted for sh."""
  return "'" + str(s).replace("'", "'\\''") + "'"


def make_gateway(gw):
  """test_l7_gateway.Bench (`gw.Bench`) with only the client and the
  server, the server with the four origins' addresses."""

  class _Gateway(gw.Bench):
    """The client and the server; no other peer runs."""

    def up(self):
      """Private /run, /sys and bpffs; the client and the server."""
      sh = gw.sh
      sh("mount -t tmpfs tmpfs /run", check_rc=True)
      sh("mount -t sysfs sysfs /sys", check_rc=True)
      sh("mount -t bpf bpf /sys/fs/bpf", check_rc=True)
      os.makedirs("/run/f", mode=0o755)
      os.makedirs("/run/f-l7", mode=0o755)
      os.chown("/run/f-l7", 65534, 65534)
      sh("ip link set lo up")
      with open("/proc/sys/net/ipv4/ip_forward", "w", encoding="ascii") as f:
        f.write("1\n")
      self.client = gw.Ns("client")
      self.server = gw.Ns("server")
      self.xdp_o = os.path.join(self.work, "xdp_pass.bpf.o")
      arch = os.uname().machine
      sh(["clang", "-O2", "-target", "bpf",
          f"-I/usr/include/{arch}-linux-gnu", "-c", gw.XDP_PASS, "-o",
          self.xdp_o], check_rc=True)
      self.link(self.client, "lan0", "cl0", ("10.0.0.1", "10.0.0.2"))
      self.link(self.server, "wan0", "sv0", ("203.0.113.1", SERVER))
      mac = json.loads(self.server.run("ip -j link show sv0").stdout)[0][
          "address"]
      for addr in SITES:
        if addr != SERVER:
          self.server.run(f"ip addr add {addr}/24 dev sv0", check_rc=True)
          sh(f"ip neigh replace {addr} lladdr {mac} dev wan0")

  return _Gateway


# --- the scenarios -------------------------------------------------------

def scenario_curl(t):
  """curl --http3 as the baseline."""
  check = t.gw.check
  print("curl: the baseline")
  rc, ver, took, body, _ = t.curl("https://h3.good.example/curl",
                                  "--http3-only")
  check("curl --http3-only: an allowed name over HTTP/3",
        rc == 0 and ver == "3" and "proto=h3" in body,
        (rc, ver, body))
  rc, ver, took, _, _ = t.curl("https://www.bad.example/curl", "--http3",
                               timeout=20)
  print(f"  curl --http3, a denied name: exit {rc} in {took:.2f} s")
  check("curl --http3: a denied name fails (QUIC dropped, TCP reset)",
        rc != 0, (rc, ver))
  rc, _, took3, _, _ = t.curl("https://www.bad.example/curl",
                              "--http3-only", timeout=20)
  print(f"  curl --http3-only, a denied name: exit {rc} in {took3:.2f} s")
  check("curl --http3-only: a denied name fails", rc != 0, rc)
  recs = records(t.log)
  check("no server read a hello for the denied name",
        not hellos_for(recs, "www.bad.example"),
        hellos_for(recs, "www.bad.example"))
  evs = t.drops_named("www.bad.example")
  check("its drop events name it, the QUIC flows' as UDP",
        any(e.get("proto") == "udp" for e in evs) and
        any(e.get("proto") == "tcp" for e in evs),
        [(e.get("proto"), e.get("dst_port")) for e in evs])


def browse_steps():
  """The `browse` plan."""
  return [
      step("dns-h3", "https://h3.good.example/a"),
      step("dns-h3-again", "https://h3.good.example/b"),
      step("altsvc-first", "https://alt.good.example/a"),
      step("altsvc-upgraded", "https://alt.good.example/b", wait_ms=300),
      step("denied", "https://www.bad.example/a", timeout_ms=40000),
      step("cdn-allowed", "https://a.cdn.example/a"),
      step("cdn-denied-name", "https://blocked.cdn.example/a",
           timeout_ms=40000),
      step("ech", "https://hidden.ech.example/a", timeout_ms=40000),
  ]


def scenario_browse(t, browser):
  """Allowed, denied, coalesced and ECH names, one browser."""
  check = t.gw.check
  print(f"browse ({browser}): HTTP/3 by name")
  watched = ("www.bad.example", "blocked.cdn.example", "hidden.ech.example")
  drops0 = {n: len(t.drops_named(n)) for n in watched}
  res, recs, run_dir = t.browse(browser, f"{browser}-browse",
                                browse_steps())
  if not check(f"{browser}: the driver page ran and posted its results",
               res is not None, run_dir):
    return
  print(f"  {res.get('ua')}")
  s = by_label(res)
  for label, st in s.items():
    print(f"  {label}: proto={st.get('proto')!r} ms={st.get('ms', 0):.0f} "
          f"connect_ms={st.get('connect_ms')} "
          f"{'error=' + st['error'] if st.get('error') else 'ok'} "
          f"{st.get('body', '').strip()}")
  check(f"{browser}: a name whose HTTPS record says h3 loads over HTTP/3",
        is_h3(s.get("dns-h3")), s.get("dns-h3"))
  check(f"{browser}: and the next request reuses that connection",
        is_h3(s.get("dns-h3-again")) and
        conn_of(s.get("dns-h3-again")) == conn_of(s.get("dns-h3")),
        s.get("dns-h3-again"))
  check(f"{browser}: a name with only Alt-Svc loads over TCP first",
        "proto=http/1.1" in s.get("altsvc-first", {}).get("body", ""),
        s.get("altsvc-first"))
  alt_quic = hellos_for(recs, "alt.good.example", "quic")
  check(f"{browser}: then tries HTTP/3, and its QUIC hello reaches the "
        "server", bool(alt_quic), alt_quic)
  if browser == "chromium":
    # Chromium's own refusal of the test's root over QUIC (see
    # chromium_argv): the upgrade is tried, allowed, and given up.
    print(f"  {browser}: after Alt-Svc: "
          f"{s.get('altsvc-upgraded', {}).get('proto')!r} (QUIC with a "
          "root Chromium does not ship: QUIC_CERT_ROOT_NOT_KNOWN)")
  else:
    check(f"{browser}: and the next request goes over HTTP/3",
          is_h3(s.get("altsvc-upgraded")), s.get("altsvc-upgraded"))
  d = s.get("denied", {})
  check(f"{browser}: a denied name does not load", "error" in d, d)
  bad = hellos_for(recs, "www.bad.example")
  check(f"{browser}: no server read a hello for it (QUIC or TCP)", not bad,
        bad)
  print(f"  {browser}: the denied name failed after {d.get('ms', 0):.0f} ms")
  quic_hellos = [r for r in recs if r.get("ev") == "hello" and
                 r.get("proto") == "quic"]
  sizes = sorted({r.get("bytes") for r in quic_hellos})
  groups = sorted({tuple(r.get("groups") or []) for r in quic_hellos})
  ech = {r.get("ech") for r in quic_hellos}
  print(f"  {browser}: QUIC hellos read: {len(quic_hellos)}, sizes "
        f"{sizes}, key share groups {groups}, ECH extension {ech}")
  pq = [r for r in quic_hellos if 0x11EC in (r.get("groups") or [])]
  if pq:
    check(f"{browser}: its post-quantum hellos (X25519MLKEM768, more than "
          "one Initial) were read and allowed", all(
              (r.get("bytes") or 0) > 1100 for r in pq), pq[:1])
  else:
    print(f"  {browser}: offered no X25519MLKEM768 key share over QUIC")
  ev = t.drops_named("www.bad.example")[drops0.get("www.bad.example", 0):]
  check(f"{browser}: the denied name's drop events name it", bool(ev))
  print(f"  {browser}: its drop events: "
        f"{[(e.get('proto'), e.get('dst_port')) for e in ev]}")
  check(f"{browser}: the browser tried it over QUIC, and the drop event "
        "of that flow says UDP", any(e.get("proto") == "udp" for e in ev),
        [(e.get("proto"), e.get("dst_port")) for e in ev])
  cdn = s.get("cdn-denied-name", {})
  coalesced = "error" not in cdn and conn_of(cdn) == conn_of(
      s.get("cdn-allowed"))
  what = ("loaded on the connection to a.cdn.example (coalesced)"
          if coalesced else cdn.get("error") or cdn.get("body"))
  print(f"  {browser}: blocked.cdn.example after a.cdn.example: {what}; "
        f"requests the server answered for it: "
        f"{len(requests_for(recs, 'blocked.cdn.example'))}")
  check(f"{browser}: blocked.cdn.example never had a hello of its own "
        "read by a server", not hellos_for(recs, "blocked.cdn.example"),
        hellos_for(recs, "blocked.cdn.example"))
  e = s.get("ech", {})
  public = hellos_for(recs, "public.ech.example")
  print(f"  {browser}: hidden.ech.example (ECH key in DNS): "
        f"{e.get('error') or e.get('body', '').strip()} after "
        f"{e.get('ms', 0):.0f} ms; hellos read with the public name: "
        f"{[(r.get('proto'), r.get('ech')) for r in public]}")
  check(f"{browser}: hidden.ech.example's own name never reached a server",
        not hellos_for(recs, "hidden.ech.example"))
  for name in ("hidden.ech.example", "blocked.cdn.example"):
    evs = t.drops_named(name)[drops0[name]:]
    print(f"  {browser}: drop events naming {name}: "
          f"{[(e.get('proto'), e.get('dst_port')) for e in evs]}")


def scenario_flip(t, browser):
  """A name blocked at runtime while the browser holds a connection."""
  check = t.gw.check
  print(f"flip ({browser}): a name blocked at runtime, mid-connection")
  name = f"flip-{browser}.good.example"
  t.mark_updates()
  taken = {}

  def block(start):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
      if any(r.get("path") == "/1" for r in
             requests_for(records(t.log)[start:], name)):
        taken["t"] = time.time()
        taken["ok"] = t.table_add(name)
        return
      time.sleep(0.05)

  steps = [step("first", f"https://{name}/1"),
           step("same-connection", f"https://{name}/2", wait_ms=4000),
           step("closing", f"https://{name}/close"),
           step("new-connection", f"https://{name}/3", wait_ms=500,
                timeout_ms=40000)]
  res, recs, run_dir = t.browse(browser, f"{browser}-flip", steps,
                                during=block)
  if not check(f"{browser}: the driver page ran", res is not None, run_dir):
    return
  s = by_label(res)
  for label, st in s.items():
    print(f"  {label}: proto={st.get('proto')!r} ms={st.get('ms', 0):.0f} "
          f"{st.get('error') or st.get('body', '').strip()}")
  check(f"{browser}: the name loads over HTTP/3, then is blocked "
        "(table add, no reload)", is_h3(s.get("first")) and
        taken.get("ok"), (s.get("first"), taken))
  check(f"{browser}: the open connection goes on (its decision stands)",
        is_h3(s.get("same-connection")) and
        conn_of(s.get("same-connection")) == conn_of(s.get("first")),
        s.get("same-connection"))
  n = s.get("new-connection", {})
  check(f"{browser}: once the server closed it, the next connection is "
        "denied", "error" in n, n)
  late = [r for r in hellos_for(recs, name)
          if r["t"] > taken.get("t", 0)]
  check(f"{browser}: no hello for the name reached a server after the "
        "block", "t" in taken and not late, late)
  print(f"  {browser}: the new connection failed after {n.get('ms', 0):.0f}"
        " ms")


def scenario_timing(t, browser, n):
  """Handshake times, held and not."""
  check = t.gw.check
  print(f"timing ({browser}): {n} new HTTP/3 connections, held and not")
  steps = [step(f"c{i}", f"https://hs.good.example/close?{i}", wait_ms=300)
           for i in range(n)]
  out = {}
  for label, policy, bundle in (("held", POLICY, "bundle"),
                                ("no L7", NOL7_POLICY, "nol7")):
    t.use(policy, bundle)
    res, _, run_dir = t.browse(browser, f"{browser}-timing-{bundle}", steps)
    if res is None:
      check(f"{browser}: the driver page ran ({label})", False, run_dir)
      return
    ss = res["steps"]
    out[label] = [st["connect_ms"] for st in ss
                  if is_h3(st) and st.get("connect_ms") is not None]
    print(f"  {label}: {len(out[label])} of {n} over HTTP/3, connect ms "
          f"p50 {percentile(out[label], 0.5)} p90 "
          f"{percentile(out[label], 0.9)} max {max(out[label], default=None)}")
  t.use(POLICY, "bundle")
  held, free = out["held"], out["no L7"]
  check(f"{browser}: every connection over HTTP/3 both ways",
        len(held) == n and len(free) == n, (len(held), len(free)))
  check(f"{browser}: held handshakes all under 250 ms (no probe timeout)",
        held and max(held) < 250, held)
  check(f"{browser}: the median within 10 ms of the box with no rule by "
        "name", held and free and
        percentile(held, 0.5) - percentile(free, 0.5) < 10,
        (percentile(held, 0.5), percentile(free, 0.5)))


def scenario_failmode(t, browser):
  """f-l7 stopped: the zone fails closed."""
  check = t.gw.check
  print(f"failmode ({browser}): f-l7 stopped, closed")
  t.b.stop_l7()
  time.sleep(1.3)
  steps = [step("h3-name", "https://fc.good.example/a", timeout_ms=40000),
           step("tcp-name", "https://alt.good.example/fc", timeout_ms=40000)]
  res, recs, run_dir = t.browse(browser, f"{browser}-failmode", steps)
  check(f"{browser}: f-l7 back", t.b.start_l7(), t.b.l7_text()[-500:])
  if not check(f"{browser}: the driver page ran", res is not None, run_dir):
    return
  s = by_label(res)
  for label, st in s.items():
    print(f"  {label}: ms={st.get('ms', 0):.0f} "
          f"{st.get('error') or st.get('body', '').strip()}")
  check(f"{browser}: f-l7 stopped, neither name loads",
        all("error" in s.get(k, {}) for k in ("h3-name", "tcp-name")), s)
  check(f"{browser}: and no hello reached a server",
        not hellos_for(recs, "fc.good.example") and
        not hellos_for(recs, "alt.good.example"),
        hellos_for(recs, "fc.good.example"))
  res, _, _ = t.browse(browser, f"{browser}-failmode-back",
                       [step("back", "https://fc.good.example/b")])
  check(f"{browser}: f-l7 back, the name loads over HTTP/3",
        is_h3(by_label(res).get("back")), res)


SCENARIOS = ("curl", "browse", "flip", "timing", "failmode")
# The allowed origins Chromium is told to use QUIC for (chromium_argv):
# what it learns of the others is what it uses.
FORCE_QUIC = ("h3.good.example:443", "a.cdn.example:443",
              "flip-chromium.good.example:443", "hs.good.example:443",
              "fc.good.example:443")
BROWSERS = ("chromium", "firefox")


def run(args):
  """The scenarios, inside the namespaces."""
  gw = load_gateway()
  t = Bench(gw, argparse.Namespace(
      fwd=args.fwd, f_l7=args.f_l7, fwl_root=args.fwl_root, keep=args.keep,
      quic_python=args.quic_python, rootfs=args.rootfs))
  try:
    ok = t.up()
    gw.check("fwd and f-l7 on the policy", ok)
    t.mark_updates()
    for name in SCENARIOS:
      if args.only and name not in args.only:
        continue
      if name == "curl":
        scenario_curl(t)
        continue
      for browser in args.browsers:
        if name == "browse":
          scenario_browse(t, browser)
        elif name == "flip":
          scenario_flip(t, browser)
        elif name == "timing":
          scenario_timing(t, browser, args.connections)
        elif name == "failmode":
          scenario_failmode(t, browser)
    if args.keep:
      print(f"work directory: {t.work}")
  finally:
    t.down()
  print(f"{gw.PASS} passed, {gw.FAIL} failed")
  return 0 if gw.FAIL == 0 else 1


def parse_args(argv=None):
  """The command line."""
  ap = argparse.ArgumentParser(
      description=__doc__.split("\n")[0], epilog=__doc__.split("\n\n", 1)[1],
      formatter_class=argparse.RawDescriptionHelpFormatter)
  ap.add_argument("--fwd", default=os.path.join(REPO, "build", "fwd"))
  ap.add_argument("--f-l7", dest="f_l7",
                  default=os.path.join(REPO, "build", "f-l7"))
  ap.add_argument("--fwl-root", default=os.path.join(REPO, "fwl"))
  ap.add_argument("--quic-python", default=sys.executable,
                  help="a Python with aioquic, for the origins")
  ap.add_argument("--image", default=IMAGE,
                  help="the browsers' image, exported when --rootfs has "
                  "no tree (default %(default)s)")
  ap.add_argument("--rootfs",
                  help="the browsers' root file system: used if it holds "
                  "one, else the image is exported there and kept")
  ap.add_argument("--tmp", default="/var/tmp",
                  help="where a temporary export goes (removed after)")
  ap.add_argument("--only", nargs="*", choices=SCENARIOS)
  ap.add_argument("--browsers", nargs="*", choices=BROWSERS,
                  default=list(BROWSERS))
  ap.add_argument("--connections", type=int, default=20,
                  help="new connections a browser makes in `timing`")
  ap.add_argument("--keep", action="store_true",
                  help="keep the work directory (logs, NetLogs)")
  return ap.parse_args(argv)


def main():
  """Finds the browsers, isolates itself, runs the scenarios."""
  args = parse_args()
  if os.environ.get("F_L7_ISOLATED") == "1":
    # Ns enters its namespaces with `nsenter -t <pid>`, which opens
    # /proc/<pid>/ns/net: only this pid namespace's own /proc makes
    # that path the holder's and not the host's process of that number.
    if os.readlink("/proc/self") != str(os.getpid()):
      print("FAIL: /proc is not this pid namespace's (--mount-proc)")
      return 1
    return run(args)
  if os.geteuid() != 0:
    print("SKIP: needs root (it runs in namespaces of its own)")
    return SKIP
  r = subprocess.run([args.quic_python, "-c", "import aioquic"],
                     capture_output=True)
  if r.returncode != 0:
    print(f"SKIP: {args.quic_python} has no aioquic (--quic-python)")
    return SKIP
  root, made = find_rootfs(args)
  if root is None:
    print(f"SKIP: {made}")
    return SKIP
  try:
    env = dict(os.environ, F_L7_ISOLATED="1")
    # The paths again, resolved (the last of an option counts).
    return subprocess.call(
        ["unshare", "--net", "--mount", "--propagation", "private",
         "--pid", "--fork", "--kill-child", "--mount-proc", "--",
         sys.executable, "-u", os.path.abspath(__file__)] + sys.argv[1:]
        + ["--fwd", os.path.abspath(args.fwd),
           "--f-l7", os.path.abspath(args.f_l7),
           "--fwl-root", os.path.abspath(args.fwl_root),
           "--quic-python", os.path.abspath(args.quic_python),
           "--rootfs", os.path.abspath(root)], env=env)
  finally:
    if made is True:
      shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
  sys.exit(main())
