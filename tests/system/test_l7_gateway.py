#!/usr/bin/env python3
"""Layer 7 filtering end to end: a real fwd, a real f-l7, a gateway.

LAYER7_PHASE1.md milestone 4. The compiler's oracles hold the park's
BPF to its model packet by packet, and the C++ tests hold f-l7's state
machine to its fakes; this holds the whole path. A policy with Layer 7
rules is compiled with the in-tree fwl, a real `fwd` loads it onto a
masquerading gateway between a client namespace and a server namespace
and hands the park to a real `f-l7`, which runs as `nobody` with no
capability at all. Real clients (curl, Python's ssl, raw TCP) talk to
real servers through it.

  client 10.0.0.2 fd00:a::2 --cl0==lan0-- box --wan0==sv0-- server
                                    (masquerade)        203.0.113.2
                                                        fd00:b::2

Scenarios, each with its control (`--only` picks):

  sni       curl over TLS: an allowed name gets its answer, a denied one
            fails at once with a RST, and no server socket is left
            established; a drop event names the rule and the name.
  http      the same by Host, with curl over HTTP.
  shapes    a hello in 1, 2 and 10 segments, in 2 and 3 records, and
            3,000 bytes past it in the same write: the server gets every
            byte, in order (SHA-256 of what was sent and what arrived).
  compare   what the server received of re-injected segments, field by
            field, against what the client sent (prototypes/l7-park
            pktcmp.py): the translation, TTL one less, the rest equal.
  ipv6      routed IPv6, allow and deny.
  tracker   the egress tracker sees f-l7's re-injected segments marked
            and leaves them alone.
  attack    prototypes/l7-park's evasion client, four attacks, 40 times
            each: the server never receives the denied name.
  loss      10% loss, reordering and duplication on the client's link
            and 10% loss after the box: every connection completes, and
            the guard answers retransmissions of the decided bytes.
  fastopen  TCP Fast Open with curl (the client's namespace sends data
            in its SYN): the box's tc companion takes the data off the
            SYN, the client sends it again, and it is held and decided;
            no SYN with data reaches the server.
  failmode  f-l7 stopped (closed): a held flow's data does not reach
            the server, and both ends are reset at once (the tc
            companion), so clients fail at once and no server socket is
            left established; f-l7 back: flows decided again at once;
            killed with a flow pending, restarted, the flow completes on
            its retransmission.
  bypass    a zone with `l7_unavailable = bypass` forwards uninspected
            while f-l7 is stopped.
  status    what fwd says of f-l7: `show l7`, the flows with their
            names and their rules by file and line, a pattern, and the
            switch refused while holding.
  caps      the per-source cap refuses at once with RSTs; the deadline
            decides a hello that never ends.
  tobox     a connection to the box itself (a TLS server on its LAN
            address, 443) is not held, whatever its name: it reaches the
            box's server, the park counts it `local`, and no flow is
            listed for it; through the box the same name is denied.
  tables    table entries written at runtime reach f-l7 without a
            reload: a name allowed only to the sources of a table is
            denied, allowed from the next connection once the client is
            added (`table add`), and denied again once it is taken out
            (`table del`); a name table only f-l7 reads takes writes the
            same way.
  records   `l7_names = all`: an allowed name is a flow record (fwd's
            `flows`, hook `l7`, the rule and the name), and f-l7 bounds
            how many a second a zone makes (`--names-per-s`).

Run as root; it puts itself in a network and mount namespace of its own
(nothing of the host's network, /run or bpffs is touched):
  sudo tests/system/test_l7_park.py --fwd build/fwd --f-l7 build/f-l7
Exits 0 when every check passes, 1 otherwise, 77 when not root.
"""
import argparse
import ctypes
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PEERS = os.path.join(HERE, "l7", "l7_peers.py")
# fwd pins the park's tally here, by name (fd.yaml `pin_path`).
STATS_PIN = "/sys/fs/bpf/f/fwl_l7_stats"
PKTCMP = os.path.join(HERE, "l7", "pktcmp.py")
ATTACK = os.path.join(HERE, "l7", "attack.py")
# The evasion client's source: on no interface of the client's
# namespace, so its own stack never answers the server's segments.
ATTACK_SRC = "10.0.0.3"
XDP_PASS = os.path.join(HERE, "lib", "xdp_pass.bpf.c")

PASS = 0
FAIL = 0

SERVER4 = "203.0.113.2"
SERVER6 = "fd00:b::2"
MARK = 0x10000000

POLICY = """\
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".bad.example"
drop if pkt.dst_port == 80 and http.host ends_with ".bad.example"
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
allow if pkt.dst_ip6 in [fd00:b::/64]
redirect to wan

@xdp(wan)
allow if pkt.src_ip6 in [fd00:b::/64] and conntrack(pkt).state == established
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""
# f's XDP redirect routes IPv4 by the FIB and bridges IPv6 (the frame
# leaves with the MACs it came with), so IPv6 is `allow`ed to the
# kernel's forwarding: decided by f-l7 all the same.
# The deny rules' index in the lan block, as drop events name them.
SNI_RULE = 1
HOST_RULE = 2

# `bypass` needs one way forward after the L7 rules: IPv4 alone here.
# The box's own server on its LAN address, admitted after the rules by
# name; the masquerade leaves the LAN's own network alone.
TOBOX_POLICY = POLICY.replace(
    "masquerade if pkt.src_ip in [10.0.0.0/24]\n",
    "masquerade if pkt.src_ip in [10.0.0.0/24] and "
    "not pkt.dst_ip in [10.0.0.0/24]\n").replace(
        "allow if pkt.dst_ip6 in [fd00:b::/64]\n",
        "allow if pkt.dst_ip == 10.0.0.1\n"
        "allow if pkt.dst_ip6 in [fd00:b::/64]\n")
BOX4 = "10.0.0.1"

# A name allowed only to the sources of a table, a name table only
# f-l7 reads, and the names of allowed connections recorded.
TABLES_POLICY = """\
table trusted { kind = cidr4 max = 100 source = "@WORK@/trusted.txt" \
writable = true }
table blocked { kind = fqdn max = 100 source = "@WORK@/blocked.txt" \
writable = true }
zone lan = [lan0] { l7_names = all }
zone wan = [wan0]

@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
redirect to wan if pkt.dst_port == 443 and pkt.src_ip in trusted and \
tls.sni == "only.trusted.example"
drop if pkt.dst_port == 443 and tls.sni == "only.trusted.example"
drop if pkt.dst_port == 443 and tls.sni in blocked
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""

BYPASS_POLICY = POLICY.replace(
    "zone lan = [lan0]", "zone lan = [lan0] { l7_unavailable = bypass }"
).replace("allow if pkt.dst_ip6 in [fd00:b::/64]\n", "")


def check(name, ok, detail=""):
  """Counts and prints one assertion."""
  global PASS, FAIL
  if ok:
    PASS += 1
    print(f"  ok   {name}")
  else:
    FAIL += 1
    print(f"  FAIL {name}{(': ' + str(detail)) if detail else ''}")
  return ok


def sh(cmd, check_rc=False, **kw):
  """Runs a command line, its output captured."""
  r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                     text=True, **kw)
  if check_rc and r.returncode != 0:
    raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
  return r


class Ns:
  """A network namespace of a process that sleeps: commands run in it
  through nsenter."""

  def __init__(self, name):
    self.name = name
    self.proc = subprocess.Popen(["unshare", "-n", "sleep", "infinity"])
    time.sleep(0.05)

  def argv(self, argv):
    """`argv` as run in the namespace."""
    return ["nsenter", "-t", str(self.proc.pid), "-n", "--"] + list(argv)

  def run(self, cmd, **kw):
    """Runs a shell line in the namespace."""
    return sh(self.argv(["sh", "-c", cmd]), **kw)

  def popen(self, argv, **kw):
    """Starts `argv` in the namespace."""
    return subprocess.Popen(self.argv(argv), **kw)

  def close(self):
    """Ends the namespace."""
    self.proc.kill()
    self.proc.wait()


class Bench:
  """The gateway: this process's namespace is the box."""

  def __init__(self, args):
    self.args = args
    self.work = tempfile.mkdtemp(prefix="f-l7-park-")
    os.chmod(self.work, 0o755)
    self.client = None
    self.server = None
    self.fwd = None
    self.l7 = None
    self.srv = None
    self.bundle = None
    self.pin = "/sys/fs/bpf"
    self.sock = f"ipc://{self.work}/fd.sock"
    self.stats = "/run/f-l7/stats.json"

  # --- the namespaces ---------------------------------------------------

  def up(self):
    """Private /run and bpffs, the two peers, the veths, the server."""
    sh("mount -t tmpfs tmpfs /run", check_rc=True)
    # This namespace's interfaces, where fwd and the kernel's own
    # helpers look for them.
    sh("mount -t sysfs sysfs /sys", check_rc=True)
    sh("mount -t bpf bpf /sys/fs/bpf", check_rc=True)
    os.makedirs("/run/f", mode=0o755)
    os.makedirs("/run/f-l7", mode=0o755)
    os.chown("/run/f-l7", 65534, 65534)
    sh("ip link set lo up")
    for knob in ("net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"):
      with open(f"/proc/sys/{knob}", "w", encoding="ascii") as f:
        f.write("1\n")
    self.client = Ns("client")
    self.server = Ns("server")
    xdp_o = os.path.join(self.work, "xdp_pass.bpf.o")
    arch = os.uname().machine
    sh(["clang", "-O2", "-target", "bpf", f"-I/usr/include/{arch}-linux-gnu",
        "-c", XDP_PASS, "-o", xdp_o], check_rc=True)
    for ns, here, there, a4, b4, a6, b6 in (
        (self.client, "lan0", "cl0", "10.0.0.1", "10.0.0.2", "fd00:a::1",
         "fd00:a::2"),
        (self.server, "wan0", "sv0", "203.0.113.1", "203.0.113.2",
         "fd00:b::1", "fd00:b::2")):
      sh(f"ip link add {here} type veth peer name {there}", check_rc=True)
      sh(f"ip link set {there} netns {ns.proc.pid}", check_rc=True)
      sh(f"ip addr add {a4}/24 dev {here}")
      sh(f"ip addr add {a6}/64 dev {here} nodad")
      sh(f"ip link set {here} up")
      ns.run(f"ip link set lo up; ip addr add {b4}/24 dev {there}; "
             f"ip addr add {b6}/64 dev {there} nodad; "
             f"ip link set {there} up; ip route add default via {a4}; "
             f"ip -6 route add default via {a6}", check_rc=True)
      # A veth leaves the TCP checksum to the "hardware" (CHECKSUM_
      # PARTIAL), which a frame redirected by XDP never gets: the peers
      # compute their own, as a NIC would, and send wire-sized segments.
      ns.run(f"ethtool -K {there} tx off tso off gso off", check_rc=True)
      sh(f"ethtool -K {here} tx off tso off gso off")
      # A redirect into a veth is delivered only where the peer runs
      # XDP of its own.
      ns.run(f"ip link set {there} xdpdrv obj {xdp_o} sec xdp",
             check_rc=True)
      mac_here = json.loads(sh(f"ip -j link show {here}").stdout)[0][
          "address"]
      mac_there = json.loads(ns.run(f"ip -j link show {there}").stdout)[0][
          "address"]
      sh(f"ip neigh replace {b4} lladdr {mac_there} dev {here}")
      sh(f"ip neigh replace {b6} lladdr {mac_there} dev {here}")
      ns.run(f"ip neigh replace {a4} lladdr {mac_here} dev {there}; "
             f"ip neigh replace {a6} lladdr {mac_here} dev {there}")
    cert = os.path.join(self.work, "cert.pem")
    key = os.path.join(self.work, "key.pem")
    sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj",
        "/CN=f-l7-test", "-keyout", key, "-out", cert], check_rc=True)
    self.srv_log = os.path.join(self.work, "server.jsonl")
    self.srv = self.server.popen(
        [sys.executable, PEERS, "server", cert, key, self.srv_log],
        stdout=subprocess.PIPE, text=True)
    self.srv.stdout.readline()

  def down(self):
    """Everything this bench started."""
    self.stop_l7()
    self.stop_fwd()
    for p in (self.srv,):
      if p is not None and p.poll() is None:
        p.kill()
    for ns in (self.client, self.server):
      if ns is not None:
        ns.close()
    for dev in ("lan0", "wan0"):
      sh(f"ip link del {dev}")
    if not self.args.keep:
      shutil.rmtree(self.work, ignore_errors=True)

  # --- the policy, fwd and f-l7 -----------------------------------------

  def compile(self, text, name="bundle"):
    """`text` compiled by the in-tree fwl into a bundle directory."""
    src = os.path.join(self.work, f"{name}.fw")
    with open(src, "w", encoding="utf-8") as f:
      f.write(text)
    out = os.path.join(self.work, name)
    shutil.rmtree(out, ignore_errors=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [self.args.fwl_root] + [p for p in [env.get("PYTHONPATH")] if p])
    r = sh([sys.executable, "-c", "from fwl.cli import main; main()",
            "compile", src, "--bundle", out], env=env)
    if r.returncode != 0:
      raise RuntimeError(f"fwl compile: {r.stderr.strip()}")
    return out

  def start_fwd(self, bundle, l7=True):
    """fwd on `bundle`, f-l7's handoff on /run/f/l7.sock."""
    self.stop_fwd()
    self.bundle = bundle
    root = os.path.join(self.work, "fdroot")
    os.makedirs(root, exist_ok=True)
    link = os.path.join(root, "current")
    if os.path.lexists(link):
      os.remove(link)
    os.symlink(bundle, link)
    cfg = os.path.join(root, "fd.yaml")
    with open(cfg, "w", encoding="utf-8") as f:
      f.write(f"pin_path: {self.pin}/f\nsocket: {self.sock}\n"
              "log_level: debug\nwatch:\n  enabled: false\n"
              f"l7:\n  enabled: {'true' if l7 else 'false'}\n"
              f"  mark: {MARK}\n  socket: /run/f/l7.sock\n"
              "  group: nogroup\n")
    self.fwd_log = os.path.join(self.work, "fwd.log")
    log = open(self.fwd_log, "a", encoding="utf-8")
    self.fwd = subprocess.Popen(
        [self.args.fwd, "-c", cfg, "--bundle-dir", root, "run"],
        stdout=log, stderr=subprocess.STDOUT)
    for _ in range(80):
      text = self.fwd_text()
      if self.fwd.poll() is not None or "Engine running" in text:
        break
      time.sleep(0.1)
    return self.fwd.poll() is None

  def fwd_text(self):
    """fwd's log so far."""
    try:
      with open(self.fwd_log, encoding="utf-8", errors="replace") as f:
        return f.read()
    except OSError:
      return ""

  def stop_fwd(self):
    """fwd gone, its programs and pins with it."""
    if self.fwd is not None and self.fwd.poll() is None:
      self.fwd.terminate()
      try:
        self.fwd.wait(timeout=10)
      except subprocess.TimeoutExpired:
        self.fwd.kill()
    self.fwd = None
    for dev in ("lan0", "wan0"):
      sh(f"ip link set dev {dev} xdp off")
      # The tc companion and the egress tracker, should fwd have died
      # without taking them off.
      sh(f"tc qdisc del dev {dev} clsact")
    shutil.rmtree(os.path.join(self.pin, "f"), ignore_errors=True)

  def start_l7(self, *extra):
    """f-l7 as nobody, with no capability, connected and handed off."""
    self.stop_l7()
    self.l7_log = os.path.join(self.work, "f-l7.log")
    log = open(self.l7_log, "a", encoding="utf-8")
    self.l7 = subprocess.Popen(
        ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
         "--inh-caps=-all", "--bounding-set=-all", "--no-new-privs",
         self.args.f_l7, "--socket", "/run/f/l7.sock", "--stats",
         self.stats, "--log-level", "debug"] + list(extra),
        stdout=log, stderr=subprocess.STDOUT)
    for _ in range(60):
      if "handoff taken" in self.l7_text() or self.l7.poll() is not None:
        break
      time.sleep(0.1)
    # The heartbeat is in before a held flow needs it.
    time.sleep(0.3)
    return "handoff taken" in self.l7_text()

  def l7_text(self):
    """f-l7's log so far."""
    try:
      with open(self.l7_log, encoding="utf-8", errors="replace") as f:
        return f.read()
    except OSError:
      return ""

  def stop_l7(self, sig=signal.SIGTERM):
    """f-l7 gone (SIGTERM, or SIGKILL as a crash)."""
    if self.l7 is not None and self.l7.poll() is None:
      self.l7.send_signal(sig)
      try:
        self.l7.wait(timeout=10)
      except subprocess.TimeoutExpired:
        self.l7.kill()
    self.l7 = None

  def counters(self):
    """f-l7's counters (written once a second)."""
    time.sleep(1.1)
    try:
      with open(self.stats, encoding="utf-8") as f:
        return json.load(f)
    except (OSError, ValueError):
      return {}

  def control(self, cmd, payload=b""):
    """One request on fwd's control socket."""
    import zmq
    ctx = zmq.Context()
    s = ctx.socket(zmq.REQ)
    s.setsockopt(zmq.RCVTIMEO, 3000)
    s.setsockopt(zmq.LINGER, 0)
    s.connect(self.sock)
    s.send(bytes([cmd]) + payload)
    out = json.loads(s.recv().decode())
    s.close()
    ctx.term()
    return out

  def drops(self):
    """fwd's drop events."""
    return self.control(29).get("events", [])

  def status(self):
    """fwd's status."""
    return self.control(3)

  def server_records(self):
    """The server's log so far, one dict a connection."""
    try:
      with open(self.srv_log, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
    except OSError:
      return []

  def wait_server(self, n, timeout=4.0):
    """The server's records once it has at least `n`."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
      recs = self.server_records()
      if len(recs) >= n:
        return recs
      time.sleep(0.05)
    return self.server_records()

  # --- clients ----------------------------------------------------------

  def curl(self, url, name, port, addr=SERVER4, timeout=5, opts=""):
    """curl from the client: (exit code, body, seconds)."""
    t0 = time.monotonic()
    host = f"[{addr}]" if ":" in addr else addr
    r = self.client.run(
        f"curl -sk {opts} --max-time {timeout} "
        f"--resolve {name}:{port}:{host} {url}")
    return r.returncode, r.stdout, time.monotonic() - t0

  def park_stats(self):
    """The park's tally (`fwl_l7_stats`, which the tc companion counts
    into too), summed over CPUs, by the names the bundle's manifest
    gives its slots."""
    with open(os.path.join(self.bundle, "manifest.json"),
              encoding="utf-8") as f:
      names = json.load(f)["l7"]["stat_names"]
    lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
    fd = lib.bpf_obj_get(STATS_PIN.encode())
    if fd < 0:
      return {}
    with open("/sys/devices/system/cpu/possible", encoding="ascii") as f:
      ncpu = 0
      for part in f.read().strip().split(","):
        lo, _, hi = part.partition("-")
        ncpu += int(hi or lo) - int(lo) + 1
    out = {}
    for slot, name in enumerate(names):
      key = ctypes.c_uint32(slot)
      vals = (ctypes.c_uint64 * ncpu)()
      if lib.bpf_map_lookup_elem(fd, ctypes.byref(key), vals) == 0:
        out[name] = sum(vals)
    os.close(fd)
    return out

  def peer(self, *argv):
    """A client of l7_peers.py; its JSON line."""
    r = self.client.run(" ".join(["timeout", "30", sys.executable, PEERS] +
                                 list(argv)))
    try:
      return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
      return {"error": r.stdout + r.stderr}

  def established_on_server(self, port):
    """Server sockets of `port` still established."""
    r = self.server.run(f"ss -Htn state established '( sport = :{port} )'")
    return [line for line in r.stdout.splitlines() if line.strip()]


def scenario_sni(b):
  """Allow and deny by SNI over TLS, through the masquerade."""
  print("sni: allow and deny by the TLS server name")
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("an allowed name gets its answer", rc == 0 and
        "sni=www.good.example" in body, f"curl {rc} {body!r}")
  rc, body, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
  check("a denied name fails at once (curl 35, a RST)", rc == 35 and
        took < 1.0, f"curl {rc} in {took:.3f}s")
  time.sleep(0.3)
  check("no server socket is left established", not
        b.established_on_server(443), b.established_on_server(443))
  recs = [r for r in b.server_records() if r.get("svc") == "tls"]
  check("the server never read the denied hello",
        not any(r.get("sni") == "x.bad.example" for r in recs), recs)
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("a drop event names the rule and the name",
        any(e.get("name") == "x.bad.example" and
            e.get("rule_index") == SNI_RULE and e.get("zone") == "lan" and
            "tls.sni" in e.get("rule", "") and e.get("src") == "10.0.0.2"
            for e in evs), evs)
  check("the allowed flow made no drop event",
        not any(e.get("name") == "www.good.example" for e in evs))
  c = b.counters()
  check("f-l7 allowed one and denied one", c.get("allowed", 0) >= 1 and
        c.get("denied", 0) >= 1, c)


def scenario_http(b):
  """Allow and deny by Host over plain HTTP."""
  print("http: allow and deny by the request's Host")
  rc, body, _ = b.curl("http://ok.example/", "ok.example", 80)
  check("an allowed Host gets its answer", rc == 0 and
        "host=ok.example" in body, f"curl {rc} {body!r}")
  rc, body, took = b.curl("http://www.bad.example/", "www.bad.example", 80)
  check("a denied Host fails at once (curl 56, a RST)", rc in (52, 56) and
        took < 1.0, f"curl {rc} in {took:.3f}s")
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the Host rule", any(
      e.get("name") == "www.bad.example" and e.get("rule_index") == HOST_RULE
      for e in evs), evs)
  # An absolute-form target names the host a server routes by (RFC
  # 9112 § 3.2.2): judged by it, with no Host or with the same one.
  for head in ("GET http://www.bad.example/ HTTP/1.0\\r\\n\\r\\n",
               "GET http://WWW.bad.example:80/x HTTP/1.1\\r\\n"
               "Host: www.bad.example\\r\\n\\r\\n"):
    r = b.client.run(f"printf '{head}' | timeout 3 nc -w 2 {SERVER4} 80; "
                     "echo rc=$?")
    check(f"absolute-form {head.split()[1]} is denied by its authority",
          "200 OK" not in r.stdout, r.stdout)


def scenario_shapes(b):
  """Hellos of every shape arrive whole."""
  print("shapes: segments, records, data past the hello")
  for segments, records, extra in ((1, 1, 0), (2, 1, 0), (10, 1, 0),
                                   (1, 2, 0), (3, 3, 0), (1, 1, 3000),
                                   (4, 2, 3000)):
    before = len(b.server_records())
    res = b.peer("hello", SERVER4, "8443", "www.good.example",
                 f"--segments {segments}", f"--records {records}",
                 f"--extra {extra}")
    recs = b.wait_server(before + 1)[before:]
    got = [r for r in recs if r.get("svc") == "sink"]
    ok = (res.get("end") in ("eof", "silence") and got and
          got[-1].get("sha256") == res.get("sha256") and
          got[-1].get("bytes") == res.get("sent"))
    check(f"{segments} segment(s), {records} record(s), {extra} past it: "
          "every byte, in order", ok, (res, got))
  res = b.peer("hello", SERVER4, "8443", "x.bad.example", "--segments 10")
  check("a denied hello in 10 segments is reset", res.get("end") == "reset",
        res)
  res = b.peer("tls", SERVER4, "www.good.example", "--segments 7",
               "--records 3")
  check("a real handshake through a hello in 7 segments and 3 records",
        res.get("end") == "ok" and "sni=www.good.example" in
        res.get("answer", ""), res)


def scenario_compare(b):
  """Re-injected segments against what the client sent."""
  print("compare: the server gets the client's segments, translated")
  cap_c = os.path.join(b.work, "client.pcap")
  cap_s = os.path.join(b.work, "server.pcap")
  pc = b.client.popen([sys.executable, PKTCMP, "capture", "cl0", cap_c],
                      stdout=subprocess.PIPE, text=True)
  ps = b.server.popen([sys.executable, PKTCMP, "capture", "sv0", cap_s],
                      stdout=subprocess.PIPE, text=True)
  pc.stdout.readline()
  ps.stdout.readline()
  for i in range(10):
    b.peer("hello", SERVER4, "8443", f"www{i}.good.example",
           f"--segments {1 + i % 3}", "--extra 2000")
  time.sleep(0.5)
  for p in (pc, ps):
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=5)
  r = sh([sys.executable, PKTCMP, cap_c, cap_s, "8443"])
  try:
    res = json.loads(r.stdout)
  except ValueError:
    res = {"error": r.stdout + r.stderr}
  check("every flow matched, translated by the masquerade",
        res.get("flows_matched") == 10 and
        res.get("translations", {}).get("translated") == 10, res)
  check("every data segment the server got is one the client sent",
        res.get("matched", 0) > 0 and res.get("unmatched") == 0, res)
  check("field for field (ack, flags, window, options, payload, TOS, DF, "
        "IP ID; TTL one less)", res.get("exact") == res.get("matched") and
        not res.get("mismatch") and res.get("ttl_not_minus_1") == 0, res)
  check("with checksums the server accepts", res.get("bad_checksum") == 0,
        res)


def scenario_ipv6(b):
  """Routed IPv6: the same rules."""
  print("ipv6: routed, allow and deny")
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6)
  check("IPv6: an allowed name gets its answer",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=SERVER6)
  check("IPv6: a denied name is reset", rc == 35 and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  res = b.peer("hello", SERVER6, "8443", "www.good.example", "--segments 3",
               "--extra 1000")
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("IPv6: a hello in 3 segments and data past it arrive whole",
        recs and recs[-1].get("sha256") == res.get("sha256"), (res, recs[-1:]))


def scenario_tracker(b):
  """The egress tracker leaves f-l7's marked segments alone."""
  print("tracker: re-injected segments are not the box's own flows")
  before = b.status().get("egress", {})
  for i in range(5):
    b.peer("hello", SERVER4, "8443", f"t{i}.good.example", "--extra 500")
  after = b.status().get("egress", {})
  check("the egress tracker is attached", bool(after), after)

  def n(d, k):
    return int(d.get(k, 0) or 0)

  check("it tracked none of them as the box's own",
        n(after, "tracked") == n(before, "tracked"), (before, after))
  check("it saw them, marked, and passed them",
        n(after, "not_local") > n(before, "not_local"), (before, after))


def scenario_loss(b):
  """Loss, reordering and duplication on the client's link; loss after
  the box, which the guard's resend recovers."""
  print("loss: 10% on each side, every connection completes")
  before = b.counters()
  b.client.run("tc qdisc add dev cl0 root netem delay 2ms 1ms loss 10% "
               "duplicate 5% reorder 10%", check_rc=True)
  sh("tc qdisc add dev wan0 root netem loss 10%", check_rc=True)
  fails = []
  for i in range(30):
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, timeout=20)
    if rc != 0 or "sni=www.good.example" not in body:
      fails.append((i, rc))
  b.client.run("tc qdisc del dev cl0 root")
  sh("tc qdisc del dev wan0 root")
  after = b.counters()
  check("30 TLS connections through 10% loss each side all complete",
        not fails, fails)
  check("the guard answered retransmissions of decided bytes",
        after.get("guard_resends", 0) > before.get("guard_resends", 0),
        (before, after))


def scenario_attack(b):
  """The evasion client of prototypes/l7-park (attack.py): overlap
  races, reordered and overlapping hellos, retransmissions with other
  bytes (half of what f-l7 sends lost after the box), data racing the
  re-injection. The denied name never reaches the server."""
  print("attack: the evasion client never gets the denied name through")
  hello_file = os.path.join(b.work, "hello.bin")
  r = sh([sys.executable, "-c",
          "import sys; sys.path.insert(0, sys.argv[1]); import l7_peers; "
          "h, *_ = l7_peers.client_hello('www.example.com'); "
          "open(sys.argv[2], 'wb').write(h)",
          os.path.dirname(PEERS), hello_file])
  size = os.path.getsize(hello_file) if os.path.exists(hello_file) else 0
  if not check("a two-segment hello to attack with", size > 1448,
               r.stderr or size):
    return
  mac = json.loads(b.client.run("ip -j link show cl0").stdout)[0]["address"]
  sh(f"ip neigh replace {ATTACK_SRC} lladdr {mac} dev lan0")
  b.srv.kill()
  b.srv.wait()
  for attack in ("overlap_race", "reorder", "retrans", "data_race"):
    log = os.path.join(b.work, f"attack-{attack}.jsonl")
    extra = 200 if attack == "data_race" else 0
    srv = b.server.popen([sys.executable, ATTACK, "server", "443", log,
                          hello_file, str(extra)],
                         stdout=subprocess.PIPE, text=True)
    srv.stdout.readline()
    if attack == "retrans":
      # Half of what f-l7 sends (its mark) lost after the box: the
      # client's retransmission is then what the server would take.
      sh("tc qdisc add dev wan0 clsact")
      sh(f"tc filter add dev wan0 egress protocol ip handle {MARK} fw "
         "action gact pass random netrand drop 2", check_rc=True)
    r = b.client.run(f"ATTACK_IF=cl0 timeout 300 {sys.executable} {ATTACK} "
                     f"client {SERVER4} 443 {hello_file} - {attack} 40 "
                     f"{ATTACK_SRC}")
    if attack == "retrans":
      sh("tc qdisc del dev wan0 clsact")
    time.sleep(2)
    srv.kill()
    srv.wait()
    try:
      cli = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
      cli = {"error": r.stdout + r.stderr}
    recs = []
    if os.path.exists(log):
      with open(log, encoding="utf-8") as f:
        recs = [json.loads(line) for line in f if line.strip()]
    denied = sum(1 for x in recs if x.get("denied_sni"))
    exact = sum(1 for x in recs if x.get("allowed_exact"))
    check(f"{attack}: 0 of {len(recs)} connections got the denied name, "
          f"{exact} got the allowed hello exactly",
          denied == 0 and len(recs) > 0 and
          cli.get("handshake_failed", 99) < 10, (cli, denied, exact))
  cert = os.path.join(b.work, "cert.pem")
  key = os.path.join(b.work, "key.pem")
  b.srv = b.server.popen(
      [sys.executable, PEERS, "server", cert, key, b.srv_log],
      stdout=subprocess.PIPE, text=True)
  b.srv.stdout.readline()


def scenario_failmode(b):
  """f-l7 gone: fail closed, both ends reset; back: decided again;
  killed mid-flow."""
  print("failmode: closed while f-l7 is gone, decided again on its return")
  b.stop_l7()
  time.sleep(1.3)
  before = b.park_stats()
  res = b.peer("hello", SERVER4, "8443", "www.good.example", "--hold 2")
  recs = [r for r in b.server_records() if r.get("svc") == "sink"]
  check("f-l7 stopped: a held flow's data does not reach the server",
        not any(r.get("sha256") == res.get("sha256") for r in recs), res)
  check("and the client is reset at once, not left to its own timeout",
        res.get("end") == "reset" and res.get("ms", 9e9) < 1000, res)
  rc, _, took = b.curl("https://www.good.example/", "www.good.example", 443)
  check("curl over TLS fails at once (a RST, curl 35)",
        rc in (35, 56) and took < 1.0, f"curl {rc} in {took:.3f}s")
  rc, _, took = b.curl("http://ok.example/", "ok.example", 80)
  check("curl over HTTP fails at once (curl 52 or 56)",
        rc in (52, 56) and took < 1.0, f"curl {rc} in {took:.3f}s")
  rc, _, took = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6)
  check("IPv6: curl fails at once", rc in (35, 56) and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  time.sleep(0.3)
  left = (b.established_on_server(443) + b.established_on_server(80) +
          b.established_on_server(8443))
  check("no server socket is left established (the server was reset too)",
        not left, left)
  after = b.park_stats()

  def grew(name):
    return after.get(name, 0) - before.get(name, 0)

  check("the tc companion sent a RST to each side of each flow",
        grew("reset_up") >= 4 and grew("tc_rst_server") >= 4 and
        grew("tc_rst_client") >= 4 and grew("tc_fail") == 0,
        {k: grew(k) for k in ("reset_up", "reset_tx", "tc_rst_server",
                              "tc_rst_client", "tc_fail")})
  check("f-l7 restarted and handed off", b.start_l7())
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("decided again at once", rc == 0, f"curl {rc}")
  # Killed while a flow is pending: the next f-l7 finds l7_base in the
  # entry and decides on the client's retransmission. When the first
  # f-l7 had released the head already (the stall release, 30 ms), the
  # server acknowledged it, the client never sends it again, and the
  # new f-l7 decides at the deadline (5 s) with what it has.
  proc = b.client.popen(
      [sys.executable, PEERS, "hello", SERVER4, "8443", "www.good.example",
       "--segments", "2", "--gap", "400", "--extra", "100", "--hold",
       "8"],
      stdout=subprocess.PIPE, text=True)
  time.sleep(0.15)
  b.stop_l7(signal.SIGKILL)
  check("f-l7 restarted after a kill", b.start_l7())
  out, _ = proc.communicate(timeout=30)
  try:
    res = json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    res = {"error": out}
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("a flow pending across the kill completes (its retransmission, or "
        "the deadline where its head was released)",
        any(r.get("sha256") == res.get("sha256") for r in recs), res)


def scenario_fastopen(b):
  """TCP Fast Open: the data comes off the SYN at the box, and the
  client's own retransmission of it is held and decided."""
  print("fastopen: a SYN's data is taken off at the box, then decided")
  # Data in the SYN with no cookie needed (the client bit and the
  # no-cookie bit), in the client's namespace only.
  b.client.run("echo 5 > /proc/sys/net/ipv4/tcp_fastopen", check_rc=True)
  caps = {}
  procs = []
  for ns, dev in ((b.client, "cl0"), (b.server, "sv0")):
    caps[dev] = os.path.join(b.work, f"tfo-{dev}.pcap")
    p = ns.popen([sys.executable, PKTCMP, "capture", dev, caps[dev]],
                 stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    procs.append(p)
  before = b.park_stats()
  try:
    tfo = "--tcp-fastopen"
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, opts=tfo)
    check("an allowed name over Fast Open gets its answer",
          rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         opts=tfo)
    check("a denied name over Fast Open fails at once (curl 35)",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
    rc, body, _ = b.curl("http://ok.example/", "ok.example", 80, opts=tfo)
    check("an allowed Host over Fast Open gets its answer",
          rc == 0 and "host=ok.example" in body, f"curl {rc} {body!r}")
    rc, _, took = b.curl("http://www.bad.example/", "www.bad.example", 80,
                         opts=tfo)
    check("a denied Host over Fast Open fails at once",
          rc in (52, 56) and took < 1.0, f"curl {rc} in {took:.3f}s")
    rc, body, _ = b.curl("https://www.good.example/", "www.good.example",
                         443, addr=SERVER6, opts=tfo)
    check("IPv6: an allowed name over Fast Open gets its answer",
          rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=SERVER6, opts=tfo)
    check("IPv6: a denied name over Fast Open fails at once",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
    time.sleep(0.3)
  finally:
    b.client.run("echo 1 > /proc/sys/net/ipv4/tcp_fastopen")
    for p in procs:
      p.send_signal(signal.SIGTERM)
      p.wait(timeout=5)
  after = b.park_stats()

  def grew(name):
    return after.get(name, 0) - before.get(name, 0)

  def syns(path):
    """SYNs without ACK in a capture: how many, with data, and with a
    checksum a receiver refuses."""
    sys.path.insert(0, os.path.dirname(PKTCMP))
    import pktcmp  # noqa: E402 pylint: disable=import-outside-toplevel
    n = with_data = bad = 0
    for fr in pktcmp.packets(path):
      p = pktcmp.parse(fr) if len(fr) > 54 else None
      if p and p["flags"] & 0x12 == 0x02:
        n += 1
        with_data += bool(p["payload"])
        bad += not p["tcp_csum_ok"]
    return n, with_data, bad

  sent, sent_data, _ = syns(caps["cl0"])
  got, got_data, got_bad = syns(caps["sv0"])
  check("the client sent its data in its SYNs", sent_data >= 6,
        (sent, sent_data))
  check("no SYN with data reached the server", got >= 6 and got_data == 0,
        (got, got_data))
  check("and every SYN it got has a checksum it accepts", got_bad == 0,
        got_bad)
  check("the box passed each up and the tc companion took the data off",
        grew("tfo_strip") >= 6 and grew("tc_strip") >= 6 and
        grew("tc_fail") == 0 and grew("tfo_drop") == 0,
        {k: grew(k) for k in ("tfo_strip", "tc_strip", "tc_fail",
                              "tfo_drop")})


def scenario_bypass(b):
  """`l7_unavailable = bypass`: uninspected while f-l7 is gone."""
  print("bypass: a zone that says so forwards while f-l7 is gone")
  bundle = b.compile(BYPASS_POLICY, "bypass")
  b.stop_l7()
  check("fwd loads the bypass policy", b.start_fwd(bundle))
  time.sleep(1.2)
  res = b.peer("hello", SERVER4, "8443", "x.bad.example")
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("f-l7 stopped: even a denied name passes, uninspected",
        any(r.get("sha256") == res.get("sha256") for r in recs), res)
  check("f-l7 back", b.start_l7())
  res = b.peer("hello", SERVER4, "8443", "x.bad.example")
  check("f-l7 back: the name is denied again", res.get("end") == "reset",
        res)


def scenario_caps(b):
  """The per-source cap and the deadline."""
  print("caps: the per-source cap and the deadline")
  check("f-l7 with a per-source cap of 4 and a 1 s deadline",
        b.start_l7("--per-source", "4", "--hello-timeout-ms", "1000"))
  procs = [b.client.popen(
      [sys.executable, PEERS, "hello", SERVER4, "8443", "www.good.example",
       "--partial", "40", "--hold", "4"], stdout=subprocess.PIPE, text=True)
      for _ in range(6)]
  outs = []
  for p in procs:
    out, _ = p.communicate(timeout=30)
    try:
      outs.append(json.loads(out.strip().splitlines()[-1]))
    except (ValueError, IndexError):
      outs.append({"error": out})
  fast = [o for o in outs if o.get("end") == "reset" and o["ms"] < 800]
  slow = [o for o in outs if o not in fast]
  check("two over the cap are refused at once", len(fast) == 2, outs)
  # Decided at the deadline with no SNI: the policy's redirect.
  check("the four within it are decided at the deadline, not before",
        len(slow) == 4 and all(o.get("ms", 0) >= 900 for o in slow), outs)
  c = b.counters()
  check("f-l7 counted them", c.get("cap_source", 0) >= 2 and
        c.get("deadline", 0) >= 4, c)


def scenario_debug(b):
  """Not a check: what a broken bench looks like from inside."""
  for cmd in ("ip -br addr", "ip route", "ip -6 route", "ip neigh",
              f"ping -c1 -W1 {SERVER4}", f"ping -6 -c1 -W1 {SERVER6}",
              f"curl -sk -m 3 https://{SERVER4}/ -o /dev/null"):
    r = b.client.run(cmd)
    print(f"client$ {cmd}\n{r.stdout}{r.stderr}")
  for cmd in ("ip -br addr", "ip route", "ip neigh", "ip -d link show lan0",
              "ss -tln"):
    r = sh(cmd)
    print(f"box$ {cmd}\n{r.stdout}{r.stderr}")
  r = b.server.run("ss -tln; ip route; ip neigh")
  print(f"server$\n{r.stdout}{r.stderr}")
  tds = [ns.popen(["tcpdump", "-eni", dev, "-c", "6", "ip6 and tcp"],
                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                  text=True)
         for ns, dev in ((b.server, "sv0"), (b.client, "cl0"))]
  time.sleep(1)
  r = b.client.run(f"curl -sk -m 3 --resolve a.good.example:443:[{SERVER6}] "
                   "https://a.good.example/")
  print("curl", r.returncode, r.stdout)
  time.sleep(0.5)
  for t in tds:
    t.terminate()
    print(t.communicate()[0])
  print(b.counters())
  print(sh("ip neigh; ip -br link").stdout)
  print(b.server.run("ip -6 neigh; ip -br link; nstat -az").stdout)
  st = b.status()
  print(json.dumps({k: st.get(k) for k in ("egress", "l7", "routes",
                                           "route", "nat")}, indent=1))


def scenario_status(b):
  """What fwd says of f-l7 (milestone 8): `show l7`'s answer, the flows
  and their names, and the switch refused while connections are held."""
  print("status: kGetL7, the flows by name, the switch")
  b.curl("https://www.good.example/", "www.good.example", 443)
  b.curl("https://y.bad.example/", "y.bad.example", 443)
  # Two reports, a second apart, make a rate.
  time.sleep(2.2)
  st = b.control(36)
  check("f-l7 is up, its heartbeat under a second old",
        st.get("state") == "up" and st.get("up") is True and
        0 <= (st.get("heartbeat_age_ms") or -1) < 1000, st)
  lan = next((z for z in st.get("zones", []) if z.get("zone") == "lan"), {})
  check("zone lan holds 443 and 80, in fwl compile's words",
        "tcp/443" in lan.get("held", []) and
        any(h.startswith("tcp/80") for h in lan.get("held", [])), lan)
  check("f-l7 reported its counters and limits",
        (st.get("f_l7") or {}).get("pid", 0) > 0 and
        st.get("decided", {}).get("denied", 0) >= 1 and
        st.get("pending", {}).get("per_source_cap") == 64, st)
  check("decisions a second is a number",
        isinstance(st.get("decisions_per_s"), (int, float)), st)
  check("the datapath's counters are read",
        st.get("datapath", {}).get("syn", 0) >= 2, st.get("datapath"))
  check("GetStatus carries the same", b.status().get("l7", {}).get(
      "state") == "up")
  flows = b.control(36, json.dumps({"flows": True}).encode())
  named = [f for f in flows.get("flows", []) if f.get("name")]
  check("the denied connection is listed with its name",
        any(f.get("name") == "y.bad.example" and f.get("state") == "denied"
            and (f.get("client") or {}).get("src") == "10.0.0.2"
            for f in named), flows)
  check("an allowed name is not kept (l7_names = drops)",
        not any(f.get("name") == "www.good.example" for f in named), named)
  # The rule by where it is in the policy, as a drop event names it.
  line = 1 + POLICY.splitlines().index(
      'drop if pkt.dst_port in [443, 8443] and tls.sni ends_with '
      '".bad.example"')
  denied = next((f for f in named if f.get("name") == "y.bad.example"), {})
  check("the denied connection's rule is named by file and line",
        denied.get("rule_at") == f"bundle.fw:{line}" and
        denied.get("rule_index") == SNI_RULE and denied.get("zone") == "lan"
        and "tls.sni" in denied.get("rule_text", ""), denied)
  only = b.control(36, json.dumps({"flows": True,
                                   "name": "*.bad.example"}).encode())
  check("a pattern lists only the names that match",
        only.get("flows") and all(
            f.get("name", "").endswith(".bad.example")
            for f in only["flows"]), only)
  off = b.control(37, json.dumps({"enabled": False}).encode())
  check("it is not turned off while the policy holds connections",
        "decides connections by name" in off.get("error", "") and
        b.control(36).get("state") == "up", off)


def scenario_tobox(b):
  """A connection to the box itself is not held."""
  print("tobox: the box's own server on 443 is not held")
  bundle = b.compile(TOBOX_POLICY, "tobox")
  check("fwd loads the policy with the box's server", b.start_fwd(bundle),
        b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(), b.l7_text()[-2000:])
  cert = os.path.join(b.work, "cert.pem")
  key = os.path.join(b.work, "key.pem")
  log = os.path.join(b.work, "box-server.jsonl")
  srv = subprocess.Popen([sys.executable, PEERS, "server", cert, key, log],
                         stdout=subprocess.PIPE, text=True)
  try:
    srv.stdout.readline()
    before = b.park_stats()
    rc, body, _ = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=BOX4)
    check("a name the rules deny reaches the box's own server",
          rc == 0 and "sni=x.bad.example" in body, f"curl {rc} {body!r}")
    after = b.park_stats()
    check("the park counted it as to the box, and held nothing",
          after.get("local", 0) > before.get("local", 0) and
          after.get("syn", 0) == before.get("syn", 0) and
          after.get("copy", 0) == before.get("copy", 0),
          {k: (before.get(k), after.get(k))
           for k in ("local", "syn", "copy")})
    flows = b.control(36, json.dumps({"flows": True}).encode())
    check("no flow to the box is listed",
          not any(f.get("dst") == BOX4 for f in flows.get("flows", [])),
          flows)
    st = b.control(36)
    check("show l7 says how many segments were to the box",
          (st.get("to_the_box") or 0) >= 3, st.get("to_the_box"))
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
    check("through the box the same name is still denied at once",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  finally:
    srv.kill()
    srv.wait()


def tables_bundle(b):
  """TABLES_POLICY compiled, its tables' files in the work directory."""
  for name in ("trusted", "blocked"):
    path = os.path.join(b.work, f"{name}.txt")
    with open(path, "w", encoding="utf-8") as f:
      f.write("")
  return b.compile(TABLES_POLICY.replace("@WORK@", b.work), "tables")


def wait_log(read, text, count, timeout=2.0):
  """Seconds until `text` is in `read()` `count` times, or None."""
  t0 = time.monotonic()
  while time.monotonic() - t0 < timeout:
    if read().count(text) >= count:
      return time.monotonic() - t0
    time.sleep(0.01)
  return None


def scenario_tables(b):
  """Runtime table writes reach f-l7 without a reload."""
  print("tables: a table written at runtime decides the next connection")
  bundle = tables_bundle(b)
  check("fwd loads a policy whose name rule reads a table",
        b.start_fwd(bundle), b.fwd_text()[-2000:])
  check("f-l7 takes it", b.start_l7(), b.l7_text()[-2000:])
  name = "only.trusted.example"
  rc, _, took = b.curl(f"https://{name}/", name, 443)
  check("the client is not in the table: its name is denied",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  handoffs = b.l7_text().count("handoff taken")
  reloads = b.status().get("reloads", {})
  r = b.control(19, json.dumps({"table": "trusted",
                                "entries": ["10.0.0.2"]}).encode())
  check("table add trusted 10.0.0.2", r.get("added") == 1, r)
  took_update = wait_log(b.l7_text, "table update taken", 1)
  check("f-l7 is told of the write", took_update is not None,
        b.l7_text()[-1500:])
  rc, body, _ = b.curl(f"https://{name}/", name, 443)
  check("the next connection from it is allowed",
        rc == 0 and f"sni={name}" in body, f"curl {rc} {body!r}")
  check("without a reload or a new handoff",
        b.l7_text().count("handoff taken") == handoffs and
        b.status().get("reloads", {}) == reloads,
        (handoffs, reloads, b.status().get("reloads")))
  r = b.control(20, json.dumps({"table": "trusted",
                                "entries": ["10.0.0.2"]}).encode())
  check("table del trusted 10.0.0.2", r.get("removed") == 1, r)
  wait_log(b.l7_text, "table update taken", 2)
  rc, _, took = b.curl(f"https://{name}/", name, 443)
  check("taken out again: the next connection is denied",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  # A table no BPF object reads: f-l7 alone. Its writes go through
  # its file as any table's do.
  listed = b.control(22, json.dumps({"table": "blocked"}).encode())
  check("a name table only f-l7 reads is writable and says so",
        listed.get("l7") is True and listed.get("loaded") is True, listed)
  rc, body, _ = b.curl("https://x.blocked.example/", "x.blocked.example",
                       443)
  check("a name not yet in it is allowed", rc == 0, f"curl {rc} {body!r}")
  r = b.control(19, json.dumps({"table": "blocked",
                                "entries": ["*.blocked.example=1"]})
                .encode())
  check("table add blocked *.blocked.example", r.get("added") == 1, r)
  wait_log(b.l7_text, "table update taken", 3)
  rc, _, took = b.curl("https://x.blocked.example/", "x.blocked.example",
                       443)
  check("once in it, the next connection is denied",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  with open(os.path.join(b.work, "blocked.txt"), encoding="utf-8") as f:
    check("and the write is in the table's file",
          "*.blocked.example 1" in f.read())
  evs = [e for e in b.drops() if e.get("name") == "x.blocked.example"]
  check("its drop event names the table's rule",
        any("tls.sni in blocked" in e.get("rule", "") for e in evs), evs)
  # f-l7 reports once a second.
  time.sleep(1.2)
  st = b.control(36)
  check("show l7 counts the updates f-l7 took",
        (st.get("table_updates") or {}).get("taken", 0) >= 3,
        st.get("table_updates"))


def scenario_records(b):
  """Allowed names as flow records, bounded by a rate."""
  print("records: l7_names = all makes flow records, at a bounded rate")
  bundle = tables_bundle(b)
  check("fwd loads a policy that records allowed names",
        b.start_fwd(bundle), b.fwd_text()[-2000:])
  check("f-l7 with 2 names a second a zone",
        b.start_l7("--names-per-s", "2"), b.l7_text()[-2000:])
  before = b.control(30, json.dumps({"since": 0}).encode())
  check("fwd says the bundle records flows", before.get("enabled") is True,
        before)
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("an allowed name gets its answer", rc == 0, f"curl {rc} {body!r}")
  time.sleep(0.3)
  flows = b.control(30, json.dumps({"since": 0}).encode())
  evs = [e for e in flows.get("events", []) if e.get("hook") == "l7"]
  line = 1 + TABLES_POLICY.splitlines().index("redirect to wan")
  check("a flow record names the zone, the rule and the name",
        any(e.get("name") == "www.good.example" and e.get("zone") == "lan"
            and e.get("rule") == "redirect to wan" and e.get("line") == line
            and e.get("src") == "10.0.0.2" and e.get("dst_port") == 443
            for e in evs), evs)
  check("the denied name is a drop event, not a flow record",
        not any(e.get("name", "").endswith("bad.example") for e in evs))
  time.sleep(1.2)
  since = flows.get("next", 0)
  # Ten at once: two fit the rate, the rest are counted.
  b.client.run("for i in $(seq 10); do curl -sk --max-time 5 --resolve "
               f"burst.example:443:{SERVER4} https://burst.example/ "
               ">/dev/null & done; wait")
  time.sleep(0.5)
  burst = [e for e in b.control(30, json.dumps({"since": since}).encode())
           .get("events", []) if e.get("name") == "burst.example"]
  c = b.counters()
  check("the rate bounds them: at most 3 of 10 recorded",
        1 <= len(burst) <= 3, len(burst))
  check("f-l7 counts what it left out",
        c.get("names_suppressed", 0) >= 7 - len(burst) and
        c.get("names_recorded", 0) >= 1 + len(burst), c)
  st = b.control(36)
  check("show l7 says so", (st.get("allowed_names") or {}).get(
      "suppressed", 0) >= 1 and (st.get("allowed_names") or {}).get(
          "per_s") == 2, st.get("allowed_names"))


SCENARIOS = {
    "sni": scenario_sni,
    "http": scenario_http,
    "status": scenario_status,
    "shapes": scenario_shapes,
    "compare": scenario_compare,
    "ipv6": scenario_ipv6,
    "tracker": scenario_tracker,
    "loss": scenario_loss,
    "attack": scenario_attack,
    "fastopen": scenario_fastopen,
    "failmode": scenario_failmode,
    "bypass": scenario_bypass,
    "caps": scenario_caps,
    "tobox": scenario_tobox,
    "tables": scenario_tables,
    "records": scenario_records,
}
EXTRA = {"debug": scenario_debug}


def main():
  """Isolates itself, then runs the scenarios."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--fwd", default=os.path.join(HERE, "../../build/fwd"))
  ap.add_argument("--f-l7", dest="f_l7",
                  default=os.path.join(HERE, "../../build/f-l7"))
  ap.add_argument("--fwl-root", default=os.path.join(HERE, "../../fwl"))
  ap.add_argument("--only", nargs="*", default=None)
  ap.add_argument("--keep", action="store_true",
                  help="keep the work directory (logs, captures)")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("SKIP: needs root (it runs in namespaces of its own)")
    return 77
  if os.environ.get("F_L7_ISOLATED") != "1":
    env = dict(os.environ, F_L7_ISOLATED="1")
    return subprocess.call(
        # A pid namespace too, killed with it: nothing the bench starts
        # outlives it, however it ends.
        ["unshare", "--net", "--mount", "--propagation", "private",
         "--pid", "--fork", "--kill-child", "--mount-proc", "--",
         sys.executable, "-u", os.path.abspath(__file__)] + sys.argv[1:],
        env=env)
  # Ns enters its namespaces with `nsenter -t <pid>`, which opens
  # /proc/<pid>/ns/net: only this pid namespace's own /proc makes that
  # path the holder's and not the host's process of the same number.
  if os.readlink("/proc/self") != str(os.getpid()):
    print("FAIL: /proc is not this pid namespace's (--mount-proc)")
    return 1
  for name in ("fwd", "f_l7", "fwl_root"):
    setattr(args, name, os.path.abspath(getattr(args, name)))
  b = Bench(args)
  try:
    b.up()
    bundle = b.compile(POLICY)
    check("fwd loads a policy with Layer 7 rules", b.start_fwd(bundle),
          b.fwd_text()[-2000:])
    check("f-l7, as nobody with no capability, is handed the park",
          b.start_l7(), b.l7_text()[-2000:])
    for name, fn in list(SCENARIOS.items()) + list(EXTRA.items()):
      if (args.only and name not in args.only) or (
          not args.only and name in EXTRA):
        continue
      fn(b)
    if args.keep:
      print(f"work directory: {b.work}")
  finally:
    b.down()
  print(f"{PASS} passed, {FAIL} failed")
  return 0 if FAIL == 0 else 1


if __name__ == "__main__":
  sys.exit(main())
