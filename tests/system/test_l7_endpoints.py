#!/usr/bin/env python3
"""Layer 7 filtering at a pod's veth: a real fwd, a real f-l7, a node.

LAYER7_PHASE1.md milestone 5. A policy with L7 rules in an endpoints
zone's @tc_ingress is compiled with the in-tree fwl; a real `fwd` loads
it onto a node whose pod is attached to the `pods` zone and whose
uplink masquerades (`masquerade` and `masquerade6`), and hands the park
to a real `f-l7`, which runs as `nobody` with no capability at all. The
server sits on the uplink's link and routes nothing back to the pods:
a reply reaches the pod only through the masquerade.

  pod 10.244.0.10 fd00:244::10 --eth0==vpa-- node --up0==eth0-- server
                                 (pods)         (uplink,    192.0.2.7
                                                 masquerade) fc00:2::7

Scenarios (`--only` picks):

  sni       curl over TLS from the pod: an allowed name gets its answer
            through the masquerade (the server saw the node's address),
            a denied one fails at once with a RST and leaves no server
            socket established; a drop event names the zone, the rule
            and the name.
  http      the same by Host.
  ipv6      the same over IPv6, through `masquerade6`.
  compare   what the server received of the pod's held flows, field by
            field, against what the pod sent (l7/pktcmp.py): re-injected
            segments and the forwarded ones after them alike, every one
            translated by the uplink's masquerade, TTL one less.
  egress    the @tc_egress policies beside them: the uplink's drops the
            pod's tcp/9, and the pods' drops what comes from tcp/7,
            while f-l7's segments, which carry its mark, skip both.
  gso       the pod's own stack with TSO on: a hello and 60,000 bytes
            past it in one write arrive whole.
  fastopen  a Fast Open SYN from the pod: the park takes its data off at
            the veth, and the flow is decided as any.
  failmode  f-l7 stopped (closed): the park resets both ends of a held
            flow at once, from the veth; f-l7 back, decided again.
  tonode    a connection from the pod to the node's own address (a TLS
            server on the node, 443) is not held, whatever its name: it
            reaches the node, the park counts it `local`, and no flow is
            listed for it.
  tail      the rules after the last rule by name read the pod's
            identity (fwl's datapath tail, rule 10): with the pod taken
            out of `senders` by a runtime write, a name no rule by name
            decides is reset, by the tail's drop, as f-l7 decides by the
            entry the park picked, while the name the allow by name
            names gets its answer; put back, the first does too.
  boxegress the node's own connections, held at the uplink's @tc_egress
            (the park for the box's own sockets): a name the uplink's
            rule denies is reset at once from the node, both families,
            and the server never reads it; another name gets its answer,
            its bytes sent as frames out of the uplink (link_sent, none
            refused) with the TTL the node's socket gave them; the pod's
            connection to the same name, which leaves the uplink
            forwarded and masqueraded, is not held there; f-l7 gone, the
            node's held connection is reset at once both ways.
  reload    reloads while connections open (the gateway's `reload`):
            fwd swaps between two bundles twenty times while the pod
            opens TLS connections, a name the pods' datapath tail admits
            (in one bundle; the other admits it by a rule f-l7 reads)
            and a denied one, and the node opens its own to a name the
            uplink's @tc_egress allows and one it denies. Every endpoint
            moves onto each bundle's programs; no allowed connection
            ends other than answered, none denied is answered; then the
            same with f-l7 not taking a reload's ruleset ahead.
  decided   the gateway's `decided` at the pod's veth: the pod's
            connections allowed by name, held open across a reload that
            moves the pods' rules by name or takes one out, forwarded
            the way they were allowed (the pods' `allow`) wherever it
            moved.

Run as root; it puts itself in network, mount and pid namespaces of its
own with a private /run, /sys and bpffs (nothing of the host's is
touched):
  sudo tests/system/test_l7_endpoints.py --fwd build/fwd --f-l7 build/f-l7
Exits 0 when every check passes, 1 otherwise, 77 when not root.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
# pylint: disable=wrong-import-position
import test_l7_gateway as gw  # noqa: E402


PEERS = gw.PEERS
PKTCMP = gw.PKTCMP
MARK = gw.MARK

POD4, POD6 = "10.244.0.10", "fd00:244::10"
GATEWAY4, GATEWAY6 = "10.244.0.1", "fe80::1"
NODE4, NODE6 = "192.0.2.1", "fc00:2::1"
SERVER4, SERVER6 = "192.0.2.7", "fc00:2::7"
POD_IDENT = 1234

POLICY = """\
table cluster {
  kind = cidr4
  max = 64
  source = "/run/f/tables/cluster.txt"
  writable = true
}

table cluster6 {
  kind = cidr6
  max = 64
  source = "/run/f/tables/cluster6.txt"
  writable = true
}

table senders {
  kind = ident
  max = 64
  source = "/run/f/tables/senders.txt"
  writable = true
}

endpoints pods
endpoints uplink { source_check = off masquerade = cluster \
masquerade6 = cluster6 }

@tc_ingress(pods)
drop if pkt.dst_port in [443, 4443, 8443] and tls.sni ends_with ".bad.example"
drop if pkt.dst_port == 80 and http.host ends_with ".bad.example"
allow if pkt.dst_port == 443 and tls.sni == "www.ok.example"
allow if pkt.endpoint in senders
drop

@tc_egress(pods)
drop if pkt.proto == tcp and pkt.src_port == 7
allow

@tc_ingress(uplink)
allow

@tc_egress(uplink)
drop if pkt.proto == tcp and pkt.dst_port == 9
drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".node-bad.example"
allow
"""
# The deny rules' index in the pods block, as drop events name them.
SNI_RULE = 0
HOST_RULE = 1
# The datapath tail's drop (after `allow if pkt.endpoint in senders`).
TAIL_DROP_RULE = 4
# The uplink's @tc_egress rule by name, the node's own connections.
NODE_SNI_RULE = 1

# The bundle a reload swaps POLICY with (`reload`): the pods' entry 3
# admits the pod by a rule f-l7 reads rather than by the datapath tail.
PLAIN_POLICY = POLICY.replace(
    "allow if pkt.endpoint in senders\n",
    "allow if not pkt.dst_ip in [192.0.2.99/32]\n")
assert PLAIN_POLICY != POLICY

check = gw.check


def sh(cmd, check_rc=False, **kw):
  """Runs a command line, its output captured."""
  return gw.sh(cmd, check_rc=check_rc, **kw)


class Bench(gw.Bench):
  """The node: this process's namespace. The gateway bench's fwd, f-l7,
  control and peers, on an endpoints topology."""

  def up(self):
    """Private /run, /sys and bpffs, the pod, the server, the links."""
    sh("mount -t tmpfs tmpfs /run", check_rc=True)
    sh("mount -t sysfs sysfs /sys", check_rc=True)
    sh("mount -t bpf bpf /sys/fs/bpf", check_rc=True)
    for d in ("/run/f", "/run/f/tables", "/run/f-l7"):
      os.makedirs(d, mode=0o755, exist_ok=True)
    os.chown("/run/f-l7", 65534, 65534)
    sh("ip link set lo up")
    for knob, value in (("net/ipv4/ip_forward", "1"),
                        ("net/ipv6/conf/all/forwarding", "1"),
                        ("net/ipv4/conf/all/rp_filter", "0"),
                        ("net/ipv4/conf/default/rp_filter", "0"),
                        ("net/ipv6/conf/default/accept_dad", "0")):
      with open(f"/proc/sys/{knob}", "w", encoding="ascii") as f:
        f.write(value + "\n")
    self.client = gw.Ns("pod")
    self.server = gw.Ns("server")
    # The pod: a /32 and a /128, the node's side as its gateway.
    sh("ip link add vpa type veth peer name eth0", check_rc=True)
    sh(f"ip link set eth0 netns {self.client.proc.pid}", check_rc=True)
    sh(f"ip addr add {GATEWAY4}/32 dev vpa")
    sh("ip link set vpa up")
    self.client.run(
        f"ip link set lo up; ip addr add {POD4}/32 dev eth0; "
        f"ip addr add {POD6}/128 dev eth0 nodad; ip link set eth0 up; "
        f"ip route add {GATEWAY4} dev eth0; "
        f"ip route add default via {GATEWAY4} dev eth0; "
        f"ip -6 route add {GATEWAY6} dev eth0; "
        f"ip -6 route add default via {GATEWAY6} dev eth0", check_rc=True)
    self.pod_mac = self._mac(self.client, "eth0")
    self.vpa_mac = self._mac(None, "vpa")
    sh(f"ip route replace {POD4}/32 dev vpa")
    sh(f"ip -6 route replace {POD6}/128 dev vpa")
    sh(f"ip neigh replace {POD4} lladdr {self.pod_mac} dev vpa "
       "nud permanent")
    sh(f"ip -6 neigh replace {POD6} lladdr {self.pod_mac} dev vpa "
       "nud permanent")
    self.client.run(
        f"ip neigh replace {GATEWAY4} lladdr {self.vpa_mac} dev eth0 "
        f"nud permanent; ip -6 neigh replace {GATEWAY6} lladdr "
        f"{self.vpa_mac} dev eth0 nud permanent", check_rc=True)
    # The server: on the uplink's link, no route to the pods.
    sh("ip link add up0 type veth peer name eth0", check_rc=True)
    sh(f"ip link set eth0 netns {self.server.proc.pid}", check_rc=True)
    sh(f"ip addr add {NODE4}/24 dev up0")
    sh(f"ip addr add {NODE6}/64 dev up0 nodad")
    sh("ip link set up0 up")
    self.server.run(
        f"ip link set lo up; ip addr add {SERVER4}/24 dev eth0; "
        f"ip addr add {SERVER6}/64 dev eth0 nodad; ip link set eth0 up",
        check_rc=True)
    self.up_mac = self._mac(None, "up0")
    srv_mac = self._mac(self.server, "eth0")
    sh(f"ip neigh replace {SERVER4} lladdr {srv_mac} dev up0")
    sh(f"ip -6 neigh replace {SERVER6} lladdr {srv_mac} dev up0")
    self.server.run(
        f"ip neigh replace {NODE4} lladdr {self.up_mac} dev eth0; "
        f"ip -6 neigh replace {NODE6} lladdr {self.up_mac} dev eth0")
    # Checksums in software where the captures are taken, so what the
    # server's capture holds is what the wire would; the pod sends
    # wire-sized segments (`gso` turns its offloads back on).
    self.pod_offload(False)
    sh("ethtool -K up0 tx off tso off gso off")
    self.server.run("ethtool -K eth0 tx off tso off gso off")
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

  @staticmethod
  def _mac(ns, dev):
    run = ns.run if ns is not None else sh
    return json.loads(run(f"ip -j link show {dev}").stdout)[0]["address"]

  def pod_offload(self, on):
    """The pod's TSO and checksum offload, on or off."""
    v = "on" if on else "off"
    self.client.run(f"ethtool -K eth0 tx {v} tso {v} gso {v}")

  def down(self):
    """Everything this bench started."""
    self.stop_l7()
    self.stop_fwd()
    if self.srv is not None and self.srv.poll() is None:
      self.srv.kill()
    for ns in (self.client, self.server):
      if ns is not None:
        ns.close()
    for dev in ("vpa", "up0"):
      sh(f"ip link del {dev}")
    if not self.args.keep:
      shutil.rmtree(self.work, ignore_errors=True)

  def stop_fwd(self):
    """fwd gone, its programs and pins with it."""
    if self.fwd is not None and self.fwd.poll() is None:
      self.fwd.terminate()
      try:
        self.fwd.wait(timeout=10)
      except subprocess.TimeoutExpired:
        self.fwd.kill()
    self.fwd = None
    for dev in ("vpa", "up0"):
      sh(f"tc qdisc del dev {dev} clsact")
    shutil.rmtree(os.path.join(self.pin, "f"), ignore_errors=True)

  def attach(self):
    """The pod and the uplink attached; the cluster's ranges written."""
    pod = self.control(25, json.dumps({
        "ifname": "vpa", "ident": POD_IDENT, "zone": "pods",
        "addrs": [POD4, POD6], "mac": self.pod_mac}).encode())
    up = self.control(25, json.dumps({
        "ifname": "up0", "ident": 1, "zone": "uplink",
        "addrs": [NODE4, NODE6], "mac": self.up_mac}).encode())
    tables = self.control(24, json.dumps({"ops": [
        {"op": "add", "table": "cluster",
         "entries": ["10.244.0.0/16", f"{NODE4}/32"]},
        {"op": "add", "table": "cluster6",
         "entries": ["fd00:244::/32", f"{NODE6}/128"]},
        {"op": "add", "table": "senders",
         "entries": [str(POD_IDENT)]}]}).encode())
    return pod, up, tables

  def curl(self, url, name, port, addr=SERVER4, timeout=5, opts="",
           ns=None):
    """curl from the pod (or `ns`): (exit code, body, seconds)."""
    return super().curl(url, name, port, addr=addr, timeout=timeout,
                        opts=opts, ns=ns)

  def server_peers(self, svc):
    """The addresses the server saw connections of `svc` from."""
    return {r.get("peer") for r in self.server_records()
            if r.get("svc") == svc}


def scenario_sni(b):
  """Allow and deny by SNI, through the masquerade."""
  print("sni: allow and deny by the TLS server name, at the pod's veth")
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("an allowed name gets its answer", rc == 0 and
        "sni=www.good.example" in body, f"curl {rc} {body!r}")
  check("the server saw the node's address (the uplink masqueraded)",
        b.server_peers("tls") == {NODE4}, b.server_peers("tls"))
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
  check("a denied name fails at once (curl 35, a RST)", rc == 35 and
        took < 1.0, f"curl {rc} in {took:.3f}s")
  time.sleep(0.3)
  check("no server socket is left established", not
        b.established_on_server(443), b.established_on_server(443))
  recs = [r for r in b.server_records() if r.get("svc") == "tls"]
  check("the server never read the denied hello",
        not any(r.get("sni") == "x.bad.example" for r in recs), recs)
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("a drop event names the zone, the rule and the name",
        any(e.get("name") == "x.bad.example" and
            e.get("rule_index") == SNI_RULE and e.get("zone") == "pods" and
            e.get("src") == POD4 for e in evs), evs)
  c = b.counters()
  check("f-l7 allowed one and denied one", c.get("allowed", 0) >= 1 and
        c.get("denied", 0) >= 1, c)


def scenario_http(b):
  """Allow and deny by Host."""
  print("http: allow and deny by the request's Host")
  rc, body, _ = b.curl("http://ok.example/", "ok.example", 80)
  check("an allowed Host gets its answer", rc == 0 and
        "host=ok.example" in body, f"curl {rc} {body!r}")
  rc, _, took = b.curl("http://www.bad.example/", "www.bad.example", 80)
  check("a denied Host fails at once (curl 52 or 56)", rc in (52, 56) and
        took < 1.0, f"curl {rc} in {took:.3f}s")
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("its drop event names the Host rule", any(
      e.get("name") == "www.bad.example" and e.get("rule_index") == HOST_RULE
      for e in evs), evs)


def scenario_ipv6(b):
  """The same over IPv6, through masquerade6."""
  print("ipv6: allow and deny, through masquerade6")
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6)
  check("IPv6: an allowed name gets its answer",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  check("IPv6: the server saw the node's address",
        NODE6 in b.server_peers("tls"), b.server_peers("tls"))
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       addr=SERVER6)
  check("IPv6: a denied name is reset", rc == 35 and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  res = b.peer("hello", SERVER6, "8443", "www.good.example", "--segments 3",
               "--extra 1000")
  recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
  check("IPv6: a hello in 3 segments and data past it arrive whole",
        recs and recs[-1].get("sha256") == res.get("sha256"),
        (res, recs[-1:]))


def _compare(b, dst, n):
  """`n` held flows to `dst`:8443 captured on both sides and compared."""
  cap_c = os.path.join(b.work, f"pod-{dst}.pcap")
  cap_s = os.path.join(b.work, f"server-{dst}.pcap")
  pc = b.client.popen([sys.executable, PKTCMP, "capture", "eth0", cap_c],
                      stdout=subprocess.PIPE, text=True)
  ps = b.server.popen([sys.executable, PKTCMP, "capture", "eth0", cap_s],
                      stdout=subprocess.PIPE, text=True)
  pc.stdout.readline()
  ps.stdout.readline()
  for i in range(n):
    b.peer("hello", dst, "8443", f"www{i}.good.example",
           f"--segments {1 + i % 3}", "--extra 2000")
  time.sleep(0.5)
  for p in (pc, ps):
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=5)
  r = sh([sys.executable, PKTCMP, cap_c, cap_s, "8443"])
  try:
    return json.loads(r.stdout)
  except ValueError:
    return {"error": r.stdout + r.stderr}


def scenario_compare(b):
  """Re-injected and forwarded segments against what the pod sent."""
  print("compare: the server gets the pod's segments, masqueraded")
  before = b.counters()
  for dst, fam in ((SERVER4, "IPv4"), (SERVER6, "IPv6")):
    res = _compare(b, dst, 10)
    check(f"{fam}: every flow matched, translated by the uplink",
          res.get("flows_matched") == 10 and
          res.get("translations", {}).get("translated") == 10, res)
    check(f"{fam}: every data segment the server got is one the pod sent",
          res.get("matched", 0) > 0 and res.get("unmatched") == 0, res)
    check(f"{fam}: field for field (ack, flags, window, options, payload, "
          "TOS, DF, IP ID, flow label; TTL one less)",
          res.get("exact") == res.get("matched") and not res.get("mismatch")
          and res.get("ttl_not_minus_1") == 0, res)
    check(f"{fam}: with checksums the server accepts",
          res.get("bad_checksum") == 0, res)
    print(f"    {fam}: {res.get('matched')} data segments compared, "
          f"{res.get('exact')} exact")
  after = b.counters()
  sent = after.get("packets_sent", 0) - before.get("packets_sent", 0)
  linked = after.get("link_sent", 0) - before.get("link_sent", 0)
  check("f-l7 sent them all as frames into the pod's veth (link_sent), "
        "none by the raw socket for want of a record (link_fallback), "
        "none refused by the link guard (link_refused)",
        sent >= 20 and linked == sent and
        after.get("link_fallback", 1) == before.get("link_fallback", 0) and
        b.park_stats().get("link_refused", 1) == 0 and
        b.park_stats().get("sealed", 0) >= sent,
        (sent, linked, b.park_stats()))
  check("the segments compared include f-l7's re-injected ones",
        after.get("packets_sent", 0) - before.get("packets_sent", 0) >= 20,
        {k: after.get(k, 0) - before.get(k, 0) for k in after})


def scenario_egress(b):
  """The @tc_egress policies beside the park."""
  print("egress: the @tc_egress policies judge the rest, not f-l7's")
  r = b.client.run(f"timeout 3 nc -w 2 -z {SERVER4} 9; echo rc=$?")
  check("the uplink's @tc_egress policy drops the pod's tcp/9",
        "rc=0" not in r.stdout, r.stdout)
  r = b.client.run(f"timeout 3 nc -w 2 -z {SERVER4} 80; echo rc=$?")
  check("and passes the rest (control)", "rc=0" in r.stdout, r.stdout)
  stats = b.park_stats()
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("a held flow passes both @tc_egress objects, masqueraded",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc}")
  after = b.park_stats()
  check("the park held it before f-l7 let it through",
        after.get("copy", 0) > stats.get("copy", 0), (stats, after))


def scenario_gso(b):
  """The pod's own TSO segments."""
  print("gso: the pod's stack with TSO on")
  b.pod_offload(True)
  try:
    before = b.park_stats()
    ok = 0
    for i in range(5):
      res = b.peer("hello", SERVER4, "8443", f"g{i}.good.example",
                   "--extra 60000")
      recs = [r for r in b.wait_server(1) if r.get("svc") == "sink"]
      ok += bool(recs and recs[-1].get("sha256") == res.get("sha256") and
                 recs[-1].get("bytes") == res.get("sent"))
    check("a hello and 60,000 bytes in one write arrive whole, 5 of 5",
          ok == 5, ok)
    after = b.park_stats()
    check("the park copied them", after.get("copy", 0) >
          before.get("copy", 0), (before, after))
  finally:
    b.pod_offload(False)


def scenario_fastopen(b):
  """A Fast Open SYN from the pod."""
  print("fastopen: the park takes a SYN's data off at the veth")
  b.client.run("echo 5 > /proc/sys/net/ipv4/tcp_fastopen", check_rc=True)
  before = b.park_stats()
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443,
                       opts="--tcp-fastopen")
  check("an allowed name over Fast Open gets its answer",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443,
                       opts="--tcp-fastopen")
  check("a denied name over Fast Open fails at once (curl 35)",
        rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  after = b.park_stats()
  check("the park stripped the SYNs itself, with no companion",
        after.get("tfo_strip", 0) - before.get("tfo_strip", 0) >= 2 and
        after.get("tfo_drop", 0) == before.get("tfo_drop", 0),
        (before, after))
  b.client.run("echo 1 > /proc/sys/net/ipv4/tcp_fastopen")


def scenario_failmode(b):
  """f-l7 gone: the park resets both ends from the veth."""
  print("failmode: closed while f-l7 is gone, both ends reset at once")
  b.stop_l7()
  time.sleep(1.3)
  before = b.park_stats()
  res = b.peer("hello", SERVER4, "8443", "www.good.example", "--hold 2")
  check("a held flow's client is reset at once",
        res.get("end") == "reset" and res.get("ms", 9e9) < 1000, res)
  rc, _, took = b.curl("https://www.good.example/", "www.good.example", 443)
  check("curl over TLS fails at once", rc in (35, 56) and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  rc, _, took = b.curl("https://www.good.example/", "www.good.example", 443,
                       addr=SERVER6)
  check("IPv6: curl fails at once", rc in (35, 56) and took < 1.0,
        f"curl {rc} in {took:.3f}s")
  time.sleep(0.3)
  left = b.established_on_server(443) + b.established_on_server(8443)
  check("no server socket is left established (its RST went through the "
        "masquerade)", not left, left)
  after = b.park_stats()

  def grew(name):
    return after.get(name, 0) - before.get(name, 0)

  check("the park sent a RST to each side of each flow",
        grew("unavailable_drop") >= 3 and grew("tc_rst_server") >= 3 and
        grew("tc_rst_client") >= 3 and grew("tc_fail") == 0,
        {k: grew(k) for k in ("unavailable_drop", "tc_rst_server",
                              "tc_rst_client", "tc_fail")})
  check("f-l7 restarted and handed off", b.start_l7())
  rc, _, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("decided again at once", rc == 0, f"curl {rc}")


def scenario_tonode(b):
  """A connection to the node itself is not held."""
  print("tonode: the node's own server on 443 is not held")
  cert = os.path.join(b.work, "cert.pem")
  key = os.path.join(b.work, "key.pem")
  log = os.path.join(b.work, "node-server.jsonl")
  srv = subprocess.Popen([sys.executable, PEERS, "server", cert, key, log],
                         stdout=subprocess.PIPE, text=True)
  try:
    srv.stdout.readline()
    before = b.park_stats()
    rc, body, _ = b.curl("https://x.bad.example/", "x.bad.example", 443,
                         addr=NODE4)
    check("a name the rules deny reaches the node's own server",
          rc == 0 and "sni=x.bad.example" in body, f"curl {rc} {body!r}")
    after = b.park_stats()
    check("the park counted it as to the node, and held nothing",
          after.get("local", 0) > before.get("local", 0) and
          after.get("syn", 0) == before.get("syn", 0) and
          after.get("copy", 0) == before.get("copy", 0),
          {k: (before.get(k), after.get(k))
           for k in ("local", "syn", "copy")})
    flows = b.control(36, json.dumps({"flows": True}).encode())
    check("no flow to the node is listed",
          not any(f.get("dst") == NODE4 for f in flows.get("flows", [])),
          flows)
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
    check("to the server the same name is still denied at once",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  finally:
    srv.kill()
    srv.wait()


def scenario_tail(b):
  """The datapath tail: the pod's identity read by the park for f-l7."""
  print("tail: what no rule by name decides, by the pod's identity")

  def senders(op):
    return b.control(24, json.dumps({"ops": [
        {"op": op, "table": "senders",
         "entries": [str(POD_IDENT)]}]}).encode())
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("in senders, a name no rule denies gets its answer",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")
  r = senders("del")
  check("the pod taken out of senders by a runtime write", r.get("ok"), r)
  try:
    rc, _, took = b.curl("https://www.good.example/", "www.good.example",
                         443)
    check("out of it, the same name is reset at once (the tail's drop)",
          rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
    evs = [e for e in b.drops() if e.get("hook") == "l7"]
    check("its drop event names the tail's drop and the name", any(
        e.get("name") == "www.good.example"
        and e.get("rule_index") == TAIL_DROP_RULE for e in evs), evs)
    rc, body, _ = b.curl("https://www.ok.example/", "www.ok.example", 443)
    check("the name a rule by name allows gets its answer all the same",
          rc == 0 and "sni=www.ok.example" in body, f"curl {rc} {body!r}")
    rc, _, took = b.curl("https://x.bad.example/", "x.bad.example", 443)
    check("a name a rule by name denies is reset", rc == 35, rc)
    evs = [e for e in b.drops() if e.get("hook") == "l7"]
    check("by that rule", sum(
        e.get("name") == "x.bad.example" and e.get("rule_index") == SNI_RULE
        for e in evs) >= 2, evs)
  finally:
    r = senders("add")
  check("put back", r.get("ok"), r)
  rc, body, _ = b.curl("https://www.good.example/", "www.good.example", 443)
  check("back in senders, the name gets its answer again",
        rc == 0 and "sni=www.good.example" in body, f"curl {rc} {body!r}")


class Here:
  """The node: this process's namespace, as a bench namespace runs."""

  @staticmethod
  def run(cmd, check_rc=False):
    """Runs a command line here."""
    return sh(cmd, check_rc=check_rc)


def _ttls(pcap, src, dport):
  """The TTL or hop limit of every TCP segment with data from `src` to
  `dport` in an Ethernet pcap file."""
  import ipaddress
  import struct
  out = []
  with open(pcap, "rb") as f:
    data = f.read()
  at = 24
  while at + 16 <= len(data):
    caplen = struct.unpack_from("<I", data, at + 8)[0]
    frame = data[at + 16:at + 16 + caplen]
    at += 16 + caplen
    if len(frame) < 34:
      continue
    etype = struct.unpack_from(">H", frame, 12)[0]
    if etype == 0x0800:
      ip = frame[14:]
      ihl = (ip[0] & 0x0F) * 4
      if ip[9] != 6 or str(ipaddress.ip_address(ip[12:16])) != src:
        continue
      tcp, ttl, total = ip[ihl:], ip[8], struct.unpack_from(">H", ip, 2)[0]
      paylen = total - ihl - (tcp[12] >> 4) * 4
    elif etype == 0x86DD:
      ip = frame[14:]
      if ip[6] != 6 or str(ipaddress.ip_address(ip[8:24])) != src:
        continue
      tcp, ttl = ip[40:], ip[7]
      paylen = struct.unpack_from(">H", ip, 4)[0] - (tcp[12] >> 4) * 4
    else:
      continue
    if struct.unpack_from(">H", tcp, 2)[0] == dport and paylen > 0:
      out.append(ttl)
  return out


def scenario_boxegress(b):
  """The node's own connections, held at the uplink's @tc_egress."""
  print("boxegress: the node's own connections, decided by name at the "
        "uplink's @tc_egress")
  here = Here()
  cap = os.path.join(b.work, "server-box.pcap")
  ps = b.server.popen([sys.executable, PKTCMP, "capture", "eth0", cap],
                      stdout=subprocess.PIPE, text=True)
  ps.stdout.readline()
  before = b.counters()
  stats = b.park_stats()
  for addr, fam in ((SERVER4, "IPv4"), (SERVER6, "IPv6")):
    rc, body, took = b.curl("https://www.node-ok.example/",
                            "www.node-ok.example", 443, addr=addr, ns=here)
    # At once: the socket counts a held segment sent (the park consumes
    # it), and takes the server's answer to f-l7's copy of it; were it
    # told NET_XMIT_DROP it would wait for its probe timer.
    check(f"{fam}: from the node, an allowed name gets its answer at once",
          rc == 0 and "sni=www.node-ok.example" in body and took < 0.5,
          f"curl {rc} {body!r} in {took:.3f}s")
    rc, _, took = b.curl("https://x.node-bad.example/",
                         "x.node-bad.example", 443, addr=addr, ns=here)
    check(f"{fam}: from the node, a denied name fails at once (curl 35, "
          "a RST)", rc == 35 and took < 1.0, f"curl {rc} in {took:.3f}s")
  time.sleep(0.5)
  ps.send_signal(signal.SIGTERM)
  ps.wait(timeout=5)
  recs = [r for r in b.server_records() if r.get("svc") == "tls"]
  check("the server never read a denied hello of the node's",
        not any(r.get("sni") == "x.node-bad.example" for r in recs), recs)
  check("no server socket is left established",
        not b.established_on_server(443), b.established_on_server(443))
  after_stats = b.park_stats()
  check("the park held them (copies, no refusal by the link guard)",
        after_stats.get("copy", 0) - stats.get("copy", 0) >= 4 and
        after_stats.get("link_refused", 0) == 0, (stats, after_stats))
  after = b.counters()
  sent = after.get("packets_sent", 0) - before.get("packets_sent", 0)
  linked = after.get("link_sent", 0) - before.get("link_sent", 0)
  fell = after.get("link_fallback", 0) - before.get("link_fallback", 0)
  check("f-l7 sent the allowed bytes as frames out of the uplink "
        "(link_sent, the denied ones' RSTs to the server as well), none "
        "by the raw socket for want of a record (link_fallback)",
        sent >= 2 and linked >= sent and fell == 0, (sent, linked, fell))
  for src, fam in ((NODE4, "IPv4"), (NODE6, "IPv6")):
    ttls = _ttls(cap, src, 443)
    check(f"{fam}: the server got the node's bytes with the TTL its "
          "socket gave them (64), not one less",
          ttls and set(ttls) == {64}, ttls)
  evs = [e for e in b.drops() if e.get("hook") == "l7"]
  check("a drop event names the uplink, its rule and the name", any(
      e.get("name") == "x.node-bad.example" and e.get("zone") == "uplink"
      and e.get("rule_index") == NODE_SNI_RULE for e in evs), evs)
  stats = b.park_stats()
  rc, body, _ = b.curl("https://x.node-bad.example/", "x.node-bad.example",
                       443)
  check("the pod's connection to that name gets its answer: forwarded, "
        "it is not the node's own", rc == 0 and
        "sni=x.node-bad.example" in body, f"curl {rc} {body!r}")
  after_stats = b.park_stats()
  check("held once, at the pod's veth", after_stats.get("syn", 0) -
        stats.get("syn", 0) == 1, (stats, after_stats))
  b.stop_l7()
  time.sleep(1.3)
  stats = b.park_stats()
  try:
    rc, _, took = b.curl("https://www.node-ok.example/",
                         "www.node-ok.example", 443, ns=here)
    check("f-l7 gone: the node's held connection fails at once",
          rc in (35, 56) and took < 1.0, f"curl {rc} in {took:.3f}s")
    time.sleep(0.3)
    check("and leaves no server socket established",
          not b.established_on_server(443), b.established_on_server(443))
    after_stats = b.park_stats()
    check("the park sent a RST to each side",
          after_stats.get("tc_rst_server", 0) > stats.get("tc_rst_server", 0)
          and after_stats.get("tc_rst_client", 0) >
          stats.get("tc_rst_client", 0), (stats, after_stats))
  finally:
    check("f-l7 restarted and handed off", b.start_l7())


def scenario_reload(b):
  """Reloads while the pod and the node open connections."""
  print("reload: reloads while the pod and the node open connections")
  tail = b.compile(POLICY, "reload_tail_src")
  plain = b.compile(PLAIN_POLICY, "reload_plain_src")
  # Both families: the pod's allowed name over IPv4 (masquerade), its
  # denied one and the node's own over IPv6.
  streams = [("good", b.client, SERVER4, "www.good.example", 4),
             ("bad", b.client, SERVER6, "x.bad.example", 1),
             ("node_ok", None, SERVER6, "www.node-ok.example", 2),
             ("node_bad", None, SERVER6, "x.node-bad.example", 1)]
  allowed, denied = ("good", "node_ok"), ("bad", "node_bad")

  def moved():
    listed = b.control(27)
    eps = listed.get("endpoints", listed)
    return sorted(e.get("endpoint", e.get("ifname", "")) for e in
                  (eps.values() if isinstance(eps, dict) else eps))
  # Every allowed connection answered, none timed out: the pod's rapid
  # connections through the masquerade once found every port the
  # masquerade probed taken, a few in a thousand (`fwl_masq_walk`).
  gw.reload_checks("offered ahead",
                   *gw.reload_round(b, tail, plain, "rla", streams),
                   ahead=True, allowed=allowed, denied=denied)
  check("both endpoints still attached", len(moved()) >= 2, moved())
  if not check("f-l7 back without offers ahead",
               b.start_l7("--no-offers-ahead"), b.l7_text()[-2000:]):
    return
  gw.reload_checks("the handoff awaited",
                   *gw.reload_round(b, tail, plain, "rlb", streams),
                   ahead=False, allowed=allowed, denied=denied)
  check("f-l7 back as it runs", b.start_l7(), b.l7_text()[-2000:])


# `decided` (the gateway's): the pods' rules by name for the held
# connections, entry 1 a.good's and entry 2 b.good's, no datapath tail.
_PODS_BLOCK = POLICY[POLICY.index("@tc_ingress(pods)"):
                     POLICY.index("@tc_egress(pods)")]
_DECIDED_BAD = ('drop if pkt.dst_port in [443, 9443] and tls.sni ends_with '
                '".bad.example"\n')
_DECIDED_A = ('allow if pkt.dst_port in [443, 9443] and tls.sni == '
              '"a.good.example"\n')
DECIDED_POLICY = POLICY.replace(
    _PODS_BLOCK, "@tc_ingress(pods)\n"
    # `senders` read still, for the bench's table writes.
    "drop if pkt.proto == tcp and pkt.dst_port == 7 and not pkt.endpoint "
    "in senders\n" +
    _DECIDED_BAD + _DECIDED_A +
    'allow if pkt.dst_port in [443, 9443] and tls.sni == "b.good.example"\n'
    "drop\n\n")
DECIDED_VARIANTS = (
    ("insert", DECIDED_POLICY.replace(
        _DECIDED_BAD, 'drop if pkt.dst_port == 9443 and tls.sni == '
        '"inserted.example"\n' + _DECIDED_BAD),
     gw.DECIDED_NAMES, ()),
    ("remove", DECIDED_POLICY.replace(_DECIDED_BAD, ""), gw.DECIDED_NAMES,
     ()),
    # a.good's rule taken out: b.good's forwards the same way (allow).
    ("gone", DECIDED_POLICY.replace(_DECIDED_A, ""), gw.DECIDED_NAMES, ()),
)


def scenario_decided(b):
  """The gateway's `decided` at a pod's veth: connections the pod's
  rules by name allowed, held open across a reload that moves those
  rules, forwarded the way they were allowed wherever it moved."""
  print("decided: the pod's allowed connections, across a reload that "
        "moves their rules")
  base = b.compile(DECIDED_POLICY, "decided_base")

  def start():
    if not check("fwd on the decided policy", b.start_fwd(base),
                 b.fwd_text()[-2000:]):
      return False
    pod, up, tables = b.attach()
    return check("the pod and the uplink attached, f-l7 handed the park",
                 pod.get("ok") is True and up.get("ok") is True and
                 tables.get("ok") is True and b.start_l7(),
                 (pod, up, tables, b.l7_text()[-1000:]))
  for variant, policy, kept, cut in DECIDED_VARIANTS:
    nxt = b.compile(policy, f"decided_{variant}")
    gw.decided_checks(variant, kept, cut,
                      *gw.decided_round(b, start, nxt, variant, SERVER4))
  bundle = b.compile(POLICY)
  ok = b.start_fwd(bundle)
  b.attach()
  check("fwd and f-l7 back on the bench's policy", ok and b.start_l7(),
        b.l7_text()[-2000:])


def scenario_churn(b):
  """Short connections by the thousand on reused 4-tuples, at the pod's
  veth (`gw.run_churn`)."""
  gw.run_churn(b, SERVER4)

SCENARIOS = {
    "sni": scenario_sni,
    "http": scenario_http,
    "ipv6": scenario_ipv6,
    "compare": scenario_compare,
    "egress": scenario_egress,
    "gso": scenario_gso,
    "fastopen": scenario_fastopen,
    "failmode": scenario_failmode,
    "tonode": scenario_tonode,
    "tail": scenario_tail,
    "boxegress": scenario_boxegress,
    "reload": scenario_reload,
    "decided": scenario_decided,
    "churn": scenario_churn,
}


def main():
  """Isolates itself, then runs the scenarios."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--fwd", default=os.path.join(HERE, "../../build/fwd"))
  ap.add_argument("--f-l7", dest="f_l7",
                  default=os.path.join(HERE, "../../build/f-l7"))
  ap.add_argument("--fwl-root", default=os.path.join(HERE, "../../fwl"))
  ap.add_argument("--only", nargs="*", default=None)
  gw.churn_args(ap)
  ap.add_argument("--keep", action="store_true",
                  help="keep the work directory (logs, captures)")
  args = ap.parse_args()
  if os.geteuid() != 0:
    print("SKIP: needs root (it runs in namespaces of its own)")
    return 77
  if os.environ.get("F_L7_ISOLATED") != "1":
    env = dict(os.environ, F_L7_ISOLATED="1")
    return subprocess.call(
        ["unshare", "--net", "--mount", "--propagation", "private",
         "--pid", "--fork", "--kill-child", "--mount-proc", "--",
         sys.executable, "-u", os.path.abspath(__file__)] + sys.argv[1:],
        env=env)
  # gw.Ns enters namespaces with `nsenter -t <pid>`: only this pid
  # namespace's own /proc makes /proc/<pid> the holder's.
  if os.readlink("/proc/self") != str(os.getpid()):
    print("FAIL: /proc is not this pid namespace's (--mount-proc)")
    return 1
  for name in ("fwd", "f_l7", "fwl_root"):
    setattr(args, name, os.path.abspath(getattr(args, name)))
  b = Bench(args)
  try:
    b.up()
    r = sh("ping -c 1 -W 1 " + SERVER4, check_rc=False)
    before = b.client.run(f"timeout 3 nc -w 2 -z {SERVER4} 443; echo rc=$?")
    check("before f: the server cannot answer the pod (no route back)",
          "rc=0" not in before.stdout and r.returncode == 0, before.stdout)
    bundle = b.compile(POLICY)
    with open(os.path.join(bundle, "manifest.json"), encoding="utf-8") as f:
      l7 = json.load(f)["l7"]
    check("the bundle holds at the pods' @tc_ingress and the uplink's "
          "@tc_egress, with no companion",
          l7["zones"]["pods"].get("hook") == "tc_ingress" and
          l7["zones"]["uplink"].get("hook") == "tc_egress" and
          not l7["companions"], l7)
    check("fwd loads a policy with L7 rules in an endpoints zone",
          b.start_fwd(bundle), b.fwd_text()[-2000:])
    pod, up, tables = b.attach()
    check("the pod and the uplink attached, the cluster written",
          pod.get("ok") is True and up.get("ok") is True and
          tables.get("ok") is True, (pod, up, tables))
    check("f-l7, as nobody with no capability, is handed the park",
          b.start_l7(), b.l7_text()[-2000:])
    for name, fn in SCENARIOS.items():
      if args.only and name not in args.only:
        continue
      fn(b)
    if args.keep:
      print(f"work directory: {b.work}")
  finally:
    b.down()
  # `check` counts in the gateway module.
  print(f"{gw.PASS} passed, {gw.FAIL} failed")
  return 0 if gw.FAIL == 0 else 1


if __name__ == "__main__":
  sys.exit(main())
