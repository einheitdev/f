#!/usr/bin/env python3
"""Layer 7 on kind: f-l7 in the DaemonSet, and FQDNPolicy's `tls`.

docs/kubernetes.md, "Names in TLS". Creates a dual-stack kind cluster
with no other CNI, deploys f as `kubectl f install --l7` renders it
(kubectl_f.render with `l7`), with drop events and flow records on and
the `--encryption` and `--routing` asked for, and serves a test zone
from CoreDNS's `hosts` plugin that never leaves the machine:
`www.allowed.test` and `evil.allowed.test` both name one web server (a
CDN's shared address), a container on kind's docker network, outside
the cluster; `in.allowed.test` names a server pod on the second node. A
second web server has no name at all. Each server answers the first
TLS record it reads with its SHA-256, so a client knows that the bytes
it sent, held at its veth and sent on by f-l7, arrived as it sent them.

An FQDNPolicy with `tls: {requireSNIMatch: true}` lets the `tls` pods
reach www.allowed.test and in.allowed.test on 443. Then, printing a
transcript:

  L1. every f pod runs f-l7 beside fd: Ready, as uid 65532 with no
      capability, no_new_privs and its own seccomp filter (mode 2), and
      fd says Layer 7 is up;
  L2. a tls pod resolves www.allowed.test and reaches it with that SNI,
      over IPv4 and IPv6, from both nodes: held, decided, sent on, the
      server's hash the client's own;
  L3. the same address with SNI evil.allowed.test is reset, in under a
      second, both families;
  L4. a pod on one node reaches the server pod on the other by
      in.allowed.test (held at the sender's veth and sent on across the
      nodes by the CNI's own routes, or WireGuard); another SNI is
      reset;
  L5. the web server DNS never named is refused, whatever the SNI;
  L6. `sniSuffices: true` added: that server, with no answer, is
      reached with an allowed SNI and reset with another;
  L7. a pod no FQDNPolicy selects is not held: any SNI reaches the web
      server;
  L8. the drops by name reach `f-agent drops` (and `kubectl f drops`'
      line) with the name, and the allowed names `f-agent flows`;
  L9. strict reverse-path filtering on every node (rp_filter 1 on all,
      default and eth0, inside the kind nodes): L2 and L4 still pass.
      Natively routed, and with WireGuard (tunnel or not), the agents
      leave it strict, and /status says no `rp_filter`. With the
      tunnel, where a node's own connection to
      another node's pod, and a pod's to a node's address, are
      answered by the underlay, which strict filtering refuses over
      IPv4, every agent loosens eth0 again (2) within 30 s, leaves
      `all` at 1, logs `1 -> 2`, /status says eth0 and f_vxlan loose in
      effect, and the first node's own connection to the server pod on
      the last node over IPv4 is answered (docs/kubernetes.md,
      "Reverse-path filtering"); L21 and L23 use those paths;
  L10. f-l7 killed: it comes back, connects to fd again, and decides as
      before;
  L15. HTTP/3's first packets (QUIC Initials) on UDP 443, which the
      FQDNPolicy lists too: from a tls pod on each node, both families,
      the allowed name reaches the web server (held, read, sent on, the
      server's hash of the Initial the client's own), another name on
      the same address gets nothing (QUIC has no reset: dropped), a pod
      on one node reaches the server pod on the other by name, and a
      plain pod is not held;
  L17. on every node f-l7 sent those flows' held bytes as frames into
      the pods' veths (the link path, behind the link guard), never by
      the raw socket for a flow with a record, the guard refused none,
      and the pods' programs let them by;
  L11. f-l7 under the runtime's default seccomp profile (RuntimeDefault),
      which refuses bpf(2): its container runs and is NOT Ready (so the
      rollout stops at the first node), its log says why, and `kubectl f
      status`' check of the pod names it; back to the chart's profile,
      Ready again.

Then a FirewallPolicy that drops by name (docs/kubernetes.md, "Dropping
by name"), `no-evil`, selecting the `plain` pods: evil.allowed.test by
TLS SNI on 443 (its rule names no protocol, so it holds QUIC too) and by
HTTP Host on 80 (the web servers answer a plain HTTP request head on 80
with its SHA-256 too); and beside it `no-www`,
selecting the `tls` pods, dropping www.allowed.test by SNI, the name
their FQDNPolicy admits:

  L12. beside the FQDNPolicy with tls, both FirewallPolicies are in force
      on every node (`/status` enforced, no FirewallPolicyPartlyEnforced
      Event), and both decide at once: from a plain pod on each node,
      both families, www.allowed.test reaches the web server (no policy
      isolates it) and evil.allowed.test is reset within a second, by
      SNI and by Host; from a tls pod on each node, www.allowed.test,
      which its FQDNPolicy admits, is reset by `no-www`, evil.allowed.test
      is reset as the FQDNPolicy does not admit it, and in.allowed.test
      reaches the server pod (the FirewallPolicy takes nothing else
      away);
  L13. with `no-www` and the FQDNPolicy gone, `no-evil` is in force on
      every node: from a
      plain pod on each node, both families, www.allowed.test reaches the
      web server and evil.allowed.test is reset within a second, by SNI
      and by Host; a tls pod, which it does not select, reaches it with
      either name; and while the two are deleted, and every node's
      fd loads the bundles that follow, a plain pod on each node opens
      connection after connection to both names, both families: not one
      to www.allowed.test, which both policies allow, is reset, and not
      one to evil.allowed.test, which both drop, is answered (a reload
      swaps the programs before f-l7 has their ruleset; f-l7 decides a
      connection by the ruleset its program was compiled with);
  L14. its drops by name, and `no-www`'s of L12, reach `f-agent drops`
      and `kubectl f drops`' line naming the FirewallPolicy, its rule and
      the name;
  L16. QUIC by the FirewallPolicy: from a plain pod on each node, both
      families, an Initial naming www.allowed.test reaches the web
      server and one naming evil.allowed.test is dropped.

Then the node's own connections (docs/kubernetes.md, "The node's own
connections"): a `host` pod and a `hostb` pod on each node run on the
host network.

  L18. a FirewallPolicy `nodes-no-evil` dropping evil.allowed.test by
      name in `@tc_egress(uplink)` (every node) is in force on every
      node, and from the hostNetwork pod on each node, both families,
      www.allowed.test reaches the web server (held at the uplink,
      decided, sent on; the server's hash the client's own) and
      evil.allowed.test is reset within a second, by TLS and by QUIC
      (dropped); a tls pod, which no policy now selects, reaches the
      web server with evil.allowed.test (a pod's connection is
      forwarded, not the node's own, and not held at the uplink); the
      drop events name the policy, its rule and the name;
  L19. a FirewallPolicy `host-pods` whose pods block drops
      evil.allowed.test by name and whose selector selects the `host`
      pods (docs/kubernetes.md, "hostNetwork pods by name") is in force
      on every node, not PARTIAL: from the `host` pod on each node, both
      families, evil.allowed.test is reset within a second and
      www.allowed.test reaches the web server (the pod's connections,
      held at the uplink by its cgroup); from the `hostb` pod beside it
      on the same node, and from the node itself (curl in the node's
      container), evil.allowed.test reaches the web server (not held);
      the drop events name the policy, its rule and the name; and
      `f-agent explain --sni` on the first node answers so: from host-0
      evil.allowed.test is dropped by `host-pods`, www.allowed.test
      allowed, and from hostb-0 evil.allowed.test allowed;
  L20. the startup window: a pod `host-pods` selects, started on the
      first node (beside host-0, which it selects) and on the last
      (where, host-1 deleted, it selects none: the policy's rules stand
      there for host-0's sake, with no cgroup in their table), three at
      once on each, connects to evil.allowed.test from its container's
      first moment, 20 ms apart for 8 s: not one connection reaches the
      web server (the
      agent writes the pod's cgroup into the table as kubelet makes it,
      before the runtime starts the container), and they are reset;
  L21. a FirewallPolicy `host-pkts` whose pods block decides per packet
      (established flows allowed, TCP 80 dropped, the first web server's
      addresses allowed, `default drop`) and selects the `host` pods:
      without `spec.hostNetwork` it is in force and not PARTIAL, the
      `host` pods reach both web servers on any port as before, explain
      says so, and each agent's log names the field; with
      `spec.hostNetwork: true` (docs/kubernetes.md, "hostNetwork pods by
      name") it is in force on
      every node, not PARTIAL, its first drop on each node (a `host`
      pod's connections to the first web server on 80, every 50 ms) at
      most 1 s after the node's /status says it is in force, which
      waits for fd to run the bundle with it; from the `host` pod on
      each node, both
      families, the first web server is reached on 443 and not on 80,
      and the second, which it does not allow, not at all (dropped:
      the connection times out); from the `hostb` pod beside it, and
      from the node itself, the second web server is reached; a
      `hostsrv` pod it selects on the first node, serving on the host
      network, is reached from outside the cluster (the second web
      server's container) and from a pod on the other node, both
      families: its answers leave by the uplink as established;
      `f-agent explain` answers so; and a policy whose pods block reads
      the sender's address and has a @tc_egress(pods) block is
      PARTIAL on every node, saying both;
  L23. to a pod on another node: a FirewallPolicy `host-tun` selecting
      the `host` pods with `spec.hostNetwork: true`, dropping TCP 80
      per packet and evil.allowed.test by name, is in force on every
      node, its first drop on the first node (host-0's connections to
      the server pod on the last node on 80, every 50 ms) at most 1 s
      after that node's /status says it is in force; from host-0, both
      families, the server pod answers www.allowed.test and not
      evil.allowed.test (reset) or port 80 (no connection); from hostb-0
      beside it, and from the first node itself, it answers both; then
      `nodes-no-evil` (L18) resets the first node's own connection to
      the server pod by evil.allowed.test and lets www.allowed.test by.
      Natively routed these leave by the uplink; through the tunnel
      they are decided at the tunnel's device, before they are
      encapsulated; through WireGuard at the WireGuard device, before
      they are encrypted (an L3 device's zone);
  L24. failing closed through the tunnel or WireGuard: with `host-tun`
      in force and
      a server pod of its own on the last node (`fc-srv`, which logs
      the bytes it read per connection and how it ended), host-0
      connects to it, both families: with f-l7 up, an allowed
      ClientHello (www.allowed.test) is answered and read whole; with
      f-l7 SIGKILLed on the first node after the handshake, and the
      hello sent 1.6 s later (its heartbeat stale, f-l7 checked not yet
      back; else again, up to three times), both ends are reset within
      a second and the server read 0 bytes, whichever way the node
      reaches the other node's pods;
  L25. with WireGuard only (`--encryption wireguard`, tunnel or not): a
      NodePort Service for the server pod on the last node, asked from
      a container outside the cluster (the second web server's) on
      every node's address, IPv4 and IPv6, three times each: answered
      before `host-tun` and with it in force, whose blocks are on the
      WireGuard device's zone. Through the first node the request goes
      on to the backend through WireGuard and its reply comes back
      through f_wg, whose zone hands it to the uplink's reverse
      translation before its rules (docs/kubernetes.md, "Encryption
      between nodes");

Then rules by name timed (`--names-only` runs this alone):

  L22. on each node, from the moment its /status first says a version
      in force (polled every 50 ms in the agent's container, the
      version by its digest) to the first connection a pod there (a
      TLS ClientHello to the first web server every 50 ms, each on a
      connection of its own) has reset by name: a FirewallPolicy's new
      rules by name (`late-names`, the plain pods' late.allowed.test),
      a rule added to it (a compile: ruled.allowed.test), a name added
      to its table (a table write: tabled.allowed.test), a new
      FQDNPolicy's tls (`tls-late`, sniSuffices: the tls pods'
      stranger.allowed.test) and a name taken out of its tls (a table
      write: moved.allowed.test). Each reset comes at most 1 s after
      the node said the version in force, which waits for fd to run
      the bundle and tables with it and for f-l7 to say it holds the
      table generation fd sent it with them.

Then f-l7 refusing (`--refusal-only` runs L26 and L27 alone):

  L26. f-l7's `--max-table-entries` set (the l7 container's args, every
      f pod rolled) to 20 past the most entries any node's f-l7 holds
      (`fctl l7`'s `f_l7.table_entries`), and a FirewallPolicy
      `l7-bound` dropping the plain pods' names by SNI from a table:
      with one name, in force; with 60 (a table write) refused on every
      node by f-l7 (`f-l7 refused the node's tables with it`, naming
      the bound; in force: its rules by name as f-l7 had them before:
      the first name reset, the second answered), a problem of every
      node, `kubectl f status` exiting 1 with `1 REFUSED`,
      `f_agent_firewall_policies{state="refused"} 1`, and a
      FirewallPolicyRefused Event from each node; with two, in force,
      both reset, a FirewallPolicyEnforced Event from each; with 60 and
      a rule added (a reload) refused again (`f-l7 refused the node's
      ruleset and tables with it`): every node's problems say each
      connection held for a name is reset, an allowed name is not
      answered, and `kubectl f status` says f-l7 is not ready; with two
      and the rule (a table write alone) in force: f-l7 tried the
      handoff it refused again with the tables and took it, the rule
      and both names reset and another name answered. Then the policy
      deleted and f-l7's args put back.
  L27. within L26: with one name and a spare in force (a version the
      agent put in force, waiting for f-l7's table generation), fd
      restarted on every node (the first restart since the pods
      rolled, back within a second or two: the agent's loop may never
      see it gone), in force again with the table's name reset; with
      the table past the bound and refused, fd restarted on every node
      (its table sends count from 1 again, in another epoch), then
      f-l7 (the new one refuses the handoff of the tables whole,
      holding nothing, and beats no heartbeat); with
      it back within the bound and in force, fd restarted, then f-l7.
      After fd, refused saying f-l7 decides as before fd started
      again (the table's first name reset, the second answered: the
      same bundle's ruleset and tables, which the f-l7 holds); after
      f-l7, refused saying each zone's fail mode decides (closed: both
      reset).
      Every node's /status sampled about once a second throughout:
      never in force while refused, or refused while in force, where
      fd answered and said f-l7 connected (the fail mode of an f-l7
      gone, or fd gone, is not judged), each node on the state before
      again within 180 s, and within 3 s (DECIDE_BOUND) of the first
      sample in which fd answers and f-l7, connected, has said what it
      holds (the agent's share; the kubelet's gap between the old
      container's exit and the new one's start, its back-off of 10 s
      at the second restart within ten minutes and twice that at the
      third, is said beside it), fd
      saying another epoch once started again, and both names reset
      after.

Never touches the machine's own network: the cluster's nodes and the
web servers are containers on kind's docker network, and the sysctls of
L9 are set inside the node containers. `--delete` removes the cluster
and the web servers. `--node-storage DIR` keeps each node's containerd
in DIR/<role> (written as root; `sudo rm -rf` it afterwards).
"""

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_dualstack as dual  # noqa: E402

REPO = base.REPO
sys.path.insert(0, str(REPO / "kubectl-f"))
from kubectl_f import drops as kdrops  # noqa: E402
from kubectl_f import render  # noqa: E402
from kubectl_f import status as kstatus  # noqa: E402
from kubectl_f import why as kwhy  # noqa: E402

# The web servers' containers, named after the cluster's (`web_names`),
# so two clusters' runs on kind's one network do not meet.
WEB = ("l7-web", "l7-web2")
PORT = 443
POLICY = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
  "metadata": {"name": "tls-out", "namespace": "demo"},
  "spec": {
    "podSelector": {"matchLabels": {"role": "tls"}},
    "tls": {"requireSNIMatch": True},
    "egress": [{"names": ["www.allowed.test", "in.allowed.test"],
                "ports": [{"protocol": "TCP", "port": PORT},
                          {"protocol": "UDP", "port": PORT}]}]}}

# The servers: the first TLS record's SHA-256 (or a plain HTTP request
# head's), then close. Both families on one socket, on 443 and on 80.
# And on UDP 443, each datagram's SHA-256: a QUIC client's Initial, as
# it arrived.
SERVER = r"""
import hashlib, socket, threading
def need(buf):
  if buf[:4] == b"GET ":
    i = buf.find(b"\r\n\r\n")
    return i + 4 if i >= 0 else 0
  if len(buf) < 5:
    return 0
  n = 5 + int.from_bytes(buf[3:5], "big")
  return n if len(buf) >= n else 0
def serve(c):
  try:
    c.settimeout(5)
    buf = b""
    while not need(buf):
      d = c.recv(65536)
      if not d:
        return
      buf += d
    rec = buf[:need(buf)]
    c.sendall(hashlib.sha256(rec).hexdigest().encode() + b"\n")
  except OSError:
    pass
  finally:
    c.close()
def listen(port):
  s = socket.socket(socket.AF_INET6)
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  s.bind(("::", port))
  s.listen(128)
  while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
def datagrams():
  u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
  u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
  u.bind(("::", 443))
  while True:
    d, peer = u.recvfrom(65536)
    u.sendto(hashlib.sha256(d).hexdigest().encode() + b"\n", peer)
threading.Thread(target=listen, args=(80,), daemon=True).start()
threading.Thread(target=datagrams, daemon=True).start()
listen(443)
"""

# The client: argv host (a name, resolved by the pod's resolver, or an
# address), family (4 or 6), SNI (`http:<host>`: a plain HTTP request
# head with that Host, to port 80, instead of a ClientHello to 443).
# Prints OK (the server's hash is the hello's), RST, TIMEOUT, NOCONN,
# EOF or BAD, and the seconds it took.
CLIENT = r"""
import hashlib, socket, ssl, sys, time
host, fam, sni = sys.argv[1], sys.argv[2], sys.argv[3]
af = socket.AF_INET6 if fam == "6" else socket.AF_INET
port = 443
if sni.startswith("http:"):
  port = 80
  hello = ("GET / HTTP/1.1\r\nHost: " + sni[5:]
           + "\r\nUser-Agent: kind_l7\r\n\r\n").encode()
else:
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
  o = ctx.wrap_bio(inb, outb, server_hostname=sni)
  try:
    o.do_handshake()
  except ssl.SSLWantReadError:
    pass
  hello = outb.read()
t0 = time.monotonic()
try:
  addr = socket.getaddrinfo(host, port, af, socket.SOCK_STREAM)[0][4]
  s = socket.socket(af)
  s.settimeout(3)
  s.connect(addr)
except OSError as e:
  print("NOCONN", type(e).__name__, round(time.monotonic() - t0, 2))
  sys.exit()
s.sendall(hello)
try:
  got = s.recv(200).decode().strip()
  word = ("OK" if got == hashlib.sha256(hello).hexdigest()
          else "BAD" if got else "EOF")
except ConnectionResetError:
  word = "RST"
except socket.timeout:
  word = "TIMEOUT"
print(word, addr[0], round(time.monotonic() - t0, 2))
"""

# CLIENT again and again for argv[2] seconds, to the first name of
# argv[3] (comma-separated) every round and to the others every
# 25th, in each family of argv[4], one at a time: prints
# JSON {"<sni> IPv<f>": {<word>: count}}. What L13 runs while policies
# are deleted, to meet the reloads that follow. The others are dropped
# names, made seldom so their drop events do not crowd L14's out of
# the agent's last 500. Each connection is from a port of its own below
# the kernel's ephemeral range, never used twice, so no tuple of the
# stream's is one a later check's connection is given.
STREAM = r"""
import hashlib, json, socket, ssl, sys, time
host, seconds = sys.argv[1], float(sys.argv[2])
names, fams = sys.argv[3].split(","), sys.argv[4].split(",")
def hello_of(sni):
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
  o = ctx.wrap_bio(inb, outb, server_hostname=sni)
  try:
    o.do_handshake()
  except ssl.SSLWantReadError:
    pass
  return outb.read()
port = [20000]
def one(af, sni):
  hello = hello_of(sni)
  try:
    addr = socket.getaddrinfo(host, 443, af, socket.SOCK_STREAM)[0][4]
    s = socket.socket(af)
    s.settimeout(3)
    port[0] = 20000 + (port[0] - 19999) % 12000
    s.bind(("::" if af == socket.AF_INET6 else "0.0.0.0", port[0]))
    s.connect(addr)
  except OSError:
    return "NOCONN"
  try:
    s.sendall(hello)
    got = s.recv(200).decode().strip()
    return ("OK" if got == hashlib.sha256(hello).hexdigest()
            else "BAD" if got else "EOF")
  except ConnectionResetError:
    return "RST"
  except socket.timeout:
    return "TIMEOUT"
  except OSError as e:
    return type(e).__name__
  finally:
    s.close()
tally = {}
until = time.monotonic() + seconds
rounds = 0
while time.monotonic() < until:
  rounds += 1
  for sni in names if rounds % 25 == 1 else names[:1]:
    for fam in fams:
      af = socket.AF_INET6 if fam == "6" else socket.AF_INET
      t = tally.setdefault(sni + " IPv" + fam, {})
      w = one(af, sni)
      t[w] = t.get(w, 0) + 1
  time.sleep(0.02)
print(json.dumps(tally))
"""
# How long L13's streams run: past the deletes and the reloads after.
STREAM_S = 40

# A QUIC client's first datagram: argv host, family, the Initial in hex
# (built on the host, `initial`). Prints OK (the server's hash is the
# Initial's), TIMEOUT (nothing came back: a box cannot reset QUIC),
# NOCONN, BAD, and the seconds it took.
QUIC_CLIENT = r"""
import hashlib, socket, sys, time
host, fam, dg = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3])
af = socket.AF_INET6 if fam == "6" else socket.AF_INET
t0 = time.monotonic()
try:
  addr = socket.getaddrinfo(host, 443, af, socket.SOCK_DGRAM)[0][4]
  s = socket.socket(af, socket.SOCK_DGRAM)
  s.settimeout(2)
  s.sendto(dg, addr)
except OSError as e:
  print("NOCONN", type(e).__name__, round(time.monotonic() - t0, 2))
  sys.exit()
try:
  got = s.recv(200).decode().strip()
  word = "OK" if got == hashlib.sha256(dg).hexdigest() else "BAD"
except socket.timeout:
  word = "TIMEOUT"
print(word, addr[0], round(time.monotonic() - t0, 2))
"""

# L20's: a hostNetwork pod's first connections. From the moment its
# container's process starts, for argv[2] seconds, CLIENT's hello to
# argv[1]:443 (IPv4) naming argv[3] again and again, 20 ms apart; then
# prints JSON {"words": {<word>: count}, "ok": [seconds from the start
# of each one the server answered, the first and the last], "rst": [the
# first reset], "start": the wall clock at its start} and sleeps.
STARTUP = r"""
import hashlib, json, socket, ssl, sys, time
t0, wall = time.monotonic(), time.time()
host, seconds, sni = sys.argv[1], float(sys.argv[2]), sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
def hello():
  inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
  o = ctx.wrap_bio(inb, outb, server_hostname=sni)
  try:
    o.do_handshake()
  except ssl.SSLWantReadError:
    pass
  return outb.read()
def one():
  h = hello()
  try:
    s = socket.create_connection((host, 443), timeout=2)
  except OSError:
    return "NOCONN"
  try:
    s.sendall(h)
    got = s.recv(200).decode().strip()
    return ("OK" if got == hashlib.sha256(h).hexdigest()
            else "BAD" if got else "EOF")
  except ConnectionResetError:
    return "RST"
  except socket.timeout:
    return "TIMEOUT"
  finally:
    s.close()
words, ok, rst = {}, [], []
while time.monotonic() - t0 < seconds:
  w = one()
  t = round(time.monotonic() - t0, 3)
  words[w] = words.get(w, 0) + 1
  (ok if w == "OK" else rst if w == "RST" else []).append(t)
  time.sleep(0.02)
print(json.dumps({"words": words, "ok": ok[:1] + ok[-1:],
                  "rst": rst[:1], "start": wall}), flush=True)
time.sleep(1e9)
"""
# How long L20's pods connect from their start, and how many start at
# once on each node.
STARTUP_S = 8
STARTUP_PODS = 3

# L21's server: a hostNetwork pod `host-pkts` selects, answering "ok"
# to whatever it reads first, on argv[1], both families on one socket.
ECHO = r"""
import socket, sys, threading
def serve(c):
  try:
    c.settimeout(5)
    c.recv(100)
    c.sendall(b"ok\n")
  except OSError:
    pass
  finally:
    c.close()
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", int(sys.argv[1])))
s.listen(64)
while True:
  c, _ = s.accept()
  threading.Thread(target=serve, args=(c,), daemon=True).start()
"""

# Its client: argv address and port. Prints OK (answered), BAD, RST,
# TIMEOUT or NOCONN, the address and the seconds it took.
KNOCK = r"""
import socket, sys, time
addr, port = sys.argv[1], int(sys.argv[2])
t0 = time.monotonic()
s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
s.settimeout(3)
try:
  s.connect((addr, port))
  s.sendall(b"hi")
  word = "OK" if s.recv(10).startswith(b"ok") else "BAD"
except ConnectionResetError:
  word = "RST"
except socket.timeout:
  word = "TIMEOUT"
except OSError:
  word = "NOCONN"
print(word, addr, round(time.monotonic() - t0, 2))
"""
HOST_PORT = 18080

# L21's timing, in the agent's container: the moment its /status first
# says FirewallPolicy argv[1] in force after it said it absent (so not
# a version before), polled every 50 ms for argv[2] seconds. Prints
# {"enforced": seconds since the epoch, or null, "states": [[time,
# state], ...] as it changed}.
WATCH = r"""
import json, sys, time, urllib.request
sys.path.insert(0, "/usr/lib/f/python")
from f_agent import status
url = status.status_url()
name, end = sys.argv[1], time.time() + float(sys.argv[2])
seen, last, at, gone = [], None, None, False
while time.time() < end and at is None:
  try:
    with urllib.request.urlopen(url, timeout=2) as r:
      fw = json.load(r).get("firewall") or {}
  except Exception:
    time.sleep(0.05)
    continue
  now = time.time()
  state = ("enforced" if name in (fw.get("enforced") or ()) else
           "pending" if any(p.get("name") == name
                            for p in fw.get("pending") or ()) else
           "refused" if any(p.get("name") == name
                            for p in fw.get("refused") or ()) else "absent")
  if state != last:
    seen.append([round(now, 3), state])
    last = state
  gone = gone or state == "absent"
  if state == "enforced" and gone:
    at = now
  time.sleep(0.05)
print(json.dumps({"enforced": at, "states": seen}))
"""

# Its client, in a pod the policy selects: connects to argv[1] port
# argv[2] every 50 ms (a 0.25 s timeout) for argv[3] seconds, until one
# fails. Prints {"first_fail": when that attempt began, "last_ok": when
# the last that was answered began, "tries": how many}.
PROBE = r"""
import json, socket, sys, time
addr, port, end = sys.argv[1], int(sys.argv[2]), time.time() + float(
  sys.argv[3])
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
last_ok, fail, n = None, None, 0
while time.time() < end and fail is None:
  t0 = time.time()
  n += 1
  s = socket.socket(fam)
  s.settimeout(0.25)
  try:
    s.connect((addr, port))
    last_ok = t0
  except OSError:
    fail = t0
  finally:
    s.close()
  time.sleep(0.05)
print(json.dumps({"first_fail": fail, "last_ok": last_ok, "tries": n}))
"""

# The interfaces whose reverse-path filtering L9 makes strict.
RP_KEYS = ("all", "default", "eth0")
# How long an agent takes to loosen it again through the tunnel: a pass
# runs every --resync (5 s), and node work at the latest with it.
RP_LOOSEN_S = 30

# How long after a node's /status says a FirewallPolicy in force its
# first drop may come: the probe's period and timeout, and the kubectl
# execs' start.
ENFORCED_TO_DROP_S = 1.0

# L22's watch, in the agent's container: argv[1] the fact (`firewall`
# or `fqdn`), argv[2] the policy's name (an FQDNPolicy's
# `namespace/name`), argv[3] the version (the spec's digest) to wait
# for, argv[4] seconds. Polls /status every 50 ms until it says that
# version in force (or, from an agent that says no versions, the policy
# in force after it was absent or pending). Prints {"enforced": seconds
# since the epoch, or null, "states": [[time, state, version], ...] as
# they changed}.
WATCH_VERSION = r"""
import json, sys, time, urllib.request
sys.path.insert(0, "/usr/lib/f/python")
from f_agent import status
url = status.status_url()
fact, name, want = sys.argv[1], sys.argv[2], sys.argv[3]
end = time.time() + float(sys.argv[4])
seen, last, at, before = [], None, None, False
while time.time() < end and at is None:
  try:
    with urllib.request.urlopen(url, timeout=2) as r:
      doc = json.load(r).get(fact) or {}
  except Exception:
    time.sleep(0.05)
    continue
  now = time.time()
  versions = doc.get("digests")
  state = ("enforced" if name in (doc.get("enforced") or ()) else
           "pending" if any(p.get("name") == name
                            for p in doc.get("pending") or ()) else
           "refused" if any(p.get("name") == name
                            for p in doc.get("refused") or ()) else
           "absent")
  version = (versions or {}).get(name)
  if (state, version) != last:
    seen.append([round(now, 3), state, version])
    last = (state, version)
  before = before or state in ("absent", "pending")
  if state == "enforced" and (version == want if versions is not None
                              else before):
    at = now
  time.sleep(0.05)
print(json.dumps({"enforced": at, "states": seen}))
"""

# L22's client, in a pod a policy selects: a TLS ClientHello naming
# argv[3] to argv[1] port argv[2] every 50 ms (each on a connection of
# its own, 0.25 s to connect, 1 s for the answer) for argv[4] seconds,
# until one is not answered. Prints {"first_fail": when that attempt
# began, "how": what it met, "last_ok": when the last answered one
# began, "tries": how many}.
NAME_PROBE = r"""
import hashlib, json, socket, ssl, sys, time
addr, port, sni = sys.argv[1], int(sys.argv[2]), sys.argv[3]
end = time.time() + float(sys.argv[4])
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
def hello():
  inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
  o = ctx.wrap_bio(inb, outb, server_hostname=sni)
  try:
    o.do_handshake()
  except ssl.SSLWantReadError:
    pass
  return outb.read()
last_ok, fail, how, n = None, None, None, 0
while time.time() < end and fail is None:
  t0 = time.time()
  n += 1
  h = hello()
  s = socket.socket(fam)
  s.settimeout(0.25)
  try:
    s.connect((addr, port))
    s.settimeout(1.0)
    s.sendall(h)
    got = s.recv(200).decode().strip()
    if got == hashlib.sha256(h).hexdigest():
      last_ok = t0
    else:
      fail, how = t0, "EOF" if not got else "BAD"
  except ConnectionResetError:
    fail, how = t0, "RST"
  except socket.timeout:
    fail, how = t0, "TIMEOUT"
  except OSError as e:
    fail, how = t0, type(e).__name__
  finally:
    s.close()
  time.sleep(0.05)
print(json.dumps({"first_fail": fail, "how": how, "last_ok": last_ok,
                  "tries": n}))
"""

# L22's names: none another check's policies name, so each one's first
# reset is its own policy's.
LATE = "late.allowed.test"
RULED = "ruled.allowed.test"
TABLED = "tabled.allowed.test"
MOVED = "moved.allowed.test"
STRANGER = "stranger.allowed.test"

def late_policy(rule=False, tabled=False):
  """L22's FirewallPolicy: the plain pods' LATE dropped by SNI from a
  table; `rule`, RULED dropped too, by a rule of its own (the text
  changes); `tabled`, TABLED in the table beside LATE (only the table
  changes)."""
  names = [LATE] + ([TABLED] if tabled else [])
  return {
    "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
    "metadata": {"name": "late-names"},
    "spec": {
      "namespaceSelector": {"matchLabels": {
        "kubernetes.io/metadata.name": "demo"}},
      "podSelector": {"matchLabels": {"role": "plain"}},
      "tables": {"late": names},
      "policy": (
        "table late {\n  kind = fqdn\n  max = 64\n"
        "  source = \"/etc/f/late.txt\"\n}\n"
        "endpoints pods\n"
        "@tc_ingress(pods)\n"
        "allow if conntrack(pkt).state in [established, related] and "
        "not l7\n"
        "drop if pkt.dst_port == 443 and tls.sni in late\n"
        + (f"drop if pkt.dst_port == 443 and tls.sni == \"{RULED}\"\n"
           if rule else ""))}}

def late_fqdn(moved=True):
  """L22's FQDNPolicy: the tls pods' names by SNI alone (sniSuffices),
  www.allowed.test and, with `moved`, MOVED; any other name reset."""
  return {
    "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
    "metadata": {"name": "tls-late", "namespace": "demo"},
    "spec": {
      "podSelector": {"matchLabels": {"role": "tls"}},
      "tls": {"requireSNIMatch": True, "sniSuffices": True},
      "egress": [{"names": ["www.allowed.test"]
                  + ([MOVED] if moved else []),
                  "ports": [{"protocol": "TCP", "port": PORT}]}]}}

def spec_version(spec):
  """A policy's version as the agent's /status names it (its `digests`):
  the spec's digest (f_agent.firewall.digest, fqdn.spec_digest)."""
  return hashlib.sha256(json.dumps(spec, sort_keys=True, default=str)
                        .encode()).hexdigest()[:16]

def stored_version(run, doc):
  """The version of `doc` as the API server would store it (its
  defaults filled in), by a server-side dry run."""
  out = json.loads(run.k("apply", "--dry-run=server", "-o", "json", "-f",
                         "-", stdin=json.dumps(doc), quiet=True))
  return spec_version(out.get("spec") or {})

def fact_state(doc, fact, name, version=None):
  """`enforced` (at `version`, when given and the agent says versions),
  `pending`, `refused`, `absent`, `older` (enforced at another
  version) or `unsaid` (an agent that lists none), of policy `name` in
  fact `fact` (`firewall`, `fqdn`) of an agent's /status document."""
  f = doc.get(fact) or {}
  if "enforced" not in f:
    # An agent before 0.19 says no FQDNPolicy in force by name.
    return "unsaid"
  if name in (f.get("enforced") or ()):
    have = (f.get("digests") or {}).get(name)
    if version is not None and "digests" in f and have != version:
      return "older"
    return "enforced"
  for key in ("pending", "refused"):
    if any(r.get("name") == name for r in f.get(key) or ()):
      return key
  return "absent"

def name_timing(run, nodes, fact, name, version, pods, addr, sni, apply,
                secs=60):
  """{node: {"enforced", "first_fail", "how", "last_ok", "states",
  "applied"}}: on each node, when its agent's /status first said
  policy `name` in force at `version` (WATCH_VERSION) and when the pod
  `pods[i]` there first had a ClientHello naming `sni` to `addr` not
  answered (NAME_PROBE), on the machine's one clock, around `apply()`,
  which changes the policy and waits for it; "applied" when it was
  changed."""
  f_pod = f_pods(run)
  procs = {}
  for i, node in enumerate(nodes):
    w = subprocess.Popen(
      [run.kubectl, "exec", "-n", "kube-system",
       f_pod[node]["metadata"]["name"], "-c", "agent", "--", "python3",
       "-c", WATCH_VERSION, fact, name, version, str(secs)],
      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
      env=run.env())
    p = subprocess.Popen(
      [run.kubectl, "exec", "-n", "demo", pods[i], "--", "python3", "-c",
       NAME_PROBE, addr, str(PORT), sni, str(secs)],
      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
      env=run.env())
    procs[node] = (w, p)
  # Both polling, and the name answered, before the policy changes.
  time.sleep(3)
  applied = None
  try:
    applied = apply()
  finally:
    out = {}
    for node, (w, p) in procs.items():
      doc = {"applied": applied}
      for proc in (w, p):
        try:
          text, _ = proc.communicate(timeout=secs + 30)
          doc.update(json.loads(text.strip().splitlines()[-1]))
        except (subprocess.TimeoutExpired, ValueError, IndexError):
          proc.kill()
      out[node] = doc
  return out

def format_name_timing(timing):
  """`node +0.12 s (pending 0.40 s, applied +0.95 s)`, each node: the
  first reset after "in force", how long it was pending, and the reset
  after the change was applied."""
  parts = []
  for node, t in sorted(timing.items()):
    gap = enforced_to_drop(t)
    states = t.get("states") or []
    pend = [s for s in states if s[1] == "pending"]
    extra = []
    if pend and t.get("enforced"):
      extra.append(f"pending {t['enforced'] - pend[-1][0]:.2f} s")
    if t.get("applied") and t.get("first_fail"):
      extra.append(f"applied {t['first_fail'] - t['applied']:+.2f} s")
    if t.get("how") and t.get("how") != "RST":
      extra.append(t["how"])
    parts.append(f"{node} " + (f"{gap:+.2f} s" if gap is not None
                               else "no answer") +
                 (f" ({', '.join(extra)})" if extra else ""))
  return "; ".join(parts)

def names_scenario(run, results, nodes, web):
  """L22: rules by name in force, timed: from each node's /status
  saying the version in force to the first reset of the name it
  refuses, for a FirewallPolicy's new rules by name, a rule changed, a
  name added to its table, a new FQDNPolicy's tls and a name its tls
  no longer admits."""
  w4 = web["l7-web"][0]
  plain = [f"plain-{i}" for i in range(len(nodes))]
  tls = [f"tls-{i}" for i in range(len(nodes))]

  def put(fact, name, doc):
    # Applied, then /status alone: the version in force on every node.
    version = stored_version(run, doc)

    def apply():
      run.k("apply", "-f", "-", stdin=json.dumps(doc))
      at = time.time()
      base.wait(f"{name} in force on every node", lambda: all(
        fact_state(d, fact, name, version) in ("enforced", "unsaid")
        for d in agent_status(run).values()), timeout=300, every=1)
      return at
    return version, apply

  cases = {}
  for label, fact, name, doc, pods, sni in (
      ("FirewallPolicy new", "firewall", "late-names", late_policy(),
       plain, LATE),
      ("FirewallPolicy rule changed", "firewall", "late-names",
       late_policy(rule=True), plain, RULED),
      ("FirewallPolicy table changed", "firewall", "late-names",
       late_policy(rule=True, tabled=True), plain, TABLED),
      ("FQDNPolicy tls new", "fqdn", "demo/tls-late", late_fqdn(), tls,
       STRANGER),
      ("FQDNPolicy tls name taken out", "fqdn", "demo/tls-late",
       late_fqdn(moved=False), tls, MOVED)):
    version, apply = put(fact, name, doc)
    cases[label] = name_timing(run, nodes, fact, name, version, pods, w4,
                               sni, apply)
  run.k("delete", "firewallpolicy", "late-names", check=False)
  run.k("delete", "fqdnpolicy", "-n", "demo", "tls-late", check=False)
  base.wait("late-names and tls-late gone on every node", lambda: all(
    fact_state(d, "firewall", "late-names") == "absent"
    and fact_state(d, "fqdn", "demo/tls-late") in ("absent", "unsaid")
    for d in agent_status(run).values()), timeout=300, every=1)
  ok = all(timing_ok(t, nodes)
           and all((t.get(n) or {}).get("how") == "RST" for n in nodes)
           for t in cases.values())
  results["L22. rules by name in force when /status says so: from each "
          "node's \"in force\" to its first reset of the name, at most "
          f"{ENFORCED_TO_DROP_S:g} s, for a FirewallPolicy's new rules "
          "by name, a rule changed, a name added to its table, a new "
          "FQDNPolicy's tls and a name its tls no longer admits"] = (
    ok, "; ".join(f"{label}: {format_name_timing(t)}"
                  for label, t in cases.items()))

def host_pkts(w4, w6, opted=True):
  """The FirewallPolicy of L21: per packet, the `host` pods may answer
  and reach the first web server's addresses, not on port 80, and
  nothing else, with `spec.hostNetwork: true` (`opted`); without it,
  the same rules leave the hostNetwork pods it selects alone."""
  allow = [f"allow if pkt.dst_ip in [{w4}/32]\n"]
  if w6:
    allow.append(f"allow if pkt.dst_ip6 in [{w6}/128]\n")
  return {
    "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
    "metadata": {"name": "host-pkts"},
    "spec": {
      "namespaceSelector": {"matchLabels": {
        "kubernetes.io/metadata.name": "demo"}},
      "podSelector": {"matchLabels": {"role": "host"}},
      **({"hostNetwork": True} if opted else {}),
      "policy": (
        "endpoints pods\n"
        "@tc_ingress(pods)\n"
        "allow if conntrack(pkt).state in [established, related]\n"
        "drop if pkt.proto == tcp and pkt.dst_port == 80\n"
        + "".join(allow) + "default drop\n")}}

# The FirewallPolicy of L23: the `host` pods to other nodes' pods, per
# packet and by name.
HOST_TUN = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "host-tun"},
  "spec": {
    "namespaceSelector": {"matchLabels": {
      "kubernetes.io/metadata.name": "demo"}},
    "podSelector": {"matchLabels": {"role": "host"}},
    "hostNetwork": True,
    "policy": (
      "endpoints pods\n"
      "@tc_ingress(pods)\n"
      "allow if conntrack(pkt).state in [established, related] and not l7\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 80\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "
      "\"evil.allowed.test\"\n")}}

# L21's PARTIAL policy: a pods block that reads the sender's address,
# and one of what is delivered to the pods.
HOST_PKTS_PARTIAL = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "host-pkts-partial"},
  "spec": {
    "namespaceSelector": {"matchLabels": {
      "kubernetes.io/metadata.name": "demo"}},
    "podSelector": {"matchLabels": {"role": "host"}},
    "hostNetwork": True,
    "policy": (
      "endpoints pods\n"
      "@tc_ingress(pods)\n"
      "drop if pkt.src_ip in [10.99.0.0/16]\n"
      "@tc_egress(pods)\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 9\n")}}
HOST_PKTS_SAID = (
  "its rules of @tc_ingress(pods) (line 3) do not decide the "
  "connections of the hostNetwork pod",
  "line 3 reads the sender's address, which for a hostNetwork pod is "
  "the node's",
  "its rules of @tc_egress(pods) (line 5) do not decide what is "
  "delivered to the hostNetwork pod")

# The FirewallPolicy of L18: the node's own connections, by name.
NODES_NO_EVIL = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "nodes-no-evil"},
  "spec": {
    "tables": {"evil": ["evil.allowed.test"]},
    "policy": (
      "table evil {\n  kind = fqdn\n  max = 64\n"
      "  source = \"/etc/f/evil.txt\"\n}\n"
      "endpoints uplink\n"
      "@tc_egress(uplink)\n"
      "allow if conntrack(pkt).state in [established, related] and not l7\n"
      "drop if pkt.dst_port == 443 and tls.sni in evil\n"),
    "tests": [
      {"name": "the node's evil by SNI", "hook": "tc_egress", "sequence": [
        {"name": "syn", "builder": (
          'tcp(src_ip="172.18.0.3", dst_ip="172.18.0.9", src_port=40000, '
          'dst_port=443, syn=true, seq=1000)'),
         "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
        {"name": "hello", "builder": (
          'tls(src_ip="172.18.0.3", dst_ip="172.18.0.9", src_port=40000, '
          'sni="evil.allowed.test")'),
         "expected": {"bpf_action": "drop",
                      "l7": {"state": "deny", "rule": 1}}}]}]}}

# The FirewallPolicy of L19: a pods block by name selecting the
# hostNetwork pods.
HOST_PODS = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "host-pods"},
  "spec": {
    "namespaceSelector": {"matchLabels": {
      "kubernetes.io/metadata.name": "demo"}},
    "podSelector": {"matchLabels": {"role": "host"}},
    "policy": (
      "endpoints pods\n"
      "@tc_ingress(pods)\n"
      "allow if conntrack(pkt).state in [established, related] and not l7\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "
      "\"evil.allowed.test\"\n")}}

# The second FirewallPolicy of L12: the tls pods, by the name their
# FQDNPolicy admits.
NO_WWW = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "no-www"},
  "spec": {
    "namespaceSelector": {"matchLabels": {
      "kubernetes.io/metadata.name": "demo"}},
    "podSelector": {"matchLabels": {"role": "tls"}},
    "tables": {"www": ["www.allowed.test"]},
    "policy": (
      "table www {\n  kind = fqdn\n  max = 64\n"
      "  source = \"/etc/f/www.txt\"\n}\n"
      "endpoints pods\n"
      "@tc_ingress(pods)\n"
      "allow if conntrack(pkt).state in [established, related] and not l7\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni in "
      "www\n")}}

# The FirewallPolicy of L12 to L14: the plain pods, by TLS SNI and by
# HTTP Host, with its own tests of both (run by every node's agent
# before it is in force).
FIREWALL = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "no-evil"},
  "spec": {
    "namespaceSelector": {"matchLabels": {
      "kubernetes.io/metadata.name": "demo"}},
    "podSelector": {"matchLabels": {"role": "plain"}},
    "tables": {"evil": ["evil.allowed.test"]},
    "policy": (
      "table evil {\n  kind = fqdn\n  max = 64\n"
      "  source = \"/etc/f/evil.txt\"\n}\n"
      "endpoints pods\n"
      "@tc_ingress(pods)\n"
      "allow if conntrack(pkt).state in [established, related] and not l7\n"
      "drop if pkt.dst_port == 443 and tls.sni in evil\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 80 and http.host "
      "ends_with \".evil.test\"\n"
      "drop if pkt.proto == tcp and pkt.dst_port == 80 and http.host == "
      "\"evil.allowed.test\"\n"),
    "tests": [
      {"name": "evil by SNI", "hook": "tc_ingress", "sequence": [
        {"name": "syn", "builder": (
          'tcp(src_ip="10.244.1.5", dst_ip="172.18.0.9", src_port=40000, '
          'dst_port=443, syn=true, seq=1000)'),
         "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
        {"name": "hello", "builder": (
          'tls(src_ip="10.244.1.5", dst_ip="172.18.0.9", src_port=40000, '
          'sni="evil.allowed.test")'),
         "expected": {"bpf_action": "drop",
                      "l7": {"state": "deny", "rule": 1}}}]},
      {"name": "evil by Host", "hook": "tc_ingress", "sequence": [
        {"name": "syn", "builder": (
          'tcp(src_ip="10.244.1.5", dst_ip="172.18.0.9", src_port=40001, '
          'dst_port=80, syn=true, seq=1000)'),
         "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
        {"name": "request", "builder": (
          'http(src_ip="10.244.1.5", dst_ip="172.18.0.9", src_port=40001, '
          'host="evil.allowed.test")'),
         "expected": {"bpf_action": "drop",
                      "l7": {"state": "deny", "rule": 3}}}]},
      {"name": "www by SNI", "hook": "tc_ingress", "sequence": [
        {"name": "syn", "builder": (
          'tcp(src_ip="10.244.1.5", dst_ip="172.18.0.9", src_port=40002, '
          'dst_port=443, syn=true, seq=1000)'),
         "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
        {"name": "hello", "builder": (
          'tls(src_ip="10.244.1.5", dst_ip="172.18.0.9", src_port=40002, '
          'sni="www.allowed.test")'),
         "expected": {"bpf_action": "drop",
                      "l7": {"state": "allow"}}}]}]}}


def manifest(args, api_host=""):
  """The objects `kubectl f install --l7` would apply, with the images
  and settings asked for; with `api_host` (a cluster without
  kube-proxy), the API server's address and NodePorts."""
  config = {"drop-events": "on", "flow-records": "on",
            "fqdn-ttl-min": "300"}
  if api_host:
    config.update({"api-host": api_host, "api-port": "6443",
                   "nodeports": "1"})
  if args.encryption != "none":
    config["encryption"] = args.encryption
  if args.routing != "native":
    config["routing"] = args.routing
  settings = render.Settings(config=config, image=args.image,
                             compiler_image=args.compiler_image, l7=True)
  return render.to_yaml(render.render(settings))


def workloads(nodes, image):
  """demo: a tls and a plain client on each node, and a server pod on
  the last, all in `image` (the compiler image: Python)."""
  items = [{"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": "demo"}}]

  def pod(name, role, node, command, host=False):
    spec = {"nodeName": node,
            "tolerations": [{"operator": "Exists"}],
            "containers": [{"name": "c", "image": image,
                            "imagePullPolicy": "Never",
                            "command": command}]}
    if host:
      spec["hostNetwork"] = True
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "demo",
                         "labels": {"role": role}},
            "spec": spec}
  for i, node in enumerate(nodes):
    items.append(pod(f"tls-{i}", "tls", node, ["sleep", "infinity"]))
    items.append(pod(f"plain-{i}", "plain", node, ["sleep", "infinity"]))
    items.append(pod(f"host-{i}", "host", node, ["sleep", "infinity"],
                     host=True))
    items.append(pod(f"hostb-{i}", "hostb", node, ["sleep", "infinity"],
                     host=True))
  items.append(pod("srv", "server", nodes[-1],
                   ["python3", "-c", SERVER]))
  return {"apiVersion": "v1", "kind": "List", "items": items}


def web_names(cluster):
  """The web servers' container names for a cluster."""
  return {w: f"{cluster}-{w}" for w in WEB}

def web_servers(run, docker, image, names):
  """The two web servers on kind's network, by role (WEB) -> (v4, v6);
  `names` their container names (web_names)."""
  out = {}
  for role in WEB:
    name = names[role]
    subprocess.run([docker, "rm", "-f", name], capture_output=True,
                   check=False)
    run.sh(docker, "run", "-d", "--name", name, "--network", "kind",
           "--entrypoint", "python3", image, "-c", SERVER)
  for role in WEB:
    info = json.loads(run.sh(docker, "inspect", names[role],
                             quiet=True))[0]
    net = info["NetworkSettings"]["Networks"]["kind"]
    out[role] = (net["IPAddress"], net.get("GlobalIPv6Address") or "")
  print(f"web servers: {out}")
  return out


def corefile(run, web, srv):
  """CoreDNS serves allowed.test from its `hosts` plugin."""
  cm = run.kj("get", "configmap", "-n", "kube-system", "coredns")
  core = cm["data"]["Corefile"]
  w4, w6 = web["l7-web"]
  hosts = []
  for name in ("www.allowed.test", "evil.allowed.test"):
    hosts += [f"{w4} {name}"] + ([f"{w6} {name}"] if w6 else [])
  hosts += [f"{a} in.allowed.test" for a in srv if a]
  zone = ("allowed.test:53 {\n    hosts {\n"
          + "".join(f"        {h}\n" for h in hosts)
          + "        ttl 300\n    }\n}\n")
  cm["data"]["Corefile"] = core.rstrip("\n") + "\n" + zone
  for k in ("resourceVersion", "uid", "creationTimestamp",
            "managedFields"):
    cm["metadata"].pop(k, None)
  run.k("apply", "-f", "-", stdin=json.dumps(cm))
  run.k("rollout", "restart", "deployment", "-n", "kube-system", "coredns")
  run.k("rollout", "status", "deployment", "-n", "kube-system", "coredns",
        "--timeout=180s")


def hello(run, pod, host, family, sni):
  """(word, address, seconds) of CLIENT in pod demo/<pod>."""
  ok, out = dual.in_pod(run, pod, "python3", "-c", CLIENT, host,
                        str(family), sni)
  words = (out or "").split()
  if not ok or not words:
    return ("ERROR", "", 0.0)
  return (words[0], words[1] if len(words) > 2 else "",
          float(words[-1]) if len(words) > 1 else 0.0)


def curl_word(rc, stderr):
  """What a curl of `https://<sni>/` from a node container met, as
  CLIENT's words: RST (reset), TIMEOUT, NOCONN, or REACHED (the server
  answered the ClientHello with its hash, which is no TLS, so curl
  reports an SSL error: the hello got there)."""
  low = (stderr or "").lower()
  if "reset" in low:
    return "RST"
  if rc == 28:
    return "TIMEOUT"
  if rc in (6, 7):
    return "NOCONN"
  if rc != 0 and ("ssl" in low or "tls" in low or rc == 35):
    return "REACHED"
  return "BAD"

def node_hello(run, docker, node, addr, family, sni):
  """(word, address, seconds) of a TLS connection from the node itself
  (a process of the node's container, in no pod's cgroup) to `addr` on
  443 naming `sni`, by curl (`curl_word`)."""
  host = f"[{addr}]" if family == 6 else addr
  t0 = time.monotonic()
  r = subprocess.run([docker, "exec", node, "curl", "-sS", "-k",
                      f"-{family}", "--max-time", "3", "--resolve",
                      f"{sni}:443:{host}", f"https://{sni}/"],
                     capture_output=True, text=True, check=False)
  return (curl_word(r.returncode, r.stderr), addr,
          round(time.monotonic() - t0, 2))

def initial(sni):
  """A QUIC v1 client's first Initial naming `sni`, as a browser's
  carries its ClientHello (fwl's builder; a fresh connection ID)."""
  import os  # pylint: disable=import-outside-toplevel
  sys.path.insert(0, str(REPO / "fwl"))
  from fwl import l7_hello, l7_quic  # pylint: disable=import-outside-toplevel
  hello_ = l7_quic.hello_message(l7_hello.client_hello(sni=sni,
                                                       alpn=["h3"]))
  return l7_quic.client_initials(hello_, dcid=os.urandom(8))[0]

def quic(run, pod, host, family, sni):
  """(word, address, seconds) of QUIC_CLIENT in pod demo/<pod>."""
  ok, out = dual.in_pod(run, pod, "python3", "-c", QUIC_CLIENT, host,
                        str(family), initial(sni).hex())
  words = (out or "").split()
  if not ok or not words:
    return ("ERROR", "", 0.0)
  return (words[0], words[1] if len(words) > 2 else "",
          float(words[-1]) if len(words) > 1 else 0.0)

def f_pods(run):
  """node -> the f pod's object."""
  return {p["spec"]["nodeName"]: p for p in run.kj(
    "get", "pods", "-n", "kube-system", "-l",
    "app.kubernetes.io/name=f")["items"]}


def f_l7_status(run, docker, node):
  """/proc/<pid>/status of f-l7 on `node` (inside the node container),
  as {field: value}; {} when it does not run."""
  pid = subprocess.run([docker, "exec", node, "pgrep", "-x", "f-l7"],
                       capture_output=True, text=True,
                       check=False).stdout.split()
  if not pid:
    return {}
  text = subprocess.run([docker, "exec", node, "cat",
                         f"/proc/{pid[0]}/status"], capture_output=True,
                        text=True, check=False).stdout
  return dict(line.split(":", 1) for line in text.splitlines()
              if ":" in line)


def fd_l7(run, pod):
  """`fctl l7` in an f pod's fd container, parsed; {} when it fails."""
  out = run.k("exec", "-n", "kube-system", pod, "-c", "fd", "--",
              "fctl", "l7", check=False, quiet=True)
  try:
    return json.loads(out)
  except ValueError:
    return {}


def link_path(run):
  """(ok, detail) of L17: on every node fd handed f-l7 its packet socket
  behind the link guard, f-l7 sent held bytes by it (`link.sent`) and
  never fell back to the raw socket for a flow with a record
  (`link.fallback`), the guard refused nothing (`link_refused`), and the
  pods' program let f-l7's frames by (`sealed`)."""
  seen = {}
  ok = True
  for node, p in f_pods(run).items():
    j = fd_l7(run, p["metadata"]["name"])
    link = j.get("link") or {}
    dp = j.get("datapath") or {}
    got = {"handed": (j.get("handoff") or {}).get("link"),
           "sent": link.get("sent", 0), "fallback": link.get("fallback"),
           "refused": dp.get("link_refused"), "let_by": dp.get("sealed", 0)}
    seen[node] = got
    ok &= (got["handed"] is True and got["sent"] > 0
           and got["fallback"] == 0 and got["refused"] == 0
           and got["let_by"] > 0)
  return ok, f"per node {seen}"


def agent_json(run, pod, what):
  """`f-agent drops|flows --json` on an f pod: the records."""
  out = run.k("exec", "-n", "kube-system", pod, "-c", "agent", "--",
              "f-agent", what, "--json", "-n", "500", check=False,
              quiet=True)
  rows = []
  for line in out.splitlines():
    try:
      rows.append(json.loads(line))
    except ValueError:
      pass
  return rows


def apply_and_wait(run, doc, what):
  """Apply `doc`; wait until every node has a changed set in force, and
  for a FirewallPolicy or an FQDNPolicy, until every node's /status
  says its version decided (not pending: in force, or refused)."""
  p0 = base.in_force(run)
  fact = VERSIONED.get(doc.get("kind"))
  version = stored_version(run, doc) if fact else None
  run.k("apply", "-f", "-", stdin=json.dumps(doc))
  base.wait(what, lambda: all(base.in_force(run)[n] >= p0[n] + 1
                              for n in p0), timeout=300)
  if fact:
    md = doc["metadata"]
    name = (f"{md.get('namespace', 'default')}/{md['name']}"
            if fact == "fqdn" else md["name"])
    base.wait(f"{what}: decided in every node's /status", lambda: all(
      fact_state(d, fact, name, version) not in ("absent", "pending",
                                                 "older")
      for d in agent_status(run).values()), timeout=300, every=1)
  time.sleep(3)

# The /status fact of each kind of policy whose versions it says.
VERSIONED = {"FirewallPolicy": "firewall", "FQDNPolicy": "fqdn"}


def judge(results, name, cases):
  """`cases`: [(label, got, want word)]; passes when every word is the
  one wanted (and a RST came within a second)."""
  ok = True
  detail = []
  for label, (word, _addr, secs), want in cases:
    good = word == want and (want != "RST" or secs < 1.0)
    ok &= good
    detail.append(f"{label} {word} {secs}s")
  results[name] = (ok, "; ".join(detail))


def scenario(run, results, docker, web, nodes, has6, routing="native"):
  """L1-L10. `routing`: the cluster's (what L9 expects of the agents)."""
  a = "tls-0"
  b = f"tls-{len(nodes) - 1}"
  fams = (4, 6) if has6 else (4,)
  fp = f_pods(run)
  ready, procs, states = {}, {}, {}
  for node, p in fp.items():
    st = {c["name"]: c.get("ready") for c in
          p["status"].get("containerStatuses", [])}
    ready[node] = st
    s = f_l7_status(run, docker, node)
    procs[node] = {k: s.get(k, "").strip()
                   for k in ("Uid", "CapEff", "NoNewPrivs", "Seccomp")}
    states[node] = fd_l7(run, p["metadata"]["name"]).get("state")
  good = all(r.get("l7") and r.get("fd") for r in ready.values()) and all(
    pr["Uid"].split()[:1] == ["65532"] and pr["CapEff"] == "0" * 16
    and pr["NoNewPrivs"] == "1" and pr["Seccomp"] == "2"
    for pr in procs.values()) and all(
      s in ("idle", "up") for s in states.values())
  results["L1. f-l7 beside fd on every node, with nothing"] = (
    good, f"containers {ready}; f-l7 {procs}; fd's l7 state {states}")

  apply_and_wait(run, POLICY, "the FQDNPolicy with tls in force")
  states = {n: fd_l7(run, p["metadata"]["name"]).get("state")
            for n, p in f_pods(run).items()}
  print(f"fd's l7 state with the policy: {states}")
  cases = []
  for pod in (a, b):
    for f in fams:
      cases.append((f"{pod} IPv{f} www", hello(
        run, pod, "www.allowed.test", f, "www.allowed.test"), "OK"))
  judge(results, "L2. the allowed name, held, decided and sent on, "
        "both families, both nodes", cases)
  cases = []
  for pod in (a, b):
    for f in fams:
      cases.append((f"{pod} IPv{f} evil", hello(
        run, pod, "www.allowed.test", f, "evil.allowed.test"), "RST"))
  judge(results, "L3. the same address with another SNI is reset within "
        "a second", cases)
  cases = []
  for f in fams:
    cases.append((f"{a} -> srv IPv{f}", hello(
      run, a, "in.allowed.test", f, "in.allowed.test"), "OK"))
    cases.append((f"{a} -> srv IPv{f} other SNI", hello(
      run, a, "in.allowed.test", f, "evil.allowed.test"), "RST"))
  judge(results, "L4. pod to pod across the nodes by name; another SNI "
        "reset", cases)
  cases = []
  for pod in (a, b):
    for f in fams:
      cases += [
        (f"{pod} IPv{f} QUIC www", quic(run, pod, "www.allowed.test", f,
                                        "www.allowed.test"), "OK"),
        (f"{pod} IPv{f} QUIC evil", quic(run, pod, "www.allowed.test", f,
                                         "evil.allowed.test"), "TIMEOUT"),
      ]
  for f in fams:
    cases += [
      (f"{a} -> srv IPv{f} QUIC", quic(run, a, "in.allowed.test", f,
                                       "in.allowed.test"), "OK"),
      (f"plain-0 IPv{f} QUIC evil", quic(run, "plain-0", "www.allowed.test",
                                         f, "evil.allowed.test"), "OK"),
    ]
  judge(results, "L15. QUIC Initials by name: allowed sent on, another "
        "name dropped, across the nodes; an unselected pod not held", cases)
  results["L17. f-l7 sent the held bytes as frames into the pods' veths "
          "(the link path), none refused by the link guard, both nodes"] = (
    link_path(run))
  w2 = web["l7-web2"]
  cases = [(f"{a} -> web2 IPv{f}", hello(run, a, w2[0 if f == 4 else 1],
                                         f, "www.allowed.test"),
            "NOCONN") for f in fams if w2[0 if f == 4 else 1]]
  judge(results, "L5. an address DNS never gave is refused", cases)

  suff = json.loads(json.dumps(POLICY))
  suff["spec"]["tls"]["sniSuffices"] = True
  apply_and_wait(run, suff, "sniSuffices in force")
  cases = []
  for f in fams:
    addr = w2[0 if f == 4 else 1]
    if not addr:
      continue
    cases.append((f"{a} -> web2 IPv{f} www", hello(
      run, a, addr, f, "www.allowed.test"), "OK"))
    cases.append((f"{a} -> web2 IPv{f} evil", hello(
      run, a, addr, f, "evil.allowed.test"), "RST"))
  judge(results, "L6. sniSuffices: no answer needed for an allowed SNI; "
        "another reset", cases)
  run.k("apply", "-f", "-", stdin=json.dumps(POLICY))
  time.sleep(5)

  cases = [(f"plain-0 IPv{f} evil", hello(
    run, "plain-0", "www.allowed.test", f, "evil.allowed.test"), "OK")
           for f in fams]
  judge(results, "L7. a pod no FQDNPolicy selects is not held", cases)

  pod_a = f_pods(run)[nodes[0]]["metadata"]["name"]
  dropped = [d for d in agent_json(run, pod_a, "drops")
             if d.get("hook") == "l7"]
  flowed = [f for f in agent_json(run, pod_a, "flows")
            if f.get("hook") == "l7"]
  named = sorted({d.get("name", "") for d in dropped})
  lines = [kdrops.format_drop(dict(d, node=nodes[0])) for d in dropped[:2]]
  allowed = sorted({f.get("name", "") for f in flowed})
  results["L8. drops by name in f-agent drops and kubectl f drops' line; "
          "allowed names in f-agent flows"] = (
    "evil.allowed.test" in named
    and all("name evil.allowed.test" in ln or "name www.allowed.test" in ln
            for ln in lines) and bool(lines)
    and any("FQDNPolicy tls-out" in ",".join(d.get("policies", ()))
            for d in dropped)
    and "www.allowed.test" in allowed,
    f"drop names {named}; lines {lines}; flow names {allowed}")

  before = {(node, k): subprocess.run(
    [docker, "exec", node, "sysctl", "-n", f"net.ipv4.conf.{k}.rp_filter"],
    capture_output=True, text=True, check=False).stdout.strip()
    for node in nodes for k in RP_KEYS}
  for node in nodes:
    for k in RP_KEYS:
      subprocess.run([docker, "exec", node, "sysctl", "-qw",
                      f"net.ipv4.conf.{k}.rp_filter=1"], check=False)
  rp = {n: subprocess.run([docker, "exec", n, "sysctl", "-n",
                           "net.ipv4.conf.all.rp_filter"],
                          capture_output=True, text=True,
                          check=False).stdout.strip() for n in nodes}
  cases = []
  for pod in (a, b):
    for f in fams:
      cases.append((f"{pod} IPv{f} www", hello(
        run, pod, "www.allowed.test", f, "www.allowed.test"), "OK"))
  for f in fams:
    cases.append((f"{a} -> srv IPv{f}", hello(
      run, a, "in.allowed.test", f, "in.allowed.test"), "OK"))
  judge(results, "L9. strict reverse-path filtering on the nodes", cases)
  ok, extra = rp_filter_check(run, docker, nodes, routing)
  results["L9. strict reverse-path filtering on the nodes"] = (
    results["L9. strict reverse-path filtering on the nodes"][0] and ok,
    f"rp_filter {rp}, was {sorted(set(before.values()))}; {extra}; "
    + results["L9. strict reverse-path filtering on the nodes"][1])

  pid = subprocess.run([docker, "exec", nodes[0], "pgrep", "-x", "f-l7"],
                       capture_output=True, text=True,
                       check=False).stdout.split()
  if pid:
    subprocess.run([docker, "exec", nodes[0], "kill", pid[0]],
                   check=False)
  time.sleep(2)
  back = base.wait("f-l7 back", lambda: f_l7_status(
    run, docker, nodes[0]).get("Seccomp", "").strip() == "2", timeout=120)
  time.sleep(3)
  cases = [(f"{a} IPv4 www", hello(run, a, "www.allowed.test", 4,
                                   "www.allowed.test"), "OK"),
           (f"{a} IPv4 evil", hello(run, a, "www.allowed.test", 4,
                                    "evil.allowed.test"), "RST")]
  judge(results, "L10. f-l7 killed comes back and decides", cases)
  results["L10. f-l7 killed comes back and decides"] = (
    bool(back) and bool(pid)
    and results["L10. f-l7 killed comes back and decides"][0],
    f"killed pid {pid}; "
    + results["L10. f-l7 killed comes back and decides"][1])


def node_rp(docker, node, dev):
  """`dev`'s own rp_filter in node container `node`, as a string."""
  return subprocess.run(
    [docker, "exec", node, "sysctl", "-n", f"net.ipv4.conf.{dev}.rp_filter"],
    capture_output=True, text=True, check=False).stdout.strip()

def vxlan_routing(routing, encryption):
  """What L9 expects of the agents: `tunnel` where pods' traffic between
  nodes crosses the VXLAN tunnel, which WireGuard replaces whatever
  `routing` says (docs/kubernetes.md, "Encryption between nodes"); else
  `native`, where the agents leave reverse-path filtering alone."""
  return "tunnel" if (routing == "tunnel"
                      and encryption == "none") else "native"

def rp_filter_check(run, docker, nodes, routing):
  """(ok, detail) of what each node's agent does with the strict
  filtering L9 set (docs/kubernetes.md, "Reverse-path filtering").
  Through the tunnel: every agent loosens eth0 again within a pass or
  two (RP_LOOSEN_S), never `all`, says it in its log with the old and
  new value, `/status` says eth0 and f_vxlan loose in effect, and the
  first node's own IPv4 connection to the server pod on the last node,
  which leaves through the tunnel and is answered by the underlay, is
  answered. Natively routed, or with WireGuard (`vxlan_routing`):
  nothing is loosened, `/status` says no `rp_filter`."""
  if routing != "tunnel":
    time.sleep(RP_LOOSEN_S / 3)
    eth0 = {n: node_rp(docker, n, "eth0") for n in nodes}
    facts = {n: d.get("rp_filter") for n, d in agent_status(run).items()}
    return (all(v == "1" for v in eth0.values())
            and all(f is None for f in facts.values()),
            f"natively routed: eth0 left at {eth0}, /status rp_filter "
            f"{facts}")
  try:
    loose = base.wait("every agent loosens eth0 again", lambda: all(
      node_rp(docker, n, "eth0") == "2" for n in nodes),
      timeout=RP_LOOSEN_S)
  except RuntimeError:
    loose = False
  eth0 = {n: node_rp(docker, n, "eth0") for n in nodes}
  every = {n: node_rp(docker, n, "all") for n in nodes}
  facts = {}
  for n, d in agent_status(run).items():
    fact = d.get("rp_filter") or {}
    facts[n] = {dev: v.get("effective") for dev, v in
                (fact.get("devices") or {}).items()}
    facts[n]["refused"] = fact.get("refused")
  said = {}
  for n, p in f_pods(run).items():
    text = run.k("logs", "-n", "kube-system", p["metadata"]["name"], "-c",
                 "agent", check=False, quiet=True)
    said[n] = sum("net.ipv4.conf.eth0.rp_filter 1 -> 2 (loose)" in line
                  for line in (text or "").splitlines())
  srv = dual.pod_ips(run, "demo", "role=server")["srv"]
  word = node_hello(run, docker, nodes[0], srv["4"], 4, "in.allowed.test")
  ok = (bool(loose) and all(v == "2" for v in eth0.values())
        and all(v == "1" for v in every.values())
        and all(f.get("eth0") == 2 and f.get("f_vxlan") == 2
                and f.get("refused") == [] for f in facts.values())
        and all(c >= 1 for c in said.values())
        and word[0] == "REACHED")
  return ok, (f"tunnel: eth0 loosened again to {eth0}, all still {every}; "
              f"/status effective {facts}; logged 1 -> 2 {said}; "
              f"{nodes[0]} itself -> srv IPv4 {word[0]} {word[2]}s")

def stream_verdict(tallies, fams):
  """(ok, detail) of L13's streams: {pod: STREAM's tally or None}. Every
  pod streamed; none of www.allowed.test's connections was reset (or
  answered with other bytes), most were answered; none of
  evil.allowed.test's was answered."""
  ok = bool(tallies)
  for pod, t in tallies.items():
    if not t:
      ok = False
      continue
    for f in fams:
      www = t.get(f"www.allowed.test IPv{f}", {})
      evil = t.get(f"evil.allowed.test IPv{f}", {})
      total = sum(www.values())
      ok &= (total >= 20 and not www.get("RST") and not www.get("BAD")
             and not www.get("EOF") and www.get("OK", 0) >= 0.9 * total)
      ok &= sum(evil.values()) >= 5 and not evil.get("OK")
  return ok, json.dumps(tallies, sort_keys=True)

def agent_status(run):
  """{node: the agent's /status document}."""
  out = {}
  for node, p in f_pods(run).items():
    text = run.k("exec", "-n", "kube-system", p["metadata"]["name"], "-c",
                 "agent", "--", "f-agent", "status", "--json", check=False,
                 quiet=True)
    try:
      out[node] = json.loads(text)
    except ValueError:
      out[node] = {}
  return out

def firewall_state(doc, name):
  """`enforced` (fd runs the bundle with this version), `pending` (it
  is being loaded), `partial` (in force but for its rules by name),
  another refusal's in-force words, or `absent`, of FirewallPolicy
  `name` in an agent's /status document."""
  fw = doc.get("firewall") or {}
  if name in (fw.get("enforced") or ()):
    return "enforced"
  # Agents since 0.19: the bundle with this version (or without it,
  # deleted) is still being compiled and loaded.
  if any(r.get("name") == name for r in fw.get("pending") or ()):
    return "pending"
  for r in fw.get("refused") or ():
    if r.get("name") == name:
      return ("partial" if r.get("in_force")
              == "all of it but its rules by name" else r.get("in_force"))
  return "absent"

def settled(state):
  """Whether a firewall_state is the node's answer: not `absent` (not
  seen yet) and not `pending` (the bundle with it still loading)."""
  return state not in ("absent", "pending")

def firewall_scenario(run, results, nodes, has6):
  """L12-L14: a FirewallPolicy dropping by name."""
  fams = (4, 6) if has6 else (4,)
  run.k("apply", "-f", "-", stdin=json.dumps(FIREWALL))
  run.k("apply", "-f", "-", stdin=json.dumps(NO_WWW))
  base.wait("no-evil and no-www decided on every node", lambda: all(
    settled(firewall_state(d, "no-evil"))
    and settled(firewall_state(d, "no-www"))
    for d in agent_status(run).values()), timeout=300, every=3)
  time.sleep(3)
  states = {n: (firewall_state(d, "no-evil"), firewall_state(d, "no-www"))
            for n, d in agent_status(run).items()}
  events = run.kj("get", "events", "-n", "default", "--field-selector",
                  "involvedObject.kind=FirewallPolicy")["items"]
  partly = sorted({e.get("source", {}).get("host", "") for e in events
                   if e.get("reason") == "FirewallPolicyPartlyEnforced"})
  cases = []
  for i in range(len(nodes)):
    plain, tls = f"plain-{i}", f"tls-{i}"
    for f in fams:
      cases += [
        (f"{plain} IPv{f} www", hello(run, plain, "www.allowed.test", f,
                                      "www.allowed.test"), "OK"),
        (f"{plain} IPv{f} evil", hello(run, plain, "www.allowed.test", f,
                                       "evil.allowed.test"), "RST"),
        (f"{plain} IPv{f} Host evil", hello(
          run, plain, "www.allowed.test", f, "http:evil.allowed.test"),
         "RST"),
        (f"{tls} IPv{f} www", hello(run, tls, "www.allowed.test", f,
                                    "www.allowed.test"), "RST"),
        (f"{tls} IPv{f} evil", hello(run, tls, "www.allowed.test", f,
                                     "evil.allowed.test"), "RST"),
        (f"{tls} IPv{f} -> srv", hello(run, tls, "in.allowed.test", f,
                                       "in.allowed.test"), "OK"),
      ]
  name = ("L12. beside an FQDNPolicy's tls both FirewallPolicies are in "
          "force and decide with it, both nodes and families")
  judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (
    ok and len(states) >= 2 and not partly
    and all(s == ("enforced", "enforced") for s in states.values()),
    f"states {states}; FirewallPolicyPartlyEnforced from {partly}; "
    + detail)

  # The window, met on purpose: a plain pod on each node opens
  # connections to both names while the two are deleted and the bundles
  # that follow are loaded.
  streams = {}
  for i in range(len(nodes)):
    pod = f"plain-{i}"
    streams[pod] = subprocess.Popen(
      [run.kubectl, "exec", "-n", "demo", pod, "--", "python3", "-c",
       STREAM, "www.allowed.test", str(STREAM_S),
       "www.allowed.test,evil.allowed.test",
       ",".join(str(f) for f in fams)],
      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
      env=run.env())
  time.sleep(3)
  run.k("delete", "firewallpolicy", "no-www")
  run.k("delete", "fqdnpolicy", "-n", "demo", "tls-out")
  base.wait("no-evil in force on every node", lambda: all(
    firewall_state(d, "no-evil") == "enforced"
    for d in agent_status(run).values()), timeout=300, every=3)
  time.sleep(3)
  tallies = {}
  for pod, p in streams.items():
    try:
      out, _ = p.communicate(timeout=STREAM_S + 60)
      tallies[pod] = json.loads(out)
    except (subprocess.TimeoutExpired, ValueError):
      p.kill()
      tallies[pod] = None
  cases = []
  for i in range(len(nodes)):
    pod = f"plain-{i}"
    for f in fams:
      cases += [
        (f"{pod} IPv{f} www", hello(run, pod, "www.allowed.test", f,
                                    "www.allowed.test"), "OK"),
        (f"{pod} IPv{f} evil", hello(run, pod, "www.allowed.test", f,
                                     "evil.allowed.test"), "RST"),
        (f"{pod} IPv{f} Host www", hello(run, pod, "www.allowed.test", f,
                                         "http:www.allowed.test"), "OK"),
        (f"{pod} IPv{f} Host evil", hello(run, pod, "www.allowed.test", f,
                                          "http:evil.allowed.test"), "RST"),
      ]
  for f in fams:
    cases += [
      (f"tls-0 IPv{f} evil", hello(run, "tls-0", "www.allowed.test", f,
                                   "evil.allowed.test"), "OK"),
      (f"tls-0 IPv{f} Host evil", hello(run, "tls-0", "www.allowed.test",
                                        f, "http:evil.allowed.test"), "OK"),
    ]
  judge(results, "L13. in force: the selected pods' evil name reset by SNI "
        "and Host, both nodes and families; others untouched", cases)
  name = ("L13. in force: the selected pods' evil name reset by SNI "
          "and Host, both nodes and families; others untouched")
  ok, detail = results[name]
  window_ok, window = stream_verdict(tallies, fams)
  results[name] = (ok and window_ok,
                   f"during the deletes {window}; after: {detail}")
  cases = []
  for i in range(len(nodes)):
    pod = f"plain-{i}"
    for f in fams:
      cases += [
        (f"{pod} IPv{f} QUIC www", quic(run, pod, "www.allowed.test", f,
                                        "www.allowed.test"), "OK"),
        (f"{pod} IPv{f} QUIC evil", quic(run, pod, "www.allowed.test", f,
                                         "evil.allowed.test"), "TIMEOUT"),
      ]
  judge(results, "L16. QUIC by the FirewallPolicy: the evil name dropped, "
        "www sent on, both nodes and families", cases)

  pod_a = f_pods(run)[nodes[0]]["metadata"]["name"]
  dropped = [d for d in agent_json(run, pod_a, "drops")
             if d.get("hook") == "l7" and d.get("firewall")]
  lines = [kdrops.format_drop(dict(d, node=nodes[0])) for d in dropped]
  # no-evil's names, and no-www's from L12 (each policy its own name).
  want = {"no-evil": "evil.allowed.test", "no-www": "www.allowed.test"}
  names = {p: sorted({d.get("name", "") for d in dropped
                      if d["firewall"]["policy"] == p}) for p in want}
  results["L14. drops by name name the FirewallPolicy, its rule and the "
          "name"] = (
    bool(dropped) and names == {p: [n] for p, n in want.items()}
    and all(any(f"FirewallPolicy {p} rule" in ln and f"name {n}" in ln
                for p, n in want.items()) for ln in lines),
    f"names {names}; lines {lines[:4]}")

def node_scenario(run, results, docker, nodes, web, has6, image,
                  names=None, encryption="none"):
  """L18-L21, L23 and L24: the node's own connections by name, a
  hostNetwork pod's by its policy, from its start, per packet, to
  another node's pod, and failing closed without f-l7. `names`: the
  web servers' containers (web_names); `encryption` the cluster's."""
  fams = (4, 6) if has6 else (4,)
  w4, w6 = web["l7-web"]
  addr = {4: w4, 6: w6}
  run.k("apply", "-f", "-", stdin=json.dumps(NODES_NO_EVIL))
  base.wait("nodes-no-evil in force on every node", lambda: all(
    firewall_state(d, "nodes-no-evil") == "enforced"
    for d in agent_status(run).values()), timeout=300, every=3)
  time.sleep(3)
  states = {n: firewall_state(d, "nodes-no-evil")
            for n, d in agent_status(run).items()}
  cases = []
  for i in range(len(nodes)):
    host = f"host-{i}"
    for f in fams:
      cases += [
        (f"{host} IPv{f} www", hello(run, host, addr[f], f,
                                     "www.allowed.test"), "OK"),
        (f"{host} IPv{f} evil", hello(run, host, addr[f], f,
                                      "evil.allowed.test"), "RST"),
        (f"{host} IPv{f} QUIC www", quic(run, host, addr[f], f,
                                         "www.allowed.test"), "OK"),
        (f"{host} IPv{f} QUIC evil", quic(run, host, addr[f], f,
                                          "evil.allowed.test"), "TIMEOUT"),
        (f"tls-{i} IPv{f} evil", hello(run, f"tls-{i}", addr[f], f,
                                       "evil.allowed.test"), "OK"),
      ]
  name = ("L18. the node's own connections by name: the hostNetwork pods' "
          "evil name reset at the uplink, www sent on, both nodes and "
          "families, TLS and QUIC; a pod's connection not held there")
  judge(results, name, cases)
  pod_a = f_pods(run)[nodes[0]]["metadata"]["name"]
  dropped = [d for d in agent_json(run, pod_a, "drops")
             if d.get("hook") == "l7" and d.get("firewall")
             and d["firewall"].get("policy") == "nodes-no-evil"]
  lines = [kdrops.format_drop(dict(d, node=nodes[0])) for d in dropped]
  ok, detail = results[name]
  results[name] = (
    ok and set(states.values()) == {"enforced"} and len(states) >= 2
    and bool(dropped)
    and all(d.get("name") == "evil.allowed.test" for d in dropped)
    and any("FirewallPolicy nodes-no-evil rule" in ln for ln in lines),
    f"states {states}; drops {lines[:2]}; " + detail)
  # Each change in the datapath before the next is judged, by /status
  # alone: a policy is in force once fd runs the bundle with it, and
  # gone once it runs the bundle without it.
  run.k("delete", "firewallpolicy", "nodes-no-evil")
  base.wait("nodes-no-evil gone on every node", lambda: all(
    firewall_state(d, "nodes-no-evil") == "absent"
    for d in agent_status(run).values()), timeout=300, every=1)

  run.k("apply", "-f", "-", stdin=json.dumps(HOST_PODS))
  base.wait("host-pods in force on every node", lambda: all(
    firewall_state(d, "host-pods") == "enforced"
    for d in agent_status(run).values()), timeout=300, every=1)
  docs = agent_status(run)
  states = {n: firewall_state(d, "host-pods") for n, d in docs.items()}
  cases = []
  for i, node in enumerate(nodes):
    for f in fams:
      cases += [
        (f"host-{i} IPv{f} evil", hello(run, f"host-{i}", addr[f], f,
                                        "evil.allowed.test"), "RST"),
        (f"host-{i} IPv{f} www", hello(run, f"host-{i}", addr[f], f,
                                       "www.allowed.test"), "OK"),
        (f"hostb-{i} IPv{f} evil", hello(run, f"hostb-{i}", addr[f], f,
                                         "evil.allowed.test"), "OK"),
        (f"node {i} IPv{f} evil", node_hello(run, docker, node, addr[f], f,
                                             "evil.allowed.test"),
         "REACHED"),
      ]
  name = ("L19. a pods block by name selecting one hostNetwork pod of two "
          "on each node: in force, its evil name reset by its cgroup at "
          "the uplink, the other pod and the node itself not held, both "
          "families; explain --sni answers so from each pod")
  judge(results, name, cases)
  pod_a = f_pods(run)[nodes[0]]["metadata"]["name"]
  asked = {
    (src, sni): explain_sni(run, pod_a, f"demo/{src}", f"{w4}:443/tcp", sni)
    for src, sni in (("host-0", "evil.allowed.test"),
                     ("host-0", "www.allowed.test"),
                     ("hostb-0", "evil.allowed.test"))}
  explained = (
    asked[("host-0", "evil.allowed.test")][0] == "dropped"
    and "FirewallPolicy host-pods" in asked[("host-0",
                                             "evil.allowed.test")][1]
    and asked[("host-0", "www.allowed.test")][0] == "allowed"
    and asked[("hostb-0", "evil.allowed.test")][0] == "allowed")
  dropped = [d for d in agent_json(run, pod_a, "drops")
             if d.get("hook") == "l7" and d.get("firewall")
             and d["firewall"].get("policy") == "host-pods"]
  lines = [kdrops.format_drop(dict(d, node=nodes[0])) for d in dropped]
  ok, detail = results[name]
  results[name] = (
    ok and len(states) >= 2 and set(states.values()) == {"enforced"}
    and bool(dropped) and explained
    and all(d.get("name") == "evil.allowed.test" for d in dropped)
    and any("FirewallPolicy host-pods rule" in ln for ln in lines),
    f"states {states}; drops {lines[:2]}; explain "
    + "; ".join(f"{s} {n}: {v[0]} ({v[1][:90]})"
                for (s, n), v in asked.items()) + "; " + detail)
  packets_scenario(run, results, docker, nodes, web, has6, image,
                   names or web_names(run.cluster))
  startup_scenario(run, results, nodes, w4, image)
  run.k("delete", "firewallpolicy", "host-pods")
  base.wait("host-pods gone on every node", lambda: all(
    firewall_state(d, "host-pods") == "absent"
    for d in agent_status(run).values()), timeout=300, every=1)
  tunnel_scenario(run, results, docker, nodes, has6, encryption)
  failclosed_scenario(run, results, docker, nodes, has6, image, encryption)
  if encryption == "wireguard":
    nodeport_scenario(run, results, docker, nodes, has6,
                      (names or web_names(run.cluster))["l7-web2"])

def knock(run, pod, addr, port):
  """(word, address, seconds) of KNOCK in pod demo/<pod>."""
  ok, out = dual.in_pod(run, pod, "python3", "-c", KNOCK, addr, str(port))
  words = (out or "").split()
  if not ok or not words:
    return ("ERROR", "", 0.0)
  return (words[0], words[1] if len(words) > 2 else "",
          float(words[-1]) if len(words) > 1 else 0.0)

def knock_from(docker, container, addr, port):
  """KNOCK from a container on kind's network, outside the cluster."""
  r = subprocess.run([docker, "exec", container, "python3", "-c", KNOCK,
                      addr, str(port)], capture_output=True, text=True,
                     check=False)
  words = (r.stdout or "").split()
  if r.returncode or not words:
    return ("ERROR", "", 0.0)
  return (words[0], words[1] if len(words) > 2 else "",
          float(words[-1]) if len(words) > 1 else 0.0)

def explain_plain(run, f_pod, src, dst, tries=3):
  """(verdict, headline) of `f-agent explain --from <src> --to <dst>` in
  f pod `f_pod`'s agent; ("ERROR", what it said) when it does not
  answer `tries` times, a second apart."""
  said = ""
  for _ in range(tries):
    r = subprocess.run(
      [run.kubectl, "exec", "-n", "kube-system", f_pod, "-c", "agent", "--",
       "f-agent", "explain", "--from", *src.split(), "--to", *dst.split(),
       "--json"],
      capture_output=True, text=True, env=run.env(), check=False)
    try:
      doc = json.loads(r.stdout)
      return (doc.get("verdict", ""), doc.get("headline", ""))
    except ValueError:
      said = (r.stderr or r.stdout or "")[-200:]
      time.sleep(1)
  return ("ERROR", said)

def firewall_reason(doc, name):
  """The reason an agent's /status gives for FirewallPolicy `name` not
  in force as written, "" when it is."""
  for r in (doc.get("firewall") or {}).get("refused") or ():
    if r.get("name") == name:
      return r.get("reason") or ""
  return ""

def enforce_timing(run, nodes, policy, addr, port, apply, secs=120):
  """{node: {"enforced", "first_fail", "last_ok", "states"}}: on each
  node, when its agent's /status first said FirewallPolicy `policy` in
  force, absent before (WATCH), and when the `host` pod there first
  failed to reach
  `addr`:`port` (PROBE), both on the machine's one clock, around
  `apply()`, which applies the policy and waits for it."""
  pods = f_pods(run)
  procs = {}
  for i, node in enumerate(nodes):
    w = subprocess.Popen(
      [run.kubectl, "exec", "-n", "kube-system",
       pods[node]["metadata"]["name"], "-c", "agent", "--", "python3",
       "-c", WATCH, policy, str(secs)],
      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
      env=run.env())
    p = subprocess.Popen(
      [run.kubectl, "exec", "-n", "demo", f"host-{i}", "--", "python3",
       "-c", PROBE, addr, str(port), str(secs)],
      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
      env=run.env())
    procs[node] = (w, p)
  # Both polling before the policy is applied.
  time.sleep(3)
  try:
    apply()
  finally:
    out = {}
    for node, (w, p) in procs.items():
      doc = {}
      for proc in (w, p):
        try:
          text, _ = proc.communicate(timeout=secs + 30)
          doc.update(json.loads(text.strip().splitlines()[-1]))
        except (subprocess.TimeoutExpired, ValueError, IndexError):
          proc.kill()
      out[node] = doc
  return out

def enforced_to_drop(t):
  """Seconds from a node's "in force" to its first drop (negative: the
  drop came first), or None when either is missing."""
  if not t.get("enforced") or not t.get("first_fail"):
    return None
  return t["first_fail"] - t["enforced"]

def timing_ok(timing, nodes):
  """Every node's first drop came at most ENFORCED_TO_DROP_S after its
  /status said the policy in force."""
  gaps = [enforced_to_drop(timing.get(n) or {}) for n in nodes]
  return all(g is not None and g <= ENFORCED_TO_DROP_S for g in gaps)

def format_timing(timing):
  """`node +0.12 s (pending 2.61 s)`, each node."""
  parts = []
  for node, t in sorted(timing.items()):
    gap = enforced_to_drop(t)
    states = t.get("states") or []
    pend = [s for s in states if s[1] == "pending"]
    held = (f", pending {t['enforced'] - pend[0][0]:.2f} s"
            if pend and t.get("enforced") else "")
    parts.append(f"{node} " + (f"{gap:+.2f} s" if gap is not None
                               else f"no answer ({t})") + held)
  return "; ".join(parts)

def packets_scenario(run, results, docker, nodes, web, has6, image, names):
  """L21: a pods block's per-packet rules on the hostNetwork pods it
  selects."""
  fams = (4, 6) if has6 else (4,)
  w4, w6 = web["l7-web"]
  o4, o6 = web["l7-web2"]
  addr = {4: w4, 6: w6}
  other = {4: o4, 6: o6}
  srv = {"apiVersion": "v1", "kind": "Pod",
         "metadata": {"name": "hostsrv-0", "namespace": "demo",
                      "labels": {"role": "host"}},
         "spec": {"nodeName": nodes[0], "hostNetwork": True,
                  "tolerations": [{"operator": "Exists"}],
                  "terminationGracePeriodSeconds": 1,
                  "containers": [{"name": "c", "image": image,
                                  "imagePullPolicy": "Never",
                                  "command": ["python3", "-c", ECHO,
                                              str(HOST_PORT)]}]}}
  run.k("apply", "-f", "-", stdin=json.dumps(srv))
  run.k("wait", "-n", "demo", "--for=condition=Ready", "pod/hostsrv-0",
        "--timeout=120s")

  def put(doc):
    # /status alone: in force once fd runs the bundle with it.
    run.k("apply", "-f", "-", stdin=json.dumps(doc))
    base.wait("host-pkts in force on every node", lambda: all(
      firewall_state(d, "host-pkts") == "enforced"
      for d in agent_status(run).values()), timeout=300, every=1)
    return {n: firewall_state(d, "host-pkts")
            for n, d in agent_status(run).items()}

  # Without spec.hostNetwork: the same rules leave the host pods alone,
  # in force and not PARTIAL, and each agent says the field exists.
  w6_ = w6 if has6 else ""
  before = put(host_pkts(w4, w6_, opted=False))
  cases = []
  for i in range(len(nodes)):
    for f in fams:
      cases += [
        (f"without: host-{i} IPv{f} web:80", hello(
          run, f"host-{i}", addr[f], f, "http:www.allowed.test"), "OK"),
        (f"without: host-{i} IPv{f} web2:443", hello(
          run, f"host-{i}", other[f], f, "www.allowed.test"), "OK"),
      ]
  pod_a = f_pods(run)[nodes[0]]["metadata"]["name"]
  unopted = explain_plain(run, pod_a, "pod demo/host-0", f"{w4}:80/tcp")
  told = {n.split(":", 1)[0] for n in base.agent_lines(
    run, "spec.hostNetwork: true puts them at the node's uplink")
    if "FirewallPolicy host-pkts:" in n}
  # From each node's "in force" to the first connection it drops: the
  # `host` pod's to the first web server on 80, IPv4. The version
  # without the field taken out first, so that "in force" is this one's.
  run.k("delete", "firewallpolicy", "host-pkts")
  base.wait("host-pkts gone on every node", lambda: all(
    firewall_state(d, "host-pkts") == "absent"
    for d in agent_status(run).values()), timeout=300, every=1)
  timing = enforce_timing(run, nodes, "host-pkts", w4, 80,
                          lambda: put(host_pkts(w4, w6_)))
  states = {n: firewall_state(d, "host-pkts")
            for n, d in agent_status(run).items()}
  ips = dual.node_addrs(run)
  for i, node in enumerate(nodes):
    for f in fams:
      cases += [
        (f"host-{i} IPv{f} web:443", hello(run, f"host-{i}", addr[f], f,
                                           "www.allowed.test"), "OK"),
        (f"host-{i} IPv{f} web:80", hello(run, f"host-{i}", addr[f], f,
                                          "http:www.allowed.test"),
         "NOCONN"),
        (f"host-{i} IPv{f} web2:443", hello(run, f"host-{i}", other[f], f,
                                            "www.allowed.test"), "NOCONN"),
        (f"hostb-{i} IPv{f} web2:443", hello(run, f"hostb-{i}", other[f],
                                             f, "www.allowed.test"), "OK"),
        (f"node {i} IPv{f} web2:443", node_hello(
          run, docker, node, other[f], f, "www.allowed.test"), "REACHED"),
      ]
  for f in fams:
    a = ips[nodes[0]].get(str(f))
    if not a:
      continue
    cases += [
      (f"outside -> hostsrv-0 IPv{f}", knock_from(
        docker, names["l7-web2"], a, HOST_PORT), "OK"),
      (f"tls-{len(nodes) - 1} -> hostsrv-0 IPv{f}", knock(
        run, f"tls-{len(nodes) - 1}", a, HOST_PORT), "OK"),
    ]
  name = ("L21. a pods block per packet selecting one hostNetwork pod of "
          "two on each node: without spec.hostNetwork the pod untouched "
          "and told; with it in force, its drops and default by the "
          "pod's cgroup at the uplink, the other pod and the node itself "
          "untouched, both families; a selected server answers from "
          "outside and from a pod; explain answers so; a block reading "
          "the source, and one of what is delivered, said PARTIAL")
  judge(results, name, cases)
  asked = {
    "host-0 web:80": explain_plain(run, pod_a, "pod demo/host-0",
                                   f"{w4}:80/tcp"),
    "host-0 web2:443": explain_plain(run, pod_a, "pod demo/host-0",
                                     f"{o4}:443/tcp"),
    "host-0 web:443": explain_plain(run, pod_a, "pod demo/host-0",
                                    f"{w4}:443/tcp"),
    "hostb-0 web2:443": explain_plain(run, pod_a, "pod demo/hostb-0",
                                      f"{o4}:443/tcp"),
    "outside -> hostsrv-0": explain_plain(
      run, pod_a, o4, f"pod demo/hostsrv-0:{HOST_PORT}/tcp"),
  }
  explained = (
    unopted[0] == "allowed"
    and asked["host-0 web:80"][0] == "dropped"
    and asked["host-0 web:80"][1].startswith(
      "DROPPED by FirewallPolicy host-pkts, rule 1 (line 4: ")
    and asked["host-0 web2:443"][0] == "dropped"
    and "FirewallPolicy host-pkts, its default" in asked[
      "host-0 web2:443"][1]
    and asked["host-0 web:443"][0] == "allowed"
    and asked["hostb-0 web2:443"][0] == "allowed"
    and asked["outside -> hostsrv-0"][0] == "allowed")
  run.k("apply", "-f", "-", stdin=json.dumps(HOST_PKTS_PARTIAL))
  base.wait("host-pkts-partial decided on every node", lambda: all(
    settled(firewall_state(d, "host-pkts-partial"))
    for d in agent_status(run).values()), timeout=300, every=3)
  time.sleep(3)
  docs = agent_status(run)
  said = {n: firewall_reason(d, "host-pkts-partial")
          for n, d in docs.items()}
  partial = ({n: firewall_state(d, "host-pkts-partial")
              for n, d in docs.items()})
  said_ok = len(said) >= 2 and all(
    st == "partial" and all(w in said[n] for w in HOST_PKTS_SAID)
    for n, st in partial.items())
  run.k("delete", "firewallpolicy", "host-pkts-partial", "host-pkts")
  run.k("delete", "pod", "-n", "demo", "hostsrv-0", "--wait=false",
        check=False)
  ok, detail = results[name]
  timed = timing_ok(timing, nodes)
  results[name] = (
    ok and len(states) >= 2 and set(states.values()) == {"enforced"}
    and set(before.values()) == {"enforced"} and told == set(nodes)
    and explained and said_ok and timed,
    f"in force to first drop: {format_timing(timing)}; "
    f"without the field: states {before}, told on {sorted(told)}, "
    f"explain host-0 web:80 {unopted[0]}; with it: states {states}; "
    "explain "
    + "; ".join(f"{k}: {v[0]} ({v[1][:90]})" for k, v in asked.items())
    + f"; partial {partial}; said "
    + "; ".join(f"{n}: {w[:300]}" for n, w in said.items())
    + "; " + detail)

def tunnel_scenario(run, results, docker, nodes, has6, encryption):
  """L23: a selected hostNetwork pod's connections to a pod on another
  node, per packet and by name, and the node's own by name."""
  fams = (4, 6) if has6 else (4,)
  srv = dual.pod_ips(run, "demo", "role=server")["srv"]
  # host-0, on the first node; the server pod is on the last.
  i0, near = 0, nodes[0]
  if srv["node"] == near:
    raise RuntimeError(f"the server pod is on {near}, beside host-0")
  cut = {"RST": "RST", "NOCONN": "NOCONN"}
  # From the first node's "in force" to host-0's first connection to
  # the server pod on 80 it drops (enforce_timing probes from host-0).
  timing = enforce_timing(run, [near], "host-tun", srv["4"], 80,
                          lambda: apply_and_wait(run, HOST_TUN, "host-tun"))
  states = {n: firewall_state(d, "host-tun")
            for n, d in agent_status(run).items()}
  cases = []
  for f in fams:
    a = srv.get(str(f))
    if not a:
      continue
    cases += [
      (f"host-{i0} IPv{f} srv www", hello(run, f"host-{i0}", a, f,
                                          "www.allowed.test"), "OK"),
      (f"host-{i0} IPv{f} srv evil", hello(run, f"host-{i0}", a, f,
                                           "evil.allowed.test"),
       cut["RST"]),
      (f"host-{i0} IPv{f} srv:80", hello(run, f"host-{i0}", a, f,
                                         "http:www.allowed.test"),
       cut["NOCONN"]),
      (f"hostb-{i0} IPv{f} srv evil", hello(run, f"hostb-{i0}", a, f,
                                            "evil.allowed.test"), "OK"),
      (f"hostb-{i0} IPv{f} srv:80", hello(run, f"hostb-{i0}", a, f,
                                          "http:www.allowed.test"), "OK"),
      (f"node {i0} IPv{f} srv evil", node_hello(
        run, docker, near, a, f, "evil.allowed.test"), "REACHED"),
    ]
  run.k("delete", "firewallpolicy", "host-tun")
  base.wait("host-tun gone on every node", lambda: all(
    firewall_state(d, "host-tun") == "absent"
    for d in agent_status(run).values()), timeout=300, every=1)
  apply_and_wait(run, NODES_NO_EVIL, "nodes-no-evil")
  for f in fams:
    a = srv.get(str(f))
    if not a:
      continue
    cases += [
      (f"node {i0} IPv{f} srv evil by nodes-no-evil", node_hello(
        run, docker, near, a, f, "evil.allowed.test"),
       "RST"),
      (f"node {i0} IPv{f} srv www by nodes-no-evil", node_hello(
        run, docker, near, a, f, "www.allowed.test"), "REACHED"),
    ]
  run.k("delete", "firewallpolicy", "nodes-no-evil")
  base.wait("nodes-no-evil gone on every node", lambda: all(
    firewall_state(d, "nodes-no-evil") == "absent"
    for d in agent_status(run).values()), timeout=300, every=1)
  via = {"wireguard": "at the WireGuard device"}.get(
    encryption, "before it leaves")
  name = ("L23. a selected hostNetwork pod to a pod on another node, per "
          f"packet and by name, and the node's own by name: decided "
          f"{via}; the other pod and the node untouched")
  judge(results, name, cases)
  ok, detail = results[name]
  timed = timing_ok(timing, [near])
  results[name] = (
    ok and len(states) >= 2 and set(states.values()) == {"enforced"}
    and timed,
    f"in force to first drop: {format_timing(timing)}; states {states}; "
    + detail)

# L24's server pod on the last node: per connection, the bytes it read
# and how the connection ended (EOF, RST or TIMEOUT), as one JSON line.
FC_SERVER = r"""
import json, socket, threading, time
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 443))
s.listen(64)
def h(c, peer):
  n, end = 0, "EOF"
  c.settimeout(30)
  try:
    while True:
      d = c.recv(65536)
      if not d:
        break
      n += len(d)
      c.sendall(b"ok")
  except ConnectionResetError:
    end = "RST"
  except socket.timeout:
    end = "TIMEOUT"
  print(json.dumps({"port": peer[1], "bytes": n, "end": end,
                    "t_end": time.time()}), flush=True)
while True:
  c, peer = s.accept()
  threading.Thread(target=h, args=(c, peer), daemon=True).start()
"""

# L24's client in a hostNetwork pod: connects, says its port, waits for
# a line on stdin, sends a ClientHello naming argv[3], and says what
# came back (DATA, EOF, RST or TIMEOUT) and how soon.
FC_CLIENT = r"""
import json, socket, ssl, sys, time
addr, fam, sni = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET if fam == 4 else socket.AF_INET6)
s.settimeout(10)
s.connect((addr, 443))
print(json.dumps({"port": s.getsockname()[1]}), flush=True)
sys.stdin.readline()
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
o = ctx.wrap_bio(inc, out, server_hostname=sni)
try:
  o.do_handshake()
except ssl.SSLWantReadError:
  pass
hello = out.read()
t0 = time.time()
s.sendall(hello)
res = "TIMEOUT"
try:
  res = "DATA" if s.recv(4096) else "EOF"
except ConnectionResetError:
  res = "RST"
except socket.timeout:
  pass
print(json.dumps({"sent": t0, "len": len(hello), "result": res,
                  "after": round(time.time() - t0, 4)}), flush=True)
"""

# f-l7's heartbeat goes stale after a second (the park then takes it as
# gone); L24 sends its hello this long after the kill.
FC_STALE_S = 1.6

def f_l7_pid(docker, node):
  """f-l7's pid in node container `node`, or ''."""
  out = subprocess.run([docker, "exec", node, "pgrep", "-x", "f-l7"],
                       capture_output=True, text=True,
                       check=False).stdout.split()
  return out[0] if out else ""

def fc_server_lines(run):
  """fc-srv's records, by the client's port."""
  out = {}
  for line in run.k("logs", "-n", "demo", "fc-srv", check=False,
                    quiet=True).splitlines():
    try:
      d = json.loads(line)
    except ValueError:
      continue
    out[d["port"]] = d
  return out

def fc_one(run, docker, node, addr, family, kill, pod="host-0",
           sni="www.allowed.test"):
  """One L24 connection from `pod` to fc-srv: with `kill`, f-l7 on
  `node` SIGKILLed between the handshake and the hello. Its record:
  what the client met, and the server's line."""
  p = subprocess.Popen(
    [run.kubectl, "exec", "-i", "-n", "demo", pod, "--", "python3", "-c",
     FC_CLIENT, addr, str(family), sni],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    text=True, env=run.env())
  line = p.stdout.readline()
  if not line.strip():
    p.kill()
    return {"family": family, "kill": kill, "result": "ERROR",
            "error": p.stderr.read()[-300:], "f_l7_at_send": ""}
  rec = {"family": family, "kill": kill,
         "port": json.loads(line)["port"], "f_l7_at_send": ""}
  if kill:
    pid = f_l7_pid(docker, node)
    rec["killed"] = pid
    subprocess.run([docker, "exec", node, "kill", "-9", pid], check=False)
    time.sleep(FC_STALE_S)
    rec["f_l7_at_send"] = f_l7_pid(docker, node)
  p.stdin.write("go\n")
  p.stdin.flush()
  try:
    rec.update(json.loads(p.stdout.readline()))
  except ValueError:
    rec["result"] = "ERROR"
  p.wait(timeout=30)
  time.sleep(2)
  srv = fc_server_lines(run).get(rec["port"])
  rec["server"] = srv
  if srv and "sent" in rec:
    rec["server_after"] = round(srv["t_end"] - rec["sent"], 3)
  return rec

def fc_verdict(rec):
  """Whether L24's record is what it should be: answered whole with
  f-l7 up; with it killed, fail closed (both ends reset within a
  second, the server read nothing)."""
  srv = rec.get("server") or {}
  if not rec.get("kill"):
    return rec.get("result") == "DATA" and srv.get("bytes") == rec.get("len")
  return (rec.get("result") == "RST" and rec.get("after", 99) < 1.0
          and srv.get("bytes") == 0 and srv.get("end") == "RST"
          and rec.get("server_after", 99) < 1.0)

def failclosed_scenario(run, results, docker, nodes, has6, image,
                        encryption):
  """L24: a selected hostNetwork pod's held connection to another node's
  pod fails closed when f-l7 dies."""
  fams = (4, 6) if has6 else (4,)
  near, far = nodes[0], nodes[-1]
  srv = {"apiVersion": "v1", "kind": "Pod",
         "metadata": {"name": "fc-srv", "namespace": "demo",
                      "labels": {"role": "fc-srv"}},
         "spec": {"nodeName": far,
                  "tolerations": [{"operator": "Exists"}],
                  "containers": [{"name": "c", "image": image,
                                  "imagePullPolicy": "Never",
                                  "command": ["python3", "-u", "-c",
                                              FC_SERVER]}]}}
  run.k("apply", "-f", "-", stdin=json.dumps(srv))
  run.k("wait", "-n", "demo", "--for=condition=Ready", "pod/fc-srv",
        "--timeout=120s")
  ips = {}
  for a in run.kj("get", "pod", "-n", "demo", "fc-srv")["status"].get(
      "podIPs", []):
    ips[6 if ":" in a["ip"] else 4] = a["ip"]
  apply_and_wait(run, HOST_TUN, "host-tun")
  recs, cases = [], []
  for f in fams:
    if f not in ips:
      cases.append((f"IPv{f}", False))
      continue
    base.wait("f-l7 up on the first node", lambda: f_l7_status(
      run, docker, near).get("Seccomp", "").strip() == "2", timeout=300)
    time.sleep(5)
    ctl = fc_one(run, docker, near, ips[f], f, kill=False)
    recs.append(ctl)
    cases.append((f"IPv{f} f-l7 up", fc_verdict(ctl)))
    rec = None
    for _ in range(3):
      base.wait("f-l7 up on the first node", lambda: f_l7_status(
        run, docker, near).get("Seccomp", "").strip() == "2", timeout=300)
      time.sleep(5)
      rec = fc_one(run, docker, near, ips[f], f, kill=True)
      recs.append(rec)
      # f-l7 back before the hello: the case did not happen; again.
      if not rec["f_l7_at_send"]:
        break
    held = (rec is not None and not rec["f_l7_at_send"]
            and fc_verdict(rec))
    cases.append((f"IPv{f} f-l7 killed", held))
  base.wait("f-l7 up on the first node", lambda: f_l7_status(
    run, docker, near).get("Seccomp", "").strip() == "2", timeout=300)
  run.k("delete", "firewallpolicy", "host-tun")
  base.wait("host-tun gone on every node", lambda: all(
    firewall_state(d, "host-tun") == "absent"
    for d in agent_status(run).values()), timeout=300, every=1)
  run.k("delete", "pod", "-n", "demo", "fc-srv", "--wait=false",
        check=False)
  how = ("fails closed: both ends reset within a second, the server "
         "read nothing"
         + (" (through WireGuard)" if encryption == "wireguard" else ""))
  short = [{k: r.get(k) for k in ("family", "kill", "result", "after",
                                  "server_after", "f_l7_at_send")}
           | {"server": {k: (r.get("server") or {}).get(k)
                         for k in ("bytes", "end")}} for r in recs]
  results[f"L24. f-l7 killed under a hostNetwork pod's held connection "
          f"to another node's pod: {how}"] = (
    all(ok for _, ok in cases),
    "; ".join(f"{n} {'ok' if ok else 'BAD'}" for n, ok in cases)
    + f"; {short}")

# L25's client, in a container outside the cluster: a plain HTTP request
# head to argv addr:port, which the server pod answers with its SHA-256.
# Prints OK (the hash is the request's), BAD, RST, TIMEOUT or NOCONN,
# the address and the seconds it took.
NODEPORT_GET = r"""
import hashlib, socket, sys, time
addr, port = sys.argv[1], int(sys.argv[2])
req = b"GET / HTTP/1.1\r\nHost: np\r\nUser-Agent: kind_l7\r\n\r\n"
t0 = time.monotonic()
s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
s.settimeout(3)
try:
  s.connect((addr, port))
  s.sendall(req)
  got = s.recv(100).decode(errors="replace").strip()
  word = "OK" if got == hashlib.sha256(req).hexdigest() else "BAD"
except ConnectionResetError:
  word = "RST"
except socket.timeout:
  word = "TIMEOUT"
except OSError:
  word = "NOCONN"
print(word, addr, round(time.monotonic() - t0, 2))
"""

# L25's Service: srv's port 80 on every node's addresses.
NODEPORT_SVC = {
  "apiVersion": "v1", "kind": "Service",
  "metadata": {"name": "np-srv", "namespace": "demo"},
  "spec": {"type": "NodePort", "ipFamilyPolicy": "PreferDualStack",
           "selector": {"role": "server"},
           "ports": [{"port": 80, "targetPort": 80, "protocol": "TCP"}]}}

def nodeport_get(docker, container, addr, port):
  """(word, address, seconds) of NODEPORT_GET from `container`, on
  kind's network outside the cluster."""
  r = subprocess.run([docker, "exec", container, "python3", "-c",
                      NODEPORT_GET, addr, str(port)], capture_output=True,
                     text=True, check=False)
  words = (r.stdout or "").split()
  if r.returncode or not words:
    return ("ERROR", addr, 0.0)
  return (words[0], words[1] if len(words) > 2 else addr,
          float(words[-1]) if len(words) > 1 else 0.0)

def node_addresses(run):
  """{node: {4: address, 6: address}}: each node's InternalIPs."""
  out = {}
  for n in run.kj("get", "nodes")["items"]:
    have = {}
    for a in n["status"].get("addresses") or ():
      if a.get("type") == "InternalIP":
        have[6 if ":" in a["address"] else 4] = a["address"]
    out[n["metadata"]["name"]] = have
  return out

def nodeport_cases(run, docker, client, port, fams, label, tries=3):
  """[(label, (word, address, seconds), "OK")]: `tries` requests from
  `client` to the NodePort `port` on every node's address of each
  family in `fams`, the last answer each (all must be OK)."""
  cases = []
  for node, have in sorted(node_addresses(run).items()):
    for f in fams:
      if f not in have:
        continue
      got = [nodeport_get(docker, client, have[f], port)
             for _ in range(tries)]
      bad = next((g for g in got if g[0] != "OK"), got[-1])
      cases.append((f"{label} {node} IPv{f}", bad, "OK"))
  return cases

def nodeport_scenario(run, results, docker, nodes, has6, client):
  """L25: a NodePort Service for the server pod (on the last node),
  asked from a container outside the cluster on every node's address,
  both families: through the first node, the backend is reached across
  the nodes by WireGuard, and its replies come back through the first
  node's f_wg, which the WireGuard zone's handoff sends to the uplink's
  reverse translation; answered before `host-tun` (L23) and with it in
  force, which writes blocks of its own on f_wg."""
  run.k("apply", "-f", "-", stdin=json.dumps(NODEPORT_SVC))
  svc = run.kj("get", "svc", "-n", "demo", "np-srv")
  port = svc["spec"]["ports"][0]["nodePort"]
  fams = [f for f in ((4, 6) if has6 else (4,))
          if f"IPv{f}" in (svc["spec"].get("ipFamilies") or ["IPv4"])]
  # Every node's tables with the Service, and its first answer.
  base.wait("the NodePort answered on every node's address", lambda: all(
    c[1][0] == "OK"
    for c in nodeport_cases(run, docker, client, port, fams, "", 1)),
    timeout=120, every=2)
  cases = nodeport_cases(run, docker, client, port, fams, "before host-tun")
  apply_and_wait(run, HOST_TUN, "host-tun")
  states = {n: firewall_state(d, "host-tun")
            for n, d in agent_status(run).items()}
  cases += nodeport_cases(run, docker, client, port, fams,
                          "with host-tun")
  run.k("delete", "firewallpolicy", "host-tun")
  base.wait("host-tun gone on every node", lambda: all(
    firewall_state(d, "host-tun") == "absent"
    for d in agent_status(run).values()), timeout=300, every=1)
  run.k("delete", "svc", "-n", "demo", "np-srv", check=False)
  name = ("L25. a NodePort through WireGuard: the server pod's Service "
          "answers a client outside the cluster on every node's "
          "address, both families, before host-tun and with its blocks "
          "on f_wg")
  judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (
    ok and len(states) >= 2 and set(states.values()) == {"enforced"},
    f"port {port}; host-tun {states}; " + detail)

def explain_sni(run, f_pod, src, dst, sni):
  """(verdict, headline) of `f-agent explain --from pod <src> --to <dst>
  --sni <sni>` in f pod `f_pod`'s agent: what the node's own policy and
  tables, and the pod's cgroup there, decide."""
  text = run.k("exec", "-n", "kube-system", f_pod, "-c", "agent", "--",
               "f-agent", "explain", "--from", "pod", src, "--to", dst,
               "--sni", sni, "--json", check=False, quiet=True)
  try:
    doc = json.loads(text)
  except ValueError:
    return ("ERROR", (text or "")[-200:])
  return (doc.get("verdict", ""), doc.get("headline", ""))

def startup_pod(name, node, image, addr):
  """A hostNetwork pod `host-pods` selects, running STARTUP to `addr`."""
  return {"apiVersion": "v1", "kind": "Pod",
          "metadata": {"name": name, "namespace": "demo",
                       "labels": {"role": "host"}},
          "spec": {"nodeName": node, "hostNetwork": True,
                   "tolerations": [{"operator": "Exists"}],
                   "terminationGracePeriodSeconds": 1,
                   "containers": [{"name": "c", "image": image,
                                   "imagePullPolicy": "Never",
                                   "command": [
                                     "python3", "-c", STARTUP, addr,
                                     str(STARTUP_S),
                                     "evil.allowed.test"]}]}}

def startup_tally(run, name):
  """STARTUP's JSON line in pod demo/<name>'s log, or None."""
  text = run.k("logs", "-n", "demo", name, check=False, quiet=True)
  for line in (text or "").splitlines():
    if line.startswith("{"):
      try:
        return json.loads(line)
      except ValueError:
        return None
  return None

def startup_window(tally):
  """(passed, words) of one STARTUP tally: none of its connections to
  the refused name reached the server, and some were reset."""
  if not tally:
    return False, "no tally"
  words = tally.get("words") or {}
  return (not words.get("OK") and words.get("RST", 0) > 0,
          f"{words}, answered at {tally.get('ok')}s, first reset at "
          f"{tally.get('rst')}s")

# The agent's line as a pod's cgroup is in its policy's table: written
# by cgroups.Feed as it appeared, or by the pass, which found it there.
_WRITTEN = re.compile(
  r"cgroups: pod (\S+)'s cgroup \d+ (written into|in) \w+(?:, \w+)* "
  r"(?:by the pass, )?([0-9.]+) ms after it appeared")

def written_at(text):
  """{pod uid: (seconds since the epoch, "feed" or "pass", ms from its
  cgroup's appearing)} of the first time each pod's cgroup is said in
  its table in an agent's log read with `--timestamps`."""
  out = {}
  for line in (text or "").splitlines():
    stamp, _, rest = line.partition(" ")
    m = _WRITTEN.search(rest)
    if not m or m.group(1) in out:
      continue
    # RFC 3339 with nanoseconds: to the microsecond fromisoformat reads.
    head, _, frac = stamp.rstrip("Z").partition(".")
    try:
      t = datetime.datetime.fromisoformat(
        f"{head}.{(frac + '000000')[:6]}+00:00")
    except ValueError:
      continue
    out[m.group(1)] = (t.timestamp(),
                       "feed" if m.group(2) == "written into" else "pass",
                       float(m.group(3)))
  return out

def startup_scenario(run, results, nodes, addr, image):
  """L20: a selected hostNetwork pod's connections from its first."""
  # On the first node `host-pods` selects host-0 already; on the last,
  # once host-1 is gone, no pod, and the policy selects host-0 on
  # another node.
  run.k("delete", "pod", "-n", "demo", f"host-{len(nodes) - 1}",
        "--wait=true")
  time.sleep(5)
  cases = {"a": (nodes[0], "beside a pod it selects"),
           "b": (nodes[-1], "on a node where it selects none")}
  names = {f"start-{c}{i}": c for c in cases for i in range(STARTUP_PODS)}
  for name, c in names.items():
    run.k("apply", "-f", "-", stdin=json.dumps(
      startup_pod(name, cases[c][0], image, addr)))
  out = {}
  for name in names:
    out[name] = base.wait(f"{name}'s tally", lambda n=name: startup_tally(
      run, n), timeout=240, every=2)
  # When each pod's cgroup went into the table, against when its
  # container's process started: informative, not judged.
  wrote = {}
  for p in f_pods(run).values():
    wrote.update(written_at(run.k(
      "logs", "-n", "kube-system", p["metadata"]["name"], "-c", "agent",
      "--timestamps", "--since=15m", check=False, quiet=True)))
  detail, ok = [], True
  for c, (node, what) in cases.items():
    words = {}
    for name in (n for n, k in names.items() if k == c):
      passed, said = startup_window(out[name])
      ok &= passed
      for w, k in ((out[name] or {}).get("words") or {}).items():
        words[w] = words.get(w, 0) + k
      uid = run.kj("get", "pod", "-n", "demo", name)["metadata"]["uid"]
      start = (out[name] or {}).get("start")
      if uid in wrote and start:
        at, by, after = wrote[uid]
        said += (f"; its cgroup in the table {start - at:.3f}s before its "
                 f"process started (by the {by}, {after:.0f} ms after it "
                 f"appeared)")
      detail.append(f"{name} {what} ({node}): {said}")
    detail.append(f"{what}: {words}")
  results["L20. a selected hostNetwork pod's connections from its "
          "container's start: not one to the refused name reaches the "
          "server, beside a selected pod and on a node with none"] = (
            ok, "; ".join(detail))
  for name in names:
    run.k("delete", "pod", "-n", "demo", name, "--wait=false", check=False)

def l7_ready(run):
  """node -> whether its f pod's l7 container is ready, every pod
  rolled to the DaemonSet's current template."""
  out = {}
  for node, p in f_pods(run).items():
    st = {c["name"]: c for c in p["status"].get("containerStatuses", [])}
    out[node] = bool(st.get("l7", {}).get("ready"))
  return out

def seccomp_check(run, results):
  """L11: RuntimeDefault for the l7 container, and back."""
  path = "/spec/template/spec/containers/2/securityContext/seccompProfile"

  def patch(kind):
    run.k("-n", "kube-system", "patch", "ds", "f", "--type=json", "-p",
          json.dumps([{"op": "replace", "path": path,
                       "value": {"type": kind}}]))
    run.k("-n", "kube-system", "rollout", "status", "ds/f",
          "--timeout=10s", check=False)
  patch("RuntimeDefault")

  def patched():
    return {n: p for n, p in f_pods(run).items()
            if p["spec"]["containers"][2]["securityContext"]
            ["seccompProfile"]["type"] == "RuntimeDefault"
            and p["status"].get("phase") == "Running"
            and not p["metadata"].get("deletionTimestamp")}
  try:
    # One node at a time (maxUnavailable 1): the first pod rolled with
    # the profile never becomes Ready, so the rollout stops there.
    base.wait("an f pod rolled", patched, timeout=300)
    time.sleep(30)
    pods = patched()
    ready = {n: r for n, r in l7_ready(run).items() if n in pods}
    problems, causes = {}, {}
    for node, p in pods.items():
      problems[node] = kstatus.pod_problems(p)
      log = run.k("logs", "-n", "kube-system", p["metadata"]["name"], "-c",
                  "l7", check=False, quiet=True)
      causes[node] = kwhy.last_error(log) or ""
    ds = run.kj("get", "ds", "-n", "kube-system", "f")["status"]
    stalled = ds.get("numberReady", 0) < ds.get("desiredNumberScheduled", 0)
  finally:
    patch("Unconfined")
  back = base.wait("f-l7 ready again", lambda: all(
    p["spec"]["containers"][2]["securityContext"]["seccompProfile"]["type"]
    == "Unconfined" for p in f_pods(run).values())
    and all(l7_ready(run).values()), timeout=300)
  results["L11. RuntimeDefault: f-l7 NOT Ready, says why, kubectl f "
          "status names it; Ready again"] = (
    bool(ready) and not any(ready.values()) and stalled
    and all(any(x.startswith("container l7 is not ready") for x in pr)
            for pr in problems.values())
    and all("Operation not permitted" in c and "seccomp" in c
            for c in causes.values())
    and bool(back),
    f"ready {ready}; rollout stalled {stalled}; problems {problems}; "
    f"causes {causes}; back {back}")

# L26's names: the table of `l7-bound`, and the name its added rule
# drops. None another check's policies name.
BOUND = [f"bound-{i}.allowed.test" for i in range(60)]
BOUND_RULED = "bound-rule.allowed.test"
# L27's: a name added beside BOUND's first, for a version of its own.
BOUND_SPARE = "bound-spare.allowed.test"
# What L26 adds to the most entries any node's f-l7 holds before it:
# the bound it gives f-l7, which two of BOUND's names stay within and
# all of them do not.
BOUND_MARGIN = 20

def bound_policy(names, rule=False):
  """L26's FirewallPolicy: the plain pods' `names` dropped by SNI from
  a table; `rule`, BOUND_RULED dropped too, by a rule of its own (the
  text changes: a reload, and a handoff to f-l7)."""
  return {
    "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
    "metadata": {"name": "l7-bound"},
    "spec": {
      "namespaceSelector": {"matchLabels": {
        "kubernetes.io/metadata.name": "demo"}},
      "podSelector": {"matchLabels": {"role": "plain"}},
      "tables": {"bound": list(names)},
      "policy": (
        "table bound {\n  kind = fqdn\n  max = 256\n"
        "  source = \"/etc/f/bound.txt\"\n}\n"
        "endpoints pods\n"
        "@tc_ingress(pods)\n"
        "allow if conntrack(pkt).state in [established, related] and "
        "not l7\n"
        "drop if pkt.dst_port == 443 and tls.sni in bound\n"
        + (f"drop if pkt.dst_port == 443 and tls.sni == \"{BOUND_RULED}\"\n"
           if rule else ""))}}

def l7_args_path(run):
  """The JSON pointer of the l7 container's args in the DaemonSet."""
  ds = run.kj("get", "ds", "-n", "kube-system", "f")
  names = [c["name"] for c in ds["spec"]["template"]["spec"]["containers"]]
  return f"/spec/template/spec/containers/{names.index('l7')}/args"

def set_l7_args(run, args):
  """The l7 container's args `args`, every f pod rolled to them and its
  l7 container Ready (or, for one f-l7 refuses nothing to yet, at
  least running)."""
  run.k("-n", "kube-system", "patch", "ds", "f", "--type=json", "-p",
        json.dumps([{"op": "replace", "path": l7_args_path(run),
                     "value": args}]))

  def rolled():
    pods = f_pods(run).values()
    return all(
      next(c for c in p["spec"]["containers"] if c["name"] == "l7")["args"]
      == args and not p["metadata"].get("deletionTimestamp")
      and all(c.get("ready") for c in
              p["status"].get("containerStatuses") or [{}])
      for p in pods) and len(pods) >= 2
  base.wait("every f pod rolled to f-l7's args", rolled, timeout=600,
            every=5)

def agent_metric(run, pod, name, state):
  """The value of `name{state="<state>"}` on an f pod's agent's
  /metrics, or None."""
  script = ("import sys, urllib.request\n"
            "sys.path.insert(0, '/usr/lib/f/python')\n"
            "from f_agent import status\n"
            "u = status.status_url().replace('/status', '/metrics')\n"
            "print(urllib.request.urlopen(u, timeout=5).read().decode())\n")
  text = run.k("exec", "-n", "kube-system", pod, "-c", "agent", "--",
               "python3", "-c", script, check=False, quiet=True)
  want = f'{name}{{state="{state}"}} '
  for line in text.splitlines():
    if line.startswith(want):
      return float(line[len(want):])
  return None

def policy_events(run, name):
  """[(type, reason, message)] of the Events on FirewallPolicy `name`."""
  items = run.kj("get", "events", "-n", "default", "--field-selector",
                 f"involvedObject.kind=FirewallPolicy,"
                 f"involvedObject.name={name}")["items"]
  return [(e.get("type"), e.get("reason"), e.get("message") or "")
          for e in items]

def kubectl_f_status(run):
  """`kubectl f status` from this tree: (exit status, output)."""
  cmd = [sys.executable, "-m", "kubectl_f", "--kubectl", run.kubectl,
         "--kubeconfig", str(run.kubeconfig), "status"]
  env = dict(run.env(), PYTHONPATH=str(REPO / "kubectl-f"),
             PYTHONDONTWRITEBYTECODE="1")
  r = subprocess.run(cmd, capture_output=True, text=True, env=env,
                     check=False, timeout=300)
  return r.returncode, r.stdout + r.stderr

def l7_refused_row(doc, name):
  """The refused row of FirewallPolicy `name` in an agent's /status
  document that f-l7's refusal put there, or None."""
  for r in (doc.get("firewall") or {}).get("refused") or ():
    if r.get("name") == name and (r.get("reason") or "").startswith(
        "f-l7 refused"):
      return r
  return None

def await_bound(run, doc, want, words="", timeout=300):
  """Apply `doc` (l7-bound); wait until every node's /status says its
  version `enforced` (want), or says it refused by f-l7 with `words`
  in the reason: {"took": seconds, "states": {node: state}}."""
  version = stored_version(run, doc)
  run.k("apply", "-f", "-", stdin=json.dumps(doc))
  t0 = time.time()

  def state(d):
    if want == "enforced":
      return fact_state(d, "firewall", "l7-bound", version)
    row = l7_refused_row(d, "l7-bound")
    return "refused" if row and words in row["reason"] else (
      fact_state(d, "firewall", "l7-bound"))
  base.wait(f"l7-bound {want} on every node", lambda: all(
    state(d) == want for d in agent_status(run).values()),
    timeout=timeout, every=1)
  return {"took": round(time.time() - t0, 1),
          "states": {n: state(d) for n, d in agent_status(run).items()}}

def bound_state(doc):
  """L27: l7-bound's state in an agent's /status document: `refused`
  when f-l7's refusal put it there, `unknown` while fd does not
  answer, else as fact_state says it."""
  if l7_refused_row(doc, "l7-bound"):
    return "refused"
  for r in (doc.get("firewall") or {}).get("refused") or ():
    if r.get("name") == "l7-bound" and r.get("state") == "unknown":
      return "unknown"
  return fact_state(doc, "firewall", "l7-bound")

def bound_sample(node, doc, t0):
  """One node's sample of L27: when, l7-bound's state, and what the
  agent's /status said of fd and f-l7 (fd answering, f-l7 connected,
  fd's epoch, whether f-l7 said anything since it connected, what it
  refused)."""
  fd = doc.get("fd") or {}
  l7 = fd.get("l7") or {}
  return {"t": round(time.time() - t0, 1), "node": node,
          "state": bound_state(doc) if doc else "unread",
          "fd_up": fd.get("up"), "connected": l7.get("connected"),
          "state_l7": l7.get("state"), "epoch": l7.get("epoch"),
          "told": l7.get("told"), "generation": l7.get("generation"),
          "held": l7.get("held"),
          "refused": (l7.get("refused") or {}).get("what")}

class BoundWatch:
  """Every node's /status sampled in a thread, as fast as kubectl
  answers (about a round a second), while L27 restarts fd or f-l7."""

  def __init__(self, run):
    self.run, self.samples, self.t0 = run, [], time.time()
    self._stop = threading.Event()
    self._thread = threading.Thread(target=self._loop, daemon=True)

  def _loop(self):
    while not self._stop.is_set():
      try:
        docs = agent_status(self.run)
      except Exception:  # noqa: BLE001 - a round lost, the next one read
        continue
      self.samples += [bound_sample(n, d, self.t0) for n, d in docs.items()]

  def __enter__(self):
    self._thread.start()
    return self

  def __exit__(self, *exc):
    self._stop.set()
    self._thread.join(timeout=60)

def restart_l7(run):
  """f-l7 killed (SIGTERM to its container's PID 1) in every f pod, and
  its container running again: not Ready, as one that refuses the
  handoff it is given holds no ruleset."""
  before = {}
  for p in f_pods(run).values():
    name = p["metadata"]["name"]
    st = {c["name"]: c for c in p["status"]["containerStatuses"]}
    before[name] = st["l7"]["restartCount"]
    run.k("exec", "-n", "kube-system", name, "-c", "l7", "--", "sh", "-c",
          "kill -TERM 1", check=False)

  def back():
    for p in f_pods(run).values():
      st = {c["name"]: c for c in p["status"]["containerStatuses"]}["l7"]
      if st["restartCount"] <= before.get(p["metadata"]["name"], 0) or (
          "running" not in (st.get("state") or {})):
        return False
    return True
  base.wait("f-l7 restarted on every node", back, timeout=180, every=1)

def watched_restart(run, container, want, settle=180):
  """L27: `container` (fd or l7) restarted on every node while every
  node's /status is sampled, until each has said l7-bound `want` three
  rounds running: (samples, seconds to settle, or None)."""
  with BoundWatch(run) as w:
    time.sleep(2)
    t = time.time()
    if container == "fd":
      base.restart(run, "fd")
    else:
      restart_l7(run)

    def settled():
      nodes = {x["node"] for x in w.samples}
      return nodes and all(
        [x["state"] for x in w.samples if x["node"] == n][-3:]
        == [want] * 3 for n in nodes)
    try:
      base.wait(f"l7-bound {want} on every node again", settled,
                timeout=settle, every=1)
      took = round(time.time() - t, 1)
    except RuntimeError:
      took = None
  return w.samples, took

def judge_restart(samples, never):
  """L27: the samples where l7-bound was `never` while fd answered and
  said f-l7 connected (what f-l7 said stood: not the fail mode of an
  f-l7 gone, nor fd gone); and the states seen, by node, in order."""
  bad = [x for x in samples if x["state"] == never and x["fd_up"]
         and x["connected"]]
  seen = {}
  for x in samples:
    run_ = seen.setdefault(x["node"], [])
    if not run_ or run_[-1] != x["state"]:
      run_.append(x["state"])
  return bad, seen

# L27: the most seconds from the first sample, after a restart, in
# which fd answers and f-l7, connected, has said what it holds of what
# fd handed it (`told`), to the first in which l7-bound is in its state
# again: the agent's share, past what fd and f-l7 take to decide again.
DECIDE_BOUND = 3.0

def decided_again(samples, want):
  """L27: node -> {"down", "lag"}: seconds from the first sample that
  shows the restart (fd not answering, f-l7 not connected or not yet
  heard from, or fd in another epoch) to the first after it in which
  fd answers, f-l7 is connected and has said what it holds (`down`:
  what fd, f-l7 and the kubelet took), and from there to the first in
  which l7-bound is `want` (`lag`: what the agent took). Both None for
  a node whose samples never show the restart (an f-l7 back within a
  round); `lag` None when it never decided again or never got there."""
  by_node = {}
  for x in samples:
    by_node.setdefault(x["node"], []).append(x)
  out = {}
  for node, xs in by_node.items():
    epoch = xs[0]["epoch"]
    i0 = next((i for i, x in enumerate(xs) if not x["fd_up"]
               or not x["connected"] or x["told"] is False
               or (x["epoch"] and x["epoch"] != epoch)), None)
    if i0 is None:
      out[node] = {"down": None, "lag": None}
      continue
    j = next((i for i in range(i0, len(xs)) if xs[i]["fd_up"]
              and xs[i]["connected"] and xs[i]["told"] is True
              and xs[i]["held"] is not None), None)
    k = None if j is None else next(
      (i for i in range(j, len(xs)) if xs[i]["state"] == want), None)
    out[node] = {
      "down": None if j is None else round(xs[j]["t"] - xs[i0]["t"], 1),
      "lag": None if k is None else round(xs[k]["t"] - xs[j]["t"], 1)}
  return out

def lags_within(decided, bound=DECIDE_BOUND):
  """L27: whether every node that showed the restart got to its state
  within `bound` seconds of fd and f-l7 deciding again."""
  return all(d["lag"] is not None and d["lag"] <= bound
             for d in decided.values() if d["down"] is not None
             or d["lag"] is not None)

def container_restart(pod, container):
  """L27: what the kubelet says of `container`'s last restart in `pod`
  (an f pod's object): when the one before exited, when this one
  started, and the seconds between (the kubelet's back-off, a second
  restart within ten minutes waiting about ten seconds)."""
  st = {c["name"]: c for c in pod["status"]["containerStatuses"]}[container]
  ended = ((st.get("lastState") or {}).get("terminated") or {}).get(
    "finishedAt")
  began = ((st.get("state") or {}).get("running") or {}).get("startedAt")
  gap = None
  if ended and began:
    gap = (datetime.datetime.fromisoformat(began.replace("Z", "+00:00"))
           - datetime.datetime.fromisoformat(
             ended.replace("Z", "+00:00"))).total_seconds()
  return {"exited": ended, "started": began, "gap": gap,
          "restarts": st.get("restartCount")}

def restart_epochs(samples):
  """node -> the epochs fd said, in order, None-less."""
  out = {}
  for x in samples:
    e = x["epoch"]
    if e and (not out.get(x["node"]) or out[x["node"]][-1] != e):
      out.setdefault(x["node"], []).append(e)
  return out

def refusal_scenario(run, results, nodes, web):
  """L26: f-l7 refusing what fd sends it, said, and taken after all.
  f-l7's --max-table-entries set a little past what every node's f-l7
  holds; a FirewallPolicy's table grown past it (a table write: f-l7
  refuses the tables), back within it (taken), grown past it with a
  rule changed (a reload: f-l7 refuses the handoff of the ruleset and
  tables), and back within it by a table write alone (f-l7 tries the
  refused ruleset again with the tables, and takes it)."""
  w4 = web["l7-web"][0]
  steps, checks, restarts = {}, [], []

  def check(label, ok, detail=""):
    checks.append((label, bool(ok), detail))

  def restarted(container, want, never, in_force="", after=None):
    """L27: `container` restarted on every node while l7-bound is
    `want`: never `never` while fd and f-l7 said otherwise, and `want`
    again on every node; then its refused row's in-force words holding
    `in_force`, and the table's first two names answered as `after`
    (("RST", "OK"): the first reset, the second answered) from every
    node."""
    samples, took = watched_restart(run, container, want)
    bad, seen = judge_restart(samples, never)
    last = {}
    for x in samples:
      last[x["node"]] = {k: v for k, v in x.items() if k != "node"}
    decided = decided_again(samples, want)
    kubelet = {n: container_restart(p, container)
               for n, p in f_pods(run).items()}
    detail = {"took": took, "decided": decided,
              "kubelet": {n: k["gap"] for n, k in kubelet.items()},
              "seen": seen, "bad": bad[:3], "last": last}
    path = run.kubeconfig.parent / f"l27-{len(restarts)}-{container}.json"
    path.write_text(json.dumps({"samples": samples, "kubelet": kubelet},
                               indent=1))
    # Never early (bad), and there within DECIDE_BOUND of fd and f-l7
    # deciding again.
    ok = not bad and took is not None and lags_within(decided)
    if container == "fd":
      epochs = restart_epochs(samples)
      detail["epochs"] = {n: len(e) for n, e in epochs.items()}
      # An fd that says its epoch says another once started again.
      ok &= all(len(e) >= 2 for e in epochs.values())
    # What decides after it, by the table's first two names.
    first, second = plain(BOUND[0]), plain(BOUND[1])
    detail["after"] = {"first": first, "second": second}
    if after is not None:
      ok &= all(w == after[0] for w in first) and all(
        w == after[1] for w in second)
    if in_force:
      rows = {n: l7_refused_row(d, "l7-bound")
              for n, d in agent_status(run).items()}
      detail["in_force"] = {n: (r or {}).get("in_force")
                            for n, r in rows.items()}
      ok &= all(r and in_force in r["in_force"] for r in rows.values())
    restarts.append((f"{'fd' if container == 'fd' else 'f-l7'} "
                     f"restarted while {want}", ok, detail))
    return samples

  def plain(sni):
    return [hello(run, f"plain-{i}", w4, 4, sni)[0]
            for i in range(len(nodes))]
  # In force with one name first: f-l7 says what it holds once it was
  # handed a ruleset, and the bound is set past that.
  first = bound_policy(BOUND[:1])
  steps["in bounds"] = await_bound(run, first, "enforced")

  def entries():
    got = {n: (fd_l7(run, p["metadata"]["name"]).get("f_l7") or {})
           .get("table_entries") for n, p in f_pods(run).items()}
    return got if all(isinstance(v, int) and v > 0
                      for v in got.values()) else None
  before = base.wait("every node's f-l7 says its table entries", entries,
                     timeout=60, every=2)
  bound = max(before.values()) + BOUND_MARGIN
  path = l7_args_path(run)
  orig = run.kj("get", "ds", "-n", "kube-system", "f")
  orig = orig["spec"]["template"]["spec"]["containers"][
    int(path.split("/")[-2])]["args"]
  set_l7_args(run, list(orig) + ["--max-table-entries", str(bound)])
  try:
    version = stored_version(run, first)
    base.wait("l7-bound in force on every node with the bound", lambda: all(
      fact_state(d, "firewall", "l7-bound", version) == "enforced"
      for d in agent_status(run).values()), timeout=300, every=1)
    said = {n: (fd_l7(run, p["metadata"]["name"]).get("f_l7") or {})
            .get("max_table_entries") for n, p in f_pods(run).items()}
    check("in bounds: every f-l7 says its bound", all(
      v == bound for v in said.values()), said)
    check("in bounds: the table's name reset", all(
      w == "RST" for w in plain(BOUND[0])))
    # L27: fd started again while it is in force, the first time since
    # the pods rolled: back within a second or two, no back-off, so the
    # agent's loop may never see it gone. A version of this agent's
    # first (a spare name added, a table write) waits for its table
    # generation, in fd's numbering before: in force again, by the new
    # fd's, within DECIDE_BOUND of f-l7 holding it.
    await_bound(run, bound_policy([BOUND[0], BOUND_SPARE]), "enforced")
    restarted("fd", "enforced", "refused", after=("RST", "OK"))
    # The table past the bound: a table write f-l7 refuses.
    steps["table past it"] = await_bound(
      run, bound_policy(BOUND), "refused",
      "f-l7 refused the node's tables with it")
    docs = agent_status(run)
    rows = {n: l7_refused_row(d, "l7-bound") for n, d in docs.items()}
    check("tables refused: the reason names the bound", all(
      r and f"--max-table-entries {bound}" in r["reason"]
      and r["state"] == "refused" and r["in_force"]
      == "all of it, its rules by name as f-l7 had them before"
      for r in rows.values()), rows)
    check("tables refused: the node's problems say so", all(
      any(p.startswith("f-l7 refused the node's tables") for p in
          d.get("problems") or ()) and not d.get("healthy")
      for d in docs.values()))
    # f-l7 decides by the tables before: the first name reset, the
    # others not yet.
    check("tables refused: the tables before decide", all(
      w == "RST" for w in plain(BOUND[0])) and all(
        w == "OK" for w in plain(BOUND[1])))
    rc, text = kubectl_f_status(run)
    check("tables refused: kubectl f status exits 1 and says REFUSED",
          rc == 1 and "1 REFUSED" in text and "f-l7 refused" in text,
          text[-600:])
    metric = {n: agent_metric(run, p["metadata"]["name"],
                              "f_agent_firewall_policies", "refused")
              for n, p in f_pods(run).items()}
    check("tables refused: f_agent_firewall_policies{state=refused} 1",
          all(v == 1 for v in metric.values()), metric)
    base.wait("a FirewallPolicyRefused Event from each node", lambda: sum(
      1 for t, r, m in policy_events(run, "l7-bound")
      if t == "Warning" and r == "FirewallPolicyRefused"
      and "f-l7 refused the node's tables" in m) >= len(nodes),
      timeout=60, every=2)
    check("tables refused: a FirewallPolicyRefused Event from each node",
          True)
    # L27: fd started again while f-l7 refuses (its table sends count
    # from 1 again, and f-l7 refuses its handoff of the tables it kept
    # on disk), then f-l7 (the new one is handed the tables past the
    # bound whole, and refuses the handoff, holding nothing): refused
    # all the while, never in force by what fd or f-l7 said.
    # After fd: f-l7 still decides by what the fd before handed it (the
    # same bundle's ruleset, the table's first name); after f-l7, which
    # holds nothing, each zone's fail mode (closed: both reset).
    restarted("fd", "refused", "enforced",
              in_force="as f-l7 had them before fd started again",
              after=("RST", "OK"))
    restarted("l7", "refused", "enforced",
              in_force="each zone's fail mode decides",
              after=("RST", "RST"))
    # Back within it: taken.
    steps["table back"] = await_bound(run, bound_policy(BOUND[:2]),
                                      "enforced")
    check("tables back: both names reset", all(
      w == "RST" for w in plain(BOUND[1])))
    base.wait("a FirewallPolicyEnforced Event from each node", lambda: sum(
      1 for t, r, _m in policy_events(run, "l7-bound")
      if t == "Normal" and r == "FirewallPolicyEnforced") >= len(nodes),
      timeout=60, every=2)
    check("tables back: a FirewallPolicyEnforced Event from each node",
          True)
    # L27: fd, then f-l7, started again while it is in force: never
    # refused, in force again, both names reset.
    restarted("fd", "enforced", "refused", after=("RST", "RST"))
    restarted("l7", "enforced", "refused", after=("RST", "RST"))
    base.wait("f-l7 ready again after its restart", lambda: all(
      l7_ready(run).values()), timeout=120, every=2)
    # Past it with a rule changed: the reload's handoff refused.
    steps["handoff past it"] = await_bound(
      run, bound_policy(BOUND, rule=True), "refused",
      "f-l7 refused the node's ruleset and tables with it")
    docs = agent_status(run)
    check("handoff refused: the node's problems say every connection "
          "held for a name is reset", all(
            any(p.startswith("f-l7 refused the node's ruleset and tables")
                for p in d.get("problems") or ()) for d in docs.values()))
    # No ruleset for the programs in force: a held connection waits
    # for one, then is reset (the client gives up first).
    check("handoff refused: a name no rule drops is not answered", all(
      w in ("RST", "TIMEOUT") for w in plain("www.allowed.test")))
    # f-l7 has no ruleset to decide by: its readiness probe fails,
    # three times 5 s apart before the kubelet says so.
    base.wait("f-l7 not ready on every node", lambda: not any(
      l7_ready(run).values()), timeout=120, every=2)
    rc, text = kubectl_f_status(run)
    # Every FirewallPolicy with rules by name is refused with it (a
    # full run's `no-evil`, L13, too): the programs hold connections
    # for a ruleset f-l7 does not hold.
    check("handoff refused: kubectl f status exits 1, f-l7 not ready",
          rc == 1 and re.search(r"\b\d+ REFUSED", text)
          and "container l7 is not ready" in text, text[-600:])
    # Back within it by a table write alone: f-l7 tries the refused
    # handoff again with the tables, and takes it.
    steps["handoff taken"] = await_bound(
      run, bound_policy(BOUND[:2], rule=True), "enforced")
    check("handoff taken: the rule, the names and the rest", all(
      w == "RST" for w in plain(BOUND_RULED)) and all(
        w == "RST" for w in plain(BOUND[1])) and all(
          w == "OK" for w in plain("www.allowed.test")))
    docs = agent_status(run)
    check("handoff taken: no problem of f-l7's on any node", all(
      not any(p.startswith("f-l7 refused") for p in d.get("problems") or ())
      for d in docs.values()))
    base.wait("f-l7 ready again", lambda: all(l7_ready(run).values()),
              timeout=120, every=2)
  except Exception as exc:  # noqa: BLE001 - said in the result
    check("ran to the end", False, str(exc))
    # What f-l7 and fd said, for the transcript.
    for node, p in f_pods(run).items():
      name = p["metadata"]["name"]
      sends = ((fd_l7(run, name).get("handoff") or {}).get("table_sends"))
      print(f"{node}: fd's table_sends {json.dumps(sends)}")
      print(run.k("logs", "-n", "kube-system", name, "-c", "l7",
                  "--tail", "25", check=False, quiet=True))
  finally:
    run.k("delete", "firewallpolicy", "l7-bound", check=False)
    base.wait("l7-bound gone on every node", lambda: all(
      firewall_state(d, "l7-bound") == "absent"
      for d in agent_status(run).values()), timeout=300, every=1)
    set_l7_args(run, list(orig))
  results[f"L26. f-l7 refusing what fd sends it (--max-table-entries "
          f"{bound}): a table write and a reload's handoff past it "
          f"refused, said in /status, the problems, kubectl f status, "
          f"the metric and Events; taken when back within it"] = (
    all(ok for _l, ok, _d in checks) and len(steps) == 5,
    f"before {before}; " + "; ".join(
      f"{k} {v['took']} s" for k, v in steps.items()) + "; " + "; ".join(
        f"{label} {'ok' if ok else 'BAD'}"
        + (f" ({' / '.join(str(d).splitlines())})" if d and not ok else "")
        for label, ok, d in checks))
  results["L27. f-l7 and fd started again while f-l7 refuses, and while "
          "the version is in force: /status never says it in force, or "
          "refused, by what another f-l7 or fd said"] = (
    len(restarts) == 5 and all(ok for _l, ok, _d in restarts),
    "; ".join(f"{label} {'ok' if ok else 'BAD'} {json.dumps(d)}"
              for label, ok, d in restarts))

def expected_results(args):
  """How many checks a run with `args` reports: L25 is WireGuard's
  alone."""
  if args.names_only:
    return 1
  if args.refusal_only:
    return 2
  wg = 1 if args.encryption == "wireguard" else 0
  return (6 if args.node_only else 26) + wg

def main():
  """Create or reuse the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-l7")
  ap.add_argument("--image", default="docker.io/library/f:l7-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:l7-dev")
  ap.add_argument("--encryption", choices=("none", "wireguard"),
                  default="none")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role>")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the web servers at the end")
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--node-only", action="store_true",
                  help="run L18-L24 alone (the node's own connections and "
                  "the hostNetwork pods'), to look at them again")
  ap.add_argument("--names-only", action="store_true",
                  help="run L22 alone (rules by name in force when "
                  "/status says so, timed), to look at it again")
  ap.add_argument("--refusal-only", action="store_true",
                  help="run L26 and L27 alone (f-l7 refusing what fd "
                  "sends it, and taking it after all; fd and f-l7 "
                  "started again meanwhile), to look at them again")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  compiler = args.compiler_image.split("/")[-1]
  try:
    if not args.reuse:
      if args.node_storage:
        for role in ("control-plane", "worker"):
          (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                         exist_ok=True)
      # The tunnel delivers a pod's first packet from another node past
      # the node's netfilter, so kube-proxy's rule dropping conntrack
      # INVALID packets drops the reply (kubernetes-internals.md, "The
      # tunnel on a network that checks sources"): run it without.
      no_proxy = args.routing == "tunnel"
      (work / "kind.yaml").write_text(dual.kind_config(
        args.node_storage, no_kube_proxy=no_proxy))
      run.sh(args.kind, "create", "cluster", "--name", args.name,
             "--config", work / "kind.yaml", "--kubeconfig",
             work / "kubeconfig")
      run.sh(args.kind, "load", "docker-image", "--name", args.name,
             args.image.split("/")[-1], compiler)
      api = ""
      if no_proxy:
        cp = next(n for n in run.kj("get", "nodes")["items"]
                  if n["metadata"]["name"].endswith("-control-plane"))
        api = next(a["address"] for a in cp["status"]["addresses"]
                   if a["type"] == "InternalIP" and ":" not in a["address"])
      run.k("apply", "-f", "-", stdin=manifest(args, api))
    nodes = sorted(n["metadata"]["name"] for n in
                   run.kj("get", "nodes")["items"])
    base.wait("every node Ready", lambda: all(
      any(c["type"] == "Ready" and c["status"] == "True"
          for c in n["status"]["conditions"])
      for n in run.kj("get", "nodes")["items"]), timeout=300)
    run.k("apply", "-f", "-",
          stdin=json.dumps(workloads(nodes, args.compiler_image)))
    base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 9,
              timeout=300)
    srv = dual.pod_ips(run, "demo", "role=server")["srv"]
    web = web_servers(run, args.docker, compiler, web_names(args.name))
    has6 = bool(web["l7-web"][1]) and "6" in srv
    corefile(run, web, (srv.get("4"), srv.get("6")))
    if args.names_only:
      names_scenario(run, results, nodes, web)
    elif args.refusal_only:
      refusal_scenario(run, results, nodes, web)
    else:
      if not args.node_only:
        scenario(run, results, args.docker, web, nodes, has6,
                 routing=vxlan_routing(args.routing, args.encryption))
        seccomp_check(run, results)
        firewall_scenario(run, results, nodes, has6)
        names_scenario(run, results, nodes, web)
      node_scenario(run, results, args.docker, nodes, web, has6,
                    args.compiler_image, web_names(args.name),
                    encryption=args.encryption)
      if not args.node_only:
        refusal_scenario(run, results, nodes, web)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      for name in web_names(args.name).values():
        subprocess.run([args.docker, "rm", "-f", name],
                       capture_output=True, check=False)
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == expected_results(args)
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
