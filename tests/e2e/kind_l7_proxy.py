#!/usr/bin/env python3
"""`proxy to` on kind: a FirewallPolicy hands pods' connections to a proxy.

docs/kubernetes.md, "Handing connections to a proxy". Creates the
cluster `kind_l7.py` creates (dual-stack, two nodes, f as `kubectl f
install --l7` renders it with drop events and flow records, the
`--encryption` and `--routing` asked for; CoreDNS naming the web server
on kind's network `www.allowed.test` and `evil.allowed.test`, each
server answering the first TLS record with its SHA-256), and the `tls`
and `plain` client pods on each node. Then a FirewallPolicy, `proxy-out`,
selecting the `plain` pods:

    upstreams:
      squid: {service: {namespace: egress, name: squid}, port: 3128}
    policy: |
      endpoints pods
      @tc_ingress(pods)
      allow if conntrack(pkt).state in [established, related] and not l7
      drop if pkt.dst_port == 443 and tls.sni == "evil.allowed.test"
      proxy to squid if pkt.proto == tcp and pkt.dst_port == 443

and HAProxy (`--proxy-image`, Debian's haproxy) as `egress/squid` on the
last node, reading the PROXY v2 header (`accept-proxy`), logging the
client, the original destination and the name it carries, and sending
the bytes on to the web server. Printing a transcript:

  P1. before the Service exists the policy is PARTIAL on every node
      (`kubectl f status`' words: the upstream does not resolve), and
      the selected pods' 443 is reset by f-l7 (fail closed); a pod it
      does not select reaches the web server;
  P2. with the Service, in force on every node, its ClusterIP the
      node's upstream: from a plain pod on each node (one beside the
      proxy, one across the nodes), both families, www.allowed.test
      reaches the web server through HAProxy (the server's hash the
      client's own), and HAProxy's log says the pod's own address, the
      original destination (the web server, of the family asked) and
      port 443, and the name;
  P3. evil.allowed.test is reset by the drop above the proxy within a
      second, and never reaches HAProxy;
  P4. a pod the policy does not select is not terminated: it reaches the
      web server, and HAProxy never sees its address;
  P5. NetworkPolicy still decides first: with an egress NetworkPolicy
      admitting the plain pods to DNS and to the web server alone, the
      web server is still reached through the proxy, and the second web
      server, which nothing admits, is refused before f-l7 terminates
      anything (no connection, nothing in HAProxy's log);
  P6. f-l7 killed on the first node comes back, and the next connection
      is handed to the proxy again;
  P7. the DaemonSet's privileges: f-l7 runs as uid 65532 with no
      capability, no_new_privs and its own seccomp filter on every node,
      the pod's containers' securityContexts are the chart's, and fd
      says it holds the listeners;
  P8. the drop by name reaches `f-agent drops` naming the FirewallPolicy
      and its rule, and P1's resets name the `proxy to` they stood in
      for.

Then `proxy-out` by name and by destination (POLICY_BY_NAME,
`policy_by_destination`), the rest of 443 going on unproxied:

  P9. by name (`tls.sni ends_with ".proxied.test"`): from a plain pod on
      each node, both families, www.proxied.test (at the web server's
      address) reaches the web server through HAProxy, which logs the
      pod's address and the name; www.allowed.test reaches it directly,
      connected onward by fd from the node (f-l7's `terminated.onward`
      grows on each node) and never in HAProxy's log; evil.allowed.test
      is still reset by the drop above; the server pod on the last node
      is reached by name across the nodes, onward from the node;
  P10. by destination (the second web server's addresses): the second
      server is reached through HAProxy, the first directly and not
      terminated at all (`terminated.onward` unchanged, nothing in
      HAProxy's log);
  P11. beside an FQDNPolicy's `tls` (`requireSNIMatch`, the plain pods
      to www.allowed.test on 443) and a NetworkPolicy admitting them to
      the server pod and the second web server on 443, by name again:
      www.proxied.test goes to HAProxy (the proxy decides before the
      names), www.allowed.test goes on from the node as the FQDNPolicy
      admits it, another name is reset as the FQDNPolicy refuses it,
      the second web server, which only the NetworkPolicy admits, is
      reached under any name, onward from the node (the datapath
      tail's pick, kept in the terminated connection's entry), and the
      server pod is reached under any name too, not terminated at all
      (a pod: from the pod's own address), on both nodes and families;
  P12. by name, the server pod's ingress NetworkPolicy admitting only
      the tls pods: from a plain pod beside it and one on the other
      node, both families, neither a name the rule does not proxy nor
      one it does reaches the server (refused before anything is
      terminated: the pod's own address, which the policy refuses),
      while a tls pod still does, and nothing goes onward from a node;
  P13. by name, a node's own address on the rule's port (a
      host-network pod on the last node listening on 443, which answers
      with the address it was reached from): from a plain pod on each
      node, both families, it sees the pod's own address, never a
      node's, and nothing goes onward from a node;
  P14. by name, an address of the other node's pod range that no pod
      holds (the range's 250th): from a plain pod on each node, both
      families, a proxied name and another are not terminated (no
      connection at all, where a terminated one would be accepted by
      the node), f-l7 accepts nothing, HAProxy sees nothing and nothing
      goes onward: the ipcache holds the ranges as well as the pods.

Never touches the machine's own network (as kind_l7.py). `--delete`
removes the cluster and the web servers.
"""

import argparse
import ipaddress
import json
import pathlib
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_dualstack as dual  # noqa: E402
import kind_l7 as l7  # noqa: E402

PROXY_PORT = 3128
PROXY_NS = "egress"
PROXY_NAME = "squid"

POLICY_TEXT = (
  "endpoints pods\n"
  "@tc_ingress(pods)\n"
  "allow if conntrack(pkt).state in [established, related] and not l7\n"
  "drop if pkt.dst_port == 443 and tls.sni == \"evil.allowed.test\"\n"
  "proxy to squid if pkt.proto == tcp and pkt.dst_port == 443\n")

# P9 and P11: only names under .proxied.test to the proxy.
POLICY_BY_NAME = (
  "endpoints pods\n"
  "@tc_ingress(pods)\n"
  "allow if conntrack(pkt).state in [established, related] and not l7\n"
  "drop if pkt.dst_port == 443 and tls.sni == \"evil.allowed.test\"\n"
  "proxy to squid if pkt.proto == tcp and pkt.dst_port == 443 and "
  "tls.sni ends_with \".proxied.test\"\n")

# P11: the plain pods to www.allowed.test on 443, by the name the
# connection says.
FQDN_TLS = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
  "metadata": {"name": "plain-tls", "namespace": "demo"},
  "spec": {
    "podSelector": {"matchLabels": {"role": "plain"}},
    "tls": {"requireSNIMatch": True},
    "egress": [{"names": ["www.allowed.test"],
                "ports": [{"protocol": "TCP", "port": 443}]}]}}

# P11: the plain pods to DNS and to the server pod on 443.
def to_srv(web2):
  """P11: the plain pods to DNS, the server pod and the second web
  server (`web2`: its addresses) on 443."""
  doc = json.loads(json.dumps(TO_SRV))
  to = doc["spec"]["egress"][1]["to"]
  to.append({"ipBlock": {"cidr": f"{web2[0]}/32"}})
  if web2[1]:
    to.append({"ipBlock": {"cidr": f"{web2[1]}/128"}})
  return doc

TO_SRV = {
  "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
  "metadata": {"name": "plain-to-srv", "namespace": "demo"},
  "spec": {"podSelector": {"matchLabels": {"role": "plain"}},
           "policyTypes": ["Egress"],
           "egress": [
             {"ports": [{"protocol": "UDP", "port": 53},
                        {"protocol": "TCP", "port": 53}]},
             {"to": [{"podSelector": {"matchLabels": {"role": "server"}}}],
              "ports": [{"protocol": "TCP", "port": 443}]}]}}

# P12: the server pod admits the tls pods alone on 443.
SRV_IN = {
  "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
  "metadata": {"name": "srv-in", "namespace": "demo"},
  "spec": {"podSelector": {"matchLabels": {"role": "server"}},
           "policyTypes": ["Ingress"],
           "ingress": [
             {"from": [{"podSelector": {"matchLabels": {"role": "tls"}}}],
              "ports": [{"protocol": "TCP", "port": 443}]}]}}

# P13: a host-network listener on 443 that answers each connection with
# the address it came from.
PEER_SERVER = r"""
import socket, threading
def serve(c, a):
  try:
    c.settimeout(5)
    c.recv(65536)
    c.sendall((a[0].split('%')[0].removeprefix('::ffff:') + '\n').encode())
  finally:
    c.close()
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(('::', 443))
s.listen(64)
while True:
  c, a = s.accept()
  threading.Thread(target=serve, args=(c, a), daemon=True).start()
"""

# P13's client: kind_l7's, printing what the server answered.
PEER_CLIENT = l7.CLIENT.split("try:\n  got = ")[0] + (
  "try:\n"
  "  print('GOT', s.recv(200).decode().strip())\n"
  "except OSError as e:\n"
  "  print('ERR', type(e).__name__)\n")

def peer_pod(node, image):
  """P13's host-network listener on `node`."""
  return {"apiVersion": "v1", "kind": "Pod",
          "metadata": {"name": "peer", "namespace": "demo",
                       "labels": {"role": "peer"}},
          "spec": {"nodeName": node, "hostNetwork": True,
                   "tolerations": [{"operator": "Exists"}],
                   "containers": [{"name": "c", "image": image,
                                   "imagePullPolicy": "Never",
                                   "command": ["python3", "-c",
                                               PEER_SERVER]}]}}

def peer_seen(run, pod, host, family, sni):
  """The address P13's listener says it was reached from, or the
  client's word for what went wrong."""
  ok, out = dual.in_pod(run, pod, "python3", "-c", PEER_CLIENT, host,
                        str(family), sni)
  words = (out or "").split()
  if not ok or len(words) < 2:
    return f"ERROR {out!r}"
  return words[1] if words[0] == "GOT" else " ".join(words)

def node_addresses(run, node):
  """{family: the node's InternalIP of that family}."""
  out = {}
  for a in run.kj("get", "node", node)["status"]["addresses"]:
    if a["type"] == "InternalIP":
      out[6 if ":" in a["address"] else 4] = a["address"]
  return out

def policy_by_destination(w4, w6):
  """P10: only the second web server's addresses to the proxy."""
  dsts = [f"pkt.dst_ip in [{w4}]"]
  if w6:
    dsts.append(f"pkt.dst_ip6 in [{w6}]")
  return ("endpoints pods\n"
          "@tc_ingress(pods)\n"
          "allow if conntrack(pkt).state in [established, related] and "
          "not l7\n"
          "proxy to squid if pkt.proto == tcp and pkt.dst_port == 443 and "
          f"({' or '.join(dsts)})\n")

def with_policy(text):
  """FIREWALL with `text` as its program."""
  doc = json.loads(json.dumps(FIREWALL))
  doc["spec"]["policy"] = text
  return doc

def onward(run):
  """{node: f-l7's connections connected onward there}."""
  out = {}
  for node, p in l7.f_pods(run).items():
    term = l7.fd_l7(run, p["metadata"]["name"]).get("terminated") or {}
    out[node] = term.get("onward") or 0
  return out

FIREWALL = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "proxy-out"},
  "spec": {
    "namespaceSelector": {"matchLabels": {
      "kubernetes.io/metadata.name": "demo"}},
    "podSelector": {"matchLabels": {"role": "plain"}},
    "upstreams": {"squid": {
      "service": {"namespace": PROXY_NS, "name": PROXY_NAME},
      "port": PROXY_PORT}},
    "policy": POLICY_TEXT}}

def haproxy_cfg(web4):
  """HAProxy reading PROXY v2 on PROXY_PORT, both families, logging what
  the header says and sending the bytes on to the web server."""
  return (
    "global\n"
    "  log stdout format raw local0\n"
    "defaults\n"
    "  log global\n"
    "  timeout connect 5s\n"
    "  timeout client 30s\n"
    "  timeout server 30s\n"
    "frontend tls\n"
    f"  bind :::{PROXY_PORT} v4v6 accept-proxy\n"
    "  mode tcp\n"
    "  log-format \"tls src=%[src] sport=%[src_port] dst=%[dst] "
    "dport=%[dst_port] authority=%[fc_pp_authority]\"\n"
    "  default_backend origin\n"
    "backend origin\n"
    "  mode tcp\n"
    f"  server s {web4}:443\n")

def proxy_objects(node, image, web4):
  """The proxy's namespace, configuration, Deployment and Service."""
  labels = {"app": PROXY_NAME}
  return {"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Namespace",
     "metadata": {"name": PROXY_NS}},
    {"apiVersion": "v1", "kind": "ConfigMap",
     "metadata": {"name": "haproxy", "namespace": PROXY_NS},
     "data": {"haproxy.cfg": haproxy_cfg(web4)}},
    {"apiVersion": "apps/v1", "kind": "Deployment",
     "metadata": {"name": PROXY_NAME, "namespace": PROXY_NS},
     "spec": {"replicas": 1, "selector": {"matchLabels": labels},
              "template": {"metadata": {"labels": labels}, "spec": {
                "nodeName": node,
                "tolerations": [{"operator": "Exists"}],
                "containers": [{
                  "name": "haproxy", "image": image,
                  "imagePullPolicy": "Never",
                  "command": ["/usr/sbin/haproxy", "-db", "-f",
                              "/etc/haproxy-test/haproxy.cfg"],
                  "volumeMounts": [{"name": "cfg",
                                    "mountPath": "/etc/haproxy-test"}]}],
                "volumes": [{"name": "cfg",
                             "configMap": {"name": "haproxy"}}]}}}},
    service()]}

def service():
  """The proxy's Service: what the FirewallPolicy names."""
  return {"apiVersion": "v1", "kind": "Service",
          "metadata": {"name": PROXY_NAME, "namespace": PROXY_NS},
          "spec": {"selector": {"app": PROXY_NAME},
                   "ipFamilyPolicy": "PreferDualStack",
                   "ports": [{"name": "proxy", "port": PROXY_PORT,
                              "targetPort": PROXY_PORT,
                              "protocol": "TCP"}]}}

def egress_policy(web):
  """A NetworkPolicy admitting the plain pods to DNS and to the first
  web server alone (P5)."""
  w4, w6 = web["l7-web"]
  to = [{"ipBlock": {"cidr": f"{w4}/32"}}]
  if w6:
    to.append({"ipBlock": {"cidr": f"{w6}/128"}})
  return {
    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
    "metadata": {"name": "plain-out", "namespace": "demo"},
    "spec": {"podSelector": {"matchLabels": {"role": "plain"}},
             "policyTypes": ["Egress"],
             "egress": [
               {"ports": [{"protocol": "UDP", "port": 53},
                          {"protocol": "TCP", "port": 53}]},
               {"to": to, "ports": [{"protocol": "TCP", "port": 443}]}]}}

def haproxy_lines(run):
  """HAProxy's log lines, each as a dict of its fields."""
  out = run.k("logs", "-n", PROXY_NS, f"deploy/{PROXY_NAME}", check=False,
              quiet=True)
  rows = []
  for line in out.splitlines():
    words = line.split()
    if not words or words[0] != "tls":
      continue
    rows.append(dict(w.split("=", 1) for w in words[1:] if "=" in w))
  return rows

def seen(lines, src, dst, name):
  """Whether HAProxy logged a connection from `src` to `dst`:443 naming
  `name`."""
  return any(r.get("src") == src and r.get("dst") == dst
             and r.get("dport") == "443" and r.get("authority") == name
             for r in lines)

def proxy_state(run):
  """{node: FirewallPolicy proxy-out's state on it} (kind_l7's words)."""
  return {n: l7.firewall_state(d, "proxy-out")
          for n, d in l7.agent_status(run).items()}

def partial_reason(run):
  """{node: why proxy-out is not wholly in force there}."""
  out = {}
  for n, d in l7.agent_status(run).items():
    for r in (d.get("firewall") or {}).get("refused") or ():
      if r.get("name") == "proxy-out":
        out[n] = r.get("reason", "")
  return out

def scenario(run, results, docker, web, nodes, has6, proxy_image):
  """P1-P8."""
  fams = (4, 6) if has6 else (4,)
  plains = [f"plain-{i}" for i in range(len(nodes))]
  addrs = dual.pod_ips(run, "demo", "role=plain")
  tls_addrs = dual.pod_ips(run, "demo", "role=tls")
  w4, w6 = web["l7-web"]
  dst = {4: w4, 6: w6}

  run.k("apply", "-f", "-", stdin=json.dumps(FIREWALL))
  base.wait("proxy-out decided on every node", lambda: all(
    l7.settled(s) for s in proxy_state(run).values()), timeout=300,
    every=3)
  time.sleep(3)
  states = proxy_state(run)
  why = partial_reason(run)
  cases = []
  for pod in plains:
    cases.append((f"{pod} IPv4 www", l7.hello(
      run, pod, "www.allowed.test", 4, "www.allowed.test"), "RST"))
  cases.append(("tls-0 IPv4 www", l7.hello(
    run, "tls-0", "www.allowed.test", 4, "www.allowed.test"), "OK"))
  name = ("P1. no Service yet: PARTIAL on every node, the selected pods' "
          "443 reset, another pod untouched")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (
    ok and len(states) >= 2
    and all(s == "partial" for s in states.values())
    and all("does not exist" in w for w in why.values()),
    f"states {states}; reasons {why}; {detail}")

  run.k("apply", "-f", "-", stdin=json.dumps(
    proxy_objects(nodes[-1], proxy_image, w4)))
  base.wait("the proxy", lambda: dual.pod_ips(
    run, PROXY_NS, f"app={PROXY_NAME}"), timeout=300)
  base.wait("proxy-out in force on every node", lambda: all(
    s == "enforced" for s in proxy_state(run).values()), timeout=300,
    every=3)
  time.sleep(3)
  svc = run.kj("get", "service", "-n", PROXY_NS, PROXY_NAME)
  cluster_ip = svc["spec"].get("clusterIP", "")
  cases = []
  for pod in plains:
    for f in fams:
      cases.append((f"{pod} IPv{f} www", l7.hello(
        run, pod, "www.allowed.test", f, "www.allowed.test"), "OK"))
  time.sleep(1)
  logged = haproxy_lines(run)
  missing = [(pod, f) for pod in plains for f in fams
             if not seen(logged, addrs[pod][str(f)], dst[f],
                         "www.allowed.test")]
  name = ("P2. handed to HAProxy from both nodes, both families: the "
          "pod's address, the original destination and the name in PROXY "
          "v2")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (ok and not missing and bool(cluster_ip),
                   f"Service {PROXY_NS}/{PROXY_NAME} at {cluster_ip}; "
                   f"not in HAProxy's log {missing}; {detail}; "
                   f"log {logged[-4:]}")

  cases = []
  for pod in plains:
    for f in fams:
      cases.append((f"{pod} IPv{f} evil", l7.hello(
        run, pod, "www.allowed.test", f, "evil.allowed.test"), "RST"))
  time.sleep(1)
  evil = [r for r in haproxy_lines(run)
          if r.get("authority") == "evil.allowed.test"]
  name = "P3. the drop by name above the proxy resets, HAProxy never sees it"
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (ok and not evil, f"HAProxy saw {evil}; {detail}")

  before = len(haproxy_lines(run))
  cases = []
  for i in range(len(nodes)):
    for f in fams:
      cases.append((f"tls-{i} IPv{f} www", l7.hello(
        run, f"tls-{i}", "www.allowed.test", f, "www.allowed.test"), "OK"))
  time.sleep(1)
  mine = {a for p in tls_addrs.values() for k, a in p.items() if k != "node"}
  theirs = [r for r in haproxy_lines(run)[before:] if r.get("src") in mine]
  name = "P4. a pod the policy does not select is not terminated"
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (ok and not theirs, f"HAProxy saw {theirs}; {detail}")

  l7.apply_and_wait(run, egress_policy(web), "plain-out in force")
  w2 = web["l7-web2"]
  before = len(haproxy_lines(run))
  cases = []
  for f in fams:
    cases += [
      (f"plain-0 IPv{f} www", l7.hello(run, "plain-0", "www.allowed.test",
                                       f, "www.allowed.test"), "OK"),
      (f"plain-0 IPv{f} -> web2", l7.hello(
        run, "plain-0", w2[0] if f == 4 else w2[1], f, "www.allowed.test"),
       "NOCONN"),
    ]
  time.sleep(1)
  after = haproxy_lines(run)[before:]
  to_web2 = [r for r in after if r.get("dst") in w2]
  name = ("P5. NetworkPolicy decides first: the admitted destination is "
          "proxied, another refused before termination")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (ok and not to_web2 and bool(after),
                   f"HAProxy saw web2 {to_web2}; {detail}")
  run.k("delete", "networkpolicy", "-n", "demo", "plain-out")
  time.sleep(5)

  pid = subprocess.run([docker, "exec", nodes[0], "pgrep", "-x", "f-l7"],
                       capture_output=True, text=True,
                       check=False).stdout.split()
  if pid:
    subprocess.run([docker, "exec", nodes[0], "kill", pid[0]], check=False)
  time.sleep(2)
  back = base.wait("f-l7 back", lambda: l7.f_l7_status(
    run, docker, nodes[0]).get("Seccomp", "").strip() == "2", timeout=120)
  time.sleep(3)
  before = len(haproxy_lines(run))
  cases = [("plain-0 IPv4 www", l7.hello(run, "plain-0", "www.allowed.test",
                                         4, "www.allowed.test"), "OK")]
  time.sleep(1)
  again = seen(haproxy_lines(run)[before:], addrs["plain-0"]["4"], w4,
               "www.allowed.test")
  name = "P6. f-l7 killed comes back and hands connections over again"
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (ok and bool(pid) and bool(back) and again,
                   f"killed pid {pid}; proxied again {again}; {detail}")

  procs, held = {}, {}
  for node, p in l7.f_pods(run).items():
    s = l7.f_l7_status(run, docker, node)
    procs[node] = {k: s.get(k, "").strip()
                   for k in ("Uid", "CapEff", "NoNewPrivs", "Seccomp")}
    held[node] = (l7.fd_l7(run, p["metadata"]["name"]).get("handoff")
                  or {}).get("proxy") or {}
  ds = run.kj("get", "daemonset", "-n", "kube-system", "f")
  got_sc = {c["name"]: c.get("securityContext") for c in
            ds["spec"]["template"]["spec"]["containers"]}
  want = {}
  for doc in l7.render.render(l7.render.Settings(image="x", l7=True)):
    if doc.get("kind") == "DaemonSet":
      want = {c["name"]: c.get("securityContext") for c in
              doc["spec"]["template"]["spec"]["containers"]}
  results["P7. no privilege grew: f-l7 runs with nothing, the containers "
          "are the chart's, fd holds the listeners"] = (
    len(procs) >= 2
    and all(v["CapEff"] == "0000000000000000" and v["NoNewPrivs"] == "1"
            and v["Seccomp"] == "2" and v["Uid"].startswith("65532")
            for v in procs.values())
    and got_sc == want
    and all(h.get("listeners4") and h.get("sk_lookup") and h.get("routes")
            and h.get("terminate_mark") == 0x2000 for h in held.values()),
    f"f-l7 {procs}; fd terminate {held}; securityContexts match "
    f"{got_sc == want}")

  pod_a = l7.f_pods(run)[nodes[0]]["metadata"]["name"]
  dropped = [d for d in l7.agent_json(run, pod_a, "drops")
             if d.get("hook") == "l7" and d.get("firewall")
             and d["firewall"].get("policy") == "proxy-out"]
  lines = [l7.kdrops.format_drop(dict(d, node=nodes[0])) for d in dropped]
  # The drop by name names its rule; P1's resets, while the upstream did
  # not resolve, name the `proxy to` they stood in for.
  evil = [ln for ln in lines if "name evil.allowed.test" in ln]
  reset = [ln for ln in lines if "name www.allowed.test" in ln]
  results["P8. drops name the FirewallPolicy and its rule: the drop by "
          "name, and P1's resets the proxy to"] = (
    bool(evil) and bool(reset)
    and all("FirewallPolicy proxy-out rule 1 (drop if" in ln for ln in evil)
    and all("FirewallPolicy proxy-out rule 2 (proxy to squid" in ln
            for ln in reset),
    f"lines {evil[:1] + reset[:1]}")

def by_name_scenario(run, results, web, nodes, has6, image):
  """P9-P14."""
  fams = (4, 6) if has6 else (4,)
  plains = [f"plain-{i}" for i in range(len(nodes))]
  addrs = dual.pod_ips(run, "demo", "role=plain")
  w4, w6 = web["l7-web"]
  dst = {4: w4, 6: w6}

  l7.apply_and_wait(run, with_policy(POLICY_BY_NAME),
                    "proxy-out by name in force")
  base.wait("proxy-out by name enforced on every node", lambda: all(
    s == "enforced" for s in proxy_state(run).values()), timeout=300,
    every=3)
  before_log = len(haproxy_lines(run))
  before = onward(run)
  cases = []
  for pod in plains:
    for f in fams:
      cases += [
        (f"{pod} IPv{f} proxied name", l7.hello(
          run, pod, "www.allowed.test", f, "www.proxied.test"), "OK"),
        (f"{pod} IPv{f} other name", l7.hello(
          run, pod, "www.allowed.test", f, "www.allowed.test"), "OK"),
        (f"{pod} IPv{f} evil", l7.hello(
          run, pod, "www.allowed.test", f, "evil.allowed.test"), "RST"),
      ]
  cases.append(("plain-0 -> srv by name", l7.hello(
    run, "plain-0", "in.allowed.test", 4, "in.allowed.test"), "OK"))
  time.sleep(1)
  logged = haproxy_lines(run)[before_log:]
  after = onward(run)
  missing = [(pod, f) for pod in plains for f in fams
             if not seen(logged, addrs[pod][str(f)], dst[f],
                         "www.proxied.test")]
  leaked = [r for r in logged if r.get("authority") in (
    "www.allowed.test", "evil.allowed.test", "in.allowed.test")]
  grew = {n: after.get(n, 0) - before.get(n, 0) for n in after}
  name = ("P9. by name: the proxied name through HAProxy, the rest onward "
          "from the node, the drop above it still a reset")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (
    ok and not missing and not leaked
    and all(grew.get(n, 0) >= len(fams) for n in nodes),
    f"not in HAProxy's log {missing}; HAProxy saw others {leaked}; "
    f"onward per node {grew}; {detail}")

  w2 = web["l7-web2"]
  l7.apply_and_wait(run, with_policy(policy_by_destination(*w2)),
                    "proxy-out by destination in force")
  base.wait("proxy-out by destination enforced on every node", lambda: all(
    s == "enforced" for s in proxy_state(run).values()), timeout=300,
    every=3)
  before_log = len(haproxy_lines(run))
  before = onward(run)
  cases = []
  for pod in plains:
    for f in fams:
      cases += [
        (f"{pod} IPv{f} -> web2", l7.hello(
          run, pod, w2[0] if f == 4 else w2[1], f, "www.allowed.test"),
         "OK"),
        (f"{pod} IPv{f} -> web", l7.hello(
          run, pod, "www.allowed.test", f, "www.allowed.test"), "OK"),
      ]
  time.sleep(1)
  logged = haproxy_lines(run)[before_log:]
  after = onward(run)
  to_web2 = [(pod, f) for pod in plains for f in fams
             if not any(r.get("src") == addrs[pod][str(f)]
                        and r.get("dst") == (w2[0] if f == 4 else w2[1])
                        for r in logged)]
  to_web = [r for r in logged if r.get("dst") in (w4, w6)]
  grew = {n: after.get(n, 0) - before.get(n, 0) for n in after}
  name = ("P10. by destination: the named server through HAProxy, the "
          "other not terminated")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (
    ok and not to_web2 and not to_web
    and all(v == 0 for v in grew.values()),
    f"web2 not in HAProxy's log {to_web2}; HAProxy saw web {to_web}; "
    f"onward per node {grew}; {detail}")

  l7.apply_and_wait(run, FQDN_TLS, "plain-tls in force")
  l7.apply_and_wait(run, to_srv(w2), "plain-to-srv in force")
  l7.apply_and_wait(run, with_policy(POLICY_BY_NAME),
                    "proxy-out by name beside tls in force")
  base.wait("proxy-out enforced beside tls on every node", lambda: all(
    s == "enforced" for s in proxy_state(run).values()), timeout=300,
    every=3)
  before_log = len(haproxy_lines(run))
  before = onward(run)
  cases = []
  for pod in plains:
    for f in fams:
      cases += [
        (f"{pod} IPv{f} proxied name", l7.hello(
          run, pod, "www.allowed.test", f, "www.proxied.test"), "OK"),
        (f"{pod} IPv{f} the FQDNPolicy's name", l7.hello(
          run, pod, "www.allowed.test", f, "www.allowed.test"), "OK"),
        (f"{pod} IPv{f} another name", l7.hello(
          run, pod, "www.allowed.test", f, "other.allowed.test"), "RST"),
        (f"{pod} IPv{f} -> web2, the NetworkPolicy's", l7.hello(
          run, pod, w2[0] if f == 4 else w2[1], f, "other.allowed.test"),
         "OK"),
        (f"{pod} IPv{f} -> srv, a pod", l7.hello(
          run, pod, "in.allowed.test", f, "other.allowed.test"), "OK"),
      ]
  time.sleep(1)
  logged = haproxy_lines(run)[before_log:]
  after = onward(run)
  missing = [(pod, f) for pod in plains for f in fams
             if not seen(logged, addrs[pod][str(f)], dst[f],
                         "www.proxied.test")]
  leaked = [r for r in logged if r.get("authority") != "www.proxied.test"]
  grew = {n: after.get(n, 0) - before.get(n, 0) for n in after}
  name = ("P11. beside an FQDNPolicy's tls: the proxy first, then the "
          "FQDNPolicy's names decide the rest")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (
    ok and not missing and not leaked
    and all(grew.get(n, 0) >= 2 * len(fams) for n in nodes),
    f"not in HAProxy's log {missing}; HAProxy saw others {leaked}; "
    f"onward per node {grew}; {detail}")
  run.k("delete", "fqdnpolicy", "-n", "demo", "plain-tls", check=False)
  run.k("delete", "networkpolicy", "-n", "demo", "plain-to-srv",
        check=False)
  time.sleep(5)

  # P12: the server pod's policy refuses the plain pods. Neither a name
  # the rule leaves alone nor one it would proxy opens it: the
  # connection is not terminated (the server is a pod), and is refused
  # as without the FirewallPolicy.
  l7.apply_and_wait(run, SRV_IN, "srv-in in force")
  before_log = len(haproxy_lines(run))
  before = onward(run)
  cases = []
  for pod in plains:
    for f in fams:
      cases += [
        (f"{pod} IPv{f} -> srv, another name", l7.hello(
          run, pod, "in.allowed.test", f, "in.allowed.test"), "NOCONN"),
        (f"{pod} IPv{f} -> srv, a proxied name", l7.hello(
          run, pod, "in.allowed.test", f, "www.proxied.test"), "NOCONN"),
      ]
  for f in fams:
    cases.append((f"tls-0 IPv{f} -> srv", l7.hello(
      run, "tls-0", "in.allowed.test", f, "in.allowed.test"), "OK"))
  time.sleep(1)
  logged = haproxy_lines(run)[before_log:]
  after = onward(run)
  grew = {n: after.get(n, 0) - before.get(n, 0) for n in after}
  name = ("P12. by name, a pod whose NetworkPolicy refuses the client is "
          "not opened by a name the rule does not proxy, nor by one it does")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (ok and not logged and all(v == 0 for v in grew.values()),
                   f"HAProxy saw {logged}; onward per node {grew}; {detail}")
  run.k("delete", "networkpolicy", "-n", "demo", "srv-in", check=False)

  # P13: a node's own address on the rule's port keeps the pod's address.
  run.k("apply", "-f", "-", stdin=json.dumps(peer_pod(nodes[-1], image)))
  base.wait("the host-network listener", lambda: run.kj(
    "get", "pod", "-n", "demo", "peer")["status"].get("phase") ==
    "Running", timeout=180)
  time.sleep(3)
  target = node_addresses(run, nodes[-1])
  before = onward(run)
  answered, bad = {}, []
  for pod in plains:
    for f in fams:
      if f not in target:
        continue
      got = peer_seen(run, pod, target[f], f, "x.allowed.test")
      answered[f"{pod} IPv{f}"] = got
      if got != addrs[pod][str(f)]:
        bad.append((pod, f, got))
  after = onward(run)
  grew = {n: after.get(n, 0) - before.get(n, 0) for n in after}
  results["P13. by name, a node's own address on the rule's port sees the "
          "pod's own address, never a node's"] = (
    bool(answered) and not bad and all(v == 0 for v in grew.values()),
    f"node {nodes[-1]} at {target}; seen {answered}; wrong {bad}; onward "
    f"per node {grew}")
  run.k("delete", "pod", "-n", "demo", "peer", "--wait=false", check=False)

  # P14: an address of a pod range no pod holds is the cluster's too.
  unused = unused_pod_addresses(run, nodes)
  before_log = len(haproxy_lines(run))
  before, taken = onward(run), accepted(run)
  cases = []
  for i, pod in enumerate(plains):
    # The other node's range: across the nodes.
    far = unused.get(nodes[(i + 1) % len(nodes)], {})
    for f in fams:
      if f not in far:
        continue
      for sni in ("www.proxied.test", "www.allowed.test"):
        cases.append((f"{pod} IPv{f} -> {far[f]} {sni}", l7.hello(
          run, pod, far[f], f, sni), "NOCONN"))
  time.sleep(1)
  logged = haproxy_lines(run)[before_log:]
  after, took = onward(run), accepted(run)
  grew = {n: after.get(n, 0) - before.get(n, 0) for n in after}
  more = {n: took.get(n, 0) - taken.get(n, 0) for n in took}
  name = ("P14. by name, an address of a pod range no pod holds is not "
          "terminated, by either name")
  l7.judge(results, name, cases)
  ok, detail = results[name]
  results[name] = (
    ok and bool(cases) and not logged
    and all(v == 0 for v in grew.values())
    and all(v == 0 for v in more.values()),
    f"HAProxy saw {logged}; onward per node {grew}; accepted per node "
    f"{more}; {detail}")

def unused_pod_addresses(run, nodes):
  """{node: {family: an address of its pod range no pod holds}}: the
  range's 250th address (::fa), which no pod of this cluster has."""
  out = {}
  for item in run.kj("get", "nodes")["items"]:
    name = item["metadata"]["name"]
    if name not in nodes:
      continue
    out[name] = unused_of(item["spec"].get("podCIDRs") or ())
  return out

def unused_of(cidrs):
  """{family: each range's 250th address}."""
  out = {}
  for cidr in cidrs:
    net = ipaddress.ip_network(cidr)
    out[net.version] = str(net.network_address + 250)
  return out

def accepted(run):
  """{node: the connections f-l7 terminated there}."""
  out = {}
  for node, p in l7.f_pods(run).items():
    term = l7.fd_l7(run, p["metadata"]["name"]).get("terminated") or {}
    out[node] = term.get("accepted") or 0
  return out

def main():
  """Create or reuse the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-l7-proxy")
  ap.add_argument("--image", default="docker.io/library/f:l7-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:l7-dev")
  ap.add_argument("--proxy-image", required=True,
                  help="an image with Debian's haproxy at /usr/sbin, "
                  "already in docker (loaded into the cluster)")
  ap.add_argument("--encryption", choices=("none", "wireguard"),
                  default="none")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the web servers at the end")
  ap.add_argument("--docker", default="docker")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  compiler = args.compiler_image.split("/")[-1]
  try:
    if not args.reuse:
      # As kind_l7.py: the tunnel runs without kube-proxy.
      no_proxy = args.routing == "tunnel"
      (work / "kind.yaml").write_text(dual.kind_config(
        None, no_kube_proxy=no_proxy))
      run.sh(args.kind, "create", "cluster", "--name", args.name,
             "--config", work / "kind.yaml", "--kubeconfig",
             work / "kubeconfig")
      run.sh(args.kind, "load", "docker-image", "--name", args.name,
             args.image.split("/")[-1], compiler,
             args.proxy_image.split("/")[-1])
      api = ""
      if no_proxy:
        cp = next(n for n in run.kj("get", "nodes")["items"]
                  if n["metadata"]["name"].endswith("-control-plane"))
        api = next(a["address"] for a in cp["status"]["addresses"]
                   if a["type"] == "InternalIP" and ":" not in a["address"])
      run.k("apply", "-f", "-", stdin=l7.manifest(args, api))
    nodes = sorted(n["metadata"]["name"] for n in
                   run.kj("get", "nodes")["items"])
    base.wait("every node Ready", lambda: all(
      any(c["type"] == "Ready" and c["status"] == "True"
          for c in n["status"]["conditions"])
      for n in run.kj("get", "nodes")["items"]), timeout=300)
    run.k("apply", "-f", "-",
          stdin=json.dumps(l7.workloads(nodes, args.compiler_image)))
    base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 5,
              timeout=300)
    srv = dual.pod_ips(run, "demo", "role=server")["srv"]
    web = l7.web_servers(run, args.docker, compiler,
                         l7.web_names(args.name))
    has6 = bool(web["l7-web"][1]) and "6" in srv
    l7.corefile(run, web, (srv.get("4"), srv.get("6")))
    scenario(run, results, args.docker, web, nodes, has6,
             args.proxy_image.split("/")[-1])
    by_name_scenario(run, results, web, nodes, has6, args.compiler_image)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      for name in l7.web_names(args.name).values():
        subprocess.run([args.docker, "rm", "-f", name],
                       capture_output=True, check=False)
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == 14
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
