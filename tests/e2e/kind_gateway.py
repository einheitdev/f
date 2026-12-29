#!/usr/bin/env python3
"""Gateway API TLS passthrough (`TLSRoute`) served by f itself, on kind.

docs/kubernetes.md, "Gateway API: TLS passthrough". Creates a dual-stack
kind cluster of two nodes with f as `kubectl f install --l7` renders it
(NodePorts and LoadBalancer addresses f's own, `--routing` as asked), a
default LoadBalancerPool at the top of kind's network, the Gateway API's
standard CRDs (`--gateway-api`, from its release), and:

  * the GatewayClass `f` (controllerName f.einheit.dev/gateway) and the
    Gateway `gw/gw` with one listener, `tls`: TLS, Passthrough, port
    443, routes from every namespace;
  * TLS servers (Python's ssl, a certificate for *.example.test) that
    answer with their own name, the name the ClientHello asked for and
    the peer's address: `gw/one` (two replicas, one per node),
    `gw/two`, and `far/far` in another namespace;
  * TLSRoutes: `one.example.test` to one, `two.example.test` to two,
    `*.wild.example.test` to two, `split.example.test` to one (weight
    3) and two (weight 1), `far.example.test` to far/far.

A client outside the cluster (a container on kind's network, which is
no node) and a pod on each node connect to the Gateway's addresses with
a name, and check:

  G1. the GatewayClass is accepted; the Gateway is accepted and
      programmed with an address of each family from the pool, its
      listener says 5 routes; every route is accepted, and all but the
      one to far/far resolve their references;
  G2. from outside, both families: one.example.test reaches one and
      two.example.test reaches two, the TLS session the backend's own
      (its certificate, the name it was asked) and the bytes unchanged;
  G3. a wildcard: x.wild.example.test and a.b.wild.example.test reach
      two; wild.example.test itself is reset;
  G4. a name no route takes (other.example.org) and a ClientHello with
      no name are reset within a second, never held;
  G5. split.example.test over 60 connections: one and two in about 3:1
      (one between 33 and 54);
  G6. far.example.test: without a ReferenceGrant the route's
      ResolvedRefs is False (RefNotPermitted) and the connection is
      reset; with one in `far` it resolves and reaches far/far;
  G7. from a pod on each node, both families: one.example.test reaches
      one through the Gateway's address;
  G8. every node serves it: an EndpointSlice of each family for the
      Gateway's Service, ready, at the listener's node port; fd says
      f-l7 listens on it; the backend sees a node's address, never the
      client's;
  G9. a second Gateway, `gw/static`, asks `spec.addresses` as the
      conformance suite's GatewayStaticAddresses does: with a Hostname
      address it is `Accepted: False`, `UnsupportedAddress`, and has no
      Service; with an IPv4 address outside the pool asked first it is
      accepted and `Programmed: False`, `AddressNotUsable`; asking the
      address `gw/gw` holds, `AddressNotUsable` again, and `gw/gw`
      keeps it;
  G10. asking a free address of each family from the pool (and another
      by `spec.infrastructure`'s `f.einheit.dev/lb-address`, which
      spec.addresses overrides), it is programmed with those two
      addresses alone, and from outside one.example.test reaches one
      through each.
  G11. fd restarted on every node under steady load from outside
      (tests/system/l7/gw_load.py: one connection after another to
      each node's own address at the listener's node port, both
      families, and one held open to each, a byte echoed every quarter
      second): not one connection refused or reset, each held one
      carries bytes throughout. How long fd was away and the longest a
      connection waited are said.
  G12. the same run, to the Gateway's addresses: the same, through the
      Services translation, whose endpoints are the nodes' slices.

Never touches the machine's own network: the cluster and the client are
containers on kind's network. `--delete` removes them.
"""

import argparse
import ipaddress
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_dualstack as dual  # noqa: E402
import kind_lbpool as lbp  # noqa: E402

REPO = base.REPO
sys.path.insert(0, str(REPO / "kubectl-f"))
from kubectl_f import render  # noqa: E402

GATEWAY_API = "1.7.0"
CONTROLLER = "f.einheit.dev/gateway"
GW_NS = "gw"
FAR_NS = "far"
CHECKS = 12
# G11: the load generator (also the gateway suite's), and how long it
# runs: past fd's restart on every node and the routes sent again.
LOAD = REPO / "tests" / "system" / "l7" / "gw_load.py"
RESTART_LOAD_S = 60
RESTART_AFTER_S = 5
# Between one connection and the next of a target: a steady load of
# about 20 a second each, not a flood (unpaced, about 1,100 a second
# in all through two kind nodes stalled held connections with fd left
# alone).
RESTART_PAUSE_S = 0.05
LB_ADDRESS = "f.einheit.dev/lb-address"

# The backend: TLS on 8443, both families; for each connection its own
# name, the SNI it was asked for, and the peer's address, then close.
# A connection that says `hold` first has every later read echoed
# until it says `end` (G11's held connections).
SERVER = r"""
import os, socket, ssl, threading
NAME = os.environ["NAME"]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
asked = {}
def sni(sock, name, _ctx):
  asked[id(sock)] = name
ctx.sni_callback = sni
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 8443))
s.listen(256)
def one(c, peer):
  try:
    t = ctx.wrap_socket(c, server_side=True)
    t.settimeout(5)
    data = t.recv(64)
    if data == b"hold":
      t.settimeout(30)
      while True:
        d = t.recv(64)
        if not d or d.endswith(b"end"):
          break
        t.sendall(d)
      data = b"held"
    name = asked.pop(id(t), None) or asked.pop(id(c), None)
    host = peer[0].removeprefix("::ffff:")
    t.sendall(f"{NAME} {name} {host} {data.decode(errors='replace')}\n"
              .encode())
    t.close()
  except Exception:
    c.close()
while True:
  c, peer = s.accept()
  threading.Thread(target=one, args=(c, peer), daemon=True).start()
"""

# The client: argv address, port, name ("-" for none); prints one word
# and what the backend said: OK <name> <sni> <peer> <echo>, or RST, EOF,
# TIMEOUT, ERR, with the seconds it took last.
CLIENT = r"""
import socket, ssl, sys, time
addr, port, name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
t0 = time.monotonic()
s = socket.socket(fam, socket.SOCK_STREAM)
s.settimeout(8)
try:
  s.connect((addr, port))
  t = ctx.wrap_socket(s, server_hostname=None if name == "-" else name)
  t.sendall(b"ping")
  got = t.recv(4096).decode().strip()
  cert = t.getpeercert(binary_form=True) or b""
  print("OK", got, len(cert), round(time.monotonic() - t0, 3))
except ConnectionResetError:
  print("RST", round(time.monotonic() - t0, 3))
except (ssl.SSLEOFError, ssl.SSLZeroReturnError, EOFError):
  print("EOF", round(time.monotonic() - t0, 3))
except socket.timeout:
  print("TIMEOUT", round(time.monotonic() - t0, 3))
except Exception as exc:
  print("ERR", type(exc).__name__, round(time.monotonic() - t0, 3))
"""

def manifest(args, api_host=""):
  """f as `kubectl f install --l7` renders it, NodePorts and
  LoadBalancer addresses its own."""
  config = {"nodeports": "1"}
  if api_host:
    config.update({"api-host": api_host, "api-port": "6443"})
  if args.routing != "native":
    config["routing"] = args.routing
  settings = render.Settings(config=config, image=args.image,
                             compiler_image=args.compiler_image, l7=True)
  return render.to_yaml(with_images(render.render(settings), {
    "fd": getattr(args, "fd_image", ""),
    "l7": getattr(args, "l7_image", "")}))

def with_images(objects, images):
  """`objects` with the containers named in `images` given that image
  (an empty one left as it is): an fd and an f-l7 of other builds,
  for a mix of versions in one pod."""
  for o in objects:
    if o.get("kind") != "DaemonSet":
      continue
    for c in o["spec"]["template"]["spec"].get("containers") or []:
      if images.get(c.get("name")):
        c["image"] = images[c["name"]]
  return objects

def crds(work):
  """The Gateway API's standard CRDs, fetched once into `work`."""
  path = work / f"gateway-api-{GATEWAY_API}.yaml"
  if not path.exists():
    url = ("https://github.com/kubernetes-sigs/gateway-api/releases/"
           f"download/v{GATEWAY_API}/standard-install.yaml")
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310
      path.write_bytes(r.read())
  return path

def certificate(work):
  """A self-signed certificate for *.example.test: (crt, key)."""
  crt, key = work / "tls.crt", work / "tls.key"
  if not crt.exists():
    subprocess.run(
      ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days",
       "30", "-keyout", str(key), "-out", str(crt), "-subj",
       "/CN=example.test", "-addext",
       "subjectAltName=DNS:*.example.test,DNS:*.wild.example.test"],
      check=True, capture_output=True)
  return crt, key

def backend(ns, name, image, replicas=1):
  """A TLS server Deployment and its Service on 443."""
  labels = {"app": name}
  return [
    {"apiVersion": "apps/v1", "kind": "Deployment",
     "metadata": {"name": name, "namespace": ns},
     "spec": {"replicas": replicas, "selector": {"matchLabels": labels},
              "template": {"metadata": {"labels": labels}, "spec": {
                "topologySpreadConstraints": [{
                  "maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
                  "whenUnsatisfiable": "DoNotSchedule",
                  "labelSelector": {"matchLabels": labels}}],
                "tolerations": [{"operator": "Exists"}],
                "containers": [{
                  "name": "c", "image": image, "imagePullPolicy": "Never",
                  "command": ["python3", "-c", SERVER],
                  "env": [{"name": "NAME", "value": name}],
                  "readinessProbe": {"tcpSocket": {"port": 8443},
                                     "periodSeconds": 2},
                  "volumeMounts": [{"name": "tls", "mountPath": "/tls"}]}],
                "volumes": [{"name": "tls",
                             "secret": {"secretName": "tls"}}]}}}},
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": name, "namespace": ns},
     "spec": {"selector": labels, "ipFamilyPolicy": "PreferDualStack",
              "ports": [{"name": "tls", "port": 443,
                         "targetPort": 8443}]}}]

def gateway_objects():
  """The GatewayClass, the Gateway and its routes."""
  gw = "gateway.networking.k8s.io/v1"

  def route(name, hosts, refs):
    return {"apiVersion": gw, "kind": "TLSRoute",
            "metadata": {"name": name, "namespace": GW_NS},
            "spec": {"parentRefs": [{"name": "gw"}], "hostnames": hosts,
                     "rules": [{"backendRefs": refs}]}}
  return [
    {"apiVersion": gw, "kind": "GatewayClass", "metadata": {"name": "f"},
     "spec": {"controllerName": CONTROLLER}},
    {"apiVersion": gw, "kind": "Gateway",
     "metadata": {"name": "gw", "namespace": GW_NS},
     "spec": {"gatewayClassName": "f", "listeners": [{
       "name": "tls", "port": 443, "protocol": "TLS",
       "tls": {"mode": "Passthrough"},
       "allowedRoutes": {"namespaces": {"from": "All"}}}]}},
    route("one", ["one.example.test"], [{"name": "one", "port": 443}]),
    route("two", ["two.example.test"], [{"name": "two", "port": 443}]),
    route("wild", ["*.wild.example.test"], [{"name": "two", "port": 443}]),
    route("split", ["split.example.test"],
          [{"name": "one", "port": 443, "weight": 3},
           {"name": "two", "port": 443, "weight": 1}]),
    route("far", ["far.example.test"],
          [{"name": "far", "namespace": FAR_NS, "port": 443}]),
  ]

def static_gateway(addresses, annotations=None):
  """`gw/static`: one TLS passthrough listener, `spec.addresses` as
  given ([(type or None, value)]), `spec.infrastructure.annotations`."""
  spec = {"gatewayClassName": "f",
          "addresses": [dict({"value": v}, **({"type": t} if t else {}))
                        for t, v in addresses],
          "listeners": [{"name": "tls", "port": 443, "protocol": "TLS",
                         "tls": {"mode": "Passthrough"}}]}
  if annotations:
    spec["infrastructure"] = {"annotations": annotations}
  return {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
          "metadata": {"name": "static", "namespace": GW_NS},
          "spec": spec}

STATIC_ROUTE = {
  "apiVersion": "gateway.networking.k8s.io/v1", "kind": "TLSRoute",
  "metadata": {"name": "static", "namespace": GW_NS},
  "spec": {"parentRefs": [{"name": "static"}],
           "hostnames": ["one.example.test"],
           "rules": [{"backendRefs": [{"name": "one", "port": 443}]}]}}

def static_addresses(ends):
  """From kind_lbpool's pool ends ({4: (first, last), 6: ...}): (an
  IPv4 address below the pool, the pool's last IPv4 and IPv6, the
  IPv4 before the last). The Gateways asking none get the first free
  ones, from the bottom."""
  v4, v6 = ends[4], ends[6]
  return (str(v4[0] - 1), str(v4[1]), str(v6[1]), str(v4[1] - 1))

def latest(gw, kind):
  """The Gateway's condition of `kind` if it is of its generation."""
  c = cond((gw.get("status") or {}).get("conditions"), kind)
  gen = (gw.get("metadata") or {}).get("generation")
  return c if c.get("observedGeneration") == gen else {}

GRANT = {"apiVersion": "gateway.networking.k8s.io/v1",
         "kind": "ReferenceGrant",
         "metadata": {"name": "from-gw", "namespace": FAR_NS},
         "spec": {"from": [{"group": "gateway.networking.k8s.io",
                            "kind": "TLSRoute", "namespace": GW_NS}],
                  "to": [{"group": "", "kind": "Service"}]}}

def clients(nodes, image):
  """A client pod on each node."""
  return [{"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": f"client-{i}", "namespace": GW_NS,
                        "labels": {"role": "client"}},
           "spec": {"nodeName": n, "tolerations": [{"operator": "Exists"}],
                    "containers": [{"name": "c", "image": image,
                                    "imagePullPolicy": "Never",
                                    "command": ["sleep", "infinity"]}]}}
          for i, n in enumerate(nodes)]

def parse(out):
  """A client's line: (word, [fields])."""
  words = (out or "").split()
  if not words:
    return ("ERR", [])
  return (words[0], words[1:])

class World:
  """The cluster, the outside client and what they say."""

  def __init__(self, run, args, outside):
    self.run = run
    self.args = args
    self.outside = outside

  def from_outside(self, addr, name):
    r = subprocess.run([self.args.docker, "exec", self.outside, "python3",
                        "-c", CLIENT, addr, "443", name],
                       capture_output=True, text=True, check=False)
    return parse(r.stdout)

  def from_pod(self, pod, addr, name):
    r = subprocess.run([self.run.kubectl, "exec", "-n", GW_NS, pod, "--",
                        "python3", "-c", CLIENT, addr, "443", name],
                       capture_output=True, text=True, env=self.run.env(),
                       check=False)
    return parse(r.stdout)

  def gateway(self, name="gw"):
    r = subprocess.run([self.run.kubectl, "get", "gateway", "-n", GW_NS,
                        name, "-o", "json"], capture_output=True, text=True,
                       env=self.run.env(), check=False)
    return json.loads(r.stdout) if r.returncode == 0 else {}

  def gateway_services(self, name):
    """The Services f made for Gateway `gw/<name>`."""
    return [s for s in self.run.kj("get", "svc", "-n", GW_NS)["items"]
            if s["metadata"].get("labels", {}).get(
              "f.einheit.dev/gateway") == name]

  def routes(self):
    return {r["metadata"]["name"]: r for r in self.run.kj(
      "get", "tlsroutes", "-n", GW_NS)["items"]}

def cond(conds, kind):
  """The condition of `kind` among `conds`, or {}."""
  return next((c for c in conds or [] if c.get("type") == kind), {})

def parent_cond(route, kind):
  parents = (route.get("status") or {}).get("parents") or []
  mine = [p for p in parents if p.get("controllerName") == CONTROLLER]
  return cond(mine[0]["conditions"], kind) if mine else {}

def addresses(gw):
  return [a["value"] for a in (gw.get("status") or {}).get("addresses") or []]

def programmed(w):
  gw = w.gateway()
  st = gw.get("status") or {}
  addrs = addresses(gw)
  ok = (cond(st.get("conditions"), "Programmed").get("status") == "True"
        and {ipaddress.ip_address(a).version for a in addrs} >= {4, 6})
  return addrs if ok else None

def until(fetch, good, timeout=90):
  return dual.settle(fetch, good, timeout=timeout)

def scenario(run, results, args, w, nodes):
  """Every check, into `results`."""
  # A run on a cluster reused starts without G6's grant.
  run.k("delete", "referencegrant", "-n", FAR_NS, "from-gw",
        "--ignore-not-found", quiet=True)
  addrs = base.wait("the Gateway programmed with both families",
                    lambda: programmed(w), timeout=300)
  print(f"the Gateway's addresses: {addrs}", flush=True)
  gw = w.gateway()
  cls = run.kj("get", "gatewayclass", "f")
  [listener] = gw["status"]["listeners"]
  routes = until(w.routes, lambda rs: all(
    parent_cond(r, "Accepted").get("status") == "True" for r in rs.values())
    and len(rs) == 5)
  resolved = {n: parent_cond(r, "ResolvedRefs") for n, r in routes.items()}
  results["G1. the class accepted, the Gateway programmed with both "
          "families, 5 routes attached and resolved but far's"] = (
    cond(cls["status"]["conditions"], "Accepted").get("status") == "True"
    and listener["attachedRoutes"] == 5
    and all(resolved[n].get("status") == "True"
            for n in ("one", "two", "wild", "split"))
    and resolved["far"].get("reason") == "RefNotPermitted",
    f"addresses {addrs}, listener {listener['attachedRoutes']} routes, "
    f"resolved {[(n, c.get('reason')) for n, c in resolved.items()]}")

  got = until(lambda: {(a, n): w.from_outside(a, n) for a in addrs
                       for n in ("one.example.test", "two.example.test")},
              lambda g: all(v[0] == "OK" for v in g.values()))
  ok = all(v[0] == "OK" and v[1][0] == n.split(".")[0] and v[1][1] == n
           and v[1][3] == "ping" and int(v[1][4]) > 0
           for (a, n), v in got.items())
  results["G2. from outside, both families: each name to its backend, "
          "the backend's own TLS session, bytes unchanged"] = (ok, f"{got}")

  wild = {(a, n): w.from_outside(a, n) for a in addrs
          for n in ("x.wild.example.test", "a.b.wild.example.test",
                    "wild.example.test")}
  ok = all((v[0] == "RST") if n == "wild.example.test"
           else (v[0] == "OK" and v[1][0] == "two")
           for (a, n), v in wild.items())
  results["G3. *.wild.example.test takes x. and a.b., not the bare "
          "name"] = (ok, f"{wild}")

  none = {(a, n): w.from_outside(a, n) for a in addrs
          for n in ("other.example.org", "-")}
  ok = all(v[0] == "RST" and float(v[1][-1]) < 1.0 for v in none.values())
  results["G4. a name no route takes, and no name, reset within a "
          "second"] = (ok, f"{none}")

  counts = {}
  for i in range(60):
    word, f = w.from_outside(addrs[i % len(addrs)], "split.example.test")
    key = f[0] if word == "OK" else word
    counts[key] = counts.get(key, 0) + 1
  results["G5. split.example.test 3:1 over 60 connections"] = (
    33 <= counts.get("one", 0) <= 54
    and counts.get("one", 0) + counts.get("two", 0) == 60, f"{counts}")

  before = {a: w.from_outside(a, "far.example.test") for a in addrs}
  run.k("apply", "-f", "-", stdin=json.dumps(GRANT))
  route = until(lambda: w.routes()["far"], lambda r: parent_cond(
    r, "ResolvedRefs").get("status") == "True")
  after = until(lambda: {a: w.from_outside(a, "far.example.test")
                         for a in addrs},
                lambda g: all(v[0] == "OK" for v in g.values()))
  results["G6. a backend in another namespace: reset without a "
          "ReferenceGrant, reached with one"] = (
    all(v[0] == "RST" for v in before.values())
    and parent_cond(route, "ResolvedRefs").get("status") == "True"
    and all(v[0] == "OK" and v[1][0] == "far" for v in after.values()),
    f"before {before}, after {after}")

  pods = sorted(base.pods(run, GW_NS, "role=client"))
  inside = {(p, a): w.from_pod(p, a, "one.example.test")
            for p in pods for a in addrs}
  results["G7. from a pod on each node, both families"] = (
    len(pods) == len(nodes)
    and all(v[0] == "OK" and v[1][0] == "one" for v in inside.values()),
    f"{inside}")

  node_addrs = set()
  for n in run.kj("get", "nodes")["items"]:
    node_addrs |= {a["address"] for a in n["status"]["addresses"]
                   if a["type"] == "InternalIP"}
  svc = next(s for s in run.kj("get", "svc", "-n", GW_NS)["items"]
             if s["metadata"].get("labels", {}).get("f.einheit.dev/gateway")
             == "gw")
  node_port = svc["spec"]["ports"][0]["targetPort"]
  slices = run.kj("get", "endpointslices", "-n", GW_NS, "-l",
                  "kubernetes.io/service-name=" + svc["metadata"]["name"])
  ready = {(s["endpoints"][0]["nodeName"], s["addressType"])
           for s in slices["items"]
           if s["endpoints"][0]["conditions"].get("ready")
           and s["ports"][0]["port"] == node_port}
  listening = {}
  for pod, (_ip, node) in base.pods(run, "kube-system",
                                    "app.kubernetes.io/name=f").items():
    out = run.k("exec", "-n", "kube-system", pod, "-c", "fd", "--", "fctl",
                "status", quiet=True, check=False)
    try:
      gwst = json.loads(out)["l7"]["handoff"]["gateway"]
      listening[node] = [li["listening"] for li in gwst["listeners"]]
    except (ValueError, KeyError, TypeError):
      listening[node] = out[-200:]
  peers = {v[1][2] for v in list(got.values()) + list(inside.values())
           if v[0] == "OK"}
  results["G8. every node serves the node port, ready, and the backend "
          "sees a node's address"] = (
    ready == {(n, f) for n in nodes for f in ("IPv4", "IPv6")}
    and all(v == [True] for v in listening.values())
    and len(listening) == len(nodes) and peers <= node_addrs,
    f"node port {node_port}, ready {sorted(ready)}, fd {listening}, "
    f"peers {peers}")

def static(run, results, w, addrs, ends):
  """G9 and G10: `gw/static` and its spec.addresses."""
  outside, usable4, usable6, other4 = static_addresses(ends)
  held4 = next(a for a in addrs if ":" not in a)
  run.k("delete", "gateway", "-n", GW_NS, "static", "--ignore-not-found",
        quiet=True)
  lbp.apply(run, STATIC_ROUTE, static_gateway(
    [("Hostname", "gw.example.test"), ("IPAddress", outside),
     (None, usable4)]))
  gw = until(lambda: w.gateway("static"),
             lambda g: latest(g, "Accepted").get("reason")
             == "UnsupportedAddress")
  unsupported = latest(gw, "Accepted")
  no_service = until(lambda: w.gateway_services("static"),
                     lambda s: not s, timeout=30)
  lbp.apply(run, static_gateway([("IPAddress", outside),
                                 ("IPAddress", usable4)]))
  gw = until(lambda: w.gateway("static"),
             lambda g: latest(g, "Programmed").get("reason")
             == "AddressNotUsable")
  outside_acc, outside_prog = (latest(gw, "Accepted"),
                               latest(gw, "Programmed"))
  lbp.apply(run, static_gateway([(None, held4)]))
  gw = until(lambda: w.gateway("static"),
             lambda g: latest(g, "Programmed").get("reason")
             == "AddressNotUsable")
  held_prog = latest(gw, "Programmed")
  kept = addresses(w.gateway())
  results["G9. spec.addresses: a Hostname not accepted, an address "
          "outside the pool and one in use not usable"] = (
    unsupported.get("status") == "False" and not no_service
    and (outside_acc.get("status"), outside_acc.get("reason"))
    == ("True", "Accepted")
    and outside_prog.get("status") == "False" and outside in (
      outside_prog.get("message") or "")
    and held_prog.get("status") == "False"
    and held4 in (held_prog.get("message") or "")
    and held4 in kept,
    f"Hostname: {unsupported.get('reason')} ({unsupported.get('message')})"
    f", services {len(no_service)}; outside the pool: "
    f"{outside_acc.get('reason')}, {outside_prog.get('reason')} "
    f"({outside_prog.get('message')}); in use: {held_prog.get('reason')} "
    f"({held_prog.get('message')}), gw/gw has {kept}")

  lbp.apply(run, static_gateway(
    [("IPAddress", usable4), (None, usable6)],
    annotations={LB_ADDRESS: other4}))
  gw = until(lambda: w.gateway("static"),
             lambda g: latest(g, "Programmed").get("status") == "True"
             and len(addresses(g)) == 2, timeout=120)
  got_addrs = addresses(gw)
  types = sorted(a.get("type", "") for a in gw["status"]["addresses"])
  got = until(lambda: {a: w.from_outside(a, "one.example.test")
                       for a in got_addrs},
              lambda g: all(v[0] == "OK" for v in g.values()))
  svcs = w.gateway_services("static")
  asked = [s["metadata"].get("annotations", {}).get(LB_ADDRESS)
           for s in svcs]
  results["G10. spec.addresses of each family from the pool, over the "
          "infrastructure annotation: programmed with them alone, "
          "reached"] = (
    latest(gw, "Programmed").get("status") == "True"
    and sorted(got_addrs) == sorted([usable4, usable6])
    and types == ["IPAddress", "IPAddress"]
    and asked == [f"{usable4},{usable6}"]
    and bool(got) and all(v[0] == "OK" and v[1][0] == "one"
                          for v in got.values()),
    f"status {got_addrs} ({types}), the Service asks {asked}, "
    f"from outside {got}")

def target(addr, port):
  """`addr`:`port` as gw_load.py names it."""
  return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"

def restart_targets(addrs, node_ips, node_port):
  """G11's and G12's targets: each node's own address at the node
  port, the Gateway's addresses at 443."""
  return ([target(a, node_port) for a in sorted(node_ips)],
          [target(a, 443) for a in addrs])

def not_ready_spans(samples, t0):
  """From SliceWatch's samples [(t, {(node, family): ready})]: for each
  endpoint, the spans (seconds after `t0`) in which it was not ready."""
  spans = {}
  open_at = {}
  for t, ready in samples:
    for key, ok in ready.items():
      if not ok and key not in open_at:
        open_at[key] = t
      elif ok and key in open_at:
        spans.setdefault(key, []).append(
          (round(open_at.pop(key) - t0, 1), round(t - t0, 1)))
  for key, start in open_at.items():
    spans.setdefault(key, []).append((round(start - t0, 1), None))
  return {f"{n}/{f}": v for (n, f), v in sorted(spans.items())}

class SliceWatch:
  """The Gateway Service's EndpointSlices sampled in a thread while G11
  and G12 run: which node is a ready endpoint, when."""

  def __init__(self, run, svc_name):
    self.run, self.svc, self.samples = run, svc_name, []
    self._stop = threading.Event()
    self._thread = threading.Thread(target=self._loop, daemon=True)

  def _loop(self):
    while not self._stop.is_set():
      try:
        items = self.run.kj("get", "endpointslices", "-n", GW_NS, "-l",
                            "kubernetes.io/service-name=" + self.svc)["items"]
      except Exception:  # noqa: BLE001 - a round lost, the next one read
        continue
      ready = {}
      for s in items:
        for e in s.get("endpoints") or []:
          ready[(e.get("nodeName"), s.get("addressType"))] = bool(
            (e.get("conditions") or {}).get("ready"))
      self.samples.append((time.time(), ready))
      self._stop.wait(0.3)

  def __enter__(self):
    self._thread.start()
    return self

  def __exit__(self, *exc):
    self._stop.set()
    self._thread.join(timeout=30)

def judge_restart(summary, away_s, only=None, t0=0.0, spans=None):
  """G11 or G12 from gw_load.py's summary, its targets in `only` (all
  when None): (passed, detail). Failures are timed from `t0`, the
  restart; `spans` are the slices' not-ready spans."""
  rows = {t: r for t, r in ((summary or {}).get("targets") or {}).items()
          if only is None or t in only}
  failed = {t: r["counts"] for t, r in rows.items() if r.get("failed")}
  held = {t: [h.get("end") if h.get("at") is None
              else f"{h.get('end')} at {h['at'] - t0:+.1f} s"
              for h in r.get("held") or []]
          for t, r in rows.items()}
  served = all(r.get("counts", {}).get("ok", 0) > 0 for r in rows.values())
  waited = max((r.get("max_ok_s") or 0 for r in rows.values()), default=0)
  ok = (bool(rows) and served and not failed
        and all(v == ["ok"] for v in held.values()))
  first = {t: [(round(at - t0, 1), word)
               for at, word in (r.get("fails") or [])[:5]]
           for t, r in rows.items() if r.get("failed")}
  return ok, (f"fd away until Ready on every node {away_s:.1f} s, the "
              f"longest a connection waited {waited} s; failed "
              f"{failed or 'none'} {first or ''}; held {held}"
              + (f"; slices not ready {spans}" if spans is not None else "")
              + ("" if rows else f"; {summary}"))

def restart_under_load(run, results, args, w, addrs):
  """G11: fd restarted on every node while gw_load.py runs outside."""
  node_ips = set()
  for n in run.kj("get", "nodes")["items"]:
    node_ips |= {a["address"] for a in n["status"]["addresses"]
                 if a["type"] == "InternalIP"}
  svc = next(s for s in w.gateway_services("gw"))
  node_port = svc["spec"]["ports"][0]["targetPort"]
  ports, gateway = restart_targets(addrs, node_ips, node_port)
  targets = ports + gateway
  load = subprocess.Popen(
    [args.docker, "exec", w.outside, "python3", "-c", LOAD.read_text(),
     str(RESTART_LOAD_S), "one.example.test", *targets, "--threads", "1",
     "--held", "1", "--protocol", "echo", "--pause", str(RESTART_PAUSE_S)],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
  with SliceWatch(run, svc["metadata"]["name"]) as watch:
    time.sleep(RESTART_AFTER_S)
    t0 = time.time()
    if not args.no_restart:
      base.restart(run, "fd")
    away = time.time() - t0
    out, err = load.communicate(timeout=RESTART_LOAD_S + 300)
  spans = not_ready_spans(watch.samples, t0)
  # What f-l7 and fd counted on each node, for a run that fails.
  for pod, (_ip, node) in base.pods(run, "kube-system",
                                    "app.kubernetes.io/name=f").items():
    stats = run.k("exec", "-n", "kube-system", pod, "-c", "l7", "--", "cat",
                  "/run/f-l7/stats.json", quiet=True, check=False)
    try:
      c = json.loads(stats)
      c = {k: v for k, v in c.items() if k.startswith(("gw_", "term_"))}
    except ValueError:
      c = stats[-200:]
    print(f"G11/G12 {node}: f-l7 {c}", flush=True)
  try:
    summary = json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    summary = {"error": (out + err)[-500:]}
  results["G11. fd restarted on every node under load: no connection to "
          "a node port refused or reset, held ones carry bytes"] = (
    judge_restart(summary, away, set(ports), t0))
  results["G12. the same through the Gateway's addresses"] = (
    judge_restart(summary, away, set(gateway), t0, spans))

def main():
  """Create the cluster and the outside, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-gateway")
  ap.add_argument("--image", default="docker.io/library/f:gw-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:gw-dev")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role>")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the client at the end")
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--restart-only", action="store_true",
                  help="G11 and G12 alone, once the Gateway is programmed")
  ap.add_argument("--fd-image", default="",
                  help="the fd container's image, where not --image: "
                  "an fd of another build beside this f-l7")
  ap.add_argument("--l7-image", default="",
                  help="the l7 container's image, where not --image")
  ap.add_argument("--no-restart", action="store_true",
                  help="G11 and G12's load with fd left alone: the "
                  "control")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  outside = f"{args.name}-outside"
  compiler = args.compiler_image.split("/")[-1]
  results = {}
  try:
    if not args.reuse:
      no_proxy = args.routing == "tunnel"
      for role in ("control-plane", "worker"):
        if args.node_storage:
          (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                         exist_ok=True)
      (work / "kind.yaml").write_text(dual.kind_config(
        args.node_storage, no_kube_proxy=no_proxy))
      run.sh(args.kind, "create", "cluster", "--name", args.name,
             "--config", work / "kind.yaml", "--kubeconfig",
             work / "kubeconfig")
      run.sh(args.kind, "load", "docker-image", "--name", args.name,
             args.image.split("/")[-1], compiler,
             *{i.split("/")[-1] for i in (args.fd_image, args.l7_image)
               if i})
      api = ""
      if no_proxy:
        cp = next(n for n in run.kj("get", "nodes")["items"]
                  if n["metadata"]["name"].endswith("-control-plane"))
        api = next(a["address"] for a in cp["status"]["addresses"]
                   if a["type"] == "InternalIP" and ":" not in a["address"])
      run.k("apply", "-f", "-", stdin=manifest(args, api))
      run.k("apply", "--server-side", "-f", crds(work), quiet=True)
    nodes = sorted(n["metadata"]["name"] for n in
                   run.kj("get", "nodes")["items"])
    base.wait("every node Ready", lambda: all(
      any(c["type"] == "Ready" and c["status"] == "True"
          for c in n["status"]["conditions"])
      for n in run.kj("get", "nodes")["items"]), timeout=300)
    ranges, ends = lbp.pool_ranges(args.docker)
    crt, key = certificate(work)
    docs = [lbp.pool(ranges, default=True)]
    for ns in (GW_NS, FAR_NS):
      docs.append({"apiVersion": "v1", "kind": "Namespace",
                   "metadata": {"name": ns}})
    lbp.apply(run, *docs)
    for ns in (GW_NS, FAR_NS):
      run.k("create", "secret", "tls", "tls", "-n", ns, f"--cert={crt}",
            f"--key={key}", check=False, quiet=True)
    lbp.apply(run, *backend(GW_NS, "one", compiler, replicas=2),
              *backend(GW_NS, "two", compiler),
              *backend(FAR_NS, "far", compiler),
              *clients(nodes, compiler), *gateway_objects())
    for ns, d in ((GW_NS, "one"), (GW_NS, "two"), (FAR_NS, "far")):
      run.k("rollout", "status", "-n", ns, f"deployment/{d}",
            "--timeout=300s", quiet=True)
    subprocess.run([args.docker, "rm", "-f", outside], capture_output=True,
                   check=False)
    run.sh(args.docker, "run", "-d", "--name", outside, "--network", "kind",
           "--entrypoint", "sleep", compiler, "infinity")
    w = World(run, args, outside)
    if not args.restart_only:
      scenario(run, results, args, w, nodes)
      addrs = programmed(w) or []
      static(run, results, w, addrs, ends)
    else:
      addrs = base.wait("the Gateway programmed with both families",
                        lambda: programmed(w), timeout=300)
      # Every name answered before the restart starts.
      until(lambda: {a: w.from_outside(a, "one.example.test")
                     for a in addrs},
            lambda g: all(v[0] == "OK" for v in g.values()))
    restart_under_load(run, results, args, w, addrs)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      subprocess.run([args.docker, "rm", "-f", outside], capture_output=True,
                     check=False)
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  want = 2 if args.restart_only else CHECKS
  ok = len(results) == want
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  print(f"\n{sum(p for p, _d in results.values())}/{want}")
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
