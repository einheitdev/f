#!/usr/bin/env python3
"""f under an Ingress controller and a Gateway: ingress-nginx and Envoy
Gateway on kind, the whole path f's own.

docs/ingress.md. Creates a dual-stack kind cluster of two nodes with
`disableDefaultCNI: true` and `kubeProxyMode: none` (`--kube-proxy`
keeps kube-proxy; `--encryption wireguard` encrypts between nodes),
deploys deploy/k8s/f-cni.yaml with NodePorts and drop events on, and
makes a LoadBalancerPool with `default: true` out of the top of kind's
docker network. Two backends (`blue`, `green`) run on both nodes. "The
outside" is a container on kind's network that is no node: it reaches a
controller only through an address f gave out and announces, or through
a node port. Both controllers are installed from their release's own
manifest, unchanged, pinned below and checked against a digest
(`--cache DIR` keeps the downloads). Then, printing a transcript:

ingress-nginx (INGRESS_NGINX):
  N1. its LoadBalancer Service gets an address from f's pool; an
      Ingress is admitted by its validating webhook, which the API
      server reaches in the controller's pod, and an Ingress that
      repeats a host and path is refused by it;
  N2. from the outside, HTTP and HTTPS by host reach both backends, at
      the IPv4 and the IPv6 address;
  N3. `externalTrafficPolicy: Local` (the manifest's): the backend is
      told the outside's own address (X-Forwarded-For), both families,
      and the health-check node port says 200 on the controller's node
      and 503 on the other;
  N4. node ports: with `Local` the controller's node answers and the
      other does not; with `Cluster` the other answers too, and the
      backend is told that node's address;
  N5. `loadBalancerSourceRanges`: a range without the outside leaves it
      unanswered, a range with it answers;
  N6. the controller on the host network answers on its node's port 80;
  N7. NetworkPolicies from deploy/examples/ingress (default-deny in the
      application's namespace and in the controller's): new controller
      pods come up under them, routing works, the webhook still
      admits, a pod elsewhere cannot reach a backend, and `kubectl f
      drops` names the policy that refused it;
  N8. an FQDNPolicy (deploy/examples/ingress) lets the controller reach
      an ExternalName backend outside the cluster, refused before it;
  N9. `ingress-guard` (deploy/examples/ingress): every example
      FirewallPolicy passes `kubectl f policy test`; in force, eight
      connections at once are answered and forty get the outside
      banned: `kubectl f bans` lists it, `kubectl f drops` names the
      policy, `kubectl f explain` to the LoadBalancer address says the
      policy judges it, another client is still served, and `kubectl f
      unban` lifts it;
  N10. under load from the outside (fortio), a rolling restart of the
      controller's two replicas and then of f's DaemonSet: the
      requests that failed are counted and bounded.

Envoy Gateway (ENVOY_GATEWAY), skipped with `--skip-envoy`:
  G1. the GatewayClass is accepted and the Gateway programmed, with an
      address from f's pool;
  G2. HTTPRoutes: HTTP and HTTPS by host reach both backends, and the
      backend is told the outside's address;
  G3. a TCPRoute, a TLSRoute (passthrough, by SNI) and a UDPRoute;
  G4. the node port of the node that runs Envoy;
  G5. NetworkPolicies from deploy/examples/ingress around the
      controller and the proxies: restarted under them, every route
      still answers;
  G6. `gateway-guard`: forty connections at once get the outside
      banned, and unban lifts it.

And F1: `kubectl f status` is healthy and lists both addresses.

Not a check, printed as a note: whether a pod's hostPort answers (f
does not serve hostPorts; docs/ingress.md).

Never touches the machine's own network: everything runs inside kind's
node containers and in containers on kind's docker network. The nodes
pull the controllers' images (the images already in the local docker
are loaded into the nodes instead). `--delete` removes the cluster and
the containers at the end.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_dualstack as dual  # noqa: E402
import kind_firewall as fw  # noqa: E402
import kind_lbpool as lbp  # noqa: E402
import kind_masq as masq  # noqa: E402

REPO = base.REPO
AGNHOST = base.AGNHOST
EXAMPLES = REPO / "deploy" / "examples" / "ingress"
OUTSIDE = "f-ingress-outside"
OTHER = "f-ingress-other"
LOADER = "f-ingress-load"
FORTIO = "fortio/fortio:1.77.0"
# The versions under test: docs/ingress.md's table names them.
INGRESS_NGINX = "1.15.1"
ENVOY_GATEWAY = "1.10.0"
# The proxy image Envoy Gateway 1.10.0 starts for a Gateway.
ENVOY = "docker.io/envoyproxy/envoy:distroless-v1.40.2"
# name: (URL, sha256 of the file)
MANIFESTS = {
  "ingress-nginx.yaml": (
    "https://raw.githubusercontent.com/kubernetes/ingress-nginx/"
    f"controller-v{INGRESS_NGINX}/deploy/static/provider/cloud/deploy.yaml",
    "502fddca66b09c20dd48b6d0a792a9671cd663a3a0d2a8bda5ae990d13b6c5b2"),
  "envoy-gateway.yaml": (
    "https://github.com/envoyproxy/gateway/releases/download/"
    f"v{ENVOY_GATEWAY}/install.yaml",
    "f87f4d59b983aa760da52a2a0002c612028106fe69beefdf3d30cfb03905944e"),
}
# The placeholder the example NetworkPolicies name the API server by.
API_PLACEHOLDER = "192.0.2.10/32"
NGINX_NS = "ingress-nginx"
NGINX_SVC = "ingress-nginx-controller"
NGINX_PODS = "app.kubernetes.io/component=controller"
EG_NS = "envoy-gateway-system"
EG_PODS = "app.kubernetes.io/name=envoy"
# Of the requests sent during a rolling restart, the most that may fail:
# of the controller (nginx closes the kept-alive connections of the pod
# that leaves; measured 7 to 20 of 25,000), and of f (measured none).
CONTROLLER_ROLL_MAX = 0.01
F_ROLL_MAX = 0.001
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  ipFamily: dual
  kubeProxyMode: "none"
  podSubnet: 10.244.0.0/16,fd00:10:244::/56
  serviceSubnet: 10.96.0.0/16,fd00:10:96::/112
nodes:
  - role: control-plane
  - role: worker
"""

# -- Pure parts ----------------------------------------------------------------

def kind_config(kube_proxy=False):
  """The cluster's config, with or without kube-proxy."""
  if kube_proxy:
    return KIND_CONFIG.replace('  kubeProxyMode: "none"\n', "")
  return KIND_CONFIG

def settings(api, kube_proxy=False, encryption=""):
  """The lines this script adds to f-cni-config."""
  out = '  nodeports: "1"\n  drop-events: "on"\n'
  if not kube_proxy:
    out += f'  api-host: "{api}"\n  api-port: "6443"\n'
  if encryption:
    out += f'  encryption: "{encryption}"\n'
  return out

def verified(name, data):
  """`data` if it is the pinned manifest `name`; ValueError if not."""
  want = MANIFESTS[name][1]
  got = hashlib.sha256(data).hexdigest()
  if got != want:
    raise ValueError(f"{name}: sha256 {got}, pinned {want}")
  return data

def fetch(name, cache, opener=urllib.request.urlopen):
  """The pinned manifest `name` as text, from `cache` or its URL."""
  path = pathlib.Path(cache) / name
  if path.exists():
    return verified(name, path.read_bytes()).decode()
  with opener(MANIFESTS[name][0], timeout=120) as r:
    data = verified(name, r.read())
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_bytes(data)
  return data.decode()

def images(manifest):
  """The images a manifest names by tag alone. One pinned by digest is
  left to the nodes to pull: an image loaded from docker has another
  digest."""
  found = re.findall(r"^\s*image:\s*(\S+)$", manifest, re.M)
  return sorted({i for i in found if "@" not in i})

def example(name, api_cidr=None):
  """An example manifest's text, the API server's placeholder replaced."""
  text = (EXAMPLES / name).read_text()
  if api_cidr is None:
    return text
  if API_PLACEHOLDER not in text:
    raise ValueError(f"{name} does not name {API_PLACEHOLDER}")
  return text.replace(API_PLACEHOLDER, api_cidr)

def bracket(addr):
  """An address as a URL's host."""
  return f"[{addr}]" if ":" in addr else addr

def parse_codes(text):
  """A burst's output, one HTTP status a line: {status: count}."""
  out = {}
  for line in text.split():
    out[line] = out.get(line, 0) + 1
  return out

def fortio_codes(text):
  """A fortio `-json -` result: {status: count}, -1 for no answer."""
  doc = json.loads(text[text.index("{"):])
  return {str(k): v for k, v in doc["RetCodes"].items()}

def failed(codes):
  """(requests that did not get a 200, all requests)."""
  total = sum(codes.values())
  return total - codes.get("200", 0), total

def within(codes, share):
  """Whether a load ran and at most `share` of it failed."""
  bad, total = failed(codes)
  return total > 0 and bad <= share * total

def same_address(a, b):
  """Whether two spellings are one address (False for a non-address)."""
  try:
    return ipaddress.ip_address(a) == ipaddress.ip_address(b)
  except ValueError:
    return False

def workloads():
  """`blue` and `green` on every node, `secure` (TLS) once, their
  Services, and a pod outside the application's namespace."""
  def deploy(name, replicas, extra_args=(), **spec):
    pod = {"tolerations": [{"operator": "Exists"}],
           "terminationGracePeriodSeconds": 1,
           "topologySpreadConstraints": [{
             "maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
             "whenUnsatisfiable": "DoNotSchedule",
             "labelSelector": {"matchLabels": {"app": name}}}],
           "containers": [{
             "name": "netexec", "image": AGNHOST,
             "args": ["netexec", "--http-port=8080", *extra_args],
             **spec.pop("container", {})}], **spec}
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": "app"},
            "spec": {"replicas": replicas,
                     "selector": {"matchLabels": {"app": name}},
                     "template": {"metadata": {"labels": {"app": name}},
                                  "spec": pod}}}

  def svc(name, port, target, proto="TCP", app=None):
    return {"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": name, "namespace": "app"},
            "spec": {"ipFamilyPolicy": "PreferDualStack",
                     "selector": {"app": app or name},
                     "ports": [{"port": port, "targetPort": target,
                                "protocol": proto}]}}

  probe = {"httpGet": {"path": "/healthz", "port": 8080},
           "periodSeconds": 2}
  tls = {"volumes": [{"name": "tls",
                      "secret": {"secretName": "example-tls"}}],
         "container": {"volumeMounts": [{"name": "tls",
                                         "mountPath": "/tls"}]}}
  return [
    {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "app"}},
    deploy("blue", 2, container={"readinessProbe": probe}),
    deploy("green", 2, container={"readinessProbe": probe}),
    deploy("secure", 1, ["--http-port=8443", "--tls-cert-file=/tls/tls.crt",
                         "--tls-private-key-file=/tls/tls.key"], **tls),
    svc("blue", 80, 8080), svc("green", 80, 8080),
    svc("green-udp", 8081, 8081, "UDP", app="green"),
    svc("secure", 443, 8443),
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "bystander", "namespace": "default"},
     "spec": {"terminationGracePeriodSeconds": 1,
              "containers": [{"name": "pause", "image": AGNHOST,
                              "args": ["pause"]}]}},
  ]

def ingress(name, hosts, tls=True, cls="nginx", port=80, annotations=None):
  """An Ingress of `hosts` ({host: Service}) in the namespace app."""
  spec = {"ingressClassName": cls, "rules": [
    {"host": host, "http": {"paths": [{
      "path": "/", "pathType": "Prefix",
      "backend": {"service": {"name": svc, "port": {"number": port}}}}]}}
    for host, svc in hosts.items()]}
  if tls:
    spec["tls"] = [{"hosts": list(hosts), "secretName": "example-tls"}]
  return {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
          "metadata": {"name": name, "namespace": "app",
                       "annotations": annotations or {}},
          "spec": spec}

def gateway_docs():
  """The GatewayClass, a Gateway with five listeners, and its routes."""
  gw = "gateway.networking.k8s.io/v1"

  def route(kind, name, section, backend, port, hostnames=None):
    spec = {"parentRefs": [{"name": "eg", "sectionName": section}],
            "rules": [{"backendRefs": [{"name": backend, "port": port}]}]}
    if hostnames:
      spec["hostnames"] = hostnames
    return {"apiVersion": gw, "kind": kind,
            "metadata": {"name": name, "namespace": "app"}, "spec": spec}

  cert = {"certificateRefs": [{"name": "example-tls"}]}
  return [
    {"apiVersion": gw, "kind": "GatewayClass", "metadata": {"name": "eg"},
     "spec": {"controllerName":
              "gateway.envoyproxy.io/gatewayclass-controller"}},
    {"apiVersion": gw, "kind": "Gateway",
     "metadata": {"name": "eg", "namespace": "app"},
     "spec": {"gatewayClassName": "eg", "listeners": [
       {"name": "http", "protocol": "HTTP", "port": 80},
       {"name": "https", "protocol": "HTTPS", "port": 443,
        "hostname": "*.example.test", "tls": {"mode": "Terminate", **cert}},
       {"name": "tcp", "protocol": "TCP", "port": 9000},
       {"name": "tls", "protocol": "TLS", "port": 8443,
        "hostname": "pass.example.test", "tls": {"mode": "Passthrough"}},
       {"name": "udp", "protocol": "UDP", "port": 9001}]}},
    route("HTTPRoute", "blue", "http", "blue", 80, ["blue.example.test"]),
    route("HTTPRoute", "green", "http", "green", 80, ["green.example.test"]),
    route("HTTPRoute", "blue-tls", "https", "blue", 80,
          ["blue.example.test"]),
    route("HTTPRoute", "green-tls", "https", "green", 80,
          ["green.example.test"]),
    route("TCPRoute", "blue-tcp", "tcp", "blue", 80),
    route("TLSRoute", "pass", "tls", "secure", 443, ["pass.example.test"]),
    route("UDPRoute", "green-udp", "udp", "green-udp", 8081),
  ]

def listener_policies():
  """NetworkPolicies for what this script adds to the examples' 80 and
  443: the TCP, TLS and UDP listeners (Envoy's namespace), and their
  backends (the application's)."""
  def np(name, ns, selector, ports, peer=None):
    rule = {"ports": ports}
    if peer:
      rule["from"] = [peer]
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": ns},
            "spec": {"podSelector": selector, "policyTypes": ["Ingress"],
                     "ingress": [rule]}}
  eg = {"namespaceSelector": {"matchLabels": {
    "kubernetes.io/metadata.name": EG_NS}}}
  return [
    np("more-listeners", EG_NS,
       {"matchLabels": {"app.kubernetes.io/name": "envoy"}},
       [{"protocol": "TCP", "port": 9000}, {"protocol": "TCP", "port": 8443},
        {"protocol": "UDP", "port": 9001}]),
    np("more-backends", "app", {},
       [{"protocol": "TCP", "port": 8443}, {"protocol": "UDP", "port": 8081}],
       peer=eg),
  ]

# -- The cluster ---------------------------------------------------------------

class Outside:
  """A container on kind's network that is no node."""

  def __init__(self, docker, name):
    self.docker = docker
    self.name = name

  def sh(self, *argv, timeout=60):
    """Run in the container: (exit status, stdout)."""
    r = subprocess.run([self.docker, "exec", self.name, *argv],
                       capture_output=True, text=True, check=False,
                       timeout=timeout)
    return r.returncode, r.stdout

  def curl(self, url, host=None, resolve=None, timeout=3):
    """(HTTP status or "000", body) of a GET."""
    argv = ["curl", "-sk", "-g", "-m", str(timeout), "-w", "\n%{http_code}"]
    if host:
      argv += ["-H", f"Host: {host}"]
    if resolve:
      argv += ["--resolve", resolve]
    _, out = self.sh(*argv, url)
    body, _, code = out.rpartition("\n")
    return code.strip() or "000", body.strip()

  def get(self, addr, host, path="hostname", port=80, timeout=3):
    """An HTTP GET by Host header at `addr`: the body, None unless 200."""
    code, body = self.curl(f"http://{bracket(addr)}:{port}/{path}",
                           host=host, timeout=timeout)
    return body if code == "200" else None

  def gets(self, addr, host, path="hostname", port=443, timeout=3):
    """An HTTPS GET of `host` (SNI) at `addr`: the body, None unless
    200."""
    code, body = self.curl(f"https://{host}:{port}/{path}",
                           resolve=f"{host}:{port}:{bracket(addr)}",
                           timeout=timeout)
    return body if code == "200" else None

  def burst(self, addr, host, count, port=80):
    """`count` connections at once: {status: count}."""
    url = f"http://{bracket(addr)}:{port}/hostname"
    loop = (f"for i in $(seq {count}); do curl -s -g -m 3 -o /dev/null "
            f"-w '%{{http_code}}\\n' -H 'Host: {host}' {url} & done; wait")
    return parse_codes(self.sh("sh", "-c", loop)[1])

  def udp(self, addr, port, word):
    """netexec's UDP answer to `word`, or None."""
    _, out = self.sh("sh", "-c",
                     f"echo -n {word} | nc -u -w 2 {addr} {port}")
    return out.strip() or None

def address_of(docker, name):
  """A container's (IPv4, IPv6) on kind's network."""
  net = json.loads(subprocess.run(
    [docker, "inspect", name], capture_output=True, text=True,
    check=True).stdout)[0]["NetworkSettings"]["Networks"]["kind"]
  return (net["IPAddress"],
          str(ipaddress.IPv6Address(net["GlobalIPv6Address"])))

def lb_addresses(run, ns, name):
  """A Service's LoadBalancer addresses, in order."""
  svc = run.kj("get", "svc", "-n", ns, name)
  return [i["ip"] for i in svc.get("status", {}).get(
    "loadBalancer", {}).get("ingress") or [] if i.get("ip")]

def node_of(run, ns, selector):
  """The nodes that run a ready pod of `selector`, sorted."""
  return sorted({node for _ip, node in base.pods(run, ns, selector).values()})

def rollout(run, ns, what, timeout=300):
  """Wait for a rollout."""
  run.k("rollout", "status", "-n", ns, what, f"--timeout={timeout}s",
        quiet=True)

def patch(run, ns, what, body, kind="merge"):
  """kubectl patch."""
  run.k("patch", "-n", ns, *what.split("/"), f"--type={kind}", "-p",
        json.dumps(body), quiet=True)

def load(args, addr, host, seconds, during):
  """fortio from kind's network at 200 requests a second while
  `during()` runs: {status: count}."""
  subprocess.run([args.docker, "rm", "-f", LOADER], capture_output=True,
                 check=False)
  proc = subprocess.Popen(
    [args.docker, "run", "--rm", "--name", LOADER, "--network", "kind",
     FORTIO, "load", "-quiet", "-json", "-", "-qps", "200", "-c", "8",
     "-t", f"{seconds}s", "-timeout", "2s", "-allow-initial-errors", "-H",
     f"Host: {host}", f"http://{addr}/hostname"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
  time.sleep(5)
  during()
  out = proc.communicate(timeout=seconds + 120)[0]
  return fortio_codes(out)

def preload(run, args, wanted):
  """Load the images the local docker already has into the nodes, so
  that they need not pull them."""
  have = [i for i in wanted if subprocess.run(
    [args.docker, "image", "inspect", i], capture_output=True,
    check=False).returncode == 0]
  if have:
    run.sh(args.kind, "load", "docker-image", "--name", args.name, *have,
           check=False)

def certificate(work):
  """A self-signed certificate for *.example.test: (crt, key) paths."""
  crt, key = work / "tls.crt", work / "tls.key"
  subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days",
     "30", "-keyout", str(key), "-out", str(crt), "-subj",
     "/CN=example.test", "-addext", "subjectAltName=DNS:*.example.test"],
    check=True, capture_output=True)
  return crt, key

def coredns_hosts(run, name, addr):
  """CoreDNS answers `name` with `addr` (a test zone that never leaves
  the machine, as kind_fqdn.py's)."""
  cm = run.kj("get", "configmap", "-n", "kube-system", "coredns")
  zone = name.split(".", 1)[1]
  cm["data"]["Corefile"] = cm["data"]["Corefile"].rstrip("\n") + (
    f"\n{zone}:53 {{\n    hosts {{\n        {addr} {name}\n"
    "        ttl 10\n    }\n}\n")
  for k in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
    cm["metadata"].pop(k, None)
  run.k("replace", "-f", "-", stdin=json.dumps(cm), quiet=True)
  run.k("rollout", "restart", "deployment", "-n", "kube-system", "coredns",
        quiet=True)
  rollout(run, "kube-system", "deployment/coredns")

# -- The checks ----------------------------------------------------------------

class World:
  """What every check needs."""

  def __init__(self, run, args, results):
    self.run = run
    self.args = args
    self.results = results
    self.out = Outside(args.docker, OUTSIDE)
    self.other = Outside(args.docker, OTHER)
    self.out_ips = address_of(args.docker, OUTSIDE)
    self.other_ips = address_of(args.docker, OTHER)
    nodes = run.kj("get", "nodes")["items"]
    self.node_ips = {n["metadata"]["name"]: masq.internal_ip(n, 4)
                     for n in nodes}
    cp = next(n for n in nodes if "node-role.kubernetes.io/control-plane"
              in n["metadata"].get("labels", {}))
    self.api_cidr = f"{masq.internal_ip(cp, 4)}/32"

  def kf(self, *argv):
    """`kubectl f`: (exit status, output)."""
    return lbp.kubectl_f(self.run, self.args, *argv)

  def answers(self, fetch, want=("blue", "green"), timeout=90):
    """{host: body} once every host of `want` is answered by its own
    backend (the last answers after `timeout`)."""
    return dual.settle(
      lambda: {h: fetch(f"{h}.example.test") for h in want},
      lambda got: all((got[h] or "").startswith(h) for h in want),
      timeout=timeout)

  def routed(self, got):
    """Whether each host was answered by a pod of its own backend."""
    return bool(got) and all((body or "").startswith(host)
                             for host, body in got.items())

def nginx_install(w):
  """N1: the manifest as released, an address, the webhook."""
  run, results = w.run, w.results
  run.k("apply", "-f", "-", stdin=fetch("ingress-nginx.yaml", w.args.cache),
        quiet=True)
  addrs = base.wait("the controller Service's address", lambda: lb_addresses(
    run, NGINX_NS, NGINX_SVC), timeout=120, every=1)
  rollout(run, NGINX_NS, "deployment/ingress-nginx-controller")
  hosts = {"blue.example.test": "blue", "green.example.test": "green"}
  off = {"nginx.ingress.kubernetes.io/ssl-redirect": "false"}
  # The webhook answers once the controller is ready and its
  # certificate job has given the API server the CA: until then an
  # apply fails, as it does on any cluster.
  early = []

  def admit():
    r = subprocess.run(
      [run.kubectl, "apply", "-f", "-"], capture_output=True, text=True,
      input=json.dumps(ingress("colours", hosts, annotations=off)),
      env=run.env(), check=False)
    if r.returncode:
      early.append(r.stderr.strip()[-160:])
    return r if r.returncode == 0 else None
  r = base.wait("the webhook to admit an Ingress", admit, timeout=180)
  if early:
    print(f"the webhook refused {len(early)} early applies; the last: "
          f"{early[-1]}", flush=True)
  twice = subprocess.run(
    [run.kubectl, "apply", "-f", "-"], capture_output=True, text=True,
    input=json.dumps(ingress("again", {"blue.example.test": "green"},
                             tls=False)), env=run.env(), check=False)
  results["N1. ingress-nginx's Service gets an address from f's pool; "
          "its webhook admits an Ingress and refuses one that repeats a "
          "host and path"] = (
    len(addrs) == 1 and r.returncode == 0 and twice.returncode != 0
    and "admission webhook" in twice.stderr,
    f"address {addrs}; apply: {(r.stdout + r.stderr).strip()}; the "
    f"repeat: {twice.stderr.strip()[-200:]}")
  patch(run, NGINX_NS, f"svc/{NGINX_SVC}",
        {"spec": {"ipFamilyPolicy": "PreferDualStack"}})
  return base.wait("an address of each family", lambda: (
    lambda a: a if len(a) == 2 else None)(lb_addresses(
      run, NGINX_NS, NGINX_SVC)), timeout=60, every=1)

def nginx_routing(w, lb):
  """N2 and N3: routing, the client's address, the health check."""
  run, results, out = w.run, w.results, w.out
  got = {}
  for addr in lb:
    got[f"http {addr}"] = w.answers(lambda h, a=addr: out.get(a, h))
    got[f"https {addr}"] = w.answers(lambda h, a=addr: out.gets(a, h))
  results["N2. from the outside, HTTP and HTTPS by host reach both "
          "backends at the IPv4 and the IPv6 address"] = (
    all(w.routed(g) for g in got.values()), f"{got}")
  xff = [out.get(a, "blue.example.test", "header?key=X-Forwarded-For")
         for a in lb]
  svc = run.kj("get", "svc", "-n", NGINX_NS, NGINX_SVC)
  hc = svc["spec"].get("healthCheckNodePort")
  home = node_of(run, NGINX_NS, NGINX_PODS)
  health = {n: out.curl(f"http://{ip}:{hc}/healthz")[0]
            for n, ip in w.node_ips.items()}
  results["N3. Local: the backend is told the outside's address, both "
          "families; the health-check port says 200 where the "
          "controller runs and 503 elsewhere"] = (
    svc["spec"].get("externalTrafficPolicy") == "Local"
    and all(same_address(x or "", ip) for x, ip in zip(xff, w.out_ips))
    and len(home) == 1 and all(
      code == ("200" if n in home else "503") for n, code in health.items()),
    f"X-Forwarded-For {xff}; the outside is {w.out_ips}; controller on "
    f"{home}; healthz {health}")
  return home[0]

def nginx_nodeports(w, home):
  """N4: node ports under Local and Cluster."""
  run, results, out = w.run, w.results, w.out
  svc = run.kj("get", "svc", "-n", NGINX_NS, NGINX_SVC)
  port = next(p["nodePort"] for p in svc["spec"]["ports"]
              if p["port"] == 80)
  away = next(n for n in w.node_ips if n != home)

  def told(node):
    return out.get(w.node_ips[node], "blue.example.test",
                   "header?key=X-Forwarded-For", port=port)
  local = {home: told(home), away: told(away)}
  patch(run, NGINX_NS, f"svc/{NGINX_SVC}",
        {"spec": {"externalTrafficPolicy": "Cluster"}})
  cluster = dual.settle(lambda: {home: told(home), away: told(away)},
                        lambda g: all(g.values()), timeout=30)
  patch(run, NGINX_NS, f"svc/{NGINX_SVC}",
        {"spec": {"externalTrafficPolicy": "Local"}})
  dual.settle(lambda: told(away), lambda g: g is None, timeout=30)
  results["N4. node ports: Local answers on the controller's node only "
          "and keeps the client's address; Cluster answers on both, the "
          "other node's with that node's address"] = (
    local[home] == w.out_ips[0] and local[away] is None
    and cluster[home] == w.out_ips[0]
    and cluster[away] == w.node_ips[away],
    f"port {port}; Local {local}; Cluster {cluster}; the outside is "
    f"{w.out_ips[0]}, {away} is {w.node_ips[away]}")

def nginx_ranges(w, lb):
  """N5: loadBalancerSourceRanges."""
  run, results, out = w.run, w.results, w.out

  def reach():
    return out.get(lb[0], "blue.example.test", timeout=2)
  patch(run, NGINX_NS, f"svc/{NGINX_SVC}",
        {"spec": {"loadBalancerSourceRanges": ["198.51.100.0/24"]}})
  shut = dual.settle(reach, lambda g: g is None, timeout=30)
  patch(run, NGINX_NS, f"svc/{NGINX_SVC}", {"spec": {
    "loadBalancerSourceRanges": [f"{w.out_ips[0]}/32"]}})
  opened = dual.settle(reach, bool, timeout=30)
  patch(run, NGINX_NS, f"svc/{NGINX_SVC}",
        [{"op": "remove", "path": "/spec/loadBalancerSourceRanges"}],
        kind="json")
  results["N5. loadBalancerSourceRanges: a range without the outside "
          "leaves it unanswered, one with it answers"] = (
    shut is None and bool(opened), f"outside the range: {shut}; inside: "
    f"{opened}")

def host_modes(w):
  """N6, and the hostPort note."""
  run, results, out = w.run, w.results, w.out
  deploy = "deployment/ingress-nginx-controller"
  patch(run, NGINX_NS, deploy, {"spec": {"template": {"spec": {
    "hostNetwork": True, "dnsPolicy": "ClusterFirstWithHostNet"}}}})
  rollout(run, NGINX_NS, deploy)
  home = base.wait("the controller on a node's network", lambda: (
    lambda n: n if len(n) == 1 else None)(
      node_of(run, NGINX_NS, NGINX_PODS)))[0]
  got = w.answers(lambda h: out.get(w.node_ips[home], h))
  results["N6. the controller on the host network answers on its "
          "node's port 80"] = (w.routed(got), f"on {home}: {got}")
  # Back on the pod network, with two replicas.
  patch(run, NGINX_NS, deploy, [
    {"op": "remove", "path": "/spec/template/spec/hostNetwork"},
    {"op": "replace", "path": "/spec/template/spec/dnsPolicy",
     "value": "ClusterFirst"},
    {"op": "replace", "path": "/spec/replicas", "value": 2},
    {"op": "add", "path": "/spec/template/spec/tolerations",
     "value": [{"operator": "Exists"}]},
    {"op": "add", "path": "/spec/template/spec/topologySpreadConstraints",
     "value": [{"maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
                "whenUnsatisfiable": "ScheduleAnyway",
                "labelSelector": {"matchLabels": {
                  "app.kubernetes.io/component": "controller"}}}]},
  ], kind="json")
  rollout(run, NGINX_NS, deploy)
  # The note: a hostPort.
  worker = next(n for n in w.node_ips if "control-plane" not in n)
  lbp.apply(run, {
    "apiVersion": "v1", "kind": "Pod",
    "metadata": {"name": "hostport", "namespace": "default"},
    "spec": {"nodeName": worker, "terminationGracePeriodSeconds": 1,
             "containers": [{
               "name": "netexec", "image": AGNHOST,
               "args": ["netexec", "--http-port=8080"],
               "ports": [{"containerPort": 8080, "hostPort": 18080}]}]}})
  base.wait("the hostPort pod", lambda: base.pods(run, "default").get(
    "hostport"), timeout=120)
  code, _ = out.curl(f"http://{w.node_ips[worker]}:18080/hostname")
  print(f"note: a pod's hostPort 18080 on {worker} answers {code} from "
        "the outside (000: not served, as docs/ingress.md says)",
        flush=True)
  run.k("delete", "pod", "hostport", "--wait=false", quiet=True)

def nginx_policies(w, lb):
  """N7: default-deny around the application and the controller."""
  run, results, out = w.run, w.results, w.out
  run.k("apply", "-f", "-", stdin=example("app-networkpolicy.yaml"),
        quiet=True)
  run.k("apply", "-f", "-", stdin=example(
    "ingress-nginx-networkpolicy.yaml", w.api_cidr), quiet=True)
  time.sleep(3)
  run.k("rollout", "restart", "-n", NGINX_NS,
        "deployment/ingress-nginx-controller", quiet=True)
  rollout(run, NGINX_NS, "deployment/ingress-nginx-controller")
  got = w.answers(lambda h: out.get(lb[0], h))
  admitted = subprocess.run(
    [run.kubectl, "annotate", "ingress", "-n", "app", "colours",
     "f.einheit.dev/e2e=policies", "--overwrite"], capture_output=True,
    text=True, env=run.env(), check=False)
  r = subprocess.run(
    [run.kubectl, "exec", "bystander", "--", "curl", "-s", "-m", "3", "-o",
     "/dev/null", "-w", "%{http_code}", "http://blue.app/hostname"],
    capture_output=True, text=True, env=run.env(), check=False)
  drops = dual.settle(
    lambda: [ln for ln in w.kf("drops", "--in", "app")[1].splitlines()
             if "default/bystander" in ln],
    bool, timeout=30)
  results["N7. NetworkPolicies around the application and the "
          "controller: new controller pods come up, routing and the "
          "webhook work, a pod elsewhere is refused and `kubectl f "
          "drops` names the policy"] = (
    w.routed(got) and admitted.returncode == 0 and r.stdout == "000"
    and any("policy app/default-deny" in ln for ln in drops),
    f"{got}; webhook: {(admitted.stdout + admitted.stderr).strip()}; the "
    f"bystander got {r.stdout}; drops: {drops[-1:]}")

def nginx_fqdn(w, lb):
  """N8: an ExternalName backend through an FQDNPolicy."""
  run, results, out = w.run, w.results, w.out
  coredns_hosts(run, "upstream.example.test", w.other_ips[0])
  lbp.apply(
    run,
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "legacy", "namespace": "app"},
     "spec": {"type": "ExternalName",
              "externalName": "upstream.example.test"}},
    ingress("legacy", {"legacy.example.test": "legacy"}, tls=False,
            port=8080))

  def reach():
    return out.curl(f"http://{lb[0]}/hostname", host="legacy.example.test",
                    timeout=4)[0]
  # 503 until nginx has the Ingress, then no answer: its connection to
  # the upstream is dropped.
  before = dual.settle(reach, lambda c: c in ("000", "504"), timeout=60)
  run.k("apply", "-f", "-", stdin=example("controller-egress-fqdn.yaml"),
        quiet=True)
  after = dual.settle(reach, lambda c: c == "200", timeout=120)
  results["N8. an FQDNPolicy lets the controller reach an ExternalName "
          "backend outside the cluster, refused before it"] = (
    before in ("000", "504") and after == "200",
    f"before {before}; with the FQDNPolicy {after}")

def guard(w, name, ns, pods, addr, label):
  """A guard FirewallPolicy at work: the facts, and whether they are
  as documented. `pods` selects the proxies: explain is asked on a
  node that runs one, as a `Local` address only arrives at such a
  node (any other answers, rightly, that it has no backend)."""
  run, out = w.run, w.out
  home = node_of(run, ns, pods)[0]
  run.k("apply", "-f", "-", stdin=example(f"{name}.yaml"), quiet=True)
  fw.wait_enforced(run, name)
  few = out.burst(addr, "blue.example.test", 8)
  time.sleep(2)
  many = out.burst(addr, "blue.example.test", 40)
  _, bans = w.kf("bans")
  _, drops = w.kf("drops", "--in", ns)
  other = w.other.get(addr, "blue.example.test")
  rc, why = w.kf("explain", "--node", home, "--from", w.out_ips[0],
                 "--to", f"{addr}:80/tcp")
  _, lifted = w.kf("unban", w.out_ips[0])
  again = dual.settle(lambda: out.get(addr, "blue.example.test"), bool,
                      timeout=20)
  run.k("delete", "firewallpolicy", name, quiet=True)
  fw.wait_enforced(run, name, present=False)
  ok = (few == {"200": 8} and many.get("000", 0) >= 15
        and any(name in ln and w.out_ips[0] in ln
                for ln in bans.splitlines())
        and f"FirewallPolicy {name}" in drops
        and bool(other) and rc == 0 and name in why.splitlines()[0]
        and "lifted" in lifted and bool(again))
  return ok, (
    f"8 at once {few}; 40 at once {many}; bans: {bans.strip()}; a drop: "
    f"{drops.strip().splitlines()[-1:]}; the other client got {other}; "
    f"explain on {home} ({rc}): {why.splitlines()[:1]}; "
    f"{lifted.strip()}; then "
    f"{again} ({label})")

def nginx_guard(w, lb):
  """N9: the example FirewallPolicies' tests, and ingress-guard."""
  files = [str(EXAMPLES / n) for n in ("ingress-guard.yaml",
                                       "gateway-guard.yaml")]
  rc, text = w.kf("policy", "test", "--image", w.args.compiler_image,
                  *files)
  ok, detail = guard(w, "ingress-guard", NGINX_NS, NGINX_PODS, lb[0],
                     "ingress-nginx")
  w.results["N9. the example FirewallPolicies pass their tests; "
            "ingress-guard bans the outside after forty connections at "
            "once, shown by bans, drops and explain; another client is "
            "served; unban lifts it"] = (
    rc == 0 and text.count("PASS  FirewallPolicy") == 2 and ok,
    f"policy test ({rc}): "
    f"{[ln for ln in text.splitlines() if 'Firewall' in ln]}; {detail}")

def nginx_rollouts(w, lb):
  """N10: rolling restarts under load."""
  run, args, results = w.run, w.args, w.results

  def roll(ns, what):
    def go():
      run.k("rollout", "restart", "-n", ns, what, quiet=True)
      rollout(run, ns, what, timeout=600)
    return go
  ctl = load(args, lb[0], "blue.example.test", 75, roll(
    NGINX_NS, "deployment/ingress-nginx-controller"))
  f = load(args, lb[0], "blue.example.test", 100, roll(
    "kube-system", "daemonset/f"))
  print(f"rolling restarts under load: the controller {failed(ctl)}, f "
        f"{failed(f)} (failed, sent)", flush=True)
  results["N10. under 200 requests a second from the outside, a "
          "rolling restart of the controller fails at most "
          f"{CONTROLLER_ROLL_MAX:.0%} of them and one of f's DaemonSet "
          f"at most {F_ROLL_MAX:.1%}"] = (
    within(ctl, CONTROLLER_ROLL_MAX) and within(f, F_ROLL_MAX),
    f"the controller's: {ctl}; f's: {f}")

def envoy_gateway(w):
  """G1 to G6."""
  run, results, out = w.run, w.results, w.out
  run.k("apply", "--server-side", "-f", "-",
        stdin=fetch("envoy-gateway.yaml", w.args.cache), quiet=True)
  rollout(run, EG_NS, "deployment/envoy-gateway")
  lbp.apply(run, listener_policies()[1], *gateway_docs())

  def status():
    gw = run.kj("get", "gateway", "-n", "app", "eg").get("status", {})
    cls = run.kj("get", "gatewayclass", "eg").get("status", {})
    conds = {c["type"]: c["status"] for c in (
      gw.get("conditions") or []) + (cls.get("conditions") or [])}
    addrs = [a["value"] for a in gw.get("addresses") or []]
    if conds.get("Accepted") == "True" and conds.get(
        "Programmed") == "True" and addrs:
      return addrs
    return None
  addrs = base.wait("the Gateway programmed", status, timeout=300)
  svc = next(s for s in run.kj("get", "svc", "-n", EG_NS)["items"]
             if s["spec"]["type"] == "LoadBalancer")
  _, pool_text = w.kf("status")
  addr = addrs[0]
  results["G1. Envoy Gateway's GatewayClass is accepted and its "
          "Gateway programmed, with an address from f's pool"] = (
    lb_addresses(run, EG_NS, svc["metadata"]["name"]) == addrs
    and f"{EG_NS}/{svc['metadata']['name']}" in pool_text,
    f"Gateway addresses {addrs}; Service "
    f"{svc['metadata']['name']} ({svc['spec']['externalTrafficPolicy']})")

  def routes():
    return {
      "http": w.answers(lambda h: out.get(addr, h)),
      "https": w.answers(lambda h: out.gets(addr, h)),
      "tcp": {"blue": out.curl(f"http://{addr}:9000/hostname")[1]},
      "tls": {"secure": out.gets(addr, "pass.example.test", port=8443)},
      "udp": {"green": out.udp(addr, 9001, "hostname")}}
  got = base.wait("every route answered", lambda: (
    lambda g: g if all(w.routed(v) for v in g.values()) else None)(
      routes()), timeout=180, every=3)
  xff = out.get(addr, "blue.example.test", "header?key=X-Forwarded-For")
  results["G2. HTTPRoutes: HTTP and HTTPS by host reach both backends, "
          "and the backend is told the outside's address"] = (
    w.routed(got["http"]) and w.routed(got["https"])
    and xff == w.out_ips[0],
    f"{got['http']}; {got['https']}; X-Forwarded-For {xff}")
  results["G3. a TCPRoute, a TLSRoute (passthrough) and a UDPRoute "
          "reach their backends"] = (
    all(w.routed(got[k]) for k in ("tcp", "tls", "udp")),
    str({k: got[k] for k in ("tcp", "tls", "udp")}))
  home = node_of(run, EG_NS, EG_PODS)
  port = next(p["nodePort"] for p in svc["spec"]["ports"]
              if p["port"] == 80)
  via = out.get(w.node_ips[home[0]], "green.example.test", port=port)
  results["G4. the node port of the node that runs Envoy answers"] = (
    (via or "").startswith("green"), f"{home[0]}:{port}: {via}")
  run.k("apply", "-f", "-", stdin=example(
    "envoy-gateway-networkpolicy.yaml", w.api_cidr), quiet=True)
  lbp.apply(run, listener_policies()[0])
  time.sleep(3)
  for d in run.kj("get", "deploy", "-n", EG_NS)["items"]:
    run.k("rollout", "restart", "-n", EG_NS,
          f"deployment/{d['metadata']['name']}", quiet=True)
  for d in run.kj("get", "deploy", "-n", EG_NS)["items"]:
    rollout(run, EG_NS, f"deployment/{d['metadata']['name']}")
  again = base.wait("every route answered under the policies", lambda: (
    lambda g: g if all(w.routed(v) for v in g.values()) else None)(
      routes()), timeout=180, every=3)
  results["G5. NetworkPolicies around Envoy Gateway's controller and "
          "proxies: restarted under them, every route still answers"] = (
    all(w.routed(v) for v in again.values()), f"{again}")
  ok, detail = guard(w, "gateway-guard", EG_NS, EG_PODS, addr,
                     "Envoy Gateway")
  results["G6. gateway-guard bans the outside after forty connections "
          "at once; another client is served; unban lifts it"] = (
    ok, detail)
  return addr

def scenario(run, results, args, work):
  """Every check, into `results`."""
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  w = World(run, args, results)
  ranges, _ends = lbp.pool_ranges(args.docker)
  crt, key = certificate(work)
  lbp.apply(run, lbp.pool(ranges, default=True), *workloads()[:1])
  run.k("create", "secret", "tls", "example-tls", "-n", "app",
        f"--cert={crt}", f"--key={key}", quiet=True)
  lbp.apply(run, *workloads()[1:])
  for d in ("blue", "green", "secure"):
    rollout(run, "app", f"deployment/{d}")
  print(f"the pool: {ranges}; the outside {w.out_ips}, the other client "
        f"{w.other_ips}; nodes {w.node_ips}", flush=True)
  start = time.monotonic()

  def phase(what, fn, *argv):
    out = fn(*argv)
    print(f"[{time.monotonic() - start:4.0f} s] {what}", flush=True)
    return out
  lb = phase("ingress-nginx installed", nginx_install, w)
  home = phase("routing", nginx_routing, w, lb)
  phase("node ports", nginx_nodeports, w, home)
  phase("source ranges", nginx_ranges, w, lb)
  phase("the host network", host_modes, w)
  phase("NetworkPolicies", nginx_policies, w, lb)
  phase("FQDNPolicy", nginx_fqdn, w, lb)
  phase("ingress-guard", nginx_guard, w, lb)
  phase("rolling restarts", nginx_rollouts, w, lb)
  shown = list(lb)
  if not args.skip_envoy:
    shown.append(phase("Envoy Gateway", envoy_gateway, w))
  rc, text = 1, ""
  for _ in range(20):
    rc, text = w.kf("status")
    if rc == 0:
      break
    time.sleep(3)
  results["F1. kubectl f status is healthy and lists the controllers' "
          "addresses"] = (
    rc == 0 and all(a in text for a in shown), f"exit {rc}\n{text}")

def checks(skip_envoy):
  """How many checks a run makes."""
  return 11 if skip_envoy else 17

def main():
  """Create the cluster and the outside, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-ingress")
  ap.add_argument("--image", default="docker.io/library/f:lb-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:lb-dev")
  ap.add_argument("--cache", help="where the controllers' manifests are "
                  "kept (default: <work>/manifests)")
  ap.add_argument("--kube-proxy", action="store_true",
                  help="keep kube-proxy in the cluster")
  ap.add_argument("--encryption", default="", choices=["", "wireguard"])
  ap.add_argument("--skip-envoy", action="store_true",
                  help="ingress-nginx only")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the containers at the end")
  ap.add_argument("--docker", default="docker")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  args.cache = args.cache or str(work / "manifests")
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    (work / "kind.yaml").write_text(kind_config(args.kube_proxy))
    run.sh(args.kind, "create", "cluster", "--name", args.name,
           "--config", work / "kind.yaml", "--kubeconfig",
           work / "kubeconfig")
    run.sh(args.kind, "load", "docker-image", "--name", args.name,
           args.image.split("/")[-1], args.compiler_image.split("/")[-1])
    wanted = [AGNHOST] + images(fetch("ingress-nginx.yaml", args.cache))
    if not args.skip_envoy:
      wanted += images(fetch("envoy-gateway.yaml", args.cache)) + [ENVOY]
    preload(run, args, wanted)
    for name, argv in ((OUTSIDE, ["pause"]),
                       (OTHER, ["netexec", "--http-port=8080"])):
      run.sh(args.docker, "rm", "-f", name, check=False, quiet=True)
      run.sh(args.docker, "run", "-d", "--name", name, "--network", "kind",
             AGNHOST, *argv)
    cp = next(n for n in run.kj("get", "nodes")["items"]
              if "node-role.kubernetes.io/control-plane"
              in n["metadata"].get("labels", {}))
    manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
    manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
    manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                      args.compiler_image, manifest)
    anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
    assert anchor in manifest
    manifest = manifest.replace(anchor, anchor + settings(
      masq.internal_ip(cp, 4), args.kube_proxy, args.encryption))
    run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results, args, work)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
      run.sh(args.docker, "rm", "-f", OUTSIDE, OTHER, LOADER, check=False)
  print()
  ok = len(results) == checks(args.skip_envoy)
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1

if __name__ == "__main__":
  os.environ.setdefault("PYTHONUNBUFFERED", "1")
  sys.exit(main())
