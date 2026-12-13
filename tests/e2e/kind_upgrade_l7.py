#!/usr/bin/env python3
"""Turning Layer 7 on in an upgrade, and off again, under load.

docs/conformance.md, "0.18.0-dev with L7 on". Creates a dual-stack
two-node kind cluster with no CNI and no kube-proxy, installs the
released chart (`--old-chart`: the OCI chart docs/kubernetes.md
installs, or `git` for deploy/helm/f at the tag) with the released
images and Layer 7 off, and puts in place:

  * kind_upgrade.py's workload: streams (a line every 0.1 s) and new
    connections every 0.5 s to a ClusterIP, the backend pod's address
    and a NodePort, both families, and a role=other pod the
    NetworkPolicy must refuse throughout;
  * kind_l7.py's side pods and web servers (`www.allowed.test`,
    `evil.allowed.test`) and an FQDNPolicy `tls-out` without `tls`
    admitting the `tls` pods to www.allowed.test, in.allowed.test and
    stream.allowed.test on 443;
  * `l7-stream`: a `tls` pod on the control-plane node that sends a
    ClientHello naming stream.allowed.test to a server on kind's
    network, which then streams a line every 0.1 s; touching
    /tmp/reconnect in the pod makes it open its connection again.

Then:

  U1. `helm upgrade` to this tree's chart with the images under test
      and `l7.enabled: true`: the roll timed, every f pod runs f-l7
      Ready and fd says Layer 7 is up;
  U2. no stream (kind_upgrade.py's and l7-stream) lost its connection
      or paused longer than --max-gap through the roll, and every new
      connection from the roll on was answered;
  U3. the NetworkPolicy refused the role=other pod throughout;
  U4. the FQDNPolicy as it was: tls pods reach www.allowed.test from
      both nodes, both families; an address DNS never gave is refused;
  U5. the FQDNPolicy given `tls: {requireSNIMatch: true}`, and beside
      it kind_l7.py's FirewallPolicy `no-evil` dropping
      evil.allowed.test by SNI and by Host for the `plain` pods, both in
      force on every node (docs/kubernetes-internals.md, "FirewallPolicy
      by name beside `tls`"): the tls pods' allowed name is held and
      sent on, another SNI reset within a second; the plain pods'
      www.allowed.test answered, evil.allowed.test reset by SNI and by
      Host; both nodes and families;
  U6. l7-stream reconnected under the policy with `tls` (held, decided
      by f-l7, sent on) and streaming;
  U7. `helm upgrade` with `l7.enabled: false`, by `--off`:
      `policy-first` (the way docs/kubernetes.md says) takes `tls` off
      the FQDNPolicy and deletes `no-evil` first, so no node's policy
      holds a connection when Layer 7 goes; `direct` leaves both in
      force, and each node's bootstrap stages the cluster's policy
      without the rules by name (its bundle held connections, which fd
      without Layer 7 refuses) until its agent's first pass. The roll
      timed; no f pod runs f-l7 and fd says Layer 7 is off; with
      `direct`, `no-evil` in force on every node but for its rules by
      name;
  U8. through that roll no stream lost its connection or paused longer
      than --max-gap (l7-stream's connection, decided by f-l7 before
      it, included) and every new connection was answered; with
      `direct`, every stream answered again within --max-gap-direct
      (the gap and the drops reported); the role=other pod still
      refused;
  U9. holds gone: a plain pod's ClientHello (and HTTP Host) with any
      name goes through;
      without `tls` the names admit the tls pods with any SNI, and with
      it, which needs Layer 7, they admit nothing (docs/kubernetes.md,
      "Names in TLS").

Each check prints PASS or FAIL; <work>/summary.json holds the analysis.
Never touches the machine's own network: everything runs inside kind's
node containers and on kind's docker network. `--delete` removes the
cluster and the containers on kind's network at the end.
"""

import argparse
import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_l7  # noqa: E402
import kind_l7_conformance as l7c  # noqa: E402
import kind_upgrade as up  # noqa: E402

REPO = base.REPO
OCI = "oci://ghcr.io/einheitdev/charts/f"
STREAM_NAME = "stream.allowed.test"
WWW = l7c.WWW
EVIL = l7c.EVIL

# Every stream roll_checks must see: kind_upgrade.py's, both families,
# and l7-stream.
STREAMS = frozenset({"clusterip-v4", "clusterip-v6", "pod-v4", "pod-v6",
                     "nodeport-v4", "nodeport-v6", "l7-stream"})

# After the first TLS record, a line every 0.1 s until the peer goes.
STREAM_SERVER = r"""
import socket, threading, time
def serve(c):
  try:
    buf = b""
    while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], "big"):
      d = c.recv(65536)
      if not d:
        return
      buf += d
    seq = 0
    while True:
      c.sendall(b"UPGREPLY-%08d-%s\n" % (seq, b"x" * 40))
      seq += 1
      time.sleep(0.1)
  except OSError:
    pass
  finally:
    c.close()
s = socket.create_server(("::", 443), family=socket.AF_INET6,
                         dualstack_ipv6=True, backlog=64)
while True:
  c, _ = s.accept()
  threading.Thread(target=serve, args=(c,), daemon=True).start()
"""

# argv: NAME. kind_upgrade.py's events, label l7-stream: a ClientHello
# naming NAME, then lines; again after a drop, or when /tmp/reconnect
# appears (which it removes).
STREAM_CLIENT = r"""
import json, os, socket, ssl, sys, time
name = sys.argv[1]
def log(**kw):
  kw["t"] = time.time()
  kw["label"] = "l7-stream"
  print(json.dumps(kw), flush=True)
def hello():
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
  o = ctx.wrap_bio(inb, outb, server_hostname=name)
  try:
    o.do_handshake()
  except ssl.SSLWantReadError:
    pass
  return outb.read()
while True:
  try:
    c = socket.create_connection((name, 443), timeout=3)
    c.settimeout(3)
    c.sendall(hello())
    log(ev="connect", peer=c.getpeername()[0])
    f = c.makefile("rb")
    while True:
      if os.path.exists("/tmp/reconnect"):
        os.remove("/tmp/reconnect")
        c.close()
        log(ev="reconnect")
        break
      line = f.readline()
      if not line:
        raise OSError("closed")
      log(ev="line", seq=int(line.split(b"-")[1]))
  except (OSError, ValueError) as e:
    log(ev="drop", err=str(e))
    time.sleep(0.5)
"""

def plain_policy():
  """kind_l7.py's FQDNPolicy without `tls`, naming the stream too."""
  p = copy.deepcopy(kind_l7.POLICY)
  del p["spec"]["tls"]
  p["spec"]["egress"][0]["names"].append(STREAM_NAME)
  return p

def tls_policy():
  """The same with `tls: {requireSNIMatch: true}`."""
  p = plain_policy()
  p["spec"]["tls"] = {"requireSNIMatch": True}
  return p

def zone(hosts):
  """CoreDNS's server block for allowed.test from (address, name)s."""
  return ("allowed.test:53 {\n    hosts {\n"
          + "".join(f"        {a} {n}\n" for a, n in hosts if a)
          + "        ttl 300\n    }\n}\n")

def corefile(run, hosts):
  """CoreDNS serves `zone(hosts)` beside its own."""
  cm = run.kj("get", "configmap", "-n", "kube-system", "coredns")
  core = cm["data"]["Corefile"]
  cm["data"]["Corefile"] = core.rstrip("\n") + "\n" + zone(hosts)
  for k in ("resourceVersion", "uid", "creationTimestamp",
            "managedFields"):
    cm["metadata"].pop(k, None)
  run.k("apply", "-f", "-", stdin=json.dumps(cm))
  run.k("rollout", "restart", "deployment", "-n", "kube-system", "coredns")
  run.k("rollout", "status", "deployment", "-n", "kube-system", "coredns",
        "--timeout=180s")

def container_ips(run, docker, name):
  """(IPv4, IPv6) of a container on kind's network."""
  info = json.loads(run.sh(docker, "inspect", name, quiet=True))[0]
  net = info["NetworkSettings"]["Networks"]["kind"]
  return net["IPAddress"], net.get("GlobalIPv6Address") or ""

def old_chart(args, work):
  """The released chart: [reference or path, helm's arguments for it]."""
  if args.old_chart != "git":
    return [args.old_chart, "--version", args.from_version]
  out = work / f"chart-{args.from_version}"
  out.mkdir(parents=True, exist_ok=True)
  tar = subprocess.run(
    ["git", "-C", str(REPO), "archive", f"v{args.from_version}",
     "deploy/helm/f"], capture_output=True, check=True).stdout
  subprocess.run(["tar", "-x", "-C", str(out)], input=tar, check=True)
  return [out / "deploy" / "helm" / "f"]

def helm(run, args, *argv):
  """helm against the cluster."""
  return run.sh(args.helm, *argv, "--namespace", "kube-system",
                "--kubeconfig", run.kubeconfig)

def values_file(work, name, api, args, l7):
  """A values file: helm_values, with the `l7` key only when `l7` is
  not None (0.17.0's schema has none)."""
  values = l7c.helm_values(api, bool(l7), args.routing, args.encryption,
                           verify=False)
  if l7 is None:
    del values["l7"]
  path = work / f"values-{name}.json"
  path.write_text(json.dumps(values, indent=1))
  return path

def firewall_states(run):
  """{node: FirewallPolicy no-evil's state} (kind_l7.firewall_state)."""
  return {n: kind_l7.firewall_state(d, "no-evil")
          for n, d in kind_l7.agent_status(run).items()}

def l7_containers(run):
  """{node: whether its f pod runs an l7 container, and Ready}."""
  out = {}
  for node, p in kind_l7.f_pods(run).items():
    st = {c["name"]: c for c in p["status"].get("containerStatuses", [])}
    out[node] = ("l7" in st, bool(st.get("l7", {}).get("ready")))
  return out

def fd_states(run):
  """{node: fd's `fctl l7` state}."""
  return {n: kind_l7.fd_l7(run, p["metadata"]["name"]).get("state")
          for n, p in kind_l7.f_pods(run).items()}

def hellos(run, cases):
  """[(label, (word, addr, secs), want)] for (label, pod, host, fam,
  sni, want) cases."""
  return [(label, kind_l7.hello(run, pod, host, fam, sni), want)
          for label, pod, host, fam, sni, want in cases]

def matrix(nodes, fams, role, sni, want, host=WWW):
  """Cases for every `role` pod on every node, each family."""
  return [(f"{role}-{i} IPv{f} {sni}", f"{role}-{i}", host, f, sni, want)
          for i in range(len(nodes)) for f in fams]

def apply_policy(run, doc, what):
  """Apply a policy; wait until every node has a new set in force."""
  kind_l7.apply_and_wait(run, doc, what)

def window(evs, t0, t1):
  """The events from `t0` to `t1`."""
  return [e for e in evs if t0 <= e["t"] <= t1]

def roll(run, args, chart, values, images):
  """helm upgrade to `chart` with `values`; seconds until rolled."""
  t0 = time.time()
  helm(run, args, "upgrade", "f", chart, "-f", values, *images)
  up.rolled(run)
  return time.time() - t0, t0

def logs(run, args):
  """Every stream's and probe's events so far."""
  return up.events(
    run.k("-n", up.NS, "logs", "client", quiet=True)
    + run.sh(args.docker, "logs", f"{args.name}-outside", quiet=True)
    + run.k("-n", "demo", "logs", "l7-stream", quiet=True))

def roll_checks(run, args, results, summary, key, t_start, t_end, tag,
                max_gap=None, every_answered=True):
  """U2/U3 or U8: the streams, the new connections and the refused
  pod from `lead` before the roll to --settle after it; the longest gap
  allowed is `max_gap` (--max-gap), and with `every_answered` false the
  new connections that failed are reported, not judged."""
  max_gap = args.max_gap if max_gap is None else max_gap
  rest = args.settle - (time.time() - t_end)
  if rest > 0:
    time.sleep(rest)
  now = time.time()
  evs = logs(run, args)
  report = up.stream_report(evs, t_start, now)
  summary[f"streams_{key}"] = report
  if every_answered:
    ok, detail = up.streams_unbroken(report, max_gap)
    name = (f"{tag} no stream lost its connection or paused longer than "
            f"{max_gap} s; every new connection answered")
  else:
    ok, detail = streams_back(report, max_gap)
    name = (f"{tag} every stream answered again within {max_gap} s "
            "(gaps, drops and failed new connections reported)")
  missing = sorted(STREAMS - set(report))
  if missing:
    ok, detail = False, f"{detail}; no lines at all from {missing}"
  ok2, detail2 = up.probes_answered(report)
  results[name] = (ok and (ok2 or not every_answered), f"{detail}; {detail2}")
  denied = up.events(run.k("-n", up.NS, "logs", "denied", quiet=True))
  return window(denied, t_start - 30, now)

def streams_back(report, max_gap):
  """(ok, detail): every stream has lines and none paused longer than
  `max_gap`, drops allowed (a stream reconnects after one)."""
  bad = {k: v for k, v in report.items()
         if v["lines"] == 0 or v["longest_gap"] is None
         or v["longest_gap"] > max_gap}
  worst = max((v["longest_gap"] or 0 for v in report.values()), default=0)
  drops = {k: len(v["drops"]) for k, v in report.items() if v["drops"]}
  detail = (f"{len(report)} streams, longest gap {worst} s, drops "
            f"{drops or 'none'}")
  if bad:
    detail += "; not back: " + ", ".join(sorted(bad))
  return bool(report) and not bad, detail

def import_argv(docker, node_name):
  """The command that imports a `docker save` stream into a kind
  node's containerd for amd64 alone: `kind load` imports every
  platform, and fails on a released image's attestations."""
  return [docker, "exec", "-i", node_name, "ctr", "--namespace=k8s.io",
          "images", "import", "--platform", "linux/amd64", "--digests",
          "--snapshotter=overlayfs", "-"]

def preload(args, image, node_names):
  """`image`, pulled by docker, into every node's containerd."""
  for n in node_names:
    argv = import_argv(args.docker, n)
    print(f"$ {args.docker} save {image} | {' '.join(argv)}", flush=True)
    save = subprocess.Popen([args.docker, "save", image],
                            stdout=subprocess.PIPE)
    load = subprocess.run(argv, stdin=save.stdout,
                          capture_output=True, text=True, check=False)
    save.stdout.close()
    if save.wait() or load.returncode:
      raise RuntimeError(f"loading {image} into {n}: "
                         f"{load.stderr.strip()[-400:]}")

def scenario(run, args, work, results, summary):
  """Everything from the cluster to the analysis, into `results`."""
  old_image, old_compiler = up.release_images(args.from_version)
  up.create(run, args, work, dual_stack=True)
  cp, wk = up.node(args, "control-plane"), up.node(args, "worker")
  api = up.addresses(run, cp)[4]
  if args.preload:
    # docker on the host pulls them; the nodes' own pulls from ghcr.io
    # took over 15 minutes on this host.
    for image in (old_image, old_compiler):
      run.sh(args.docker, "pull", "-q", "--platform", "linux/amd64", image)
      preload(args, image, [cp, wk])
  helm(run, args, "install", "f", *old_chart(args, work), "-f",
       values_file(work, "old", api, args, None),
       *l7c.image_values(old_image, old_compiler))
  run.k("taint", "nodes", "--all", "node-role.kubernetes.io/control-plane-",
        check=False)
  up.rolled(run)
  summary["images_before"] = up.f_images(run)
  refs = up.local_names(args.image, args.compiler_image)
  if refs:
    run.sh(args.kind, "load", "docker-image", "--name", args.name, *refs)
  up.workload(run, args)
  nodes = [cp, wk]
  run.k("apply", "-f", "-",
        stdin=json.dumps(kind_l7.workloads(nodes, args.compiler_image)))
  base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 5,
            timeout=300)
  srv = l7c.dual.pod_ips(run, "demo", "role=server")["srv"]
  web = kind_l7.web_servers(run, args.docker, args.python_image,
                            kind_l7.web_names(args.name))
  stream = f"{args.name}-l7-stream"
  run.sh(args.docker, "rm", "-f", stream, check=False, quiet=True)
  run.sh(args.docker, "run", "-d", "--name", stream, "--network", "kind",
         "--entrypoint", "python3", args.python_image, "-c", STREAM_SERVER)
  s4, s6 = container_ips(run, args.docker, stream)
  w4, w6 = web["l7-web"]
  corefile(run, [(w4, WWW), (w6, WWW), (w4, EVIL), (w6, EVIL),
                 (srv.get("4"), "in.allowed.test"),
                 (srv.get("6"), "in.allowed.test"),
                 (s4, STREAM_NAME), (s6, STREAM_NAME)])
  apply_policy(run, plain_policy(), "the FQDNPolicy without tls in force")
  up.apply(run, up.pod("l7-stream", cp, args.python_image, STREAM_CLIENT,
                       [STREAM_NAME], {"role": "tls"}, ns="demo"))
  run.k("-n", "demo", "wait", "--for=condition=Ready", "pod/l7-stream",
        "--timeout=300s")
  fams = (4, 6) if w6 and "6" in srv else (4,)
  w2 = web["l7-web2"]
  fqdn_cases = matrix(nodes, fams, "tls", WWW, "OK") + [
    (f"tls-0 -> web2 IPv{f}", "tls-0", w2[0 if f == 4 else 1], f, WWW,
     "NOCONN") for f in fams if w2[0 if f == 4 else 1]]
  before = hellos(run, fqdn_cases)
  kind_l7.judge(results, f"U0. on {args.from_version}: the FQDNPolicy "
                "admits the tls pods by name, refuses an unnamed address",
                before)
  time.sleep(20)

  # U1: Layer 7 on.
  new_images = l7c.image_values(args.image, args.compiler_image)
  secs, t1 = roll(run, args, REPO / "deploy" / "helm" / "f",
                  values_file(work, "l7on", api, args, True), new_images)
  summary["roll_on_s"] = round(secs, 1)
  images = up.f_images(run)
  ready = l7_containers(run)
  states = base.wait("fd's Layer 7 up on every node", lambda: (
    lambda s: s if all(v == "up" or v == "idle" for v in s.values())
    else None)(fd_states(run)), timeout=120)
  results["U1. helm upgrade with l7.enabled: every f pod runs the new "
          "images and f-l7 Ready"] = (
    args.image in images and all(r == (True, True) for r in ready.values()),
    f"roll {summary['roll_on_s']} s; images {images}; l7 {ready}; "
    f"fd {states}")
  denied = roll_checks(run, args, results, summary, "on", t1,
                       t1 + secs, "U2.")
  admitted = [e for e in denied if e.get("ev") == "probe" and e.get("ok")]
  summary["admitted_on"] = [dict(e, at=round(e["t"] - t1, 2))
                            for e in admitted]
  results["U3. the role=other pod refused through the roll"] = (
    bool(denied) and not admitted,
    f"{len(denied)} probes, {len(admitted)} admitted")
  kind_l7.judge(results, "U4. the FQDNPolicy as it was, on the new "
                "release with Layer 7", hellos(run, fqdn_cases))

  apply_policy(run, tls_policy(), "the FQDNPolicy with tls in force")
  run.k("apply", "-f", "-", stdin=json.dumps(kind_l7.FIREWALL))
  fw_on = base.wait("no-evil in force on every node", lambda: (
    lambda s: s if all(v == "enforced" for v in s.values()) else None)(
      firewall_states(run)), timeout=300, every=3)
  time.sleep(3)
  kind_l7.judge(results, "U5. with tls and no-evil: the allowed name held "
                "and sent on, another reset; the plain pods' evil name "
                "reset by SNI and Host", hellos(
                  run, matrix(nodes, fams, "tls", WWW, "OK")
                  + matrix(nodes, fams, "tls", EVIL, "RST")
                  + matrix(nodes, fams, "plain", WWW, "OK")
                  + matrix(nodes, fams, "plain", EVIL, "RST")
                  + matrix(nodes, fams, "plain", "http:" + EVIL, "RST")))
  name = next(k for k in results if k.startswith("U5."))
  ok, detail = results[name]
  results[name] = (ok, f"no-evil {fw_on}; {detail}")
  t_re = time.time()
  run.k("-n", "demo", "exec", "l7-stream", "--", "touch",
        "/tmp/reconnect")
  time.sleep(10)
  evs = [e for e in logs(run, args) if e.get("label") == "l7-stream"]
  after = window(evs, t_re, time.time())
  conns = [e for e in after if e["ev"] == "connect"]
  lines = [e for e in after if e["ev"] == "line"
           and conns and e["t"] > conns[-1]["t"]]
  decided = {n: (s.get("decided") or {}) for n, s in (
    (n, kind_l7.fd_l7(run, p["metadata"]["name"]))
    for n, p in kind_l7.f_pods(run).items())}
  results["U6. l7-stream reconnected through f-l7 and streams"] = (
    bool(conns) and len(lines) > 50,
    f"{len(conns)} connects, {len(lines)} lines since; decided {decided}")
  # Past the roll checks' lead: the reconnect is no gap of the roll's.
  time.sleep(35)

  # U7: Layer 7 off.
  if args.off == "policy-first":
    apply_policy(run, plain_policy(), "the FQDNPolicy without tls in force")
    run.k("delete", "firewallpolicy", "no-evil")
    base.wait("no-evil gone from every node", lambda: all(
      v == "absent" for v in firewall_states(run).values()), timeout=300,
      every=3)
    time.sleep(35)
  secs, t2 = roll(run, args, REPO / "deploy" / "helm" / "f",
                  values_file(work, "l7off", api, args, False), new_images)
  summary["roll_off_s"] = round(secs, 1)
  ready = l7_containers(run)
  states = fd_states(run)
  fw_want = "partial" if args.off == "direct" else "absent"
  try:
    fw_off = base.wait(f"no-evil {fw_want} on every node", lambda: (
      lambda s: s if all(v == fw_want for v in s.values()) else None)(
        firewall_states(run)), timeout=120, every=3)
  except RuntimeError:
    fw_off = None
  results[f"U7. helm upgrade with l7.enabled false ({args.off}): no f-l7, "
          f"fd says Layer 7 is off, no-evil {fw_want}"] = (
    all(r == (False, False) for r in ready.values())
    and all(s not in ("up", "idle") for s in states.values())
    and bool(fw_off),
    f"roll {summary['roll_off_s']} s; l7 {ready}; fd {states}; "
    f"no-evil {fw_off or firewall_states(run)}")
  gap = args.max_gap if args.off == "policy-first" else args.max_gap_direct
  denied = roll_checks(run, args, results, summary, "off", t2,
                       t2 + secs, "U8.", gap, args.off == "policy-first")
  admitted = [e for e in denied if e.get("ev") == "probe" and e.get("ok")]
  summary["admitted_off"] = [dict(e, at=round(e["t"] - t2, 2))
                             for e in admitted]
  summary["bootstrap_off"] = run.k(
    "-n", "kube-system", "logs", "-l", "app.kubernetes.io/name=f", "-c",
    "bootstrap", "--prefix", check=False, quiet=True)
  results["U8. the role=other pod refused through the roll"] = (
    bool(denied) and not admitted,
    f"{len(denied)} probes, {len(admitted)} admitted")
  gone = hellos(run, matrix(nodes, fams, "plain", EVIL, "OK")
                + matrix(nodes, fams, "plain", "http:" + EVIL, "OK"))
  if args.off == "direct":
    gone += hellos(run, matrix(nodes, fams, "tls", WWW, "NOCONN"))
    apply_policy(run, plain_policy(), "the FQDNPolicy without tls in force")
  gone += hellos(run, matrix(nodes, fams, "tls", WWW, "OK")
                 + matrix(nodes, fams, "tls", EVIL, "OK"))
  if args.off == "policy-first":
    apply_policy(run, tls_policy(), "the FQDNPolicy with tls in force")
    gone += hellos(run, matrix(nodes, fams, "tls", WWW, "NOCONN"))
  kind_l7.judge(results, "U9. holds gone: any SNI goes through; "
                "without tls the names admit any SNI; requireSNIMatch "
                "without Layer 7 admits nothing", gone)

def main():
  """Create, install the old release, turn Layer 7 on, off, report."""
  ap = argparse.ArgumentParser(
    description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--helm", required=True)
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--name", default="f-upgrade-l7")
  ap.add_argument("--work", default=str(pathlib.Path(tempfile.gettempdir())
                                        / "f-upgrade-l7"))
  ap.add_argument("--from", dest="from_version", default="0.17.0",
                  metavar="VERSION")
  ap.add_argument("--old-chart", default=OCI,
                  help="the released chart: an OCI reference installed "
                  "with --version VERSION, or `git` for deploy/helm/f at "
                  "the tag v<VERSION>")
  ap.add_argument("--image", default="docker.io/library/f:dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:dev")
  ap.add_argument("--python-image", default="python:3.13-alpine",
                  help="the streams' pods', l7-stream's and the containers "
                  "on kind's network's image (kind_upgrade.py runs the "
                  "outside client with its entrypoint); the side pods run "
                  "--compiler-image")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--encryption", choices=("none", "wireguard"),
                  default="none")
  ap.add_argument("--preload", action="store_true",
                  help="pull the released images with docker and load them "
                  "into the nodes, rather than have the nodes pull them")
  ap.add_argument("--settle", type=int, default=60,
                  help="seconds of streams after each roll")
  ap.add_argument("--max-gap", type=float, default=1.0)
  ap.add_argument("--off", choices=("policy-first", "direct"),
                  default="policy-first",
                  help="how Layer 7 is turned off (U7): tls taken off the "
                  "FQDNPolicy first, or with it in force")
  ap.add_argument("--max-gap-direct", type=float, default=10.0,
                  help="with --off direct, the longest a stream may be "
                  "without lines across the roll")
  ap.add_argument("--delete", action="store_true")
  args = ap.parse_args()
  args.kubectl = str(pathlib.Path(args.kubectl).resolve())
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results, summary = {}, {"args": vars(args)}
  try:
    scenario(run, args, work, results, summary)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
    summary["stopped"] = str(exc)
  finally:
    (work / "summary.json").write_text(json.dumps(summary, indent=1,
                                                  default=str))
    if args.delete:
      for name in [f"{args.name}-outside", f"{args.name}-l7-stream",
                   *kind_l7.web_names(args.name).values()]:
        run.sh(args.docker, "rm", "-f", name, check=False, quiet=True)
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  return up.report_results(results, 11)

if __name__ == "__main__":
  sys.exit(main())
