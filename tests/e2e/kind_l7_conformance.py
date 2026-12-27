#!/usr/bin/env python3
"""The upstream conformance suites with Layer 7 on, and holds active.

docs/conformance.md, "0.18.0-dev with L7 on". The question: does f-l7
in the f pods, and connections held at the pods' veths for it, break
anything the sig-network suites check? Creates a dual-stack two-node
kind cluster with no other CNI and no kube-proxy (as
kind_conformance.py's `--dual-stack`), installs deploy/helm/f with
Helm, the images under test and `l7.enabled` as `--l7` says, drop
events on, and every agent comparing each incremental pass with a full
translation (`F_VERIFY_INCREMENTAL=1`). Beside the suites, in a
namespace of its own (`demo`, kind_l7.py's workloads: a `tls` and a
`plain` client pod on each node, web servers on kind's network that
`www.allowed.test` and `evil.allowed.test` name), `--side` puts:

  * `fqdn`: kind_l7.py's FQDNPolicy with `tls: {requireSNIMatch:
    true}` selecting the `tls` pods, and kind_l7.py's FirewallPolicy
    `no-evil` dropping `evil.allowed.test` by SNI on 443 and by Host on
    80 for the `plain` pods. With Layer 7 both are in force on every
    node and decided at the one park (docs/kubernetes-internals.md,
    "FirewallPolicy by name beside `tls`"): every pod's TCP connections
    to ports 80 and 443 are held, the suites' pods' too, the `tls` pods'
    names decided by the FQDNPolicy and the `plain` pods' evil name
    reset;
  * `firewall`: the FirewallPolicy alone, in force: every pod's TCP
    connections to ports 80 and 443 on every node are held until f-l7
    has read them (the conformance suites' pods' too, whose specs use
    port 80 throughout), and the `plain` pods' evil name is reset;
  * `none`: nothing.

While the suites run, a prober sends each side pod's ClientHello (and
HTTP request head) through its node every `--probe-every` seconds and
compares what came back with what the side and `--l7` say it must
(`expected`). After the suites it records each node's `fctl l7`, the
FirewallPolicy's state on each node, the incremental comparisons, and
writes it all to <work>/l7.json beside kind_conformance.py's
results.json.

`--no-l7` is the baseline: the same cluster, chart, side objects and
prober with `l7.enabled: false`, so a difference between the two runs
is Layer 7's. Without Layer 7 the FQDNPolicy's `requireSNIMatch`
admits nothing by its names, and the FirewallPolicy is in force but
for its rules by name; the prober expects exactly that.

With Layer 7 and a side, the report also says, per node, how many
connections f-l7 decided beyond the prober's own (the suites' pods',
held for the policies' ports), and the drops by name of each policy
counted in the agents' f_policy_drops_total over the run: in `demo`,
each policy's own; anywhere else, none.

Never touches the machine's own network: the nodes and the web servers
are containers on kind's docker network. `--delete` removes the cluster
and the web servers.
"""

import argparse
import collections
import json
import pathlib
import re
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_conformance as kc  # noqa: E402
import kind_dualstack as dual  # noqa: E402
import kind_l7  # noqa: E402
import release_check  # noqa: E402

REPO = base.REPO
sys.path.insert(0, str(REPO / "kubectl-f"))
from kubectl_f import conformance  # noqa: E402

SIDES = ("fqdn", "firewall", "none")
WWW = "www.allowed.test"
EVIL = "evil.allowed.test"

def helm_values(api, l7, routing="native", encryption="none",
                verify=True):
  """The chart's values for a kind cluster without kube-proxy: the API
  seed, NodePorts, the routing and encryption asked for, drop events,
  Layer 7 as `l7` says, and the agents' incremental check."""
  config = {"api-host": api, "api-port": "6443", "nodeports": "1",
            "routing": routing, "drop-events": "on"}
  if encryption != "none":
    config["encryption"] = encryption
  values = {"config": config, "l7": {"enabled": bool(l7)}}
  if verify:
    values["extraEnv"] = {"agent": [
      {"name": "F_VERIFY_INCREMENTAL", "value": "1"}]}
  return values

def image_values(image, compiler_image):
  """`--set`s for the two images, by repository and tag."""
  img, tag = image.rsplit(":", 1)
  cimg, ctag = compiler_image.rsplit(":", 1)
  return ["--set", f"image.repository={img}", "--set", f"image.tag={tag}",
          "--set", f"compilerImage.repository={cimg}",
          "--set", f"compilerImage.tag={ctag}"]

def side_objects(side):
  """The policies `side` puts beside the suites."""
  if side == "fqdn":
    return [kind_l7.POLICY, kind_l7.FIREWALL]
  if side == "firewall":
    return [kind_l7.FIREWALL]
  return []

def expected(side, l7):
  """{(role, sni): word} each probe must see with this side and Layer 7
  on or off. `http:` names a plain HTTP request head to port 80."""
  out = {}
  if side == "none":
    return out
  # Beside the FQDNPolicy's tls too, since the datapath tail.
  plain_evil = "RST" if l7 else "OK"
  out[("plain", WWW)] = "OK"
  out[("plain", EVIL)] = plain_evil
  out[("plain", "http:" + WWW)] = "OK"
  out[("plain", "http:" + EVIL)] = plain_evil
  if side == "fqdn":
    # Without Layer 7, requireSNIMatch admits nothing by the names.
    out[("tls", WWW)] = "OK" if l7 else "NOCONN"
    out[("tls", EVIL)] = "RST" if l7 else "NOCONN"
  else:
    # Not selected by the FirewallPolicy: held for its ports alone
    # (with Layer 7), and let through whatever the name.
    out[("tls", EVIL)] = "OK"
  return out

def probe_round(hello, nodes, fams, want):
  """One round: every side pod on every node, both families, each case
  of `want`. [(pod, family, sni, word, seconds)]."""
  out = []
  for i in range(len(nodes)):
    for (role, sni) in sorted(want):
      for f in fams:
        word, _addr, secs = hello(f"{role}-{i}", WWW, f, sni)
        out.append((f"{role}-{i}", f, sni, word, secs))
  return out

def judge_probes(rounds, want):
  """(ok, counts, misses) of the prober's rounds against `want`. A miss
  is a word other than the one wanted, or a reset that took a second
  or more; ERROR (kubectl exec itself failed) is counted apart and is
  no miss. counts: {"role sni": {word: n}}."""
  counts = collections.defaultdict(collections.Counter)
  misses = []
  for t, results in rounds:
    for pod, fam, sni, word, secs in results:
      role = pod.split("-")[0]
      counts[f"{role} {sni}"][word] += 1
      if word == "ERROR":
        continue
      good = word == want[(role, sni)] and (word != "RST" or secs < 1.0)
      if not good:
        misses.append({"t": t, "pod": pod, "family": fam, "sni": sni,
                       "word": word, "seconds": secs,
                       "want": want[(role, sni)]})
  done = sum(sum(c.values()) - c["ERROR"] for c in counts.values())
  return (done > 0 and not misses,
          {k: dict(v) for k, v in sorted(counts.items())}, misses)

class Prober(threading.Thread):
  """Runs probe_round until stopped, every `every` seconds."""

  def __init__(self, fn, every):
    super().__init__(daemon=True)
    self.fn = fn
    self.every = every
    self.rounds = []
    self.halt = threading.Event()

  def run(self):
    while not self.halt.is_set():
      t0 = time.time()
      try:
        self.rounds.append((t0, self.fn()))
      except Exception as exc:  # noqa: BLE001 - the prober keeps going
        print(f"prober: {exc}", flush=True)
      self.halt.wait(max(0.0, self.every - (time.time() - t0)))

  def stop(self):
    """Stop after the round under way."""
    self.halt.set()
    self.join(timeout=300)

def deploy(run, args, work):
  """Create the cluster, load the images, install the chart."""
  (work / "kind.yaml").write_text(kc.kind_config(
    args.node_storage, dual_stack=True))
  run.sh(args.kind, "create", "cluster", "--name", args.name, "--config",
         work / "kind.yaml", "--kubeconfig", work / "kubeconfig")
  refs = kind_l7_refs(args)
  if refs:
    run.sh(args.kind, "load", "docker-image", "--name", args.name, *refs)
  cp = next(n for n in run.kj("get", "nodes")["items"]
            if n["metadata"]["name"].endswith("-control-plane"))
  api = next(a["address"] for a in cp["status"]["addresses"]
             if a["type"] == "InternalIP" and ":" not in a["address"])
  values = helm_values(api, args.l7, args.routing, args.encryption)
  (work / "values.json").write_text(json.dumps(values, indent=1))
  print(f"values: {json.dumps(values)}", flush=True)
  run.sh(args.helm, "install", "f", REPO / "deploy" / "helm" / "f",
         "--namespace", "kube-system", "--kubeconfig", run.kubeconfig,
         "-f", work / "values.json",
         *image_values(args.image, args.compiler_image))
  run.k("taint", "nodes", "--all", "node-role.kubernetes.io/control-plane-",
        check=False)

def kind_l7_refs(args):
  """The local images kind loads, by the names docker knows."""
  local = "docker.io/library/"
  return [r[len(local):] for r in (args.image, args.compiler_image)
          if r.startswith(local)]

def side_setup(run, args, nodes):
  """kind_l7.py's pods, web servers and test zone; the side's policies,
  waited for on every node. Whether the side pods have IPv6."""
  run.k("apply", "-f", "-",
        stdin=json.dumps(kind_l7.workloads(nodes, args.compiler_image)))
  base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 5,
            timeout=300)
  srv = dual.pod_ips(run, "demo", "role=server")["srv"]
  web = kind_l7.web_servers(run, args.docker, args.compiler_image
                            .split("/")[-1], kind_l7.web_names(args.name))
  kind_l7.corefile(run, web, (srv.get("4"), srv.get("6")))
  objs = side_objects(args.side)
  if objs:
    p0 = base.in_force(run)
    run.k("apply", "-f", "-", stdin=json.dumps(
      {"apiVersion": "v1", "kind": "List", "items": objs}))
    base.wait("the side's policies in force", lambda: all(
      base.in_force(run)[n] >= p0[n] + 1 for n in p0), timeout=300)
  if any(o["kind"] == "FirewallPolicy" for o in objs):
    base.wait("no-evil decided on every node", lambda: all(
      kind_l7.settled(kind_l7.firewall_state(d, "no-evil"))
      for d in kind_l7.agent_status(run).values()), timeout=300, every=3)
  time.sleep(5)
  return bool(web["l7-web"][1]) and "6" in srv

def node_state(run):
  """Per node: `fctl l7` and the FirewallPolicy's state."""
  out = {}
  status = kind_l7.agent_status(run)
  for node, p in kind_l7.f_pods(run).items():
    out[node] = {"fctl_l7": kind_l7.fd_l7(run, p["metadata"]["name"]),
                 "no_evil": kind_l7.firewall_state(status.get(node, {}),
                                                   "no-evil")}
  return out

def held_counts(state):
  """{node: (allowed, denied, held)} from node_state: the connections
  f-l7 decided, and the SYNs the datapath held for it (every pod's
  connection to a held port, the suites' pods' too)."""
  out = {}
  for node, s in state.items():
    d = (s.get("fctl_l7") or {}).get("decided") or {}
    dp = (s.get("fctl_l7") or {}).get("datapath") or {}
    out[node] = (d.get("allowed", 0), d.get("denied", 0), dp.get("syn", 0))
  return out

def prober_decided(rounds, nodes):
  """{node: the probes f-l7 decided there}: every probe a pod on the
  node made that was answered or reset (both sides hold every probe's
  port with Layer 7; NOCONN and ERROR never reached the park)."""
  out = {n: 0 for n in nodes}
  for _t, results in rounds:
    for pod, _fam, _sni, word, _secs in results:
      if word in ("OK", "RST"):
        out[nodes[int(pod.rsplit("-", 1)[1])]] += 1
  return out

def l7_drops(text):
  """{(namespace, policy): n} of the drops by name in one agent's
  /metrics text (f_policy_drops_total with a rule of the `l7` hook)."""
  out = collections.Counter()
  for line in text.splitlines():
    m = re.match(r"f_policy_drops_total\{([^}]*)\}\s+(\S+)", line)
    if not m:
      continue
    labels = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
    if labels.get("rule", "").startswith("l7/"):
      out[(labels.get("namespace", ""), labels.get("policy", ""))] += int(
        float(m.group(2)))
  return dict(out)

def drops_by_node(run, args, nodes):
  """{node: l7_drops} for every node, read from the agents' /metrics
  (release_check.agent_metrics lists the nodes sorted, as `nodes`)."""
  texts = release_check.agent_metrics(run.kubeconfig, args.kubectl,
                                      args.docker)
  return dict(zip(nodes, (l7_drops(t) for t in texts)))

def drops_delta(before, after):
  """{node: {"ns/policy": n}} of the drops by name between two
  drops_by_node readings, the ones that grew."""
  out = {}
  for node, now in after.items():
    was = before.get(node, {})
    out[node] = {f"{ns}/{pol}": n - was.get((ns, pol), 0)
                 for (ns, pol), n in sorted(now.items())
                 if n > was.get((ns, pol), 0)}
  return out

def unnamed_l7_drops(run):
  """{node: [drop]}: the drops by name in `demo` that name no policy
  (`f-agent drops`, as kept by each agent)."""
  out = {}
  for node, p in kind_l7.f_pods(run).items():
    text = run.k("exec", "-n", "kube-system", p["metadata"]["name"], "-c",
                 "agent", "--", "f-agent", "drops", "--json", "-n", "0",
                 "--namespace", "demo", check=False, quiet=True)
    rows = []
    for line in text.splitlines():
      try:
        rows.append(json.loads(line))
      except ValueError:
        pass
    out[node] = [d for d in rows
                 if d.get("hook") == "l7" and not d.get("policies")]
  return out

def judge_drops(delta, side, unnamed=None):
  """(ok, detail): each side policy's drops by name grew on every node,
  every one named a policy, and nothing outside `demo` was dropped by
  name. `unnamed` (unnamed_l7_drops) excuses those of another
  compilation than the one fd ran when it read them (`policy_match`
  `differs`), whose rule fd does not name (docs/observability.md)."""
  want = {"fqdn": ("demo/no-evil", "demo/FQDNPolicy tls-out"),
          "firewall": ("demo/no-evil",)}.get(side, ())
  other = {n: sum(1 for d in (unnamed or {}).get(n, ())
                  if d.get("policy_match") == "differs") for n in delta}
  stray = {}
  for n, d in delta.items():
    s = {k: v for k, v in d.items() if not k.startswith("demo/")}
    if d.get("demo/", 0) > other[n]:
      s["demo/"] = d["demo/"] - other[n]
    stray[n] = s
  ok = bool(delta) and all(
    all(d.get(k, 0) > 0 for k in want) for d in delta.values()) and not any(
    stray.values())
  return ok, (f"{json.dumps(delta)}; of another compilation "
              f"{json.dumps(other)}; outside demo or naming no policy "
              f"{json.dumps(stray)}")

def main():
  """Create, install, put the side, run the suites with the prober,
  report."""
  ap = argparse.ArgumentParser(
    description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--helm", required=True)
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--work", default=str(pathlib.Path(tempfile.gettempdir())
                                        / "f-l7-conformance"))
  ap.add_argument("--cache", default="",
                  help="the upstream test binaries (default <work>/cache)")
  ap.add_argument("--name", default="f-l7conf")
  ap.add_argument("--image", default="docker.io/library/f:dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:dev")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--encryption", choices=("none", "wireguard"),
                  default="none")
  ap.add_argument("--no-l7", dest="l7", action="store_false",
                  help="the baseline: l7.enabled false, all else the same")
  ap.add_argument("--side", choices=SIDES, default="fqdn")
  ap.add_argument("--probe-every", type=float, default=20.0)
  ap.add_argument("--procs", type=int, default=6)
  ap.add_argument("--timeout", default="4h")
  ap.add_argument("--focus", default="")
  ap.add_argument("--node-storage", default="")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists with f and the side in place "
                  "(an earlier run's, with the same --side)")
  ap.add_argument("--delete", action="store_true")
  args = ap.parse_args()
  args.kubectl = str(pathlib.Path(args.kubectl).resolve())
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  want = expected(args.side, args.l7)
  report = {"args": vars(args), "expected": {
    f"{r} {s}": w for (r, s), w in want.items()}}
  summary = None
  results = {}
  try:
    if not args.reuse:
      deploy(run, args, work)
    kc.wait_ready(run)
    nodes = sorted(n["metadata"]["name"]
                   for n in run.kj("get", "nodes")["items"])
    if args.reuse:
      has6 = "6" in dual.pod_ips(run, "demo", "role=server")["srv"]
    else:
      has6 = side_setup(run, args, nodes)
    fams = (4, 6) if has6 else (4,)
    report["before"] = node_state(run)
    drops0 = drops_by_node(run, args, nodes)
    print(f"before the suites: {json.dumps(report['before'])}", flush=True)

    def hello(pod, host, fam, sni):
      return kind_l7.hello(run, pod, host, fam, sni)
    first = probe_round(hello, nodes, fams, want)
    print(f"first probe round: {first}", flush=True)
    prober = Prober(lambda: probe_round(hello, nodes, fams, want),
                    args.probe_every)
    prober.start()
    t0 = time.time()
    try:
      version = kc.server_version(run)
      summary, _rc = conformance.run_suites(
        version, len(nodes), run.kubeconfig, args.kubectl, work,
        run.env(), cache=args.cache or None, procs=args.procs,
        timeout=args.timeout, focus=args.focus, dual_stack=True)
    finally:
      prober.stop()
    report["suites_s"] = round(time.time() - t0)
    report["after"] = node_state(run)
    rounds = [(t0, first)] + prober.rounds
    ok, counts, misses = judge_probes(rounds, want)
    report["probes"] = {"rounds": len(prober.rounds) + 1,
                        "counts": counts, "misses": misses}
    results["the side's probes, before and during the suites"] = (
      ok or not want,
      f"{len(prober.rounds) + 1} rounds; {json.dumps(counts)}; "
      f"{len(misses)} misses {misses[:5]}")
    states = {n: s["no_evil"] for n, s in report["after"].items()}
    if args.side != "none":
      fw_want = "enforced" if args.l7 else "partial"
      results[f"no-evil {fw_want} on every node"] = (
        all(v == fw_want for v in states.values()), json.dumps(states))
    if args.l7 and args.side != "none":
      before = held_counts(report["before"])
      after = held_counts(report["after"])
      probed = prober_decided(rounds, nodes)
      beyond = {n: sum(after[n][:2]) - sum(before.get(n, (0, 0, 0))[:2])
                - probed.get(n, 0) for n in after}
      report["decided_beyond_prober"] = beyond
      results["f-l7 decided the suites' pods' held connections on every "
              "node, beyond the prober's"] = (
        all(v > 0 for v in beyond.values()),
        f"(allowed, denied, held SYNs) before {before}, after {after}; "
        f"the prober's {probed}; beyond {beyond}")
      delta = drops_delta(drops0, drops_by_node(run, args, nodes))
      report["drops_by_name"] = delta
      report["unnamed_l7_drops"] = unnamed_l7_drops(run)
      results["drops by name of each policy on every node, none outside "
              "demo"] = judge_drops(
        delta, args.side, report["unnamed_l7_drops"])
    checks, differs = release_check.incremental_differs(
      release_check.agent_metrics(run.kubeconfig, args.kubectl,
                                  args.docker))
    report["incremental"] = {"compared": checks, "differed": differs}
    results["incremental passes match a full translation"] = (
      checks > 0 and differs == 0,
      f"{checks} compared on {len(nodes)} nodes, {differs} differed")
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
    report["stopped"] = str(exc)
  finally:
    (work / "l7.json").write_text(json.dumps(report, indent=1,
                                             default=str))
    if args.delete:
      for name in kind_l7.web_names(args.name).values():
        run.sh(args.docker, "rm", "-f", name, check=False, quiet=True)
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
  if summary is None:
    return 2
  ok = not conformance.failed(summary) and all(
    p for p, _ in results.values()) and len(results) >= 2
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
