#!/usr/bin/env python3
"""f's observability on a real cluster: metrics and drop events, on kind.

Creates a two-node kind cluster with no other CNI, deploys
deploy/k8s/f-cni.yaml with `drop-events: "on"`, and checks, printing a
transcript:

  1. every node's agent serves /metrics on the node's address, port
     9890, in the Prometheus text format -- scraped from the OTHER node,
     as a Prometheus would -- with fd up, the key series present on
     every node, and the pods annotated for scraping;
  2. Service requests move the Services counter: connections from a
     client to a ClusterIP raise f_service_packets_total{event=
     "translated"} on the client's node by at least as many;
  3. a NetworkPolicy change is table writes on every node and no
     compile: f_agent_table_entries_written_total rises,
     f_agent_compiles_total and f_reloads_total do not, and
     f_agent_policy_stale is 0;
  4. a denied connection (ingress: `other` -> the server, which admits
     role=frontend only) raises f_policy_drops_total{namespace="demo",
     policy="server-from-frontend", direction="ingress"}, and the
     datapath's tally f_drop_events_total{result="recorded"};
  5. `kubectl exec` of `f-agent drops` on the node that dropped it shows
     the denied connection with both pods named, the direction and the
     policy, and port 80;
  6. an egress denial (an `other` pod allowed DNS only) is shown as
     egress, with the source pod and its egress policy, and counted
     under that policy;
  7. an allowed connection adds no drop, and the agent's last pass is
     recent (f_agent_last_sync_age_seconds under 30).

Never touches the machine's own network: everything runs inside kind's
node containers. `--delete` removes the cluster at the end.
"""

import argparse
import json
import pathlib
import re
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402

REPO = base.REPO
PORT = 9890
POLICY = base.POLICY
EGRESS_POLICY = {
  "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
  "metadata": {"name": "other-dns-only", "namespace": "demo"},
  "spec": {
    "podSelector": {"matchLabels": {"role": "other"}},
    "policyTypes": ["Egress"],
    "egress": [{"ports": [{"protocol": "UDP", "port": 53},
                          {"protocol": "TCP", "port": 53}]}]}}
KEY_SERIES = (
  "f_fd_up", "f_fd_info", "f_reloads_total", "f_conntrack_entries",
  "f_endpoints", "f_service_packets_total", "f_table_entries",
  "f_agent_syncs_total", "f_agent_last_sync_age_seconds",
  "f_agent_identities", "f_agent_pods", "f_drop_events_total",
  "f_endpoint_spoofed_total", "f_socket_lb_total",
)
_SAMPLE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})? (\S+)$")
_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')

def parse(text):
  """{(name, frozenset(labels)): value}; raises on a malformed line."""
  out = {}
  typed = set()
  for line in text.splitlines():
    if line.startswith("# TYPE "):
      typed.add(line.split()[2])
      continue
    if line.startswith("#") or not line:
      continue
    m = _SAMPLE.match(line)
    if not m or m.group(1) not in typed:
      raise ValueError(f"not a sample line: {line!r}")
    out[(m.group(1), frozenset(_LABEL.findall(m.group(3) or "")))] = float(
      m.group(4))
  return out

def total(parsed, name, **labels):
  """The sum of `name` over the series that carry `labels`."""
  want = set(labels.items())
  return sum(v for (n, ls), v in parsed.items()
             if n == name and want <= set(ls))

def f_pods(run):
  """node -> the f pod on it."""
  return {p["spec"]["nodeName"]: p["metadata"]["name"]
          for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                          "app.kubernetes.io/name=f")["items"]}

def node_ips(run):
  """node -> its InternalIP."""
  return {n["metadata"]["name"]: next(
    a["address"] for a in n["status"]["addresses"]
    if a["type"] == "InternalIP") for n in run.kj("get", "nodes")["items"]}

def fetch(run, from_pod, url):
  """GET `url` from the agent container of f pod `from_pod`."""
  return run.k("exec", "-n", "kube-system", from_pod, "-c", "agent", "--",
               "python3", "-c",
               "import sys, urllib.request; r = urllib.request.urlopen("
               "sys.argv[1], timeout=10); print(r.headers['Content-Type']);"
               " sys.stdout.write(r.read().decode())", url, quiet=True)

def scrape(run, node, via=None):
  """`node`'s metrics, fetched at its address from `via`'s agent (the
  other node's by default): (content type, parsed)."""
  pods_by_node = f_pods(run)
  ips = node_ips(run)
  via = via or next(n for n in pods_by_node if n != node)
  body = fetch(run, pods_by_node[via], f"http://{ips[node]}:{PORT}/metrics")
  ctype, _, text = body.partition("\n")
  return ctype, parse(text)

def scrape_all(run):
  """{node: parsed}."""
  return {n: scrape(run, n)[1] for n in f_pods(run)}

def drops_json(run, node):
  """`f-agent drops --json` on `node`, parsed."""
  out = run.k("exec", "-n", "kube-system", f_pods(run)[node], "-c",
              "agent", "--", "f-agent", "drops", "--json", "-n", "1000",
              quiet=True)
  return [json.loads(line) for line in out.splitlines() if line.strip()]

def scenario(run, results):
  """Checks 1-7, into `results`."""
  nodes = sorted(n["metadata"]["name"]
                 for n in run.kj("get", "nodes")["items"])
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  base.wait("CoreDNS running", lambda: base.pods(run, "kube-system",
                                                 "k8s-app=kube-dns"))
  run.k("apply", "-f", "-", stdin=json.dumps(base.workloads(nodes)))
  base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 6,
            timeout=300)

  # 1. Scraped across nodes; every key series on every node.
  ctypes, missing, up = {}, {}, {}
  for node in nodes:
    ctype, parsed = base.wait(f"{node}'s metrics", lambda node=node: scrape(
      run, node), timeout=120)
    ctypes[node] = ctype
    have = {name for name, _ in parsed}
    missing[node] = [s for s in KEY_SERIES if s not in have]
    up[node] = total(parsed, "f_fd_up")
  annotated = all(
    p["metadata"].get("annotations", {}).get("prometheus.io/port")
    == str(PORT) and p["metadata"]["annotations"].get(
      "prometheus.io/scrape") == "true"
    for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                    "app.kubernetes.io/name=f")["items"])
  print("\ncontent types:", ctypes, "\nmissing:", missing, "\nfd up:", up)
  results["1. every node serves /metrics on its address; key series "
          "present; pods annotated"] = (
    all(c.startswith("text/plain; version=0.0.4") for c in ctypes.values())
    and not any(missing.values()) and all(v == 1 for v in up.values())
    and annotated,
    f"content types {ctypes}; missing {missing}; f_fd_up {up}; "
    f"annotated {annotated}")

  # 2. Services.
  clients = base.pods(run, "demo", "role")
  client = sorted(c for c in clients if c.startswith("frontend"))[0]
  cnode = clients[client][1]
  svc_ip = run.kj("get", "svc", "-n", "demo", "server")["spec"]["clusterIP"]
  before = total(scrape(run, cnode)[1], "f_service_packets_total",
                 event="translated")
  n = 5
  ok = sum(base.connects(run, client, svc_ip) for _ in range(n))
  after = total(scrape(run, cnode)[1], "f_service_packets_total",
                event="translated")
  results["2. Service requests raise f_service_packets_total"] = (
    ok == n and after - before >= n,
    f"{client} on {cnode} -> {svc_ip}: {ok}/{n} connected; translated "
    f"{before:.0f} -> {after:.0f}")

  # 3. A policy change: table writes on every node, no compile.
  m0 = scrape_all(run)
  p0 = base.in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(POLICY))
  base.wait("the policy in force on every node",
            lambda: all(base.in_force(run)[x] >= p0[x] + 1 for x in p0),
            timeout=120)
  time.sleep(2)
  m1 = scrape_all(run)
  rel = {x: (total(m0[x], "f_reloads_total", result="ok"),
             total(m1[x], "f_reloads_total", result="ok")) for x in nodes}
  comp = {x: (total(m0[x], "f_agent_compiles_total", result="ok"),
              total(m1[x], "f_agent_compiles_total", result="ok"))
          for x in nodes}
  written = {x: (total(m0[x], "f_agent_table_entries_written_total"),
                 total(m1[x], "f_agent_table_entries_written_total"))
             for x in nodes}
  stale = {x: total(m1[x], "f_agent_policy_stale") for x in nodes}
  results["3. a policy change is table writes on every node: "
          "f_agent_table_entries_written_total rises, no compile"] = (
    all(b > a for a, b in written.values())
    and all(b == a for a, b in rel.values())
    and all(b == a for a, b in comp.values())
    and not any(stale.values()),
    f"entries written {written}; f_reloads_total{{ok}} {rel}; "
    f"f_agent_compiles_total{{ok}} {comp}; f_agent_policy_stale {stale}")

  # 4. An ingress denial, counted.
  servers = base.pods(run, "demo", "app=server")
  others = sorted(c for c in clients if c.startswith("other"))
  label = dict(namespace="demo", policy="server-from-frontend",
               direction="ingress")
  d0 = {x: total(m1[x], "f_policy_drops_total", **label) for x in nodes}
  r0_rec = {x: total(m1[x], "f_drop_events_total", result="recorded")
            for x in nodes}
  denied = {(o, s): base.connects(run, o, ip)
            for o in others for s, (ip, _n) in servers.items()}
  time.sleep(3)
  m2 = scrape_all(run)
  d1 = {x: total(m2[x], "f_policy_drops_total", **label) for x in nodes}
  r1_rec = {x: total(m2[x], "f_drop_events_total", result="recorded")
            for x in nodes}
  print("\ndenied:", denied, "\nf_policy_drops_total", d0, "->", d1)
  results["4. a denied connection raises f_policy_drops_total for its "
          "namespace and policy"] = (
    not any(denied.values())
    and sum(d1.values()) - sum(d0.values()) >= len(denied)
    and sum(r1_rec.values()) > sum(r0_rec.values()),
    f"{len(denied)} denied; drops {d0} -> {d1}; recorded "
    f"{r0_rec} -> {r1_rec}")

  # 5. `f-agent drops` names both pods.
  seen = {}
  for x in nodes:
    for ev in drops_json(run, x):
      if (ev["direction"] == "ingress" and ev["dst_port"] == 80
          and ev["src"]["kind"] == "pod" and ev["dst"]["kind"] == "pod"):
        seen.setdefault((ev["src"]["name"], ev["dst"]["name"]), (x, ev))
  pairs = set(denied)
  shown = pairs & set(seen)
  sample = next(iter(seen.values()), (None, {}))
  for x in nodes:
    print(f"\n$ kubectl -n kube-system exec {f_pods(run)[x]} -c agent -- "
          f"f-agent drops -n 5")
    print(run.k("exec", "-n", "kube-system", f_pods(run)[x], "-c", "agent",
                "--", "f-agent", "drops", "-n", "5", quiet=True).rstrip())
  good = all(seen[p][1]["policies"] == ["server-from-frontend"]
             and seen[p][1]["src"]["namespace"] == "demo"
             and seen[p][1]["namespace"] == "demo" for p in shown)
  results["5. `f-agent drops` shows the denied connection with both pods "
          "named"] = (
    shown == pairs and good,
    f"{len(shown)}/{len(pairs)} denied pairs shown; e.g. "
    f"{json.dumps(sample[1], sort_keys=True)[:400]}")

  # 6. An egress denial.
  p2 = base.in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(EGRESS_POLICY))
  base.wait("the egress policy in force on every node",
            lambda: all(base.in_force(run)[x] >= p2[x] + 1 for x in p2),
            timeout=120)
  time.sleep(2)
  elabel = dict(namespace="demo", policy="other-dns-only",
                direction="egress")
  e0 = sum(total(m, "f_policy_drops_total", **elabel)
           for m in scrape_all(run).values())
  other = others[0]
  onode = clients[other][1]
  tgt_name, (tgt_ip, _n) = sorted(servers.items())[0]
  blocked = base.connects(run, other, tgt_ip)
  time.sleep(3)
  e1 = sum(total(m, "f_policy_drops_total", **elabel)
           for m in scrape_all(run).values())
  evs = [ev for ev in drops_json(run, onode)
         if ev["direction"] == "egress" and ev["src"]["name"] == other
         and ev["dst"].get("name") == tgt_name]
  results["6. an egress denial is shown and counted under the source's "
          "egress policy"] = (
    not blocked and e1 > e0 and bool(evs)
    and evs[-1]["policies"] == ["other-dns-only"]
    and evs[-1]["pod"] == other,
    f"{other} -> {tgt_name}: connected {blocked}; drops {e0:.0f} -> "
    f"{e1:.0f}; shown {len(evs)}")

  # 7. An allowed connection adds nothing; the agent is current.
  m3 = scrape_all(run)
  front = sorted(c for c in clients if c.startswith("frontend"))
  a0 = sum(total(m, "f_policy_drops_total") for m in m3.values())
  allowed = all(base.connects(run, f, ip) for f in front
                for _s, (ip, _n) in servers.items())
  time.sleep(3)
  m4 = scrape_all(run)
  a1 = sum(total(m, "f_policy_drops_total") for m in m4.values())
  ages = {x: total(m4[x], "f_agent_last_sync_age_seconds") for x in nodes}
  results["7. an allowed connection adds no drop; every agent's last pass "
          "is recent"] = (
    allowed and a1 == a0 and all(a < 30 for a in ages.values()),
    f"allowed {allowed}; drops {a0:.0f} -> {a1:.0f}; ages {ages}")

def main():
  """Create the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-observe")
  ap.add_argument("--image", default="docker.io/library/f:obs-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:obs-dev")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role> "
                  "(written as root; remove it with sudo)")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
  manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                    args.compiler_image, manifest)
  anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
  assert anchor in manifest
  manifest = manifest.replace(anchor, anchor + '  drop-events: "on"\n')
  try:
    if not args.reuse:
      if args.node_storage:
        for role in ("control-plane", "worker"):
          (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                         exist_ok=True)
      (work / "kind.yaml").write_text(base.kind_config(args.node_storage))
      run.sh(args.kind, "create", "cluster", "--name", args.name,
             "--config", work / "kind.yaml", "--kubeconfig",
             work / "kubeconfig")
      run.sh(args.kind, "load", "docker-image", "--name", args.name,
             args.image.split("/")[-1], args.compiler_image.split("/")[-1])
      run.k("apply", "-f", "-", stdin=manifest)
    scenario(run, results)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == 7
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1

if __name__ == "__main__":
  sys.exit(main())
