#!/usr/bin/env python3
"""Flow records on a real cluster: which connections pods make, on kind.

Creates a two-node kind cluster with no other CNI, deploys
deploy/k8s/f-cni.yaml with `flow-records: "on"` and an OTLP endpoint (a
sink in the cluster, at a fixed ClusterIP, that prints what it is sent),
and checks, printing a transcript:

  1. pod -> pod: a connection from a client to a server pod on the
     other node is recorded by both nodes -- the sender's as it left
     (`tc_ingress`), the receiver's as it was delivered (`tc_egress`) --
     with both pods named, and the NetworkPolicy that allowed it at the
     receiver; one to a server on the same node, once, by the sender;
  2. pod -> Service: a connection to the Service's ClusterIP is recorded
     with the backend the rules judged and the Service by name;
  3. pod -> external: a connection to an address outside the cluster is
     recorded with the destination as an address and no ingress side;
  4. the metrics: f_flows_total, f_service_flows_total and the
     datapath's tally f_flow_records_total on every node; the tally's
     `recorded` moves with the connections made;
  5. the OTLP sink received the flows as log records, with the Service
     and the pods as attributes, and f_flow_export_total{result="ok"}
     counts them;
  6. `kubectl f flows` (this checkout's kubectl-f) shows the flows of
     both nodes, merged by time, each with its node;
  7. an established connection records nothing more: many requests
     over one connection add one record, not one per request.

Never touches the machine's own network: everything runs inside kind's
node containers. `--delete` removes the cluster at the end.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_observe as observe  # noqa: E402

REPO = base.REPO
# The sink's fixed ClusterIP: the agent runs on the host network, which
# has no cluster DNS, and the address must be in the ConfigMap before
# the sink can run.
SINK_IP = "10.96.200.10"
SINK = """
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
  def do_POST(self):
    body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
    sys.stdout.write(self.path + " " + body.decode() + "\\n")
    sys.stdout.flush()
    self.send_response(200)
    self.send_header("Content-Type", "application/json")
    self.end_headers()
    self.wfile.write(b"{}")
  def log_message(self, *a):
    pass
http.server.ThreadingHTTPServer(("", 4318), H).serve_forever()
"""
EXTERNAL = "192.0.2.10"

def sink(image):
  """The OTLP sink: a Deployment and its Service, in flowsink."""
  return {"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Namespace",
     "metadata": {"name": "flowsink"}},
    {"apiVersion": "apps/v1", "kind": "Deployment",
     "metadata": {"name": "sink", "namespace": "flowsink"},
     "spec": {"replicas": 1,
              "selector": {"matchLabels": {"app": "sink"}},
              "template": {
                "metadata": {"labels": {"app": "sink"}},
                "spec": {"tolerations": [{"operator": "Exists"}],
                         "containers": [{
                           "name": "sink", "image": image,
                           "imagePullPolicy": "Never",
                           "command": ["python3", "-u", "-c", SINK],
                           "ports": [{"containerPort": 4318}]}]}}}},
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "sink", "namespace": "flowsink"},
     "spec": {"clusterIP": SINK_IP, "selector": {"app": "sink"},
              "ports": [{"port": 4318, "targetPort": 4318}]}}]}

def flows_json(run, node):
  """`f-agent flows --json` on `node`, parsed."""
  out = run.k("exec", "-n", "kube-system", observe.f_pods(run)[node], "-c",
              "agent", "--", "f-agent", "flows", "--json", "-n", "4000",
              quiet=True)
  return [json.loads(line) for line in out.splitlines() if line.strip()]

def show_flows(run, node, n=8):
  """Print `f-agent flows -n N` on `node`, as a user would see it."""
  pod = observe.f_pods(run)[node]
  print(f"\n$ kubectl -n kube-system exec {pod} -c agent -- f-agent flows "
        f"--namespace demo -n {n}")
  print(run.k("exec", "-n", "kube-system", pod, "-c", "agent", "--",
              "f-agent", "flows", "--namespace", "demo", "-n", str(n),
              quiet=True).rstrip())

def find(rows, src=None, dst=None, port=None, hook=None, since=0.0):
  """The flows matching, newest last."""
  out = []
  for f in rows:
    if f["time"] < since:
      continue
    if src and f["src"].get("name") != src:
      continue
    if dst and f["dst"].get("name", f["dst"]["address"]) != dst and (
        f["dst"]["address"] != dst):
      continue
    if port and f["dst_port"] != port:
      continue
    if hook and f["hook"] != hook:
      continue
    out.append(f)
  return out

def scenario(run, results, args):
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
  run.k("apply", "-f", "-", stdin=json.dumps(base.POLICY))
  base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 6,
            timeout=300)
  base.wait("the sink", lambda: base.pods(run, "flowsink"), timeout=300)
  time.sleep(5)
  clients = base.pods(run, "demo", "role")
  servers = base.pods(run, "demo", "app=server")
  by_node = {}
  for s, (ip, n) in sorted(servers.items()):
    by_node.setdefault(n, (s, ip))
  client = "frontend-0"
  cnode = clients[client][1]
  other_node = next(n for n in nodes if n != cnode)
  t0 = time.time() - 2
  m0 = observe.scrape_all(run)

  # 1. pod -> pod, across nodes and on one.
  remote, remote_ip = by_node[other_node]
  local = by_node.get(cnode)
  ok_remote = base.connects(run, client, remote_ip)
  ok_local = base.connects(run, client, local[1]) if local else True
  time.sleep(3)
  rows = {n: flows_json(run, n) for n in nodes}
  sent = find(rows[cnode], client, remote, 80, "tc_ingress", t0)
  recv = find(rows[other_node], client, remote, 80, "tc_egress", t0)
  local_rows = (find(rows[cnode], client, local[0], 80, None, t0)
                if local else [])
  for n in nodes:
    show_flows(run, n)
  good = bool(sent and recv) and all(
    f["src"]["namespace"] == "demo" and f["dst"]["namespace"] == "demo"
    and f["policies"].get("ingress") == [
      {"policy": "demo/server-from-frontend", "rule": 0}]
    for f in sent[-1:] + recv[-1:])
  results["1. pod -> pod: recorded by the sender's and the receiver's "
          "node, both pods named, the allowing NetworkPolicy named; once "
          "on one node"] = (
    ok_remote and ok_local and good
    and (not local or [f["hook"] for f in local_rows] == ["tc_ingress"]),
    f"{client}@{cnode} -> {remote}@{other_node}: connected {ok_remote}; "
    f"sender {len(sent)}, receiver {len(recv)}; same node "
    f"{[f['hook'] for f in local_rows]}; e.g. "
    f"{json.dumps(sent[-1] if sent else {}, sort_keys=True)[:600]}")

  # 2. pod -> Service.
  svc_ip = run.kj("get", "svc", "-n", "demo", "server")["spec"]["clusterIP"]
  t1 = time.time() - 1
  ok_svc = base.connects(run, client, svc_ip)
  time.sleep(3)
  rows = {n: flows_json(run, n) for n in nodes}
  via = [f for f in find(rows[cnode], client, None, 80, "tc_ingress", t1)
         if f.get("service")]
  named = bool(via) and via[-1]["service"]["name"] == "server" and (
    via[-1]["service"]["namespace"] == "demo") and (
    via[-1]["service"]["address"] == f"{svc_ip}:80") and (
    via[-1]["dst"]["name"] in servers)
  results["2. pod -> Service: recorded with the backend and the Service "
          "by name"] = (
    ok_svc and named,
    f"{client} -> {svc_ip}:80: connected {ok_svc}; "
    f"{json.dumps(via[-1] if via else {}, sort_keys=True)[:600]}")

  # 3. pod -> external.
  t2 = time.time() - 1
  base.connect(run, client, EXTERNAL, 80)
  time.sleep(3)
  ext = find(flows_json(run, cnode), client, EXTERNAL, 80, "tc_ingress",
             t2)
  results["3. pod -> external: recorded with the address, the egress "
          "side only"] = (
    bool(ext) and ext[-1]["dst"]["kind"] == "external"
    and set(ext[-1]["policies"]) == {"egress"},
    f"{client} -> {EXTERNAL}:80: {len(ext)} record(s); "
    f"{json.dumps(ext[-1] if ext else {}, sort_keys=True)[:400]}")

  # 4. Metrics.
  m1 = observe.scrape_all(run)
  rec = {n: (observe.total(m0[n], "f_flow_records_total",
                           result="recorded"),
             observe.total(m1[n], "f_flow_records_total",
                           result="recorded")) for n in nodes}
  fl = {n: observe.total(m1[n], "f_flows_total", source_namespace="demo")
        for n in nodes}
  svc_flows = sum(observe.total(m1[n], "f_service_flows_total",
                                namespace="demo", service="server")
                  for n in nodes)
  results["4. f_flows_total, f_service_flows_total and "
          "f_flow_records_total on every node, moving"] = (
    all(b > a for a, b in rec.values()) and all(v > 0 for v in fl.values())
    and svc_flows >= 1,
    f"recorded {rec}; f_flows_total{{source_namespace=demo}} {fl}; "
    f"f_service_flows_total{{demo/server}} {svc_flows:.0f}")

  # 5. OTLP.
  time.sleep(3)
  sink_pod = next(iter(base.pods(run, "flowsink")))
  log = run.k("logs", "-n", "flowsink", sink_pod, quiet=True)
  records = []
  for line in log.splitlines():
    path, _, body = line.partition(" ")
    if path != "/v1/logs":
      continue
    for rl in json.loads(body)["resourceLogs"]:
      res = {a["key"]: a["value"].get("stringValue")
             for a in rl["resource"]["attributes"]}
      for sl in rl["scopeLogs"]:
        for r in sl["logRecords"]:
          attrs = {a["key"]: next(iter(a["value"].values()))
                   for a in r["attributes"]}
          records.append((res.get("k8s.node.name"), attrs,
                          r["body"]["stringValue"]))
  with_svc = [r for r in records
              if r[1].get("f.service") == "demo/server"]
  exported = sum(observe.total(m1[n], "f_flow_export_total", result="ok")
                 for n in nodes)
  if records:
    print("\nan OTLP log record the sink received:")
    print(json.dumps(with_svc[-1] if with_svc else records[-1], indent=1))
  results["5. the flows reached the OTLP endpoint as log records, with "
          "the Service and the pods"] = (
    bool(with_svc) and {r[0] for r in records} == set(nodes)
    and with_svc[-1][1].get("f.source.pod") == client
    and exported >= len(with_svc),
    f"{len(records)} records from nodes {sorted({r[0] for r in records})};"
    f" to demo/server {len(with_svc)}; f_flow_export_total{{ok}} "
    f"{exported:.0f}")

  # 6. kubectl f flows.
  env = dict(run.env(), PYTHONPATH=str(REPO / "kubectl-f"))
  r = subprocess.run([sys.executable, "-m", "kubectl_f", "--kubectl",
                      run.kubectl, "--kubeconfig", str(run.kubeconfig),
                      "flows", "--in", "demo", "--pod", client,
                      "--limit", "12"], capture_output=True, text=True,
                     env=env, check=False)
  print("\n$ kubectl f flows --in demo --pod", client, "--limit 12")
  print(r.stdout.rstrip(), r.stderr.rstrip())
  lines = r.stdout.splitlines()
  shown = {ln.split()[0] for ln in lines if ln.strip()}
  results["6. `kubectl f flows` merges every node's flows"] = (
    r.returncode == 0 and shown == set(nodes)
    and any("via svc demo/server" in ln for ln in lines),
    f"exit {r.returncode}; nodes {sorted(shown)}; {len(lines)} lines")

  # 7. Established: many requests, one connection, one record.
  t3 = time.time() - 1
  code, out = keepalive(run, cnode, remote_ip, 20)
  time.sleep(3)
  mine = find(flows_json(run, cnode), "keepalive", remote, 80,
              "tc_ingress", t3)
  theirs = find(flows_json(run, other_node), "keepalive", remote, 80,
                "tc_egress", t3)
  results["7. an established connection records nothing more: 20 "
          "requests over one connection are one record per node"] = (
    code == 0 and len(mine) == 1 and len(theirs) == 1,
    f"keep-alive exit {code} ({out.strip()[-80:]}); records: sender "
    f"{len(mine)}, receiver {len(theirs)}")

def keepalive(run, node, ip, n):
  """`n` HTTP requests over one TCP connection, from a pod demo/keepalive
  on `node` (role frontend, which the policy admits), with the compiler
  image's Python; (0 when it succeeded, its log)."""
  script = (
    "import http.client\n"
    f"c = http.client.HTTPConnection('{ip}', 80, timeout=5)\n"
    f"for _ in range({n}):\n"
    "  c.request('GET', '/hostname')\n"
    "  c.getresponse().read()\n"
    "print('ok')\n")
  name = "keepalive"
  pod = {"apiVersion": "v1", "kind": "Pod",
         "metadata": {"name": name, "namespace": "demo",
                      "labels": {"role": "frontend"}},
         "spec": {"nodeName": node, "restartPolicy": "Never",
                  "tolerations": [{"operator": "Exists"}],
                  "containers": [{"name": "c", "image": run.compiler_image,
                                  "imagePullPolicy": "Never",
                                  "command": ["python3", "-c", script]}]}}
  run.k("apply", "-f", "-", stdin=json.dumps(pod))
  base.wait("the keep-alive client", lambda: run.kj(
    "get", "pod", "-n", "demo", name)["status"].get("phase") in (
      "Succeeded", "Failed"), timeout=180)
  phase = run.kj("get", "pod", "-n", "demo", name)["status"]["phase"]
  log = run.k("logs", "-n", "demo", name, quiet=True)
  return (0 if phase == "Succeeded" else 1), log

def main():
  """Create the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default="/tmp")
  ap.add_argument("--name", default="f-flows")
  ap.add_argument("--image", default="docker.io/library/f:flows")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:flows")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role> "
                  "(written as root; remove it with sudo)")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  run.compiler_image = args.compiler_image
  results = {}
  manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
  manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                    args.compiler_image, manifest)
  anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
  assert anchor in manifest
  manifest = manifest.replace(anchor, anchor + (
    '  flow-records: "on"\n'
    f'  flow-otlp-endpoint: "http://{SINK_IP}:4318"\n'))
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
      run.k("apply", "-f", "-", stdin=json.dumps(sink(args.compiler_image)))
    scenario(run, results, args)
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
