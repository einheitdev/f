"""`kubectl f status`: node by node, what f knows, and whether anything is
wrong.

The facts come from where they already are, not from logs:

  * the API: each Node's Ready condition and the not-ready taint, the
    f pod on it (ready, restarts, why a container waits), its images;
  * each node's agent: `f-agent status --json` in its container, which
    asks the agent's own `/status` (agent/f_agent/status.py) -- fd up,
    the last pass, NetworkPolicies in force or stale and which, the
    Services left out of the tables, WireGuard peers -- with the
    agent's own list of problems.

The exit status is the verdict: 0 when no node has a problem, 1 when one
has, 2 when f is not installed at all.
"""

import concurrent.futures
import json

from kubectl_f import render
from kubectl_f import versions

SELECTOR = "app.kubernetes.io/name=f"

def _tag(image):
  return render.split_image(image or "")[1] or image or ""

def pod_problems(pod):
  """What is wrong with an f pod, from its status."""
  out = []
  st = pod.get("status", {})
  if pod["metadata"].get("deletionTimestamp"):
    out.append("the f pod is terminating")
  for c in st.get("initContainerStatuses") or ():
    waiting = (c.get("state") or {}).get("waiting")
    if waiting and waiting.get("reason") not in (None, "PodInitializing"):
      out.append(f"init container {c['name']}: {waiting['reason']}"
                 + (f" ({waiting['message'][:160]})"
                    if waiting.get("message") else ""))
  for c in st.get("containerStatuses") or ():
    state = c.get("state") or {}
    if "waiting" in state:
      w = state["waiting"]
      out.append(f"container {c['name']} waits: {w.get('reason', '?')}")
    elif not c.get("ready"):
      out.append(f"container {c['name']} is not ready")
  if not out and st.get("phase") != "Running":
    out.append(f"the f pod is {st.get('phase', 'unknown')}")
  return out

def restarts(pod):
  """The pod's containers' restarts, summed."""
  return sum(c.get("restartCount", 0)
             for c in pod.get("status", {}).get("containerStatuses") or ())

def ask_agent(kube, namespace, pod):
  """(document, error): the node's agent's /status through
  `f-agent status --json` in its container."""
  r = kube.exec(namespace, pod, ["f-agent", "status", "--json"],
                container="agent", timeout=30)
  if r.code in (0, 1):
    try:
      return json.loads(r.out), None
    except ValueError:
      return None, f"f-agent status said: {r.out.strip()[:200]}"
  text = (r.err or r.out).strip().splitlines()
  why = text[-1] if text else f"exit {r.code}"
  if "unrecognized arguments" in why or "invalid choice" in why:
    why = "this agent is older than `f-agent status`"
  return None, f"cannot ask the agent: {why[:200]}"

def node_row(node, pod, doc, error, encryption):
  """One node's facts and problems."""
  name = node["metadata"]["name"]
  ready = any(c.get("type") == "Ready" and c.get("status") == "True"
              for c in node.get("status", {}).get("conditions", ()))
  taints = {t.get("key") for t in node.get("spec", {}).get("taints") or ()}
  row = {"node": name, "node_ready": ready, "pod": None, "pod_ready": False,
         "restarts": 0, "images": {}, "agent": doc, "problems": []}
  if not ready:
    row["problems"].append("the node is not Ready")
  if "f.einheit.dev/agent-not-ready" in taints:
    row["problems"].append("the node still has the not-ready taint")
  if pod is None:
    row["problems"].append("no f pod runs on this node")
    return row
  row["pod"] = pod["metadata"]["name"]
  row["restarts"] = restarts(pod)
  row["images"] = {c["name"]: c["image"]
                   for c in pod["spec"].get("containers", ())}
  pp = pod_problems(pod)
  row["pod_ready"] = not pp
  row["problems"] += pp
  if doc is not None:
    row["problems"] += doc.get("problems") or []
  elif error and not pp:
    row["problems"].append(error)
  if encryption == "wireguard":
    ann = node["metadata"].get("annotations") or {}
    if not ann.get("f.einheit.dev/wireguard-public-key"):
      row["problems"].append("the node publishes no WireGuard key")
  return row

def collect(kube, namespace=render.NAMESPACE, workers=16):
  """The report: {"installed", "encryption", "nodes": [row], "problems"
  (cluster-wide)}."""
  ds = kube.get("daemonset", render.DAEMONSET, namespace)
  if ds is None:
    return {"installed": False, "nodes": [], "problems": [
      f"f is not installed: no DaemonSet {namespace}/{render.DAEMONSET}"]}
  cm = kube.get("configmap", render.CONFIGMAP, namespace) or {}
  config = {k: v for k, v in (cm.get("data") or {}).items()
            if k != "fd.yaml"}
  encryption = config.get("encryption", "none")
  pods = {}
  for p in kube.items("pods", namespace, SELECTOR):
    node = p.get("spec", {}).get("nodeName")
    if node and (node not in pods
                 or not p["metadata"].get("deletionTimestamp")):
      pods[node] = p
  nodes = sorted(kube.items("nodes"), key=lambda n: n["metadata"]["name"])

  def one(node):
    pod = pods.get(node["metadata"]["name"])
    doc, error = None, None
    running = pod is not None and any(
      c["name"] == "agent" and "running" in (c.get("state") or {})
      for c in pod.get("status", {}).get("containerStatuses") or ())
    if running:
      doc, error = ask_agent(kube, namespace, pod["metadata"]["name"])
    return node_row(node, pod, doc, error, encryption)
  with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    rows = list(ex.map(one, nodes))
  problems = []
  running = {_tag(r["images"].get("agent")) for r in rows if r["pod"]}
  if len(running) > 1:
    problems.append("the nodes run different versions of f: "
                    + ", ".join(sorted(running)))
  notes = [w for w in (versions.skew(v) for v in sorted(running)) if w]
  return {"installed": True, "encryption": encryption, "config": config,
          "nodes": rows, "problems": problems, "notes": notes}

def _policy(doc):
  if doc is None:
    return "?"
  p = doc.get("policy") or {}
  if p.get("in_force") is False:
    return f"STALE ({len(p.get('not_in_force') or ())})"
  if p.get("in_force") is None:
    return "not yet"
  return f"in force ({p.get('network_policies', 0)})"

def _services(doc):
  if doc is None:
    return "?"
  s = doc.get("services") or {}
  bad = len(s.get("unprogrammed") or ())
  return f"{s.get('total', 0)}" + (f", {bad} NOT" if bad else "")

def _firewall(doc):
  if doc is None:
    return "?"
  fw = doc.get("firewall") or {}
  enforced = len(fw.get("enforced") or ())
  refused = len(fw.get("refused") or ())
  if not enforced and not refused:
    return "-"
  return f"{enforced} in force" + (f", {refused} REFUSED" if refused
                                   else "")

def _fqdn(doc):
  if doc is None:
    return "?"
  fq = doc.get("fqdn")
  if fq is None:
    # An agent older than the fact.
    return "?"
  n = fq.get("policies", 0)
  if not n:
    return "-"
  stale = (doc.get("policy") or {}).get("in_force") is False
  return f"{n} STALE" if stale else f"{n} in force"

def _wireguard(doc):
  wg = (doc or {}).get("wireguard")
  if not wg:
    return "-"
  return f"{len(wg.get('peers') or ())}/{len(wg.get('expected') or ())}"

def format_report(report):
  """The report as text for a person."""
  if not report["installed"]:
    return "\n".join(report["problems"])
  head = ("NODE", "NODE READY", "F", "VERSION", "POLICY", "FIREWALL",
          "FQDN", "SERVICES", "WIREGUARD")
  rows = [head]
  for r in report["nodes"]:
    doc = r["agent"]
    version = (doc or {}).get("version") or _tag(r["images"].get("agent"))
    f = ("none" if not r["pod"] else
         ("ready" if r["pod_ready"] else "NOT READY")
         + (f", {r['restarts']} restarts" if r["restarts"] else ""))
    rows.append((r["node"], "yes" if r["node_ready"] else "NO", f,
                 version or "?", _policy(doc), _firewall(doc), _fqdn(doc),
                 _services(doc), _wireguard(doc)))
  widths = [max(len(str(row[i])) for row in rows) for i in range(len(head))]
  lines = ["  ".join(str(c).ljust(w) for c, w in zip(row, widths)).rstrip()
           for row in rows]
  bad = [r for r in report["nodes"] if r["problems"]]
  for r in bad:
    lines.append(f"\n{r['node']}:")
    lines += [f"  - {p}" for p in r["problems"]]
  for p in report["problems"]:
    lines.append(f"\n- {p}")
  for note in report.get("notes") or ():
    lines.append(f"\nnote: {note}")
  n = len(report["nodes"])
  if bad or report["problems"]:
    lines.append(f"\nPROBLEMS on {len(bad)} of {n} nodes"
                 + (" and the cluster" if report["problems"] else ""))
  else:
    lines.append(f"\nf is healthy on all {n} nodes")
  return "\n".join(lines)

def verdict(report):
  """The exit status: 0 healthy, 1 problems, 2 not installed."""
  if not report["installed"]:
    return 2
  if report["problems"] or any(r["problems"] for r in report["nodes"]):
    return 1
  return 0

def run(kube, args, out):
  """`kubectl f status`; an exit code."""
  report = collect(kube, args.namespace)
  if args.json:
    print(json.dumps(report, indent=2, sort_keys=True), file=out)
  else:
    print(format_report(report), file=out)
  return verdict(report)
