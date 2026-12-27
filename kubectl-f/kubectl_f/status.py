"""`kubectl f status`: node by node, what f knows, and whether anything is
wrong.

The facts come from where they already are, logs last:

  * the API: each Node's Ready condition and the not-ready taint, the
    f pod on it (ready, restarts, why a container waits), its images;
  * each node's agent: `f-agent status --json` in its container, which
    asks the agent's own `/status` (agent/f_agent/status.py) -- fd up,
    the last pass, NetworkPolicies in force or stale and which, the
    Services left out of the tables, WireGuard peers, the LoadBalancer
    addresses it announces (lbstatus.py) -- with the agent's own list
    of problems;
  * for an f pod with a container down, the error that container's log
    ends on (why.py), and CiliumNetworkPolicies f does not enforce
    (cilium.py).

The exit status is the verdict: 0 when no node has a problem, 1 when one
has, 2 when f is not installed at all.
"""

import concurrent.futures
import hashlib
import json
import time

from kubectl_f import cilium
from kubectl_f import configspec
from kubectl_f import install
from kubectl_f import kube as kube_mod
from kubectl_f import lbstatus
from kubectl_f import render
from kubectl_f import versions
from kubectl_f import why

SELECTOR = "app.kubernetes.io/name=f"

# f's CRDs. Deleting one deletes every policy of its kind; the chart
# marks them `keep` so `helm uninstall` leaves them, and a `helm
# rollback` to 0.13's chart, which had no such annotation, takes the
# annotation away again (newcomer pass 4, #2).
CRDS = ("firewallpolicies.f.einheit.dev", "fqdnpolicies.f.einheit.dev",
        "loadbalancerpools.f.einheit.dev")
KEEP = "helm.sh/resource-policy"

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
    elif not c.get("ready") and c["name"] == render.L7_CONTAINER:
      # f-l7 runs and cannot work (its probe: f-l7 --probe ready).
      out.append("container l7 is not ready: f-l7 decides no "
                 "connection by name on this node, and every connection "
                 "an FQDNPolicy's tls holds there is reset")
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

def unkept_crds(kube, names=CRDS):
  """A warning when an f CRD that a Helm release owns lacks
  `helm.sh/resource-policy: keep`, so that `helm uninstall` would delete
  it and every policy of its kind; None when every one has it, when
  none is Helm's, or when the CRDs cannot be read."""
  bare = []
  for name in names:
    try:
      crd = kube.get("customresourcedefinition", name)
    except kube_mod.KubectlError:
      # Not allowed to read CRDs: nothing to say, not a problem.
      return None
    if crd is None:
      continue
    md = crd.get("metadata") or {}
    ann = md.get("annotations") or {}
    lab = md.get("labels") or {}
    helm = ("meta.helm.sh/release-name" in ann
            or lab.get("app.kubernetes.io/managed-by") == "Helm")
    if helm and ann.get(KEEP) != "keep":
      bare.append(name)
  if not bare:
    return None
  return (f"WARNING: CRD {', '.join(bare)} belongs to a Helm release but "
          f"lacks {KEEP}: keep (a `helm rollback` to a 0.13 chart removes "
          f"it), so `helm uninstall` would delete it and every policy of "
          f"its kind. Put it back: kubectl annotate crd {' '.join(bare)} "
          f"{KEEP}=keep")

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
    row = node_row(node, pod, doc, error, encryption)
    if pod is not None and not row["pod_ready"]:
      # A container down: the error its log ends on (why.py).
      why.add(row, kube, namespace, pod)
    return row
  with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    rows = list(ex.map(one, nodes))
  problems = []
  cnp = cilium.policy_warning(*cilium.policies(kube))
  if cnp:
    problems.append(cnp)
  running = {_tag(r["images"].get("agent")) for r in rows if r["pod"]}
  if len(running) > 1:
    problems.append("the nodes run different versions of f: "
                    + ", ".join(sorted(running)))
  notes = [w for w in (versions.skew(v) for v in sorted(running)) if w]
  problems += config_problems(ds, cm)
  unkept = unkept_crds(kube)
  if unkept:
    notes.append(unkept)
  balancer = lbstatus.collect(kube, rows, nodes)
  if balancer:
    problems += balancer["problems"]
  return {"installed": True, "encryption": encryption, "config": config,
          "nodes": rows, "problems": problems, "notes": notes,
          "loadbalancer": balancer}

def config_problems(ds, cm):
  """What is wrong with f-cni-config itself: a value the agents refuse
  (configspec.py), and data that is not what the DaemonSet's pods were
  started with (its config hash, install.stamp_config)."""
  data = cm.get("data") or {}
  out = [f"f-cni-config {p}: the agents refuse to start on it"
         for p in configspec.problems(data)]
  want = (((ds.get("spec") or {}).get("template") or {}).get("metadata")
          or {}).get("annotations", {}).get(install.CONFIG_HASH)
  if want and data and want != install.config_hash(data):
    out.append("f-cni-config is not what the DaemonSet's pods were made "
               "with (its config hash differs): the agents run the "
               "settings they started with. Run the upgrade again (helm "
               "upgrade, or kubectl f install), or kubectl -n "
               "kube-system rollout restart ds/f")
  return out

def _onoff(value, rate_word=None):
  text = str(value or "").strip().lower()
  if text in ("", "0", "off", "false", "no"):
    return "off"
  if text in ("on", "1", "true", "yes") or rate_word is None:
    return "on"
  return f"on ({text} {rate_word})"

def settings_line(config):
  """The settings in force, in one line, from f-cni-config's data:
  routing, encryption, NodePorts, drop events, flow records."""
  c = config or {}
  parts = [f"routing {c.get('routing') or 'native'}",
           f"encryption {c.get('encryption') or 'none'}"]
  if c.get("nodeports") == "1":
    mode = c.get("nodeport-mode") or "snat"
    accel = c.get("nodeport-acceleration") or "off"
    parts.append(f"NodePorts on ({mode}"
                 + (", XDP acceleration" if accel == "xdp" else "") + ")")
  else:
    parts.append("NodePorts off")
  parts.append("drop events " + _onoff(c.get("drop-events"), "a second"))
  parts.append("flow records " + _onoff(c.get("flow-records"), "a second"))
  if c.get("log-level"):
    parts.append(f"log level {c['log-level']}")
  return "settings: " + ", ".join(parts)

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
  rows = fw.get("refused") or ()
  # In force but for its rules by name (agents since 0.18): not as
  # written, and not refused either.
  partial = sum(1 for r in rows if r.get("in_force") == PARTIAL)
  refused = len(rows) - partial
  # Agents since 0.19: a version the node's policy is being compiled
  # and loaded with, not yet in the datapath (or a deleted one still
  # in it).
  pending = len(fw.get("pending") or ())
  if not enforced and not rows and not pending:
    return "-"
  return (f"{enforced} in force"
          + (f", {pending} pending" if pending else "")
          + (f", {partial} PARTIAL" if partial else "")
          + (f", {refused} REFUSED" if refused else ""))

# What an agent's /status says is in force of a FirewallPolicy whose
# rules by name its node does not enforce (f_agent.firewall.facts).
PARTIAL = "all of it but its rules by name"

def _fqdn(doc):
  if doc is None:
    return "?"
  fq = doc.get("fqdn")
  if fq is None:
    # An agent older than the fact.
    return "?"
  n = fq.get("policies", 0)
  if "enforced" in fq:
    # Agents since 0.19: each one in force once fd runs the bundle and
    # the tables with its version (and f-l7 its ruleset), pending until
    # then, refused when the node's policy with it was.
    enforced = len(fq.get("enforced") or ())
    pending = len(fq.get("pending") or ())
    refused = len(fq.get("refused") or ())
    if not enforced and not pending and not refused:
      return "-"
    return (f"{enforced} in force"
            + (f", {pending} pending" if pending else "")
            + (f", {refused} REFUSED" if refused else ""))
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
  lines.append(settings_line(report.get("config")))
  if report.get("loadbalancer"):
    lines += lbstatus.format_section(report["loadbalancer"])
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

def policies_digest(network, fqdn, firewall):
  """One short hash of the policies: each kind's {key: spec}. The
  agent's /status says the same hash of what its last pass put in force
  (agent/f_agent/status.py, `policies_digest`): the two must hash
  alike."""
  doc = {"networkpolicies": network, "fqdnpolicies": fqdn,
         "firewallpolicies": firewall}
  text = json.dumps(doc, sort_keys=True, separators=(",", ":"),
                    default=str)
  return hashlib.sha256(text.encode()).hexdigest()[:16]

def _specs(kube, kind, namespaced=True):
  try:
    items = kube.items(kind, "*" if namespaced else None)
  except kube_mod.KubectlError:
    # A CRD that is not installed: none of them.
    return {}
  out = {}
  for o in items:
    md = o.get("metadata") or {}
    key = (f"{md.get('namespace', 'default')}/{md.get('name', '')}"
           if namespaced else md.get("name", ""))
    spec = o.get("spec")
    out[key] = spec if isinstance(spec, dict) else {}
  return out

def api_digest(kube):
  """`policies_digest` of the policies the API holds now."""
  return policies_digest(_specs(kube, "networkpolicies"),
                         _specs(kube, "fqdnpolicies"),
                         _specs(kube, "firewallpolicies", namespaced=False))

def behind(report, digest):
  """The nodes whose agent has not yet put `digest`'s policies in force
  (or says a FirewallPolicy or FQDNPolicy pending); None when an agent
  does not say (older than the digest)."""
  out = []
  for r in report["nodes"]:
    doc = r["agent"]
    if doc is None:
      out.append(r["node"])
      continue
    have = (doc.get("policy") or {}).get("digest")
    if have is None:
      return None
    # Agents since 0.19: a FirewallPolicy or FQDNPolicy the pass took
    # is pending until fd runs the bundle and tables with its version,
    # and f-l7 its rules by name.
    loading = any((doc.get(k) or {}).get("pending")
                  for k in ("firewall", "fqdn"))
    if have != digest or loading:
      out.append(r["node"])
  return out

def wait(kube, namespace, timeout, clock=time.monotonic, sleep=time.sleep,
         every=1.0):
  """Poll until every node's agent has put the API's policies in
  force (with agents older than 0.13, which do not say, until every node
  is healthy), or `timeout`: (report, the nodes still behind, seconds
  waited)."""
  start = clock()
  while True:
    digest = api_digest(kube)
    report = collect(kube, namespace)
    if not report["installed"]:
      return report, [], clock() - start
    late = behind(report, digest)
    if late is None:
      # Agents older than the digest: wait for health alone.
      if not verdict(report):
        return report, [], clock() - start
      late = [r["node"] for r in report["nodes"] if r["problems"]]
    elif not late:
      # Every agent holds the API's policies; what else is wrong (a
      # FirewallPolicy refused) is the report's to say, not a wait's.
      return report, [], clock() - start
    if clock() - start >= timeout:
      return report, late, clock() - start
    sleep(every)

def run(kube, args, out):
  """`kubectl f status`; an exit code."""
  if getattr(args, "wait", False):
    report, late, took = wait(kube, args.namespace, args.timeout)
    if late:
      report["problems"].append(
        "not yet in force on " + ", ".join(late) + f" after {took:.0f} s: "
        "the latest NetworkPolicy, FQDNPolicy or FirewallPolicy change")
  else:
    report = collect(kube, args.namespace)
  if args.json:
    print(json.dumps(report, indent=2, sort_keys=True), file=out)
  else:
    print(format_report(report), file=out)
  return verdict(report)
