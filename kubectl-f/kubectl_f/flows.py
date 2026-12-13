"""`kubectl f flows`: the connections pods make, from every node.

Each node's agent keeps the flows its node's pod veths admitted as they
opened (docs/observability.md, "Seeing flows"); `f-agent flows` reads
them on one node. This asks every node's agent at once (or one node's,
`--node`) through `kubectl exec`, merges what they answer by time, and
prints each flow once per node that recorded it, the node first: a
connection between pods on two nodes is recorded by both, the sender's
as it left and the receiver's as it was delivered.

`--follow` asks again every `--interval` seconds and prints what is new,
by each agent's own numbering.
"""

import concurrent.futures
import json
import time

from kubectl_f import docs
from kubectl_f import render
from kubectl_f import versions

SELECTOR = "app.kubernetes.io/name=f"

# What `f-agent flows` says on a node with flow records off.
OFF = "flow records are off"

def how_to_enable(version=None):
  """How to turn flow records on, in a person's words; the Helm line
  pinned to `version`, the release the agents run."""
  return (
    "turn them on with `kubectl f install --platform <kind|gke|eks> --set "
    "flow-records=on` (an upgrade in place), with Helm `"
    + versions.helm_upgrade(["config.flow-records=on"], version=version)
    + "`, or by setting flow-records: \"on\" in the f-cni-config "
    "ConfigMap and restarting the f DaemonSet; see "
    + docs.url("observability.md", "seeing-flows-which-connections-pods-make"))

def running_version(pods):
  """The release the agents of `pods` ((pod, node, version) rows) run:
  the newest known, or None."""
  known = [v for _p, _n, v in pods if versions.parse(v)]
  return max(known, key=versions.parse) if known else None

def agent_args(args, limit):
  """The `f-agent flows` arguments for `args`' filters."""
  argv = ["f-agent", "flows", "--json", "-n", str(limit)]
  for flag, value in (("--namespace", args.of), ("--pod", args.pod),
                      ("--service", args.service)):
    if value:
      argv += [flag, value]
  if getattr(args, "no_node", False):
    argv.append("--no-node")
  return argv

def off_text(off, asked, version=None):
  """Which nodes record no flows (`off`, of `asked` nodes), and how to
  turn flow records on (the agents run `version`)."""
  if len(off) == asked:
    where = "every node"
  else:
    where = (f"node{'s' if len(off) > 1 else ''} {', '.join(off)}, so "
             f"{'their' if len(off) > 1 else 'its'} flows are missing")
  return f"flow records are off on {where}; {how_to_enable(version)}"

def ask(kube, namespace, pods, argv, command="flows", off_words=OFF):
  """{node: [row, ...]} from each (pod, node) in `pods` running `argv`
  (`f-agent <command> --json ...`), {node: error} for those that did not
  answer, and the nodes that say `off_words` (the records are off)."""
  out, errors, off = {}, {}, []

  def one(pod, node):
    return node, kube.exec(namespace, pod, argv, container="agent",
                           timeout=60)

  with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    for node, r in pool.map(lambda p: one(*p), pods):
      if r.code != 0:
        text = r.err or r.out
        if any(w in text for w in ("unrecognized arguments",
                                   "invalid choice")):
          errors[node] = [f"this agent has no `f-agent {command}` (f "
                          f"older than {versions.NEEDS[command]})"]
          continue
        if off_words and off_words in text:
          off.append(node)
          continue
        errors[node] = [line for line in text.strip().splitlines()
                        if not line.startswith("command terminated")][
          -1:] or [f"exit {r.code}"]
        continue
      rows = []
      for line in r.out.splitlines():
        line = line.strip()
        if line.startswith("{"):
          rows.append(json.loads(line))
      out[node] = rows
  return out, errors, sorted(off)

def merged(by_node):
  """Every node's flows, each with its `node`, oldest first."""
  rows = [dict(f, node=n) for n, flows in by_node.items() for f in flows]
  return sorted(rows, key=lambda f: (f.get("time", 0), f["node"],
                                     f.get("seq", 0)))

def _end(who):
  if who.get("kind") == "pod":
    return f"{who['namespace']}/{who['name']}"
  if who.get("kind") == "node":
    return f"node/{who['name']}"
  return who.get("address") or "?"

def _allowed(policies, check):
  parts = []
  for d, v in (policies or {}).items():
    if v is None:
      parts.append(f"{d} open")
    elif v == "?":
      parts.append(f"{d} ?")
    elif not v:
      parts.append(f"{d} by none")
    else:
      parts.append(f"{d} " + ", ".join(_policy(p) for p in v))
  return "; ".join(parts) or check or "-"

def _policy(p):
  """One allowing rule: `ns/name[i]`, or an FQDNPolicy's with its
  names (agents since 0.13)."""
  if p.get("kind") != "FQDNPolicy":
    return f"{p['policy']}[{p['rule']}]"
  if p.get("rule") == "dns":
    return f"FQDNPolicy {p['policy']} (DNS)"
  return (f"FQDNPolicy {p['policy']}[{p['rule']}] "
          f"({', '.join(p.get('names') or ())})")

def where(f):
  """Where the flow was recorded, from the packet's way: `sent by
  web/fe` (the sender's veth, `tc_ingress`) or `delivered to db/pg` (the
  receiver's, `tc_egress`); the agent's own words when it gives them."""
  if f.get("where"):
    return f["where"]
  hook = f.get("hook", "")
  if hook == "tc_ingress" and (f.get("src") or {}).get("kind") == "pod":
    return f"sent by {_end(f['src'])}"
  if hook == "tc_egress" and (f.get("dst") or {}).get("kind") == "pod":
    return f"delivered to {_end(f['dst'])}"
  return hook or "?"

def format_flow(f, width=16):
  """One flow as a line: the node (in a column `width` wide), then what
  `f-agent flows` prints."""
  when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(f.get("time", 0)))
  port = f":{f['dst_port']}" if f.get("dst_port") else ""
  svc = ""
  s = f.get("service")
  if s:
    named = (f"{s['namespace']}/{s['name']}:{s['port']}" if s.get("name")
             else "?")
    how = ", NodePort" if s.get("node_port") else ""
    svc = f" via svc {named} ({s['address']}{how})"
  named = f" name {f['name']}" if f.get("name") else ""
  return (f"{f['node']:<{width}} {when}  {_end(f['src'])} -> "
          f"{_end(f['dst'])}{port}/{f.get('proto', '')}{svc}{named}  allowed: "
          f"{_allowed(f.get('policies'), f.get('check'))}  "
          f"({where(f)}: rule {f.get('rule_id', '')})")

def f_pods(kube, namespace, node=None, with_version=False):
  """[(f pod, node)] on every node, or on `node`; with `with_version`
  [(f pod, node, the agent's version or None)]."""
  out = []
  for p in kube.items("pods", namespace, SELECTOR):
    where = p["spec"].get("nodeName")
    if node is None or where == node:
      row = (p["metadata"]["name"], where)
      out.append(row + (versions.pod_version(p),) if with_version else row)
  return out

def fit(pods, err, command="flows"):
  """The (f pod, node) of `pods` (with versions) whose agents have
  `f-agent <command>`; what the others run is said on `err`, and
  whether this kubectl-f is their release."""
  keep, said = [], set()
  for pod, node, version in pods:
    why = versions.too_old(command, version)
    if why:
      if why not in said:
        print(why, file=err)
        said.add(why)
      continue
    keep.append((pod, node))
  for version in sorted({v for _p, _n, v in pods if v}):
    warning = versions.skew(version)
    if warning and not versions.too_old(command, version):
      print(f"warning: {warning}", file=err)
  return keep

def run(kube, args, out, err, sleep=time.sleep):
  """`kubectl f flows`; an exit status."""
  namespace = args.namespace or render.NAMESPACE
  found = f_pods(kube, namespace, args.node, with_version=True)
  if not found:
    print(f"kubectl f flows: no f pod on node {args.node}" if args.node
          else "kubectl f flows: f is not installed", file=err)
    return 2
  pods = fit(found, err)
  if not pods:
    return 2
  by_node, errors, off = ask(kube, namespace, pods,
                             agent_args(args, max(args.limit, 1)))
  for node, why in sorted(errors.items()):
    print(f"kubectl f flows: node {node}: {' '.join(why)}", file=err)
  if off:
    print("kubectl f flows: " + off_text(off, len(pods),
                                         running_version(found)), file=err)
  if not by_node:
    return 1
  rows = merged(by_node)
  if args.limit > 0:
    rows = rows[-args.limit:]

  width = max(len(n) for _p, n in pods)

  def show(rows):
    for f in rows:
      print(json.dumps(f, sort_keys=True) if args.json
            else format_flow(f, width), file=out, flush=True)

  show(rows)
  seen = {(f["node"], f.get("seq")) for f in merged(by_node)}
  while args.follow:
    sleep(args.interval)
    by_node, _, _ = ask(kube, namespace, pods, agent_args(args, 1000))
    new = [f for f in merged(by_node) if (f["node"], f.get("seq"))
           not in seen]
    seen |= {(f["node"], f.get("seq")) for f in new}
    show(new)
  # Flows were missing: not the answer asked for, whatever was shown.
  return 1 if off else 0
