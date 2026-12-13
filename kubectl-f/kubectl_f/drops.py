"""`kubectl f drops`: why packets were dropped, from every node.

With `drop-events` on, each node's agent keeps the drops its node's pod
veths made (docs/observability.md, "Seeing drops"); `f-agent drops`
reads them on one node. This asks every node's agent at once (or one
node's, `--node`) through `kubectl exec`, merges what they answer by
time, and prints each drop with the node that made it first, in the
words `f-agent drops` uses: the check that refused it (a NetworkPolicy
direction, or the FirewallPolicy and its rule), both ends, and where
it was dropped.

`--follow` asks again every `--interval` seconds and prints what is new,
by each agent's own numbering.
"""

import datetime
import json
import time

from kubectl_f import docs
from kubectl_f import flows
from kubectl_f import render
from kubectl_f import versions

# What `f-agent drops` says on a node with drop events off.
OFF = "drop events are off"

def how_to_enable(version=None):
  """How to turn drop events on, in a person's words; the Helm line
  pinned to `version`, the release the agents run."""
  return (
    "turn them on with `kubectl f install --platform <kind|gke|eks> --set "
    "drop-events=on` (an upgrade in place), with Helm `"
    + versions.helm_upgrade(["config.drop-events=on"], version=version)
    + "`, or by setting drop-events: \"on\" in the f-cni-config "
    "ConfigMap and restarting the f DaemonSet; see "
    + docs.url("observability.md", "seeing-drops-why-was-this-dropped"))

def off_text(off, asked, version=None):
  """Which nodes record no drops (`off`, of `asked` nodes), and how to
  turn drop events on (the agents run `version`)."""
  if len(off) == asked:
    where = "every node"
  else:
    where = (f"node{'s' if len(off) > 1 else ''} {', '.join(off)}, so "
             f"{'their' if len(off) > 1 else 'its'} drops are missing")
  return f"drop events are off on {where}; {how_to_enable(version)}"

def agent_args(args, limit):
  """The `f-agent drops` arguments for `args`' filters."""
  argv = ["f-agent", "drops", "--json", "-n", str(limit)]
  if args.of:
    argv += ["--namespace", args.of]
  return argv

def _end(who):
  who = who or {}
  if who.get("kind") == "pod":
    return f"{who['namespace']}/{who['name']}"
  if who.get("kind") == "node":
    return f"node/{who['name']}"
  return who.get("address") or "?"

def refused_by(ev):
  """The policy that refused the drop: a FirewallPolicy's name and rule
  (agents since 0.14), else the NetworkPolicies isolating the pod."""
  fw = ev.get("firewall")
  if fw:
    text = f"FirewallPolicy {fw['policy']} rule {fw['index']}"
    if fw.get("text"):
      text += f" ({fw['text']}"
      learned = fw.get("learned") or ()
      if learned:
        text += "; learned table " + ", ".join(learned)
      text += ")"
    return text
  if ev.get("init"):
    # A pod not yet labelled by its node's agent (agents since 0.14).
    pod = (f"{ev.get('namespace')}/{ev['pod']}" if ev.get("pod")
           else "a new pod")
    return f"init: {pod} not yet labelled"
  by = ",".join(ev.get("policies") or ()) or "-"
  return f"policy {ev.get('namespace') or '-'}/{by}"

def format_drop(ev, width=16):
  """One drop as a line: the node (in a column `width` wide), then what
  `f-agent drops` prints."""
  when = datetime.datetime.fromtimestamp(
    ev.get("time", 0), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
  port = f":{ev['dst_port']}" if ev.get("dst_port") else ""
  line = f", line {ev['line']}" if ev.get("line") else ""
  other = (f" [policy 0x{ev.get('policy_id', 0):08x}, not the running "
           "one: rule not named]"
           if ev.get("policy_match") == "differs" else "")
  # A drop by name (agents since 0.18): the name the connection said.
  name = ""
  if "name" in ev:
    name = f" name {ev['name']}" if ev["name"] else " no name"
  return (f"{ev['node']:<{width}} {when}  {ev.get('direction', ''):<8} "
          f"{_end(ev.get('src'))} -> {_end(ev.get('dst'))}{port}/"
          f"{ev.get('proto', '')}{name}  {refused_by(ev)}  "
          f"({ev.get('where', '?')}: {ev.get('zone', '')} "
          f"{ev.get('hook', '')} rule {ev.get('rule_index', '')}{line})"
          f"{other}")

def run(kube, args, out, err, sleep=time.sleep):
  """`kubectl f drops`; an exit status."""
  namespace = args.namespace or render.NAMESPACE
  found = flows.f_pods(kube, namespace, args.node, with_version=True)
  if not found:
    print(f"kubectl f drops: no f pod on node {args.node}" if args.node
          else "kubectl f drops: f is not installed", file=err)
    return 2
  pods = flows.fit(found, err, command="drops")
  if not pods:
    return 2
  by_node, errors, off = flows.ask(kube, namespace, pods,
                                   agent_args(args, max(args.limit, 1)),
                                   command="drops", off_words=OFF)
  for node, why in sorted(errors.items()):
    print(f"kubectl f drops: node {node}: {' '.join(why)}", file=err)
  if off:
    print("kubectl f drops: " + off_text(off, len(pods),
                                         flows.running_version(found)),
          file=err)
  if not by_node:
    return 1
  rows = flows.merged(by_node)
  if args.limit > 0:
    rows = rows[-args.limit:]
  width = max(len(n) for _p, n in pods)

  def show(rows):
    for ev in rows:
      print(json.dumps(ev, sort_keys=True) if args.json
            else format_drop(ev, width), file=out, flush=True)

  show(rows)
  seen = {(ev["node"], ev.get("seq")) for ev in flows.merged(by_node)}
  while args.follow:
    sleep(args.interval)
    by_node, _, _ = flows.ask(kube, namespace, pods, agent_args(args, 1000),
                              command="drops", off_words=OFF)
    new = [ev for ev in flows.merged(by_node)
           if (ev["node"], ev.get("seq")) not in seen]
    seen |= {(ev["node"], ev.get("seq")) for ev in new}
    show(new)
  # Drops were missing: not the answer asked for, whatever was shown.
  return 1 if off else 0
