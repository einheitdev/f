"""`kubectl f bans` and `kubectl f unban`: what FirewallPolicies
remembered, on every node, and lifting it.

A FirewallPolicy's learned table (`table banned { kind = ipv4 ttl = 60
}`, written by its own `remember`) is per node and in the datapath
alone. Each node's agent lists its node's entries, with each one's age
and the time its ttl has left, and deletes them (`f-agent bans`, which
asks fd: docs/kubernetes.md, "Seeing and lifting a ban"). These ask
every node's agent at once (or one node's, `--node`) through `kubectl
exec`.

`unban` takes addresses, or pods as `namespace/name` (their addresses),
and deletes them from the chosen tables on every node: the next packet
the policy's `remember` matches writes an entry again, so an unban
lifts a ban, it does not exempt anyone.
"""

import ipaddress
import json

from kubectl_f import flows
from kubectl_f import render

def agent_args(args, delete=()):
  """The `f-agent bans` arguments for `args`' filters."""
  argv = ["f-agent", "bans", "--json"]
  if args.policy:
    argv += ["--policy", args.policy]
  if args.table:
    argv += ["--table", args.table]
  if delete:
    argv += ["--delete", *delete]
  return argv

def _pods(kube, namespace, node, err, command):
  found = flows.f_pods(kube, namespace, node, with_version=True)
  if not found:
    print(f"kubectl f {command}: no f pod on node {node}" if node
          else f"kubectl f {command}: f is not installed", file=err)
    return None
  pods = flows.fit(found, err, command="bans")
  return pods or None

def format_row(row, width=16):
  """One remembered entry as a line, its node first."""
  return (f"{row['node']:<{width}} {row['policy']:<24} {row['table']:<16} "
          f"{row['entry']:<40} {row['age_s']}s ago, "
          f"{row['expires_in_s']}s left of {row['ttl_s']}s")

def run(kube, args, out, err):
  """`kubectl f bans`; an exit status."""
  namespace = args.namespace or render.NAMESPACE
  pods = _pods(kube, namespace, args.node, err, "bans")
  if pods is None:
    return 2
  by_node, errors, _ = flows.ask(kube, namespace, pods, agent_args(args),
                                 command="bans", off_words=None)
  for node, why in sorted(errors.items()):
    print(f"kubectl f bans: node {node}: {' '.join(why)}", file=err)
  rows = sorted((dict(r, node=n) for n, rs in by_node.items() for r in rs),
                key=lambda r: (r["policy"], r["table"], r["node"],
                               -r.get("age_s", 0)))
  width = max(len(n) for _p, n in pods)
  for r in rows:
    print(json.dumps(r, sort_keys=True) if args.json
          else format_row(r, width), file=out)
  if not rows and not args.json and not errors:
    print("nothing remembered: no FirewallPolicy's learned table holds an "
          "entry on " + (f"node {args.node}" if args.node
                         else "any node"), file=out)
  return 1 if errors else 0

def addresses(kube, targets):
  """The addresses `targets` name: each an address, or a pod as
  `namespace/name` (every address it has). KeyError naming a pod that
  does not exist; ValueError naming what is neither."""
  out = []
  for t in targets:
    try:
      out.append(ipaddress.ip_address(t).compressed)
      continue
    except ValueError:
      pass
    ns, sep, name = t.partition("/")
    if not sep or not ns or not name:
      raise ValueError(f"{t} is neither an address nor namespace/pod")
    pod = kube.get("pod", name, ns)
    if pod is None:
      raise KeyError(f"no pod {t}")
    st = pod.get("status") or {}
    ips = [p.get("ip") for p in st.get("podIPs") or () if p.get("ip")]
    if not ips and st.get("podIP"):
      ips = [st["podIP"]]
    if not ips:
      raise KeyError(f"pod {t} has no address")
    out += ips
  return list(dict.fromkeys(out))

def unban(kube, args, out, err):
  """`kubectl f unban`; an exit status: 0 when something was lifted."""
  namespace = args.namespace or render.NAMESPACE
  try:
    addrs = addresses(kube, args.targets)
  except (KeyError, ValueError) as exc:
    print(f"kubectl f unban: {exc.args[0]}", file=err)
    return 2
  pods = _pods(kube, namespace, args.node, err, "unban")
  if pods is None:
    return 2
  by_node, errors, _ = flows.ask(kube, namespace, pods,
                                 agent_args(args, delete=addrs),
                                 command="bans", off_words=None)
  for node, why in sorted(errors.items()):
    print(f"kubectl f unban: node {node}: {' '.join(why)}", file=err)
  lifted = set()
  for node, rows in sorted(by_node.items()):
    for r in rows:
      for a in r.get("removed") or ():
        lifted.add(a)
        print(f"lifted {a} from {r['policy']}'s {r['table']} on node "
              f"{node}", file=out)
  for a in addrs:
    if a not in lifted:
      print(f"{a} was not remembered by any FirewallPolicy"
            + (f" {args.policy}" if args.policy else "")
            + (f" on node {args.node}" if args.node else " on any node"),
            file=out)
  if errors:
    return 1
  return 0 if lifted else 1
