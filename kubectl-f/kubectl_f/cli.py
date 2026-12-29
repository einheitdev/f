"""kubectl f: the command line.

Installed as `kubectl-f` on PATH, kubectl runs it for `kubectl f ...`.
kubectl passes a plugin none of its own flags, so the ones that pick a
cluster (`--kubeconfig`, `--context`) are this command's too.
"""

import argparse
import sys

from kubectl_f import __version__
from kubectl_f import bans
from kubectl_f import connectivity
from kubectl_f import docs
from kubectl_f import drops
from kubectl_f import explain
from kubectl_f import flows
from kubectl_f import install
from kubectl_f import kube as kube_mod
from kubectl_f import platforms
from kubectl_f import policy
from kubectl_f import render
from kubectl_f import status
from kubectl_f import sysdump
from kubectl_f import uninstall

def cluster_options(ap, default=None):
  """--kubeconfig, --context, --kubectl and --namespace; `default`
  argparse.SUPPRESS leaves the top level's values alone."""
  def d(value):
    return value if default is None else default
  ap.add_argument("--kubeconfig", default=d(None),
                  help="the kubeconfig (default: kubectl's)")
  ap.add_argument("--context", default=d(None),
                  help="the kubeconfig context")
  ap.add_argument("--kubectl", default=d("kubectl"),
                  help="the kubectl binary (default: kubectl on PATH)")
  ap.add_argument("-n", "--namespace", default=d(render.NAMESPACE),
                  help="where f runs (default kube-system)")

def build_parser():
  """The command line."""
  ap = argparse.ArgumentParser(
    prog="kubectl f",
    description="f as the cluster's CNI: install it, see whether it is "
    "healthy, and test it.")
  ap.add_argument("--version", action="version",
                  version=f"kubectl-f {__version__}")
  cluster_options(ap)
  # The same after the subcommand: `kubectl f status --context x`.
  common = argparse.ArgumentParser(add_help=False)
  cluster_options(common, argparse.SUPPRESS)
  sub = ap.add_subparsers(dest="command", required=True)

  i = sub.add_parser(
    "install", parents=[common],
    help="install f, then wait until it is the network",
    description="Install f as the cluster's CNI: decide the settings "
    "from the platform and the cluster, apply f's objects (a DaemonSet "
    "in kube-system, its RBAC, two CRDs and the settings, f-cni-config) "
    "with them, and wait until every node runs it. Creates and changes "
    "no cloud resource: what only the cloud can do is printed. "
    f"Every setting: {docs.url('kubernetes.md', 'settings-f-cni-config')}")
  i.add_argument("--platform", required=True, choices=platforms.PLATFORMS)
  i.add_argument("--encryption", choices=("wireguard",), default=None,
                 help="pods' traffic between nodes through WireGuard")
  i.add_argument("--l7", action="store_true",
                 help="run f-l7 beside fd on every node, which reads the "
                 "name a TLS connection says: what FQDNPolicy's "
                 "tls.requireSNIMatch and tls.sniSuffices need "
                 f"({docs.url('kubernetes.md', 'names-in-tls')})")
  i.add_argument("--l7-workers", type=int, metavar="N", default=None,
                 help="f-l7's worker threads, 1 to 4, which decide held "
                 "connections: a node's ceiling on new ones a second "
                 "(default: one a CPU f-l7 may run on, at most 4); with "
                 "--l7")
  i.add_argument("--l7-max-table-entries", type=int, metavar="N",
                 default=None,
                 help="the most entries f-l7 holds in all its tables "
                 "together (the ipcache's too): past it, a ruleset or "
                 "table update is refused and the policies it carries "
                 "are refused on that node, saying why (default: no "
                 "bound); with --l7")
  i.add_argument("--set", action="append", metavar="KEY=VALUE",
                 help="an f-cni-config setting (repeatable), e.g. "
                 "--set drop-events=on")
  i.add_argument("--image", default="",
                 help="the image of f's datapath, which every node runs "
                 f"(default {render.REPOSITORY}:{__version__})")
  i.add_argument("--compiler-image", default="",
                 help="the image of f's node agent and policy compiler, "
                 "which every node runs beside the datapath (default "
                 f"{render.COMPILER_REPOSITORY}:{__version__})")
  i.add_argument("--pod-cidr-pool", default=None,
                 help=f"EKS: the range nodes' pod CIDRs come from "
                 f"(default {platforms.EKS_POOL})")
  i.add_argument("--dry-run", action="store_true",
                 help="print the objects, the equivalent helm command "
                 "and the cloud's steps; change nothing")
  i.add_argument("--force", action="store_true",
                 help="install despite the checks' errors")
  i.add_argument("--no-wait", action="store_true",
                 help="apply and return")
  i.add_argument("--timeout", type=int, default=600,
                 help="seconds to wait for f on every node (default 600)")

  s = sub.add_parser(
    "status", parents=[common],
    help="per node: what f knows, and whether anything is wrong",
    description="Every node: whether it is Ready, its f pod, the agent's "
    "version, NetworkPolicies in force or stale, Services left out, "
    "WireGuard peers. Exit 0 when nothing is wrong, 1 when something "
    "is, 2 when f is not installed.")
  s.add_argument("--json", action="store_true", help="JSON output")
  s.add_argument("--wait", action="store_true",
                 help="wait until every node is healthy and has put in "
                 "force every NetworkPolicy and FQDNPolicy the API holds "
                 "now, and decided every FirewallPolicy; then report")
  s.add_argument("--timeout", type=int, default=120,
                 help="seconds --wait waits (default 120)")

  u = sub.add_parser(
    "uninstall", parents=[common],
    help="remove f from the cluster",
    description="Remove what kubectl f install applied: the DaemonSet "
    "first, waiting until every node's f pod has removed the node's CNI "
    "configuration and routes, then f-cni-config, the RBAC, the "
    "identity numbering and the CRDs (it says how many policies go "
    "with them). Refuses an install made with Helm and prints the helm "
    "uninstall command. Without kube-proxy, Services and DNS stop at "
    "once. What stays on the nodes: "
    f"{docs.url('kubernetes.md', 'switching-cnis')}")
  u.add_argument("--keep-crds", action="store_true",
                 help="keep the FQDNPolicy, FirewallPolicy and "
                 "LoadBalancerPool CRDs, and with them every such "
                 "object, labelled as Helm release "
                 "f's so the chart's helm install adopts them")
  u.add_argument("--dry-run", action="store_true",
                 help="print what would be deleted; change nothing")
  u.add_argument("--timeout", type=int, default=300,
                 help="seconds to wait for f's pods to go (default 300)")

  c = sub.add_parser("connectivity", help="test the cluster's network")
  csub = c.add_subparsers(dest="action", required=True)
  t = csub.add_parser(
    "test", parents=[common],
    help="pods, Services, DNS, NodePorts, NetworkPolicy, IPv6 and "
    "encryption, in a temporary namespace",
    description=connectivity.__doc__.split("\n\n")[0])
  t.add_argument("--image", default=connectivity.AGNHOST,
                 help="the test pods' image (agnhost)")
  t.add_argument("--keep", action="store_true",
                 help="leave the test namespace in place")
  t.add_argument("--conformance", action="store_true",
                 help="then run the upstream NetworkPolicy and Services "
                 "suites against the cluster (an hour or more)")
  t.add_argument("--conformance-work", default="",
                 help="where the suites' binaries and reports go")
  t.add_argument("--procs", type=int, default=6,
                 help="ginkgo's parallel processes (--conformance)")
  t.add_argument("--focus", default="",
                 help="only specs matching this (--conformance)")

  e = sub.add_parser(
    "explain", parents=[common],
    help="what would happen to a packet, and why",
    description=explain.DESCRIPTIONS["explain"],
    add_help=False)
  e.add_argument("--node", default=None,
                 help="ask the agent on this node instead")

  fl = sub.add_parser(
    "flows", parents=[common],
    help="which connections pods make, from every node's agent",
    description=flows.__doc__.split("\n\n")[1].replace("\n", " "))
  fl.add_argument("--node", default=None,
                  help="only the flows this node recorded")
  fl.add_argument("--in", dest="of", default="", metavar="NAMESPACE",
                  help="only flows with a pod (or Service) in this "
                  "namespace at either end")
  fl.add_argument("--pod", default="",
                  help="only flows of this pod (name or namespace/name)")
  fl.add_argument("--service", default="",
                  help="only flows to this Service (name or "
                  "namespace/name)")
  fl.add_argument("--no-node", action="store_true",
                  help="leave out connections from a node itself (the "
                  "kubelet's probes)")
  fl.add_argument("--limit", type=int, default=50,
                  help="at most this many recent flows (default 50)")
  fl.add_argument("--json", action="store_true",
                  help="one JSON object per flow, with its node")
  fl.add_argument("-f", "--follow", action="store_true",
                  help="keep printing new flows")
  fl.add_argument("--interval", type=float, default=2.0,
                  help="seconds between asks with --follow (default 2)")

  dr = sub.add_parser(
    "drops", parents=[common],
    help="why packets were dropped, from every node's agent",
    description=drops.__doc__.split("\n\n")[1].replace("\n", " "))
  dr.add_argument("--node", default=None,
                  help="only the drops this node made")
  dr.add_argument("--in", dest="of", default="", metavar="NAMESPACE",
                  help="only drops whose refused pod is in this namespace")
  dr.add_argument("--limit", type=int, default=50,
                  help="at most this many recent drops (default 50)")
  dr.add_argument("--json", action="store_true",
                  help="one JSON object per drop, with its node")
  dr.add_argument("-f", "--follow", action="store_true",
                  help="keep printing new drops")
  dr.add_argument("--interval", type=float, default=2.0,
                  help="seconds between asks with --follow (default 2)")

  def ban_filters(ap):
    ap.add_argument("--node", default=None, help="only on this node")
    ap.add_argument("--policy", default=None,
                    help="only this FirewallPolicy's learned tables")
    ap.add_argument("--table", default=None,
                    help="only tables of this name, as the policy names "
                    "it (e.g. banned)")

  b = sub.add_parser(
    "bans", parents=[common],
    help="what FirewallPolicies remembered (bans), on every node",
    description=bans.__doc__.split("\n\n")[1].replace("\n", " "))
  ban_filters(b)
  b.add_argument("--json", action="store_true",
                 help="one JSON object per entry, with its node")

  ub = sub.add_parser(
    "unban", parents=[common],
    help="lift a FirewallPolicy's ban now, on every node",
    description=bans.__doc__.split("\n\n")[2].replace("\n", " "))
  ub.add_argument("targets", nargs="+", metavar="ADDRESS|NAMESPACE/POD",
                  help="an address, or a pod (every address it has)")
  ban_filters(ub)

  m = sub.add_parser(
    "simulate", parents=[common],
    help="which policy would decide a packet, with FirewallPolicies "
    "proposed",
    description=explain.DESCRIPTIONS["simulate"],
    add_help=False)
  m.add_argument("--node", default=None,
                 help="ask the agent on this node instead")

  sd = sub.add_parser(
    "sysdump", parents=[common],
    help="collect what f knows (status, logs, settings, policies, "
    "events) into a .tar.gz for a bug report",
    description=sysdump.__doc__.split("\n\n")[1].replace("\n", " ")
    + " No Secret is read.")
  sd.add_argument("-o", "--output", default="",
                  help="the file to write (default "
                  "f-sysdump-<UTC time>.tar.gz here)")

  pol = sub.add_parser("policy", help="FirewallPolicies")
  psub = pol.add_subparsers(dest="action", required=True)
  pt = psub.add_parser(
    "test", parents=[common],
    help="check FirewallPolicies as each node's agent will, offline",
    description=policy.__doc__.split("\n\n")[1].replace("\n", " "))
  pt.add_argument("files", nargs="+", metavar="FILE",
                  help="YAML or JSON with FirewallPolicy objects; - is "
                  "standard input")
  pt.add_argument("--no-bpf", action="store_true",
                  help="the specification and interpreter oracles only, "
                  "as the agent runs them")
  pt.add_argument("--json", action="store_true", help="JSON output")
  pt.add_argument("--image", default="",
                  help="run the check in this compiler image (default: "
                  "in this process where f-agent is installed, else "
                  f"{policy.default_image()})")
  pt.add_argument("--engine", choices=policy.ENGINES, default=None,
                  help="the container engine for --image (default: the "
                  "first on PATH)")
  return ap

def main(argv=None, out=sys.stdout, err=sys.stderr, kube=None):
  """Entry point; an exit code."""
  argv = sys.argv[1:] if argv is None else list(argv)
  ap = build_parser()
  args, rest = ap.parse_known_args(argv)
  if rest and args.command not in ("explain", "simulate"):
    ap.error("unrecognized arguments: " + " ".join(rest))
  if args.command == "policy":
    return policy.run(args, out, err)
  kube = kube or kube_mod.Kubectl(args.kubectl, args.kubeconfig,
                                  args.context)
  try:
    if args.command == "install":
      return install.run(kube, args, out)
    if args.command == "status":
      return status.run(kube, args, out)
    if args.command == "uninstall":
      return uninstall.run(kube, args, out)
    if args.command == "connectivity":
      return connectivity.run(kube, args, out)
    if args.command == "flows":
      return flows.run(kube, args, out, err)
    if args.command == "drops":
      return drops.run(kube, args, out, err)
    if args.command == "bans":
      return bans.run(kube, args, out, err)
    if args.command == "unban":
      return bans.unban(kube, args, out, err)
    if args.command == "sysdump":
      return sysdump.run(kube, args, out)
    return explain.run(kube, rest, out, err, namespace=args.namespace,
                       node=args.node, command=args.command)
  except kube_mod.KubectlError as exc:
    print(f"kubectl f: {exc}", file=err)
    return 2
  except KeyboardInterrupt:
    return 130

if __name__ == "__main__":
  sys.exit(main())
