"""What Cilium leaves in the API that f does not act on.

Cilium's CRDs outlive `helm uninstall cilium` (its operator created
them, not the chart), and with them every CiliumNetworkPolicy and
CiliumClusterwideNetworkPolicy. `kubectl get cnp` still lists them as
VALID, which reads as if they were in force; f enforces neither kind.
`kubectl f install` and `kubectl f status` say so, with counts and
names, and point at the translation table (docs/kubernetes.md § From
Cilium).

A CiliumNode object that outlives Cilium's DaemonSet says Cilium ran on
that node: unless the node was cleaned up or rebooted since, Cilium's
datapath is still in its kernel.
"""

from kubectl_f import docs
from kubectl_f import kube as kube_mod

CNP = "ciliumnetworkpolicies"
CCNP = "ciliumclusterwidenetworkpolicies"
NODES = "ciliumnodes"
# How many names a sentence lists.
SHOWN = 8

def _names(kube, kind, namespaced):
  try:
    items = kube.items(kind, "*" if namespaced else None)
  except kube_mod.KubectlError:
    # The CRD is not installed: none of them.
    return []
  out = []
  for o in items:
    md = o.get("metadata") or {}
    out.append(f"{md.get('namespace', '')}/{md.get('name', '')}"
               if namespaced else md.get("name", ""))
  return sorted(out)

def policies(kube):
  """(CiliumNetworkPolicies as namespace/name, CiliumClusterwide-
  NetworkPolicies as name)."""
  return _names(kube, CNP, True), _names(kube, CCNP, False)

def _some(names):
  shown = ", ".join(names[:SHOWN])
  more = len(names) - SHOWN
  return f" ({shown}{f' and {more} more' if more > 0 else ''})"

def policy_warning(cnps, ccnps):
  """The sentence for Cilium's policies, or None when there are none."""
  if not cnps and not ccnps:
    return None
  return (
    f"{len(cnps)} CiliumNetworkPolic{'y' if len(cnps) == 1 else 'ies'}"
    + (_some(cnps) if cnps else "")
    + f" and {len(ccnps)} CiliumClusterwideNetworkPolic"
    + ("y" if len(ccnps) == 1 else "ies")
    + (_some(ccnps) if ccnps else "")
    + " exist and are NOT enforced by f: translate them to "
    "NetworkPolicies, FQDNPolicies and FirewallPolicies, then delete "
    "them ("
    + docs.url("kubernetes.md", "ciliums-policies") + ")")

def leftover_nodes(kube, daemonsets):
  """The nodes a CiliumNode still names while no Cilium DaemonSet runs
  (`daemonsets`: every DaemonSet's name)."""
  if "cilium" in daemonsets:
    return []
  return _names(kube, NODES, False)

def node_warning(nodes):
  """The sentence for Cilium's leftover nodes, or None."""
  if not nodes:
    return None
  return (
    "Cilium was removed, but its CiliumNode objects remain"
    + _some(nodes) + ": unless each node was cleaned up "
    "(`cilium-dbg post-uninstall-cleanup --all-state`, which "
    "deploy/k8s/cilium-cleanup.yaml runs on every node) or rebooted "
    "since, "
    "Cilium's datapath is still in its kernel, and fd will not start "
    "beside its socket load balancer. Clean the nodes up first, then "
    "delete Cilium's CRDs ("
    + docs.url("kubernetes.md", "from-cilium") + ")")

def install_warnings(kube, daemonsets, f_installed=False):
  """Every warning `kubectl f install` adds for Cilium's leftovers; the
  nodes' only before f runs (an upgrade's nodes are f's already)."""
  out = [None if f_installed
         else node_warning(leftover_nodes(kube, daemonsets)),
         policy_warning(*policies(kube))]
  return [w for w in out if w]
