"""`kubectl f uninstall`: take f off the cluster, as `kubectl delete -f`
of the release's manifest would, in the order that lets every node
clean up after itself.

1. Refuse a Helm install: Helm owns those objects, and `helm uninstall`
   is the one command that removes them and Helm's record of them.
2. Delete the DaemonSet first, and wait until its pods are gone. Each
   pod's preStop hook (agent/f_agent/uninstall.py) sees the DaemonSet
   being deleted and removes the node's CNI configuration, the plugin
   and its routes, and tells fd to detach. It asks the API with the
   agent's own account, so the RBAC goes after the pods, not with them.
3. Delete the rest of the manifest's objects -- f-cni-config, the RBAC,
   the ServiceAccount, the Leases' namespace f-lb, the CRDs (and with
   them every FQDNPolicy, FirewallPolicy and LoadBalancerPool, unless
   `--keep-crds`) -- and the identity numbering the agents kept
   (ConfigMap f-identities).

What stays on the nodes is what docs/kubernetes.md, "Removing f", says
stays: running pods keep their veths until recreated, the BPF pins go
at the next reboot, /var/lib/f is left. On a cluster without
kube-proxy, f was what translated Services: they stop, DNS with them,
the moment f's pods go, and the command says so.

With `--keep-crds` the CRDs are labelled as Helm's release `f` in the
namespace (`helm_stamp`), so the chart's `helm install f` adopts them,
and with them every policy, instead of refusing them as another
owner's.
"""

import time

from kubectl_f import docs
from kubectl_f import kube as kube_mod
from kubectl_f import platforms
from kubectl_f import render

# The ConfigMap the agents number identities in: theirs, not the
# manifest's, and f's all the same.
IDENTITIES = "f-identities"
POD_SELECTOR = "app.kubernetes.io/name=f"

def plan(objects=None, keep_crds=False, namespace=render.NAMESPACE):
  """(the DaemonSet's (kind, name, namespace), the rest in delete
  order): every object of the manifest, the DaemonSet first and the
  CRDs last."""
  objects = render.load() if objects is None else objects
  rest = []
  ds = None
  for o in objects:
    md = o["metadata"]
    item = (o["kind"], md["name"], md.get("namespace"))
    if o["kind"] == "DaemonSet" and md["name"] == render.DAEMONSET:
      ds = item
    elif o["kind"] == "CustomResourceDefinition":
      continue
    else:
      rest.append(item)
  rest.append(("ConfigMap", IDENTITIES, namespace))
  if not keep_crds:
    rest += [("CustomResourceDefinition", o["metadata"]["name"], None)
             for o in objects if o["kind"] == "CustomResourceDefinition"]
  return ds, rest

# The f policies deleting the CRDs deletes: (kind, resource, namespace
# to list them in: "*" for every namespace, None for cluster-scoped).
POLICY_KINDS = (("FirewallPolicy", "firewallpolicies", None),
                ("FQDNPolicy", "fqdnpolicies", "*"),
                ("LoadBalancerPool", "loadbalancerpools", None))
# How many of each kind are named.
NAMED = 3

def policies(kube):
  """{kind: [name or namespace/name, ...]} of the FirewallPolicies,
  FQDNPolicies and LoadBalancerPools the cluster holds; a CRD that is
  not there holds none."""
  out = {}
  for kind, resource, namespace in POLICY_KINDS:
    try:
      items = kube.items(resource, namespace)
    except kube_mod.KubectlError:
      items = []
    names = []
    for o in items:
      md = o.get("metadata") or {}
      ns = md.get("namespace")
      names.append(f"{ns}/{md['name']}" if ns else md["name"])
    out[kind] = sorted(names)
  return out

def _plural(n, kind):
  if n == 1:
    return f"1 {kind}"
  return f"{n} {kind[:-1]}ies" if kind.endswith("y") else f"{n} {kind}s"

def policies_text(found):
  """What deleting the CRDs deletes, in one sentence."""
  parts = []
  for kind, _r, _n in POLICY_KINDS:
    names = found.get(kind) or []
    if not names:
      continue
    shown = ", ".join(names[:NAMED])
    if len(names) > NAMED:
      shown += f" and {len(names) - NAMED} more"
    parts.append(f"{_plural(len(names), kind)} ({shown})")
  if not parts:
    return ("Deleting the CRDs deletes every FQDNPolicy, FirewallPolicy "
            "and LoadBalancerPool with them; the cluster has none now.")
  return (f"Deleting the CRDs deletes {' and '.join(parts)} with them "
          f"(--keep-crds keeps them).")

def has_kube_proxy(kube):
  """Whether a kube-proxy DaemonSet runs, in any namespace."""
  return any(d["metadata"]["name"] == "kube-proxy"
             for d in kube.items("daemonsets", "*"))

def network_text(proxy, dry_run=False):
  """What happens to the pods' network once f is gone (`dry_run`: once
  it would be)."""
  if dry_run and not proxy:
    return ("There is no kube-proxy, and f is what translates Services: "
            "once f's pods go, Services, including the cluster's DNS, stop "
            "working at once, and nothing translates them until the next "
            "CNI or a kube-proxy does.")
  if proxy:
    return ("Pods that ran on it keep their old network, unpoliced, until "
            "they are recreated: recreate them once the next CNI runs.")
  return ("There is no kube-proxy, and f was what translated Services: "
          "Services, including the cluster's DNS, stop working now, and "
          "nothing translates them until the next CNI or a kube-proxy "
          "does. Pods that ran on f keep their addresses, unpoliced, "
          "until they are recreated: recreate them once the next CNI runs.")

# What Helm reads to adopt an object into release `f`.
def helm_stamp(namespace, release="f"):
  """The merge patch that makes a CRD Helm's release `release` in
  `namespace`, kept on `helm uninstall` as the chart's own are."""
  return {"metadata": {
    "labels": {"app.kubernetes.io/managed-by": "Helm"},
    "annotations": {"meta.helm.sh/release-name": release,
                    "meta.helm.sh/release-namespace": namespace,
                    "helm.sh/resource-policy": "keep"}}}

def stamp_crds(kube, objects, namespace, out):
  """Label the kept CRDs for Helm's `f` release (`helm_stamp`), leaving
  one another release owns alone."""
  for o in objects:
    if o["kind"] != "CustomResourceDefinition":
      continue
    name = o["metadata"]["name"]
    live = kube.get("customresourcedefinition", name)
    if live is None:
      continue
    owner, _ns = platforms.helm_owner(live)
    if owner and owner != "f":
      print(f"  kept CustomResourceDefinition {name} (Helm release "
            f"{owner}'s)", file=out)
      continue
    kube.patch("customresourcedefinition", name, helm_stamp(namespace))
    print(f"  kept CustomResourceDefinition {name}, labelled for Helm "
          f"release f in {namespace}", file=out, flush=True)

def _name(item):
  kind, name, ns = item
  return f"{kind} {ns}/{name}" if ns else f"{kind} {name}"

def wait_pods_gone(kube, namespace, timeout, clock=time.monotonic,
                   sleep=time.sleep, every=2):
  """Poll until no f pod is left, or `timeout`; the pods left."""
  deadline = clock() + timeout
  while True:
    left = [p["metadata"]["name"]
            for p in kube.items("pods", namespace, POD_SELECTOR)]
    if not left or clock() >= deadline:
      return left
    sleep(every)

def clear_taints(kube, out, key=platforms.TAINT):
  """Remove the agents' not-ready taint from every node that still has it.

  An agent takes its own node's taint off as it stops; one that was
  crashlooping when f was removed never got to, and the node would take
  no pods. The node names it cleared.
  """
  cleared = []
  for node in kube.items("nodes"):
    taints = node.get("spec", {}).get("taints") or []
    kept = [t for t in taints if t.get("key") != key]
    if len(kept) == len(taints):
      continue
    name = node["metadata"]["name"]
    kube.patch("node", name, {"spec": {"taints": kept}})
    cleared.append(name)
  if cleared:
    print(f"  removed the {key} taint from {', '.join(cleared)} (its "
          f"agent never got to)", file=out, flush=True)
  return cleared

def run(kube, args, out, clock=time.monotonic, sleep=time.sleep):
  """The uninstall; an exit code."""
  namespace = args.namespace
  current = kube.get("daemonset", render.DAEMONSET, namespace)
  release, release_ns = platforms.helm_owner(current)
  if release:
    print(f"f was installed with Helm (release {release} in "
          f"{release_ns}): remove it with Helm, which also forgets the "
          f"release:\n\n  helm uninstall {release} --namespace "
          f"{release_ns}\n\nNothing was changed.", file=out)
    return 1
  objects = render.load()
  ds, rest = plan(objects, keep_crds=args.keep_crds, namespace=namespace)
  ds = (ds[0], ds[1], namespace)
  # What the manifest puts in kube-system goes where f is; what it
  # puts in a namespace of its own (the Leases' f-lb) stays there.
  rest = [(k, n, (namespace if ns == render.NAMESPACE else ns) if ns
           else None) for k, n, ns in rest]
  proxy = has_kube_proxy(kube)
  if args.dry_run:
    print("kubectl f uninstall would delete, in this order:", file=out)
    for item in [ds] + rest:
      print(f"  {_name(item)}", file=out)
    if args.keep_crds:
      print("It keeps the FQDNPolicy, FirewallPolicy and LoadBalancerPool "
            "CRDs, and every such object, labelled for Helm release f in "
            f"{namespace} (helm install f adopts them).", file=out)
    else:
      print(policies_text(policies(kube)), file=out)
    print(network_text(proxy, dry_run=True), file=out)
    return 0
  if not args.keep_crds:
    print(policies_text(policies(kube)), file=out)
  if current is None:
    print(f"No DaemonSet {namespace}/{render.DAEMONSET}: f's pods are "
          f"gone already; removing what is left of it.", file=out)
  else:
    print(f"Deleting the DaemonSet {namespace}/{render.DAEMONSET}: each "
          f"node's f pod removes the node's CNI configuration and routes "
          f"as it stops", file=out, flush=True)
    kube.delete("daemonset", render.DAEMONSET, namespace, wait=False)
  left = wait_pods_gone(kube, namespace, args.timeout, clock=clock,
                        sleep=sleep)
  if left:
    print(f"\nf's pods are still there after {args.timeout} s "
          f"({', '.join(left[:5])}); not deleting the RBAC their hooks "
          f"need. Run kubectl f uninstall again once they are gone.",
          file=out)
    return 1
  for item in rest:
    kind, name, ns = item
    kube.delete(kind, name, ns, wait=True)
    print(f"  deleted {_name(item)}", file=out, flush=True)
  clear_taints(kube, out)
  if args.keep_crds:
    stamp_crds(kube, objects, namespace, out)
  print("\nf is removed. " + network_text(proxy) + " What else stays on "
        "the nodes: " + docs.url("kubernetes.md", "switching-cnis"),
        file=out)
  return 0
