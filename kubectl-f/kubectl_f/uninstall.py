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
   the ServiceAccount, the CRDs (and with them every FQDNPolicy and
   FirewallPolicy, unless `--keep-crds`) -- and the identity numbering
   the agents kept (ConfigMap f-identities).

What stays on the nodes is what docs/kubernetes.md, "Removing f", says
stays: running pods keep their veths until recreated, the BPF pins go
at the next reboot, /var/lib/f is left.
"""

import time

from kubectl_f import docs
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
  ds, rest = plan(keep_crds=args.keep_crds, namespace=namespace)
  ds = (ds[0], ds[1], namespace)
  rest = [(k, n, namespace if ns else None) for k, n, ns in rest]
  if args.dry_run:
    print("kubectl f uninstall would delete, in this order:", file=out)
    for item in [ds] + rest:
      print(f"  {_name(item)}", file=out)
    if not args.keep_crds:
      print("Deleting the CRDs deletes every FQDNPolicy and "
            "FirewallPolicy with them (--keep-crds keeps them).", file=out)
    return 0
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
  print("\nf is removed. Pods that ran on it keep their old network, "
        "unpoliced, until they are recreated: recreate them once the "
        "next CNI runs. What else stays on the nodes: "
        + docs.url("kubernetes.md", "switching-cnis"), file=out)
  return 0
