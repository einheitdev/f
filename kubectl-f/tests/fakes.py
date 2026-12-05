"""A cluster in memory, with the methods of kube.Kubectl the CLI uses."""

import copy

from kubectl_f import __version__
from kubectl_f import kube

def _kind(kind):
  kind = kind.lower()
  if kind.endswith("ies"):
    return kind[:-3] + "y"
  return kind[:-1] if kind.endswith("s") else kind

def _matches(obj, selector):
  if not selector:
    return True
  labels = obj["metadata"].get("labels") or {}
  for term in selector.split(","):
    k, _, v = term.partition("=")
    if labels.get(k) != v:
      return False
  return True

class FakeKube:
  """Objects by (kind, namespace, name); `exec` answered by `on_exec`
  (fn(namespace, pod, argv, container) -> kube.Result)."""

  def __init__(self, objects=(), on_exec=None, server="https://1.2.3.4:6443",
               version="v1.37.0"):
    self.kubectl = "kubectl"
    self.kubeconfig = None
    self.objects = {}
    self.applied = []
    self.deleted = []
    self.patched = []
    self.execs = []
    self.stdins = []
    self.on_exec = on_exec
    # (pod, container, previous) -> the log's text.
    self.log_texts = {}
    self.log_asks = []
    self._server = server
    self._version = version
    for o in objects:
      self.put(o)

  def put(self, obj):
    """Store one object."""
    md = obj["metadata"]
    self.objects[(_kind(obj["kind"]), md.get("namespace"), md["name"])] = (
      copy.deepcopy(obj))

  def items(self, kind, namespace=None, selector=None):
    """Like Kubectl.items."""
    k = _kind(kind)
    return [copy.deepcopy(o) for (ok, ns, _n), o in sorted(
      self.objects.items(), key=lambda kv: (kv[0][0], kv[0][1] or "",
                                            kv[0][2]))
            if ok == k and (namespace in (None, "*") or ns == namespace)
            and _matches(o, selector)]

  def get(self, kind, name, namespace=None):
    """Like Kubectl.get."""
    o = self.objects.get((_kind(kind), namespace, name))
    return copy.deepcopy(o) if o is not None else None

  def apply(self, objects, server_side=False):
    """Like Kubectl.apply: stores them."""
    del server_side
    objects = list(objects)
    self.applied.append(objects)
    for o in objects:
      self.put(o)
    return f"{len(objects)} applied\n"

  def delete(self, kind, name, namespace=None, wait=True, timeout=180):
    """Like Kubectl.delete; a namespace takes its objects with it."""
    del wait, timeout
    self.deleted.append((_kind(kind), name, namespace))
    self.objects.pop((_kind(kind), namespace, name), None)
    if _kind(kind) == "namespace":
      for key in [k for k in self.objects if k[1] == name]:
        del self.objects[key]
    return ""

  def patch(self, kind, name, patch, namespace=None):
    """Like Kubectl.patch: a merge patch of the stored object."""
    key = (_kind(kind), namespace, name)
    self.patched.append((key, copy.deepcopy(patch)))
    if key not in self.objects:
      raise kube.KubectlError(["patch", kind, name], 1, "NotFound")

    def merge(into, change):
      for k, v in change.items():
        if v is None:
          into.pop(k, None)
        elif isinstance(v, dict) and isinstance(into.get(k), dict):
          merge(into[k], v)
        else:
          into[k] = copy.deepcopy(v)
    merge(self.objects[key], patch)
    return ""

  def exec(self, namespace, pod, argv, container=None, timeout=60,
           stdin=None):
    """Like Kubectl.exec."""
    del timeout
    self.execs.append((namespace, pod, list(argv), container))
    self.stdins.append(stdin)
    if self.on_exec is None:
      return kube.Result(1, "", "no exec in this fake")
    return self.on_exec(namespace, pod, list(argv), container)

  def logs(self, namespace, pod, container, previous=False, tail=None,
           timeout=60):
    """Like Kubectl.logs: `log_texts[(pod, container, previous)]`, or
    kubectl's answer for a container with no such log."""
    del timeout
    self.log_asks.append((namespace, pod, container, previous))
    text = self.log_texts.get((pod, container, previous))
    if text is None:
      return kube.Result(1, "", f"previous terminated container "
                         f"\"{container}\" in pod \"{pod}\" not found")
    lines = text.splitlines(keepends=True)
    if tail is not None:
      lines = lines[-tail:]
    return kube.Result(0, "".join(lines), "")

  def server(self):
    """The kubeconfig's server URL."""
    return self._server

  def server_version(self):
    """The API server's version."""
    return self._version

def node(name, ready=True, taints=(), provider="kind://docker/kind/x",
         cidrs=("10.244.0.0/24",), ips=("172.18.0.2",), kernel="6.12.0",
         labels=None, annotations=None):
  """A Node object."""
  return {
    "apiVersion": "v1", "kind": "Node",
    "metadata": {"name": name, "labels": labels or {},
                 "annotations": annotations or {}},
    "spec": {"podCIDRs": list(cidrs),
             "podCIDR": cidrs[0] if cidrs else None,
             "providerID": provider,
             "taints": [{"key": t, "effect": "NoExecute"} for t in taints]},
    "status": {"conditions": [{"type": "Ready",
                               "status": "True" if ready else "False"}],
               "addresses": [{"type": "InternalIP", "address": a}
                             for a in ips],
               "nodeInfo": {"kernelVersion": kernel}}}

def daemonset(name, namespace="kube-system", ready=None, desired=None):
  """A DaemonSet object."""
  return {"apiVersion": "apps/v1", "kind": "DaemonSet",
          "metadata": {"name": name, "namespace": namespace,
                       "generation": 1},
          "status": {"observedGeneration": 1,
                     "desiredNumberScheduled": desired or 0,
                     "numberReady": ready or 0,
                     "updatedNumberScheduled": ready or 0}}

def f_pod(node_name, ready=True, image_tag=__version__, waiting=None):
  """An f pod on `node_name`, of this kubectl-f's release unless
  `image_tag` says another."""
  statuses = [{"name": "fd", "ready": ready, "restartCount": 0,
               "state": {"running": {}}},
              {"name": "agent", "ready": ready, "restartCount": 1,
               "state": ({"waiting": {"reason": waiting}} if waiting
                         else {"running": {}})}]
  return {"apiVersion": "v1", "kind": "Pod",
          "metadata": {"name": f"f-{node_name}", "namespace": "kube-system",
                       "labels": {"app.kubernetes.io/name": "f"}},
          "spec": {"nodeName": node_name, "containers": [
            {"name": "fd", "image": f"ghcr.io/einheitdev/f:{image_tag}"},
            {"name": "agent",
             "image": f"ghcr.io/einheitdev/f-compiler:{image_tag}"}]},
          "status": {"phase": "Running", "containerStatuses": statuses}}
