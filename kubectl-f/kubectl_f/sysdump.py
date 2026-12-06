"""`kubectl f sysdump`: everything f knows about a cluster, in one file.

What a bug report or a support case needs, gathered in one command
into a .tar.gz, so nobody has to know which of status, logs and events
holds the answer:

  * `status.json`: `kubectl f status --json` (every node's agent's
    /status, its problems, the crashed containers' last errors);
  * f's DaemonSet, its pods, its ConfigMaps (f-cni-config, the pod
    CIDR claims, the identity numbering), f's CRDs;
  * every f pod's containers' logs, current and previous, init
    containers too;
  * per node, `einheit-f show endpoints` and `show tables` from fd;
  * the policies: NetworkPolicies, FQDNPolicies, FirewallPolicies, and
    Cilium's, which f does not enforce;
  * events in every namespace, the nodes, the Services, and every pod
    as a summary (name, node, address, phase, restarts);
  * `README.txt`: versions, what each file is, what could not be read.

Secrets are not collected: no Secret is ever asked for, and pods are
summarised rather than dumped, since a pod's spec may carry a password
in an environment variable. f's own objects hold none (the WireGuard
key stays on its node). `managedFields` and kubectl's
last-applied-configuration are dropped as noise.
"""

import concurrent.futures
import datetime
import io
import json
import tarfile

from kubectl_f import __version__
from kubectl_f import kube as kube_mod
from kubectl_f import render
from kubectl_f import status

# Each log's last lines (fd and the agent log a line per change).
LOG_TAIL = 20000
# What a node's fd is asked.
FD_COMMANDS = {"endpoints.txt": ["einheit-f", "show", "endpoints"],
               "tables.txt": ["einheit-f", "show", "tables"]}
CRD_GROUPS = ("f.einheit.dev", "cilium.io")
POLICIES = (("networkpolicies", True), ("fqdnpolicies", True),
            ("firewallpolicies", False), ("loadbalancerpools", False),
            ("ciliumnetworkpolicies", True),
            ("ciliumclusterwidenetworkpolicies", False))
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"

def scrub(obj):
  """`obj` without managedFields and the last-applied annotation, in
  place; returned."""
  if isinstance(obj, dict):
    md = obj.get("metadata")
    if isinstance(md, dict):
      md.pop("managedFields", None)
      (md.get("annotations") or {}).pop(LAST_APPLIED, None)
    for item in obj.get("items") or ():
      scrub(item)
  return obj

def pod_summary(pod):
  """A pod without its spec: where it runs and how it is."""
  md, spec, st = pod["metadata"], pod.get("spec") or {}, (
    pod.get("status") or {})
  return {
    "namespace": md.get("namespace"), "name": md["name"],
    "labels": md.get("labels") or {},
    "node": spec.get("nodeName"), "hostNetwork": bool(
      spec.get("hostNetwork")),
    "podIPs": [a.get("ip") for a in st.get("podIPs") or ()],
    "phase": st.get("phase"),
    "conditions": {c.get("type"): c.get("status")
                   for c in st.get("conditions") or ()},
    "containers": [{"name": c.get("name"), "ready": c.get("ready"),
                    "restarts": c.get("restartCount", 0),
                    "state": sorted((c.get("state") or {}).keys())}
                   for c in st.get("containerStatuses") or ()]}

class Dump:
  """The files of one sysdump, in memory, and what went wrong."""

  def __init__(self):
    self.files = {}
    self.errors = []

  def put(self, name, data):
    """One file: text as it is, anything else as JSON."""
    if not isinstance(data, str):
      data = json.dumps(data, indent=2, sort_keys=True, default=str) + "\n"
    self.files[name] = data

  def attempt(self, what, fn):
    """fn()'s value, or None with the failure noted."""
    try:
      return fn()
    except (kube_mod.KubectlError, OSError, ValueError, KeyError) as exc:
      self.errors.append(f"{what}: {exc}")
      return None

  def tar(self, root, now=None):
    """The files as a .tar.gz under `root`/, bytes."""
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).timestamp()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
      for name in sorted(self.files):
        data = self.files[name].encode()
        info = tarfile.TarInfo(f"{root}/{name}")
        info.size = len(data)
        info.mtime = int(stamp)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()

def _items(kube, kind, namespace=None, selector=None):
  return scrub({"items": kube.items(kind, namespace, selector)})

def _pod_files(kube, namespace, pod):
  """{file: text} for one f pod: its containers' logs and fd's view."""
  out, errors = {}, []
  name = pod["metadata"]["name"]
  node = (pod.get("spec") or {}).get("nodeName") or "unscheduled"
  spec = pod.get("spec") or {}
  st = pod.get("status") or {}
  restarted = {}
  for key in ("initContainerStatuses", "containerStatuses"):
    for c in st.get(key) or ():
      restarted[c["name"]] = c.get("restartCount", 0) > 0 or bool(
        (c.get("lastState") or {}).get("terminated"))
  containers = ((spec.get("initContainers") or [])
                + (spec.get("containers") or []))
  for c in containers:
    for previous in (False, True):
      if previous and not restarted.get(c["name"]):
        continue
      r = kube.logs(namespace, name, c["name"], previous=previous,
                    tail=LOG_TAIL)
      suffix = ".previous.log" if previous else ".log"
      if r.ok:
        out[f"nodes/{node}/logs/{c['name']}{suffix}"] = r.out
      else:
        errors.append(f"logs of {name}/{c['name']}"
                      f"{' (previous)' if previous else ''}: "
                      f"{(r.err or '').strip()[:200]}")
  fd_running = any(c["name"] == "fd" and "running" in (c.get("state") or {})
                   for c in st.get("containerStatuses") or ())
  if fd_running:
    for file, argv in FD_COMMANDS.items():
      r = kube.exec(namespace, name, argv, container="fd", timeout=30)
      if r.code == 0:
        out[f"nodes/{node}/fd/{file}"] = r.out
      else:
        errors.append(f"{' '.join(argv)} on {name}: "
                      f"{(r.err or r.out).strip()[:200]}")
  return out, errors

def collect(kube, namespace=render.NAMESPACE, workers=8):
  """A Dump of the cluster."""
  d = Dump()
  d.put("version.json", {
    "kubectl-f": __version__,
    "server": d.attempt("the API server's version", kube.server_version)})
  report = d.attempt("kubectl f status", lambda: status.collect(
    kube, namespace))
  if report is not None:
    d.put("status.json", report)
    d.put("status.txt", status.format_report(report) + "\n")
  for file, fn in (
      ("f/daemonset.json",
       lambda: scrub(kube.get("daemonset", render.DAEMONSET, namespace))),
      ("f/pods.json",
       lambda: _items(kube, "pods", namespace, status.SELECTOR)),
      ("nodes.json", lambda: _items(kube, "nodes")),
      ("events.json", lambda: _items(kube, "events", "*")),
      ("services.json", lambda: _items(kube, "services", "*")),
      ("daemonsets.json", lambda: [
        f"{o['metadata'].get('namespace')}/{o['metadata']['name']}"
        for o in kube.items("daemonsets", "*")]),
      ("pods.json", lambda: [pod_summary(p)
                             for p in kube.items("pods", "*")])):
    value = d.attempt(file, fn)
    if value is not None:
      d.put(file, value)
  cms = d.attempt("f's ConfigMaps", lambda: [
    scrub(c) for c in kube.items("configmaps", namespace)
    if c["metadata"]["name"].startswith("f-")])
  for c in cms or ():
    d.put(f"f/configmaps/{c['metadata']['name']}.json", c)
  crds = d.attempt("CRDs", lambda: [
    scrub(c) for c in kube.items("customresourcedefinitions")
    if (c.get("spec") or {}).get("group") in CRD_GROUPS])
  if crds is not None:
    d.put("crds.json", {"items": crds})
  for kind, namespaced in POLICIES:
    try:
      d.put(f"policies/{kind}.json",
            _items(kube, kind, "*" if namespaced else None))
    except kube_mod.KubectlError:
      # The CRD is not installed: nothing to say.
      pass
  pods = d.attempt("f's pods", lambda: kube.items(
    "pods", namespace, status.SELECTOR)) or []
  with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    for files, errors in ex.map(
        lambda p: _pod_files(kube, namespace, p), pods):
      for name, text in files.items():
        d.put(name, text)
      d.errors += errors
  d.put("README.txt", readme(d))
  return d

def readme(d):
  """What the dump holds, and what could not be read."""
  lines = [f"kubectl f sysdump, kubectl-f {__version__}",
           "", "No Secret was read; pods are summarised (pods.json), "
           "not dumped.", "", "Files:"]
  lines += [f"  {n}" for n in sorted(d.files) if n != "README.txt"]
  if d.errors:
    lines += ["", "Could not be read:"] + [f"  {e}" for e in d.errors]
  return "\n".join(lines) + "\n"

def run(kube, args, out, now=None):
  """`kubectl f sysdump`; an exit code."""
  now = now or datetime.datetime.now(datetime.timezone.utc)
  root = "f-sysdump-" + now.strftime("%Y%m%d-%H%M%S")
  path = args.output or f"{root}.tar.gz"
  d = collect(kube, args.namespace)
  data = d.tar(root, now)
  with open(path, "wb") as f:
    f.write(data)
  print(f"wrote {path}: {len(d.files)} files, {len(data)} bytes"
        + (f"; {len(d.errors)} things could not be read (README.txt "
           f"lists them)" if d.errors else ""), file=out)
  print("It holds no Secret, but does hold your cluster's names, "
        "addresses and policies: share it as you would those.", file=out)
  return 0
