"""The cluster, through kubectl.

Not an API client of its own, on purpose: `kubectl` is already on every
machine that runs `kubectl f` (a plugin is run by it), and it already
speaks every authentication a kubeconfig can name -- GKE's
gke-gcloud-auth-plugin, EKS's `aws eks get-token`, kind's client
certificates -- and `exec` and `logs`, which need SPDY or websockets.
f-agent's own client (agent/f_agent/kube.py) speaks a service account's
bearer token and nothing else, which is right inside a pod and wrong on
a laptop.

Every other module talks to a `Kubectl` (or a fake of its methods in
the tests), never to subprocess.
"""

import dataclasses
import json
import subprocess

class KubectlError(Exception):
  """kubectl exited non-zero."""

  def __init__(self, argv, code, err):
    super().__init__(f"kubectl {' '.join(argv)}: exit {code}: "
                     f"{err.strip()[-600:]}")
    self.code = code
    self.err = err

@dataclasses.dataclass
class Result:
  """One kubectl run."""
  code: int
  out: str
  err: str

  @property
  def ok(self):
    """Whether it exited 0."""
    return self.code == 0

class Kubectl:
  """kubectl with the caller's kubeconfig and context."""

  def __init__(self, kubectl="kubectl", kubeconfig=None, context=None,
               runner=subprocess.run):
    self.kubectl = kubectl
    self.kubeconfig = kubeconfig
    self.context = context
    self._runner = runner

  def base(self):
    """kubectl and the flags that pick the cluster."""
    argv = [self.kubectl]
    if self.kubeconfig:
      argv += ["--kubeconfig", str(self.kubeconfig)]
    if self.context:
      argv += ["--context", self.context]
    return argv

  def run(self, *args, stdin=None, check=True, timeout=None):
    """Run kubectl with `args`; a Result. Raises KubectlError when it
    fails and `check`."""
    argv = [str(a) for a in args]
    try:
      p = self._runner(self.base() + argv, input=stdin, text=True,
                       capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
      if check:
        raise KubectlError(argv, -1, f"timed out after {timeout} s") from exc
      return Result(-1, "", f"timed out after {timeout} s")
    except FileNotFoundError as exc:
      raise KubectlError(argv, 127, f"{self.kubectl} not found") from exc
    r = Result(p.returncode, p.stdout or "", p.stderr or "")
    if check and not r.ok:
      raise KubectlError(argv, r.code, r.err)
    return r

  def json(self, *args, timeout=60):
    """kubectl ... -o json, parsed."""
    return json.loads(self.run(*args, "-o", "json", timeout=timeout).out)

  def items(self, kind, namespace=None, selector=None):
    """Every object of `kind` (in `namespace`, or all of them with
    "*"), matching `selector`."""
    args = ["get", kind]
    if namespace == "*":
      args.append("--all-namespaces")
    elif namespace:
      args += ["-n", namespace]
    if selector:
      args += ["-l", selector]
    return self.json(*args).get("items", [])

  def get(self, kind, name, namespace=None):
    """One object, or None when it does not exist."""
    args = ["get", kind, name] + (["-n", namespace] if namespace else [])
    r = self.run(*args, "-o", "json", check=False, timeout=60)
    if r.ok:
      return json.loads(r.out)
    if "NotFound" in r.err or "not found" in r.err:
      return None
    raise KubectlError(args, r.code, r.err)

  def apply(self, objects, server_side=False):
    """Apply a list of objects as one List."""
    doc = {"apiVersion": "v1", "kind": "List", "items": list(objects)}
    args = ["apply", "-f", "-"]
    if server_side:
      args += ["--server-side", "--force-conflicts"]
    return self.run(*args, stdin=json.dumps(doc), timeout=120).out

  def delete(self, kind, name, namespace=None, wait=True, timeout=180):
    """Delete one object; nothing when it is gone already."""
    args = ["delete", kind, name, "--ignore-not-found",
            f"--wait={'true' if wait else 'false'}",
            f"--timeout={timeout}s"]
    if namespace:
      args += ["-n", namespace]
    return self.run(*args, timeout=timeout + 30)

  def patch(self, kind, name, patch, namespace=None):
    """A JSON merge patch of one object."""
    args = ["patch", kind, name, "--type", "merge", "-p", json.dumps(patch)]
    if namespace:
      args += ["-n", namespace]
    return self.run(*args, timeout=60).out

  def exec(self, namespace, pod, argv, container=None, timeout=60,
           stdin=None):
    """Run `argv` in a pod's container; the Result, whatever it is."""
    args = ["exec", "-n", namespace, pod]
    if stdin is not None:
      args.append("-i")
    if container:
      args += ["-c", container]
    return self.run(*args, "--", *argv, stdin=stdin, check=False,
                    timeout=timeout)

  def logs(self, namespace, pod, container, previous=False, tail=None,
           timeout=60):
    """A container's log (its previous instance's with `previous`),
    the last `tail` lines; the Result, whatever it is."""
    args = ["logs", "-n", namespace, pod, "-c", container]
    if previous:
      args.append("--previous")
    if tail is not None:
      args.append(f"--tail={tail}")
    return self.run(*args, check=False, timeout=timeout)

  def server(self):
    """The API server URL the kubeconfig's current context names."""
    doc = self.json("config", "view", "--minify")
    clusters = doc.get("clusters") or [{}]
    return (clusters[0].get("cluster") or {}).get("server", "")

  def server_version(self):
    """The API server's gitVersion, e.g. v1.37.0."""
    return self.json("version")["serverVersion"]["gitVersion"]
