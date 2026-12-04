"""`kubectl f explain` and `kubectl f simulate`: the agent's command on
the node the packet leaves.

f-agent explain reads its own node exactly (the running bundle, fd's
tables) and models the others (docs/explain.md), so the answer is most
exact asked on the source's node. This finds that node -- the source
pod's, the node named, or the one holding the source address -- and
runs the agent's explain there with the arguments as given.

`kubectl f simulate` is the same with `f-agent simulate`
(docs/simulate.md): what would happen, and which policy would decide,
with FirewallPolicies proposed in local files (`--policy FILE`), which
go to the agent on its standard input.
"""

import ipaddress
import re

from kubectl_f import render
from kubectl_f import versions

# What `kubectl exec` adds to its own standard error when the command
# exits non-zero: the exit status, which is this command's too.
_EXEC_NOTE = re.compile(r"^command terminated with exit code \d+\s*$",
                        re.MULTILINE)
VERBOSE = ("-v", "--verbose")

def source_words(argv):
  """The words after --from, up to the next option."""
  words = []
  for i, a in enumerate(argv):
    if a == "--from" or a.startswith("--from="):
      if "=" in a:
        words.append(a.split("=", 1)[1])
      for w in argv[i + 1:]:
        if w.startswith("--"):
          break
        words.append(w)
      break
  return words

def source_node(kube, words):
  """The node a packet from `words` (explain's --from) leaves, or None
  when the source names none (an address outside the cluster)."""
  if not words:
    return None
  kind = words[0] if words[0] in ("pod", "node", "ip") else None
  thing = " ".join(words[1:] if kind else words).strip()
  if kind is None:
    try:
      ipaddress.ip_address(thing)
      kind = "ip"
    except ValueError:
      kind = "pod" if "/" in thing else "node"
  if kind == "node":
    return thing
  if kind == "pod":
    ns, _, name = thing.partition("/")
    pod = kube.get("pod", name, ns)
    return (pod or {}).get("spec", {}).get("nodeName")
  for p in kube.items("pods", "*"):
    st = p.get("status", {})
    ips = {x.get("ip") for x in st.get("podIPs") or ()} | {st.get("podIP")}
    if thing in ips and not p["spec"].get("hostNetwork"):
      return p["spec"].get("nodeName")
  for n in kube.items("nodes"):
    if any(a.get("address") == thing
           for a in n.get("status", {}).get("addresses", ())):
      return n["metadata"]["name"]
  return None

def agent_pod(kube, node, namespace=render.NAMESPACE):
  """The f pod object on `node` (any f pod when `node` is None), or
  None."""
  pods = kube.items("pods", namespace, "app.kubernetes.io/name=f")
  for p in pods:
    if node is None or p["spec"].get("nodeName") == node:
      return p
  return None

def f_pod(kube, node, namespace=render.NAMESPACE):
  """(name, node) of the f pod on `node` (any when `node` is None), or
  None."""
  p = agent_pod(kube, node, namespace)
  if p is None:
    return None
  return p["metadata"]["name"], p["spec"].get("nodeName")

def without_exec_note(text):
  """`kubectl exec`'s standard error without its `command terminated
  with exit code N`, which said first reads as a failure of this
  command when it is the answer: 1 is "not allowed"."""
  return re.sub(r"\n{2,}", "\n", _EXEC_NOTE.sub("", text or "")).lstrip(
    "\n")

def older_agent(text):
  """Whether an agent's error says it has no such command or flag."""
  words = ("unrecognized arguments", "invalid choice")
  return any(w in (text or "") for w in words)

def policy_files(argv):
  """(argv with every `--policy FILE` made one `--policy -`, the files'
  text joined as one YAML stream); (argv, None) when it names none."""
  rest, files = [], []
  i = 0
  while i < len(argv):
    a = argv[i]
    if a == "--policy" and i + 1 < len(argv):
      files.append(argv[i + 1])
      i += 2
      continue
    if a.startswith("--policy="):
      files.append(a.split("=", 1)[1])
      i += 1
      continue
    rest.append(a)
    i += 1
  if not files:
    return argv, None
  texts = []
  for f in files:
    with open(f, encoding="utf-8") as fh:
      texts.append(fh.read())
  return rest + ["--policy", "-"], "\n---\n".join(texts)

def run(kube, argv, out, err, namespace=render.NAMESPACE, node=None,
        command="explain"):
  """Run f-agent explain (or simulate) where it is most exact; its exit
  status."""
  stdin = None
  if command == "simulate":
    try:
      argv, stdin = policy_files(argv)
    except OSError as exc:
      print(f"kubectl f simulate: {exc}", file=err)
      return 2
  node = node or source_node(kube, source_words(argv))
  found = agent_pod(kube, node, namespace)
  if found is None:
    print(f"kubectl f {command}: no f pod on node {node}" if node
          else f"kubectl f {command}: f is not installed", file=err)
    return 2
  pod, where = found["metadata"]["name"], found["spec"].get("nodeName")
  agent = versions.pod_version(found)
  why = versions.too_old(command, agent)
  if why:
    print(why, file=err)
    return 2
  warning = versions.skew(agent)
  if warning:
    print(f"warning: {warning}", file=err, flush=True)
  verbose = any(a in VERBOSE for a in argv)
  if verbose and versions.at_least(agent, versions.VERBOSE_SINCE) is False:
    # An older agent prints all of it, and has no -v.
    argv = [a for a in argv if a not in VERBOSE]
  if verbose:
    print(f"# f-agent {command} on node {where} ({namespace}/{pod})",
          file=out, flush=True)
  r = kube.exec(namespace, pod, ["f-agent", command, *argv],
                container="agent", timeout=300, stdin=stdin)
  out.write(r.out)
  out.flush()
  text = without_exec_note(r.err)
  if text:
    err.write(text)
  if r.code not in (0, 1) and older_agent(r.err):
    runs = agent or "an f whose image tag says no version"
    print(f"kubectl f {command}: the agent on {where} does not know these "
          f"arguments; it runs {runs}, and this kubectl-f is "
          f"{versions.__version__}", file=err)
  return r.code
