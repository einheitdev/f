"""Which f the cluster's agents run, and whether this kubectl-f fits it.

kubectl-f and the agents are released together, under one VERSION: a
subcommand asks the agent's own commands (`f-agent flows`, `f-agent
explain -v`), so a kubectl-f newer than the agents can ask for what they
do not have, and the answer would be an exec's exit code. Between
releases VERSION is X.Y.Z-dev (master), which no registry has images
for.

The agents' version is their image's tag: in the pod spec this command
reads anyway, so asking costs no exec. A tag that is not a version
(`f:dev`, a digest) is not known, and nothing is said.
"""

import re

from kubectl_f import __version__
from kubectl_f import render

# The agent's subcommands, and the release that brought each.
NEEDS = {
  "status": "0.9.0",
  "explain": "0.9.0",
  "simulate": "0.10.0",
  "flows": "0.12.0",
  "drops": "0.8.0",
  "bans": "0.14.0",
}
# explain's and simulate's -v: older agents print everything, always.
VERBOSE_SINCE = "0.12.0"

# Where a released kubectl-f installs from.
INSTALL = ("pipx install 'git+https://github.com/einheitdev/f@v{version}"
           "#subdirectory=kubectl-f'")

_VERSION_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?")

def parse(text):
  """(major, minor, patch, pre-release or "") of `text`, or None."""
  m = _VERSION_RE.fullmatch((text or "").strip())
  if m is None:
    return None
  return (int(m.group(1)), int(m.group(2)), int(m.group(3)),
          m.group(4) or "")

def is_dev(text):
  """Whether `text` is a development version (X.Y.Z-dev)."""
  v = parse(text)
  return v is not None and bool(v[3])

def at_least(version, minimum):
  """Whether `version` has what `minimum` brought; None when `version`
  is not a version. X.Y.Z-dev is master on its way to X.Y.Z, so it has
  what X.Y.Z will."""
  v, m = parse(version), parse(minimum)
  if v is None or m is None:
    return None
  return v[:3] >= m[:3]

def image_version(image):
  """The version an image reference's tag says, or None."""
  tag = render.split_image(image or "")[1]
  return tag if parse(tag) is not None else None

def pod_version(pod):
  """The version the agent container of an f pod runs, or None."""
  for c in (pod or {}).get("spec", {}).get("containers") or ():
    if c.get("name") == "agent":
      return image_version(c.get("image"))
  return None

def daemonset_version(ds):
  """The version f's DaemonSet runs (its agent container's image tag,
  `pod_version` of the pod template), or None."""
  return pod_version(((ds or {}).get("spec") or {}).get("template"))

# Where the released chart is.
CHART = "oci://ghcr.io/einheitdev/charts/f"

def helm_upgrade(sets, version=None, release="f",
                 namespace=render.NAMESPACE):
  """The `helm upgrade` line that changes `sets` (["config.k=v", ...])
  and nothing else, `--version` pinned to the release f runs (this
  kubectl-f's when that is not known). Without it Helm takes the newest
  chart, and a hint to flip one setting would upgrade f too."""
  version = version or __version__
  return (f"helm upgrade {release} {CHART} --version {version} "
          f"--namespace {namespace} --reuse-values "
          + " ".join(f"--set-string {s}" for s in sets))

def too_old(command, agent, needs=None):
  """Why `kubectl f <command>` cannot ask agents of version `agent`, or
  None when it can (or the version is not known)."""
  needs = needs or NEEDS.get(command)
  if needs is None or at_least(agent, needs) is not False:
    return None
  return (f"kubectl f {command} needs f >= {needs}; your agents run "
          f"{agent}. Upgrade f, or use the kubectl-f of your agents' "
          f"release: {INSTALL.format(version=agent)}")

def skew(agent, cli=None):
  """A warning when this kubectl-f is not the agents' release, or
  None."""
  cli = cli or __version__
  a, c = parse(agent), parse(cli)
  if a is None or c is None or a == c:
    return None
  if is_dev(cli) and not is_dev(agent):
    how = (f"this kubectl-f is a development build; the one for your "
           f"agents is {INSTALL.format(version=agent)}")
  elif a[:3] > c[:3]:
    how = ("upgrade kubectl-f: "
           + (INSTALL.format(version=agent) if not is_dev(agent)
              else "install it from the tree the agents were built from"))
  else:
    how = ("upgrade f (kubectl f install, or helm upgrade), or use "
           + (INSTALL.format(version=agent) if not is_dev(agent)
              else "the kubectl-f of the tree the agents were built from"))
  return (f"kubectl-f is {cli} and the agents run {agent}: {how}")
