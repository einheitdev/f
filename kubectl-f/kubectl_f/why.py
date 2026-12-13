"""Why an f container is down: the error its log ends on.

The API says a container waits in CrashLoopBackOff, or runs but is not
ready; the reason is a line in its log (the previous instance's, for one
that crashed). `kubectl f status` reads the end of that log for each
such container of an f pod with a problem and reports the last error it
holds:

  * fd's spdlog lines, `[07:17:12 +00:00] [E] bundle guard: ...` (level
    letters E and C);
  * the agent's, `2026-12-05 07:17:12,123 ERROR f-agent: ...` (ERROR
    and CRITICAL);
  * f-l7's, `error ring fwl_l7_ring0: ...` (error and critical);
  * the last line of a Python traceback, `ValueError: ...`, which is
    how an agent that dies before it logs anything ends.

A container's `lastState.terminated.message` is read first: with
`terminationMessagePolicy: FallbackToLogsOnError` it holds the same
tail without a second request.
"""

import re

from kubectl_f import docs

# How much of a log to read: the agent logs a line every two seconds
# while it waits for fd, after the one ERROR that says why.
TAIL = 1000
# How much of a line to repeat (fd's bundle guard says the cause in
# the middle of a long one).
WIDTH = 600

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_FD = re.compile(r"^\[[^\]]*\] \[([EC])\] (.*)$")
_AGENT = re.compile(
  r"^\d{4}-\d\d-\d\d[ T][\d:,.]+ (ERROR|CRITICAL) [^:]+: (.*)$")
_F_L7 = re.compile(r"^(error|critical) (.*)$")
_EXCEPTION = re.compile(
  r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit)): (.+)$")

def last_error(text):
  """The last error line of a log, without its timestamp; None when it
  has none."""
  for raw in reversed((text or "").splitlines()):
    line = _ANSI.sub("", raw).strip()
    m = _FD.match(line)
    if m:
      return m.group(2)
    m = _AGENT.match(line)
    if m:
      return m.group(2)
    m = _F_L7.match(line)
    if m:
      return m.group(2)
    if _EXCEPTION.match(line):
      return line
  return None

def _down(c, init):
  """'previous' for a container that crashed, 'current' for one that
  runs and is not ready, else None."""
  state = c.get("state") or {}
  crashed = c.get("restartCount", 0) > 0 or "terminated" in (
    c.get("lastState") or {})
  if "waiting" in state and crashed:
    return "previous"
  if "terminated" in state and state["terminated"].get("exitCode"):
    return "current"
  if not init and "running" in state and not c.get("ready"):
    return "current"
  return None

def causes(kube, namespace, pod):
  """{container: its last error} for each container of `pod` that is
  down and says why."""
  out = {}
  st = pod.get("status") or {}
  name = pod["metadata"]["name"]
  for init, key in ((True, "initContainerStatuses"),
                    (False, "containerStatuses")):
    for c in st.get(key) or ():
      which = _down(c, init)
      if which is None:
        continue
      line = None
      if which == "previous":
        term = (c.get("lastState") or {}).get("terminated") or {}
        line = last_error(term.get("message"))
      if line is None:
        r = kube.logs(namespace, name, c["name"],
                      previous=which == "previous", tail=TAIL)
        if r.ok:
          line = last_error(r.out)
      if line:
        out[c["name"]] = line[:WIDTH]
  return out

def hint(line):
  """A step for a cause f knows the remedy of, or None."""
  if "'cil_" in line:
    return ("Cilium's socket load balancer is still attached on this "
            "node, left behind when Cilium was removed: run Cilium's "
            "cleanup on the node (`cilium-dbg post-uninstall-cleanup "
            "--all-state`; deploy/k8s/cilium-cleanup.yaml runs it on "
            "every node), then delete this f pod: "
            + docs.url("kubernetes.md", "from-cilium"))
  return None

def add(row, kube, namespace, pod):
  """Put the causes of `pod`'s down containers into a status row: as
  `causes`, and a sentence each (and a hint) in its problems."""
  found = causes(kube, namespace, pod)
  row["causes"] = found
  hints = []
  for container, line in sorted(found.items()):
    row["problems"].append(f"{container}'s last error: {line}")
    h = hint(line)
    if h and h not in hints:
      hints.append(h)
  # The agent's own sentence about the leftovers names the step and the
  # page already: one is enough.
  if not any("#from-cilium" in line for line in found.values()):
    row["problems"] += hints
  return row
