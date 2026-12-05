"""Kubernetes Events from the agent, about the objects it serves.

What the agent cannot do for an object is said where `kubectl describe`
shows it, not only in the agent's log: a Warning Event on the object,
from component `f-agent` on this node. Each (object, reason) is said
once per agent process, and at most `burst` new ones a pass, so a
cluster past a limit is not flooded with them from every node.
"""

import datetime
import logging

from f_agent import kube

LOG = logging.getLogger("f-agent.events")

def reference(api_version, kind, name, namespace=None, uid=""):
  """An Event's involvedObject for an object, as `kubectl describe`
  looks it up: by kind, name, namespace ("" for a cluster-scoped
  object, left out here) and uid. An Event without the object's uid is
  listed by `kubectl get events` but never shown by `describe`.
  A Node's uid is its name, as the kubelet's Events say it (describe
  asks for both)."""
  ref = {"apiVersion": api_version, "kind": kind, "name": name}
  if namespace:
    ref["namespace"] = namespace
  if uid:
    ref["uid"] = uid
  return ref

class Recorder:
  """Posts Warning Events through `client` (kube.Client)."""

  def __init__(self, client, node_name, burst=20, now=None):
    self.client = client
    self.node_name = node_name
    self.burst = burst
    self.now = now or (lambda: datetime.datetime.now(datetime.timezone.utc))
    # (namespace, kind, name, reason): said already.
    self._said = set()

  def forget(self, keep):
    """Forget what was said about every (namespace, kind, name, reason)
    not in `keep`, so that it is said again if it happens again."""
    self._said &= set(keep)

  def warn_all(self, items):
    """Warn about each (namespace, kind, name, reason, message) in
    `items` not yet warned about, `burst` at most; the number posted."""
    posted = 0
    for ns, kind, name, reason, message in items:
      if posted >= self.burst:
        break
      if (ns, kind, name, reason) in self._said:
        continue
      self._said.add((ns, kind, name, reason))
      if self.warn(ns, kind, name, reason, message):
        posted += 1
    return posted

  def warn(self, namespace, kind, name, reason, message):
    """Post one Warning Event about `kind` `namespace/name`. False when
    the API refused it (logged: an Event is never worth a failed
    pass)."""
    stamp = self.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
      "apiVersion": "v1",
      "kind": "Event",
      "metadata": {"generateName": f"{name}.", "namespace": namespace},
      "involvedObject": {"apiVersion": "v1", "kind": kind,
                         "namespace": namespace, "name": name},
      "reason": reason,
      "message": message,
      "type": "Warning",
      "source": {"component": "f-agent", "host": self.node_name},
      "reportingComponent": "f-agent",
      "reportingInstance": self.node_name,
      "firstTimestamp": stamp,
      "lastTimestamp": stamp,
      "count": 1,
    }
    try:
      self.client.send("POST", f"/api/v1/namespaces/{namespace}/events",
                       body)
    except (OSError, kube.ApiError) as exc:
      LOG.warning("event %s on %s %s/%s: %s", reason, kind, namespace, name,
                  exc)
      return False
    return True
