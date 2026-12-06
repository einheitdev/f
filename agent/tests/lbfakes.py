"""Fakes for the LoadBalancer tests: a clock, an API server that keeps
Leases, Services' status and pools' status, and a responder that sends
nothing."""

import copy
import re

from f_agent import kube
from f_agent import lease

class Clock:
  """A monotonic clock moved by hand."""

  def __init__(self, at=1000.0):
    self.at = at

  def __call__(self):
    return self.at

  def tick(self, seconds):
    """Move on."""
    self.at += seconds

class Api:
  """One API server shared by several agents' clients.

  Leases are kept with a resourceVersion and a stale write is a 409, as
  the real one answers; every change is handed to each watcher (a
  lease.Leases sink) unless that watcher is `deaf`. Status patches and
  Events are recorded.
  """

  def __init__(self):
    self.leases = {}
    self.version = 0
    self.watchers = {}
    self.deaf = set()
    self.down = set()
    self.patches = []
    self.events = []
    self.groups = set()
    self.calls = []

  def client(self, who):
    """A client for agent `who`."""
    return Client(self, who)

  def watch(self, who, leases):
    """Agent `who` watches the Leases with `leases` (lease.Leases)."""
    self.watchers[who] = leases
    leases.sink(("sync", "leases", copy.deepcopy(
      list(self.leases.values()))))

  def _tell(self, etype, obj):
    for who, leases in self.watchers.items():
      if who not in self.deaf:
        leases.sink((etype, "leases", copy.deepcopy(obj)))

  def resync(self, who):
    """Agent `who`'s watch lists again."""
    self.watchers[who].sink(("sync", "leases", copy.deepcopy(
      list(self.leases.values()))))

  def put_lease(self, body, create):
    """Create or replace a Lease; the stored object."""
    name = body["metadata"]["name"]
    have = self.leases.get(name)
    if create:
      if have is not None:
        raise kube.ApiError(409, "AlreadyExists")
    elif have is None:
      raise kube.ApiError(404, "NotFound")
    elif (body["metadata"].get("resourceVersion")
          != have["metadata"]["resourceVersion"]):
      raise kube.ApiError(409, "Conflict")
    self.version += 1
    obj = copy.deepcopy(body)
    obj["metadata"]["resourceVersion"] = str(self.version)
    self.leases[name] = obj
    self._tell("MODIFIED" if have else "ADDED", obj)
    return copy.deepcopy(obj)

  def delete_lease(self, name):
    """Delete a Lease, as a node's goes with its Node."""
    self._tell("DELETED", self.leases.pop(name))

class Client:
  """kube.Client's `get` and `send` against an Api."""

  def __init__(self, api, who):
    self.api = api
    self.who = who

  def _check(self):
    if self.who in self.api.down:
      raise OSError("connection refused")

  def get(self, path, params=None):
    """Discovery of an API group: 404 unless the Api serves it."""
    del params
    self._check()
    self.api.calls.append(("GET", path))
    group = path.rsplit("/", 1)[-1]
    if group not in self.api.groups:
      raise kube.ApiError(404, "NotFound")
    return {"kind": "APIGroup", "name": group}

  def send(self, method, path, body, content_type="application/json"):
    """Leases, status patches and Events."""
    del content_type
    self._check()
    self.api.calls.append((method, path))
    base = lease.path(lease.NAMESPACE)
    if path == base and method == "POST":
      return self.api.put_lease(body, create=True)
    if path.startswith(base + "/") and method == "PUT":
      return self.api.put_lease(body, create=False)
    if path.endswith("/events"):
      self.api.events.append(body)
      return body
    m = re.fullmatch(r"/api/v1/namespaces/([^/]+)/services/([^/]+)/status",
                     path)
    if m and method == "PATCH":
      self.api.patches.append((f"{m.group(1)}/{m.group(2)}", body))
      return body
    m = re.fullmatch(r".*/loadbalancerpools/([^/]+)/status", path)
    if m and method == "PATCH":
      self.api.patches.append((f"pool/{m.group(1)}", body))
      return body
    raise kube.ApiError(404, f"{method} {path}")

class Responder:
  """l2.Responder without sockets: what it answers for, and the
  takeover frames it was asked to send."""

  def __init__(self):
    self.wanted = {}
    self.sent = []
    self.errors = {}
    self.closed = False

  def start(self):
    """Nothing to start."""

  def set(self, wanted):
    """As l2.Responder.set: the new (interface, address) pairs."""
    old = {(i, a) for i, addrs in self.wanted.items() for a in addrs}
    self.wanted = {i: set(a) for i, a in wanted.items() if a}
    new = {(i, a) for i, addrs in self.wanted.items() for a in addrs}
    return sorted(new - old)

  def announce(self, ifname, address):
    """Record one takeover announcement."""
    self.sent.append((ifname, address))
    return True

  def close(self):
    """Answer nothing more."""
    self.wanted = {}
    self.closed = True
