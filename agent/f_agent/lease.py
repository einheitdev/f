"""Leases: one allocator among the agents, and which agents are alive.

The agents are a DaemonSet with no controller above them, and two
things about LoadBalancer addresses need more than one node's view
(docs/design/lb-pools.md):

  * **one allocator.** Two agents giving out addresses from their own
    caches could give one address to two Services: each write is a
    Service's own, so the API server's optimistic concurrency does not
    see the clash. So one agent at a time allocates, the holder of the
    Lease `allocator` (`Holder` with `contested=True`: client-go's
    leader election, cut to what is needed);
  * **who is alive.** The node that answers ARP for an address has to
    be replaced within seconds of dying, and a Node's Ready condition
    takes the best part of a minute to say so. So every agent that may
    announce renews a Lease of its own, `node-<name>`, every second,
    and every agent watches them all (`Leases`).

**No clock is compared between nodes.** A Lease's `renewTime` is its
holder's clock; a watcher only notes, on its own monotonic clock, when
it last saw the Lease change, and takes the holder for dead when that
is longer ago than the Lease's `leaseDurationSeconds`.

**A watcher that cannot see does not judge.** The agent's own renewals
come back to it through the same watch. While they do not (the API
server is away, the watch is being re-made), the others' silence means
nothing, and the last view stands: an API outage must not make every
node take every address.

The Leases live in a namespace of their own (`f-lb`), so that the right
to create and update them is not the right to take kube-system's
leader-election Leases.
"""

import datetime
import logging
import threading
import time

from f_agent import kube

LOG = logging.getLogger("f-agent.lease")

NAMESPACE = "f-lb"
ALLOCATOR = "allocator"
NODE_PREFIX = "node-"
# What a node's Lease says of the node: its interfaces' names.
INTERFACES = "f.einheit.dev/interfaces"

def path(namespace, name=None):
  """The API path of the namespace's Leases, or of one."""
  base = f"/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases"
  return f"{base}/{name}" if name else base

def micro_time(when):
  """A datetime as the API's MicroTime."""
  return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def _utcnow():
  return datetime.datetime.now(datetime.timezone.utc)

def _name(obj):
  return (obj.get("metadata") or {}).get("name", "")

def _notes(obj):
  return ((obj or {}).get("metadata") or {}).get("annotations") or {}

def _newer(obj, old):
  """Whether `obj` is not an older version than `old` (a write's answer
  and the watch's event for it arrive in either order)."""
  try:
    return (int(obj["metadata"]["resourceVersion"])
            >= int(old["metadata"]["resourceVersion"]))
  except (KeyError, TypeError, ValueError):
    return True

class Leases:
  """The namespace's Leases, from a watch (`sink` is a kube.Informer
  sink). Thread-safe."""

  def __init__(self, monotonic=time.monotonic):
    self.monotonic = monotonic
    self._lock = threading.Lock()
    # name: {"obj", "stamp" (holder, renewTime), "seen" (monotonic,
    # when the stamp last changed), "watched" (monotonic, when the
    # watch last showed it; None: only this process's writes have)}
    self._by_name = {}
    # Called (no arguments) when a Lease appears, goes, changes hands
    # or says something new of its holder: not on a renewal.
    self.on_change = None

  def sink(self, event):
    """Take one informer event."""
    etype, _kind, payload = event
    changed = False
    if etype == "sync":
      names = set()
      for obj in payload:
        names.add(_name(obj))
        changed |= self._observe(obj, True)
      with self._lock:
        for name in [n for n in self._by_name if n not in names]:
          del self._by_name[name]
          changed = True
    elif etype == "DELETED":
      with self._lock:
        changed = self._by_name.pop(_name(payload), None) is not None
    else:
      changed = self._observe(payload, True)
    if changed and self.on_change is not None:
      self.on_change()

  def observe(self, obj):
    """Note Lease object `obj` (a write's answer) as seen now."""
    if self._observe(obj) and self.on_change is not None:
      self.on_change()

  def _observe(self, obj, watched=False):
    spec = obj.get("spec") or {}
    stamp = (spec.get("holderIdentity") or "", spec.get("renewTime"))
    now = self.monotonic()
    with self._lock:
      old = self._by_name.get(_name(obj))
      if old is not None and not _newer(obj, old["obj"]):
        return False
      same = old is not None and old["stamp"] == stamp
      via = old["watched"] if old is not None else None
      if watched:
        via = now
      self._by_name[_name(obj)] = {"obj": obj, "stamp": stamp,
                                   "seen": old["seen"] if same else now,
                                   "watched": via}
      if old is None:
        return True
      was = old["obj"].get("spec") or {}
      return (old["stamp"][0] != stamp[0]
              or was.get("leaseDurationSeconds")
              != spec.get("leaseDurationSeconds")
              or _notes(old["obj"]) != _notes(obj))

  def get(self, name):
    """The Lease object `name` as last seen, or None."""
    with self._lock:
      rec = self._by_name.get(name)
      return rec["obj"] if rec else None

  def watched_age(self, name):
    """Seconds since the watch last showed Lease `name`; None when it
    never has."""
    with self._lock:
      rec = self._by_name.get(name)
      if rec is None or rec["watched"] is None:
        return None
      return self.monotonic() - rec["watched"]

  def _left(self, rec):
    """(holder, seconds until it is taken for dead) of a record."""
    spec = rec["obj"].get("spec") or {}
    limit = float(spec.get("leaseDurationSeconds") or 0)
    return (spec.get("holderIdentity") or "",
            rec["seen"] + limit - self.monotonic())

  def held(self, name):
    """The holder of Lease `name` while it is alive: seen renewed
    within its own duration. "" when it has none or is not."""
    with self._lock:
      rec = self._by_name.get(name)
      if rec is None:
        return ""
      holder, left = self._left(rec)
      return holder if left > 0 else ""

  def nodes(self):
    """{node: its interfaces} for every node Lease that is alive."""
    out = {}
    with self._lock:
      for name, rec in self._by_name.items():
        if not name.startswith(NODE_PREFIX):
          continue
        holder, left = self._left(rec)
        if holder and left > 0:
          out[holder] = tuple(
            i for i in (_notes(rec["obj"]).get(INTERFACES) or "").split(",")
            if i)
    return out

  def next_expiry(self):
    """Seconds until the next live Lease would be taken for dead, or
    None: when to look again without an event."""
    best = None
    with self._lock:
      for rec in self._by_name.values():
        holder, left = self._left(rec)
        if holder and left > 0 and (best is None or left < best):
          best = left
    return best

class Holder:
  """Keeps one Lease: creates it, renews it, and (contested) takes it
  over from a holder that stopped renewing.

  `step()` is called often; it writes at most every `renew` seconds.
  `holding()` is the judgement: this process wrote the Lease less than
  `duration - margin` seconds ago, so nobody else can have taken it
  yet. A write that fails only shortens that; it is never assumed.
  """

  def __init__(self, client, leases, name, identity, duration, renew,
               namespace=NAMESPACE, contested=False, margin=None,
               owner=None, monotonic=time.monotonic, now=_utcnow):
    self.client = client
    self.leases = leases
    self.name = name
    self.identity = identity
    self.duration = duration
    self.renew = renew
    self.namespace = namespace
    # Contested: another's live Lease is left alone. Not: the Lease is
    # this identity's by its name (a node's own), whoever holds it.
    self.contested = contested
    self.margin = renew if margin is None else margin
    # ownerReferences for a Lease this creates (a node's: its Node, so
    # the Lease goes when the node does).
    self.owner = owner
    self.monotonic = monotonic
    self.now = now
    self.annotations = {}
    self._wrote = None
    self._tried = None
    self._said = None

  def holding(self):
    """Whether the Lease is this process's, for certain."""
    return (self._wrote is not None
            and self.monotonic() - self._wrote < self.duration - self.margin)

  def _spec(self, old, taking):
    stamp = micro_time(self.now())
    return {"holderIdentity": self.identity,
            "leaseDurationSeconds": int(self.duration),
            "acquireTime": (stamp if taking or not old.get("acquireTime")
                            else old["acquireTime"]),
            "renewTime": stamp,
            "leaseTransitions": (int(old.get("leaseTransitions") or 0)
                                 + (1 if taking and old else 0))}

  def _write(self, have):
    spec = (have or {}).get("spec") or {}
    if have is None:
      body = {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
              "metadata": {"name": self.name, "namespace": self.namespace,
                           "annotations": dict(self.annotations)},
              "spec": self._spec({}, True)}
      if self.owner:
        body["metadata"]["ownerReferences"] = [self.owner]
      return self.client.send("POST", path(self.namespace), body)
    meta = dict(have.get("metadata") or {})
    meta["annotations"] = dict(self.annotations)
    meta.pop("managedFields", None)
    body = dict(have, metadata=meta, spec=self._spec(
      spec, spec.get("holderIdentity") != self.identity))
    return self.client.send("PUT", path(self.namespace, self.name), body)

  def step(self):
    """Create, renew or take the Lease if it is time; `holding()`."""
    now = self.monotonic()
    if self._tried is not None and now - self._tried < self.renew:
      return self.holding()
    have = self.leases.get(self.name)
    if self.contested and self.leases.held(self.name) not in (
        "", self.identity):
      self._wrote = None
      return False
    self._tried = now
    try:
      obj = self._write(have)
    except (OSError, kube.ApiError) as exc:
      if getattr(exc, "status", None) == 404 and have is not None:
        # Deleted under us: created again at the next step.
        self.leases.sink(("DELETED", "leases", have))
        self._tried = None
      if getattr(exc, "status", None) == 409:
        # Somebody else wrote it first: what an election is.
        LOG.debug("lease %s: %s", self.name, exc)
      elif str(exc) != self._said:
        LOG.warning("lease %s: %s", self.name, exc)
        self._said = str(exc)
      return self.holding()
    self._said = None
    self._wrote = now
    self.leases.observe(obj)
    return True

  def release(self):
    """Give the Lease up now (the agent is stopping), so nobody waits
    for it to run out. Never raises."""
    have = self.leases.get(self.name)
    spec = (have or {}).get("spec") or {}
    self._wrote = None
    self._tried = None
    if have is None or spec.get("holderIdentity") != self.identity:
      return
    body = dict(have, spec=dict(spec, holderIdentity="",
                                renewTime=micro_time(self.now())))
    try:
      self.leases.observe(self.client.send(
        "PUT", path(self.namespace, self.name), body))
    except (OSError, kube.ApiError) as exc:
      LOG.warning("lease %s: not released: %s", self.name, exc)

class Liveness:
  """Which nodes' agents are alive, as this node sees it.

  `view()` is `Leases.nodes()` while this node's own renewals are seen
  coming back through the watch; while they are not, it is the last
  view (see the module's text). This node is in its own view exactly
  when `me_alive` says so.
  """

  def __init__(self, leases, node_name, window):
    self.leases = leases
    self.node_name = node_name
    self.window = window
    self._last = None
    self.frozen = False

  def view(self, me_alive, interfaces=()):
    """{node: interfaces} of the live nodes."""
    age = self.leases.watched_age(NODE_PREFIX + self.node_name)
    seeing = age is not None and age < self.window
    if seeing or self._last is None:
      self._last = self.leases.nodes()
    self.frozen = not seeing
    out = dict(self._last)
    out.pop(self.node_name, None)
    if me_alive:
      out[self.node_name] = tuple(interfaces)
    return out
