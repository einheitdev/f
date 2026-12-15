"""Numeric identities: cluster-wide for pods, per node for ipBlocks.

An identity is the u32 the datapath reads with `ident()` and
`pkt.endpoint` (docs/FWL_V04_SPEC.md, "Reading an identity"). The agent
gives one to every distinct IdentityKey (model.py) among the cluster's
pods and one to every distinct ipBlock prefix, and the selector tables
are sets of them.

**A pod's identity is the cluster's** (`ClusterAllocator`). With
encapsulation the sender's identity travels in the packet (the VXLAN
network identifier, docs/FWL_V04_SPEC.md § Encapsulation) and the
receiving node judges its policy on that number, so "300" must mean the
same label set on every node. The numbering lives in one ConfigMap,
`kube-system/f-identities`: a key per label set (a digest of its
canonical form) holding its number, and `next`. Any agent that meets a
label set with no number writes the next one by compare-and-swap on the
ConfigMap's resourceVersion; a conflict is re-read, and a label set
another node numbered first is adopted. Two nodes therefore never give
one label set two numbers, and never give two label sets one. Numbers
run from 256 to 2^24-1 (a VNI), are not reused until they wrap, and a
label set no pod in the cluster has had for `GC_GRACE_S` is forgotten
by one agent, the node whose name sorts first (`collect`).

Every agent watches that one object (`observe`, fed by an informer on
the ConfigMap by name), so it is sent the map when it changes -- when a
label set is numbered or forgotten -- and not on a timer: at 5,000
nodes the map is about 1.5 MB as served, and every agent reading it
every 10 s was an estimated 718 MiB/s for the API server
(docs/performance.md, finding 3). Each change is still the whole map to
every agent; a label set numbered anywhere costs N times the map.

Why not a hash of the labels: 2^24 numbers and a few thousand label sets
collide (the birthday bound passes 1% at about 580), and resolving a
collision needs an arbiter, which is an allocation. Why not a CRD per
identity (Cilium's CiliumIdentity): a CRD to install and upgrade and a
watch per object for what is, at this size, one small map; the
ConfigMap's 1 MiB holds some 25,000 label sets, and the CRD remains the
path past that.

**An ipBlock prefix's identity is the node's** (`Allocator`, space
"cidr"): it is read from the node's own cidrcache, by address, and
never travels. The per-node numbering is kept in a file under the
agent's state directory, so a restart rewrites no table entry.
"""

import functools
import hashlib
import json
import logging
import os
import tempfile
import threading
import time

LOG = logging.getLogger("f-agent.identity")

WORLD = 0
HOST = 1
REMOTE_NODE = 2
# A pod f-cni attached and the agent has not labelled yet.
INIT = 3
# An address inside the cluster's ranges (a node's pod range, an
# operator's `cluster-cidrs`) that no pod or node holds. Written only
# where a FirewallPolicy's `proxy to` by name reads the ipcache as the
# cluster (translate.onward_guard); no selector holds it, so every
# policy decides it as it decides world.
CLUSTER = 4
RESERVED = {WORLD: "world", HOST: "host", REMOTE_NODE: "remote-node",
            INIT: "init", CLUSTER: "cluster"}

FIRST_POD = 256
FIRST_CIDR = 0x01000000
# A name class of an FQDNPolicy (fqdn.py): what a DNS-observed table
# learns an answer under, and the peer a policy table entry admits.
# Per node, like an ipBlock's: learned and read on the node alone. Far
# above any pod's (24 bits) or ipBlock's, and below the any-peer
# 0xFFFFFFFF.
FIRST_FQDN = 0xF0000000
# The last pod identity: a VXLAN network identifier is 24 bits.
LAST_POD = 0xFFFFFF
# How long a label set no pod has keeps its number.
GC_GRACE_S = 600.0

class Allocator:
  """Identities by key, in two ranges: pods and CIDRs."""

  def __init__(self, path=None):
    self.path = path
    self._ids = {}
    self._next = {"pod": FIRST_POD, "cidr": FIRST_CIDR,
                  "fqdn": FIRST_FQDN}
    if path and os.path.exists(path):
      self._load()

  def _load(self):
    try:
      with open(self.path, encoding="utf-8") as fh:
        doc = json.load(fh)
      self._ids = {k: int(v) for k, v in doc.get("ids", {}).items()}
      for space in self._next:
        self._next[space] = max(self._next[space],
                                int(doc.get("next", {}).get(space, 0)))
    except (OSError, ValueError, TypeError, AttributeError):
      # A corrupt file is a fresh numbering: every table is rewritten
      # by diff on the next sync, which is correct, only not free.
      self._ids = {}

  @staticmethod
  def _key(space, key):
    if space == "pod":
      return "pod:" + canonical(key)
    return f"{space}:{key}"

  def get(self, space, key):
    """The identity of `key` in `space` ("pod", "cidr" or "fqdn"), made
    if new."""
    k = self._key(space, key)
    if k not in self._ids:
      self._ids[k] = self._next[space]
      self._next[space] += 1
    return self._ids[k]

  def number(self, key):
    """The pod identity of IdentityKey `key`, or None: never made."""
    return self._ids.get(self._key("pod", key))

  def peek(self, space, key):
    """The identity of `key` in `space`, or None: never made."""
    return self._ids.get(self._key(space, key))

  def retain(self, live):
    """Forget every identity whose (space, key) is not in `live`."""
    keep = {self._key(s, k) for s, k in live}
    self._ids = {k: v for k, v in self._ids.items() if k in keep}

  def save(self):
    """Write the allocation (tmp + rename)."""
    if not self.path:
      return
    d = os.path.dirname(self.path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".ids.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
      json.dump({"next": self._next, "ids": self._ids}, fh, sort_keys=True)
    os.replace(tmp, self.path)

  def __len__(self):
    return len(self._ids)

def _older(rv, than):
  """Whether resourceVersion `rv` is older than `than`. Opaque to a
  client in principle; etcd's are integers, compared as such. Anything
  else is taken as newer: the watch is then simply believed."""
  if than is None:
    return False
  try:
    return int(rv) < int(than)
  except (TypeError, ValueError):
    return False

class AllocationError(Exception):
  """The cluster's numbering could not be written."""

# How many label sets' canonical forms and digests are remembered: more
# than a ConfigMap holds (about 25,000), so a cluster's live label sets
# are never forgotten between passes.
KEY_CACHE = 1 << 16

@functools.lru_cache(maxsize=KEY_CACHE)
def canonical(key):
  """An IdentityKey's canonical JSON. Remembered, as `digest` is: every
  pass asks both of every pod in the cluster, and an IdentityKey is
  immutable."""
  return json.dumps(key.to_json(), sort_keys=True)

@functools.lru_cache(maxsize=KEY_CACHE)
def digest(key):
  """The ConfigMap key of an IdentityKey: a digest of its canonical form
  (a ConfigMap key is [-._a-zA-Z0-9], and a label set is not)."""
  return "i" + hashlib.sha256(canonical(key).encode()).hexdigest()[:40]

class ConfigMapStore:
  """`kube-system/f-identities` through the API, compare-and-swap."""

  def __init__(self, client, namespace, name="f-identities"):
    self.client = client
    self.namespace = namespace
    self.name = name

  @property
  def _path(self):
    return f"/api/v1/namespaces/{self.namespace}/configmaps/{self.name}"

  def read(self):
    """(data, resourceVersion); ({}, None) when it does not exist."""
    from f_agent import kube
    try:
      doc = self.client.get(self._path)
    except kube.ApiError as exc:
      if exc.status == 404:
        return {}, None
      raise
    return dict(doc.get("data") or {}), doc["metadata"]["resourceVersion"]

  def write(self, data, rv):
    """Replace the data if the ConfigMap is still at `rv` (None: create
    it); False when somebody else wrote first."""
    from f_agent import kube
    body = {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": self.name, "namespace": self.namespace,
                         "labels": {"app.kubernetes.io/name": "f"}},
            "data": data}
    try:
      if rv is None:
        self.client.send("POST", f"/api/v1/namespaces/{self.namespace}"
                         "/configmaps", body)
      else:
        body["metadata"]["resourceVersion"] = rv
        self.client.send("PUT", self._path, body)
    except kube.ApiError as exc:
      if exc.status == 409:
        return False
      raise
    return True

class ClusterAllocator:
  """Pod identities from the cluster's ConfigMap; ipBlocks from `local`.

  The same interface as Allocator (`get`, `retain`, `save`), plus
  `refresh` (re-read the map), `prepare` (number every key in one
  write) and `collect` (forget label sets nobody has).
  """

  def __init__(self, store, local=None, clock=time.monotonic):
    self.store = store
    self.local = local if local is not None else Allocator()
    self.clock = clock
    # The numbering and its resourceVersion, replaced together under
    # the lock: the watch (`observe`, on the informer's thread) and a
    # pass's reads and writes (this thread) both set them.
    self._lock = threading.Lock()
    self._data = {}
    self._rv = None
    self._live = set()
    self._unused_since = {}
    self.writes = 0
    # True once a watch keeps the numbering current (`observe`): the
    # agent then never reads it on a timer.
    self.watched = False

  def refresh(self):
    """Re-read the cluster's numbering."""
    self._set(*self.store.read())

  def observe(self, data, rv):
    """The numbering as the watch on the ConfigMap saw it: `data` at
    `rv`, or ({}, None) when it is gone. True when what this node knows
    changed. An event older than what a read or a write here already
    has is ignored, so the numbering never goes back."""
    self.watched = True
    return self._set(dict(data or {}), rv)

  def _set(self, data, rv):
    with self._lock:
      if rv is not None and _older(rv, self._rv):
        return False
      changed = data != self._data
      self._data, self._rv = data, rv
      return changed

  def _state(self):
    """(data, resourceVersion), consistent with each other."""
    with self._lock:
      return self._data, self._rv

  @property
  def version(self):
    """The numbering's resourceVersion: it changes whenever the
    numbering may have (incremental.Engine reads every live label
    set's number again then)."""
    return self._rv

  def number(self, key):
    """The cluster's number for IdentityKey `key`, or None."""
    v = self._data.get(digest(key))
    return int(v) if v is not None else None

  def peek(self, space, key):
    """The identity of `key` in `space`, or None: never made."""
    if space == "pod":
      return self.number(key)
    return self.local.peek(space, key)

  def _next(self, data):
    used = {int(v) for k, v in data.items() if k != "next"}
    n = int(data.get("next", FIRST_POD))
    for _ in range(LAST_POD - FIRST_POD + 2):
      if n > LAST_POD:
        n = FIRST_POD
      if n not in used:
        return n
      n += 1
    raise AllocationError("every pod identity (256..2^24-1) is in use")

  def prepare(self, keys, attempts=16):
    """Give every key in `keys` a number, in as few writes as conflicts
    allow. Raises AllocationError when it cannot."""
    for _ in range(attempts):
      have, rv = self._state()
      want = sorted({digest(k) for k in keys} - set(have))
      if not want:
        return
      data = dict(have)
      for d in want:
        n = self._next(data)
        data[d] = str(n)
        data["next"] = str(n + 1)
      if self.store.write(data, rv):
        self.writes += 1
        LOG.info("identities: numbered %d new label set(s)", len(want))
        self.refresh()
        continue
      self.refresh()
    raise AllocationError("the identity ConfigMap kept changing under us")

  def get(self, space, key):
    """The identity of `key` in `space` ("pod" or "cidr")."""
    if space != "pod":
      return self.local.get(space, key)
    n = self.number(key)
    if n is None:
      self.prepare([key])
      n = self.number(key)
    return n

  def retain(self, live):
    """Forget the per-node ipBlock identities not in `live`, and note
    which label sets the cluster still has (for `collect`)."""
    self.local.retain([(s, k) for s, k in live if s != "pod"])
    self._live = {digest(k) for s, k in live if s == "pod"}

  def collect(self, attempts=4):
    """Forget the label sets no pod has had for GC_GRACE_S. Run by one
    node only (the caller decides which); numbers are not reused until
    the counter wraps, so a node that has not yet seen the removal
    meets no other label set under the old number."""
    now = self.clock()
    gone = set()
    have, _rv = self._state()
    for d in have:
      if d == "next" or d in self._live:
        self._unused_since.pop(d, None)
        continue
      since = self._unused_since.setdefault(d, now)
      if now - since >= GC_GRACE_S:
        gone.add(d)
    if not gone:
      return 0
    for _ in range(attempts):
      have, rv = self._state()
      data = {k: v for k, v in have.items() if k not in gone}
      if self.store.write(data, rv):
        self.writes += 1
        for d in gone:
          self._unused_since.pop(d, None)
        LOG.info("identities: forgot %d label set(s) no pod has", len(gone))
        self.refresh()
        return len(gone)
      self.refresh()
      gone &= set(self._data) - self._live
    return 0

  def save(self):
    """Write the per-node half."""
    self.local.save()

  def __len__(self):
    return len([k for k in self._data if k != "next"]) + len(self.local)
