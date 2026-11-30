"""Numeric identities, allocated per node.

An identity is the u32 the datapath reads with `ident()` and
`pkt.endpoint` (docs/FWL_V04_SPEC.md, "Reading an identity"). The agent
gives one to every distinct IdentityKey (model.py) among the cluster's
pods and one to every distinct ipBlock prefix, and the selector tables
are sets of them.

**Per node, in v0.** Each node's agent watches every pod in the cluster
and numbers the label sets itself. That is correct as long as an
identity never leaves the node: the datapath reads a packet's identity
from the receiving node's own ipcache, by address, so node A's "300" and
node B's "300" never meet. They would meet once an identity travels in
the packet -- an encapsulation header carrying the sender's identity,
as Cilium's VXLAN does -- and that needs a cluster-wide allocation (a
CRD or a lease per identity). That is future work, with encapsulation
(RELEASE_GAP_MAP IV rank C).

Numbers survive an agent restart: the allocation is written to a file
under the agent's state directory, so a restart that re-lists the same
cluster rewrites no table entry. A number is never reused while the
file lives; an identity nobody holds any more is forgotten when it is
released, and the next new label set takes a fresh number.
"""

import json
import os
import tempfile

WORLD = 0
HOST = 1
REMOTE_NODE = 2
# A pod f-cni attached and the agent has not labelled yet.
INIT = 3
RESERVED = {WORLD: "world", HOST: "host", REMOTE_NODE: "remote-node",
            INIT: "init"}

FIRST_POD = 256
FIRST_CIDR = 0x01000000

class Allocator:
  """Identities by key, in two ranges: pods and CIDRs."""

  def __init__(self, path=None):
    self.path = path
    self._ids = {}
    self._next = {"pod": FIRST_POD, "cidr": FIRST_CIDR}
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
      return "pod:" + json.dumps(key.to_json(), sort_keys=True)
    return f"cidr:{key}"

  def get(self, space, key):
    """The identity of `key` in `space` ("pod" or "cidr"), made if new."""
    k = self._key(space, key)
    if k not in self._ids:
      self._ids[k] = self._next[space]
      self._next[space] += 1
    return self._ids[k]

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
