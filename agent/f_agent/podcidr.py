"""Pod CIDRs for nodes that have none: f's own allocation.

f-cni takes each node's pod addresses from Node.spec.podCIDR, which the
controller manager fills in where it allocates node CIDRs
(`--allocate-node-cidrs`: kubeadm and kind with a pod subnet, GKE). On
Amazon EKS it does not -- the VPC CNI gives pods addresses of the VPC
instead -- so a node there has no podCIDR and f-cni nothing to allocate
from. With `pod-cidr-pool` set (docs/eks.md), the agent gives its own
node one, a `/pod-cidr-size` (24 by default) of the pool:

  1. it lists the nodes and reads the claims in the ConfigMap
     `kube-system/f-pod-cidrs` (node name: CIDR);
  2. it takes the first block of the pool that overlaps no node's
     podCIDR and no live node's claim, and claims it for its node by
     compare-and-swap on the ConfigMap's resourceVersion, dropping the
     claims of nodes that are gone (a conflict is re-read, so two
     agents never claim one block);
  3. it patches its node's spec.podCIDR(s) to the claim. The API allows
     that once, from empty; after it the node's podCIDR is fixed, and
     every other agent sees it there.

The claim comes before the patch so that two nodes allocating at once
cannot both see a block free; a node that has a podCIDR is never
touched. A node that is deleted gives its block back with its claim.
"""

import ipaddress
import logging

from f_agent import identity
from f_agent import kube

LOG = logging.getLogger("f-agent.podcidr")

CONFIGMAP = "f-pod-cidrs"
DEFAULT_SIZE = 24
MERGE_PATCH = "application/merge-patch+json"

class PoolExhausted(Exception):
  """Every block of the pool is taken."""

def parse_pool(pool, size):
  """The pool as an IPv4 network, checked against the block size.
  Raises ValueError for an unusable pair."""
  net = ipaddress.ip_network(pool.strip(), strict=True)
  if net.version != 4:
    raise ValueError(f"pod-cidr-pool {pool}: IPv4 only")
  if not net.prefixlen <= size <= 30:
    raise ValueError(f"pod-cidr-size {size}: between the pool's prefix "
                     f"({net.prefixlen}) and 30")
  return net

def node_cidrs(obj):
  """The podCIDRs of a v1 Node object, as networks."""
  spec = obj.get("spec") or {}
  out = []
  for c in [spec.get("podCIDR")] + list(spec.get("podCIDRs") or []):
    if c:
      try:
        out.append(ipaddress.ip_network(c, strict=False))
      except ValueError:
        continue
  return out

def choose(pool, size, used):
  """The first `/size` block of `pool` that overlaps none of `used`
  (networks of any family). Raises PoolExhausted."""
  taken = [u for u in used if u.version == pool.version]
  for block in pool.subnets(new_prefix=size):
    if not any(block.overlaps(u) for u in taken):
      return block
  raise PoolExhausted(f"every /{size} of {pool} is taken")

class Allocator:
  """Gives this agent's node a podCIDR from the pool when it has none."""

  def __init__(self, client, namespace, node_name, pool,
               size=DEFAULT_SIZE, store=None):
    self.client = client
    self.node_name = node_name
    self.size = int(size)
    self.pool = parse_pool(pool, self.size)
    self.store = store if store is not None else identity.ConfigMapStore(
      client, namespace, name=CONFIGMAP)
    # The block patched onto the node, until the informer shows it.
    self.assigned = None

  def ensure(self, attempts=8):
    """This node's podCIDR, allocating and patching it if it has none.
    Raises kube.ApiError, PoolExhausted, or RuntimeError after
    `attempts` lost races."""
    if self.assigned is not None:
      return self.assigned
    for _ in range(attempts):
      nodes = (self.client.get("/api/v1/nodes") or {}).get("items") or []
      by_name = {(n.get("metadata") or {}).get("name"): n for n in nodes}
      me = by_name.get(self.node_name)
      if me is None:
        raise RuntimeError(f"node {self.node_name} is not in the API")
      have = [c for c in node_cidrs(me) if c.version == 4]
      if have:
        self.assigned = str(have[0])
        return self.assigned
      data, rv = self.store.read()
      claims = {name: cidr for name, cidr in data.items() if name in by_name}
      block = claims.get(self.node_name)
      if block is None:
        used = [ipaddress.ip_network(c, strict=False)
                for name, c in claims.items()]
        for n in nodes:
          used.extend(node_cidrs(n))
        block = str(choose(self.pool, self.size, used))
        claims[self.node_name] = block
        if not self.store.write(claims, rv):
          continue
        LOG.info("podcidr: claimed %s for %s in %s", block, self.node_name,
                 CONFIGMAP)
      self._patch(block)
      self.assigned = block
      LOG.info("podcidr: %s has podCIDR %s", self.node_name, block)
      return block
    raise RuntimeError(f"lost {attempts} races for {CONFIGMAP}")

  def _patch(self, block):
    """Set the node's podCIDR, allowed once, from empty."""
    self.client.send("PATCH", f"/api/v1/nodes/{self.node_name}",
                     {"spec": {"podCIDR": block, "podCIDRs": [block]}},
                     content_type=MERGE_PATCH)

  def update(self, pod_cidr):
    """Called each pass with the node's podCIDR as the informer saw it:
    allocates when it is empty. Never raises: logged, retried next
    pass. The CIDR, or None while there is none."""
    if pod_cidr:
      return pod_cidr
    try:
      return self.ensure()
    except (kube.ApiError, PoolExhausted, RuntimeError, OSError) as exc:
      LOG.warning("podcidr: cannot give %s a podCIDR from %s: %s",
                  self.node_name, self.pool, exc)
      return None
