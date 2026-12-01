"""The node's not-ready taint: removed once f is the node's network.

On a cluster whose nodes come up with a network of their own -- Google
Kubernetes Engine's nodes boot with GKE's CNI configuration in
/etc/cni/net.d -- the kubelet reports a new node Ready before f has run
there, and the scheduler places pods on it at once. Those pods get the
other CNI's veths and addresses (from the same podCIDR f-cni allocates
from, which does not know of them), and no NetworkPolicy of f's.

The remedy is Cilium's: the node pool gives every new node a taint,

  f.einheit.dev/agent-not-ready=true:NoExecute

which f's DaemonSet tolerates and nothing else does, and the agent
removes it once `fd` runs the cluster's policy and the agent has written
f's CNI configuration -- exactly when an ADD can succeed. Until then no
pod but f's own (and hostNetwork pods that tolerate everything) runs on
the node; NoExecute also evicts any that were placed before the taint.

Removing a taint the node does not have is nothing, so this is on by
default and costs nothing where no taint is set (kind, kubeadm).
The patch is a JSON Patch that tests the taints it read, so a taint
another controller adds in between is not lost: a 422 is a lost race,
retried next pass.
"""

import logging

LOG = logging.getLogger("f-agent.taint")

# The taint a node pool gives its nodes so that pods wait for f.
DEFAULT_KEY = "f.einheit.dev/agent-not-ready"

PATCH_TYPE = "application/json-patch+json"

def node_path(name):
  """The API path of node `name`."""
  return f"/api/v1/nodes/{name}"

def without(taints, key):
  """`taints` (the API's list) with every taint of `key` removed."""
  return [t for t in taints or [] if t.get("key") != key]

def remove(client, node_name, key=DEFAULT_KEY):
  """Remove the taint `key` from node `node_name`: True when it was
  there and is gone, False when the node did not have it. Raises
  kube.ApiError when the API refuses (422: the taints changed between
  the read and the patch)."""
  path = node_path(node_name)
  obj = client.get(path)
  taints = (obj.get("spec") or {}).get("taints") or []
  keep = without(taints, key)
  if len(keep) == len(taints):
    return False
  patch = [{"op": "test", "path": "/spec/taints", "value": taints},
           {"op": "replace", "path": "/spec/taints", "value": keep}]
  client.send("PATCH", path, patch, content_type=PATCH_TYPE)
  return True

class Remover:
  """Removes the taint from this agent's node once, when told the node's
  network is f's; quiet when the node has no such taint."""

  def __init__(self, client, node_name, key=DEFAULT_KEY):
    self.client = client
    self.node_name = node_name
    self.key = key
    self.failures = 0

  def wanted(self, taint_keys):
    """Whether the node, by the keys of its taints, still has ours."""
    return bool(self.key) and self.key in taint_keys

  def update(self, taint_keys):
    """Called each pass once f's CNI configuration is written, with the
    keys of the node's taints as the informer saw them; removes ours.
    Never raises: a failure is logged and retried next pass."""
    if not self.wanted(taint_keys):
      return False
    try:
      removed = remove(self.client, self.node_name, self.key)
    except Exception as exc:  # noqa: BLE001 - retried next pass
      self.failures += 1
      LOG.warning("taint: cannot remove %s from %s: %s", self.key,
                  self.node_name, exc)
      return False
    if removed:
      LOG.info("taint: removed %s from %s: pods may now run here",
               self.key, self.node_name)
    return removed
