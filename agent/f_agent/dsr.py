"""Direct server return for NodePorts: which nodes read it, and saying so.

With `nodeport-mode: dsr` (translate.Config.dsr), a NodePort or
LoadBalancer flow this node's uplink sends on to a backend on another
node keeps the client's own address, and its first packet carries the
frontend in an IPv4 option; the backend's node reads the option at its
own uplink and answers the client itself, from the frontend
(docs/FWL_V04_SPEC.md § Direct server return, docs/kubernetes.md).

A node may be sent such a packet only once its uplink reads the option:
one that does not would hand the pod a packet whose reply leaves from
the pod's own address, which the client refuses. So each node says so
on its Node, `f.einheit.dev/dsr: on`, once `fd` runs a policy whose
uplink reads it, and every node's `dsr_peers` table holds only the
nodes that say so (translate.dsr_ranges): the rest are reached the
`snat_remote` way, through this node, as before. A rolling upgrade, a
node whose `fd` has not loaded the policy yet, a node in another mode:
none of them is ever sent the option.
"""

import logging

from f_agent import model

LOG = logging.getLogger("f-agent")

ANNOTATION = model.DSR_ANNOTATION
# The annotation's value; anything else is no.
ON = "on"
# The table the uplink's `dsr` attribute names.
TABLE = "dsr_peers"

def wanted(config, loaded_tables):
  """What this node publishes: "on" while it is in DSR mode and the
  policy `fd` runs (as the agent last loaded it, `loaded_tables` its
  table names) reads the option; "" otherwise."""
  if config is None or not getattr(config, "dsr", False):
    return ""
  return ON if TABLE in (loaded_tables or ()) else ""

class Publisher:
  """Puts this node's annotation on its Node object when the informer's
  view of the node says something else, and takes it off when the node
  no longer reads the option."""

  def __init__(self, client, node_name):
    self.client = client
    self.node_name = node_name

  def update(self, have, want):
    """Patch the annotation from `have` (the node's, as last seen) to
    `want` ("" or None: none). True when it patched; never raises
    (logged, retried next pass)."""
    if (have or None) == (want or None):
      return False
    try:
      self.client.send("PATCH", f"/api/v1/nodes/{self.node_name}",
                       {"metadata": {"annotations": {
                         ANNOTATION: want or None}}},
                       content_type="application/merge-patch+json")
    except Exception as exc:  # noqa: BLE001 - retried next pass
      LOG.warning("dsr: cannot annotate %s: %s", self.node_name, exc)
      return False
    LOG.info("dsr: annotated %s: %s=%s", self.node_name, ANNOTATION,
             want or "(removed)")
    return True
