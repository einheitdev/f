"""Services and EndpointSlices, translated into two runtime tables.

f translates a Service in the datapath (docs/FWL_V04_SPEC.md,
"Services"): a pod's packet to a Service frontend is given one of the
frontend's backends at the pod's own veth, before NetworkPolicy reads
it, and the reply is given the frontend back on the way in. What the
datapath needs is two tables, both written by `fd` at runtime with no
compile:

  * `services` (kind = service): one entry per frontend --
    `<ClusterIP>:<port>/<tcp|udp>` -- valued with a service number and,
    for `sessionAffinity: ClientIP`, `+affinity`;
  * `svc_backends` (kind = backend): `<number>/<address>:<port>`, one
    entry per ready endpoint of that frontend's EndpointSlices, at the
    port the slice gives the service port's name.

`fd` derives each number's selection table from its backends, so a
scale event is backend entries added or removed, nothing else.

**Numbers** are per frontend (a Service with ports 80 and 443 has two),
allocated by this agent and kept in a file beside the identities, so a
restart rewrites no entry. They never leave the node, as identities do
not.

**Which endpoints.** Ready ones. When a Service has none, the serving
endpoints that are terminating stand in, as kube-proxy does since 1.26
(a rolling update of a one-replica Deployment would otherwise refuse
connections for the old pod's grace period). A frontend with no
backend at all keeps its entry: the datapath refuses its connections,
as kube-proxy's REJECT does, rather than routing a ClusterIP nowhere.

**NodePort** (`nodeports`): this node's InternalIPs at the Service's
nodePort, translated on the node's own uplink. With
`externalTrafficPolicy: Local`, to the backends ON THIS NODE, and the
backend sees the client's address; a node with none refuses the port.
With `Cluster` (the default), to every backend in the cluster: a
backend on another node is reached with this node's address as the
source, so its reply comes back here to be translated back (the uplink
zone's `snat_remote`), and one on this node still sees the client.
"""

import json
import os
import tempfile

NUMBER_MAX = 0x00FFFFFF

class Numbers:
  """Service numbers by frontend, 1 up, kept in a file."""

  def __init__(self, path=None):
    self.path = path
    self._n = {}
    self._next = 1
    if path and os.path.exists(path):
      try:
        with open(path, encoding="utf-8") as fh:
          doc = json.load(fh)
        self._n = {k: int(v) for k, v in doc.get("numbers", {}).items()}
        self._next = max([int(doc.get("next", 1))]
                         + [v + 1 for v in self._n.values()])
      except (OSError, ValueError, TypeError, AttributeError):
        self._n = {}

  def get(self, frontend):
    """The number of `frontend` (its table key), made if new."""
    if frontend not in self._n:
      if self._next > NUMBER_MAX:
        raise ValueError("service numbers exhausted")
      self._n[frontend] = self._next
      self._next += 1
    return self._n[frontend]

  def retain(self, live):
    """Forget every frontend not in `live`."""
    self._n = {k: v for k, v in self._n.items() if k in live}

  def save(self):
    """Write the allocation (tmp + rename)."""
    if not self.path:
      return
    d = os.path.dirname(self.path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".svc.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
      json.dump({"next": self._next, "numbers": self._n}, fh,
                sort_keys=True)
    os.replace(tmp, self.path)

def _slices_of(cluster, svc):
  return [s for s in cluster.slices.values()
          if s.namespace == svc.namespace and s.service == svc.name]

def backends_of(cluster, svc, port, node=None):
  """The (address, port) a service port is translated to.

  `node` limits them to endpoints on that node (NodePort).
  """
  ready, standby = set(), set()
  for sl in _slices_of(cluster, svc):
    number = next((p for n, p, proto in sl.ports
                   if n == port.name and proto == port.protocol), None)
    if number is None:
      continue
    for ep in sl.endpoints:
      if node is not None and ep.node != node:
        continue
      if ep.ready:
        ready.add((ep.address, number))
      elif ep.serving and ep.terminating:
        standby.add((ep.address, number))
  return sorted(ready or standby)

def plan(cluster, numbers, node_name="", nodeports=False):
  """(frontend entries, backend entries, warnings) for the tables."""
  frontends, backends, warnings = set(), set(), []
  live = set()
  me = cluster.nodes.get(node_name)
  for svc in sorted(cluster.services.values(), key=lambda s: s.key):
    for port in svc.ports:
      if port.protocol not in ("TCP", "UDP"):
        warnings.append(f"service {svc.key} port {port.port}/"
                        f"{port.protocol}: only TCP and UDP are "
                        f"translated")
        continue
      proto = port.protocol.lower()
      addrs = [(ip, port.port, None) for ip in svc.cluster_ips]
      if (nodeports and port.node_port and me is not None
          and svc.type in ("NodePort", "LoadBalancer")):
        # `Local`: this node's backends only. `Cluster`: all of them.
        only = node_name if svc.local_only else None
        addrs += [(ip, port.node_port, only) for ip in me.internal_ips]
      for ip, number_port, local in addrs:
        key = f"{ip}:{number_port}/{proto}"
        n = numbers.get(key)
        live.add(key)
        frontends.add(f"{key}={n}{'+affinity' if svc.affinity else ''}")
        for addr, target in backends_of(cluster, svc, port, local):
          backends.add(f"{n}/{addr}:{target}")
  numbers.retain(live)
  return frontends, backends, warnings

def frontend_count(cluster):
  """How many frontends the cluster's Services make (for sizing)."""
  return sum(len(s.cluster_ips) * len(s.ports)
             for s in cluster.services.values())
