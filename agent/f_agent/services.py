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

**internalTrafficPolicy: Local**: a ClusterIP is translated only to
the endpoints on this node (each node's tables are its own, and every
client of a ClusterIP -- a pod at its veth, the node at its sockets --
is translated on its own node), terminating ones standing in as above
when none is ready; with none at all it refuses.

**NodePort** (`nodeports`): this node's InternalIPs at the Service's
nodePort, translated on the node's own uplink. With
`externalTrafficPolicy: Local`, to the backends ON THIS NODE, and the
backend sees the client's address; a node with none refuses the port.
With `Cluster` (the default), to every backend in the cluster: a
backend on another node is reached with this node's address as the
source, so its reply comes back here to be translated back (the uplink
zone's `snat_remote`), and one on this node still sees the client.

**IPv6** (a dual-stack cluster, `plan(..., ipv6=True)`): a Service's
IPv6 ClusterIPs are frontends of their own, in `services6` (kind =
service6, `[<ClusterIP>]:<port>/<proto>`), and its IPv6 EndpointSlice's
endpoints their backends, in `svc_backends6` (`<n>/[<address>]:<port>`):
the same rules for each family, with numbers from the same allocation.
An IPv6 NodePort is `[<IPv6 InternalIP>]:<nodePort>`, translated to
this node's backends ONLY whatever its `externalTrafficPolicy`: a
backend on another node would need the reply brought back through this
node, which is IPv6 source NAT, not done yet (the datapath drops such a
flow rather than send it on). So `Cluster` over IPv6 behaves as `Local`:
a node with no backend of its own refuses the port, and the backend sees
the client's address.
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

def _slices_of(cluster, svc, family=4):
  return [s for s in cluster.slices.values()
          if s.namespace == svc.namespace and s.service == svc.name
          and s.proxied and getattr(s, "family", 4) == family]

def backends_of(cluster, svc, port, node=None, family=4):
  """The (address, port) a service port is translated to.

  `node` limits them to endpoints on that node (NodePort). `family` is
  the address family of the slices read: 6 for an IPv6 ClusterIP's.
  """
  ready, standby = set(), set()
  for sl in _slices_of(cluster, svc, family):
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

def plan_tables(cluster, numbers, node_name="", nodeports=False,
                ipv6=False):
  """The Services tables: {table name: entries}, and warnings.

  `services` / `svc_backends` always; `services6` / `svc_backends6` too
  with `ipv6` (the pods have IPv6: a dual-stack cluster).
  """
  tables = {"services": set(), "svc_backends": set()}
  if ipv6:
    tables["services6"] = set()
    tables["svc_backends6"] = set()
  warnings = []
  live = set()
  me = cluster.nodes.get(node_name)
  for svc in sorted(cluster.services.values(), key=lambda s: s.key):
    if not svc.proxied:
      continue
    for port in svc.ports:
      if port.protocol not in ("TCP", "UDP"):
        warnings.append(f"service {svc.key} port {port.port}/"
                        f"{port.protocol}: only TCP and UDP are "
                        f"translated")
        continue
      proto = port.protocol.lower()
      # internalTrafficPolicy `Local`: a ClusterIP reaches this node's
      # endpoints only, and with none here it refuses, as kube-proxy
      # does. The tables are per node, so the client is always here.
      inside = node_name if svc.internal_local and node_name else None
      node_port = (nodeports and port.node_port and me is not None
                   and svc.type in ("NodePort", "LoadBalancer"))
      # (family, frontend table, backend table, [(key, local node)]).
      fams = []
      addrs = [(f"{ip}:{port.port}", inside) for ip in svc.cluster_ips]
      if node_port:
        # `Local`: this node's backends only. `Cluster`: all of them.
        only = node_name if svc.local_only else None
        addrs += [(f"{ip}:{port.node_port}", only)
                  for ip in me.internal_ips]
      fams.append((4, "services", "svc_backends", addrs))
      if ipv6:
        addrs6 = [(f"[{ip}]:{port.port}", inside)
                  for ip in getattr(svc, "cluster_ips6", ())]
        if node_port:
          # This node's backends only, whatever the policy: no IPv6
          # source NAT yet (the module's docstring).
          addrs6 += [(f"[{ip}]:{port.node_port}", node_name)
                     for ip in me.internal_ips6]
        fams.append((6, "services6", "svc_backends6", addrs6))
      for family, ftable, btable, addrs in fams:
        for front, local in addrs:
          key = f"{front}/{proto}"
          n = numbers.get(key)
          live.add(key)
          tables[ftable].add(
            f"{key}={n}{'+affinity' if svc.affinity else ''}")
          for addr, target in backends_of(cluster, svc, port, local,
                                          family):
            spelled = f"[{addr}]" if family == 6 else addr
            tables[btable].add(f"{n}/{spelled}:{target}")
  numbers.retain(live)
  return tables, warnings

def plan(cluster, numbers, node_name="", nodeports=False):
  """(frontend entries, backend entries, warnings): the IPv4 tables."""
  tables, warnings = plan_tables(cluster, numbers, node_name, nodeports)
  return tables["services"], tables["svc_backends"], warnings

def seed_api(fd, numbers, frontend, backend):
  """Give the `kubernetes` frontend a backend before the API is read.

  With socket-level Services this agent reaches the API server through
  its ClusterIP (`frontend`, the in-cluster KUBERNETES_SERVICE_HOST and
  _PORT), translated by fd's cgroup programs like any node socket's --
  which needs the frontend in fd's tables, and those are written from
  the API. On a node where fd's tables already hold it (they are files,
  kept across restarts) nothing is written. On a new node the
  configured address (`api-host`, `backend`) is written as its one
  backend, under the number the frontend will keep, and the first sync
  from the API replaces it with the `kubernetes` EndpointSlice: from
  then on the agent follows the API server wherever it moves.

  Returns what was done, for the log, or raises RuntimeError when fd
  refuses.
  """
  key = f"{frontend[0]}:{int(frontend[1])}/tcp"
  have = fd.table_list("services")
  if "error" in have:
    raise RuntimeError(f"cannot read fd's services table: {have['error']}")
  for entry in have.get("entries", ()):
    if str(entry).split("=", 1)[0] == key:
      return f"{key} is already in fd's tables"
  n = numbers.get(key)
  numbers.save()
  target = f"{backend[0]}:{int(backend[1])}"
  reply = fd.table_batch([
    {"op": "add", "table": "svc_backends", "entries": [f"{n}/{target}"]},
    {"op": "add", "table": "services", "entries": [f"{key}={n}"]},
  ])
  if "error" in reply:
    raise RuntimeError(f"fd refused the API's frontend: {reply['error']}")
  return f"{key} -> {target} written, until the API says otherwise"

def frontend_count(cluster):
  """How many frontends the cluster's Services make (for sizing)."""
  return sum((len(s.cluster_ips) + len(getattr(s, "cluster_ips6", ())))
             * len(s.ports) for s in cluster.services.values())
