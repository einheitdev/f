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
    port the slice gives the service port's name;
  * `svc_affinity` (kind = affinity), while some Service has
    `sessionAffinity: ClientIP`: `<number>=<seconds>` for each of its
    frontends, its `sessionAffinityConfig.clientIP.timeoutSeconds`
    (10800 by default). A client keeps the backend it was given while
    it keeps using the frontend, and may be given another once it has
    been silent that long, as kube-proxy does (docs/FWL_V04_SPEC.md §
    Services, "Affinity timeouts"). One table serves both families.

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
`externalTrafficPolicy: Local`, a client reaches the backends ON THIS
NODE, and the backend sees its address; a node with none refuses the
port -- a pod's packet included, as kube-proxy refuses it. Only the node
itself is short-circuited, as kube-proxy short-circuits `--src-type
LOCAL`: its own addresses reach the backends a ClusterIP would. So the
frontend carries `+origins` (below), with this node's addresses as the
only inside sources, and the node's sockets read it as a ClusterIP.
With `Cluster` (the default), to every backend in the cluster: a
backend on another node is reached with this node's address as the
source, so its reply comes back here to be translated back (the uplink
zone's `snat_remote`), and one on this node still sees the client.

**IPv6** (a dual-stack cluster, `plan(..., ipv6=True)`): a Service's
IPv6 ClusterIPs are frontends of their own, in `services6` (kind =
service6, `[<ClusterIP>]:<port>/<proto>`), and its IPv6 EndpointSlice's
endpoints their backends, in `svc_backends6` (`<n>/[<address>]:<port>`):
the same rules for each family, with numbers from the same allocation.
An IPv6 NodePort is `[<IPv6 InternalIP>]:<nodePort>`, with the same
`externalTrafficPolicy` as IPv4: `Local` to this node's backends, which
see the client's address; `Cluster` to every backend, one on another
node reached from this node's IPv6 address (the uplink's `snat_remote`
over IPv6 Services).

**LoadBalancer and externalIPs** (with `nodeports`, which puts the
uplink's translation in place): each `status.loadBalancer.ingress[].ip`
of a LoadBalancer (less `ipMode: Proxy` ones: the load balancer
proxies, so its traffic must reach it) and each `spec.externalIPs`
address, at the Service port, is a frontend of the family of its
address, as kube-proxy makes one. With `externalTrafficPolicy: Cluster`
and no `loadBalancerSourceRanges` it is a ClusterIP's twin: every
backend, from anywhere. Otherwise its value carries `+origins` and the
origin tables (`svc_origins`, `svc_origins6`) say, by source, what it
reaches (docs/FWL_V04_SPEC.md § Services, "Origins"):

  * source ranges (LoadBalancer addresses only): each range admits;
    a source in none is dropped, on the uplink and at a pod's veth
    alike, as kube-proxy's firewall chain drops it;
  * `Local`: a source outside the cluster reaches this node's backends
    (a second number, `local:<frontend>`, whose backends are those),
    and the backend sees it; a source inside the cluster -- any node's
    pod CIDR, this node's own addresses -- reaches the backends a
    ClusterIP would (its `internalTrafficPolicy`), kube-proxy's short
    circuit: a pod or the node reaching its own LoadBalancer is never
    refused for want of a backend on its node.

The node's own sockets reach these frontends as a ClusterIP: every
backend (`Local`'s in-cluster reading), source ranges not applied.
"""

import ipaddress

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

def _inside(cluster, node_name, family):
  """The cluster's own sources, as networks of `family`: every node's
  pod CIDR and this node's addresses (kube-proxy's `--cluster-cidr`
  and `--src-type LOCAL`)."""
  out = set()
  for node in cluster.nodes.values():
    cidr = node.pod_cidr if family == 4 else getattr(node, "pod_cidr6", "")
    if cidr:
      out.add(ipaddress.ip_network(cidr, strict=False))
  me = cluster.nodes.get(node_name)
  if me is not None:
    for ip in (me.internal_ips if family == 4 else me.internal_ips6):
      out.add(ipaddress.ip_network(ip))
  return out

def origin_entries(n, local, ranges, inside, family=4):
  """The origins of frontend number `n`: {network: number}.

  `local` is the number of this node's backends (`Local`), or None;
  `ranges` the source ranges (networks), empty for "anybody"; `inside`
  the cluster's own sources. Prefixes nest, so the longest covering
  prefix gives a source what kube-proxy's chains give it: out of every
  range, refused; in the cluster, `n`; elsewhere `local` (or `n`).
  """
  out = {}
  everyone = ranges or [ipaddress.ip_network(
    "::/0" if family == 6 else "0.0.0.0/0")]
  outside = n if local is None else local
  for r in everyone:
    out[r] = n if any(r.subnet_of(c) for c in inside
                      if c.version == r.version) else outside
  if local is not None:
    for c in inside:
      if any(c.version == r.version and c.subnet_of(r) for r in everyone):
        out[c] = n
  return out

def needs_origins(svc):
  """Whether `svc`'s external frontends are classified by source."""
  return bool(svc.local_only or svc.source_ranges)

def external_frontends(svc, family):
  """[(address, source ranges)]: the external frontends of `svc` in
  `family` -- its load balancer's addresses, with its source ranges,
  and its externalIPs, which have none."""
  if family == 4:
    lb, ext = svc.lb_ips, svc.external_ips
  else:
    lb, ext = svc.lb_ips6, svc.external_ips6
  ranges = [ipaddress.ip_network(r) for r in svc.source_ranges]
  ranges = [r for r in ranges if r.version == family]
  out = [(ip, tuple(ranges)) for ip in lb]
  # An address that is both keeps the load balancer's ranges.
  out += [(ip, ()) for ip in ext if ip not in lb]
  return out

def has_node_ports(svc):
  """Whether `svc` has a NodePort of a protocol f translates."""
  return svc.type in ("NodePort", "LoadBalancer") and any(
    p.node_port and p.protocol in ("TCP", "UDP") for p in svc.ports)

def uses_origins(cluster, nodeports):
  """Whether any served frontend is classified by source: the origin
  tables are in the policy exactly then."""
  if not nodeports:
    return False
  for svc in cluster.services.values():
    if not svc.proxied or not needs_origins(svc):
      continue
    if svc.lb_ips or svc.lb_ips6 or svc.external_ips or svc.external_ips6:
      if any(p.protocol in ("TCP", "UDP") for p in svc.ports):
        return True
    # A `Local` NodePort: the cluster's own clients are short-circuited.
    if svc.local_only and has_node_ports(svc):
      return True
  return False

def uses_affinity(cluster):
  """Whether any served Service has ClientIP affinity: the affinity
  table is in the policy exactly then."""
  return any(svc.proxied and svc.affinity
             and any(p.protocol in ("TCP", "UDP") for p in svc.ports)
             for svc in cluster.services.values())

def _peer_nodeports(cluster, node_name, svc, port, family):
  """[(frontend, local node)]: every other node's NodePort of `port`,
  each reaching what that node's own uplink would give a pod -- every
  backend with `Cluster`, that node's backends with `Local`."""
  out = []
  for peer in sorted(cluster.nodes.values(), key=lambda n: n.name):
    if peer.name == node_name:
      continue
    local = peer.name if svc.local_only else None
    if family == 4:
      out += [(f"{ip}:{port.node_port}", local) for ip in peer.internal_ips]
    else:
      out += [(f"[{ip}]:{port.node_port}", local)
              for ip in peer.internal_ips6]
  return out

def plan_tables(cluster, numbers, node_name="", nodeports=False,
                ipv6=False, remote_nodeports=False):
  """The Services tables: {table name: entries}, and warnings.

  `services` / `svc_backends` always; `services6` / `svc_backends6` too
  with `ipv6` (the pods have IPv6: a dual-stack cluster); and the
  origin tables, `svc_origins` (and `svc_origins6`), when some
  LoadBalancer address or external IP is classified by source
  (`uses_origins`); and `svc_affinity` when some Service has ClientIP
  affinity (`uses_affinity`).

  `remote_nodeports` (`routing: tunnel`) adds every other node's
  NodePorts as frontends here, so a pod's packet to one is translated
  at its own veth, as a ClusterIP is, and its reply is translated back
  there. Left to the other node's uplink, the reply of a backend on that
  node would be routed into the tunnel, past the uplink that alone
  could give it the NodePort back.
  """
  tables = {"services": set(), "svc_backends": set()}
  if ipv6:
    tables["services6"] = set()
    tables["svc_backends6"] = set()
  origins = uses_origins(cluster, nodeports)
  if origins:
    tables["svc_origins"] = set()
    if ipv6:
      tables["svc_origins6"] = set()
  if uses_affinity(cluster):
    tables["svc_affinity"] = set()
  warnings = []
  live = set()
  me = cluster.nodes.get(node_name)
  ours = {4: _inside(cluster, node_name, 4),
          6: _inside(cluster, node_name, 6)}
  # This node's own addresses: what a `Local` NodePort short-circuits.
  own = {f: {ipaddress.ip_network(ip) for ip in (
    (me.internal_ips if f == 4 else me.internal_ips6)
    if me is not None else ())} for f in (4, 6)}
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
      # LoadBalancer addresses and externalIPs, and `Local` NodePorts:
      # (key, ranges, the sources short-circuited to every backend).
      ext = {4: [], 6: []}
      if node_port:
        if svc.local_only:
          # `Local`: this node's backends, but for the node itself, which
          # reaches a ClusterIP's (kube-proxy's `--src-type LOCAL`). A pod
          # is refused on a node without one, as under kube-proxy.
          ext[4] += [(f"{ip}:{port.node_port}", (), own[4])
                     for ip in me.internal_ips]
          if ipv6:
            ext[6] += [(f"[{ip}]:{port.node_port}", (), own[6])
                       for ip in me.internal_ips6]
        else:
          # `Cluster`: every backend, from anywhere.
          addrs += [(f"{ip}:{port.node_port}", None)
                    for ip in me.internal_ips]
      if node_port and remote_nodeports:
        addrs += _peer_nodeports(cluster, node_name, svc, port, 4)
      if nodeports and me is not None:
        for family in (4, 6):
          for ip, ranges in external_frontends(svc, family):
            ext[family].append((f"{ip}:{port.port}" if family == 4
                                else f"[{ip}]:{port.port}", ranges,
                                ours[family]))
      fams.append((4, "services", "svc_backends", addrs))
      if ipv6:
        addrs6 = [(f"[{ip}]:{port.port}", inside)
                  for ip in getattr(svc, "cluster_ips6", ())]
        if node_port and not svc.local_only:
          # As for IPv4: `Cluster` all; `Local` is classified by source
          # (above).
          addrs6 += [(f"[{ip}]:{port.node_port}", None)
                     for ip in me.internal_ips6]
        if node_port and remote_nodeports:
          addrs6 += _peer_nodeports(cluster, node_name, svc, port, 6)
        fams.append((6, "services6", "svc_backends6", addrs6))
      affinity = "+affinity" if svc.affinity else ""

      def timeout(n, svc=svc):
        # The frontend's own number carries its timeout; the number an
        # origin sends a flow to reads the frontend's.
        if svc.affinity:
          tables["svc_affinity"].add(f"{n}={svc.affinity_timeout}")

      for family, ftable, btable, addrs in fams:

        def add_backends(n, local, family=family, btable=btable):
          for addr, target in backends_of(cluster, svc, port, local,
                                          family):
            spelled = f"[{addr}]" if family == 6 else addr
            tables[btable].add(f"{n}/{spelled}:{target}")

        for front, local in addrs:
          key = f"{front}/{proto}"
          n = numbers.get(key)
          live.add(key)
          tables[ftable].add(f"{key}={n}{affinity}")
          timeout(n)
          add_backends(n, local)
        for front, ranges, inside_srcs in ext[family]:
          key = f"{front}/{proto}"
          n = numbers.get(key)
          live.add(key)
          if not (svc.local_only or ranges):
            # Cluster, from anywhere: a ClusterIP's twin.
            tables[ftable].add(f"{key}={n}{affinity}")
            timeout(n)
            add_backends(n, None)
            continue
          if not origins:
            continue
          # In the cluster, what a ClusterIP reaches; from outside, with
          # `Local`, this node's backends under a number of their own.
          # With `Local`, the cluster's own sources take kube-proxy's
          # cluster policy (`internalTrafficPolicy`); with `Cluster`
          # everybody reaches every backend.
          add_backends(n, node_name if svc.local_only and svc.internal_local
                       else None)
          local = None
          if svc.local_only:
            local = numbers.get(f"local:{key}")
            live.add(f"local:{key}")
            add_backends(local, node_name)
          otable = "svc_origins" if family == 4 else "svc_origins6"
          for net, target in origin_entries(n, local, list(ranges),
                                            inside_srcs,
                                            family).items():
            tables[otable].add(f"{n}/{net}={target}")
          tables[ftable].add(f"{key}={n}{affinity}+origins")
          timeout(n)
  numbers.retain(live)
  return tables, warnings

def plan(cluster, numbers, node_name="", nodeports=False):
  """(frontend entries, backend entries, warnings): the IPv4 tables."""
  tables, warnings = plan_tables(cluster, numbers, node_name, nodeports)
  return tables["services"], tables["svc_backends"], warnings

def _spell(addr, family):
  """An address as a frontend or backend spells it: an IPv6 one
  canonical and in brackets."""
  if family == 6:
    return f"[{ipaddress.IPv6Address(str(addr).strip('[]'))}]"
  return str(addr)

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

  An IPv6 ClusterIP (an IPv6-only cluster, or a dual-stack one whose
  first service family is IPv6) is written into `services6`, spelled as
  the frontends of `plan_tables` are, and an IPv6 `api-host` into
  `svc_backends6`; a backend of the other family than the ClusterIP
  cannot be one of its backends and is refused.

  Returns what was done, for the log, or raises RuntimeError when fd
  refuses.
  """
  family = ipaddress.ip_address(str(frontend[0]).strip("[]")).version
  if ipaddress.ip_address(str(backend[0]).strip("[]")).version != family:
    raise RuntimeError(f"api-host {backend[0]} is not of the family of the "
                       f"kubernetes ClusterIP {frontend[0]}")
  key = f"{_spell(frontend[0], family)}:{int(frontend[1])}/tcp"
  ftable, btable = (("services", "svc_backends") if family == 4
                    else ("services6", "svc_backends6"))
  have = fd.table_list(ftable)
  if "error" in have:
    raise RuntimeError(f"cannot read fd's {ftable} table: {have['error']}")
  for entry in have.get("entries", ()):
    if str(entry).split("=", 1)[0] == key:
      return f"{key} is already in fd's tables"
  n = numbers.get(key)
  numbers.save()
  target = f"{_spell(backend[0], family)}:{int(backend[1])}"
  reply = fd.table_batch([
    {"op": "add", "table": btable, "entries": [f"{n}/{target}"]},
    {"op": "add", "table": ftable, "entries": [f"{key}={n}"]},
  ])
  if "error" in reply:
    raise RuntimeError(f"fd refused the API's frontend: {reply['error']}")
  return f"{key} -> {target} written, until the API says otherwise"

def frontend_count(cluster):
  """How many frontends the cluster's Services make (for sizing), a
  `Local` external address counting twice (its local set)."""
  total = 0
  for s in cluster.services.values():
    ext = (len(s.lb_ips) + len(s.lb_ips6) + len(s.external_ips)
           + len(s.external_ips6))
    total += (len(s.cluster_ips) + len(s.cluster_ips6)
              + ext * (2 if s.local_only else 1)) * len(s.ports)
  return total
