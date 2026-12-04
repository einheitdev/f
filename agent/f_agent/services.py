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

import collections
import dataclasses
import functools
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
    # Whether the file is behind the allocation: a pass that allocates
    # or forgets nothing writes nothing.
    self._dirty = True
    if path and os.path.exists(path):
      try:
        with open(path, encoding="utf-8") as fh:
          doc = json.load(fh)
        self._n = {k: int(v) for k, v in doc.get("numbers", {}).items()}
        self._next = max([int(doc.get("next", 1))]
                         + [v + 1 for v in self._n.values()])
        self._dirty = False
      except (OSError, ValueError, TypeError, AttributeError):
        self._n = {}

  def get(self, frontend):
    """The number of `frontend` (its table key), made if new."""
    if frontend not in self._n:
      if self._next > NUMBER_MAX:
        raise ValueError("service numbers exhausted")
      self._n[frontend] = self._next
      self._next += 1
      self._dirty = True
    return self._n[frontend]

  def copy(self):
    """The same numbering, unsaved: what a translation that must not
    number anything for real (the agent's check of its incremental
    one) numbers with."""
    out = Numbers()
    out._n = dict(self._n)
    out._next = self._next
    return out

  def retain(self, live):
    """Forget every frontend not in `live`."""
    kept = {k: v for k, v in self._n.items() if k in live}
    if len(kept) != len(self._n):
      self._n = kept
      self._dirty = True

  def save(self):
    """Write the allocation (tmp + rename), if it changed since."""
    if not self.path or not self._dirty:
      return
    d = os.path.dirname(self.path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".svc.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
      json.dump({"next": self._next, "numbers": self._n}, fh,
                sort_keys=True)
    os.replace(tmp, self.path)
    self._dirty = False

def slice_index(cluster):
  """{(namespace, service): [EndpointSlice]}: every slice f proxies,
  by the Service it belongs to -- one pass over the slices, so that
  reading one Service's is a lookup rather than a scan of them all."""
  out = {}
  for sl in cluster.slices.values():
    if sl.proxied:
      out.setdefault((sl.namespace, sl.service), []).append(sl)
  return out

def _slices_of(cluster, svc, family=4):
  return [s for s in cluster.slices.values()
          if s.namespace == svc.namespace and s.service == svc.name
          and s.proxied and getattr(s, "family", 4) == family]

def _backends(slices, port, node=None, family=4):
  """backends_of, over the Service's own `slices`."""
  ready, standby = set(), set()
  for sl in slices:
    if getattr(sl, "family", 4) != family:
      continue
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

def backends_of(cluster, svc, port, node=None, family=4):
  """The (address, port) a service port is translated to.

  `node` limits them to endpoints on that node (NodePort). `family` is
  the address family of the slices read: 6 for an IPv6 ClusterIP's.
  """
  return _backends(_slices_of(cluster, svc, family), port, node, family)

@functools.lru_cache(maxsize=1 << 16)
def _network(cidr):
  """A pod CIDR, parsed. Remembered: the planning context reads every
  node's at each change of the nodes, and a CIDR parses the same every
  time."""
  return ipaddress.ip_network(cidr, strict=False)

def _inside(cluster, node_name, family):
  """The cluster's own sources, as networks of `family`: every node's
  pod CIDR and this node's addresses (kube-proxy's `--cluster-cidr`
  and `--src-type LOCAL`)."""
  out = set()
  for node in cluster.nodes.values():
    cidr = node.pod_cidr if family == 4 else getattr(node, "pod_cidr6", "")
    if cidr:
      out.add(_network(cidr))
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

def classified(svc):
  """Whether `svc` has a frontend classified by source, with NodePorts
  served: one such Service puts the origin tables in the policy."""
  if not svc.proxied or not needs_origins(svc):
    return False
  if svc.lb_ips or svc.lb_ips6 or svc.external_ips or svc.external_ips6:
    if any(p.protocol in ("TCP", "UDP") for p in svc.ports):
      return True
  # A `Local` NodePort: the cluster's own clients are short-circuited.
  return bool(svc.local_only and has_node_ports(svc))

def uses_origins(cluster, nodeports):
  """Whether any served frontend is classified by source: the origin
  tables are in the policy exactly then."""
  if not nodeports:
    return False
  return any(classified(svc) for svc in cluster.services.values())

def affine(svc):
  """Whether `svc` is served with ClientIP affinity: one such Service
  puts the affinity table in the policy."""
  return bool(svc.proxied and svc.affinity
              and any(p.protocol in ("TCP", "UDP") for p in svc.ports))

def uses_affinity(cluster):
  """Whether any served Service has ClientIP affinity: the affinity
  table is in the policy exactly then."""
  return any(affine(svc) for svc in cluster.services.values())

def has_external(svc):
  """Whether `svc` has a LoadBalancer address or an external IP: its
  entries read the cluster's own sources (_Context.ours)."""
  return bool(svc.lb_ips or svc.lb_ips6 or svc.external_ips
              or svc.external_ips6)

def _peer_nodeports(peers, svc, port, family):
  """[(frontend, local node)]: every other node's NodePort of `port`,
  each reaching what that node's own uplink would give a pod -- every
  backend with `Cluster`, that node's backends with `Local`. `peers`
  is _Context.peers: (name, IPv4s, IPv6s) of every other node, by
  name."""
  out = []
  for name, ips, ips6 in peers:
    local = name if svc.local_only else None
    if family == 4:
      out += [(f"{ip}:{port.node_port}", local) for ip in ips]
    else:
      out += [(f"[{ip}]:{port.node_port}", local) for ip in ips6]
  return out

# -- Table sizes ---------------------------------------------------------------
#
# Each Services table's map is sized when the policy is compiled
# (`max`), and `fd` refuses a write that would not fit, whole. So the
# agent sizes them from what the cluster needs: the smallest power of
# two from the floor up that leaves an eighth free, kept until the
# table is over seven eighths full or under a quarter full -- a compile
# on every node each time a table grows or shrinks, never otherwise. The
# floors are what the tables always were, so a cluster below them has
# the policy text it had. A frontend costs the most: its selection
# table (`fwl_svclb_<id>`, `slots` backends of 8 bytes, 20 for IPv6) is
# preallocated with the frontend map, about 8 KB per IPv4 frontend and
# 20 KB per IPv6 one (docs/kubernetes.md § Services, "How many").

FRONTEND_FLOOR = 4096
# `services-max` in f-cni-config: the most frontends of one family.
FRONTEND_CEILING = 65536
BACKEND_FLOOR = 65536
BACKEND_CEILING = 1 << 20

# Table name -> (floor, whether the ceiling is the frontends').
_SIZED = {
  "services": (FRONTEND_FLOOR, True),
  "services6": (FRONTEND_FLOOR, True),
  "svc_affinity": (FRONTEND_FLOOR, True),
  "svc_backends": (BACKEND_FLOOR, False),
  "svc_backends6": (BACKEND_FLOOR, False),
  "svc_origins": (BACKEND_FLOOR, False),
  "svc_origins6": (BACKEND_FLOOR, False),
}

def floor_of(name):
  """The size table `name` has with nothing to size it from."""
  return _SIZED[name][0]

def size_table(count, current, floor, ceiling):
  """The size of a table that is to hold `count` entries.

  `current` is its size now (None when unknown). Kept while `count` is
  at most seven eighths of it and at least a quarter (or it is the
  floor); otherwise the smallest of floor, 2 floor, 4 floor ... with an
  eighth free. Never above `ceiling`, which the caller enforces by
  leaving out what does not fit.
  """
  floor = min(floor, ceiling)
  if (current is not None and floor <= current <= ceiling
      and count * 8 <= current * 7
      and (count * 4 >= current or current == floor)):
    return current
  size = floor
  while size < ceiling and size * 7 < count * 8:
    size *= 2
  return min(size, ceiling)

def table_sizes(counts, current=None, ceiling=FRONTEND_CEILING):
  """{table: size} for the Services tables in `counts` ({table: number
  of entries}). `current` is {table: size} of the running policy;
  `ceiling` the most frontends of one family (`services-max`)."""
  current = current or {}
  out = {}
  for name, count in counts.items():
    floor, frontends = _SIZED[name]
    top = ceiling if frontends else max(BACKEND_CEILING, ceiling)
    out[name] = size_table(count, current.get(name), floor, top)
  return out

# -- Planning ------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class _Context:
  """Everything a Service's entries depend on beyond the Service and its
  slices. When it changes, every Service is planned again."""
  node_name: str
  nodeports: bool
  ipv6: bool
  remote_nodeports: bool
  # Some frontend is classified by source: the origin tables exist.
  origins: bool
  # This node's (IPv4s, IPv6s), or None when the API has not named it.
  me: tuple
  # The cluster's own sources, by family (_inside).
  ours: tuple
  # This node's addresses as networks, by family.
  own: tuple
  # (name, IPv4s, IPv6s) of every other node, by name.
  peers: tuple

  @classmethod
  def of(cls, cluster, node_name, nodeports, ipv6, remote_nodeports,
         origins=None):
    """The context of planning `cluster` on node `node_name`. `origins`
    is uses_origins(cluster, nodeports), when the caller keeps it."""
    me = cluster.nodes.get(node_name)
    own = tuple(frozenset(ipaddress.ip_network(ip) for ip in (
      (me.internal_ips if f == 4 else me.internal_ips6)
      if me is not None else ())) for f in (4, 6))
    peers = tuple((n.name, tuple(n.internal_ips), tuple(n.internal_ips6))
                  for n in sorted(cluster.nodes.values(),
                                  key=lambda n: n.name)
                  if n.name != node_name)
    return cls(node_name=node_name, nodeports=bool(nodeports),
               ipv6=bool(ipv6), remote_nodeports=bool(remote_nodeports),
               origins=(uses_origins(cluster, nodeports)
                        if origins is None else bool(origins)),
               me=(None if me is None else
                   (tuple(me.internal_ips), tuple(me.internal_ips6))),
               ours=(frozenset(_inside(cluster, node_name, 4)),
                     frozenset(_inside(cluster, node_name, 6))),
               own=own, peers=peers)

  def moved(self, other):
    """What of the other nodes differs from `other`: a set of "peers"
    (the other nodes' addresses, which only Services with NodePorts
    read) and "ours" (every node's pod CIDR, which only Services with
    an external frontend read); None when anything else differs, which
    every Service may read."""
    if other is None or dataclasses.replace(
        self, peers=other.peers, ours=other.ours) != other:
      return None
    out = set()
    if self.peers != other.peers:
      out.add("peers")
    if self.ours != other.ours:
      out.add("ours")
    return out

@dataclasses.dataclass
class _Part:
  """One Service's share of the tables, and what it was planned from."""
  svc: object
  slices: tuple
  # {table: frozenset(entries)}
  tables: dict
  # The frontend keys it numbers (Numbers.retain).
  live: frozenset
  warnings: tuple
  # Its oldest number: the order Services are kept in when a table is
  # full.
  age: int
  # {frontend table: numbers it has beyond its frontends there} -- a
  # `Local` external address's second number, whose selection table
  # fd keeps in the frontend table's selection map all the same.
  extra: dict = dataclasses.field(default_factory=dict)

def _plan_service(svc, slices, ctx, numbers):
  """The entries of one Service, given its proxied `slices` (both
  families) and the context: a _Part."""
  tables = collections.defaultdict(set)
  warnings = []
  live = set()
  used = []
  extra = collections.Counter()
  if not svc.proxied:
    return _Part(svc, slices, {}, frozenset(), (), 0)

  def number(key):
    n = numbers.get(key)
    if key not in live and key.startswith("local:"):
      extra["services6" if key.startswith("local:[") else "services"] += 1
    live.add(key)
    used.append(n)
    return n

  node_name = ctx.node_name
  me = ctx.me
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
    node_port = (ctx.nodeports and port.node_port and me is not None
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
        ext[4] += [(f"{ip}:{port.node_port}", (), ctx.own[0])
                   for ip in me[0]]
        if ctx.ipv6:
          ext[6] += [(f"[{ip}]:{port.node_port}", (), ctx.own[1])
                     for ip in me[1]]
      else:
        # `Cluster`: every backend, from anywhere.
        addrs += [(f"{ip}:{port.node_port}", None) for ip in me[0]]
    if node_port and ctx.remote_nodeports:
      addrs += _peer_nodeports(ctx.peers, svc, port, 4)
    if ctx.nodeports and me is not None:
      for family in (4, 6):
        for ip, ranges in external_frontends(svc, family):
          ext[family].append((f"{ip}:{port.port}" if family == 4
                              else f"[{ip}]:{port.port}", ranges,
                              ctx.ours[0 if family == 4 else 1]))
    fams.append((4, "services", "svc_backends", addrs))
    if ctx.ipv6:
      addrs6 = [(f"[{ip}]:{port.port}", inside)
                for ip in getattr(svc, "cluster_ips6", ())]
      if node_port and not svc.local_only:
        # As for IPv4: `Cluster` all; `Local` is classified by source
        # (above).
        addrs6 += [(f"[{ip}]:{port.node_port}", None) for ip in me[1]]
      if node_port and ctx.remote_nodeports:
        addrs6 += _peer_nodeports(ctx.peers, svc, port, 6)
      fams.append((6, "services6", "svc_backends6", addrs6))
    affinity = "+affinity" if svc.affinity else ""

    def timeout(n, svc=svc):
      # The frontend's own number carries its timeout; the number an
      # origin sends a flow to reads the frontend's.
      if svc.affinity:
        tables["svc_affinity"].add(f"{n}={svc.affinity_timeout}")

    for family, ftable, btable, addrs in fams:

      def add_backends(n, local, family=family, btable=btable,
                       port=port):
        for addr, target in _backends(slices, port, local, family):
          spelled = f"[{addr}]" if family == 6 else addr
          tables[btable].add(f"{n}/{spelled}:{target}")

      for front, local in addrs:
        key = f"{front}/{proto}"
        n = number(key)
        tables[ftable].add(f"{key}={n}{affinity}")
        timeout(n)
        add_backends(n, local)
      for front, ranges, inside_srcs in ext[family]:
        key = f"{front}/{proto}"
        n = number(key)
        if not (svc.local_only or ranges):
          # Cluster, from anywhere: a ClusterIP's twin.
          tables[ftable].add(f"{key}={n}{affinity}")
          timeout(n)
          add_backends(n, None)
          continue
        if not ctx.origins:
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
          local = number(f"local:{key}")
          add_backends(local, node_name)
        otable = "svc_origins" if family == 4 else "svc_origins6"
        for net, target in origin_entries(n, local, list(ranges),
                                          inside_srcs,
                                          family).items():
          tables[otable].add(f"{n}/{net}={target}")
        tables[ftable].add(f"{key}={n}{affinity}+origins")
        timeout(n)
  return _Part(svc, slices, {k: frozenset(v) for k, v in tables.items()},
               frozenset(live), tuple(warnings), min(used, default=0),
               dict(extra))

class Planner:
  """The Services tables, kept from one pass to the next.

  Each Service's entries are a function of the Service, its
  EndpointSlices and a context every Service shares (this node's
  addresses, the other nodes', the configuration). The planner keeps
  each Service's entries with what they were planned from and plans
  again only the Services whose objects changed -- the informer gives a
  changed object a new one -- so a pass over a cluster of ten thousand
  Services in which one changed plans one, and the tables are kept as
  counts rather than rebuilt. A changed context plans them all, as does
  `reset` (the agent's periodic full resync) -- except that the other
  nodes' addresses and pod CIDRs, which change as nodes join and leave,
  are read only by the Services with NodePorts and those with external
  frontends, and only those are planned again then.

  Given `changed` (incremental.py), a pass looks at those Services
  alone rather than comparing every one, and `delta` is what it changed
  in the tables: {table: (added, removed)}, None when it planned from
  nothing.
  """

  def __init__(self):
    self.reset()

  def reset(self):
    """Forget everything: the next pass plans every Service."""
    self._ctx = None
    self._numbers = None
    self._parts = {}
    # {table: {entry: how many Services have it}}
    self._count = {}
    # {frontend key: how many Services number it}
    self._live = {}
    # {frontend table: numbers beyond its frontends} (_Part.extra)
    self._extra = collections.Counter()
    # The Services that read the other nodes (NodePorts), that read the
    # cluster's own sources (external frontends), that have ClientIP
    # affinity, and whose plan warned: by key.
    self._nodeport = set()
    self._external = set()
    self._affine = set()
    self._warned = set()
    # The Services planned by the last pass, for tests and the log.
    self.planned = 0
    # What the last pass left out for want of room (service keys), and
    # how many entries each table wanted.
    self.dropped = ()
    self.wanted = {}
    self.sizes = {}
    # What the last pass changed in the tables (see the class).
    self.delta = None

  def _note(self, table, entry, added):
    if self.delta is None:
      return
    adds, dels = self.delta.setdefault(table, (set(), set()))
    if added:
      if entry in dels:
        dels.discard(entry)
      else:
        adds.add(entry)
    elif entry in adds:
      adds.discard(entry)
    else:
      dels.add(entry)

  def _apply(self, key, part, sign):
    for name, entries in part.tables.items():
      count = self._count.setdefault(name, {})
      for e in entries:
        v = count.get(e, 0) + sign
        if v:
          count[e] = v
          if v == 1 and sign > 0:
            self._note(name, e, True)
        else:
          del count[e]
          self._note(name, e, False)
    for name, k in part.extra.items():
      self._extra[name] += sign * k
    for key_ in part.live:
      v = self._live.get(key_, 0) + sign
      if v:
        self._live[key_] = v
      else:
        del self._live[key_]
    svc = part.svc
    for flag, keys in ((has_node_ports(svc), self._nodeport),
                       (has_external(svc), self._external),
                       (affine(svc), self._affine),
                       (bool(part.warnings), self._warned)):
      if not flag:
        continue
      if sign > 0:
        keys.add(key)
      else:
        keys.discard(key)

  def plan(self, cluster, numbers, node_name="", nodeports=False,
           ipv6=False, remote_nodeports=False, sizes=None,
           ceiling=FRONTEND_CEILING, resize=True, changed=None,
           index=None, ctx=None, views=False):
    """plan_tables, planning only what changed since the last pass.

    `sizes` is {table: size} of the running policy; the tables are
    sized from it (table_sizes, `ceiling`), or with `resize` False kept
    at it. Sets `self.sizes`, and `self.dropped`: the Services left out
    because a table at its size could not hold them, the newest first
    to go.

    `changed`: the keys of the only Services that may differ from the
    last pass (theirs or their slices' objects), so that the rest are
    not compared; None compares every Service. `index` is
    slice_index(cluster) and `ctx` the _Context, when the caller keeps
    them. `views`: the tables are live views of the counts rather than
    copies, valid until the next pass.
    """
    if ctx is None:
      ctx = _Context.of(cluster, node_name, nodeports, ipv6,
                        remote_nodeports)
    moved = None if numbers is not self._numbers else ctx.moved(self._ctx)
    fresh = moved is None and (ctx != self._ctx
                               or numbers is not self._numbers)
    if fresh:
      self.reset()
      self._numbers = numbers
    self.delta = None if fresh else {}
    self._ctx = ctx
    if index is None:
      index = slice_index(cluster)
    look = cluster.services.keys() if changed is None or fresh else changed
    # Every Service that reads what of the other nodes moved.
    stale = set()
    if moved:
      if "peers" in moved:
        stale |= self._nodeport
      if "ours" in moved:
        stale |= self._external
    dirty = []
    gone = []
    for key in set(look) | stale if stale or changed is not None else look:
      svc = cluster.services.get(key)
      if svc is None:
        if key in self._parts:
          gone.append(key)
        continue
      slices = tuple(index.get((svc.namespace, svc.name), ()))
      part = self._parts.get(key)
      if (key not in stale and part is not None
          and (part.svc is svc or part.svc == svc)
          and part.slices == slices):
        continue
      dirty.append((key, svc, slices))
    if changed is None and not fresh:
      gone = [k for k in self._parts if k not in cluster.services]
    for key in gone:
      self._apply(key, self._parts.pop(key), -1)
    # In order, so that a fresh allocation numbers as it always did.
    for key, svc, slices in sorted(dirty, key=lambda d: d[0]):
      part = _plan_service(svc, slices, ctx, numbers)
      old = self._parts.get(key)
      if old is not None:
        self._apply(key, old, -1)
      self._parts[key] = part
      self._apply(key, part, 1)
    self.planned = len(dirty)
    if fresh or dirty or gone:
      numbers.retain(self._live)

    names = ["services", "svc_backends"]
    if ipv6:
      names += ["services6", "svc_backends6"]
    if ctx.origins:
      names += ["svc_origins"] + (["svc_origins6"] if ipv6 else [])
    if self._affine:
      names.append("svc_affinity")
    # A frontend table's selection map holds every number of its
    # family, a `Local` address's second one too: sized for both.
    self.wanted = {n: len(self._count.get(n, ())) + self._extra.get(n, 0)
                   for n in names}
    if resize:
      self.sizes = table_sizes(self.wanted, sizes, ceiling)
    else:
      self.sizes = {n: (sizes or {}).get(n, floor_of(n)) for n in names}
    if all(self.wanted[n] <= self.sizes[n] for n in names):
      self.dropped = ()
      if views:
        tables = {n: self._count.setdefault(n, {}).keys() for n in names}
      else:
        tables = {n: set(self._count.get(n, ())) for n in names}
    else:
      tables, self.dropped = self._fit(names)
      # Not the counts: what a pass wrote is not what they hold.
      self.delta = None
    warnings = [w for k in sorted(self._warned)
                for w in self._parts[k].warnings]
    return tables, warnings

  def _fit(self, names):
    """The tables, of the Services that fit, oldest first; and the keys
    of those that did not."""
    tables = {n: set() for n in names}
    extra = collections.Counter()
    dropped = []
    for key, part in sorted(self._parts.items(),
                            key=lambda kv: (kv[1].age, kv[0])):
      if not part.tables:
        continue
      if all(len(tables[n] | e) + extra[n] + part.extra.get(n, 0)
             <= self.sizes.get(n, len(e))
             for n, e in part.tables.items() if n in tables):
        for n, e in part.tables.items():
          if n in tables:
            tables[n] |= e
        extra.update(part.extra)
      else:
        dropped.append(key)
    return tables, tuple(sorted(dropped))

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

  Every Service is planned; the agent keeps a Planner instead, which
  plans only what changed.
  """
  return Planner().plan(cluster, numbers, node_name, nodeports, ipv6,
                        remote_nodeports)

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
