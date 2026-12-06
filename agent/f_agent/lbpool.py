"""LoadBalancerPools: which Service gets which address, and who says so.

Pure functions over what the API holds (docs/design/lb-pools.md); the
controller that reads the API and writes to it is lb.py.

**The record of truth is the Service.** An address f gave out is in the
Service's `status.loadBalancer.ingress`, and nowhere else: `allocate`
reads every LoadBalancer Service's status first and keeps what is there
and still valid, then gives the Services without an address the first
free one. So an allocator that restarts, or another node's that takes
over, gives out nothing twice and moves nothing, and a Service that is
deleted (or stops being a LoadBalancer, when the API server empties its
status) has freed its address by being gone.

**Whose Services.** f allocates for a Service whose
`spec.loadBalancerClass` is `f.einheit.dev/lb`. A Service with no class
is the cluster's default implementation's: f takes it only from a pool
with `default: true`, and never while `default_ok` is false (lb.py:
MetalLB's API is served). A Service of another class is never touched,
and neither is a class-less one whose status holds an address outside
every pool: something else wrote it.

**No sharing.** One address serves one Service.
"""

import dataclasses
import hashlib
import ipaddress

from f_agent import labels as label_selectors

LB_CLASS = "f.einheit.dev/lb"
# A requested address, or one per family, comma-separated; what
# `spec.loadBalancerIP` (deprecated upstream, one address) also asks.
ADDRESS_ANNOTATION = "f.einheit.dev/lb-address"
# The pool to allocate from, by name.
POOL_ANNOTATION = "f.einheit.dev/lb-pool"
API_PATH = "/apis/f.einheit.dev/v1alpha1/loadbalancerpools"
# The largest count a pool's status holds: an IPv6 range can have more
# addresses than a JSON number carries exactly.
COUNT_MAX = 2 ** 53 - 1
FAMILY = {"IPv4": 4, "IPv6": 6}

@dataclasses.dataclass(frozen=True)
class Range:
  """Addresses `first` to `last`, both included, of one family."""
  first: object
  last: object

  @property
  def version(self):
    """4 or 6."""
    return self.first.version

  @property
  def size(self):
    """How many addresses."""
    return int(self.last) - int(self.first) + 1

  def __contains__(self, ip):
    return ip.version == self.version and self.first <= ip <= self.last

  def overlaps(self, other):
    """Whether the two share an address."""
    return (self.version == other.version and self.first <= other.last
            and other.first <= self.last)

def parse_range(text):
  """A Range from `a-b`, a CIDR (every address of it) or one address.
  ValueError says what is wrong with it."""
  text = str(text).strip()
  if "-" in text:
    lo, _, hi = text.partition("-")
    first = ipaddress.ip_address(lo.strip())
    last = ipaddress.ip_address(hi.strip())
    if first.version != last.version:
      raise ValueError(f"{text}: the two ends are of different families")
    if last < first:
      raise ValueError(f"{text}: ends before it starts")
    return Range(first, last)
  if "/" in text:
    net = ipaddress.ip_network(text, strict=False)
    return Range(net[0], net[-1])
  ip = ipaddress.ip_address(text)
  return Range(ip, ip)

def _selector(spec, field, problems):
  sel = spec.get(field)
  if sel is None:
    return None
  if not isinstance(sel, dict):
    problems.append(f"{field} is not a label selector")
    return None
  try:
    label_selectors.matches(sel, {})
  except label_selectors.SelectorError as exc:
    problems.append(f"{field}: {exc}")
    return None
  return sel

@dataclasses.dataclass
class Pool:
  """A LoadBalancerPool, as the allocator and the announcers read it."""
  name: str
  ranges: tuple = ()
  # Also the pool of Services with no loadBalancerClass.
  default: bool = False
  # False: only a Service that asks for the pool or one of its
  # addresses gets one.
  auto_assign: bool = True
  service_selector: object = None
  namespace_selector: object = None
  # The interface that answers for the addresses; "": the node's uplink.
  interface: str = ""
  node_selector: object = None
  # What is wrong with the spec; a pool with problems gives out nothing.
  problems: tuple = ()
  status: dict = dataclasses.field(default_factory=dict)

  @classmethod
  def from_api(cls, obj):
    """From a LoadBalancerPool object."""
    meta = obj.get("metadata") or {}
    spec = obj.get("spec") or {}
    problems, ranges = [], []
    for text in spec.get("addresses") or []:
      try:
        ranges.append(parse_range(text))
      except ValueError as exc:
        problems.append(f"addresses: {exc}")
    if not ranges and not problems:
      problems.append("addresses: none")
    announce = spec.get("announce") or {}
    kind = announce.get("type") or "l2"
    if kind != "l2":
      problems.append(f"announce.type {kind!r}: only l2 is known")
    return cls(
      name=meta.get("name", ""), ranges=tuple(ranges),
      default=bool(spec.get("default", False)),
      auto_assign=spec.get("autoAssign", True) is not False,
      service_selector=_selector(spec, "serviceSelector", problems),
      namespace_selector=_selector(spec, "namespaceSelector", problems),
      interface=str(announce.get("interface") or ""),
      node_selector=_selector(announce, "nodeSelector", problems),
      problems=tuple(problems), status=dict(obj.get("status") or {}))

  @property
  def total(self):
    """How many addresses the pool holds."""
    return sum(r.size for r in self.ranges)

  def __contains__(self, ip):
    return any(ip in r for r in self.ranges)

  def selects(self, svc, namespaces):
    """Whether the pool's selectors take Service `svc`; `namespaces`:
    {name: labels}."""
    if self.service_selector is not None and not label_selectors.matches(
        self.service_selector, svc.labels):
      return False
    if self.namespace_selector is not None:
      ns = dict(namespaces.get(svc.namespace) or {})
      ns.setdefault("kubernetes.io/metadata.name", svc.namespace)
      if not label_selectors.matches(self.namespace_selector, ns):
        return False
    return True

  def selects_node(self, node_labels):
    """Whether a node with `node_labels` may announce the pool."""
    return self.node_selector is None or label_selectors.matches(
      self.node_selector, node_labels or {})

  def free(self, version, used):
    """The first address of family `version` not in `used`, or None."""
    for r in self.ranges:
      if r.version != version:
        continue
      n, last = int(r.first), int(r.last)
      kind = type(r.first)
      while n <= last:
        ip = kind(n)
        if ip not in used:
          return ip
        n += 1
    return None

def _addresses(values):
  out = []
  for v in values:
    try:
      out.append(ipaddress.ip_address(str(v).strip()))
    except ValueError:
      continue
  return tuple(out)

@dataclasses.dataclass
class Svc:
  """What the allocator reads of a Service."""
  namespace: str
  name: str
  uid: str = ""
  created: str = ""
  labels: dict = dataclasses.field(default_factory=dict)
  type: str = "ClusterIP"
  # spec.loadBalancerClass; None when the Service has none.
  lb_class: object = None
  # The addresses asked for (the annotation, spec.loadBalancerIP).
  requested: tuple = ()
  # What the request held that is no address.
  bad_request: str = ""
  # The pool asked for by name, or "".
  pool: str = ""
  # spec.ipFamilies as 4 and 6, in order.
  families: tuple = (4,)
  require_dual: bool = False
  # externalTrafficPolicy: Local.
  local: bool = False
  # status.loadBalancer.ingress[].ip, in order.
  ingress: tuple = ()
  # Whether the status holds an entry that is no plain address (a
  # hostname, ipMode: Proxy): a cloud's.
  other_ingress: bool = False

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  @classmethod
  def from_api(cls, obj):
    """From a v1 Service object."""
    meta = obj.get("metadata") or {}
    spec = obj.get("spec") or {}
    notes = meta.get("annotations") or {}
    asked = [a for a in (notes.get(ADDRESS_ANNOTATION) or "").split(",")
             if a.strip()]
    if not asked and spec.get("loadBalancerIP"):
      asked = [spec["loadBalancerIP"]]
    requested = _addresses(asked)
    entries = ((obj.get("status") or {}).get("loadBalancer") or {}).get(
      "ingress") or []
    plain = [e.get("ip") for e in entries
             if e.get("ip") and e.get("ipMode", "VIP") != "Proxy"]
    families = tuple(FAMILY[f] for f in spec.get("ipFamilies") or []
                     if f in FAMILY) or (4,)
    return cls(
      namespace=meta.get("namespace", "default"), name=meta.get("name", ""),
      uid=meta.get("uid", ""), created=meta.get("creationTimestamp", ""),
      labels=dict(meta.get("labels") or {}),
      type=spec.get("type") or "ClusterIP",
      lb_class=spec.get("loadBalancerClass"),
      requested=requested,
      bad_request=("" if len(requested) == len(asked)
                   else ",".join(str(a) for a in asked)),
      pool=notes.get(POOL_ANNOTATION) or "",
      families=families,
      require_dual=spec.get("ipFamilyPolicy") == "RequireDualStack",
      local=spec.get("externalTrafficPolicy") == "Local",
      ingress=_addresses(plain),
      other_ingress=len(plain) != len(entries))

@dataclasses.dataclass
class Result:
  """What `allocate` decided.

  `assign`: {Service key: its addresses, as text} for every Service f
  allocates for; a Service whose status differs is to be written.
  `kept`: {address: (Service key, pool name)} for the addresses that
  were in a status already and stay: what is announced. `pending`:
  {Service key: (reason, message)} for those without (all of) their
  addresses. `foreign`: the class-less Services left alone because
  something else wrote their status. `used`: {pool name: count}.
  """
  assign: dict = dataclasses.field(default_factory=dict)
  kept: dict = dataclasses.field(default_factory=dict)
  pending: dict = dataclasses.field(default_factory=dict)
  foreign: list = dataclasses.field(default_factory=list)
  used: dict = dataclasses.field(default_factory=dict)

def eligible(svc, pools, namespaces, default_ok=True):
  """The pools Service `svc` may get an address from, by name order;
  None when the Service is not f's to allocate for."""
  if svc.type != "LoadBalancer":
    return None
  if svc.lb_class == LB_CLASS:
    mine = [p for p in pools if not p.problems]
  elif svc.lb_class is None and default_ok:
    mine = [p for p in pools if p.default and not p.problems]
    if not mine:
      return None
  else:
    return None
  out = [p for p in mine if p.selects(svc, namespaces)
         and (not svc.pool or p.name == svc.pool)]
  if svc.lb_class is None and not out:
    return None
  return sorted(out, key=lambda p: p.name)

def _family(version):
  return "IPv4" if version == 4 else "IPv6"

def allocate(pools, services, namespaces=None, default_ok=True):
  """A Result for `pools` (Pool) and `services` (Svc), `namespaces`
  being {name: labels}. Deterministic: the same inputs give the same
  addresses on every node.

  Addresses in a status are kept first, the oldest Service winning one
  that two hold; then the Services still short of one are served,
  oldest first.
  """
  namespaces = namespaces or {}
  pools = sorted(pools, key=lambda p: p.name)
  res = Result()
  taken = {}
  held = {}
  todo = []
  ordered = sorted(services, key=lambda s: (s.created, s.key))
  ours = {}
  for svc in ordered:
    mine = eligible(svc, pools, namespaces, default_ok)
    if mine is not None and svc.lb_class is None and (
        svc.other_ingress or any(not any(ip in p for p in pools)
                                 for ip in svc.ingress)):
      res.foreign.append(svc.key)
      mine = None
    if mine is not None:
      ours[svc.key] = mine
    elif svc.type == "LoadBalancer":
      # Not f's to allocate for, but what its status holds is in use:
      # f gives it to nobody else.
      for ip in svc.ingress:
        taken.setdefault(ip, (svc.key, ""))
  for svc in ordered:
    mine = ours.get(svc.key)
    if mine is None:
      continue
    asked = {ip.version: ip for ip in svc.requested}
    keep = {}
    for ip in svc.ingress:
      pool = next((p for p in mine if ip in p), None)
      if (pool is None or ip.version not in svc.families
          or ip.version in keep or ip in taken
          or asked.get(ip.version, ip) != ip):
        continue
      keep[ip.version] = ip
      taken[ip] = (svc.key, pool.name)
    held[svc.key] = keep
    todo.append((svc, mine, asked))
  for svc, mine, asked in todo:
    got = dict(held[svc.key])
    fresh, why = [], []
    if svc.bad_request:
      why.append(("AddressNotInPool",
                  f"the address asked for ({svc.bad_request}) is not an "
                  "address"))
    for version in svc.families:
      if version in got or svc.bad_request:
        continue
      want = asked.get(version)
      if want is not None:
        pool = next((p for p in mine if want in p), None)
        if pool is None:
          why.append(("AddressNotInPool",
                      f"{want} is in no LoadBalancerPool this Service "
                      "may use"))
          continue
        if want in taken:
          why.append(("AddressInUse",
                      f"{want} is Service {taken[want][0]}'s; an address "
                      "is not shared"))
          continue
        ip = want
      else:
        ip, pool = None, None
        for p in mine:
          if not p.auto_assign and svc.pool != p.name:
            continue
          ip = p.free(version, taken)
          if ip is not None:
            pool = p
            break
        if ip is None:
          why.append(("NoAddressAvailable", _no_room(svc, mine, version)))
          continue
      got[version] = ip
      taken[ip] = (svc.key, pool.name)
      fresh.append(ip)
    short = [v for v in svc.families if v not in got]
    if short and (svc.require_dual or not got):
      # All or nothing: what it took goes back.
      for ip in list(got.values()):
        taken.pop(ip, None)
      got, fresh = {}, []
    res.assign[svc.key] = tuple(str(got[v]) for v in svc.families
                                if v in got)
    for ip in got.values():
      if ip not in fresh:
        res.kept[str(ip)] = taken[ip]
    if why:
      res.pending[svc.key] = (why[0][0], "; ".join(m for _r, m in why))
  for p in pools:
    res.used[p.name] = sum(1 for ip in taken if ip in p)
  return res

def _no_room(svc, mine, version):
  fam = _family(version)
  if not mine:
    return ("no LoadBalancerPool takes this Service"
            + (f" (it asks for pool {svc.pool})" if svc.pool else ""))
  auto = [p for p in mine if p.auto_assign or svc.pool == p.name]
  if not auto:
    return ("the LoadBalancerPools that take this Service give addresses "
            "only on request (autoAssign: false)")
  have = [p for p in auto if any(r.version == version for r in p.ranges)]
  if not have:
    return (f"no LoadBalancerPool that takes this Service has {fam} "
            "addresses")
  return (f"no {fam} address is free in "
          + ", ".join(p.name for p in have))

def overlaps(pools):
  """{pool name: the names of the pools it shares addresses with}."""
  out = {}
  for a in pools:
    for b in pools:
      if a.name != b.name and any(x.overlaps(y) for x in a.ranges
                                  for y in b.ranges):
        out.setdefault(a.name, []).append(b.name)
  return {k: sorted(v) for k, v in out.items()}

def pool_status(pool, used, others=(), default_refused=""):
  """A pool's `status`: its counts, and `problem` ("" when none)."""
  total = min(pool.total, COUNT_MAX)
  used = min(used, total)
  problems = list(pool.problems)
  if others:
    problems.append("shares addresses with " + ", ".join(others))
  if pool.default and default_refused:
    problems.append(default_refused)
  return {"total": total, "used": used, "free": total - used,
          "problem": "; ".join(problems)}

def choose(key, candidates):
  """The node of `candidates` that announces Service `key`: the highest
  hash of node and Service (rendezvous hashing), so every node picks
  the same one from the same candidates, the Services spread over the
  nodes, and a node that leaves moves only its own. None when there is
  no candidate."""
  best, best_score = None, b""
  for node in candidates:
    score = hashlib.sha256(f"{node}\0{key}".encode()).digest()
    if best is None or (score, node) > (best_score, best):
      best, best_score = node, score
  return best

def candidates(pool, svc, alive, node_labels, local_nodes):
  """The nodes that may announce `svc`'s address from `pool`, sorted.

  `alive`: {node: its interfaces' names} of the nodes whose agents say
  they are there (lease.py); `node_labels`: {node: labels};
  `local_nodes`: the nodes with a ready endpoint of the Service, read
  only for `externalTrafficPolicy: Local`. A pool that names an
  interface is announced only by nodes that have it.
  """
  out = []
  for node, interfaces in alive.items():
    if not pool.selects_node(node_labels.get(node)):
      continue
    if pool.interface and pool.interface not in interfaces:
      continue
    if svc.local and node not in local_nodes:
      continue
    out.append(node)
  return sorted(out)
