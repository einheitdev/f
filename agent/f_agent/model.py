"""The cluster as the agent sees it: pods, namespaces, nodes, policies.

Only the fields policy translation reads are kept, so the identity of a
pod -- what decides which selectors it is in -- is exactly the set of
things a NetworkPolicy can select on:

  * its namespace's name,
  * its own labels,
  * its namespace's labels (a namespaceSelector reads them), and
  * its named container ports (a named port in a rule resolves against
    the pod the traffic goes to).

Two pods that agree on all four are indistinguishable to every policy,
so they share one identity; a change in any of them is a relabel.
"""

import dataclasses
import functools
import ipaddress

# The annotations a node's agent publishes its WireGuard key and
# endpoint in (wireguard.py names them from here).
WG_KEY_ANNOTATION = "f.einheit.dev/wireguard-public-key"
WG_ENDPOINT_ANNOTATION = "f.einheit.dev/wireguard-endpoint"
# Published by a node whose WireGuard device hands the replies of the
# NodePort flows it sent on to other nodes to its uplink: the other
# nodes then send it those replies through their devices.
WG_HANDOFF_ANNOTATION = "f.einheit.dev/wireguard-handoff"
# Published by a node whose uplink reads direct server return's option
# (dsr.py): the other nodes then send it NodePort flows directly.
DSR_ANNOTATION = "f.einheit.dev/dsr"

def labels_key(labels):
  """A hashable, ordered form of a label map."""
  return tuple(sorted((labels or {}).items()))

@dataclasses.dataclass(frozen=True)
class IdentityKey:
  """Everything a NetworkPolicy can tell two pods apart by."""
  namespace: str
  labels: tuple
  ns_labels: tuple
  # (name, protocol, number), sorted.
  ports: tuple = ()

  def label_map(self):
    """The pod's labels as a dict."""
    return dict(self.labels)

  def ns_label_map(self):
    """The namespace's labels as a dict."""
    return dict(self.ns_labels)

  def named_port(self, name, protocol):
    """The number `name` resolves to for `protocol`, or None."""
    for n, proto, number in self.ports:
      if n == name and proto == protocol:
        return number
    return None

  def to_json(self):
    """A stable JSON-able form (the allocator's key)."""
    return {"ns": self.namespace, "labels": list(map(list, self.labels)),
            "nsLabels": list(map(list, self.ns_labels)),
            "ports": list(map(list, self.ports))}

@functools.lru_cache(maxsize=1 << 18)
def ip_version(addr):
  """4 or 6 for an address, None for anything else. Remembered: every
  pass asks it of every pod in the cluster, and an address parses the
  same every time."""
  try:
    return ipaddress.ip_address(addr).version
  except ValueError:
    return None

@dataclasses.dataclass
class Pod:
  """A pod, as policy sees it."""
  namespace: str
  name: str
  uid: str = ""
  labels: dict = dataclasses.field(default_factory=dict)
  ip: str = ""
  node: str = ""
  host_network: bool = False
  phase: str = ""
  # (name, protocol, number) of every named container port.
  ports: tuple = ()
  # The pod's IPv6 address, on a dual-stack or IPv6-only cluster; ""
  # otherwise. A pod is keyed by its IPv4 address (`ip`) where it has
  # one, and by this one on an IPv6-only cluster (`address`).
  ip6: str = ""

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  @property
  def address(self):
    """The address the pod is keyed by: its IPv4 one, else its IPv6."""
    return self.ip or self.ip6

  def has_network(self):
    """Whether this pod has an address of its own in the pod network:
    an IPv4 one, or on an IPv6-only cluster an IPv6 one."""
    if self.host_network or self.phase in ("Succeeded", "Failed"):
      return False
    if self.ip:
      return ip_version(self.ip) == 4
    return bool(self.ip6) and ip_version(self.ip6) == 6

  @classmethod
  def from_api(cls, obj):
    """From a v1 Pod object."""
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {})
    status = obj.get("status", {})
    ports = []
    for c in spec.get("containers", []) + spec.get("initContainers", []):
      for p in c.get("ports", []) or []:
        if p.get("name") and p.get("containerPort"):
          ports.append((p["name"], p.get("protocol", "TCP"),
                        int(p["containerPort"])))
    ip = status.get("podIP", "") or ""
    ip6 = ""
    if ":" in ip:
      ip6, ip = ip, ""
    for entry in status.get("podIPs", []) or []:
      addr = entry.get("ip", "")
      if addr and ":" not in addr:
        ip = addr
        break
    for entry in status.get("podIPs", []) or []:
      addr = entry.get("ip", "")
      if ":" in addr:
        ip6 = addr
        break
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""), uid=meta.get("uid", ""),
               labels=dict(meta.get("labels") or {}), ip=ip,
               node=spec.get("nodeName", "") or "",
               host_network=bool(spec.get("hostNetwork", False)),
               phase=status.get("phase", "") or "",
               ports=tuple(sorted(set(ports))), ip6=ip6)

@dataclasses.dataclass
class Namespace:
  """A namespace and its labels."""
  name: str
  labels: dict = dataclasses.field(default_factory=dict)

  @classmethod
  def from_api(cls, obj):
    """From a v1 Namespace object."""
    meta = obj.get("metadata", {})
    labels = dict(meta.get("labels") or {})
    # The API server sets this on every namespace since 1.22; a fake or
    # an older server may not, and selectors on it must still work.
    labels.setdefault("kubernetes.io/metadata.name", meta.get("name", ""))
    return cls(name=meta.get("name", ""), labels=labels)

@dataclasses.dataclass
class Node:
  """A node: its addresses and its pod CIDRs, one per family.

  `internal_ips` and `pod_cidr` are IPv4; on a dual-stack cluster the
  node also has `internal_ips6` and `pod_cidr6` (Node.spec.podCIDRs
  holds one range per family), and on an IPv6-only one only those.
  """
  name: str
  internal_ips: tuple = ()
  pod_cidr: str = ""
  internal_ips6: tuple = ()
  pod_cidr6: str = ""
  # The keys of the node's taints: only the agent's own not-ready taint
  # is read (taint.py), and nothing that compares nodes looks at them.
  taints: tuple = dataclasses.field(default=(), compare=False)
  # What the node's agent publishes with `encryption: wireguard`
  # (wireguard.py): its device's public key and the address and port it
  # listens on. Nothing that compares nodes looks at them either.
  wg_key: str = dataclasses.field(default="", compare=False)
  wg_endpoint: str = dataclasses.field(default="", compare=False)
  wg_handoff: str = dataclasses.field(default="", compare=False)
  # "on" when the node's uplink reads direct server return's option
  # (dsr.py). Compared: it is a row of every node's `dsr_peers` table,
  # which a change must reach.
  dsr: str = ""
  # The node's labels: what a FirewallPolicy's nodeSelector reads
  # (firewall.py). The translation reads them every pass.
  labels: dict = dataclasses.field(default_factory=dict, compare=False)

  @classmethod
  def from_api(cls, obj):
    """From a v1 Node object."""
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {})
    internal = [a.get("address", "")
                for a in obj.get("status", {}).get("addresses", []) or []
                if a.get("type") == "InternalIP"]
    addrs = tuple(a for a in internal if a and ":" not in a)
    addrs6 = tuple(a for a in internal if ":" in a)
    cidr = spec.get("podCIDR", "") or ""
    cidr6 = ""
    if ":" in cidr:
      cidr6, cidr = cidr, ""
    for c in spec.get("podCIDRs", []) or []:
      if ":" not in c:
        cidr = c
        break
    for c in spec.get("podCIDRs", []) or []:
      if ":" in c:
        cidr6 = c
        break
    taints = tuple(t.get("key", "") for t in spec.get("taints", []) or [])
    notes = meta.get("annotations") or {}
    return cls(name=meta.get("name", ""), internal_ips=addrs, pod_cidr=cidr,
               internal_ips6=addrs6, pod_cidr6=cidr6, taints=taints,
               wg_key=notes.get(WG_KEY_ANNOTATION, "") or "",
               wg_endpoint=notes.get(WG_ENDPOINT_ANNOTATION, "") or "",
               wg_handoff=notes.get(WG_HANDOFF_ANNOTATION, "") or "",
               dsr=notes.get(DSR_ANNOTATION, "") or "",
               labels=dict(meta.get("labels") or {}))

@dataclasses.dataclass
class Policy:
  """A NetworkPolicy, its spec kept as the API gave it."""
  namespace: str
  name: str
  spec: dict
  # For an Event's involvedObject, which `kubectl describe` matches by
  # uid; not part of what the policy says.
  uid: str = dataclasses.field(default="", compare=False)

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  @classmethod
  def from_api(cls, obj):
    """From a networking.k8s.io/v1 NetworkPolicy object."""
    meta = obj.get("metadata", {})
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""), spec=obj.get("spec", {}) or {},
               uid=meta.get("uid", "") or "")

@dataclasses.dataclass(frozen=True)
class ServicePort:
  """One port of a Service, as its frontends and backends are keyed."""
  name: str
  port: int
  protocol: str
  # A number, or the name of a container port (resolved by the
  # EndpointSlice controller, whose slices carry the number).
  target_port: object = None
  node_port: int = 0

def _ips(values, version):
  keep = []
  for ip in values:
    try:
      if ip and ipaddress.ip_address(ip).version == version:
        keep.append(str(ipaddress.ip_address(ip)) if version == 6 else ip)
    except ValueError:
      continue
  return tuple(keep)

def _ipv4s(values):
  return _ips(values, 4)

def _ipv6s(values):
  """The IPv6 addresses among `values`, in canonical spelling."""
  return _ips(values, 6)

def _networks(values):
  """`values` as canonical networks (host bits cleared), in order;
  what does not parse is left out, as the API server would refuse it."""
  out = []
  for v in values:
    try:
      net = str(ipaddress.ip_network(str(v).strip(), strict=False))
    except ValueError:
      continue
    if net not in out:
      out.append(net)
  return tuple(out)

# Labels that take a Service, or one EndpointSlice of it, away from the
# default proxy: kube-proxy lists both through a label selector that
# requires each to be absent.
NOT_PROXIED = ("service.kubernetes.io/service-proxy-name",
               "service.kubernetes.io/headless")

@dataclasses.dataclass
class Service:
  """A Service: its ClusterIPs and ports, which f translates.

  `cluster_ips` are its IPv4 ClusterIPs and `cluster_ips6` its IPv6 ones
  (a dual-stack Service has one of each in `spec.clusterIPs`).
  """
  namespace: str
  name: str
  cluster_ips: tuple = ()
  ports: tuple = ()
  # sessionAffinity: ClientIP.
  affinity: bool = False
  # sessionAffinityConfig.clientIP.timeoutSeconds under ClientIP:
  # Kubernetes defaults it to 10800 (three hours). 0 without affinity.
  affinity_timeout: int = 0
  type: str = "ClusterIP"
  # externalTrafficPolicy: Local.
  local_only: bool = False
  # internalTrafficPolicy: Local -- the ClusterIP reaches only the
  # endpoints on the client's own node.
  internal_local: bool = False
  # False when the Service is labelled for another proxy
  # (service.kubernetes.io/service-proxy-name) or as headless
  # (service.kubernetes.io/headless): kube-proxy leaves those alone,
  # and so does f.
  proxied: bool = True
  cluster_ips6: tuple = ()
  # spec.externalIPs, by family: frontends on any Service type.
  external_ips: tuple = ()
  external_ips6: tuple = ()
  # A LoadBalancer's status.loadBalancer.ingress[].ip, by family, less
  # those with `ipMode: Proxy` (the load balancer proxies: traffic to
  # that address must reach it, not be short-circuited on the node).
  lb_ips: tuple = ()
  lb_ips6: tuple = ()
  # spec.loadBalancerSourceRanges, as canonical networks: who may reach
  # the LoadBalancer addresses. Empty: everybody.
  source_ranges: tuple = ()
  # spec.healthCheckNodePort: a LoadBalancer with
  # `externalTrafficPolicy: Local` (0 otherwise).
  health_check_node_port: int = 0

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  @classmethod
  def from_api(cls, obj):
    """From a v1 Service object."""
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {}) or {}
    ips = list(spec.get("clusterIPs") or [spec.get("clusterIP") or ""])
    ports = tuple(ServicePort(
        name=p.get("name", "") or "", port=int(p.get("port", 0) or 0),
        protocol=(p.get("protocol") or "TCP").upper(),
        target_port=p.get("targetPort"),
        node_port=int(p.get("nodePort", 0) or 0))
        for p in spec.get("ports") or [] if p.get("port"))
    # The load balancer's addresses are a LoadBalancer's only, and one
    # that proxies (ipMode: Proxy) keeps its traffic: kube-proxy leaves
    # such an address alone so it reaches the load balancer.
    lb = []
    if (spec.get("type") or "ClusterIP") == "LoadBalancer":
      for ing in ((obj.get("status") or {}).get("loadBalancer") or {}).get(
          "ingress") or []:
        if ing.get("ip") and ing.get("ipMode", "VIP") != "Proxy":
          lb.append(ing["ip"])
    affinity = spec.get("sessionAffinity") == "ClientIP"
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""),
               cluster_ips=_ipv4s(ips), cluster_ips6=_ipv6s(ips),
               ports=ports,
               affinity=affinity,
               affinity_timeout=(_affinity_timeout(spec) if affinity
                                 else 0),
               type=spec.get("type") or "ClusterIP",
               local_only=spec.get("externalTrafficPolicy") == "Local",
               internal_local=spec.get("internalTrafficPolicy") == "Local",
               proxied=not any(k in (meta.get("labels") or {})
                               for k in NOT_PROXIED),
               external_ips=_ipv4s(spec.get("externalIPs") or []),
               external_ips6=_ipv6s(spec.get("externalIPs") or []),
               lb_ips=_ipv4s(lb), lb_ips6=_ipv6s(lb),
               source_ranges=_networks(
                 spec.get("loadBalancerSourceRanges") or []),
               health_check_node_port=int(
                 spec.get("healthCheckNodePort") or 0))

# ClientIP affinity's timeout when a Service gives none, and the
# longest Kubernetes accepts (core/v1 defaults and validation).
AFFINITY_TIMEOUT_DEFAULT = 10800
AFFINITY_TIMEOUT_MAX = 86400

def _affinity_timeout(spec):
  """`sessionAffinityConfig.clientIP.timeoutSeconds`, in seconds, as the
  API server would default and bound it."""
  cfg = ((spec.get("sessionAffinityConfig") or {}).get("clientIP")
         or {})
  try:
    secs = int(cfg.get("timeoutSeconds") or AFFINITY_TIMEOUT_DEFAULT)
  except (TypeError, ValueError):
    secs = AFFINITY_TIMEOUT_DEFAULT
  return min(max(secs, 1), AFFINITY_TIMEOUT_MAX)

@dataclasses.dataclass(frozen=True)
class Endpoint:
  """One endpoint of an EndpointSlice: its address and its conditions."""
  address: str
  ready: bool = True
  serving: bool = True
  terminating: bool = False
  node: str = ""

@dataclasses.dataclass
class EndpointSlice:
  """An EndpointSlice: the backends of one Service, and their ports."""
  namespace: str
  name: str
  service: str = ""
  # (name, port, protocol) per port of the slice.
  ports: tuple = ()
  endpoints: tuple = ()
  # False when labelled for another proxy or headless (NOT_PROXIED):
  # kube-proxy watches EndpointSlices through the same label filter as
  # Services, so such a slice is no Service's backends.
  proxied: bool = True
  # The slice's `addressType`: 4 (IPv4) or 6 (IPv6). A dual-stack
  # Service has a slice of each; an FQDN slice has no endpoints here.
  family: int = 4

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  @classmethod
  def from_api(cls, obj):
    """From a discovery.k8s.io/v1 EndpointSlice object."""
    meta = obj.get("metadata", {})
    kind = obj.get("addressType", "IPv4")
    family = 6 if kind == "IPv6" else 4
    if kind not in ("IPv4", "IPv6"):
      eps = ()
    else:
      eps = []
      for e in obj.get("endpoints") or []:
        cond = e.get("conditions") or {}
        # An unset `ready` is ready (the API's own reading).
        ready = cond.get("ready") is not False
        serving = cond.get("serving", ready) is not False
        for addr in _ips(e.get("addresses") or [], family):
          eps.append(Endpoint(addr, ready=ready, serving=serving,
                              terminating=bool(cond.get("terminating")),
                              node=e.get("nodeName", "") or ""))
      eps = tuple(eps)
    ports = tuple((p.get("name", "") or "", int(p["port"]),
                   (p.get("protocol") or "TCP").upper())
                  for p in obj.get("ports") or [] if p.get("port"))
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""),
               service=(meta.get("labels") or {}).get(
                 "kubernetes.io/service-name", ""),
               ports=ports, endpoints=eps,
               proxied=not any(k in (meta.get("labels") or {})
                               for k in NOT_PROXIED),
               family=family)

@dataclasses.dataclass
class Cluster:
  """A snapshot of everything translation reads."""
  pods: dict = dataclasses.field(default_factory=dict)
  namespaces: dict = dataclasses.field(default_factory=dict)
  policies: dict = dataclasses.field(default_factory=dict)
  nodes: dict = dataclasses.field(default_factory=dict)
  services: dict = dataclasses.field(default_factory=dict)
  slices: dict = dataclasses.field(default_factory=dict)
  # f.einheit.dev FQDNPolicies (fqdn.py), by namespace/name.
  fqdn_policies: dict = dataclasses.field(default_factory=dict)
  # f.einheit.dev FirewallPolicies (firewall.py), by name: they are
  # cluster-scoped.
  firewall_policies: dict = dataclasses.field(default_factory=dict)

  def identity_key(self, pod):
    """The IdentityKey of `pod`."""
    ns = self.namespaces.get(pod.namespace)
    ns_labels = dict(ns.labels) if ns else {
      "kubernetes.io/metadata.name": pod.namespace}
    return IdentityKey(namespace=pod.namespace,
                       labels=labels_key(pod.labels),
                       ns_labels=labels_key(ns_labels),
                       ports=tuple(sorted(pod.ports)))
