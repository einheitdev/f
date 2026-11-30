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
import ipaddress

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

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  def has_network(self):
    """Whether this pod has an address of its own in the pod network."""
    if self.host_network or not self.ip or self.phase in ("Succeeded",
                                                          "Failed"):
      return False
    try:
      return ipaddress.ip_address(self.ip).version == 4
    except ValueError:
      return False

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
    for entry in status.get("podIPs", []) or []:
      addr = entry.get("ip", "")
      if addr and ":" not in addr:
        ip = addr
        break
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""), uid=meta.get("uid", ""),
               labels=dict(meta.get("labels") or {}), ip=ip,
               node=spec.get("nodeName", "") or "",
               host_network=bool(spec.get("hostNetwork", False)),
               phase=status.get("phase", "") or "",
               ports=tuple(sorted(set(ports))))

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
  """A node: its addresses and its pod CIDR."""
  name: str
  internal_ips: tuple = ()
  pod_cidr: str = ""

  @classmethod
  def from_api(cls, obj):
    """From a v1 Node object."""
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {})
    addrs = tuple(a["address"]
                  for a in obj.get("status", {}).get("addresses", []) or []
                  if a.get("type") == "InternalIP"
                  and ":" not in a.get("address", ""))
    cidr = spec.get("podCIDR", "") or ""
    for c in spec.get("podCIDRs", []) or []:
      if ":" not in c:
        cidr = c
        break
    return cls(name=meta.get("name", ""), internal_ips=addrs, pod_cidr=cidr)

@dataclasses.dataclass
class Policy:
  """A NetworkPolicy, its spec kept as the API gave it."""
  namespace: str
  name: str
  spec: dict

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  @classmethod
  def from_api(cls, obj):
    """From a networking.k8s.io/v1 NetworkPolicy object."""
    meta = obj.get("metadata", {})
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""), spec=obj.get("spec", {}) or {})

@dataclasses.dataclass
class Service:
  """A Service's ClusterIPs (IPv4), which kube-proxy translates."""
  namespace: str
  name: str
  cluster_ips: tuple = ()

  @classmethod
  def from_api(cls, obj):
    """From a v1 Service object."""
    meta = obj.get("metadata", {})
    spec = obj.get("spec", {}) or {}
    ips = list(spec.get("clusterIPs") or [spec.get("clusterIP") or ""])
    keep = []
    for ip in ips:
      try:
        if ip and ipaddress.ip_address(ip).version == 4:
          keep.append(ip)
      except ValueError:
        continue
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""), cluster_ips=tuple(keep))

@dataclasses.dataclass
class Cluster:
  """A snapshot of everything translation reads."""
  pods: dict = dataclasses.field(default_factory=dict)
  namespaces: dict = dataclasses.field(default_factory=dict)
  policies: dict = dataclasses.field(default_factory=dict)
  nodes: dict = dataclasses.field(default_factory=dict)
  services: dict = dataclasses.field(default_factory=dict)

  def identity_key(self, pod):
    """The IdentityKey of `pod`."""
    ns = self.namespaces.get(pod.namespace)
    ns_labels = dict(ns.labels) if ns else {
      "kubernetes.io/metadata.name": pod.namespace}
    return IdentityKey(namespace=pod.namespace,
                       labels=labels_key(pod.labels),
                       ns_labels=labels_key(ns_labels),
                       ports=tuple(sorted(pod.ports)))
