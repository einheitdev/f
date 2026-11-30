"""NetworkPolicy, translated into a policy over selectors and its tables.

RELEASE_GAP_MAP.md IV-A2. The cluster's NetworkPolicies become ONE fwl
policy whose rules name selectors -- runtime tables of identities -- and
never a pod, an address or a label value. Which pods are in a selector
is table contents, written through `fd`'s `table batch` without a
compile. So:

  * a pod appearing, going away or being relabelled is table writes and
    an endpoint relabel, never a compile;
  * the policy is recompiled when, and only when, its TEXT changes. The
    text is a function of the selectors the NetworkPolicies name (pod
    selectors, namespace selectors, ipBlocks with their excepts), of the
    rule structure around them (directions, peers, protocols, ports) --
    and of one thing the cluster's pods contribute: the port numbers a
    named port used by some policy resolves to. A new number for a
    named port (a pod whose `http` is 8081 where every other pod's was
    8080) is a new selector and a compile; a pod with a number already
    seen is not.

**Where each direction is enforced** (docs/kubernetes.md, "Policy"). A
pod's veth has two hooks: `@tc_ingress`, what the pod sends, and
`@tc_egress`, what is delivered to it. NetworkPolicy allows a
connection when the sender's egress policy and the receiver's ingress
policy both allow it, and then allows its replies. Conntrack is one
table per node and a hit in either direction reads `established`, so a
flow the sender's hook admitted reads `established` at the receiver's
hook on the same node. The receiver's ingress policy is therefore ALSO
checked in the sender's hook, before the flow is admitted -- with the
destination's identity read from the ipcache, and the sender's from
`pkt.endpoint` -- and checked again at the receiver's own hook for
traffic that comes from anywhere else (another node, the node itself,
outside the cluster), where nothing on this node admitted it first.

**Services** are f's own (docs/kubernetes.md, "Services"). The endpoints
zone names the `services` table, so a pod's packet to a Service frontend
is translated to a backend at the pod's own @tc_ingress, BEFORE any rule
reads it, and the reply is translated back at its @tc_egress after the
rules pass it. Every check site therefore sees the backend: the sender's
egress policy and the destination's ingress policy are judged on the
backend pod at the sender's hook, as for any pod-to-pod connection, and
a backend that is not a pod (the API server, a hostNetwork pod) is
judged by its address like any other destination. kube-proxy is not
needed; where it still runs, it never sees a pod's packet to a
ClusterIP, which f has already translated.

**Encapsulation** (`routing: tunnel`, docs/kubernetes.md "Routing"). The
node's collect_md VXLAN device is an endpoints zone of its own,
`overlay { tunnel = nodes }`, where `nodes` maps every node's podCIDR and
address to the node. What the stack routes into the device leaves with
the sender's identity as the VNI; what arrives is checked against the
node it came from, stamped with that identity, and delivered. The
receiver's own ingress check then reads the sender as the identity the
tunnel carried (`ident(pkt.src_ip, ipcache, tunnel)`) rather than as
whatever its ipcache says of the address, which is why pod identities
are numbered cluster-wide (identity.py).

**Identities.** Reserved: 0 world (an address nothing covers), 1 host
(this node's addresses), 2 remote-node (other nodes' addresses), 3 init
(a pod f-cni attached that the agent has not labelled). Pods get one
identity per IdentityKey from 256 up, ipBlock prefixes one each from
0x01000000 up. `init` is isolated in both directions, so a pod is
policed from its first packet: until the agent relabels it, it can
answer the node (kubelet probes) and nothing else.

**ipBlock** is matched through its own longest-prefix table, the
cidrcache, which holds one identity per distinct prefix any ipBlock
names (its cidr and each except). An address's identity there is that
of the longest such prefix covering it, so `cidr C except E...` is the
set of prefix identities P with P inside C and P inside no E -- exact,
because CIDRs nest. A separate table from the pods' ipcache because an
ipBlock matches a pod's address too (the upstream e2e suite selects
pods by `/32` ipBlocks), and one address cannot carry both identities in
one table.
"""

import dataclasses
import hashlib
import ipaddress
import json

from f_agent import identity as ids
from f_agent import labels
from f_agent import services as svcs

# The endpoints zone of the node's uplink, when NodePorts are served or
# pods' traffic out of the cluster is masqueraded.
UPLINK_ZONE = "uplink"
# The endpoints zone of the node's tunnel device, in `routing: tunnel`.
TUNNEL_ZONE = "overlay"
ROUTING_MODES = ("native", "tunnel")

# How big each table's map is, fixed when the policy is compiled.
IPCACHE_MAX = 65536
CIDRCACHE_MAX = 16384
SELECTOR_MAX = 8192
# Service frontends (a ClusterIP and port each) and their backends.
SERVICES_MAX = 4096
SVC_BACKENDS_MAX = 65536
# The cluster's own ranges, never masqueraded: every node's podCIDR and
# address, and what the operator adds.
CLUSTER_MAX = 4096
# The node map: two entries per node (its podCIDR, its address).
NODES_MAX = 8192

@dataclasses.dataclass
class Config:
  """What the translation needs to know about this node."""
  node_name: str = ""
  table_dir: str = "/var/lib/f/tables"
  zone: str = "pods"
  # `redirect to <zone>` (IV-A3 delivery) for an admitted packet, where
  # `allow` hands it to the node's stack. Off by default.
  deliver: bool = False
  # NodePort: this node's InternalIPs at each nodePort are frontends too
  # (services.py), translated on the node's uplink (`uplink`); a backend
  # on another node (`externalTrafficPolicy: Cluster`) is reached with
  # the node's address as the source (`snat_remote`).
  nodeports: bool = False
  # Masquerade: a pod's packet to an address outside the cluster leaves
  # the uplink with the node's address. Off for a network that routes
  # the pod CIDRs.
  masquerade: bool = True
  # Ranges inside the cluster beyond the nodes' podCIDRs and addresses
  # (the service CIDR, a routed pod network), never masqueraded.
  cluster_cidrs: tuple = ()
  # How a pod reaches a pod on another node: "native" (the node's
  # routing table, one L2) or "tunnel" (VXLAN, carrying the sender's
  # identity).
  routing: str = "native"
  # Socket-level Services: the node's own sockets -- its processes and
  # hostNetwork pods, this agent among them -- have a ClusterIP
  # translated at connect / sendmsg by fd's cgroup programs, so the node
  # needs no kube-proxy for its own traffic either.
  sockets: bool = True

  @property
  def tunnel(self):
    """Whether pods reach other nodes' pods through the tunnel."""
    return self.routing == "tunnel"

def has_uplink(config):
  """Whether the node's uplink is an endpoints zone of the policy."""
  return config is not None and (config.nodeports or config.masquerade)

@dataclasses.dataclass(frozen=True)
class PodSel:
  """A set of pods, by namespace and labels (and a named port).

  `namespace` restricts to one namespace (a podSelector peer, or a
  policy's subject); `ns_selector` to namespaces whose labels match
  (a namespaceSelector peer). `named_port` refines it to pods whose
  (name, protocol) port is `number`.
  """
  namespace: str | None
  pod_selector: str
  ns_selector: str | None = None
  named_port: tuple | None = None

  @classmethod
  def make(cls, namespace, pod_selector, ns_selector=None, named_port=None):
    """From API selectors (dicts), canonicalised."""
    return cls(namespace,
               json.dumps(labels.canonical(pod_selector or {}),
                          sort_keys=True),
               None if ns_selector is None else json.dumps(
                 labels.canonical(ns_selector), sort_keys=True),
               named_port)

  def refined(self, named_port):
    """The same pods, narrowed to a named port's number."""
    return dataclasses.replace(self, named_port=named_port)

  def matches(self, key):
    """Whether pods of IdentityKey `key` are in this set."""
    if self.namespace is not None and key.namespace != self.namespace:
      return False
    if self.ns_selector is not None and not labels.matches(
        json.loads(self.ns_selector), key.ns_label_map()):
      return False
    if not labels.matches(json.loads(self.pod_selector), key.label_map()):
      return False
    if self.named_port is not None:
      name, proto, number = self.named_port
      if key.named_port(name, proto) != number:
        return False
    return True

  def describe(self):
    """One line for the policy's comment header."""
    where = (f"namespace {self.namespace}" if self.namespace is not None
             else f"namespaces {self.ns_selector}")
    out = f"pods {self.pod_selector} in {where}"
    if self.named_port:
      out += " with port {}/{} = {}".format(*self.named_port)
    return out

  def name(self):
    """The table's name: s_ and a digest of the definition."""
    return _digest("pods", dataclasses.astuple(self))

@dataclasses.dataclass(frozen=True)
class BlockSel:
  """An ipBlock: a prefix and the prefixes excepted from it."""
  cidr: str
  excepts: tuple = ()

  def contains(self, prefix):
    """Whether every address of `prefix` is in the block."""
    net = ipaddress.ip_network(prefix)
    if not net.subnet_of(ipaddress.ip_network(self.cidr)):
      return False
    return not any(net.subnet_of(ipaddress.ip_network(e))
                   for e in self.excepts)

  def describe(self):
    """One line for the policy's comment header."""
    if self.excepts:
      return f"ipBlock {self.cidr} except {', '.join(self.excepts)}"
    return f"ipBlock {self.cidr}"

  def name(self):
    """The table's name."""
    return _digest("block", (self.cidr, self.excepts))

def _digest(kind, value):
  text = json.dumps([kind, value], sort_keys=True, default=list)
  return "s_" + hashlib.sha256(text.encode()).hexdigest()[:12]

@dataclasses.dataclass(frozen=True)
class Term:
  """One way a NetworkPolicy allows traffic, in one direction.

  `local` is the policy's subject (the pod whose policy it is), `peer`
  the other end: "any", a PodSel or a BlockSel. `proto` None is every
  protocol; `port` None every port; `end_port` makes it a range.
  """
  local: PodSel
  peer: object
  proto: str | None = None
  port: int | None = None
  end_port: int | None = None

@dataclasses.dataclass
class Plan:
  """The translation of one cluster snapshot."""
  text: str
  # table name -> entries, as fd takes them.
  tables: dict
  # table name -> "ipcache" | "cidrcache" | "iso" | "selector"
  roles: dict
  # selector table name -> description
  selectors: dict
  # pod key (ns/name) -> identity, every pod with an address
  pod_idents: dict
  warnings: list
  # identity -> IdentityKey JSON, for `show` and the oracle
  identities: dict

  @property
  def text_hash(self):
    """A digest of the policy text: equal hashes, no compile."""
    return hashlib.sha256(self.text.encode()).hexdigest()

  def selector_names(self):
    """The selector tables the text names."""
    return {n for n, r in self.roles.items() if r == "selector"}

# ---------------------------------------------------------------------------
# NetworkPolicy -> terms
# ---------------------------------------------------------------------------

def policy_types(spec):
  """policyTypes, with the API's default when it is absent."""
  if spec.get("policyTypes"):
    return list(spec["policyTypes"])
  return ["Ingress"] + (["Egress"] if "egress" in spec else [])

def _peer(peer, namespace, warnings, where):
  if "ipBlock" in peer:
    block = peer["ipBlock"] or {}
    cidr = block.get("cidr", "")
    try:
      net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
      warnings.append(f"{where}: ipBlock {cidr!r} is not a prefix; it "
                      "matches nothing")
      return None
    if net.version != 4:
      warnings.append(f"{where}: ipBlock {cidr} is IPv6, which this "
                      "version does not enforce; it matches nothing")
      return None
    excepts = []
    for e in block.get("except") or []:
      try:
        en = ipaddress.ip_network(e, strict=False)
      except ValueError:
        warnings.append(f"{where}: except {e!r} is not a prefix; ignored")
        continue
      if en.version == 4:
        excepts.append(str(en))
    return BlockSel(str(net), tuple(sorted(set(excepts))))
  pod = peer.get("podSelector")
  nsel = peer.get("namespaceSelector")
  if pod is None and nsel is None:
    warnings.append(f"{where}: a peer with no selector matches nothing")
    return None
  if nsel is None:
    return PodSel.make(namespace, pod)
  return PodSel.make(None, pod or {}, nsel)

def _port(port, warnings, where):
  """(proto, number or name or None, end) or None for one we cannot do."""
  proto = (port.get("protocol") or "TCP").upper()
  if proto not in ("TCP", "UDP"):
    warnings.append(f"{where}: protocol {proto} is not enforced in this "
                    "version (fwl has no {proto} match); the port allows "
                    "nothing")
    return None
  value = port.get("port")
  end = port.get("endPort")
  if isinstance(value, str) and value.isdigit():
    value = int(value)
  return proto, value, end

def terms_for(policy, universe, warnings):
  """The (direction, Term) pairs one NetworkPolicy allows.

  `universe` is every IdentityKey in the cluster, which named ports
  resolve against.
  """
  spec = policy.spec
  subject = PodSel.make(policy.namespace, spec.get("podSelector") or {})
  out = []
  for direction in policy_types(spec):
    if direction not in ("Ingress", "Egress"):
      continue
    field = "ingress" if direction == "Ingress" else "egress"
    peer_field = "from" if direction == "Ingress" else "to"
    for i, rule in enumerate(spec.get(field) or []):
      rule = rule or {}
      where = f"{policy.key} {field}[{i}]"
      peers = rule.get(peer_field) or []
      ports = rule.get("ports") or []
      peer_list = ["any"] if not peers else [
        p for p in (_peer(x or {}, policy.namespace, warnings, where)
                    for x in peers) if p is not None]
      port_list = [None] if not ports else [
        p for p in (_port(x or {}, warnings, where) for x in ports)
        if p is not None]
      for peer in peer_list:
        for port in port_list:
          out.extend((direction, t) for t in _expand(
            direction, subject, peer, port, universe, warnings, where))
  return out

def _expand(direction, subject, peer, port, universe, warnings, where):
  if port is None:
    return [Term(subject, peer)]
  proto, value, end = port
  p = proto.lower()
  if value is None:
    return [Term(subject, peer, p)]
  if isinstance(value, int):
    if end is not None and end >= value:
      return [Term(subject, peer, p, value, end)]
    return [Term(subject, peer, p, value)]
  # A named port: resolved against the pod the traffic is delivered
  # to -- the subject for ingress, the peer for egress -- and the rule
  # is one term per number it resolves to, each over the pods that
  # resolve it so.
  if direction == "Ingress":
    numbers = sorted({k.named_port(value, proto) for k in universe
                      if subject.matches(k)} - {None})
    return [Term(subject.refined((value, proto, n)), peer, p, n)
            for n in numbers]
  if isinstance(peer, BlockSel):
    warnings.append(f"{where}: named port {value!r} toward an ipBlock "
                    "matches nothing (only a pod has named ports)")
    return []
  base = PodSel.make(None, {}, {}) if peer == "any" else peer
  numbers = sorted({k.named_port(value, proto) for k in universe
                    if base.matches(k)} - {None})
  return [Term(subject, base.refined((value, proto, n)), p, n)
          for n in numbers]

# ---------------------------------------------------------------------------
# Terms -> fwl text
# ---------------------------------------------------------------------------

def _port_cond(term):
  conds = []
  if term.proto:
    conds.append(f"pkt.proto == {term.proto}")
  if term.port is not None:
    if term.end_port is not None and term.end_port > term.port:
      conds.append(f"pkt.dst_port in {term.port}..{term.end_port}")
    else:
      conds.append(f"pkt.dst_port == {term.port}")
  return conds

# The three places a term is checked, as (local, pod peer, block peer)
# reads. See the module docstring.
_SITES = {
  # @tc_ingress, the sender's egress policy: the sender is the endpoint.
  "egress": ("pkt.endpoint in {}",
             "ident(pkt.dst_ip, ipcache) in {}",
             "ident(pkt.dst_ip, cidrcache) in {}"),
  # @tc_ingress, the destination's ingress policy, read before the flow
  # is admitted: the destination by address, the sender as endpoint.
  "ingress_at_sender": ("ident(pkt.dst_ip, ipcache) in {}",
                        "pkt.endpoint in {}",
                        "ident(pkt.src_ip, cidrcache) in {}"),
  # @tc_egress, the receiver's ingress policy: the receiver is the
  # endpoint, the sender is read by address.
  "ingress": ("pkt.endpoint in {}",
              "ident(pkt.src_ip, ipcache) in {}",
              "ident(pkt.src_ip, cidrcache) in {}"),
  # The same with a tunnel: a sender on another node is the identity its
  # node carried, a sender on this one its address's. An ipBlock is
  # about addresses wherever the sender is.
  "ingress_tunnel": ("pkt.endpoint in {}",
                     "ident(pkt.src_ip, ipcache, tunnel) in {}",
                     "ident(pkt.src_ip, cidrcache) in {}"),
}

def _term_cond(term, site):
  local_t, pod_t, block_t = _SITES[site]
  conds = [local_t.format(term.local.name())]
  if isinstance(term.peer, PodSel):
    conds.append(pod_t.format(term.peer.name()))
  elif isinstance(term.peer, BlockSel):
    conds.append(block_t.format(term.peer.name()))
  conds += _port_cond(term)
  return " and ".join(conds)

def _drop_unless(guard, terms, site):
  """`drop if <guard> and not (<any term>)`, one term per line."""
  conds = sorted({_term_cond(t, site) for t in terms})
  if not conds:
    return [f"drop if {guard}"]
  lines = [f"drop if {guard} and not ("]
  for i, c in enumerate(conds):
    lines.append(f"    {'or ' if i else ''}({c})")
  lines.append("  )")
  return lines

def _table(name, kind, max_entries, table_dir, valued=False, extra=""):
  value = ""
  if valued:
    value = "\n  value = " + ("ident" if valued is True else valued)
  return (f"table {name} {{\n  kind = {kind}{value}\n  max = {max_entries}\n"
          f"{extra}"
          f"  source = \"{table_dir}/{name}.txt\"\n  writable = true\n}}\n")

def render(config, ingress_terms, egress_terms, selectors, use_cidrcache,
           npolicies):
  """The policy text. Deterministic: the same inputs, the same bytes."""
  out = [
    "# The cluster's NetworkPolicies, written by f-agent. Do not edit:",
    "# the agent rewrites this file, and recompiles only when it changes.",
    f"# {npolicies} NetworkPolicies, {len(selectors)} selectors.",
    "#",
  ]
  for name in sorted(selectors):
    out.append(f"# {name}: {selectors[name].describe()}")
  out.append("")
  out.append(_table("ipcache", "cidr4", IPCACHE_MAX, config.table_dir,
                    valued=True))
  if use_cidrcache:
    out.append(_table("cidrcache", "cidr4", CIDRCACHE_MAX, config.table_dir,
                      valued=True))
  out.append(_table("services", "service", SERVICES_MAX, config.table_dir,
                    extra="  backends = svc_backends\n"))
  out.append(_table("svc_backends", "backend", SVC_BACKENDS_MAX,
                    config.table_dir))
  if config.masquerade:
    out.append(_table("cluster", "cidr4", CLUSTER_MAX, config.table_dir))
  if config.tunnel:
    out.append(_table("nodes", "cidr4", NODES_MAX, config.table_dir,
                      valued="ipv4"))
  out.append(_table("iso_in", "ident", SELECTOR_MAX, config.table_dir))
  out.append(_table("iso_eg", "ident", SELECTOR_MAX, config.table_dir))
  for name in sorted(selectors):
    out.append(_table(name, "ident", SELECTOR_MAX, config.table_dir))
  admit = f"redirect to {config.zone}" if config.deliver else "allow"
  out += [
    "# The pods' veths are the only hooks: an endpoints-only bundle. Each",
    "# pod may send only from the address f-cni gave it (the zone's",
    "# source check, on by default), which is what lets every check below",
    "# read a sender's identity by its address. A packet to a Service",
    "# frontend is translated to a backend before any rule below reads",
    "# it, and its reply translated back after the rules pass it.",
  ]
  if config.sockets:
    out += [
      "# The node's own sockets (its processes, hostNetwork pods) have",
      "# the same frontends translated as they connect, by fd's cgroup",
      "# programs; the packets then carry the backend and the node's",
      "# address, and are judged as the node's.",
      f"endpoints {config.zone} {{ services = services sockets = host }}",
      "",
    ]
  else:
    out += [f"endpoints {config.zone} {{ services = services }}", ""]
  if config.tunnel:
    out += [
      "# The node's VXLAN device. What the stack routes into it leaves",
      "# for the node holding the destination, carrying the sender's",
      "# identity; what arrives is checked against the node it came from,",
      "# stamped with the identity it carried, and delivered.",
      f"endpoints {TUNNEL_ZONE} {{ tunnel = nodes }}",
      "",
    ]
  if has_uplink(config):
    attrs = []
    lines = ["# The node's uplink. Sources from the wire are anybody's."]
    if config.nodeports:
      attrs += ["services = services"]
      lines += ["# NodePorts are translated as they arrive; one whose backend",
                "# is on another node leaves again from the node's address."]
    attrs += ["source_check = off"]
    if config.masquerade:
      attrs += ["masquerade = cluster"]
      lines += ["# A pod's packet out of the cluster leaves from the node's",
                "# address, after its own veth's policy judged it."]
    if config.nodeports:
      attrs += ["snat_remote = on"]
    out += lines + [
      f"endpoints {UPLINK_ZONE} {{ {' '.join(attrs)} }}",
      "",
      f"@tc_ingress({UPLINK_ZONE})",
      "allow",
      "",
      f"@tc_egress({UPLINK_ZONE})",
      "allow",
      "",
    ]
  if config.tunnel:
    out += [
      f"@tc_ingress({TUNNEL_ZONE})",
      f"redirect to {config.zone}",
      "",
      f"@tc_egress({TUNNEL_ZONE})",
      "allow",
      "",
    ]
  out += [
    "# What a pod sends: its egress policy, then the destination's",
    "# ingress policy, before conntrack admits the flow. Both read the",
    "# backend of a Service, never its ClusterIP.",
    f"@tc_ingress({config.zone})",
    "allow if conntrack(pkt).state in [established, related]",
  ]
  out += _drop_unless("pkt.endpoint in iso_eg", egress_terms, "egress")
  out += _drop_unless("ident(pkt.dst_ip, ipcache) in iso_in", ingress_terms,
                      "ingress_at_sender")
  out += [
    admit,
    "",
    "# What is delivered to a pod: its ingress policy, for traffic no",
    "# pod's hook on this node admitted -- other nodes (whose own hooks",
    "# judged the sender's egress), the outside, the node itself, which",
    "# is always allowed (kubelet probes).",
    f"@tc_egress({config.zone})",
    "allow if conntrack(pkt).state in [established, related]",
    f"allow if ident(pkt.src_ip, ipcache) == {ids.HOST}",
  ]
  out += _drop_unless("pkt.endpoint in iso_in", ingress_terms,
                      "ingress_tunnel" if config.tunnel else "ingress")
  out += ["allow", ""]
  return "\n".join(out)

# ---------------------------------------------------------------------------
# The whole translation
# ---------------------------------------------------------------------------

def _pick_pods(cluster, extra):
  """Pods with an address, one per address.

  `extra` are local pods f-cni has attached that the API has not given
  an address yet (pod key -> address), from the CNI records.
  """
  by_ip = {}
  for pod in sorted(cluster.pods.values(), key=lambda p: p.key):
    ip = pod.ip
    if not pod.has_network() and pod.key in extra and not pod.host_network:
      ip = extra[pod.key]
    elif not pod.has_network():
      continue
    have = by_ip.get(ip)
    # Two pods on one address: a terminated one not yet deleted and its
    # successor. The running one owns the address.
    if have is None or (have.phase != "Running" and pod.phase == "Running"):
      by_ip[ip] = dataclasses.replace(pod, ip=ip)
  return by_ip

def cluster_ranges(cluster, extra=()):
  """The `cluster` table: every range inside the cluster, which the
  uplink never masquerades -- each node's podCIDR and address, and the
  operator's own (`cluster-cidrs`)."""
  out = set()
  for node in cluster.nodes.values():
    if node.pod_cidr:
      out.add(str(ipaddress.ip_network(node.pod_cidr, strict=False)))
    for addr in node.internal_ips:
      out.add(f"{ipaddress.IPv4Address(addr)}/32")
  for cidr in extra:
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    if net.version == 4:
      out.add(str(net))
  return out

def node_map(cluster):
  """The `nodes` table: every node's podCIDR and its own address, each
  mapped to the node's address -- where the tunnel sends a packet for
  it, and the node a decapsulated packet from it must have come from.
  The same on every node: this node is in it too."""
  out = set()
  for node in cluster.nodes.values():
    if not node.internal_ips:
      continue
    addr = str(ipaddress.IPv4Address(node.internal_ips[0]))
    if node.pod_cidr:
      net = ipaddress.ip_network(node.pod_cidr, strict=False)
      if net.version == 4:
        out.add(f"{net}={addr}")
    out.add(f"{addr}/32={addr}")
  return out

def translate(cluster, allocator, config, extra_pod_ips=None,
              numbers=None):
  """Translate a cluster snapshot into a Plan, allocating identities.

  `numbers` numbers the Service frontends (services.Numbers); a fresh,
  unsaved one when None.
  """
  warnings = []
  by_ip = _pick_pods(cluster, extra_pod_ips or {})
  # A cluster-wide allocator numbers every new label set in one write.
  prepare = getattr(allocator, "prepare", None)
  if prepare is not None:
    prepare([cluster.identity_key(p) for p in by_ip.values()])
  pod_idents = {}
  key_of = {}
  live = set()
  for ip, pod in by_ip.items():
    key = cluster.identity_key(pod)
    pod_idents[pod.key] = allocator.get("pod", key)
    key_of[pod_idents[pod.key]] = key
    live.add(("pod", key))
  universe = {key_of[i]: i for i in key_of}

  ingress_terms, egress_terms = [], []
  subjects = {"Ingress": [], "Egress": []}
  for policy in sorted(cluster.policies.values(), key=lambda p: p.key):
    spec = policy.spec
    subject = PodSel.make(policy.namespace, spec.get("podSelector") or {})
    for d in policy_types(spec):
      if d in subjects:
        subjects[d].append(subject)
    for direction, term in terms_for(policy, universe, warnings):
      (ingress_terms if direction == "Ingress" else egress_terms).append(term)

  pod_sels, block_sels = {}, {}
  for t in ingress_terms + egress_terms:
    pod_sels[t.local.name()] = t.local
    if isinstance(t.peer, PodSel):
      pod_sels[t.peer.name()] = t.peer
    elif isinstance(t.peer, BlockSel):
      block_sels[t.peer.name()] = t.peer
  selectors = {**pod_sels, **block_sels}

  # The cidrcache: one identity per prefix any ipBlock names.
  prefixes = sorted({p for b in block_sels.values()
                     for p in (b.cidr,) + b.excepts},
                    key=lambda p: ipaddress.ip_network(p))
  cidr_ids = {}
  for p in prefixes:
    cidr_ids[p] = allocator.get("cidr", p)
    live.add(("cidr", p))
  allocator.retain(live)

  tables = {}
  roles = {}
  ipcache = set()
  for ip, pod in by_ip.items():
    ipcache.add(f"{ip}/32={pod_idents[pod.key]}")
  pod_ips = set(by_ip)
  for node in cluster.nodes.values():
    ident = ids.HOST if node.name == config.node_name else ids.REMOTE_NODE
    for addr in node.internal_ips:
      if addr not in pod_ips:
        ipcache.add(f"{addr}/32={ident}")
  # Local pods f-cni attached that the API does not know yet: their
  # address reads `init`, which is isolated both ways, rather than world.
  for key, ip in sorted((extra_pod_ips or {}).items()):
    if key not in cluster.pods and ip not in pod_ips:
      ipcache.add(f"{ip}/32={ids.INIT}")
      pod_ips.add(ip)
  tables["ipcache"] = ipcache
  roles["ipcache"] = "ipcache"
  if config.masquerade:
    tables["cluster"] = cluster_ranges(cluster, config.cluster_cidrs)
    roles["cluster"] = "cluster"
  if config.tunnel:
    tables["nodes"] = node_map(cluster)
    roles["nodes"] = "nodes"
  fronts, backs, svc_warnings = svcs.plan(
    cluster, numbers if numbers is not None else svcs.Numbers(),
    config.node_name, config.nodeports)
  warnings += svc_warnings
  tables["services"] = fronts
  roles["services"] = "service"
  tables["svc_backends"] = backs
  roles["svc_backends"] = "backend"
  if block_sels:
    tables["cidrcache"] = {f"{p}={i}" for p, i in cidr_ids.items()}
    roles["cidrcache"] = "cidrcache"
  for direction, name in (("Ingress", "iso_in"), ("Egress", "iso_eg")):
    members = {str(ids.INIT)}
    for key, ident in universe.items():
      if any(s.matches(key) for s in subjects[direction]):
        members.add(str(ident))
    tables[name] = members
    roles[name] = "iso"
  for name, sel in pod_sels.items():
    tables[name] = {str(i) for k, i in universe.items() if sel.matches(k)}
    roles[name] = "selector"
  for name, sel in block_sels.items():
    tables[name] = {str(i) for p, i in cidr_ids.items() if sel.contains(p)}
    roles[name] = "selector"

  text = render(config, ingress_terms, egress_terms, selectors,
                bool(block_sels), len(cluster.policies))
  return Plan(text=text, tables=tables, roles=roles,
              selectors={n: s.describe() for n, s in selectors.items()},
              pod_idents=pod_idents, warnings=warnings,
              identities={i: k.to_json() for k, i in universe.items()})
