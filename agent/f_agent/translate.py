"""NetworkPolicy, translated into a policy over selectors and its tables.

RELEASE_GAP_MAP.md IV-A2. The cluster's NetworkPolicies become ONE fwl
policy whose rules name selectors -- runtime tables of identities -- and
never a pod, an address or a label value. Which pods are in a selector
is table contents, written through `fd`'s `table batch` without a
compile. So:

  * a pod appearing, going away or being relabelled is table writes and
    an endpoint relabel, never a compile;
  * a NetworkPolicy created, changed or deleted is table writes too
    (the first ipBlock of an address family, and the last, excepted:
    they add and remove that family's cidrcache, a compile each).
    What the policies allow is held as data, in two policy tables
    (`pol_in` for ingress, `pol_eg` for egress; FWL_V04_SPEC.md §
    Policy over identities at scale): one entry per (local identity,
    peer identity or `*`, protocol, port block) the policies admit,
    each selector expanded to the identities in it here. The rules
    that read them are the same whatever the policies say, so the
    program is the same size for one NetworkPolicy and for a thousand,
    and the text -- recompiled when, and only when, it changes --
    depends on the NetworkPolicies only through whether some ipBlock
    of each address family is in use; otherwise on the node's
    configuration, the cluster's address families and its Services'
    features.

**Where each direction is enforced** (docs/kubernetes.md, "Policy"). A
pod's veth has two hooks: `@tc_ingress`, what the pod sends, and
`@tc_egress`, what is delivered to it. NetworkPolicy allows a
connection when the sender's egress policy and the receiver's ingress
policy both allow it, and then allows its replies. The receiver's
ingress policy is checked in the sender's hook, before the flow is
admitted -- with the destination's identity read from the ipcache, and
the sender's from `pkt.endpoint` -- and again at the receiver's own
hook, for every flow new to it. Conntrack is one table per node, but a
flow a @tc_ingress opened is new to the @tc_egress it is delivered to
until that hook admits it (FWL_V04_SPEC.md, Conntrack, "Delivery"), so
the receiver judges a sender on its own node as one on another node,
the node itself or outside the cluster; FirewallPolicy rules there too.
Through 0.11 such a flow read `established` there from its first
packet, and the sender-side check was the only one for same-node pods.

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

**Encryption** (`encryption: wireguard`, wireguard.py). Pods' traffic
between nodes goes through each node's WireGuard device instead of
either of the above, and nothing about it is in this text: WireGuard's
own check that a decrypted packet's source is in its peer's allowed IPs
is what lets the receiver read the sender by address, from its
ipcache, exactly as natively. What the text adds is the other half: the
uplink zone (attached whatever else it does) drops a packet from the
wire whose source and destination are both pods (`podnets`, every
node's podCIDR), which only a packet that bypassed WireGuard can be.
Other nodes' NodePorts are translated at the pod, as with a tunnel.
With NodePorts, the device is an endpoints zone too, `wg { handoff =
uplink }`: the reply of a NodePort flow this node sent on to another
node's pod comes back through the device, addressed to this node at a
masquerade port, and the zone's fixed program hands it to the uplink,
whose reverse translation gives it its client back.

**Identities.** Reserved: 0 world (an address nothing covers), 1 host
(this node's addresses), 2 remote-node (other nodes' addresses), 3 init
(a pod f-cni attached that the agent has not labelled), 4 cluster (an
address in the cluster's ranges no pod or node holds, written only for
a `proxy to` by name: `onward_ranges`; no selector holds it, so it is
decided as world is). Pods get one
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

**IPv6** (a dual-stack cluster: some node has an IPv6 podCIDR). Every
pod has an IPv6 address beside its IPv4 one, under the same identity.
The address caches have an IPv6 twin each,
`ipcache6` and `cidrcache6`, and every check that reads an address is
written once per family: a rule allows a connection of either family
whose addresses its peers name, an ipBlock only its own family's. The
checks that read no address -- `pkt.endpoint`, the ports -- are shared.
Conntrack tracks IPv6 because the policy parses it (`conntrack6`), so a
reply is admitted on IPv6 exactly as on IPv4. A cluster with no IPv6
podCIDR gets exactly the IPv4 text it always did. IPv6 Services are
translated beside IPv4's: the pods' zone (and the uplink's, with
NodePorts) also names `services6`, whose tables hold the IPv6 ClusterIPs
and their IPv6 endpoints (services.py), so egress policy judges an IPv6
Service by its backends, as for IPv4. IPv6 masquerade (`masquerade6`,
following `masquerade` unless set) gives a pod's IPv6 packet to outside
the cluster the node's IPv6 address on the uplink, which leaves alone
everything in `cluster6` (every node's IPv6 podCIDR and address, and the
IPv6 `cluster-cidrs`); an IPv6 NodePort's backend on another node is
reached from the node's IPv6 address, as an IPv4 one's is. With a
tunnel, pods' IPv6 crosses it too, inside the same IPv4 underlay: the
tunnel zone also names `tunnel6 = nodes6`, the IPv6 node map (each
node's IPv6 podCIDR and addresses -> its IPv4 address), and the
receiver reads an IPv6 sender as the identity it carried
(`ident(pkt.src_ip6, ipcache6, tunnel)`).

**IPv6-only** (no node has an IPv4 podCIDR). The policy is the
two-family one, unchanged, and its IPv4 tables stay empty: no pod has an
IPv4 address, so every IPv4 check reads world and nothing IPv4 is sent.
A pod is keyed by its IPv6 address. The tunnel's underlay is IPv4, so
an IPv6-only cluster is natively routed.
"""

import dataclasses
import functools
import hashlib
import ipaddress
import json
import re

from f_agent import cgroups as cgroups_mod
from f_agent import firewall as fwpol
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import labels
from f_agent import node as node_mod
from f_agent import services as svcs
from f_agent import wireguard as wg_mod

# The endpoints zone of the node's uplink, when NodePorts are served or
# pods' traffic out of the cluster is masqueraded.
UPLINK_ZONE = "uplink"
# The endpoints zone of the node's tunnel device, in `routing: tunnel`.
TUNNEL_ZONE = "overlay"
# The endpoints zone of the node's WireGuard device, with encryption: an
# L3 device's (fwl's `l3 = on`), whose @tc_egress decides what the node
# and its hostNetwork pods send to other nodes' pods; with NodePorts it
# also hands the replies of flows sent on to other nodes to the uplink
# (`handoff`, an L3 device's zone too).
WIREGUARD_ZONE = "wg"
ROUTING_MODES = ("native", "tunnel")
# How a NodePort flow sent on to a backend on another node is answered:
# through this node, from its address (`snat`), or by the backend's node
# straight to the client, from the frontend (`dsr`, native routing
# only; services.py and docs/kubernetes.md § Direct server return).
NODEPORT_MODES = ("snat", "dsr")
# `nodeport-acceleration`: off, or the uplink's XDP object
# (FWL_V04_SPEC.md § XDP NodePort).
NODEPORT_ACCELERATIONS = ("off", "xdp")
# How pods' traffic between nodes is protected: not at all, or by each
# node's WireGuard device (wireguard.py).
ENCRYPTION_MODES = ("none", "wireguard")

# How big each table's map is, fixed when the policy is compiled. The
# address tables (`cidr4`, `cidr6`) and the policy tables are tries that
# allocate as they fill (BPF_F_NO_PREALLOC), so their bounds cost nothing
# unused and are set for a cluster of thousands of nodes: the ipcache
# holds every pod in the cluster, at 30 a node 65,536 ran out at about
# 2,100 nodes (docs/performance.md, "Cluster size"). The identity sets
# (`ident`) are hashes, allocated whole: SELECTOR_MAX holds more label
# sets than the cluster's numbering can (about 30,000 in its ConfigMap).
IPCACHE_MAX = 1 << 19
CIDRCACHE_MAX = 16384
SELECTOR_MAX = 1 << 15
# A FirewallPolicy's table of the cgroups of the hostNetwork pods it
# selects on a node (`firewall.Embedded.cgroup_table`): kubelet's
# --max-pods is 110 by default and at most a few hundred.
HOSTNET_CG_MAX = 1024
# How many FirewallPolicies may decide the hostNetwork pods they select
# by name at a node's uplink: the park's copy event has a bit for each
# cgroup table its rules read, 24 of them (fwl's
# `l7_rules.CGROUP_TABLES_MAX`). Fewer fit where the uplink's program
# runs out of maps first (`translate`, `hook_maps`).
HOSTNET_POLICIES_MAX = 24
# The policy tables: one entry per (local identity, peer identity,
# protocol, port block) the NetworkPolicies admit, per direction. A
# trie that allocates as it fills, so the bound costs nothing unused.
POLICY_MAX = 1 << 20
# Service frontends (a ClusterIP and port each) and their backends: the
# least they are sized to. The agent grows them with the cluster
# (services.table_sizes), up to `services-max` frontends of a family.
SERVICES_MAX = svcs.FRONTEND_FLOOR
SVC_BACKENDS_MAX = svcs.BACKEND_FLOOR
# LoadBalancer addresses and externalIPs classified by source: each
# one's source ranges and, with `Local`, every node's pod CIDR.
SVC_ORIGINS_MAX = svcs.BACKEND_FLOOR
# The cluster's own ranges, never masqueraded: every node's podCIDR and
# address, and what the operator adds. Two a node: 4,096 ran out at
# 2,047 nodes.
CLUSTER_MAX = 1 << 16
# The node map: two entries per node (its podCIDR, its address).
NODES_MAX = 1 << 16
# FQDNPolicy (fqdn.py): the names and wildcards the policies name; what
# the pods were told, per pod and answer address; the servers whose
# answers are believed.
FQDN_NAMES_MAX = 4096
FQDN_RESOLVED_MAX = 65536
DNS_SERVERS_MAX = 256
# FQDNPolicy's `tls` (fqdn.py, "The name the connection says"): what is
# admitted only to be held for its SNI (a policy table, as `pol_eg`);
# per set of names, the pods of this node held to it (one table a
# family) and the names; the TCP ports held.
SNI_SRC_MAX = 4096
SNI_NAMES_MAX = FQDN_NAMES_MAX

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
  # "dsr": such a backend on another node that reads the option (it
  # publishes dsr.ANNOTATION) is sent the client's own packet and
  # answers the client itself; "snat" (the default): as above. Only
  # with native routing and no encryption (`dsr`, below).
  nodeport_mode: str = "snat"
  # "xdp": the uplink zone gets `accelerate = xdp` -- a NodePort flow for
  # another node's backend, and its replies, sent on at the uplink's XDP
  # hook in driver mode, with the code its tc programs run (fd falls
  # back to them where the driver has no native XDP); "off", the
  # default: the tc programs alone.
  nodeport_acceleration: str = "off"
  # Masquerade: a pod's packet to an address outside the cluster leaves
  # the uplink with the node's address. Off for a network that routes
  # the pod CIDRs.
  masquerade: bool = True
  # IPv6 masquerade on a dual-stack cluster: None follows `masquerade`;
  # False for a network that routes the IPv6 pod CIDRs to the nodes
  # (many do), True to masquerade IPv6 even where IPv4 is not.
  masquerade6: bool | None = None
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
  # IPv6 for pods where the cluster has an IPv6 pod network (some node
  # has an IPv6 podCIDR), natively routed or through the tunnel. An
  # IPv6-only cluster has IPv6 whatever this says: it has nothing else.
  ipv6: bool = True
  # Drop events (docs/observability.md): the pods' zone records each
  # packet its policy drops, at most this many a second across the
  # node, for `f-agent drops` and f_policy_drops_total. 0, the default,
  # records nothing and leaves the policy text as it was.
  drop_events: int = 0
  # Flow records (docs/observability.md, "Seeing flows"): the pods'
  # zone records each connection its rules admit as it opens, of the
  # flows one in `flow_sample` by the tuple's hash, at most
  # `flow_records` a second across the node, for `f-agent flows` and
  # f_flows_total. 0, the default, leaves the policy text as it was.
  flow_records: int = 0
  flow_sample: int = 1
  # The API's ClusterIP is IPv6 (KUBERNETES_SERVICE_HOST). Before any
  # node is known -- the init container's bootstrap, the first pass --
  # the policy is then the two-family one, so that `services6` exists
  # for the kubernetes frontend the agent reaches the API through.
  ipv6_api: bool = False
  # The most Service frontends of one family (`services-max`): the
  # frontend tables grow with the cluster up to this, and a Service
  # beyond it is left out, loudly (services.Planner).
  services_max: int = svcs.FRONTEND_CEILING
  # "wireguard": pods reach other nodes' pods through the node's
  # WireGuard device, whatever `routing` says; "none" (the default):
  # as `routing` says, in the clear.
  encryption: str = "none"
  # The UDP port every node's WireGuard device listens and sends on
  # (`wireguard-port`): a hostNetwork pod's packet to another node's pod
  # leaves the uplink inside one, its socket still the pod's
  # (`hostnet_unless`).
  wireguard_port: int = wg_mod.DEFAULT_PORT
  # FQDNPolicy (fqdn.py): the Service whose backends answer the pods'
  # DNS, and more resolvers whose answers are believed (addresses or
  # prefixes: the nodes' own, for `dnsPolicy: Default` pods).
  dns_service: str = fqdn.DEFAULT_DNS_SERVICE
  dns_upstream: tuple = ()
  # The least and the most seconds an answer is believed, whatever TTL
  # it carries: a client that caches an answer past its TTL (a JVM, a
  # stub resolver) still opens connections to it for a while.
  fqdn_ttl_min: int = 60
  fqdn_ttl_max: int = 86400
  # Layer 7 on the node: fd hands f-l7 the datapath (fd.yaml `l7:
  # enabled: true`, which the chart's `l7.enabled` writes). Only then
  # does an FQDNPolicy's `tls` put rules by name in the text: fd
  # refuses a bundle that holds connections without it.
  l7: bool = False

  @property
  def wireguard(self):
    """Whether pods reach other nodes' pods through WireGuard."""
    return self.encryption == "wireguard"

  @property
  def dsr(self):
    """Whether NodePort flows to other nodes' backends are answered by
    direct server return: asked for, with NodePorts, and with pods'
    packets crossing the network between the nodes as they are (native
    routing, no encryption) -- the option rides the packet itself."""
    return (self.nodeport_mode == "dsr" and self.nodeports
            and self.routing == "native" and not self.wireguard)

  @property
  def accelerate(self):
    """Whether the uplink gets the XDP NodePort object: asked for, with
    NodePorts. Whatever the routing: a flow whose backend the FIB sends
    by another device (the tunnel, WireGuard) is the tc programs', as
    the object leaves every packet it cannot send back out of the
    uplink."""
    return self.nodeport_acceleration == "xdp" and self.nodeports

  @property
  def remote_nodeports(self):
    """Whether every other node's NodePorts are frontends here too: with
    the tunnel or WireGuard, for pods (Planner); with direct server
    return, also as the frontends an option may name."""
    return self.tunnel or self.wireguard or self.dsr

  @property
  def tunnel(self):
    """Whether pods reach other nodes' pods through the VXLAN tunnel:
    `routing: tunnel`, unless WireGuard carries them instead."""
    return self.routing == "tunnel" and not self.wireguard

  @property
  def masq6(self):
    """Whether pods' IPv6 is masqueraded (on a dual-stack cluster)."""
    return self.masquerade if self.masquerade6 is None else self.masquerade6

def ipv6_only(cluster):
  """Whether the cluster is IPv6-only: some node has an IPv6 podCIDR and
  none has an IPv4 one (kind's `ipFamily: ipv6`)."""
  nodes = cluster.nodes.values()
  return (any(n.pod_cidr6 for n in nodes)
          and not any(n.pod_cidr for n in nodes))

def dual_stack(cluster, config):
  """Whether pods get IPv6: some node has an IPv6 podCIDR and IPv6 is
  not turned off -- or the cluster is IPv6-only, where it cannot be.
  The policy is then the two-family one: on an IPv6-only cluster its
  IPv4 tables stay empty (no pod has an IPv4 address to put in them)."""
  if config is None:
    return False
  if not cluster.nodes:
    return config.ipv6_api
  if ipv6_only(cluster):
    return True
  return config.ipv6 and any(n.pod_cidr6 for n in cluster.nodes.values())

def has_uplink(config, dual=None):
  """Whether the node's uplink is an endpoints zone of the policy. IPv6
  masquerade alone asks for it only on a dual-stack cluster (`dual`;
  None when the caller cannot tell, which counts it)."""
  if config is None:
    return False
  masq6 = config.masq6 and (dual is None or dual)
  return config.nodeports or config.masquerade or masq6 or config.wireguard

def has_handoff(config):
  """Whether the node's WireGuard device is an endpoints zone of the
  policy: with encryption, the replies of the NodePort flows the uplink
  sends on to other nodes come back through it, and are handed to the
  uplink."""
  return bool(config is not None and config.wireguard and config.nodeports)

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
        _selector(self.ns_selector), key.ns_label_map()):
      return False
    if not labels.matches(_selector(self.pod_selector), key.label_map()):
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

@functools.lru_cache(maxsize=4096)
def _selector(text):
  """A canonical selector's JSON, parsed. Remembered: a pass matches
  each selector against many identities. Read only, never changed."""
  return json.loads(text)

def by_namespace(universe):
  """{namespace: [(IdentityKey, identity)]} of `universe`."""
  out = {}
  for key, ident in universe.items():
    out.setdefault(key.namespace, []).append((key, ident))
  return out

def candidates(sel, universe, index):
  """The (IdentityKey, identity) pairs `sel` could match: one
  namespace's (`index`, by_namespace) for a selector bound to one --
  every policy's subject and every podSelector peer -- and the whole
  `universe` otherwise. Matching every selector against every identity
  in the cluster is selectors x identities a pass; a namespace's
  selectors against its own identities is what can match."""
  if isinstance(sel, PodSel) and sel.namespace is not None:
    return index.get(sel.namespace, ())
  return universe.items()

@dataclasses.dataclass(frozen=True)
class BlockSel:
  """An ipBlock: a prefix and the prefixes excepted from it."""
  cidr: str
  excepts: tuple = ()

  @property
  def family(self):
    """4 or 6: the family of every address the block can match."""
    return ipaddress.ip_network(self.cidr).version

  def contains(self, prefix):
    """Whether every address of `prefix` is in the block."""
    net = ipaddress.ip_network(prefix)
    if net.version != self.family:
      return False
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
  # Where it came from: (policy key, "ingress[i]" / "egress[i]"), the
  # NetworkPolicy and the rule of it. Not part of what the term means,
  # so two policies allowing the same thing are still equal terms.
  origin: tuple = dataclasses.field(default=(), compare=False)

@dataclasses.dataclass
class Plan:
  """The translation of one cluster snapshot."""
  text: str
  # table name -> entries, as fd takes them.
  tables: dict
  # table name -> "ipcache" | "cidrcache" | "iso" | "policy" | ...
  roles: dict
  # selector table name -> description
  selectors: dict
  # pod key (ns/name) -> identity, every pod with an address
  pod_idents: dict
  warnings: list
  # identity -> IdentityKey JSON, for `show` and the oracle
  identities: dict
  # Services table -> its size (`max`) in the text.
  sizes: dict = dataclasses.field(default_factory=dict)
  # Services left out of the tables for want of room (keys, ns/name),
  # and how many entries each Services table wanted.
  dropped: tuple = ()
  wanted: dict = dataclasses.field(default_factory=dict)
  # FirewallPolicies (firewall.py) in this node's text: name -> digest;
  # and those in force that it leaves out, name -> why.
  firewall: dict = dataclasses.field(default_factory=dict)
  firewall_skipped: dict = dataclasses.field(default_factory=dict)
  # Those in its text whose rules by name it leaves out, name -> why
  # (no Layer 7, or an FQDNPolicy's tls holds the pods' connections).
  firewall_partial: dict = dataclasses.field(default_factory=dict)
  # FQDNPolicies its text and tables hold: `namespace/name` -> the
  # spec's digest (fqdn.spec_digest).
  fqdn: dict = dataclasses.field(default_factory=dict)
  # A FirewallPolicy selects a hostNetwork pod on the node whose cgroup
  # kubelet has not made yet (or the agent did not find): the agent
  # translates again soon, so the pod's connections are decided by name
  # once it is there (`_hostnet`).
  cgroups_pending: bool = False
  # {pod uid: [table]}: the cgroup tables that want the cgroup of each
  # selected hostNetwork pod on the node, which cgroups.Feed writes as
  # the cgroup appears, before the next pass (`_hostnet`).
  cgroup_wants: dict = dataclasses.field(default_factory=dict)
  # incremental.Engine's: which of its plans this is, the one its
  # `deltas` ({table: (added, removed)}) are from, and those deltas;
  # None for a whole translation, which the reconciler diffs whole.
  version: object = dataclasses.field(default=None, compare=False)
  base: object = dataclasses.field(default=None, compare=False)
  deltas: object = dataclasses.field(default=None, compare=False)

  @property
  def text_hash(self):
    """A digest of the policy text: equal hashes, no compile."""
    return hashlib.sha256(self.text.encode()).hexdigest()

  def selector_names(self):
    """The selectors the NetworkPolicies name (their identities are in
    the policy tables' entries, not in tables of their own)."""
    return set(self.selectors)

# ---------------------------------------------------------------------------
# NetworkPolicy -> terms
# ---------------------------------------------------------------------------

def policy_types(spec):
  """policyTypes, with the API's default when it is absent."""
  if spec.get("policyTypes"):
    return list(spec["policyTypes"])
  return ["Ingress"] + (["Egress"] if "egress" in spec else [])

def _peer(peer, namespace, warnings, where, ipv6=False):
  if "ipBlock" in peer:
    block = peer["ipBlock"] or {}
    cidr = block.get("cidr", "")
    try:
      net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
      warnings.append(f"{where}: ipBlock {cidr!r} is not a prefix; it "
                      "matches nothing")
      return None
    if net.version == 6 and not ipv6:
      warnings.append(f"{where}: ipBlock {cidr} is IPv6, and the cluster's "
                      "pods have no IPv6 (no node has an IPv6 podCIDR, or "
                      "ipv6 is \"0\"); it matches nothing")
      return None
    excepts = []
    for e in block.get("except") or []:
      try:
        en = ipaddress.ip_network(e, strict=False)
      except ValueError:
        warnings.append(f"{where}: except {e!r} is not a prefix; ignored")
        continue
      if en.version == net.version:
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

def terms_for(policy, universe, warnings, ipv6=False):
  """The (direction, Term) pairs one NetworkPolicy allows.

  `universe` is every IdentityKey in the cluster, which named ports
  resolve against. `ipv6`: the cluster's pods have IPv6, so an IPv6
  ipBlock is a peer rather than nothing.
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
        p for p in (_peer(x or {}, policy.namespace, warnings, where,
                          ipv6)
                    for x in peers) if p is not None]
      port_list = [None] if not ports else [
        p for p in (_port(x or {}, warnings, where) for x in ports)
        if p is not None]
      origin = (policy.key, f"{field}[{i}]")
      for peer in peer_list:
        for port in port_list:
          out.extend((direction, dataclasses.replace(t, origin=origin))
                     for t in _expand(direction, subject, peer, port,
                                      universe, warnings, where))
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

# The reads of each place a policy is checked: (local, [peers]) per
# family, and the policy table it asks. See the module docstring. The
# peer reads are the ipcache's (pods, the node, other nodes) and the
# cidrcache's (ipBlock prefixes); their identities never overlap, so
# one table holds the entries of both.
_SITES = {
  # @tc_ingress, the sender's egress policy: the sender is the endpoint.
  "egress": ("pol_eg", {
    4: ("pkt.endpoint", ("ident(pkt.dst_ip, ipcache)",
                         "ident(pkt.dst_ip, cidrcache)")),
    6: ("pkt.endpoint", ("ident(pkt.dst_ip6, ipcache6)",
                         "ident(pkt.dst_ip6, cidrcache6)"))}),
  # @tc_ingress, the destination's ingress policy, read before the flow
  # is admitted: the destination by address, the sender as endpoint.
  "ingress_at_sender": ("pol_in", {
    4: ("ident(pkt.dst_ip, ipcache)", ("pkt.endpoint",
                                       "ident(pkt.src_ip, cidrcache)")),
    6: ("ident(pkt.dst_ip6, ipcache6)", ("pkt.endpoint",
                                         "ident(pkt.src_ip6, cidrcache6)"))}),
  # @tc_egress, the receiver's ingress policy: the receiver is the
  # endpoint, the sender is read by address.
  "ingress": ("pol_in", {
    4: ("pkt.endpoint", ("ident(pkt.src_ip, ipcache)",
                         "ident(pkt.src_ip, cidrcache)")),
    6: ("pkt.endpoint", ("ident(pkt.src_ip6, ipcache6)",
                         "ident(pkt.src_ip6, cidrcache6)"))}),
  # The same with a tunnel: a sender on another node is the identity its
  # node carried, a sender on this one its address's. An ipBlock is
  # about addresses wherever the sender is.
  "ingress_tunnel": ("pol_in", {
    4: ("pkt.endpoint", ("ident(pkt.src_ip, ipcache, tunnel)",
                         "ident(pkt.src_ip, cidrcache)")),
    6: ("pkt.endpoint", ("ident(pkt.src_ip6, ipcache6, tunnel)",
                         "ident(pkt.src_ip6, cidrcache6)"))}),
}

# What a pod and its node must be able to say to each other over IPv6
# whatever the pod's NetworkPolicies are (docs/kubernetes.md, "What
# NetworkPolicy does not refuse"): neighbour discovery (RFC 4861),
# duplicate-address detection (RFC 4862) and multicast listener
# reports (RFC 3810). Each is held to a link-scope destination --
# ff02::/16 or fe80::/10, which no router forwards -- so nothing it
# admits reaches past the pod's own node.
#
# To the pod, the node's neighbour solicitation and advertisement and a
# router advertisement (134, 135, 136); never a redirect (137) or an
# MLD query (130). From the pod, any ICMPv6 to the link: its router
# solicitation, neighbour solicitation and advertisement are among it,
# and the type is not read there because the pods' @tc_ingress is at
# the verifier's 512 bytes of stack on the widest shapes and reading
# it (fwl's ICMPv6 parse) is 16 more (agent/tests/test_stack_budget.py;
# the scope is read first for the same reason). What else a pod can
# send that way reaches its node alone, which as a router ignores a
# router advertisement or a redirect from it.
#
# An MLDv2 report goes to ff02::16 behind a hop-by-hop header, where no
# ICMPv6 field is readable (docs/FWL_V04_SPEC.md, "ICMPv6"), so it is
# admitted by its group and as neither TCP nor UDP; only a multicast
# router joins ff02::16, so nothing sent to it reaches a socket on the
# node.
_LINK_SCOPE = "pkt.dst_ip6 in [ff02::/16, fe80::/10]"
_MLD_REPORT = ("(pkt.dst_ip6 == ff02::16 and "
               "not (pkt.proto in [tcp, udp]))")
LINK_FROM_POD = (
  f"({_LINK_SCOPE} and pkt.proto == icmp6)",
  _MLD_REPORT,
)
LINK_TO_POD = (
  f"(pkt.proto == icmp6 and pkt.icmp6.type in [134, 135, 136] and "
  f"{_LINK_SCOPE})",
  _MLD_REPORT,
)

def _link(direction, families):
  """The link-local exemptions of one direction's check ("from_pod" for
  the sender's egress, "to_pod" for the receiver's ingress), when the
  text reads IPv6; none when it does not, so an IPv4 text is what it
  was."""
  if 6 not in families:
    return ()
  return LINK_FROM_POD if direction == "from_pod" else LINK_TO_POD

def _drop_unless(guard, site, families=(4,), blocks=(), extra=()):
  """`drop if <guard> and not (<a pair the policy table admits>)`.

  One pair per (family, peer read); the table holds every term of every
  NetworkPolicy, so this is the same text for none of them and for a
  thousand. `families`: the address families whose reads are written;
  `blocks`: those some ipBlock is of, whose cidrcache is read too.
  Without one the cidrcache read is left out: it is the difference
  between fitting and not in the 512 bytes of stack a dual-stack,
  tunnelled pod hook with NodePorts has (docs/kubernetes.md, "Scale").
  """
  return _drop_unless_pairs(guard,
                            _pairs(site, families, blocks) + list(extra))

def _pairs(site, families, blocks):
  """The policy table reads of one check (`_SITES`), one per (family,
  peer read)."""
  table, reads = _SITES[site]
  pairs = []
  for f in families:
    local, peers = reads[f]
    pairs += [f"({local}, {peer}) in {table}" for peer in peers
              if "cidrcache" not in peer or f in blocks]
  return pairs

def _sni_lines(admit, families, blocks, extra, slots, fw_lines=()):
  """The pods' egress check when an FQDNPolicy's `tls` holds connections
  for f-l7 (fqdn.py, "The name the connection says"), after the
  destination's ingress check.

  What the sender's egress policy admits by anything but `pol_sni` --
  not isolated, a NetworkPolicy, a name of a policy that reads no SNI,
  the link -- is admitted here, never held. What nothing admits is
  dropped, as the plain egress check drops it (the same guard, so a
  drop event names the egress check). What is left was admitted by
  `pol_sni` alone: a name of a policy that requires the SNI, or any
  address where the SNI suffices. It is held, and f-l7 admits it when
  its SNI is one of the names of a set its pod is in; the rules from
  the first by name on read only what f-l7 reads (fwl's rule 5), which
  is why the check that needs `pkt.endpoint` comes before them. The
  established shortcut above says `and not l7` (rule 9).

  With `fw_lines`, the FirewallPolicies' rules by name
  (`_firewall_l7_lines`), both are decided at the one park: what
  nothing admits is dropped before it; then the FirewallPolicies' drops
  by name and the sets of names, which f-l7 decides; then what the
  sender's policy admits by anything but `pol_sni`, which f-l7 cannot
  read and the park reads for it (fwl's rule 10, the datapath tail),
  and the drop. So a FirewallPolicy drops a connection by its name
  whatever admitted it, and takes nothing else away."""
  other = _pairs("egress", families, blocks) + list(extra)
  sni = [f"(pkt.endpoint, ident({a}, fqdn_resolved)) in pol_sni"
         for f, a in ((4, "pkt.dst_ip"), (6, "pkt.dst_ip6"))
         if f in families]
  admitted = [f"{admit} if not (pkt.endpoint in iso_eg)"]
  admitted += [f"    or {c}" for c in other]
  if fw_lines:
    out = _drop_unless_pairs("pkt.endpoint in iso_eg", other + sni)
    out += list(fw_lines)
  else:
    out = list(admitted)
    out += _drop_unless_pairs("pkt.endpoint in iso_eg", sni)
  out += [
    "# Admitted " + ("" if fw_lines else "only ")
    + "by a policy that reads the SNI: f-l7 decides by",
    "# the name the connection says, once per connection.",
  ]
  for k in range(slots):
    src = f"pkt.src_ip in sni_src{k}"
    if 6 in families:
      src = f"({src} or pkt.src_ip6 in sni_src6_{k})"
    out.append(f"{admit} if pkt.dst_port in sni_ports and {src} and "
               f"tls.sni in sni_names{k}")
  if fw_lines:
    out += [
      "# Admitted by the sender's policy otherwise: read by the park",
      "# for f-l7, which reads no identity.",
    ] + admitted
  out.append("drop")
  return out

def _drop_unless_pairs(guard, pairs):
  """`drop if <guard> and not (<pairs>)`, as `_drop_unless` writes it."""
  lines = [f"drop if {guard} and not ("]
  for i, c in enumerate(pairs):
    lines.append(f"    {'or ' if i else ''}{c}")
  lines.append("  )")
  return lines

def port_blocks(lo, hi):
  """The aligned blocks of ports covering lo..hi, as (first, last)."""
  out = []
  while lo <= hi:
    size = lo & -lo if lo else 1 << 16
    while size > hi - lo + 1:
      size >>= 1
    out.append((lo, lo + size - 1))
    lo += size
  return out

def _port_texts(term):
  """The `<proto>[/<ports>]` tails one term's entries carry."""
  if term.proto is None:
    return ["any"]
  if term.port is None:
    return [term.proto]
  end = term.end_port if (term.end_port is not None
                          and term.end_port > term.port) else term.port
  out = []
  for lo, hi in port_blocks(term.port, end):
    if lo == 0 and hi == 0xFFFF:
      out.append(term.proto)
    else:
      out.append(f"{term.proto}/{lo}" if lo == hi
                 else f"{term.proto}/{lo}-{hi}")
  return out

def policy_entries(terms, members):
  """The policy table entries that admit what `terms` allow.

  `members(sel)` is the identities a PodSel or BlockSel holds. A term
  is every (local, peer) of its selectors' identities, at each of its
  port blocks; an "any" peer is `*`.
  """
  out = set()
  for t in terms:
    locals_ = members(t.local)
    if not locals_:
      continue
    peers = ["*"] if t.peer == "any" else [str(i) for i in members(t.peer)]
    tails = _port_texts(t)
    for local in locals_:
      for peer in peers:
        for tail in tails:
          out.add(f"{local}/{peer}/{tail}")
  return out

def _table(name, kind, max_entries, table_dir, valued=False, extra=""):
  value = ""
  if valued:
    value = "\n  value = " + ("ident" if valued is True else valued)
  return (f"table {name} {{\n  kind = {kind}{value}\n  max = {max_entries}\n"
          f"{extra}"
          f"  source = \"{table_dir}/{name}.txt\"\n  writable = true\n}}\n")

def render(config, dual=False, origins=False, affinity=False, blocks=(),
           blocks_in=None, blocks_eg=None, sizes=None, fqdn_on=False,
           firewall=(), sni_slots=0, fw_l7=(), fw_proxy=None,
           fw_hostnet=(), fw_hostnet_pkt=()):
  """The policy text. Deterministic: the same inputs, the same bytes.

  No NetworkPolicy appears in it: what they allow is the contents of
  the policy tables (`policy_entries`), so creating, changing or
  deleting one is table writes and never a compile.

  `dual`: the pods have IPv6 too, so the address caches have their
  IPv6 twins and every address check is written for both families.
  Without it the text is the IPv4 policy. `blocks`: the families
  some ipBlock is of (4, 6), whose cidrcache is declared; `blocks_in` /
  `blocks_eg` (default `blocks`) those an ingress / egress rule's
  ipBlock is of, whose cidrcache the checks of that direction read.
  The first ipBlock of a family and direction, and the last going, are
  a compile.
  `origins`:
  some LoadBalancer address or external IP is classified by source
  (services.uses_origins), so the frontend tables name origin tables;
  without it the text is what it was before they existed. `affinity`:
  some Service has ClientIP affinity (services.uses_affinity), so the
  frontend tables name the affinity table that holds its timeouts;
  without it the text is what it was before that existed. `sizes` is
  {table: max} for the Services tables (services.table_sizes); a table
  it does not name has its floor. `fqdn_on`: some FQDNPolicy exists
  (fqdn.py), so the pods' @tc_egress observes DNS answers and their
  egress check reads what was learned; without it the text is what it
  was before FQDNPolicies existed. `firewall`: the FirewallPolicies in
  force on this node (firewall.Embedded, in order of name), whose rules
  open each hook they have a block for, before everything else the hook
  checks; without any the text is what it was before they existed.
  `sni_slots`: how many sets of names an FQDNPolicy's `tls` holds the
  pods' connections to (fqdn.sni_plan; only with `fqdn_on`): the pods'
  @tc_ingress then holds what only such a policy admits for f-l7
  (`_sni_lines`); 0 leaves the text as it was before `tls` existed.
  `fw_l7`: the names of the FirewallPolicies of `firewall` whose rules
  by name are in force on this node (`_firewall_partial`): they close
  the pods' @tc_ingress, after every per-packet check, where f-l7
  decides them (`_firewall_l7_lines`); with `sni_slots`, before the
  sets of names, at the same park (`_sni_lines`). `fw_proxy`: {name:
  {upstream: address}} of those of `fw_l7` whose `proxy to` hands
  connections to their upstreams here (`_proxy_modes`); another's has
  f-l7 reset them, and one not in `fw_l7` drops them per packet.
  `fw_hostnet`: those of `fw_l7` whose drops by name of the pods'
  @tc_ingress also decide the connections of the hostNetwork pods they
  select here (`_hostnet`): they go at the end of the uplink's
  @tc_egress as well, selecting those pods by their cgroups
  (`firewall.Embedded.hostnet_lines`), with the table of them.
  `fw_hostnet_pkt`: those of `firewall` whose rules of the pods'
  @tc_ingress that decide every packet decide those pods' packets too:
  they go among the uplink's @tc_egress FirewallPolicy rules, after the
  policy's own of that hook, selecting the pods by the same table
  (`firewall.Embedded.hostnet_packet_lines`), the node's envelopes
  around the pods' packets left alone (`hostnet_unless`); with a
  tunnel, at its device's @tc_egress as well, where the pods' packets
  to other nodes' pods leave before they are encapsulated
  (`_hostnet_tunnel_lines`).
  """
  sizes = sizes or {}
  sni_slots = sni_slots if fqdn_on else 0
  fw_l7 = tuple(fw_l7)
  fw_proxy = fw_proxy or {}
  fw_l7_lines = _firewall_l7_lines(firewall, fw_l7, dual, fw_proxy,
                                   onward_guard(config, dual))

  def size(name):
    return sizes.get(name) or svcs.floor_of(name)

  aff_attr = "  affinity = svc_affinity\n" if affinity else ""
  blocks_in = blocks if blocks_in is None else blocks_in
  blocks_eg = blocks if blocks_eg is None else blocks_eg
  families = (4, 6) if dual else (4,)
  out = [
    "# The cluster's NetworkPolicies, written by f-agent. Do not edit:",
    "# the agent rewrites this file, and recompiles only when it changes.",
    "# What the NetworkPolicies allow is the contents of pol_in and",
    "# pol_eg, which the agent writes; this text is the same for any",
    "# number of them.",
    "",
  ]
  out.append(_table("ipcache", "cidr4", IPCACHE_MAX, config.table_dir,
                    valued=True))
  if 4 in blocks:
    out.append(_table("cidrcache", "cidr4", CIDRCACHE_MAX,
                      config.table_dir, valued=True))
  if dual:
    out.append(_table("ipcache6", "cidr6", IPCACHE_MAX, config.table_dir,
                      valued=True))
  if 6 in blocks:
    out.append(_table("cidrcache6", "cidr6", CIDRCACHE_MAX,
                      config.table_dir, valued=True))
  out.append(_table("services", "service", size("services"),
                    config.table_dir,
                    extra="  backends = svc_backends\n" + (
                      "  origins = svc_origins\n" if origins else "")
                    + aff_attr))
  out.append(_table("svc_backends", "backend", size("svc_backends"),
                    config.table_dir))
  if origins:
    out.append(_table("svc_origins", "origin", size("svc_origins"),
                      config.table_dir))
  if affinity:
    out.append(_table("svc_affinity", "affinity", size("svc_affinity"),
                      config.table_dir))
  if dual:
    out.append(_table("services6", "service6", size("services6"),
                      config.table_dir, extra="  backends = svc_backends6\n"
                      + ("  origins = svc_origins6\n" if origins else "")
                      + aff_attr))
    out.append(_table("svc_backends6", "backend6", size("svc_backends6"),
                      config.table_dir))
    if origins:
      out.append(_table("svc_origins6", "origin6", size("svc_origins6"),
                        config.table_dir))
  # IPv6 Services beside IPv4's, on a dual-stack cluster.
  svc_attrs = "services = services services6 = services6" if dual else (
    "services = services")
  # Drop events, on the pods' zone only: its rules are the ones a
  # NetworkPolicy drops by.
  pod_attrs = svc_attrs + (f" drop_events = {config.drop_events}"
                           if config.drop_events else "")
  # Flow records likewise: both of its hooks track flows, and each
  # records the connections it admits as they open.
  if config.flow_records:
    pod_attrs += f" flow_records = {config.flow_records}"
    if config.flow_sample > 1:
      pod_attrs += f" flow_sample = {config.flow_sample}"
    # And f-l7 records the name of each connection it admits as well
    # as of each it refuses.
    if sni_slots:
      pod_attrs += " l7_names = all"
  if config.masquerade:
    out.append(_table("cluster", "cidr4", CLUSTER_MAX, config.table_dir))
  if dual and config.masq6:
    out.append(_table("cluster6", "cidr6", CLUSTER_MAX, config.table_dir))
  if config.dsr:
    out.append(_table("dsr_peers", "cidr4", NODES_MAX, config.table_dir))
  if config.wireguard:
    out.append(_table("podnets", "cidr4", CLUSTER_MAX, config.table_dir))
    if dual:
      out.append(_table("podnets6", "cidr6", CLUSTER_MAX,
                        config.table_dir))
  if config.tunnel:
    out.append(_table("nodes", "cidr4", NODES_MAX, config.table_dir,
                      valued="ipv4"))
    if dual:
      # The IPv6 node map: IPv6 inside, the nodes' IPv4 addresses
      # outside, as for IPv4.
      out.append(_table("nodes6", "cidr6", NODES_MAX, config.table_dir,
                        valued="ipv4"))
  if fqdn_on:
    out.append(_table("fqdn_names", "fqdn", FQDN_NAMES_MAX,
                      config.table_dir))
    out.append(
      "table fqdn_resolved {\n  kind = dns\n  names = fqdn_names\n"
      f"  max = {FQDN_RESOLVED_MAX}\n  ttl = {config.fqdn_ttl_max}\n"
      f"  ttl_min = {config.fqdn_ttl_min}\n}}\n")
    out.append(_table("dns_servers", "cidr4", DNS_SERVERS_MAX,
                      config.table_dir))
    if dual:
      out.append(_table("dns_servers6", "cidr6", DNS_SERVERS_MAX,
                        config.table_dir))
  if sni_slots:
    out.append(_table("pol_sni", "policy", POLICY_MAX, config.table_dir))
    out.append(_table("sni_ports", "port", fqdn.SNI_PORTS_MAX,
                      config.table_dir))
    # f-l7 alone reads which pods each set of names holds (`l7_only`):
    # the datapath holds by `sni_ports` and has no map of them, so any
    # number of sets costs the pods' hook no map.
    for k in range(sni_slots):
      out.append(_table(f"sni_src{k}", "cidr4", SNI_SRC_MAX,
                        config.table_dir, extra="  l7_only = true\n"))
      if dual:
        out.append(_table(f"sni_src6_{k}", "cidr6", SNI_SRC_MAX,
                          config.table_dir, extra="  l7_only = true\n"))
      out.append(_table(f"sni_names{k}", "fqdn", SNI_NAMES_MAX,
                        config.table_dir))
  for fw in firewall:
    out += fw.declarations(config.table_dir, SELECTOR_MAX, dual=dual,
                           l7=fw.name in fw_l7, proxy=fw.name in fw_proxy)
    if fw.name in fw_hostnet or fw.name in fw_hostnet_pkt:
      out.append(_table(fw.cgroup_table(), "cgroup", HOSTNET_CG_MAX,
                        config.table_dir))
    if fw.name in fw_proxy:
      out += fw.upstream_lines(fw_proxy[fw.name])
  out.append(_table("iso_in", "ident", SELECTOR_MAX, config.table_dir))
  out.append(_table("iso_eg", "ident", SELECTOR_MAX, config.table_dir))
  out.append(_table("pol_in", "policy", POLICY_MAX, config.table_dir))
  out.append(_table("pol_eg", "policy", POLICY_MAX, config.table_dir))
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
      f"endpoints {config.zone} {{ {pod_attrs} sockets = host }}",
      "",
    ]
  else:
    out += [f"endpoints {config.zone} {{ {pod_attrs} }}", ""]
  if config.tunnel:
    out += [
      "# The node's VXLAN device. What the stack routes into it leaves",
      "# for the node holding the destination, carrying the sender's",
      "# identity; what arrives is checked against the node it came from,",
      "# stamped with the identity it carried, and delivered.",
      f"endpoints {TUNNEL_ZONE} {{ tunnel = nodes"
      + (" tunnel6 = nodes6" if dual else "") + " }",
      "",
    ]
  if has_uplink(config, dual):
    attrs = []
    lines = ["# The node's uplink. Sources from the wire are anybody's."]
    if config.nodeports:
      attrs += [svc_attrs]
      lines += ["# NodePorts are translated as they arrive; one whose backend",
                "# is on another node leaves again from the node's address."]
    attrs += ["source_check = off"]
    if config.masquerade:
      attrs += ["masquerade = cluster"]
      lines += ["# A pod's packet out of the cluster leaves from the node's",
                "# address, after its own veth's policy judged it."]
    if dual and config.masq6:
      attrs += ["masquerade6 = cluster6"]
      lines += ["# And a pod's IPv6 packet from the node's IPv6 address."]
    if config.nodeports:
      attrs += ["snat_remote = on"]
    if config.dsr:
      attrs += ["dsr = dsr_peers"]
      lines += ["# Unless that node reads direct server return: then the",
                "# client's own packet, carrying the frontend, and the",
                "# answer comes from there."]
    if config.accelerate:
      attrs += ["accelerate = xdp"]
      lines += ["# Such a flow, and its replies, are sent on at the",
                "# uplink's XDP hook where the driver has native XDP."]
    out += lines + [f"endpoints {UPLINK_ZONE} {{ {' '.join(attrs)} }}", ""]
    if has_handoff(config):
      out += [
        "# The node's WireGuard device. The reply of a NodePort flow sent",
        "# on to another node's pod comes back through it, addressed to",
        "# this node at a masquerade port: handed to the uplink, whose",
        "# reverse translation gives it its client back. Everything else",
        "# goes on to the stack.",
        f"endpoints {WIREGUARD_ZONE} {{ handoff = {UPLINK_ZONE} }}",
        "",
      ]
    elif config.wireguard:
      out += [
        "# The node's WireGuard device, an L3 device: what the node sends",
        "# to other nodes' pods leaves by it.",
        f"endpoints {WIREGUARD_ZONE} {{ l3 = on }}",
        "",
      ]
    out += [f"@tc_ingress({UPLINK_ZONE})"]
    own_in = _firewall_lines(firewall, fwpol.HOST_ZONE, "tc_ingress")
    out += own_in
    if config.wireguard:
      # The rules read a NodePort's packet after it is given its backend,
      # and a masqueraded flow's reply after it is given its pod back.
      out += [
        "# WireGuard carries every pod's packet to another node's pod,",
        "# and its peers' allowed IPs vouch for their sources. A pod's",
        "# address from the wire never went through it: refused.",
        "drop if pkt.src_ip in podnets and pkt.dst_ip in podnets",
      ]
      if dual:
        out.append("drop if pkt.src_ip6 in podnets6 and "
                   "pkt.dst_ip6 in podnets6")
    if _hostnet_reads_state(firewall, fw_hostnet_pkt):
      out += _track_the_nodes_own(config, bool(own_in), dual)
    else:
      out.append("allow")
    out += [
      "",
      f"@tc_egress({UPLINK_ZONE})",
    ]
    out += _firewall_lines(firewall, fwpol.HOST_ZONE, "tc_egress",
                           hostnet=fw_hostnet_pkt,
                           unless=hostnet_unless(config), dual=dual)
    # Last, the rules by name of what the node's own sockets send: f-l7
    # decides them once per connection, from what it reads (fwl's rule
    # 5), after every per-packet check.
    out += _firewall_l7_lines(firewall, fw_l7, dual,
                              block=fwpol.L7_NODE_BLOCK,
                              hostnet=fw_hostnet)
    out += [
      "allow",
      "",
    ]
  if config.tunnel:
    out += [
      f"@tc_ingress({TUNNEL_ZONE})",
      f"redirect to {config.zone}",
      "",
      f"@tc_egress({TUNNEL_ZONE})",
    ]
    tun_rules, tun_admit = _hostnet_tunnel_lines(firewall, fw_hostnet_pkt,
                                                 dual)
    # The node's own connections to other nodes' pods leave by the
    # device too, before they are encapsulated: the rules by name of the
    # uplink's @tc_egress, and of the pods blocks for the hostNetwork
    # pods they select, are decided there as at the uplink (fwl holds
    # only packets with a socket, so the pods' forwarded ones are not).
    tun_named = _firewall_l7_lines(firewall, fw_l7, dual,
                                   block=fwpol.L7_NODE_BLOCK,
                                   hostnet=fw_hostnet)
    out += (tun_rules + tun_named + tun_admit) or ["allow"]
    out.append("")
  if config.wireguard:
    out += _wireguard_blocks(firewall, fw_l7, fw_hostnet, fw_hostnet_pkt,
                             dual)
  out += [
    "# What a pod sends: its egress policy, then the destination's",
    "# ingress policy, before conntrack admits the flow. Both read the",
    "# backend of a Service, never its ClusterIP.",
    f"@tc_ingress({config.zone})",
  ]
  out += _firewall_lines(firewall, fwpol.POD_ZONE, "tc_ingress", fw_l7)
  # A connection held for its name is established before f-l7 decides
  # it: the shortcut leaves it to the decision (fwl's rule 9).
  out += [
    "allow if conntrack(pkt).state in [established, related]"
    + (" and not l7" if sni_slots or fw_l7_lines else ""),
  ]
  # An FQDNPolicy's names: the class of what the pod was told about the
  # destination.
  learned = [f"(pkt.endpoint, ident({a}, fqdn_resolved)) in pol_eg"
             for f, a in ((4, "pkt.dst_ip"), (6, "pkt.dst_ip6"))
             if f in families] if fqdn_on else []
  # And what a pod says to its node on the link, which no policy
  # refuses (LINK_FROM_POD).
  extra_eg = list(learned) + list(_link("from_pod", families))
  if not sni_slots:
    out += _drop_unless("pkt.endpoint in iso_eg", "egress", families,
                        blocks_eg,
                        **({"extra": extra_eg} if extra_eg else {}))
  out += _drop_unless("ident(pkt.dst_ip, ipcache) in iso_in",
                      "ingress_at_sender", (4,), blocks_in)
  if dual:
    # Besides the check, it is what makes this hook parse IPv6, and so
    # track IPv6 flows in conntrack6.
    out += _drop_unless("ident(pkt.dst_ip6, ipcache6) in iso_in",
                        "ingress_at_sender", (6,), blocks_in)
  if sni_slots:
    out += _sni_lines(admit, families, blocks_eg, extra_eg, sni_slots,
                      fw_l7_lines)
  else:
    out += fw_l7_lines
    out.append(admit)
  out += [
    "",
    "# What is delivered to a pod: its ingress policy, for every flow",
    "# new to it -- from a pod on this node (whose hook opened the flow",
    "# but has not delivered it), other nodes, the outside, and the node",
    "# itself, which is always allowed (kubelet probes).",
    f"@tc_egress({config.zone})",
  ]
  out += _firewall_lines(firewall, fwpol.POD_ZONE, "tc_egress")
  if fqdn_on:
    trusted = "pkt.src_ip in dns_servers" + (
      " or pkt.src_ip6 in dns_servers6" if dual else "")
    out += [
      "# What DNS tells a pod, from a server it asked: the addresses an",
      "# FQDNPolicy's names allow it, for as long as the answer says.",
      "observe dns_responses into fqdn_resolved if "
      f"conntrack(pkt).state == established and ({trusted})",
    ]
  out += [
    "allow if conntrack(pkt).state in [established, related]",
    f"allow if ident(pkt.src_ip, ipcache) == {ids.HOST}",
  ]
  if dual:
    # The node's IPv6 addresses; also what makes this hook track IPv6.
    out.append(f"allow if ident(pkt.src_ip6, ipcache6) == {ids.HOST}")
  # Less what the node says to its pod on the link (LINK_TO_POD).
  extra_in = _link("to_pod", families)
  out += _drop_unless("pkt.endpoint in iso_in",
                      "ingress_tunnel" if config.tunnel else "ingress",
                      families, blocks_in,
                      **({"extra": extra_in} if extra_in else {}))
  out += ["allow", ""]
  return "\n".join(out)

# What no connection f-l7 connects onward from the node may reach,
# whatever the masquerade: unspecified, loopback, link-local (a node's
# metadata service), multicast, broadcast and the reserved block, and
# IPv4-mapped IPv6. fwd's broker refuses the same (`OnwardAllowed`).
ONWARD_NEVER4 = "0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3"
ONWARD_NEVER6 = "::/127, ::ffff:0.0.0.0/96, fe80::/10, ff00::/8"

def onward_guard(config, dual):
  """The destinations a connection f-l7 terminated may be connected
  onward to from the node: those the uplink's masquerade gives the
  node's address anyway, of each family it masquerades, less
  ONWARD_NEVER. A pod, a node, the cluster's ranges, a link-local
  service and a family the node does not masquerade would see the node
  where they see the pod: a `proxy to` by name does not terminate a
  connection to them (firewall.py, `Embedded.l7_lines`). "" where no
  family is masqueraded.

  The cluster is read from the ipcache (`ipcache`, `ipcache6`), a map
  the pods' program loads anyway, where the masquerade's own `cluster`
  tables would cost it two more (past the kernel's 64 beside an
  FQDNPolicy's tls on the widest shape). The ipcache holds every pod's
  and node's address; where this guard is written it also holds every
  range of `cluster` and `cluster6` (`onward_ranges`), so it covers at
  least what the masquerade leaves untranslated. f-l7 reads the same
  table from its file: the datapath and f-l7 agree on every address."""
  parts = []
  if config.masquerade:
    parts.append("(pkt.dst_ip in [0.0.0.0/0] and not pkt.dst_ip in "
                 f"ipcache and not pkt.dst_ip in [{ONWARD_NEVER4}])")
  if dual and config.masq6:
    parts.append("(pkt.dst_ip6 in [::/0] and not pkt.dst_ip6 in "
                 f"ipcache6 and not pkt.dst_ip6 in [{ONWARD_NEVER6}])")
  return " or ".join(parts)

def onward_ranges(cluster, config, dual, tables):
  """Adds to `tables`' ipcache and ipcache6 every range of the cluster
  the masquerade leaves untranslated (`cluster_ranges`,
  `cluster_ranges6`: each node's pod range and addresses, the
  `cluster-cidrs`), of each family it masquerades, as identity
  `cluster` (identity.CLUSTER): what `onward_guard` reads. A range
  already a key there (a node's address, a pod's) keeps its entry, which
  covers it as well; a longer entry inside a range (a pod's) keeps its
  identity, the longest prefix being what `ident()` reads. No selector
  holds `cluster`, so every policy reads such an address as it read it
  before, as world."""
  for name, on, ranges in (
      ("ipcache", config.masquerade, cluster_ranges),
      ("ipcache6", dual and config.masq6, cluster_ranges6)):
    if not on or name not in tables:
      continue
    have = {ipaddress.ip_network(e.split("=", 1)[0], strict=False)
            for e in tables[name]}
    for r in sorted(ranges(cluster, config.cluster_cidrs)):
      if ipaddress.ip_network(r) not in have:
        tables[name].add(f"{r}={ids.CLUSTER}")

def _firewall_l7_lines(firewall, fw_l7, dual, fw_proxy=None, onward=None,
                       block=fwpol.L7_BLOCK, hostnet=()):
  """The FirewallPolicies' rules by name, in order of name, for the end
  of the pods' @tc_ingress: drops and `proxy to`s f-l7 decides once per
  connection, which read only what it reads (fwl's rule 5), so every
  check that reads `pkt.endpoint` comes before them (firewall.py,
  "Rules by name"); a `proxy to` of a policy not in `fw_proxy` as a
  drop; a `proxy to` by name bounded by `onward` (`onward_guard`).
  With `block` the uplink's @tc_egress (`fwpol.L7_NODE_BLOCK`), the
  drops by name of the node's own connections, for the end of that
  hook, and those of `hostnet`'s pods' @tc_ingress, which decide the
  connections of the hostNetwork pods they select by their cgroups."""
  out = []
  for fw in firewall:
    if fw.name not in fw_l7:
      continue
    lines = fw.l7_lines(*block, dual=dual,
                        proxy=fw.name in (fw_proxy or {}), onward=onward)
    if block == fwpol.L7_NODE_BLOCK and fw.name in hostnet:
      lines = lines + fw.hostnet_lines()
    if lines:
      out += [f"# FirewallPolicy {fw.name}: its rules by name, decided by "
              "f-l7 once per connection"] + lines
  return out

def _hostnet_reads_state(firewall, hostnet):
  """Whether the rules of `hostnet`'s policies (`_hostnet`) at the
  uplink's @tc_egress read a flow's conntrack state."""
  return any("conntrack(pkt)" in ln for fw in firewall
             if fw.name in hostnet for ln in fw.hostnet_packet_lines())

def _track_the_nodes_own(config, admits=False, dual=False):
  """The end of the uplink's @tc_ingress where a hostNetwork pod's rules
  at its @tc_egress read conntrack state (`_hostnet_reads_state`): a
  connection to one of the node's own addresses is tracked as it
  arrives, so the pod's answers read `established` at the @tc_egress,
  as a pod's do at its veth. A block that reads no state tracks
  nothing, and through 0.18 this one read none. Only those: what is
  not the node's (a pod's packet from another node, a masqueraded
  flow's reply given its pod back, a NodePort's given its backend) and
  the nodes' envelopes (`hostnet_unless`) pass untracked, as before, by
  falling off the block's end, which creates no entry.

  `admits`: a FirewallPolicy's rules of the hook come before. Falling
  off the end admits a datagram's first fragment without noting what
  its rules read for its later fragments, as an `allow` does (fwl's
  `fwl_frag_note`), and a rule that reads a port would read none on
  them: the block ends in `allow` then, which tracks what it admits
  too (a flow a pod's veth delivers is delivered there, not tracked
  twice; an envelope is an entry more).

  With `dual` the rule names either family's destination, true of
  every packet: a block that names no IPv6 field tracks no IPv6 flow
  (fwl's `_tracks_v6`), and `pkt.to_box` alone makes it parse none."""
  cond = ["pkt.to_box"] + [f"not ({u})" for u in hostnet_unless(config)]
  if dual:
    cond.insert(0, f"({fwpol.PARSE6})")
  cond.append("conntrack(pkt).state != invalid")
  return [
    "# A connection to the node's own addresses is tracked as it arrives:",
    "# the rules of a hostNetwork pod's at the uplink's @tc_egress read",
    "# its answers as established."
    + ("" if admits else " The rest passes untracked."),
    "allow if " + " and ".join(cond),
  ] + (["allow"] if admits else [])

def _wireguard_blocks(firewall, fw_l7, fw_hostnet, fw_hostnet_pkt,
                      dual=False):
  """The blocks of the WireGuard device's zone (an L3 device's, fwl's
  `l3 = on`), as the tunnel device's @tc_egress has them: the node's own
  connections and its hostNetwork pods' to other nodes' pods are routed
  into the device with their socket, unencrypted until it encrypts
  them. Its @tc_egress decides them before they are encrypted: the per
  packet rules of the hostNetwork pods `fw_hostnet_pkt`'s policies
  select, by their cgroups (`_hostnet_tunnel_lines`), the rules by name
  of the uplink's @tc_egress and of the pods blocks for the hostNetwork
  pods `fw_hostnet`'s select, held by the park as at the uplink. Its
  @tc_ingress, where per-packet rules read conntrack state, tracks a
  connection to the node's own addresses as it arrives (another node's
  pod to a hostNetwork pod here, through WireGuard, which the uplink
  sees only encrypted), so the pod's answers read `established` at its
  @tc_egress; the rest passes untracked (pods' packets are tracked at
  their veths). None of it where nothing is decided there: the zone
  then runs nothing of f's (or, with NodePorts, its handoff alone)."""
  rules, admit = _hostnet_tunnel_lines(firewall, fw_hostnet_pkt, dual,
                                       via="WireGuard")
  named = _firewall_l7_lines(firewall, fw_l7, dual,
                             block=fwpol.L7_NODE_BLOCK, hostnet=fw_hostnet)
  if not (rules or named):
    return []
  out = []
  if _hostnet_reads_state(firewall, fw_hostnet_pkt):
    cond = ["pkt.to_box", "conntrack(pkt).state != invalid"]
    if dual:
      cond.insert(0, f"({fwpol.PARSE6})")
    out += [
      f"@tc_ingress({WIREGUARD_ZONE})",
      "# A connection to the node's own addresses is tracked as it arrives",
      "# through WireGuard: the rules of a hostNetwork pod's at the",
      "# device's @tc_egress read its answers as established. The rest",
      "# passes untracked.",
      "allow if " + " and ".join(cond),
      "",
    ]
  out += [f"@tc_egress({WIREGUARD_ZONE})"] + rules + named + admit + [""]
  return out

def _hostnet_tunnel_lines(firewall, hostnet, dual=False, via="the tunnel"):
  """The tunnel device's (or, `via` "WireGuard", the WireGuard device's,
  `_wireguard_blocks`) @tc_egress for the policies `hostnet` names
  (`_hostnet`): their rules of the pods' @tc_ingress that decide every
  packet, as at the uplink, for what the hostNetwork pods they select
  send to other nodes' pods. The stack routes those packets into the
  tunnel's device, from the node's address, with the pod's socket, and
  the device's @tc_egress reads them before they are encapsulated: at
  the uplink they leave inside the node's VXLAN, which the rules leave
  alone (`hostnet_unless`). (those rules, the `allow`s to put after
  every rule of the block): an `allow` of the packets of the pods each
  policy selects, which tracks the flows admitted there as the uplink's
  `allow` does, so their next packets read `established`; everything
  else crossing the device (the pods' packets, judged and tracked at
  their veths; the node's own) falls off the block's end, untracked
  as before, and is given its key. Both empty where none of them is
  here."""
  out, admit = [], []
  parse6 = dual
  for fw in firewall:
    if fw.name not in hostnet:
      continue
    lines = fw.hostnet_packet_lines(parse6=parse6)
    if not lines:
      continue
    parse6 = False
    out += [f"# FirewallPolicy {fw.name}: what its pods block decides per "
            "packet, for the hostNetwork pods it selects, by their "
            f"cgroups, to other nodes' pods through {via}"] + lines
    admit.append(f"allow if pkt.cgroup in {fw.cgroup_table()}")
  if admit:
    admit = ["# Their packets that pass are tracked, as at the uplink; "
             "the rest is not."] + admit
  return out, admit

def _firewall_lines(firewall, zone, hook, fw_l7=None, hostnet=(),
                    unless=(), dual=False):
  """The FirewallPolicies' rules for one hook, in order of name: they
  only take traffic away, so what follows them decides the rest
  (firewall.py, "How it composes"). A policy not in `fw_l7` (given:
  the pods' @tc_ingress) drops here what its `proxy to` would hand
  over. `hostnet` (the uplink's @tc_egress): the policies whose rules of
  the pods' @tc_ingress decide the packets of the hostNetwork pods they
  select by their cgroups, each after the policy's own rules of the
  hook, leaving `unless` alone (`_hostnet`); with `dual`, the first of
  them reads IPv6 as the veth does (`firewall.PARSE6`)."""
  out = []
  parse6 = dual
  for fw in firewall:
    lines = fw.lines(zone, hook,
                     l7=fw_l7 is None or fw.name in fw_l7)
    if lines:
      out += [f"# FirewallPolicy {fw.name}: @{hook}({zone}), before the "
              "checks below"] + lines
    if fw.name in hostnet:
      out += [f"# FirewallPolicy {fw.name}: what its pods block decides "
              "per packet, for the hostNetwork pods it selects, by their "
              "cgroups"]
      lines = fw.hostnet_packet_lines(unless, parse6=parse6)
      parse6 = parse6 and not lines
      out += lines
  return out

# ---------------------------------------------------------------------------
# The whole translation
# ---------------------------------------------------------------------------

def _pick_pods(cluster, extra, extra6=None):
  """Pods with an address, one per address.

  `extra` are local pods f-cni has attached that the API has not given
  an address yet (pod key -> address), from the CNI records; `extra6`
  the same for IPv6-only pods, whose records hold only an IPv6 address.
  A pod is keyed by its IPv4 address; its IPv6 one rides along (`ip6`).
  On an IPv6-only cluster a pod has no IPv4 address and is keyed by its
  IPv6 one.
  """
  extra6 = extra6 or {}
  by_ip = {}
  for pod in sorted(cluster.pods.values(), key=lambda p: p.key):
    found = pod
    if not pod.has_network() and not pod.host_network and (
        pod.key in extra or pod.key in extra6):
      found = dataclasses.replace(pod, ip=extra.get(pod.key, ""),
                                  ip6=pod.ip6 or extra6.get(pod.key, ""))
    elif not pod.has_network():
      continue
    addr = found.address
    have = by_ip.get(addr)
    # Two pods on one address: a terminated one not yet deleted and its
    # successor. The running one owns the address.
    if have is None or (have.phase != "Running" and pod.phase == "Running"):
      by_ip[addr] = found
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

def cluster_ranges6(cluster, extra=()):
  """The `cluster6` table: every IPv6 range inside the cluster, which
  the uplink never masquerades -- each node's IPv6 podCIDR and IPv6
  address, and the IPv6 ranges of `cluster-cidrs` (the IPv6 service
  CIDR, a routed network)."""
  out = set()
  for node in cluster.nodes.values():
    if node.pod_cidr6:
      out.add(str(ipaddress.ip_network(node.pod_cidr6, strict=False)))
    for addr in node.internal_ips6:
      out.add(f"{ipaddress.IPv6Address(addr)}/128")
  for cidr in extra:
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    if net.version == 6:
      out.add(str(net))
  return out

def dsr_ranges(cluster):
  """The `dsr_peers` table: the podCIDR and IPv4 addresses of every
  node that says it reads direct server return's option (dsr.py) -- the
  backends a NodePort flow is sent to directly. This node is in it once
  it says so, which changes nothing: its own backends are local."""
  out = set()
  for node in cluster.nodes.values():
    if getattr(node, "dsr", "") != "on":
      continue
    if node.pod_cidr:
      net = ipaddress.ip_network(node.pod_cidr, strict=False)
      if net.version == 4:
        out.add(str(net))
    for addr in node.internal_ips:
      out.add(f"{ipaddress.IPv4Address(addr)}/32")
  return out

def pod_ranges(cluster, family):
  """The `podnets` table (`podnets6` for `family` 6): every node's
  podCIDR of the family, this node's included -- the sources the uplink
  refuses, with encryption, on a packet for a pod."""
  out = set()
  for node in cluster.nodes.values():
    cidr = node.pod_cidr6 if family == 6 else node.pod_cidr
    if not cidr:
      continue
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version == family:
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

def node_map6(cluster):
  """The `nodes6` table, on a dual-stack cluster with a tunnel: every
  node's IPv6 podCIDR and IPv6 addresses, each mapped to the node's IPv4
  address -- the tunnel's outer destination, as in `nodes`. The underlay
  is IPv4: a node with no IPv4 address is not in it."""
  out = set()
  for node in cluster.nodes.values():
    if not node.internal_ips:
      continue
    addr = str(ipaddress.IPv4Address(node.internal_ips[0]))
    if node.pod_cidr6:
      net = ipaddress.ip_network(node.pod_cidr6, strict=False)
      if net.version == 6:
        out.add(f"{net}={addr}")
    for a6 in node.internal_ips6:
      out.add(f"{ipaddress.IPv6Address(a6)}/128={addr}")
  return out

def _pod_ips6(by_ip, extra6):
  """{IPv6 address: pod key}: the IPv6 address of every pod with an IPv4
  one, and f-cni's records for those the API has not addressed yet
  (`extra6`, pod key -> IPv6 address). One pod per address, as for
  IPv4: the pod that owns the IPv4 address owns its IPv6 one."""
  out = {}
  for pod in by_ip.values():
    ip6 = pod.ip6 or extra6.get(pod.key, "")
    if ip6:
      out.setdefault(str(ipaddress.IPv6Address(ip6)), pod.key)
  return out

def _fqdn_tables(cluster, config, dual, terms, subjects, classes, members,
                 by_ip, pod_idents, extra6, tables, roles, warnings):
  """The FQDNPolicies' tables (fqdn.py), into `tables` / `roles`; the
  `pol_eg` entries they add.

  `fqdn_names` classes every pattern; `dns_servers` (`dns_servers6`)
  are the servers whose answers are believed. `pol_eg` gains each
  term's pods to every class its pattern covers, and DNS -- UDP and TCP
  port 53 -- from every pod an FQDNPolicy isolates to every identity the
  DNS Service's backends read as: a pod told only names must still be
  able to ask for them.
  """
  tables["fqdn_names"] = fqdn.names_entries(classes)
  roles["fqdn_names"] = "names"
  v4, v6 = fqdn.dns_servers(cluster, config.dns_service,
                            config.dns_upstream)
  tables["dns_servers"] = v4
  roles["dns_servers"] = "cluster"
  if dual:
    tables["dns_servers6"] = v6
    roles["dns_servers6"] = "cluster"
  # The identity each DNS backend's address reads as in the ipcache.
  by_addr = {p.ip: pod_idents[p.key] for p in by_ip.values() if p.ip}
  if dual:
    for ip6, key in _pod_ips6(by_ip, extra6 or {}).items():
      if key in pod_idents:
        by_addr[ip6] = pod_idents[key]
  for node in cluster.nodes.values():
    ident = ids.HOST if node.name == config.node_name else ids.REMOTE_NODE
    for addr in list(node.internal_ips) + list(node.internal_ips6):
      by_addr.setdefault(str(ipaddress.ip_address(addr)), ident)
  dns_ids = set()
  backends = fqdn.dns_backend_addresses(cluster, config.dns_service)
  for addr in sorted(backends):
    try:
      a = str(ipaddress.ip_address(addr))
    except ValueError:
      continue
    if a in by_addr:
      dns_ids.add(str(by_addr[a]))
    else:
      warnings.append(f"FQDNPolicy: DNS backend {a} of {config.dns_service} "
                      "is neither a pod nor a node; pods an FQDNPolicy "
                      "isolates are not allowed to ask it (allow it with "
                      "a NetworkPolicy)")
  if not backends:
    warnings.append(f"FQDNPolicy: {config.dns_service} has no backends; "
                    "pods an FQDNPolicy isolates cannot resolve names")
  isolated = set()
  for sel in subjects:
    isolated.update(str(i) for i in members(sel))
  out = fqdn.policy_entries(terms, members, classes, _port_texts)
  out |= fqdn.dns_entries(sorted(isolated), sorted(dns_ids))
  return out

def _sni_tables(config, dual, terms, classes, members, by_ip, pod_keys,
                extra6, tables, roles, warnings):
  """An FQDNPolicy's `tls` (fqdn.py, "The name the connection says"):
  `pol_sni`, `sni_ports`, and per set of names the pods of this node
  held to it (`sni_src<k>`, `sni_src6_<k>`) and its names, each with
  its class (`sni_names<k>`), into `tables` / `roles`. The SniPlan;
  an empty one, and no table, when no policy reads the SNI."""
  if not any(t.by_name for t in terms):
    return fqdn.SniPlan([], set())
  local = [(pod_keys[ip], p) for ip, p in sorted(by_ip.items())
           if p.node == config.node_name]

  def addresses(sel):
    v4, v6 = set(), set()
    for key, pod in local:
      if not sel.matches(key):
        continue
      for a in (pod.ip, pod.ip6 or (extra6 or {}).get(pod.key, "")):
        try:
          addr = ipaddress.ip_address(a)
        except ValueError:
          continue
        if addr.version == 4:
          v4.add(f"{addr}/32")
        elif dual:
          v6.add(f"{addr}/128")
    return v4, v6
  plan = fqdn.sni_plan(terms, addresses, warnings)
  tables["pol_sni"] = fqdn.sni_entries(terms, members, classes, _port_texts)
  roles["pol_sni"] = "policy"
  tables["sni_ports"] = {str(p) for p in plan.ports}
  roles["sni_ports"] = "fw_port"
  for k, slot in enumerate(plan.slots):
    tables[f"sni_src{k}"] = set(slot.src4)
    roles[f"sni_src{k}"] = "fw_addr"
    if dual:
      tables[f"sni_src6_{k}"] = set(slot.src6)
      roles[f"sni_src6_{k}"] = "fw_addr"
    tables[f"sni_names{k}"] = {f"{p}={classes[p]}" for p in slot.patterns}
    roles[f"sni_names{k}"] = "names"
  return plan

def _pod_addresses(config, dual, by_ip, pod_keys, extra6, selects):
  """({IPv4/32}, {IPv6/128}) of this node's pods `selects(key)` holds:
  what f-l7 reads a held connection's source against."""
  v4, v6 = set(), set()
  for ip, pod in sorted(by_ip.items()):
    if pod.node != config.node_name or not selects(pod_keys[ip]):
      continue
    for a in (pod.ip, pod.ip6 or (extra6 or {}).get(pod.key, "")):
      try:
        addr = ipaddress.ip_address(a)
      except ValueError:
        continue
      if addr.version == 4:
        v4.add(f"{addr}/32")
      elif dual:
        v6.add(f"{addr}/128")
  return v4, v6

def _firewall_partial(config, dual, fw_here, by_ip, pod_keys, extra6,
                      tables, roles):
  """(names of the FirewallPolicies whose rules by name are in force on
  this node, {name: why} of those whose rules by name are not).

  Rules by name need Layer 7 on the node (fd refuses a bundle that
  holds connections without it); without it the rest of such a policy
  is in force. Beside an FQDNPolicy's `tls` they are decided at the
  same park (`_sni_lines`). For those in force, the selected pods'
  addresses on this node go into `tables` (`<prefix>_l7src`,
  `<prefix>_l7src6`), which f-l7 alone reads."""
  on, partial = [], {}
  for fw in fw_here:
    rules = fw.by_name()
    if not rules:
      continue
    lines = ", ".join(str(r.line) for r in rules)
    what = (f"its rules by name (line{'s' if len(rules) > 1 else ''} "
            f"{lines}) are not enforced on this node: ")
    if not config.l7:
      partial[fw.name] = what + (
        "it has no Layer 7 (the chart's l7.enabled, kubectl f install "
        "--l7); the rest of the policy is in force") + (
          "; what its proxy to would hand to the proxy is dropped"
          if fw.proxies() else "")
    if fw.name in partial:
      # Nor the tables only those rules read: the text declares none.
      for t in fw.by_name_tables:
        tables.pop(fw.table_name(t), None)
        roles.pop(fw.table_name(t), None)
      continue
    on.append(fw.name)
    if not fw.pods_by_name():
      # By name at the uplink alone: the node's own connections, which
      # no table of addresses selects.
      continue
    sel = PodSel.make(None, fw.pod_selector or {}, fw.ns_selector or {})
    v4, v6 = _pod_addresses(config, dual, by_ip, pod_keys, extra6,
                            sel.matches)
    tables[fw.l7_src(4)] = v4
    roles[fw.l7_src(4)] = "fw_addr"
    if dual:
      tables[fw.l7_src(6)] = v6
      roles[fw.l7_src(6)] = "fw_addr"
  return on, partial

def _fqdn_host_network(cluster, config, policy, subject, warnings):
  """Says so when an FQDNPolicy with `tls` selects a hostNetwork pod on
  this node: such a pod is the node, as for every NetworkPolicy, so
  neither its names nor their SNI decide its connections. A
  FirewallPolicy that selects the pod decides them by name, by the
  pod's cgroup (`_hostnet`): an FQDNPolicy admits what its names allow
  and the pod's NetworkPolicy isolation drops the rest, and neither
  isolation nor DNS-learned addresses exist for a pod that is the
  node."""
  require, suffices = fqdn.tls_of(policy, [])
  if not (require or suffices):
    return
  hit = sorted(
    p.key for p in (getattr(cluster, "pods", None) or {}).values()
    if p.host_network and p.node == config.node_name
    and p.phase not in ("Succeeded", "Failed")
    and subject.matches(cluster.identity_key(p)))
  if hit:
    warnings.append(
      f"FQDNPolicy {policy.key} tls: it selects the hostNetwork "
      f"pod{'s' if len(hit) > 1 else ''} {', '.join(hit)} on this node, "
      "whose connections are the node's own: no FQDNPolicy or "
      "NetworkPolicy applies to a hostNetwork pod, and its SNI is not "
      "read; a FirewallPolicy that selects the pod decides its "
      "connections by name")

# Why a node does not tell a hostNetwork pod's sockets from its own, by
# `cgroups.mode`.
_CGROUP_MODES = {
  cgroups_mod.HYBRID: ("the node's cgroups are hybrid (v1 controllers, "
                       "v2 at unified), where kubelet arranges the v1 "
                       "hierarchies by pod and a socket's cgroup is its "
                       "v2 one"),
  cgroups_mod.V1: ("the node's cgroups are v1, which kubelet arranges by "
                   "pod and a socket's cgroup is not of"),
  cgroups_mod.NONE: "the agent finds no cgroup v2 at {root}",
}

def hostnet_unless(config):
  """The packets of a hostNetwork pod's socket that leave the uplink
  and are not the pod's own, as the uplink's @tc_egress reads them:
  what the node carries for it to another node's pod, inside the
  tunnel's VXLAN (UDP to port 8472) or WireGuard (UDP from and to the
  WireGuard port), whose skb keeps the pod's socket and so its cgroup.
  The rules of a pods block read the packet the pod sent, never the
  node's envelope around it: `firewall.Embedded.hostnet_packet_lines`
  leaves these alone. A packet to a pod on the same node, and one to
  the node's own addresses, does not leave by the uplink at all."""
  if config.wireguard:
    p = config.wireguard_port
    return (f"pkt.proto == udp and pkt.src_port == {p} and "
            f"pkt.dst_port == {p}",)
  if config.tunnel:
    return (f"pkt.proto == udp and pkt.dst_port == {node_mod.VXLAN_PORT}",)
  return ()

def _lines_words(rules):
  """`line 5` or `lines 3, 5`."""
  lines = ", ".join(str(r.line) for r in rules)
  return f"line{'s' if len(rules) > 1 else ''} {lines}"

def _rules_words(packet, named):
  """How a PARTIAL reason names a pods block's rules that are to
  decide a hostNetwork pod's connections at the uplink: `packet` those
  above its first rule by name, `named` its rules by name."""
  if not packet:
    return f"its rules by name ({_lines_words(named)})"
  return (f"its rules of @tc_ingress(pods) "
          f"({_lines_words(list(packet) + list(named))})")

def _pods_words(keys):
  """The pods a reason names: three of them and how many more."""
  return ", ".join(keys[:3]) + (f" and {len(keys) - 3} more"
                                if len(keys) > 3 else "")

def _hostnet(cluster, config, dual, fw_here, fw_l7, lookup, tables, roles,
             warnings=None):
  """(the names of the policies of `fw_here` whose drops by name of the
  pods' @tc_ingress decide the connections of the hostNetwork pods they
  select on this node, the names of those whose per-packet rules there
  decide them, {name: why} of those whose rules do not decide all of
  them as written, whether a pod's cgroup is still to come, {name:
  [uid]} of the pods each selects on this node).

  Such a pod's connections are the node's own, from the node's address,
  and cross no pod's veth, so its policy's rules there never see them.
  They leave by the uplink's @tc_egress, where the park holds the
  node's own connections: the policy's rules go there too, selecting
  the pods by the cgroups kubelet made for them (fwl's `pkt.cgroup
  in`), whose ids go into the policy's `<prefix>_cg` (`lookup`,
  cgroups.Lookup: what the node's root cgroup holds). With
  `spec.hostNetwork` (`firewall.Embedded.host_network`) its rules above
  the first rule by name, and its `default drop`, as each decides every
  packet at the veth (`firewall.Embedded.hostnet_packet_lines`), with
  the allows above them carried in alike and the node's envelopes
  around the pod's packets to other nodes' pods left alone
  (`hostnet_unless`), on every node with or without Layer 7; its drops
  by name at the end of the hook, where f-l7 decides them
  (`firewall.Embedded.hostnet_lines`), where the node has Layer 7
  (`fw_l7`). Not a part that reads the sender's address, which for
  such a pod is the node's (`firewall.Embedded.hostnet_unreadable`);
  not its @tc_egress(pods) rules, as what is delivered to such a pod
  arrives at the uplink, where no socket of the pod's is known yet.
  Without `spec.hostNetwork` those pods' packets are left to the node,
  as through 0.18, and `warnings` says the field exists where the
  policy has such rules and selects such a pod here; its rules by name
  decide them either way. Not where the node cannot tell their sockets
  from its own (cgroup v1 or hybrid) or has no uplink, nor by name for
  more than HOSTNET_POLICIES_MAX, nor for more than the uplink's program has
  maps for (`translate`, `hook_maps`); a pod whose cgroup is not there
  yet (kubelet makes it as it starts the pod) is the node's until it
  is, and the agent looks again soon (`Plan.cgroups_pending`), and
  writes it the moment it appears (cgroups.Feed, `Plan.cgroup_wants`).
  A `proxy to` hands none of them over (the node's own connections are
  not handed to a proxy).

  The rules stand on every node once the policy selects a hostNetwork
  pod anywhere in the cluster, with an empty table where it selects
  none: a pod of a DaemonSet's rollout, or one scheduled to a node it
  had none on, then needs one table entry, written as its cgroup
  appears, and no compile, which would take longer than the pod takes
  to start."""
  live = [p for p in (getattr(cluster, "pods", None) or {}).values()
          if p.host_network and p.phase not in ("Succeeded", "Failed")]
  named_on, packet_on, partial, pending, uids = [], [], {}, False, {}
  if not live:
    return named_on, packet_on, partial, pending, uids
  for fw in fw_here:
    named = [r for r in fw.pods_by_name() if not r.proxy]
    by_name = bool(named) and fw.name in fw_l7
    packet = fw.pods_packet_rules()
    delivered = fw.delivered_rules()
    opted, left = fw.host_network, []
    if not opted:
      # Its per-packet rules are the node's to leave alone: said, once
      # for the pods it selects here, and not PARTIAL.
      left, packet, delivered = packet + delivered, [], []
    if not (by_name or packet or delivered or left or fw.proxies()):
      continue
    sel = PodSel.make(None, fw.pod_selector or {}, fw.ns_selector or {})
    chosen = [p for p in live if sel.matches(cluster.identity_key(p))]
    if not chosen:
      continue
    hit = sorted((p for p in chosen if p.node == config.node_name),
                 key=lambda p: p.key)
    names = [p.key for p in hit]
    shown = _pods_words(names)
    plural = "s" if len(hit) > 1 else ""
    why = []
    if not opted and left and hit and warnings is not None:
      warnings.append(
        f"FirewallPolicy {fw.name}: its rules that decide every packet "
        f"({_lines_words(left)}) do not apply to the hostNetwork "
        f"pod{plural} it selects on this node ({shown}), whose packets "
        f"cross no veth; spec.hostNetwork: true puts them at the node's "
        f"uplink for those pods")
    if delivered and hit:
      why.append(
        f"its rules of @tc_egress(pods) ({_lines_words(delivered)}) do "
        f"not decide what is delivered to the hostNetwork pod{plural} it "
        f"selects on this node ({shown}): that arrives at the node's "
        f"uplink, from the wire, before the pod's socket is known, and "
        f"is the node's")
    bad_packet, bad_named = fw.hostnet_unreadable()
    if packet and bad_packet:
      if hit:
        why.append(
          f"{_rules_words(packet, ())} do not decide the connections of "
          f"the hostNetwork pod{plural} it selects on this node "
          f"({shown}): {_lines_words(bad_packet)} "
          f"read{'s' if len(bad_packet) == 1 else ''} the sender's "
          f"address, which for a hostNetwork pod is the node's")
      packet = []
    if by_name and named and bad_named:
      if hit:
        why.append(
          f"{_rules_words((), named)} do not decide the connections of "
          f"the hostNetwork pod{plural} it selects on this node "
          f"({shown}): {_lines_words(bad_named)} "
          f"read{'s' if len(bad_named) == 1 else ''} the sender's "
          f"address, which for a hostNetwork pod is the node's")
      by_name = False
    if by_name and len(named_on) >= HOSTNET_POLICIES_MAX:
      if hit:
        why.append(
          f"{_rules_words((), named)} do not decide the connections of "
          f"the hostNetwork pod{plural} it selects on this node "
          f"({shown}): {HOSTNET_POLICIES_MAX} other FirewallPolicies "
          f"already decide the hostNetwork pods they select by name on "
          f"this node, as many as the uplink's park has a bit of its "
          f"copies for")
      by_name = False
    what = (f"{_rules_words(packet, named if by_name else ())} do not "
            f"decide the connections of the hostNetwork pod{plural} it "
            f"selects on this node ({shown}): those are the node's own, "
            f"from the node's address, and cross no pod's veth, and ")
    if (packet or by_name) and not has_uplink(config, dual):
      if hit:
        why.append(what + (
          "the node has no uplink zone, where the node's own connections "
          "are decided"))
      packet, by_name = [], False
    if (packet or by_name) and lookup.mode != cgroups_mod.V2:
      if hit:
        why.append(what + _CGROUP_MODES.get(
          lookup.mode, _CGROUP_MODES[cgroups_mod.NONE]).format(
            root=getattr(lookup, "root", cgroups_mod.ROOT)) + (
              ", so their sockets cannot be told from the node's"))
      packet, by_name = [], False
    if packet or by_name:
      if by_name:
        named_on.append(fw.name)
      if packet:
        packet_on.append(fw.name)
      uids[fw.name] = [p.uid for p in hit]
      found = {p.key: lookup.id_of(p.uid) for p in hit}
      tables[fw.cgroup_table()] = {str(i) for i in found.values()
                                   if i is not None}
      roles[fw.cgroup_table()] = "cgroup"
      missing = [k for k, i in found.items() if i is None]
      if missing:
        pending = True
        why.append(
          f"{'its rules' if packet else 'its rules by name'} do not "
          f"decide the connections of the hostNetwork "
          f"pod{'s' if len(missing) > 1 else ''} {_pods_words(missing)}"
          " yet: the agent finds no cgroup of "
          + ("theirs" if len(missing) > 1 else "its")
          + " under the node's root cgroup (kubelet makes it as it starts "
          "the pod), and until it does those connections are the node's "
          "own")
    if hit and fw.proxies():
      why.append(
        f"its proxy to hands over none of the connections of the "
        f"hostNetwork pod{plural} it selects on this node ({shown}): "
        f"those are the node's own, which are not handed to a proxy"
        + ("; its drops by name decide them" if by_name else ""))
    if why:
      partial[fw.name] = "; and ".join(why)
  return named_on, packet_on, partial, pending, uids

def cgroup_wants(firewall, on, uids):
  """{pod uid: [table]}: the cgroup tables of the policies `on` (names
  of `firewall`'s, firewall.Embedded) that want each selected
  hostNetwork pod's cgroup on this node (`_hostnet`'s `uids`)."""
  out = {}
  for fw in firewall:
    if fw.name not in on:
      continue
    for uid in uids.get(fw.name, ()):
      if uid:
        out.setdefault(uid, []).append(fw.cgroup_table())
  return out

def resolve_upstream(cluster, upstream):
  """The address `upstream` (firewall.UpstreamSpec) is reached at from
  the node, or (None, why): its own address, or its Service's ClusterIP
  (IPv4 where it has one), which fwd connects to from the node (fd's
  cgroup programs, or kube-proxy, translate it)."""
  if upstream.address is not None:
    return upstream.address, ""
  ns, name = upstream.service
  svc = (getattr(cluster, "services", None) or {}).get(f"{ns}/{name}")
  if svc is None:
    return None, f"Service {ns}/{name} does not exist"
  ips = tuple(svc.cluster_ips) + tuple(svc.cluster_ips6)
  if not ips:
    return None, f"Service {ns}/{name} has no ClusterIP"
  if not any(p.port == upstream.port and p.protocol == "TCP"
             for p in svc.ports):
    return None, f"Service {ns}/{name} has no TCP port {upstream.port}"
  return ips[0], ""

def _unmasqueraded(config, dual, fw_here, fw_proxy, partial):
  """Names in `partial` the policies of `fw_proxy` with a `proxy to`
  by name on a node that does not masquerade a family its pods have: it
  hands over none of that family's connections (`onward_guard`), which
  are decided as without it."""
  gone = []
  if not config.masquerade:
    gone.append("IPv4")
  if dual and not config.masq6:
    gone.append("IPv6")
  if not gone:
    return
  for fw in fw_here:
    if fw.name in fw_proxy and fw.named_proxies() and fw.name not in partial:
      partial[fw.name] = (
        f"its proxy to by name hands over no {' or '.join(gone)} "
        f"connection on this node: the node does not masquerade it, so "
        f"a connection the proxy does not take could not go on from the "
        f"node's address; those connections are decided as without it")

def _proxy_modes(cluster, fw_here, fw_l7, partial):
  """{name: {upstream: address}} of the FirewallPolicies of `fw_l7`
  whose `proxy to` hands connections to their upstreams on this node.
  One whose upstream does not resolve has f-l7 reset them instead, and
  is named in `partial` with why (`resolve_upstream`)."""
  modes = {}
  for fw in fw_here:
    if fw.name not in fw_l7 or not fw.proxies():
      continue
    addresses, why = {}, []
    for u in fw.upstreams:
      addr, reason = resolve_upstream(cluster, u)
      if addr is None:
        why.append(f"upstream {u.name}: {reason}")
      else:
        addresses[u.name] = addr
    if why:
      partial[fw.name] = (
        "its proxy to is not enforced on this node: "
        + "; ".join(why) + "; f-l7 resets what it would hand over")
      continue
    modes[fw.name] = addresses
  return modes

# The verifier's bound on the maps one program uses (MAX_USED_MAPS in
# include/linux/bpf_verifier.h).
MAPS_MAX = 64

# A map's declaration, as fwl's emitter writes each.
_MAP_DECL = re.compile(r"\}\s*(\w+)\s+SEC\(\"\.maps\"\)")

def pods_ingress_maps(text, zone=fwpol.POD_ZONE):
  """How many maps the pods' @tc_ingress object of `text` declares: at
  least what its program uses, which the verifier holds to MAPS_MAX."""
  return hook_maps(text, zone, "tc_ingress")

def hook_maps(text, zone, hook):
  """How many maps the object of `text`'s `zone` and `hook` declares
  (`pods_ingress_maps`)."""
  from fwl import analyzer, emitter, parser  # noqa: PLC0415
  files = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))
  src = files.get(f"{zone}.{hook}.bpf.c", "")
  return len(set(_MAP_DECL.findall(src)))

def hostnet_maps(text, tunnel=False, wireguard=False):
  """(the most maps an object of `text` that decides hostNetwork pods'
  packets declares (`hook_maps`), whose: `uplink`, `tunnel device` or
  `WireGuard device`): the uplink's @tc_egress, with `tunnel` the
  tunnel device's (`_hostnet_tunnel_lines`), with `wireguard` the
  WireGuard device's (`_wireguard_blocks`)."""
  from fwl import analyzer, emitter, parser  # noqa: PLC0415
  files = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))
  hooks = [("uplink", UPLINK_ZONE)]
  if tunnel:
    hooks.append(("tunnel device", TUNNEL_ZONE))
  if wireguard:
    hooks.append(("WireGuard device", WIREGUARD_ZONE))
  return max((len(set(_MAP_DECL.findall(
    files.get(f"{z}.tc_egress.bpf.c", "")))), w) for w, z in hooks)

def _node_firewall(cluster, config, dual, firewall):
  """(policies for this node's text, {name: why} of those left out).

  A policy is put on the nodes its nodeSelector selects. One with
  `uplink` blocks needs the node's uplink zone, which the node has with
  masquerade, NodePorts or WireGuard (has_uplink); without it the
  policy is left out whole rather than enforced in part."""
  me = cluster.nodes.get(config.node_name)
  node_labels = getattr(me, "labels", None) or {}
  keep, skipped = [], {}
  for fw in firewall:
    if not fw.selects_node(node_labels):
      continue
    if fwpol.HOST_ZONE in fw.zones() and not has_uplink(config, dual):
      skipped[fw.name] = (
        "it has uplink blocks, and this node's policy has no uplink zone "
        "(masquerade, nodeports and encryption are all off)")
      continue
    keep.append(fw)
  return keep, skipped

def translate(cluster, allocator, config, extra_pod_ips=None,
              numbers=None, extra_pod_ips6=None, planner=None, sizes=None,
              resize=True, firewall=None, host_cgroups=None):
  """Translate a cluster snapshot into a Plan, allocating identities.

  `firewall` is the FirewallPolicies in force (firewall.Embedded, as
  the agent's firewall.Registry resolved them); None checks the
  cluster's as a node with no history would (firewall.py).

  `host_cgroups` (cgroups.Lookup) gives the cgroup of each hostNetwork
  pod on the node, by which a FirewallPolicy that selects one decides
  its connections by name (`_hostnet`); None reads the node's root
  cgroup where the agent mounts it.

  `numbers` numbers the Service frontends (services.Numbers); a fresh,
  unsaved one when None. `extra_pod_ips6` are the IPv6 addresses of
  f-cni's records (pod key -> address), on a dual-stack node.
  `planner` (services.Planner) keeps the Services tables from the last
  pass and plans only the Services that changed; a fresh one when None.
  `sizes` is {table: max} of the running policy, which the Services
  tables are sized from -- or, with `resize` False, kept at.
  """
  warnings = []
  dual = dual_stack(cluster, config)
  by_ip = _pick_pods(cluster, extra_pod_ips or {},
                     extra_pod_ips6 if dual else None)
  # A cluster-wide allocator numbers every new label set in one write.
  # Each pod's key once: building one is most of what a pod costs here.
  pod_keys = {ip: cluster.identity_key(p) for ip, p in by_ip.items()}
  prepare = getattr(allocator, "prepare", None)
  if prepare is not None:
    prepare(list(pod_keys.values()))
  pod_idents = {}
  key_of = {}
  live = set()
  for ip, pod in by_ip.items():
    key = pod_keys[ip]
    pod_idents[pod.key] = allocator.get("pod", key)
    key_of[pod_idents[pod.key]] = key
    live.add(("pod", key))
  universe = {key_of[i]: i for i in key_of}
  index = by_namespace(universe)

  ingress_terms, egress_terms = [], []
  subjects = {"Ingress": [], "Egress": []}
  for policy in sorted(cluster.policies.values(), key=lambda p: p.key):
    spec = policy.spec
    subject = PodSel.make(policy.namespace, spec.get("podSelector") or {})
    for d in policy_types(spec):
      if d in subjects:
        subjects[d].append(subject)
    for direction, term in terms_for(policy, universe, warnings, dual):
      (ingress_terms if direction == "Ingress" else egress_terms).append(term)
  # FQDNPolicies (fqdn.py): egress policies whose peers are names. Each
  # isolates its pods for egress as an egress NetworkPolicy does.
  fqdn_policies = getattr(cluster, "fqdn_policies", None) or {}
  fqdn_on = bool(fqdn_policies)
  fqdn_terms, fqdn_subjects = [], []
  for policy in sorted(fqdn_policies.values(), key=lambda p: p.key):
    spec = policy.spec if isinstance(policy.spec, dict) else {}
    subject = PodSel.make(policy.namespace, spec.get("podSelector") or {})
    subjects["Egress"].append(subject)
    fqdn_subjects.append(subject)
    fqdn_terms += fqdn.terms_for(policy, PodSel.make, warnings,
                                 l7=config.l7)
    _fqdn_host_network(cluster, config, policy, subject, warnings)

  pod_sels, block_sels = {}, {}
  for sel in fqdn_subjects:
    pod_sels[sel.name()] = sel
  for t in ingress_terms + egress_terms:
    pod_sels[t.local.name()] = t.local
    if isinstance(t.peer, PodSel):
      pod_sels[t.peer.name()] = t.peer
    elif isinstance(t.peer, BlockSel):
      block_sels[t.peer.name()] = t.peer
  selectors = {**pod_sels, **block_sels}

  # The cidrcaches: one identity per prefix any ipBlock names, in the
  # table of its family.
  prefixes = sorted({p for b in block_sels.values()
                     for p in (b.cidr,) + b.excepts},
                    key=lambda p: (ipaddress.ip_network(p).version,
                                   ipaddress.ip_network(p)))
  cidr_ids = {}
  for p in prefixes:
    cidr_ids[p] = allocator.get("cidr", p)
    live.add(("cidr", p))
  name_classes, keep = fqdn.classes(fqdn_terms, allocator)
  live |= keep
  allocator.retain(live)

  tables = {}
  roles = {}
  ipcache = set()
  for pod in by_ip.values():
    if pod.ip:
      ipcache.add(f"{pod.ip}/32={pod_idents[pod.key]}")
  # One entry an address: a pod's, else the first node's by name, else
  # a record's. Two nodes at one address (or a node at a record's) would
  # otherwise put two values under one key, and which fd got would
  # depend on the order a set is read in.
  pod_ips = {p.ip for p in by_ip.values() if p.ip}
  for node in sorted(cluster.nodes.values(), key=lambda n: n.name):
    ident = ids.HOST if node.name == config.node_name else ids.REMOTE_NODE
    for addr in node.internal_ips:
      if addr not in pod_ips:
        ipcache.add(f"{addr}/32={ident}")
        pod_ips.add(addr)
  # Local pods f-cni attached that the API does not know yet: their
  # address reads `init`, which is isolated both ways, rather than world.
  for key, ip in sorted((extra_pod_ips or {}).items()):
    if key not in cluster.pods and ip not in pod_ips:
      ipcache.add(f"{ip}/32={ids.INIT}")
      pod_ips.add(ip)
  tables["ipcache"] = ipcache
  roles["ipcache"] = "ipcache"
  if dual:
    # The same identities, by IPv6 address: every pod's /128 and the
    # nodes' own IPv6 addresses.
    ipcache6 = set()
    pod_ips6 = _pod_ips6(by_ip, extra_pod_ips6 or {})
    keyed = {p.key: p for p in by_ip.values()}
    for ip6, key in pod_ips6.items():
      ident = pod_idents.get(key, ids.INIT)
      ipcache6.add(f"{ip6}/128={ident}")
    for key, ip6 in sorted((extra_pod_ips6 or {}).items()):
      addr = str(ipaddress.IPv6Address(ip6))
      if key not in keyed and addr not in pod_ips6:
        ipcache6.add(f"{addr}/128={ids.INIT}")
        pod_ips6[addr] = key
    for node in sorted(cluster.nodes.values(), key=lambda n: n.name):
      ident = ids.HOST if node.name == config.node_name else ids.REMOTE_NODE
      for addr in node.internal_ips6:
        addr = str(ipaddress.IPv6Address(addr))
        if addr not in pod_ips6:
          ipcache6.add(f"{addr}/128={ident}")
          pod_ips6[addr] = node.name
    tables["ipcache6"] = ipcache6
    roles["ipcache6"] = "ipcache"
  if config.masquerade:
    tables["cluster"] = cluster_ranges(cluster, config.cluster_cidrs)
    roles["cluster"] = "cluster"
  if dual and config.masq6:
    tables["cluster6"] = cluster_ranges6(cluster, config.cluster_cidrs)
    roles["cluster6"] = "cluster"
  if config.dsr:
    tables["dsr_peers"] = dsr_ranges(cluster)
    roles["dsr_peers"] = "cluster"
  if config.wireguard:
    tables["podnets"] = pod_ranges(cluster, 4)
    roles["podnets"] = "cluster"
    if dual:
      tables["podnets6"] = pod_ranges(cluster, 6)
      roles["podnets6"] = "cluster"
  if config.tunnel:
    tables["nodes"] = node_map(cluster)
    roles["nodes"] = "nodes"
    if dual:
      tables["nodes6"] = node_map6(cluster)
      roles["nodes6"] = "nodes"
  planner = planner if planner is not None else svcs.Planner()
  # Another node's NodePort from a pod is translated at the pod when
  # pods' packets to other nodes do not cross the network as they are:
  # the backend's reply comes back through the tunnel or WireGuard, past
  # the other node's uplink that alone would give it the NodePort back.
  svc_tables, svc_warnings = planner.plan(
    cluster, numbers if numbers is not None else svcs.Numbers(),
    config.node_name, config.nodeports, ipv6=dual,
    remote_nodeports=config.remote_nodeports, sizes=sizes,
    ceiling=config.services_max, resize=resize)
  warnings += svc_warnings
  for name, entries in svc_tables.items():
    tables[name] = entries
    roles[name] = ("backend" if name.startswith("svc_backends")
                   else "origin" if name.startswith("svc_origins")
                   else "affinity" if name == "svc_affinity"
                   else "service")
  cidrs4 = {p: i for p, i in cidr_ids.items()
            if ipaddress.ip_network(p).version == 4}
  cidrs6 = {p: i for p, i in cidr_ids.items() if p not in cidrs4}
  blocks = tuple(f for f in (4, 6)
                 if any(b.family == f for b in block_sels.values()))
  if 4 in blocks:
    tables["cidrcache"] = {f"{p}={i}" for p, i in cidrs4.items()}
    roles["cidrcache"] = "cidrcache"
  if 6 in blocks:
    tables["cidrcache6"] = {f"{p}={i}" for p, i in cidrs6.items()}
    roles["cidrcache6"] = "cidrcache"
  if firewall is None:
    firewall = (fwpol.resolve_for_model(cluster).in_force()
                if getattr(cluster, "firewall_policies", None) else [])
  fw_here, fw_skipped = _node_firewall(cluster, config, dual, firewall)
  for fw in fw_here:
    # The policy's selector: the identities of the pods it selects, and
    # the node's own where it has uplink blocks (the uplink is attached
    # as the host).
    sel = PodSel.make(None, fw.pod_selector or {}, fw.ns_selector or {})
    members = set()
    if fw.pod_selector is not None:
      members = {str(i) for k, i in universe.items() if sel.matches(k)}
    if fwpol.HOST_ZONE in fw.zones():
      members.add(str(ids.HOST))
    tables[fw.prefix] = members
    roles[fw.prefix] = "selector"
    for t in fw.tables:
      if not t.learned:
        name = fw.table_name(t.name)
        tables[name] = set(t.entries)
        roles[name] = t.role
  for direction, name in (("Ingress", "iso_in"), ("Egress", "iso_eg")):
    members = {str(ids.INIT)}
    # Each distinct subject once: a namespace's policies often share one.
    for s in dict.fromkeys(subjects[direction]):
      for key, ident in candidates(s, universe, index):
        if s.matches(key):
          members.add(str(ident))
    tables[name] = members
    roles[name] = "iso"
  cache = {}

  def members(sel):
    name = sel.name()
    if name not in cache:
      if isinstance(sel, BlockSel):
        cache[name] = sorted(i for p, i in cidr_ids.items()
                             if sel.contains(p))
      else:
        cache[name] = sorted(i for k, i in candidates(sel, universe, index)
                             if sel.matches(k))
    return cache[name]
  for name, terms in (("pol_in", ingress_terms), ("pol_eg", egress_terms)):
    tables[name] = policy_entries(terms, members)
    roles[name] = "policy"
    if name == "pol_eg" and fqdn_on:
      tables[name] |= _fqdn_tables(
        cluster, config, dual, fqdn_terms, fqdn_subjects, name_classes,
        members, by_ip, pod_idents, extra_pod_ips6, tables, roles,
        warnings)
    if len(tables[name]) > POLICY_MAX:
      warnings.append(
        f"{name}: the NetworkPolicies admit {len(tables[name])} (local, "
        f"peer, port) entries and the table holds {POLICY_MAX}; fd will "
        f"refuse the write and the node keeps enforcing what it had")
  sni = _sni_tables(config, dual, fqdn_terms, name_classes, members,
                    by_ip, pod_keys, extra_pod_ips6, tables, roles,
                    warnings)
  fw_l7, fw_partial = _firewall_partial(
    config, dual, fw_here, by_ip, pod_keys, extra_pod_ips6, tables, roles)
  fw_proxy = _proxy_modes(cluster, fw_here, fw_l7, fw_partial)
  _unmasqueraded(config, dual, fw_here, fw_proxy, fw_partial)
  # Said last: the policy's rules by name stay in force for the rest.
  fw_hostnet, fw_hostnet_pkt, hostnet, pending, hostnet_uids = _hostnet(
    cluster, config, dual, fw_here, fw_l7,
    host_cgroups if host_cgroups is not None else cgroups_mod.Lookup(),
    tables, roles, warnings)

  def families_of(terms):
    return tuple(f for f in (4, 6) if any(
      isinstance(t.peer, BlockSel) and t.peer.family == f for t in terms))

  def text_of(proxy):
    return render(config, dual=dual, origins="svc_origins" in svc_tables,
                  affinity="svc_affinity" in svc_tables, blocks=blocks,
                  blocks_in=families_of(ingress_terms),
                  blocks_eg=families_of(egress_terms), sizes=planner.sizes,
                  fqdn_on=fqdn_on, firewall=fw_here,
                  sni_slots=len(sni.slots), fw_l7=fw_l7, fw_proxy=proxy,
                  fw_hostnet=fw_hostnet, fw_hostnet_pkt=fw_hostnet_pkt)
  text = text_of(fw_proxy)
  if fw_proxy:
    # Terminating reads the selected pods' addresses in the datapath: a
    # map a family each policy. On a shape with no room for them the
    # pods' program would be refused at load; f-l7 resets instead what
    # the policies would hand over, which costs no map.
    used = pods_ingress_maps(text, config.zone)
    if used > MAPS_MAX:
      for name in sorted(fw_proxy):
        fw_partial[name] = (
          f"its proxy to is not enforced on this node: handing "
          f"connections over would have the pods' program use {used} "
          f"maps, and the kernel allows {MAPS_MAX}; f-l7 resets what it "
          f"would hand over")
      fw_proxy = {}
      text = text_of(fw_proxy)
  # Each policy deciding hostNetwork pods at the uplink costs its
  # @tc_egress a map (its cgroup table) and those of what its rules read
  # in the datapath: on a shape with no room for them all the program
  # would be refused at load, so the last of them (in order of name)
  # are left out, every rule of theirs there, and say so.
  hostnet_on = [fw.name for fw in fw_here
                if fw.name in fw_hostnet or fw.name in fw_hostnet_pkt]
  if hostnet_on:
    used, where = hostnet_maps(text, config.tunnel, config.wireguard)
    while used > MAPS_MAX and hostnet_on:
      name = hostnet_on.pop()
      for on in (fw_hostnet, fw_hostnet_pkt):
        if name in on:
          on.remove(name)
      fw = next(f for f in fw_here if f.name == name)
      tables.pop(fw.cgroup_table(), None)
      roles.pop(fw.cgroup_table(), None)
      over = used
      text = text_of(fw_proxy)
      over_at = where
      used, where = hostnet_maps(text, config.tunnel, config.wireguard)
      if not hostnet_uids.get(name):
        # It selects no hostNetwork pod here: nothing to say.
        continue
      why = (f"its rules do not decide the connections of the "
             f"hostNetwork pods it selects on this node: with them the "
             f"{over_at}'s program would use {over} maps, and the kernel "
             f"allows {MAPS_MAX}")
      hostnet[name] = (f"{hostnet[name]}; and {why}" if name in hostnet
                       else why)
  if any(fw.name in fw_proxy and fw.named_proxies() for fw in fw_here):
    # A `proxy to` by name reads the cluster from the ipcache.
    onward_ranges(cluster, config, dual, tables)
  for name, why in hostnet.items():
    fw_partial[name] = (f"{fw_partial[name]}; and {why}"
                        if name in fw_partial else why)
  return Plan(text=text, tables=tables, roles=roles,
              selectors={n: s.describe() for n, s in selectors.items()},
              pod_idents=pod_idents, warnings=warnings,
              identities={i: k.to_json() for k, i in universe.items()},
              sizes=dict(planner.sizes), dropped=planner.dropped,
              wanted=dict(planner.wanted),
              firewall={fw.name: fw.digest for fw in fw_here},
              firewall_skipped=fw_skipped, firewall_partial=fw_partial,
              fqdn={p.key: fqdn.spec_digest(p)
                    for p in fqdn_policies.values()},
              cgroups_pending=pending,
              cgroup_wants=cgroup_wants(
                fw_here, set(fw_hostnet) | set(fw_hostnet_pkt),
                hostnet_uids))
