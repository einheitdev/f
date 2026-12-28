"""What happens to this packet, and why: `f-agent explain`.

docs/explain.md is the long form. Given a described packet -- from a
pod, a node or an address, to a pod, a Service or an address -- this
module runs fwl's interpreter over every hook the packet would meet, on
every node it would cross, against each node's compiled policy and
table contents, and prints the decision path: each hook, the rule that
decided there (its index, line and text), the translations (a Service
to its backend, the masquerade, the way back), the final verdict, and
for every NetworkPolicy check why it went the way it did -- which
policies isolate the pod it protects, and which policy-table entry, from
which NetworkPolicy rule, admitted the packet, or that none did. Nothing
is sent.

**Why the answer is the datapath's.** The interpreter is one of fwl's
three oracles: every corpus case runs through the specification, the
interpreter and the BPF object (BPF_PROG_TEST_RUN), and passes only
when all three agree, including on which rule decided
(fwl/tests/unit/test_verdict_provenance.py). agent/tests/test_explain.py
holds this module to the BPF objects compiled from the agent's own
policy for every case of the NetworkPolicy truth tables.

**What is exact and what is modelled** (`NodeView.exact`):

  * this node, from inside the agent's container: the policy text the
    running bundle was compiled from, and the tables as fd holds them
    (their source files, which fd writes before its maps), read at the
    time of the question; the pods' identities as fd attached them;
  * every other node: what this agent would write there from the same
    cluster snapshot (translate.py for that node) -- the same function
    that node's agent runs, over the same objects, but not that node's
    files. With `routing: native` each node numbers identities itself,
    so a modelled node's numbers are the model's own; with a tunnel
    they are cluster-wide and taken from this node's numbering;
  * conntrack, the Services flow maps and the NAT mappings start empty:
    the packet is the first of its flow. A live connection's later
    packets are admitted as established wherever its first was, which
    this does not see; a ClientIP-affine client may be held to another
    backend than the one shown.
"""

import argparse
import copy
import dataclasses
import ipaddress
import json
import os
import re
import socket
import sys

from f_agent import cgroups
from f_agent import fqdn
from f_agent import firewall
from f_agent import identity as ids
from f_agent import translate

# The protocols a packet can be described with.
PROTOS = ("tcp", "udp")
# The source port a described packet has, unless told.
DEFAULT_SPORT = 40000
# How many pods a description of an identity names before "and N more".
NAMED = 3

class ExplainError(ValueError):
  """A question this module cannot answer, with the reason."""

def load_fwl():
  """fwl's modules this needs, imported here so that importing this
  module does not import the compiler."""
  from fwl import analyzer, ast, drop_abi, interpreter  # noqa: PLC0415
  from fwl import parser, pkt, rulemeta  # noqa: PLC0415
  from fwl import endpoint_addrs, l7_explain  # noqa: PLC0415
  return type("Fwl", (), {
    "analyzer": analyzer, "ast": ast, "drop_abi": drop_abi,
    "interpreter": interpreter, "parser": parser, "pkt": pkt,
    "rulemeta": rulemeta, "endpoint_addrs": endpoint_addrs,
    "l7_explain": l7_explain})

# ---------------------------------------------------------------------------
# What each rule of the agent's policy is for
# ---------------------------------------------------------------------------

def meaning(text):
  """(kind, sentence) for a rule of the agent's policy, by its text.

  The kinds are translate.py's check sites (`egress`,
  `ingress_at_sender`, `ingress`) and `conntrack`, `host`, `admit`;
  anything else (a policy the agent did not write) is `rule`.
  """
  t = " ".join(text.split())
  if t.startswith("allow if conntrack(pkt).state"):
    return ("conntrack", "a packet of a flow already admitted (conntrack)")
  if t.startswith("drop if pkt.endpoint in iso_eg"):
    return ("egress", "the sender's egress NetworkPolicy")
  if t.startswith("drop if ident(") and " in iso_in " in f"{t} ":
    return ("ingress_at_sender",
            "the destination's ingress NetworkPolicy, checked at the "
            "sender before the flow is admitted")
  if t.startswith("drop if pkt.endpoint in iso_in"):
    return ("ingress", "the receiver's ingress NetworkPolicy")
  if t.startswith("allow if ident(pkt.src_ip") and t.endswith(
      f"== {ids.HOST}"):
    return ("host", "from this node itself, always allowed (kubelet "
            "probes)")
  if (t.startswith("allow if not (pkt.endpoint in iso_eg)")
      or t.startswith("redirect to pods if not (pkt.endpoint in iso_eg)")):
    return ("admit", "the sender's egress policy admits it, not only by "
            "a name an FQDNPolicy reads the SNI of")
  if " in sni_ports and " in t and " tls.sni in sni_names" in t:
    return ("sni", "an FQDNPolicy with tls: the connection's TLS SNI is "
            "one of its names")
  if t in ("allow", "default allow") or t.startswith("redirect to"):
    return ("admit", "no check above refused it")
  return ("rule", t)

# ---------------------------------------------------------------------------
# Where a table entry came from
# ---------------------------------------------------------------------------

class Provenance:
  """The Kubernetes objects behind one node's identities and entries.

  `idents` maps a pod identity to its IdentityKey, `cidrs` an ipBlock
  prefix to its identity, both as the node's tables hold them.
  """

  def __init__(self, cluster, idents, cidrs=None, ipv6=False, pods=None,
               classes=None):
    self.cluster = cluster
    self.idents = dict(idents)
    self.cidrs = dict(cidrs or {})
    # An FQDNPolicy's name class -> its pattern (the node's fqdn_names).
    self.classes = dict(classes or {})
    # identity -> the pod keys that have it, for naming.
    self.pods = {i: sorted(v) for i, v in (pods or {}).items()}
    self._members = {}
    universe = set(self.idents.values())
    self.terms = {"pol_in": [], "pol_eg": []}
    warnings = []
    for policy in sorted(cluster.policies.values(), key=lambda p: p.key):
      for direction, term in translate.terms_for(policy, universe,
                                                 warnings, ipv6):
        table = "pol_in" if direction == "Ingress" else "pol_eg"
        self.terms[table].append(term)
    self.fqdn_terms = []
    for policy in sorted((getattr(cluster, "fqdn_policies", None) or {})
                         .values(), key=lambda p: p.key):
      self.fqdn_terms += fqdn.terms_for(policy, translate.PodSel.make,
                                        warnings)
  def members(self, sel):
    """The identities a PodSel or BlockSel holds on this node."""
    name = sel.name()
    if name not in self._members:
      if isinstance(sel, translate.BlockSel):
        got = {i for p, i in self.cidrs.items() if sel.contains(p)}
      else:
        got = {i for i, k in self.idents.items() if sel.matches(k)}
      self._members[name] = got
    return self._members[name]

  def describe(self, ident):
    """An identity in words."""
    reserved = {ids.WORLD: "world (an address no table covers)",
                ids.HOST: "this node (host)",
                ids.REMOTE_NODE: "another node (remote-node)",
                ids.INIT: "init (a pod not yet labelled by the agent)",
                ids.CLUSTER: "cluster (an address in the cluster's ranges "
                             "no pod or node holds)"}
    if ident in reserved:
      return f"{reserved[ident]} [{ident}]"
    if ident in self.pods:
      names = self.pods[ident]
      more = f" and {len(names) - NAMED} more" if len(names) > NAMED else ""
      return f"{', '.join(names[:NAMED])}{more} [{ident}]"
    for prefix, i in self.cidrs.items():
      if i == ident:
        return f"ipBlock prefix {prefix} [{ident}]"
    if ident in self.classes:
      return f"an address DNS named {self.classes[ident]} [{ident}]"
    return f"identity {ident}"

  def isolating(self, ident, direction):
    """The NetworkPolicies isolating pods of `ident` in `direction`
    ("Ingress" or "Egress"), by key."""
    if ident == ids.INIT:
      return ["(every pod is isolated until the agent has labelled it)"]
    key = self.idents.get(ident)
    if key is None:
      return []
    out = []
    for policy in sorted(self.cluster.policies.values(),
                         key=lambda p: p.key):
      if direction not in translate.policy_types(policy.spec):
        continue
      subject = translate.PodSel.make(
        policy.namespace, policy.spec.get("podSelector") or {})
      if subject.matches(key):
        out.append(policy.key)
    if direction == "Egress":
      for policy in sorted((getattr(self.cluster, "fqdn_policies", None)
                            or {}).values(), key=lambda p: p.key):
        spec = policy.spec if isinstance(policy.spec, dict) else {}
        subject = translate.PodSel.make(
          policy.namespace, spec.get("podSelector") or {})
        if subject.matches(key):
          out.append(f"FQDNPolicy {policy.key}")
    return out

  def admitting(self, table, entry):
    """The NetworkPolicy rules (`ns/name ingress[i]`) whose terms make
    policy-table entry `entry` of `table`."""
    try:
      local_t, peer_t, tail = entry.split("/", 2)
      local = int(local_t)
    except ValueError:
      return []
    out = set()
    for t in self.terms.get(table, ()):
      if local not in self.members(t.local):
        continue
      if t.peer == "any":
        if peer_t != "*":
          continue
      elif peer_t == "*" or int(peer_t) not in self.members(t.peer):
        continue
      if tail in translate._port_texts(t):
        out.add(f"{t.origin[0]} {t.origin[1]}" if t.origin else "?")
    if table == "pol_eg" and tail in (f"udp/{fqdn.DNS_PORT}",
                                      f"tcp/{fqdn.DNS_PORT}"):
      # Every pod an FQDNPolicy isolates may ask the DNS Service.
      key = self.idents.get(local)
      for policy in sorted((getattr(self.cluster, "fqdn_policies", None)
                            or {}).values(), key=lambda p: p.key):
        spec = policy.spec if isinstance(policy.spec, dict) else {}
        subject = translate.PodSel.make(
          policy.namespace, spec.get("podSelector") or {})
        if key is not None and subject.matches(key):
          out.add(f"FQDNPolicy {policy.key} (DNS)")
    if table == "pol_eg" and peer_t != "*":
      pattern = self.classes.get(int(peer_t))
      for t in self.fqdn_terms:
        if (pattern is not None and local in self.members(t.local)
            and fqdn.covers(t.pattern, pattern)
            and tail in translate._port_texts(t)):
          out.add(f"FQDNPolicy {t.origin[0]} {t.origin[1]} ({t.pattern})")
    return sorted(out)

# ---------------------------------------------------------------------------
# One node: its policy, its tables
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class NodeView:
  """One node's compiled policy and table contents.

  `exact`: read from the node itself (the running bundle's text and
  fd's table files); else modelled (translate.py for the node, from the
  same cluster snapshot). `source` says which, in words.
  """
  name: str
  config: object
  text: str
  # table name -> entries, as the interpreter takes them.
  tables: dict
  # pod key -> identity, as the endpoint map holds it.
  pod_idents: dict
  exact: bool = False
  source: str = ""
  # pod key -> the id of the cgroup of each of the node's hostNetwork
  # pods, which a FirewallPolicy's rules by name at the uplink select
  # it by (`pkt.cgroup in`): as the node's root cgroup holds it (exact),
  # or a number of the model's own (`model_cgroups`).
  cgroups: dict = dataclasses.field(default_factory=dict)

  @classmethod
  def from_plan(cls, name, plan, config, cgroup_ids=None):
    """The model of node `name`: what its agent would write."""
    return cls(name=name, config=config, text=plan.text,
               tables=table_data(plan.tables, plan.roles),
               pod_idents=dict(plan.pod_idents), exact=False,
               source="modelled: what f-agent would write for this node "
               "from the same cluster snapshot",
               cgroups=dict(cgroup_ids or {}))

def table_data(tables, roles):
  """Tables as the interpreter takes them: an identity set's entries
  as numbers, every other entry as its text."""
  out = {}
  for name, entries in tables.items():
    if roles.get(name) in ("iso", "selector"):
      out[name] = sorted(int(e) for e in entries)
    else:
      out[name] = sorted(entries)
  return out

# Where the numbers a model gives the hostNetwork pods' cgroups start
# (`model_cgroups`): a node's own are its cgroup directories' inode
# numbers, which a model cannot know.
MODEL_CGROUP_BASE = 1 << 40

def model_cgroups(cluster):
  """{pod uid: cgroup id} a model gives each hostNetwork pod: a number
  of its own, which the modelled tables and the pod's packets share
  (a node's agent finds the real one under its root cgroup)."""
  pods = sorted((p for p in cluster.pods.values()
                 if p.host_network and p.uid), key=lambda p: p.key)
  return {p.uid: MODEL_CGROUP_BASE + i for i, p in enumerate(pods)}

def node_cgroups(cluster, node, ids_of):
  """{pod key: cgroup id} of the hostNetwork pods on `node` whose
  cgroup `ids_of(uid)` gives (None: not there)."""
  out = {}
  for p in cluster.pods.values():
    if p.host_network and p.node == node and p.uid:
      cid = ids_of(p.uid)
      if cid is not None:
        out[p.key] = cid
  return out

def model_views(cluster, config, allocator_for=None, only=None,
                firewall_policies=None):
  """{node: NodeView} modelled for every node of `cluster` (or those in
  `only`). `allocator_for(node)` numbers a node's identities; a fresh
  allocator per node when None (native routing), which a tunnel cannot
  have: with one, one allocator numbers every node.
  `firewall_policies`: the FirewallPolicies in force (firewall.Embedded);
  None checks the cluster's as an agent with no history would."""
  shared = ids.Allocator()
  out = {}
  # Every node's model finds every pod's cgroup: what its agent does
  # once kubelet has made it.
  found = model_cgroups(cluster)
  lookup = cgroups.Fixed(found)
  for name in sorted(cluster.nodes):
    if only is not None and name not in only:
      continue
    cfg = dataclasses.replace(config, node_name=name)
    if allocator_for is not None:
      alloc = allocator_for(name)
    else:
      alloc = shared if config.tunnel else ids.Allocator()
    plan = translate.translate(cluster, alloc, cfg,
                               firewall=firewall_policies,
                               host_cgroups=lookup)
    out[name] = NodeView.from_plan(
      name, plan, cfg, node_cgroups(cluster, name, found.get))
  return out

# ---------------------------------------------------------------------------
# The ends of a packet
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class End:
  """One end of a described packet.

  `kind` is pod, svc, node or ip; `name` the pod or Service key, the
  node's name, or the address; `address` what the packet carries;
  `node` the node a pod runs on, or the node itself.
  """
  kind: str
  name: str
  address: str
  node: str | None = None
  port: int | None = None
  proto: str | None = None
  # For a DNS name given as the destination: how it was resolved.
  resolved: str = ""
  # A hostNetwork pod's key: it sends as its node (`kind` node), from
  # the node's address, its sockets in a cgroup of its own.
  host_pod: str = ""

  def label(self):
    """How the end is written in output."""
    if self.kind == "ip":
      return self.name or self.address
    if self.host_pod:
      return f"pod {self.host_pod} (hostNetwork, node {self.name})"
    return f"{self.kind} {self.name}"

def _split_port(text):
  """`<thing>[:<port>[/<proto>]]` -> (thing, port or None, proto or
  None). An IPv6 address with a port is bracketed: `[fd00::1]:443`."""
  proto = None
  if "/" in text.rsplit(":", 1)[-1] and ":" in text:
    head, proto = text.rsplit("/", 1)
    text = head
  if text.startswith("["):
    addr, _, rest = text[1:].partition("]")
    port = rest[1:] if rest.startswith(":") else None
    return addr, port, proto
  if text.count(":") == 1:
    thing, port = text.split(":")
    return thing, port, proto
  return text, None, proto

def _family_of(address):
  return ipaddress.ip_address(address).version

def lookup(name, family=None):
  """The first address the resolver here gives `name` (of `family`
  when given), or None."""
  af = {4: socket.AF_INET, 6: socket.AF_INET6}.get(family, socket.AF_UNSPEC)
  try:
    infos = socket.getaddrinfo(name, None, af, socket.SOCK_STREAM)
  except (OSError, UnicodeError):
    return None
  for info in infos:
    return ipaddress.ip_address(info[4][0].split("%", 1)[0]).compressed
  return None

def resolve(cluster, words, family=None, want_port=False, names=False,
            resolver=lookup, where="here"):
  """An End from `--from` / `--to` words: `pod NS/NAME[:PORT/PROTO]`,
  `svc NS/NAME:PORT/PROTO` (a Service port by number or name),
  `node NAME[:PORT/PROTO]`, or `ADDRESS[:PORT/PROTO]` (a pod's or a
  node's address is that pod or node). With `names`, a word that is no
  node, pod or address is a DNS name: `resolver(name, family)` gives
  its address, as the resolver `where` (words: "by node n1's
  resolver") answers; without, it is refused."""
  words = list(words)
  if not words:
    raise ExplainError("say which pod, Service, node or address")
  kind = words[0] if words[0] in ("pod", "svc", "service", "node",
                                  "ip") else None
  explicit = kind is not None
  rest = " ".join(words[1:] if kind else words)
  kind = "svc" if kind == "service" else kind
  thing, port_t, proto = _split_port(rest)
  port = None
  if port_t:
    if port_t.isdigit():
      port = int(port_t)
    elif kind != "svc":
      raise ExplainError(f"port {port_t!r} is not a number")
  proto = (proto or "").lower() or None
  if proto is not None and proto not in PROTOS:
    raise ExplainError(f"protocol {proto!r}: explain knows tcp and udp")
  if kind is None:
    try:
      ipaddress.ip_address(thing)
      kind = "ip"
    except ValueError:
      kind = "pod" if "/" in thing else "node"
  if kind == "pod":
    pod = cluster.pods.get(thing)
    if pod is None:
      raise ExplainError(f"no pod {thing}")
    if pod.host_network:
      return End("node", pod.node, _node_address(cluster, pod.node,
                                                 family), pod.node, port,
                 proto, host_pod=thing)
    addr = pod.ip6 if (family == 6 or not pod.ip) else pod.ip
    if not addr:
      raise ExplainError(f"pod {thing} has no address yet")
    return End("pod", thing, addr, pod.node, port, proto)
  if kind == "node" and not explicit and thing not in cluster.nodes:
    return _resolve_name(thing, port, proto, family, names, resolver,
                         where)
  if kind == "node":
    if thing not in cluster.nodes:
      raise ExplainError(f"no node {thing}")
    return End("node", thing, _node_address(cluster, thing, family),
               thing, port, proto)
  if kind == "svc":
    return _resolve_service(cluster, thing, port_t, proto, family)
  # A bare address: a pod's or a node's is that pod or node.
  for pod in cluster.pods.values():
    if pod.host_network:
      continue
    if thing in (pod.ip, pod.ip6) and pod.ip + pod.ip6:
      return End("pod", pod.key, thing, pod.node, port, proto)
  for node in cluster.nodes.values():
    if thing in tuple(node.internal_ips) + tuple(node.internal_ips6):
      return End("node", node.name, thing, node.name, port, proto)
  for svc in cluster.services.values():
    if thing in tuple(svc.cluster_ips) + tuple(svc.cluster_ips6):
      return End("svc", svc.key, thing, None, port, proto)
  return End("ip", thing, thing, None, port, proto)

def _resolve_name(name, port, proto, family, names, resolver, where):
  """The End of a DNS name, resolved here; ExplainError when it may not
  be one (`names` false: a source) or does not resolve."""
  if not names:
    raise ExplainError(
      f"{name} is not a node, a pod (NS/NAME) or an address; a packet "
      "comes from a pod, a node or an address")
  address = resolver(name, family)
  if not address:
    raise ExplainError(
      f"{name} is not a node, a pod (NS/NAME) or an address, and does "
      f"not resolve {where}")
  return End("ip", name, address, None, port, proto,
             resolved=f"{name} resolved to {address} {where}; the DNS "
             "answer a pod gets may differ")

def _node_address(cluster, name, family):
  node = cluster.nodes[name]
  six = tuple(node.internal_ips6)
  four = tuple(node.internal_ips)
  pick = (six or four) if family == 6 else (four or six)
  if not pick:
    raise ExplainError(f"node {name} has no address")
  return pick[0]

def _resolve_service(cluster, key, port_t, proto, family):
  svc = cluster.services.get(key)
  if svc is None:
    raise ExplainError(f"no Service {key}")
  if not port_t:
    raise ExplainError(f"svc {key}: say which port, svc NS/NAME:PORT/PROTO")
  ports = [p for p in svc.ports
           if (str(p.port) == port_t or p.name == port_t)
           and (proto is None or p.protocol.lower() == proto)]
  if not ports:
    raise ExplainError(f"Service {key} has no port {port_t}"
                       + (f"/{proto}" if proto else ""))
  sp = ports[0]
  vips = tuple(svc.cluster_ips6) if family == 6 else tuple(svc.cluster_ips)
  vips = vips or tuple(svc.cluster_ips) or tuple(svc.cluster_ips6)
  if not vips:
    raise ExplainError(f"Service {key} has no ClusterIP (headless?): "
                       "ask for one of its pods")
  return End("svc", key, vips[0], None, sp.port, sp.protocol.lower())

# ---------------------------------------------------------------------------
# Hooks in the words of the packet's way
# ---------------------------------------------------------------------------

# A device the node has besides the pods' veths: what its two hooks are
# to a packet crossing it.
_DEVICE_WORDS = {
  translate.UPLINK_ZONE: ("arriving on {node}'s uplink",
                          "leaving by {node}'s uplink"),
  translate.TUNNEL_ZONE: ("out of the tunnel on {node}",
                          "into the tunnel on {node}"),
  translate.WIREGUARD_ZONE: ("out of WireGuard on {node}",
                             "into WireGuard on {node}"),
}

def hook_words(zone, hook, node=None, pod=None):
  """Where a hook sits, said from the packet's way: `sent by <pod>`
  for a pod's veth's tc_ingress, `delivered to <pod>` for its
  tc_egress, `leaving by <node>'s uplink`, ...

  A veth's hooks are named from the node's side, so tc_ingress is what
  the pod sends and reads backwards to someone who thinks from the pod;
  output a Kubernetes user reads says this, and keeps the hook's own
  name for -v and --json.
  """
  if hook not in ("tc_ingress", "tc_egress"):
    return f"{zone} {hook}"
  ingress = hook == "tc_ingress"
  if pod or zone == firewall.POD_ZONE:
    who = pod or "a pod"
    return f"sent by {who}" if ingress else f"delivered to {who}"
  words = _DEVICE_WORDS.get(zone)
  if words is None:
    return f"{zone} {hook}"
  return words[0 if ingress else 1].format(node=node or "the node")

# ---------------------------------------------------------------------------
# The walk
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Hop:
  """One hook a packet met: what it was, what was decided and why."""
  node: str
  exact: bool
  zone: str
  hook: str
  endpoint: str
  packet: dict
  verdict: str
  decided_by: str
  rule: dict | None = None
  translated: list = dataclasses.field(default_factory=list)
  why: list = dataclasses.field(default_factory=list)
  checks: list = dataclasses.field(default_factory=list)
  # With drop events on: the record this hook writes for the drop, as
  # `f-agent drops` would show it.
  record: dict | None = None
  # The pod whose veth this is, or None.
  pod: str | None = None
  # The packet as the hook met it and as it left (decoded fields).
  inp: dict | None = None
  out: dict | None = None
  note: str = ""
  # The FirewallPolicies whose learned state (a table a `remember`
  # writes, a rate limit's bucket) took part in this hook's decision:
  # [{"policy", "state": ["ban", "rate"]}]. explain reads that state as
  # empty, so such a hook is never exact.
  learned: list = dataclasses.field(default_factory=list)
  # The hook holds the connection for f-l7 (fwl's l7_explain.explain:
  # the rules its answer depends on, and with `--sni`/`--host` what
  # f-l7 decides); None where nothing holds it.
  l7: dict | None = None

  @property
  def where(self):
    """The hook in the packet's words (`hook_words`)."""
    return hook_words(self.zone, self.hook, self.node, self.pod)

  def to_json(self):
    """The hop as `--json` gives it."""
    d = dataclasses.asdict(self)
    d.pop("out")
    d.pop("inp")
    d["where"] = self.where
    return d

@dataclasses.dataclass
class Leg:
  """One direction of a connection: its hops and how it ended."""
  name: str
  hops: list
  outcome: str
  detail: str
  final: dict | None = None

  @property
  def delivered(self):
    """Whether the packet arrived (a pod, a node's stack, the wire)."""
    return self.outcome in ("delivered", "leaves")

@dataclasses.dataclass
class Report:
  """The answer: the packet, both directions, and what it rests on."""
  src: End
  dst: End
  proto: str
  port: int
  legs: list
  verdict: str
  caveats: list
  nodes: dict
  # The answer in one line, first in the output (`Explainer.headline`).
  headline: str = ""
  # The FQDNPolicy rules that would admit the dropped packet while the
  # pod holds a DNS answer for its destination: the verdict then rests
  # on what DNS told the pod, which explain cannot see.
  depends_on_dns: list = dataclasses.field(default_factory=list)
  # `--sni` / `--host`: the name asked about and what it changes here
  # (`name_note`), or None when no name was given.
  name: dict | None = None
  # From a hostNetwork pod: {pod, node, cgroup, text}, the cgroup its
  # packets are sent from (`Explainer.explain`), or None.
  host_pod: dict | None = None

  def to_json(self):
    """The report as `--json` gives it."""
    return {
      "name": self.name,
      "host_pod": self.host_pod,
      "from": dataclasses.asdict(self.src),
      "to": dataclasses.asdict(self.dst),
      "proto": self.proto, "port": self.port, "verdict": self.verdict,
      "headline": self.headline, "depends_on_dns": self.depends_on_dns,
      "legs": [{"name": g.name, "outcome": g.outcome, "detail": g.detail,
                "final": _jsonable(g.final),
                "hops": [h.to_json() for h in g.hops]} for g in self.legs],
      "nodes": self.nodes,
      "caveats": self.caveats,
    }

def _jsonable(value):
  """`value` with every bytes object in it as a hex string.

  The interpreter's packets carry their TCP payload as bytes (the L7
  fields read it), which `json` cannot write.
  """
  if isinstance(value, (bytes, bytearray)):
    return bytes(value).hex()
  if isinstance(value, dict):
    return {k: _jsonable(v) for k, v in value.items()}
  if isinstance(value, (list, tuple)):
    return [_jsonable(v) for v in value]
  return value

_ADDR_KEYS = ("src_ip", "dst_ip", "src_ip6", "dst_ip6", "src_port",
              "dst_port")

class _NodeState:
  """A node's compiled blocks and the state its hooks share."""

  def __init__(self, view, cluster, fwl):
    self.view = view
    self.fwl = fwl
    program = fwl.analyzer.analyze(fwl.parser.parse(view.text))
    self.blocks = {}
    self.zps = {}
    self.rules = {}
    lines = view.text.split("\n")
    learned = learned_tables(fwl, program)
    self.learned = learned
    for zp in program.programs:
      if not zp.hook.is_tc:
        continue
      self.zps[(zp.zone_name, zp.hook.kind)] = zp
      self.blocks[(zp.zone_name, zp.hook.kind)] = fwl.ast.Program(
        programs=[zp], zones=program.zones, helpers=program.helpers,
        tables=program.tables, table_aliases=program.table_aliases,
        endpoints=program.endpoints,
        source_sha256=program.source_sha256)
      metas = {}
      for i, r in enumerate(zp.rules):
        e = fwl.rulemeta.rule_entry(i, r)
        metas[i] = {"index": i, "line": e["line"], "text": e["text"]}
        # A FirewallPolicy's rule: the comment above it names the policy
        # and the rule as written there.
        fw = firewall.origin(lines, e["line"])
        if fw is not None:
          metas[i]["firewall"] = fw
          state = learned_reads(fwl, r, learned)
          if state:
            metas[i]["learned"] = state
      if zp.default is not None:
        metas[fwl.drop_abi.RULE_DEFAULT] = {
          "index": "default", "line": zp.default.span.line,
          "text": f"default {zp.default.action.value}"}
      self.rules[(zp.zone_name, zp.hook.kind)] = metas
    self.policy_id = fwl.drop_abi.policy_id(program.source_sha256)
    self.ct = fwl.interpreter.ConntrackTable()
    self.svc = fwl.interpreter.ServiceState()
    node = cluster.nodes.get(view.name)
    addr = node.internal_ips[0] if node and node.internal_ips else None
    addr6 = node.internal_ips6[0] if node and node.internal_ips6 else None
    self.nat = fwl.interpreter.NatState(
      masq_ip=(int(ipaddress.IPv4Address(addr)) if addr else None),
      masq_ip6=(ipaddress.IPv6Address(addr6) if addr6 else None))
    eps = []
    zone = view.config.zone
    for key, ident in sorted(view.pod_idents.items()):
      pod = cluster.pods.get(key)
      if pod is None or pod.node != view.name:
        continue
      addrs = tuple(ipaddress.ip_address(a) for a in (pod.ip, pod.ip6) if a)
      eps.append(fwl.endpoint_addrs.Endpoint(
        f"veth-{key}", addrs, "02:00:00:00:00:02", "02:00:00:00:00:01",
        ident, zone))
    if addr or addr6:
      eps.append(fwl.endpoint_addrs.Endpoint(
        "uplink", tuple(ipaddress.ip_address(a) for a in (addr, addr6) if a),
        "02:00:00:00:00:03", "02:00:00:00:00:04", ids.HOST,
        translate.UPLINK_ZONE))
    self.endpoints = tuple(eps)
    self.prov = _provenance(view, cluster)

def _table_refs(node, out):
  """Every TableRef under an AST node, into `out`."""
  if isinstance(node, (list, tuple)):
    for x in node:
      _table_refs(x, out)
    return out
  if not dataclasses.is_dataclass(node) or isinstance(node, type):
    return out
  if type(node).__name__ == "TableRef":
    out.append(node)
  for f in dataclasses.fields(node):
    _table_refs(getattr(node, f.name), out)
  return out

def learned_tables(fwl, program):
  """{table: [the `remember` rules writing it]}: what the datapath
  learns while it runs, which no file holds and explain cannot read."""
  out = {}
  for zp in program.programs:
    for r in zp.rules:
      t = getattr(r, "remember_table", None)
      if r.action == fwl.ast.Action.REMEMBER and t is not None:
        name = getattr(t, "resolved", "") or getattr(t, "name", t)
        out.setdefault(name, []).append(r)
  return out

def learned_reads(fwl, rule, learned):
  """What of the datapath's learned state decides `rule`: "ban" when
  its condition reads a table a `remember` writes, "rate" when it is
  `limited by rate_limit(...)`; [] for a rule that decides from the
  packet and the tables' files alone. A rule that decides nothing
  (`remember`, `count`, `log`) is not one: its state can only change
  what a later rule says."""
  if rule.action not in fwl.ast.TERMINAL_ACTIONS:
    return []
  out = []
  reads = _table_refs(rule.condition, [])
  if any((t.resolved or t.name) in learned for t in reads):
    out.append("ban")
  if rule.modifier is not None:
    out.append("rate")
  return out

def _provenance(view, cluster):
  """The node's Provenance, from its own tables."""
  by_addr = {}
  for name in ("ipcache", "ipcache6"):
    for e in view.tables.get(name, ()):
      k, _, v = str(e).replace(" ", "=").partition("=")
      try:
        net = ipaddress.ip_network(k, strict=False)
      except ValueError:
        continue
      # A range (`cluster`, translate.onward_ranges) names no pod.
      if net.prefixlen == net.max_prefixlen:
        by_addr[net.network_address.compressed] = int(v)
  idents, pods = {}, {}
  for pod in cluster.pods.values():
    for a in (pod.ip, pod.ip6):
      ident = by_addr.get(ipaddress.ip_address(a).compressed) if a else None
      if ident is not None:
        idents[ident] = cluster.identity_key(pod)
        pods.setdefault(ident, set()).add(pod.key)
  for key, ident in view.pod_idents.items():
    pod = cluster.pods.get(key)
    if pod is not None:
      idents.setdefault(ident, cluster.identity_key(pod))
      pods.setdefault(ident, set()).add(key)
  cidrs = {}
  for name in ("cidrcache", "cidrcache6"):
    for e in view.tables.get(name, ()):
      k, _, v = str(e).replace(" ", "=").partition("=")
      try:
        cidrs[str(ipaddress.ip_network(k, strict=False))] = int(v)
      except ValueError:
        continue
  ipv6 = "ipcache6" in view.tables
  classes = {}
  for e in view.tables.get("fqdn_names", ()):
    k, _, v = str(e).replace(" ", "=").partition("=")
    try:
      classes[int(v, 0)] = k
    except ValueError:
      continue
  return Provenance(cluster, idents, cidrs, ipv6, pods, classes)

class Explainer:
  """Walks a described packet through every node's hooks."""

  def __init__(self, cluster, views, fwl=None, local=None):
    self.cluster = cluster
    self.fwl = fwl or load_fwl()
    self.views = views
    self.local = local
    self.state = {n: _NodeState(v, cluster, self.fwl)
                  for n, v in views.items()}
    any_view = next(iter(views.values()))
    self.config = any_view.config
    # The name a connection is asked about (`explain`'s `name`): (field,
    # name, fwl's l7 facts), or None.
    self.asked = None

  # -- placement -------------------------------------------------------

  def _place(self, address):
    """("pod", key, node) | ("node", name, name) | ("ip", address,
    None) for an address a packet is addressed to."""
    a = ipaddress.ip_address(address).compressed
    for pod in self.cluster.pods.values():
      if pod.host_network:
        continue
      for x in (pod.ip, pod.ip6):
        if x and ipaddress.ip_address(x).compressed == a:
          return ("pod", pod.key, pod.node)
    for node in self.cluster.nodes.values():
      for x in tuple(node.internal_ips) + tuple(node.internal_ips6):
        if ipaddress.ip_address(x).compressed == a:
          return ("node", node.name, node.name)
    return ("ip", address, None)

  def _frontend_node(self, address):
    """The node a packet from outside the cluster addressed to a
    LoadBalancer address or an externalIP is taken to arrive at: the
    node asked (`local`), else the first by name. Which node the
    network hands such a packet to (the one announcing the address, a
    cloud load balancer's choice) is not in the model, so the question
    is answered for the node it was put to. None for any other
    address."""
    a = ipaddress.ip_address(address).compressed
    for svc in self.cluster.services.values():
      for x in (tuple(svc.lb_ips) + tuple(svc.lb_ips6)
                + tuple(svc.external_ips) + tuple(svc.external_ips6)):
        if ipaddress.ip_address(x).compressed == a:
          if self.local in self.state:
            return self.local
          return min(self.state)
    return None

  # -- one hook ----------------------------------------------------------

  # The identity fd holds each of the node's own devices under
  # (reconcile.py, endpoint_moves): what `pkt.endpoint` reads in their
  # hooks -- a FirewallPolicy's uplink block is guarded by it.
  ZONE_IDENTS = {translate.UPLINK_ZONE: ids.HOST,
                 translate.TUNNEL_ZONE: ids.REMOTE_NODE,
                 translate.WIREGUARD_ZONE: ids.REMOTE_NODE}

  def _hop(self, node, zone, hook, packet, endpoint=None, carried=None,
           tunnel_key=None):
    """Run one hook; the Hop, or None when the node has no such block."""
    st = self.state.get(node)
    if st is None:
      raise ExplainError(f"no policy for node {node}: it is not in the "
                         "cluster this agent sees")
    block = st.blocks.get((zone, hook))
    if block is None:
      return None
    ident = self.ZONE_IDENTS.get(zone)
    addrs = None
    label = zone
    if endpoint is not None:
      pod = self.cluster.pods[endpoint]
      ident = st.view.pod_idents.get(endpoint)
      addrs = tuple(a for a in (pod.ip, pod.ip6) if a)
      label = f"veth of {endpoint}"
    trace = []
    # The state as this packet found it, for asking again with what the
    # datapath may have learned (`_banned_drops`).
    before = ((copy.deepcopy(st.ct), copy.deepcopy(st.nat),
               copy.deepcopy(st.svc)) if st.learned else None)
    res = self.fwl.interpreter.evaluate_full(
      block, packet, conntrack=st.ct, nat=st.nat,
      table_data=st.view.tables, endpoint_ident=ident,
      endpoint_addrs=addrs, services=st.svc, endpoints=st.endpoints,
      carried_ident=carried, tunnel_key=tunnel_key, trace=trace,
      box=self._box(node))
    verdict = {"XDP_PASS": "allow", "XDP_DROP": "drop",
               "XDP_REDIRECT": "redirect"}[res.action.value]
    out = dict(packet)
    for k in _ADDR_KEYS:
      if res.output_packet and k in res.output_packet:
        out[k] = res.output_packet[k]
    hop = Hop(node=node, exact=st.view.exact, zone=zone, hook=hook,
              endpoint=label, packet=_summary(packet), verdict=verdict,
              decided_by=res.decided_by,
              translated=_translations(packet, out, self),
              pod=endpoint, inp=dict(packet), out=out)
    if res.drop_events:
      hop.record = dataclasses.asdict(res.drop_events[0])
    metas = st.rules[(zone, hook)]
    if res.rule is not None and res.rule in metas:
      hop.rule = _rule_meta(metas[res.rule], st)
    hop.checks, hop.why = self._reasons(st, metas, trace)
    self._l7(st, zone, hook, packet, res, hop, metas)
    ban = (verdict != "drop" and before is not None and any(
      "ban" in (metas.get(t["rule"]) or {}).get("learned", ())
      for t in trace if t["kind"] == "rule")
      and self._banned_drops(st, before, block, packet, ident, addrs,
                             carried, tunnel_key))
    hop.learned = _learned_of(metas, trace, ban)
    if hop.learned:
      hop.exact = False
      hop.why.append(_learned_words(hop.learned, self._name(_src(packet))))
    if res.decided_by not in ("rule", "default"):
      hop.why.insert(0, _STAGES.get(res.decided_by, res.decided_by)
                     + _stage_detail(res))
    if res.encap:
      hop.note = (f"encapsulated to node "
                  f"{ipaddress.IPv4Address(res.encap['remote'])} carrying "
                  f"identity {res.encap['ident']}")
      hop.out["_encap"] = res.encap
    if res.carried_ident is not None:
      hop.out["_carried"] = res.carried_ident
    return hop

  def _l7(self, st, zone, hook, packet, res, hop, metas):
    """When the hook holds the connection for f-l7 (`hop.l7`): what it
    decides by the name asked about (`asked`), which the hop's verdict
    becomes, or the rules its answer depends on. f-l7 reads the
    connection's first bytes; the SYN this walks is let through to
    them."""
    zp = st.zps.get((zone, hook))
    if zp is None or getattr(zp, "l7_park", None) is None:
      return
    given = self.asked[2] if self.asked else None
    out = self.fwl.l7_explain.explain(zp, packet, res, st.view.text,
                                      given, st.view.tables)
    if out is None:
      return
    hop.l7 = out
    d = out.get("decision")
    if d is None:
      rules = ", ".join(f"rule {e['rule']} (line {e['line']})"
                        for e in out["depends"]) or "none"
      hop.why.append(f"held for f-l7, which decides it by its name on its "
                     f"first bytes: the rules that read the name here are "
                     f"{rules} (--sni or --host says which decides)")
      return
    field, name = self.asked[0], self.asked[1]
    meta = metas.get(d["rule"] if d["rule"] is not None
                     else self.fwl.drop_abi.RULE_DEFAULT)
    fw = (meta or {}).get("firewall")
    if fw is not None:
      # A FirewallPolicy's rule: named as written there.
      which = (f"FirewallPolicy {fw['policy']}, "
               + ("its default" if fw["index"] == "default"
                  else f"rule {fw['index']}")
               + f" (line {fw['line']}: {' '.join(fw['text'].split())})")
    elif d["rule"] is not None:
      which = f"rule {d['rule']} (line {d['line']}: {d['statement']})"
    else:
      which = f"the block's default (line {d['line']})"
    d["by"] = which
    words = {"deny": "reset", "proxy": "handed to the proxy",
             "allow": "sent on"}[d["verdict"]]
    hop.why.insert(0, f"held for f-l7, which reads {field} {name}: {words} "
                   f"by {which}")
    if d["verdict"] != "deny":
      return
    hop.verdict = "drop"
    hop.decided_by = "l7"
    if meta is not None:
      hop.rule = _rule_meta(meta, st)

  def _banned_drops(self, st, before, block, packet, ident, addrs,
                    carried, tunnel_key):
    """Whether the hook would drop `packet` had the datapath learned
    its addresses: each table a `remember` writes holding what that
    `remember` would write for this packet (its source, as a rule like
    `remember pkt.src_ip in banned` keeps it). `before` is the node's
    (conntrack, NAT, Services) state as the packet found it, copied
    again here: the node's own is never changed."""
    interp = self.fwl.interpreter
    tables = dict(st.view.tables)
    for name, rules in st.learned.items():
      entries = list(tables.get(name, ()))
      for r in rules:
        value = interp._packet_value(r.remember_key.name, packet)
        if value is None:
          continue
        if r.remember_table.family == "ipv6":
          entry = str(ipaddress.IPv6Address(interp._ipv6_to_int(value)))
        else:
          entry = interp._int_to_ipv4(interp._ipv4_to_int(value))
        if entry not in entries:
          entries.append(entry)
      tables[name] = entries
    res = interp.evaluate_full(
      block, dict(packet), conntrack=copy.deepcopy(before[0]),
      nat=copy.deepcopy(before[1]), table_data=tables,
      endpoint_ident=ident, endpoint_addrs=addrs,
      services=copy.deepcopy(before[2]),
      endpoints=st.endpoints, carried_ident=carried, tunnel_key=tunnel_key,
      box=self._box(st.view.name))
    return res.action.value == "XDP_DROP"

  def _box(self, node):
    """The node's own addresses, as fd writes them for `pkt.to_box`:
    its InternalIPs (the model's; the kernel may list more)."""
    n = self.cluster.nodes.get(node)
    if n is None:
      return frozenset()
    return frozenset(ipaddress.ip_address(a) for a in
                     tuple(n.internal_ips) + tuple(n.internal_ips6))

  def _reasons(self, st, metas, trace):
    """(checks, why) from a hook's trace: each rule evaluated, and in
    words why each NetworkPolicy check went as it did."""
    checks, why = [], []
    by_rule = {}
    order = []
    for t in trace:
      if t["kind"] == "rule":
        order.append((t["rule"], t["matched"]))
      else:
        by_rule.setdefault(t["rule"], []).append(t)
    prov = st.prov
    for idx, matched in order:
      m = metas.get(idx, {"text": "?", "line": 0})
      kind, sentence = meaning(m["text"])
      checks.append({"rule": idx, "line": m["line"], "text": m["text"],
                     "matched": matched})
      if "firewall" in m:
        checks[-1]["firewall"] = m["firewall"]
        if matched:
          why.append(_firewall_meaning(m["firewall"]) + ": matched")
        continue
      events = by_rule.get(idx, [])
      if kind in ("egress", "ingress", "ingress_at_sender"):
        text, data = _policy_reason(kind, sentence, events, prov, matched)
        checks[-1]["policy"] = data
        why.append(text)
    return checks, [w for w in why if w]

  # -- routes ------------------------------------------------------------

  def _cross(self, a, b, packet, hops, to_pod=False):
    """From node `a` to node `b`: the tunnel's hooks, or the uplinks'.
    The packet as `b` receives it, its carried identity, and the drop
    when one hook dropped it. `to_pod`: to a pod of `b`'s, which with
    WireGuard goes through the nodes' WireGuard devices: the uplinks
    carry it only encrypted, inside the node's own UDP, which no rule
    of theirs reads as the packet (its envelope is the node's, and a
    hostNetwork pod's rules there leave it alone:
    `translate.hostnet_unless`); the devices' blocks decide it where a
    FirewallPolicy writes them (`translate._wireguard_blocks`: the
    node's own and its hostNetwork pods' packets, at `a`'s @tc_egress,
    and their connections tracked as they arrive at `b`'s
    @tc_ingress)."""
    if self.config.wireguard and to_pod:
      for node, hook in ((a, "tc_egress"), (b, "tc_ingress")):
        h = self._wg_hop(node, hook, packet)
        if h is None:
          continue
        hops.append(h)
        if h.verdict == "drop":
          return h.out, None, h
        packet = h.out
      return packet, None, None
    if self.config.tunnel:
      h = self._hop(a, translate.TUNNEL_ZONE, "tc_egress", packet)
      if h is not None:
        hops.append(h)
        if h.verdict == "drop":
          return h.out, None, h
        encap = h.out.pop("_encap", None)
        # The receiving device's key: the identity carried, from the
        # sending node's address (the outer source).
        key = None
        if encap is not None:
          key = {"remote": int(ipaddress.IPv4Address(
            self.cluster.nodes[a].internal_ips[0])), "ident": encap["ident"]}
        g = self._hop(b, translate.TUNNEL_ZONE, "tc_ingress", h.out,
                      tunnel_key=key)
        if g is not None:
          hops.append(g)
          if g.verdict == "drop":
            return g.out, None, g
          return g.out, g.out.pop("_carried", None), None
      return packet, None, None
    h = self._hop(a, translate.UPLINK_ZONE, "tc_egress", packet)
    if h is not None:
      hops.append(h)
      if h.verdict == "drop":
        return h.out, None, h
      packet = h.out
    g = self._hop(b, translate.UPLINK_ZONE, "tc_ingress", packet)
    if g is not None:
      hops.append(g)
      if g.verdict == "drop":
        return g.out, None, g
      packet = g.out
    return packet, None, None

  def _wg_hop(self, node, hook, packet):
    """The WireGuard device's `hook` on `node`, where its zone has blocks
    of rules (not a handoff's fixed program alone); None otherwise."""
    st = self.state.get(node)
    block = st.blocks.get((translate.WIREGUARD_ZONE, hook)) if st else None
    if block is None or not any(
        e.name == translate.WIREGUARD_ZONE and e.l3_rules
        for e in block.endpoints):
      return None
    return self._hop(node, translate.WIREGUARD_ZONE, hook, packet)

  def _route(self, at, packet, hops, from_wire=False, depth=0):
    """Carry `packet` from node `at` -- past its sender's own hook, or
    arrived there from the wire -- to where it is addressed. The Leg's
    (outcome, detail, final packet)."""
    if from_wire:
      g = self._hop(at, translate.UPLINK_ZONE, "tc_ingress", packet)
      if g is not None:
        hops.append(g)
        if g.verdict == "drop":
          return "dropped", _where(g), g.out
        packet = g.out
    kind, name, node = self._place(_dst(packet))
    carried = None
    if kind == "ip":
      h = self._hop(at, translate.UPLINK_ZONE, "tc_egress", packet)
      if h is not None:
        hops.append(h)
        if h.verdict == "drop":
          return "dropped", _where(h), h.out
        packet = h.out
      return ("leaves", f"leaves node {at} for {_dst(packet)} as "
              f"{_summary(packet)}", packet)
    if node != at:
      if depth:
        return ("leaves", f"sent on to node {node} (not followed)", packet)
      packet, carried, dropped = self._cross(at, node, packet, hops,
                                             to_pod=kind == "pod")
      if dropped is not None:
        return "dropped", _where(dropped), packet
      if self._place(_dst(packet))[0:2] != (kind, name):
        # The receiving node's uplink translated it (a NodePort).
        return self._route(node, packet, hops, depth=depth + 1)
    if kind == "node":
      return ("delivered", f"delivered to node {name}'s own stack", packet)
    h = self._hop(node, self.config.zone, "tc_egress", packet,
                  endpoint=name, carried=carried)
    if h is None:
      return ("delivered", f"delivered to pod {name}", packet)
    hops.append(h)
    if h.verdict == "drop":
      return "dropped", _where(h), h.out
    return ("delivered", f"delivered to pod {name} as {_summary(h.out)}",
            h.out)

  def _leg(self, name, src, packet, arrival=None):
    """One direction from `src` (an End), the packet as it sends it."""
    hops = []
    if src.kind == "pod":
      h = self._hop(src.node, self.config.zone, "tc_ingress", packet,
                    endpoint=src.name)
      if h is None:
        raise ExplainError(f"the policy has no @tc_ingress("
                           f"{self.config.zone})")
      hops.append(h)
      if h.verdict == "drop":
        return Leg(name, hops, "dropped", _where(h), h.out)
      outcome, detail, final = self._route(src.node, h.out, hops)
    elif src.kind == "node":
      outcome, detail, final = self._route(src.node, packet, hops)
    else:
      if arrival is None:
        raise ExplainError(f"{src.address} is outside the cluster and "
                           f"{_dst(packet)} is not a pod or node of it: "
                           "there is no node to arrive at")
      outcome, detail, final = self._route(arrival, packet, hops,
                                           from_wire=True)
    return Leg(name, hops, outcome, detail, final)

  # -- the question ------------------------------------------------------

  def explain(self, src, dst, proto=None, port=None, sport=DEFAULT_SPORT,
              reply=True, name=None):
    """The Report for a packet from End `src` to End `dst`. `name`:
    (field, name) the connection names (`tls.sni` or `http.host`), which
    a hook that holds it for f-l7 decides it by."""
    proto = (proto or dst.proto or "tcp").lower()
    port = port if port is not None else dst.port
    if port is None:
      raise ExplainError("say which port: --to ...:PORT/PROTO")
    if src.kind == "svc":
      raise ExplainError("a Service does not send; explain from one of "
                         "its pods")
    if src.kind == "node" and dst.kind == "svc":
      raise ExplainError(
        "from a node to a Service: the node's own sockets are translated "
        "by fd's cgroup programs as they connect, which explain does not "
        "model; ask for the backend pod")
    if _family_of(src.address) != _family_of(dst.address):
      raise ExplainError(f"{src.address} and {dst.address} are of "
                         "different address families")
    for st in self.state.values():
      st.ct = self.fwl.interpreter.ConntrackTable()
      st.svc = self.fwl.interpreter.ServiceState()
    first = _packet(self.fwl, proto, src.address, dst.address, sport, port,
                    syn=True, ack=False)
    self.asked = None
    if name is not None:
      field, value = name
      facts = (self.fwl.l7_explain.facts(sni=value) if field == "tls.sni"
               else self.fwl.l7_explain.facts(host=value))
      self.asked = (field, value, facts)
    host = self._host_pod(src, first)
    arrival = None
    if src.kind == "ip":
      arrival = (self._place(dst.address)[2]
                 or self._frontend_node(dst.address))
    legs = [self._leg("forward", src, first, arrival)]
    fwd = legs[0]
    if reply and fwd.delivered and fwd.final is not None:
      legs.append(self._reply(src, fwd, dst))
    verdict = ("allowed" if all(g.delivered for g in legs) else
               "dropped" if not fwd.delivered else "reply dropped")
    if len(legs) > 1 and legs[1].delivered:
      expect = dst.address
      got = _src(legs[1].final)
      if ipaddress.ip_address(got) != ipaddress.ip_address(expect) and (
          src.kind == "pod"):
        verdict = "reply misaddressed"
        legs[1].detail += (f"; the sender expects it from {expect}, so "
                           "its socket would not take it")
    rep = Report(src=src, dst=dst, proto=proto, port=port, legs=legs,
                 verdict=verdict, caveats=self.caveats(),
                 nodes={n: {"exact": v.exact, "source": v.source,
                            "policy_id": f"0x{self.state[n].policy_id:08x}"}
                        for n, v in self.views.items()})
    rep.host_pod = host
    rep.headline, rep.depends_on_dns = self.headline(rep)
    return rep

  def _host_pod(self, src, packet):
    """From a hostNetwork pod: its packets carry the cgroup its sockets
    are in (`pkt.cgroup`), as its node's view has it; the Report's
    `host_pod`. None from anything else."""
    if not src.host_pod:
      return None
    view = self.views.get(src.node)
    cid = view.cgroups.get(src.host_pod) if view is not None else None
    if cid is not None:
      packet["cgroups"] = (cid,)
      text = (f"pod {src.host_pod} is on the host network: it sends as "
              f"node {src.node}, from the node's address, its sockets in "
              f"cgroup {cid}, which a FirewallPolicy that selects it "
              f"decides its connections by at the uplink")
    else:
      text = (f"pod {src.host_pod} is on the host network, and node "
              f"{src.node} has no cgroup of it (kubelet makes it as it "
              f"starts the pod): it sends as the node, and no "
              f"FirewallPolicy that selects it decides its connections")
    return {"pod": src.host_pod, "node": src.node, "cgroup": cid,
            "text": text}

  # -- the answer in one line ----------------------------------------------

  def _name(self, address):
    """An address as a person names it: a pod's key, `node NAME`, or
    the address."""
    kind, name, _node = self._place(address)
    return {"pod": name, "node": f"node {name}"}.get(kind, str(address))

  def headline(self, rep):
    """(the verdict in one line, the FQDNPolicy rules it depends on).

    `ALLOWED: ...` with what admitted it; `DROPPED by ...` naming the
    FirewallPolicy rule, or the NetworkPolicies that isolate the pod and
    what none of their rules admits; `DEPENDS on DNS: ...` when an
    FQDNPolicy would admit the packet while the pod holds a DNS answer
    for its destination, which explain cannot see.
    """
    fwd = rep.legs[0]
    if rep.verdict == "allowed":
      return self._allowed_words(rep), []
    if rep.verdict == "reply misaddressed":
      return f"REPLY MISADDRESSED: {rep.legs[1].detail}", []
    leg = fwd if not fwd.delivered else rep.legs[1]
    prefix = "DROPPED" if leg is fwd else "REPLY DROPPED"
    hop = _dropping_hop(leg)
    if hop is None or hop.verdict != "drop":
      return f"{prefix}: {leg.detail}", []
    words, depends = self._drop_words(hop, rep)
    if depends and leg is fwd:
      return words, depends
    return f"{prefix} {words}", []

  def _allowed_words(self, rep):
    fwd = rep.legs[0]
    end = _dst(fwd.final) if fwd.final else rep.dst.address
    if fwd.outcome == "leaves":
      where = (f"leaves the cluster at node {fwd.hops[-1].node}"
               if fwd.hops else "leaves the cluster")
    else:
      kind, name, _node = self._place(end)
      where = ("delivered to " + {"pod": f"pod {name}",
                                  "node": f"node {name}'s own stack"}
               .get(kind, end))
    admitted, isolated = [], False
    for h in fwd.hops:
      for c in h.checks:
        data = c.get("policy") or {}
        isolated = isolated or bool(data.get("isolated"))
        for a in data.get("admitted_by") or ():
          if a not in admitted:
            admitted.append(a)
    if admitted:
      why = "; admitted by " + ", ".join(admitted)
    elif not isolated:
      why = "; no NetworkPolicy isolates either end"
    else:
      why = ""
    both = " both ways" if len(rep.legs) > 1 else ""
    unless = ""
    hop = next((h for g in rep.legs for h in g.hops if h.learned), None)
    if hop is not None:
      learned = [x for g in rep.legs for h in g.hops for x in h.learned]
      names = []
      for x in learned:
        if x["policy"] not in names:
          names.append(x["policy"])
      many = "FirewallPolicies" if len(names) > 1 else "FirewallPolicy"
      unless = (f" unless {self._name(_src(hop.inp or {}))} is "
                f"{_learned_verb(learned)} by {many} {', '.join(names)} "
                "(learned state, not visible to explain)")
    return (f"ALLOWED{both}{unless}: {rep.src.label()} -> "
            f"{rep.dst.label()}{_port_text(rep)}, {where}{why}")

  def _drop_words(self, hop, rep):
    """(`by ...` or `DEPENDS on DNS: ...`, FQDNPolicy rules) for the
    hook that dropped."""
    fw = (hop.rule or {}).get("firewall")
    if fw is not None:
      which = ("its default" if fw["index"] == "default"
               else f"rule {fw['index']}")
      return (f"by FirewallPolicy {fw['policy']}, {which} (line "
              f"{fw['line']}: {' '.join(fw['text'].split())}), "
              f"{hop.where} at {hop.node}", [])
    pol = next((c["policy"] for c in hop.checks
                if c.get("matched") and (c.get("policy") or {})
                .get("isolated")), None)
    if pol is None:
      why = plain_why(hop.why[0] if hop.why else
                      (hop.rule or {}).get("meaning") or hop.decided_by)
      return f"at {hop.node}, {hop.where}: {why}", []
    prov = self.state[hop.node].prov
    egress = pol["check"] == "egress"
    subject = _plain(prov.describe(pol["subject"]))
    missing = pol.get("missing") or {}
    peers = [_plain(prov.describe(p)) for p in missing.get("peers") or ()
             if p in prov.pods]
    packet = hop.out or hop.inp or {}
    address = _dst(packet) if egress else _src(packet)
    peer = ", ".join(peers) or self._name(address)
    proto = {6: "tcp", 17: "udp"}.get(missing.get("proto"), rep.proto)
    port = missing.get("port", packet.get("dst_port"))
    what = f"{proto}/{port}" if port is not None else proto
    # The destination asked for by a DNS name (`--to example.org:80`):
    # only the FQDNPolicy rules allowing that name can admit it.
    asked = _asked_name(rep, address)
    allowed_names = []
    if egress:
      depends = self._fqdn_rules(prov, pol["subject"], proto, port)
      allowed_names = sorted({d["pattern"] for d in depends})
      if asked:
        depends = [d for d in depends if fqdn.covers(d["pattern"], asked)]
        peer = f"{asked} ({address})"
      if depends and not peers and self._outside(address):
        names = sorted({d["pattern"] for d in depends})
        origins = sorted({d["policy"] for d in depends})
        many = "FQDNPolicies" if len(origins) > 1 else "FQDNPolicy"
        where = f"{asked} ({address})" if asked else address
        return (f"DEPENDS on DNS: {subject} may send to {where} on "
                f"{what} only if a DNS answer it holds gives {address} "
                f"for {' or '.join(names)} ({many} {', '.join(origins)}); "
                "explain cannot see the pod's DNS answers and reads it "
                "as dropped", depends)
    names = pol.get("isolated_by") or []
    many = len(names) > 1
    its = "their" if many else "its"
    direction = "egress" if egress else "ingress"
    if any(n.startswith("FQDNPolicy ") for n in names):
      tail = f"{peer} on {what} is allowed by none of {its} rules"
      if asked and allowed_names:
        tail += (f" ({asked} is none of the names "
                 f"{'they allow' if many else 'it allows'} on {what}: "
                 f"{', '.join(allowed_names)})")
    else:
      field = "to:" if egress else "from:"
      tail = f"{peer} on {what} is in none of {its} {field} rules"
    return (f"by {_policy_words(names)} ({direction} of {subject}): "
            f"{tail}", [])

  def _outside(self, address):
    """Whether `address` is outside the cluster: no pod's, node's or
    Service's. Only such an address can be one a DNS name gave."""
    if self._place(address)[0] != "ip":
      return False
    a = ipaddress.ip_address(address)
    return not any(
      ipaddress.ip_address(x) == a
      for svc in self.cluster.services.values()
      for x in tuple(svc.cluster_ips) + tuple(svc.cluster_ips6))

  def _fqdn_rules(self, prov, subject, proto, port):
    """The FQDNPolicy rules that let identity `subject` send `proto`
    to `port` at an address DNS named for one of their patterns."""
    out = []
    for t in prov.fqdn_terms:
      if subject not in prov.members(t.local):
        continue
      if t.proto not in (None, proto):
        continue
      if t.port is not None and (port is None or not (
          t.port <= port <= (t.end_port or t.port))):
        continue
      rule = {"policy": t.origin[0], "rule": t.origin[1],
              "pattern": t.pattern}
      if rule not in out:
        out.append(rule)
    return out

  def _reply(self, src, fwd, dst=None):
    """The answer to the forward leg's packet, back to `src`. From a
    hostNetwork pod (`dst` is one): its answer carries the cgroup its
    socket is in, as its own packets do (the accepted socket is made in
    the listener's cgroup), so the rules that select it decide the
    answer at the uplink as the pod's veth would."""
    got = fwd.final
    back = _packet(self.fwl, got["proto"], _dst(got), _src(got),
                   got["dst_port"], got["src_port"], syn=True, ack=True)
    kind, name, node = self._place(_dst(got))
    if kind == "pod":
      who = End("pod", name, _dst(got), node)
      return self._leg("reply", who, back)
    if kind == "node":
      who = End("node", name, _dst(got), node)
      if dst is not None and dst.host_pod and dst.node == name:
        who = dataclasses.replace(who, host_pod=dst.host_pod)
        self._host_pod(who, back)
      return self._leg("reply", who, back)
    # The far end is outside: the reply arrives where the forward left.
    left = fwd.hops[-1].node if fwd.hops else src.node
    return self._leg("reply", End("ip", _dst(got), _dst(got)), back,
                     arrival=left)

  def caveats(self):
    """What the answer rests on, and where it can differ."""
    out = [
      "The interpreter agrees with the BPF objects by construction: every "
      "fwl corpus case passes the specification, the interpreter and the "
      "BPF object, including which rule decided, and the agent's tests "
      "hold explain to the BPF objects for every NetworkPolicy truth-table "
      "case.",
      "Conntrack, the Services flow maps and NAT start empty: this is the "
      "first packet of a new flow. A connection already open is admitted "
      "as established wherever its first packet was; a ClientIP-affine "
      "client may be held to another backend than the one shown.",
    ]
    if getattr(self.cluster, "firewall_policies", None):
      out.append(
        "A FirewallPolicy's state starts empty: what its rules remembered "
        "(a learned ban), its rate limits' buckets and its counters are "
        "not read from the node. A source banned there now reads as not "
        "banned here.")
    if getattr(self.cluster, "fqdn_policies", None):
      out.append(
        "What DNS has told the pods is not modelled: an address an "
        "FQDNPolicy allows is admitted only while a pod holds an answer "
        "for it, and explain cannot see the answers pods hold. Such a "
        "destination reads as refused unless some NetworkPolicy allows "
        "it by address.")
    exact = sorted(n for n, v in self.views.items() if v.exact)
    modelled = sorted(n for n, v in self.views.items() if not v.exact)
    if exact:
      out.append(f"Exact for {', '.join(exact)}: the running policy and "
                 "the tables as fd holds them, read now; a table write "
                 "after this read is not in it.")
    if modelled:
      numbering = ("identities are cluster-wide" if self.config.tunnel
                   else "identities are numbered by the model, not by "
                   "that node")
      out.append(f"Modelled for {', '.join(modelled)}: what f-agent would "
                 "write there from the same cluster snapshot, not that "
                 f"node's own files; {numbering}.")
    return out

def _rule_meta(meta, st):
  """A rule's entry of `_NodeState.rules`, as a hop names it."""
  m = dict(meta)
  m["meaning"] = (_firewall_meaning(m["firewall"]) if "firewall" in m
                  else meaning(m["text"])[1])
  m["policy_id"] = f"0x{st.policy_id:08x}"
  return m

def _learned_of(metas, trace, ban):
  """The FirewallPolicies whose learned state could change a hook's
  verdict, in the order met: [{"policy", "state"}]. A rule reading a
  learned table counts when `ban` (the hook drops the packet once its
  addresses are learned); a rate-limited rule when its condition
  matched, so that only its bucket decides."""
  out = {}
  for t in trace:
    if t["kind"] != "rule":
      continue
    m = metas.get(t["rule"]) or {}
    if "learned" not in m or "firewall" not in m:
      continue
    states = [x for x in m["learned"]
              if (x == "ban" and ban) or (x == "rate" and t["matched"])]
    if not states:
      continue
    got = out.setdefault(m["firewall"]["policy"], [])
    for x in states:
      if x not in got:
        got.append(x)
  return [{"policy": p, "state": sorted(x)} for p, x in out.items()]

def _learned_verb(learned):
  """`banned`, `rate-limited` or `banned or rate-limited`."""
  states = {s for x in learned for s in x["state"]}
  return " or ".join(w for k, w in (("ban", "banned"),
                                    ("rate", "rate-limited"))
                     if k in states)

def _learned_words(learned, who):
  """A hook's why-line for its learned state."""
  names = ", ".join(x["policy"] for x in learned)
  many = "FirewallPolicies" if len(learned) > 1 else "FirewallPolicy"
  return (f"unless {who} is {_learned_verb(learned)} by {many} {names}: "
          "what the datapath has learned (bans, rate limits' counts) is "
          "not visible to explain, which reads it as empty")

def _firewall_meaning(fw):
  """The words for a FirewallPolicy's rule in the node's policy."""
  which = ("its default" if fw["index"] == "default"
           else f"its rule {fw['index']}")
  return (f"FirewallPolicy {fw['policy']}, {which} (line {fw['line']} of "
          f"its program: {fw['text']})")

_STAGES = {
  "source_check": "the source check refused it: the pod sent from an "
                  "address it was not given",
  "services": "the Services translation decided it",
  "masquerade": "the masquerade decided it",
  "tunnel": "the tunnel decided it",
  "prelude": "not IP: passed before the rules",
  "fallthrough": "no rule matched; the block has no default",
  "function": "the zone's policy function decided it",
}

def _stage_detail(res):
  stats = {**res.service_stats, **res.masq_stats, **res.tunnel_stats}
  if res.guard_drop:
    stats[res.guard_drop] = 1
  return f" ({', '.join(sorted(stats))})" if stats else ""

def _policy_reason(kind, sentence, events, prov, matched):
  """Why one NetworkPolicy check went as it did: (words, data).

  `data`: the check (`kind`), the identity it protects (`subject`),
  whether that is isolated and by which NetworkPolicies, and the
  policy-table entry that admitted the packet with the NetworkPolicy
  rules it came from -- or the key no entry covers.
  """
  data = {"check": kind, "subject": None, "isolated": False,
          "isolated_by": [], "entry": None, "admitted_by": [],
          "missing": None}
  member = next((e for e in events if e["kind"] == "member"), None)
  if member is None:
    return (f"{sentence}: not asked (the packet has no address it reads)",
            data)
  direction = "Egress" if kind == "egress" else "Ingress"
  data["subject"] = member["value"]
  subject = prov.describe(member["value"])
  if not member["hit"] and member["value"] < ids.FIRST_POD:
    return (f"{sentence}: {subject} is not a pod, and no NetworkPolicy "
            "isolates it", data)
  if not member["hit"]:
    return (f"{sentence}: {subject} is not isolated for "
            f"{direction.lower()} (no NetworkPolicy selects it)", data)
  pols = prov.isolating(member["value"], direction) or ["?"]
  data["isolated"] = True
  data["isolated_by"] = pols
  pairs = [e for e in events if e["kind"] == "pair"]
  hit = next((e for e in pairs if e["entry"]), None)
  head = (f"{sentence}: {subject} is isolated for {direction.lower()} by "
          f"{', '.join(pols)}")
  if hit is not None:
    origin = prov.admitting(hit["table"], hit["entry"])
    data["entry"] = f"{hit['table']} {hit['entry']}"
    data["admitted_by"] = origin
    origin = origin or [
      "no NetworkPolicy of this snapshot (an entry not yet removed)"]
    return (f"{head}; admitted by {hit['table']} entry {hit['entry']} "
            f"from {', '.join(origin)}", data)
  peers = []
  for e in pairs:
    if e["peer"] is None:
      continue
    d = prov.describe(e["peer"])
    if d not in peers:
      peers.append(d)
  port = pairs[0]["port"] if pairs else None
  proto = {6: "tcp", 17: "udp"}.get(pairs[0]["proto"], str(
    pairs[0]["proto"])) if pairs else "?"
  what = f"{proto}/{port}" if port is not None else proto
  table = pairs[0]["table"] if pairs else "the policy table"
  verdict = "dropped" if matched else "?"
  if pairs:
    data["missing"] = {"table": table, "local": pairs[0]["local"],
                       "peers": sorted({e["peer"] for e in pairs
                                        if e["peer"] is not None}),
                       "proto": pairs[0]["proto"], "port": port}
  return (f"{head}; no {table} entry admits {', '.join(peers) or 'it'} "
          f"on {what}: {verdict}", data)

def _packet(fwl, proto, src, dst, sport, dport, syn, ack):
  """A decoded packet, as fwl's builders make it."""
  six = _family_of(src) == 6
  fields = {"proto": proto + ("6" if six else ""), "src_ip": src,
            "dst_ip": dst, "src_port": sport, "dst_port": dport}
  if proto == "tcp":
    fields.update(syn=syn, ack=ack)
  return fwl.pkt.build_packet(fields).fields

def _src(p):
  return str(p.get("src_ip6") or p.get("src_ip"))

def _dst(p):
  return str(p.get("dst_ip6") or p.get("dst_ip"))

def _addr_port(addr, port):
  a = str(addr)
  return f"[{a}]:{port}" if ":" in a else f"{a}:{port}"

def _summary(p):
  """`a:p -> b:q/proto`."""
  proto = str(p.get("proto", "")).rstrip("6") or "?"
  return (f"{_addr_port(_src(p), p.get('src_port'))} -> "
          f"{_addr_port(_dst(p), p.get('dst_port'))}/{proto}")

def _translations(before, after, ex):
  """What a hook rewrote, with a backend named."""
  out = []
  for end, ak, pk in (("dst", "dst", "dst_port"), ("src", "src", "src_port")):
    a0 = _dst(before) if ak == "dst" else _src(before)
    a1 = _dst(after) if ak == "dst" else _src(after)
    p0, p1 = before.get(pk), after.get(pk)
    if (a0, p0) == (a1, p1):
      continue
    kind, name, _ = ex._place(a1)
    who = f" ({kind} {name})" if kind != "ip" else ""
    out.append(f"{end} {_addr_port(a0, p0)} -> {_addr_port(a1, p1)}{who}")
  return out

def _plain(desc):
  """A Provenance description without its identity number."""
  return re.sub(r" \[\d+\]$", "", desc)

_IDENT_NUMBER = re.compile(r" \[\d+\]")
_ADMITTED_BY_ENTRY = re.compile(r"admitted by pol_(?:in|eg) entry \S+ from ")
_NO_ENTRY = re.compile(r"no (?:pol_in|pol_eg|the policy table) entry admits ")

def plain_why(text):
  """A why-line in a reader's words: without identity numbers and the
  policy tables' names and entries, which `-v` keeps."""
  text = _IDENT_NUMBER.sub("", text)
  text = _ADMITTED_BY_ENTRY.sub("admitted by ", text)
  return _NO_ENTRY.sub("no NetworkPolicy rule admits ", text)

def _policy_words(names):
  """`NetworkPolicy a/b`, `NetworkPolicies a/b, c/d and FQDNPolicy
  e/f` for Provenance.isolating's list."""
  nps = [n for n in names if not n.startswith("FQDNPolicy ")]
  fqs = [n.split(" ", 1)[1] for n in names if n.startswith("FQDNPolicy ")]
  parts = []
  for one, many, items in (("NetworkPolicy", "NetworkPolicies", nps),
                           ("FQDNPolicy", "FQDNPolicies", fqs)):
    if items:
      parts.append(f"{one if len(items) == 1 else many} "
                   + ", ".join(items))
  return " and ".join(parts) or "a NetworkPolicy"

def _asked_name(rep, address):
  """The DNS name the question gave for `address` (`--to example.org`,
  resolved by explain), lower-case and without a trailing dot; "" when
  the destination was not given by name, or is not `address`."""
  dst = rep.dst
  if dst.kind != "ip" or not dst.name or dst.name == dst.address:
    return ""
  try:
    if ipaddress.ip_address(dst.address) != ipaddress.ip_address(address):
      return ""
  except ValueError:
    return ""
  return dst.name.lower().rstrip(".")

def _port_text(rep):
  return f":{rep.port}/{rep.proto}"

def _where(hop):
  r = hop.rule
  rule = (f", rule {r['index']} (line {r['line']}: {r['text']})" if r
          else f" ({hop.decided_by})")
  return f"dropped at {hop.node} {hop.zone} {hop.hook}{rule}"

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _mark(hop):
  """`exact`, `modelled`, or why neither: learned state."""
  if hop.learned:
    return "not exact: learned state"
  return "exact" if hop.exact else "modelled"

def _leg_line(leg):
  """A leg's outcome in one line, without the rule's text."""
  hop = _dropping_hop(leg) if not leg.delivered else None
  if hop is not None and hop.verdict == "drop":
    return f"{leg.name}: {leg.outcome.upper()} at {hop.node}, {hop.where}"
  return f"{leg.name}: {leg.outcome.upper()} -- {leg.detail}"

# A rule that reads a name: one of the Layer 7 fields (FWL_V04_SPEC.md
# § Layer 7).
_L7_FIELD = re.compile(r"\b(?:tls\.(?:sni|alpn|ech|present)|"
                       r"http\.(?:host|present))\b")

def name_note(views, name, field, report=None):
  """What a name (`--sni` or `--host`) changes on the nodes of this
  answer: `{field, name, read_by: [nodes], held: [hooks], text}`. A
  connection is decided by name only where a hook holds it for f-l7
  (a gateway zone's @xdp block, a pods' veth, a node's uplink for its
  own connections); with `report`, the hooks of its path that hold it
  (`Hop.l7`) are named with what f-l7 decides there, which the
  report's verdict already is. Without a hook that holds it, the name
  changes nothing on the path; the nodes whose policy reads a name are
  named."""
  read_by = sorted(n for n, v in views.items()
                   if _L7_FIELD.search(v.text or ""))
  held = []
  for leg in (report.legs if report is not None else ()):
    for h in leg.hops:
      d = (h.l7 or {}).get("decision")
      if d is not None:
        held.append({"node": h.node, "at": h.where,
                     "verdict": d["verdict"], "rule": d["rule"],
                     "line": d["line"], "statement": d["statement"],
                     "by": d.get("by", "")})
  if held:
    words = {"deny": "reset", "proxy": "handed to the proxy",
             "allow": "sent on"}
    text = "; ".join(
      f"held for f-l7 at {h['node']}, {h['at']}: {field} {name} is "
      f"{words[h['verdict']]} by {h['by']}" for h in held)
  elif not read_by:
    text = (f"no policy on these nodes decides a connection by its name: "
            f"{field} {name} changes nothing here (f decides by name "
            f"where a policy holds a connection for f-l7: a gateway "
            f"zone's @xdp block or an endpoints zone's @tc_ingress)")
  elif report is not None:
    text = (f"the policy of {', '.join(read_by)} reads names, but no hook "
            f"on this path holds this connection for f-l7: {field} "
            f"{name} changes nothing on it")
  else:
    text = (f"the policy of {', '.join(read_by)} reads names; this answer "
            f"is the connection's opening, before f-l7 reads {field} "
            f"{name}, and does not say what f-l7 decides")
  return {"field": field, "name": name, "read_by": read_by, "held": held,
          "text": text}

def format_report(rep, verbose=False):
  """The report as text: the headline, then one hook to a block. With
  `verbose` each hook's packet and rule, the nodes, and what the answer
  rests on."""
  lines = [rep.headline or f"verdict: {rep.verdict.upper()}",
           f"{rep.src.label()} ({rep.src.address}) -> {rep.dst.label()} "
           f"({_addr_port(rep.dst.address, rep.port)}/{rep.proto})", ""]
  if rep.name:
    lines.insert(2, f"name: {rep.name['text']}")
  if rep.host_pod:
    lines.insert(2, f"hostNetwork: {rep.host_pod['text']}")
  if rep.dst.resolved:
    lines.insert(2, f"({rep.dst.resolved})")
  if not verbose:
    for leg in rep.legs:
      lines.append(_leg_line(leg))
      for i, h in enumerate(leg.hops, 1):
        lines.append(f"  {i}. {h.node}, {h.where} [{_mark(h)}]: "
                     f"{h.verdict}")
        for t in h.translated:
          lines.append(f"       translated: {t}")
        for w in h.why:
          lines.append(f"       - {plain_why(w)}")
      lines.append("")
    lines.append("-v: each hook's packet and rule, and what this answer "
                 "rests on")
    return "\n".join(lines)
  lines[2:2] = [f"verdict: {rep.verdict.upper()}"]
  for leg in rep.legs:
    lines.append(f"{leg.name}: {leg.outcome.upper()} -- {leg.detail}")
    for i, h in enumerate(leg.hops, 1):
      lines.append(f"  {i}. {h.node} {h.zone} {h.hook} ({h.where}) "
                   f"[{_mark(h)}]")
      lines.append(f"       {h.packet}")
      for t in h.translated:
        lines.append(f"       translated: {t}")
      if h.rule:
        r = h.rule
        lines.append(f"       {h.verdict}: rule {r['index']}, line "
                     f"{r['line']}: {r['text']}")
        lines.append(f"         = {r['meaning']}")
      else:
        lines.append(f"       {h.verdict} ({h.decided_by})")
      for w in h.why:
        lines.append(f"       - {w}")
      if h.note:
        lines.append(f"       ({h.note})")
    lines.append("")
  lines.append("nodes:")
  for n, d in sorted(rep.nodes.items()):
    lines.append(f"  {n}: {'exact' if d['exact'] else 'modelled'}, "
                 f"policy {d['policy_id']} -- {d['source']}")
  lines.append("")
  lines.append("what this rests on:")
  for c in rep.caveats:
    lines.append(f"  * {c}")
  return "\n".join(lines)

# ---------------------------------------------------------------------------
# The command, inside the agent's container
# ---------------------------------------------------------------------------

def running_source(compiled_dir, state_dir):
  """(bundle version, manifest, policy text) of the bundle fd runs:
  `<compiled_dir>/current`, its text where the manifest says it was
  compiled from, else where the agent wrote it. OSError / ValueError
  when there is none."""
  current = os.path.join(compiled_dir, "current")
  with open(os.path.join(current, "manifest.json"), encoding="utf-8") as fh:
    manifest = json.load(fh)
  source = (manifest.get("policy_source") or {}).get("path")
  version = os.path.basename(os.path.realpath(current))
  if not source or not os.path.exists(source):
    source = os.path.join(state_dir, "policy", f"{version}.fw")
  with open(source, encoding="utf-8") as fh:
    return version, manifest, fh.read()

def read_local_view(config, compiled_dir, state_dir, record_dir=None,
                    fd=None):
  """This node, exact: the running bundle's policy text and fd's table
  files, as they are now; the pods' identities as fd attached them
  (`fd`, an fdctl client), else as the ipcache has their addresses."""
  version, manifest, text = running_source(compiled_dir, state_dir)
  roles = {}
  try:
    with open(os.path.join(state_dir, "loaded.json"),
              encoding="utf-8") as fh:
      roles = dict(json.load(fh).get("roles") or {})
  except (OSError, ValueError):
    pass
  raw = {}
  for name, t in (manifest.get("tables") or {}).items():
    entries = []
    try:
      with open(t["source"], encoding="utf-8") as fh:
        for line in fh:
          line = line.split("#", 1)[0].strip()
          if line:
            entries.append(" ".join(line.split()))
    except (OSError, KeyError, TypeError):
      # A learned table has no file: what its rules wrote is the map's.
      pass
    raw[name] = entries
  tables = table_data(raw, roles)
  idents = _attached_idents(fd, record_dir)
  return NodeView(name=config.node_name, config=config, text=text,
                  tables=tables, pod_idents=idents, exact=True,
                  source=f"exact: bundle {version}, tables read from fd's "
                  "files now")

def _attached_idents(fd, record_dir):
  """pod key -> identity, as fd attached each local pod's veth."""
  if fd is None or not record_dir:
    return {}
  from f_agent import reconcile  # noqa: PLC0415
  try:
    rows = fd.endpoint_list().get("endpoints") or []
  except Exception:  # noqa: BLE001 - fd absent: the ipcache stands in
    return {}
  records = reconcile.read_records(record_dir)
  by_if = {r.get("hostInterface"): f"{r.get('namespace')}/{r.get('pod')}"
           for r in records.values() if r.get("pod")}
  out = {}
  for row in rows:
    key = by_if.get(row.get("endpoint"))
    if key and row.get("ident"):
      out[key] = int(row["ident"])
  return out

def _fill_idents(view, cluster):
  """Local pods fd did not name get their identity from the ipcache."""
  by_addr = {}
  for e in (list(view.tables.get("ipcache", ()))
            + list(view.tables.get("ipcache6", ()))):
    k, _, v = str(e).replace(" ", "=").partition("=")
    try:
      net = ipaddress.ip_network(k, strict=False)
    except ValueError:
      continue
    # A range (`cluster`, translate.onward_ranges) names no pod.
    if net.prefixlen == net.max_prefixlen:
      by_addr[net.network_address.compressed] = int(v)
  for pod in cluster.pods.values():
    if pod.node != view.name or pod.key in view.pod_idents:
      continue
    for a in (pod.ip, pod.ip6):
      if a and ipaddress.ip_address(a).compressed in by_addr:
        view.pod_idents[pod.key] = by_addr[ipaddress.ip_address(a)
                                           .compressed]
        break

def config_from_args(args):
  """translate.Config from the agent's own options (agent.main's)."""
  from f_agent import agent  # noqa: PLC0415
  config_dir = getattr(args, "config_dir", None)
  return translate.Config(
    l7=bool(config_dir) and agent.l7_enabled(config_dir),
    node_name=args.node_name, table_dir=args.table_dir, zone=args.zone,
    deliver=args.deliver, nodeports=args.nodeports,
    nodeport_mode=getattr(args, "nodeport_mode", "snat"),
    nodeport_acceleration=getattr(args, "nodeport_acceleration", "off"),
    masquerade=args.masquerade,
    masquerade6=(None if args.masquerade6 == ""
                 else args.masquerade6 == "1"),
    routing=args.routing, sockets=args.socket_lb, ipv6=args.ipv6,
    encryption=getattr(args, "encryption", "none"),
    wireguard_port=getattr(args, "wireguard_port",
                           translate.Config.wireguard_port),
    drop_events=args.drop_events, services_max=args.services_max,
    ipv6_api=":" in os.environ.get("KUBERNETES_SERVICE_HOST", ""),
    cluster_cidrs=tuple(c.strip() for c in args.cluster_cidrs.split(",")
                        if c.strip()))

def list_cluster(client):
  """The cluster, listed once (no watch)."""
  from f_agent import agent  # noqa: PLC0415
  from f_agent import kube  # noqa: PLC0415
  store = agent.Store()
  for kind, path, _f, _a in agent.RESOURCES:
    try:
      items, _ = kube.Informer(client, path, kind, store.apply).list_all()
    except kube.ApiError as exc:
      # A CRD that is not installed: none of it.
      if kind not in agent.OPTIONAL or exc.status != 404:
        raise
      items = []
    store.apply(("sync", kind, items))
  return store.snapshot()

def firewall_record(state_dir):
  """The last version of each FirewallPolicy that passed on this node,
  as its agent recorded them (`firewall.json` in its state directory);
  {} when there is no record."""
  return firewall.recorded(os.path.join(state_dir, "firewall.json"))

def default_firewall_record():
  """`firewall_record` of the agent's default state directory."""
  from f_agent import agent  # noqa: PLC0415
  return firewall_record(agent.build_parser().parse_args([]).state_dir)

def gather(args, out_err=sys.stderr):
  """(cluster, views) for the command, from the API and this node."""
  from f_agent import agent  # noqa: PLC0415
  from f_agent import fdctl  # noqa: PLC0415
  from f_agent import kube  # noqa: PLC0415
  aargs = agent.build_parser().parse_args([])
  config = config_from_args(aargs)
  addrs = agent.api_addresses(aargs)
  client = kube.Client.in_cluster(*addrs[0], fallbacks=addrs[1:])
  cluster = list_cluster(client)
  local = None
  if config.node_name and not args.model_only:
    try:
      local = read_local_view(config, aargs.compiled_dir, aargs.state_dir,
                              aargs.record_dir,
                              fdctl.FdClient(aargs.fd_socket))
      _fill_idents(local, cluster)
      # The hostNetwork pods' cgroups as the node's root cgroup has
      # them now, which its tables may not hold yet.
      local.cgroups = node_cgroups(
        cluster, local.name,
        cgroups.Lookup(getattr(aargs, "cgroup_root", cgroups.ROOT)).id_of)
    except (OSError, ValueError) as exc:
      print(f"f-agent explain: this node's running policy cannot be read "
            f"({exc}); every node is modelled", file=out_err)
  # With a tunnel the numbering is cluster-wide: this node's own copy of
  # it numbers the model of every other node (read only, never saved).
  shared = (ids.Allocator(os.path.join(aargs.state_dir, "identities.json"))
            if config.tunnel else None)
  # The other nodes' agents keep the last version of a FirewallPolicy
  # that passed while its current one fails, as this node's does: its
  # record stands for theirs.
  fw = firewall.resolve_for_model(
    cluster, firewall_record(aargs.state_dir)).in_force()
  views = model_views(cluster, config,
                      None if shared is None else (lambda _node: shared),
                      firewall_policies=fw)
  if local is not None:
    views[local.name] = local
  return cluster, views

def build_parser():
  """`f-agent explain`'s command line."""
  ap = argparse.ArgumentParser(
    prog="f-agent explain",
    description="What happens to a packet, and why, without sending it: "
    "fwl's interpreter over every hook it would meet, against this "
    "node's running policy and tables (and a model of the other nodes'). "
    "From your machine: kubectl f explain --from ... --to ..., which "
    "runs this on the source's node. Without kubectl f, in the agent's "
    "container: kubectl -n kube-system exec <f pod> -c agent -- f-agent "
    "explain ...")
  ap.add_argument("--from", dest="src", nargs="+", required=True,
                  metavar="WHO",
                  help="pod NS/NAME | node NAME | ADDRESS")
  ap.add_argument("--to", dest="dst", nargs="+", required=True,
                  metavar="WHAT",
                  help="pod NS/NAME:PORT/PROTO | svc NS/NAME:PORT/PROTO | "
                  "node NAME:PORT/PROTO | ADDRESS:PORT/PROTO | "
                  "HOSTNAME:PORT/PROTO (resolved on the node)")
  ap.add_argument("--sport", type=int, default=DEFAULT_SPORT,
                  help=f"the source port (default {DEFAULT_SPORT})")
  ap.add_argument("--family", type=int, choices=(4, 6), default=None,
                  help="a pod's or node's address of this family")
  ap.add_argument("--no-reply", action="store_true",
                  help="the forward direction only")
  ap.add_argument("--json", action="store_true", help="JSON output")
  ap.add_argument("-v", "--verbose", action="store_true",
                  help="each hook's packet and rule, the nodes, and what "
                  "the answer rests on")
  ap.add_argument("--model-only", action="store_true",
                  help="model this node too, rather than read it")
  name = ap.add_mutually_exclusive_group()
  name.add_argument("--sni", default=None, metavar="NAME",
                    help="the server name the client's TLS ClientHello "
                    "carries: says whether a policy on the path decides "
                    "by it")
  name.add_argument("--host", default=None, metavar="NAME",
                    help="the Host of the client's first HTTP request, "
                    "as --sni")
  return ap

def _asked(args):
  """(field, name) of `--sni` / `--host`, or None."""
  if args.sni:
    return ("tls.sni", args.sni)
  if args.host:
    return ("http.host", args.host)
  return None

def cli(argv=None, out=sys.stdout, err=sys.stderr, gather_fn=gather,
        fwl=None, resolver=lookup):
  """`f-agent explain`."""
  args = build_parser().parse_args(argv)
  try:
    cluster, views = gather_fn(args)
    if not views:
      raise ExplainError("the cluster has no nodes")
    family = args.family
    src = resolve(cluster, args.src, family)
    if family is None and src.kind == "ip":
      family = _family_of(src.address)
    local = next((n for n, v in views.items() if v.exact), None)
    dst = resolve(cluster, args.dst, family or (
      _family_of(src.address) if src.kind != "svc" else None),
      names=True, resolver=resolver,
      where=f"by node {local}'s resolver" if local else "here")
    asked = _asked(args)
    report = Explainer(cluster, views, fwl, local=local).explain(
      src, dst, sport=args.sport, reply=not args.no_reply, name=asked)
    if asked is not None:
      report.name = name_note(views, asked[1], asked[0], report)
  except ExplainError as exc:
    print(f"f-agent explain: {exc}", file=err)
    return 2
  if args.json:
    print(json.dumps(report.to_json(), indent=2, sort_keys=True), file=out)
  else:
    print(format_report(report, args.verbose), file=out)
  return 0 if report.verdict == "allowed" else 1

# ---------------------------------------------------------------------------
# f-agent simulate: the same walk, with the policies proposed
# ---------------------------------------------------------------------------

def _dropping_hop(leg):
  return next((h for h in reversed(leg.hops) if h.verdict == "drop"),
              leg.hops[-1] if leg.hops else None)

def decided(report):
  """Which policy decided: for each leg that did not get through, the
  FirewallPolicy rule or the NetworkPolicy check that stopped it (or
  the stage before the rules); for a connection that got through, the
  NetworkPolicy rules that admitted it."""
  out = []
  for leg in report.legs:
    if leg.delivered:
      continue
    entry = {"leg": leg.name, "outcome": leg.outcome}
    hop = _dropping_hop(leg)
    if hop is None:
      entry.update(by="route", detail=leg.detail)
      out.append(entry)
      continue
    entry.update(node=hop.node, hook=f"{hop.zone} {hop.hook}",
                 at=hop.where)
    fw = (hop.rule or {}).get("firewall")
    pol = next((c["policy"] for c in hop.checks
                if c.get("matched") and c.get("policy")), None)
    if fw is not None:
      entry.update(by="FirewallPolicy", policy=fw["policy"],
                   rule=fw["index"], line=fw["line"], text=fw["text"])
    elif pol is not None:
      entry.update(by="NetworkPolicy", check=pol["check"],
                   isolated_by=pol["isolated_by"], missing=pol["missing"])
    else:
      entry.update(by=hop.decided_by,
                   detail=(hop.rule or {}).get("meaning")
                   or (hop.why[0] if hop.why else leg.detail))
    out.append(entry)
  if not out:
    admitted = []
    for leg in report.legs:
      for h in leg.hops:
        for c in h.checks:
          for a in (c.get("policy") or {}).get("admitted_by") or ():
            if a not in admitted:
              admitted.append(a)
    out.append({"leg": "both", "outcome": "allowed", "by": "admitted",
                "admitted_by": admitted})
  return out

def format_decided(entries):
  """`decided` for a person, one line each."""
  lines = []
  for e in entries:
    where = (f" at {e['node']}, {e.get('at') or e['hook']}"
             if e.get("node") else "")
    if e["by"] == "FirewallPolicy":
      which = ("its default" if e["rule"] == "default"
               else f"its rule {e['rule']}")
      lines.append(f"{e['leg']}: decided by FirewallPolicy {e['policy']}, "
                   f"{which} (line {e['line']}: {e['text']}){where}")
    elif e["by"] == "NetworkPolicy":
      by = ", ".join(e["isolated_by"]) or "?"
      lines.append(f"{e['leg']}: decided by NetworkPolicy ({e['check']} "
                   f"check{where}): isolated by {by}, and none of their "
                   "rules admits it")
    elif e["by"] == "admitted":
      if e["admitted_by"]:
        lines.append("allowed: no FirewallPolicy dropped it; admitted by "
                     + ", ".join(e["admitted_by"]))
      else:
        lines.append("allowed: no FirewallPolicy dropped it, and no "
                     "NetworkPolicy isolates either end")
    else:
      lines.append(f"{e['leg']}: decided by {e['by']}{where}: "
                   f"{e.get('detail')}")
  return "\n".join(lines)

def _firewall_states(res, names=None):
  """{name: what the agent would do with it} for `names` (all when
  None)."""
  out = {}
  for name, st in sorted(res.status.items()):
    if names is not None and name not in names:
      continue
    out[name] = {"state": st.state, "reason": st.reason,
                 "tests": list(st.tests)}
  return out

def format_states(states):
  """The FirewallPolicies' states for a person."""
  lines = []
  for name, st in states.items():
    if st["state"] == "enforced":
      passed, total = st["tests"]
      lines.append(f"FirewallPolicy {name}: in force ({passed} of {total} "
                   "of its tests pass)")
    elif st["state"] == "previous":
      lines.append(f"FirewallPolicy {name}: REFUSED, the version in force "
                   f"stays: {st['reason']}")
    else:
      lines.append(f"FirewallPolicy {name}: REFUSED, not in force: "
                   f"{st['reason']}")
  return "\n".join(lines)

def simulate_parser():
  """`f-agent simulate`'s command line: explain's, and the proposal."""
  ap = build_parser()
  ap.prog = "f-agent simulate"
  ap.description = (
    "What would happen to a packet, and which policy would decide, with "
    "the cluster's policies as they are or with FirewallPolicies "
    "proposed (--policy) or removed (--without): fwl's interpreter over "
    "every hook, no packet sent. A proposed policy is checked first, as "
    "the agent checks it; one that fails is reported, and the answer is "
    "what the nodes would then enforce.")
  ap.add_argument("--policy", action="append", default=[],
                  metavar="FILE",
                  help="a YAML or JSON file of FirewallPolicies to add or "
                  "replace (repeatable; - is standard input)")
  ap.add_argument("--without", action="append", default=[],
                  metavar="NAME",
                  help="a FirewallPolicy to leave out (repeatable)")
  return ap

def simulate_cli(argv=None, out=None, err=None, gather_fn=gather,
                 fwl=None, stdin=None, record_fn=default_firewall_record,
                 resolver=lookup):
  """`f-agent simulate`: 0 allowed, 1 not, 2 cannot answer.
  `record_fn()`: the last version of each FirewallPolicy that passed,
  as this node's agent recorded them (`firewall_record`)."""
  out, err = out or sys.stdout, err or sys.stderr
  stdin = stdin or sys.stdin
  args = simulate_parser().parse_args(argv)
  proposals = []
  for f in args.policy:
    try:
      text = stdin.read() if f == "-" else open(f, encoding="utf-8").read()
      proposals += firewall.load_documents(text)
    except (OSError, ValueError) as exc:
      print(f"f-agent simulate: {f}: {exc}", file=err)
      return 2
  if args.policy and not proposals:
    print("f-agent simulate: no FirewallPolicy in "
          + ", ".join(args.policy), file=err)
    return 2
  changed = bool(proposals or args.without)
  if changed:
    # The nodes' running policies are not the proposal's: model them all.
    args.model_only = True
  try:
    cluster, views = gather_fn(args)
    if not views:
      raise ExplainError("the cluster has no nodes")
    # What the agents have in force now -- the last version of each
    # policy that passed, which may not be the cluster's current one:
    # a proposal refused leaves that.
    reg = firewall.Registry()
    reg.good = dict(record_fn())
    reg.resolve(cluster)
    touched = None
    if changed:
      cluster = dataclasses.replace(
        cluster, firewall_policies=dict(cluster.firewall_policies))
      touched = set()
      for obj in proposals:
        p = firewall.FirewallPolicy.from_api(obj)
        cluster.firewall_policies[p.name] = p
        touched.add(p.name)
      for name in args.without:
        if cluster.firewall_policies.pop(name, None) is None:
          raise ExplainError(f"no FirewallPolicy {name} to leave out")
    res = reg.resolve(cluster)
    if changed:
      config = next(iter(views.values())).config
      views = model_views(cluster, config,
                          firewall_policies=res.in_force())
    family = args.family
    src = resolve(cluster, args.src, family)
    if family is None and src.kind == "ip":
      family = _family_of(src.address)
    local = next((n for n, v in views.items() if v.exact), None)
    dst = resolve(cluster, args.dst, family or (
      _family_of(src.address) if src.kind != "svc" else None),
      names=True, resolver=resolver,
      where=f"by node {local}'s resolver" if local else "here")
    asked = _asked(args)
    report = Explainer(cluster, views, fwl, local=local).explain(
      src, dst, sport=args.sport, reply=not args.no_reply, name=asked)
    if asked is not None:
      report.name = name_note(views, asked[1], asked[0], report)
  except ExplainError as exc:
    print(f"f-agent simulate: {exc}", file=err)
    return 2
  states = _firewall_states(res, touched)
  why = decided(report)
  if args.json:
    print(json.dumps({"report": report.to_json(), "decided": why,
                      "firewall": states, "proposed": sorted(touched or ()),
                      "without": list(args.without)},
                     indent=2, sort_keys=True), file=out)
  else:
    if states:
      print(format_states(states), file=out)
    for name in args.without:
      print(f"FirewallPolicy {name}: left out", file=out)
    print(format_decided(why), file=out)
    print("", file=out)
    print(format_report(report, args.verbose), file=out)
  return 0 if report.verdict == "allowed" else 1
