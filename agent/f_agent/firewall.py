"""FirewallPolicy: FWL as cluster policy, with its own tests.

docs/kubernetes.md § "FirewallPolicy: policy written in FWL". A
cluster-scoped resource of f's own whose body is an FWL program:

    apiVersion: f.einheit.dev/v1alpha1
    kind: FirewallPolicy
    metadata: {name: shop-ssh-guard}
    spec:
      namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop}}
      podSelector: {matchLabels: {app: sshd}}
      policy: |
        table banned { kind = ipv4  max = 65536  ttl = 3600 }
        endpoints pods
        @tc_egress(pods)
        drop if pkt.src_ip in banned
        remember pkt.src_ip in banned if pkt.proto == tcp and ...
      tests:
        - name: the eleventh SYN in a second is banned
          hook: tc_egress
          sequence: [...]

**The program is a whole FWL unit**, so `fwl check` compiles it and
`fwl test` runs `.pkt` cases against it as they are: its `tests` are
`.pkt` cases without `source_fw`. It names at most two endpoints zones,
`pods` (the selected pods' veths: `@tc_ingress` is what a pod sends,
`@tc_egress` what is delivered to it) and `uplink` (the node's uplink:
`@tc_ingress` from the wire, `@tc_egress` to it), with Tier 1 rules
only, and the tables it declares: learned (`ttl`, written by its own
`remember`) or fed (`source`, whose entries are the spec's `tables`).

**How it composes** (`Embedded.lines`). Each block's rules are put at
the top of the same hook of the node's policy, before the
NetworkPolicy checks and before conntrack admits an established flow,
guarded by the policy's selector (`pkt.endpoint in <prefix>`: the
selected pods' identities, and the node's own for its uplink). A
FirewallPolicy only ever takes traffic away: its `drop` drops; its
`allow` -- and falling off its end -- means "this policy has no
objection", and the packet goes on to the next FirewallPolicy (in
order of name) and then to NetworkPolicy and FQDNPolicy, which decide
as they would without it. So `allow if A` becomes `not (A)` in every
later rule of the block, which is why an allow's condition must read
the same at every later rule: no `rate_limit`, no `count(...)`, no
table a later `remember` writes (`_check_allow`).

**Validated before it is in force** (`check`): the spec's shape, the
program compiled by fwl's analyzer, what the node can embed, and its
own tests through fwl's specification and interpreter oracles (`fwl
test` without the BPF oracle). A policy that fails is not put in force;
the version that last passed stays (`Registry`), and the agent says so
(`Health`: an Event on the FirewallPolicy, `f_agent_firewall_policies`,
`/status`). `f-agent firewall test` and `kubectl f policy test` run the
same check offline, with the BPF oracle where the kernel allows it.

Every name a policy declares -- its tables and counters -- is
prefixed with the policy's own (`prefix_for`), so two policies never
share state, and a ban survives any other policy's change: a learned
table keeps its name, and fd adopts it across a reload.

**Rules by name** (docs/kubernetes.md, "Dropping by name"). A rule of
`@tc_ingress(pods)` may read a Layer 7 field (`tls.sni`, `http.host`,
...): a drop of what the selected pods send, decided once per
connection by f-l7 on its first bytes. Such a block's rules from its
first rule by name on (its tail) are all drops by name; each becomes a
rule of the node's L7 section, at the end of the pods' @tc_ingress
after every per-packet check (fwl's rule 5: what follows the first L7
rule reads only what f-l7 reads). Its selector there is the selected
pods' addresses on the node, in tables f-l7 alone reads (`l7_only`,
`<prefix>_l7src`, `<prefix>_l7src6`), so a policy by name costs the
hook no map; an allow above the tail is carried into it as `not (A)`
when f-l7 can read A, and left out when A says `and not l7` (it never
exempts a held connection). `l7` in the policy's own rules is its own
hold predicate, written out. Beside an FQDNPolicy's `tls` the tails go
before its sets of names at the same park, and what the sender's policy
admits otherwise after them, which the park reads for f-l7 (fwl's rule
10, the datapath tail; `translate._sni_lines`). A node without Layer 7
leaves the tails out and says so (`translate.Plan.firewall_partial`,
`Health`): the rest of the policy is in force, its drops by name are
not. A block of `@tc_egress(uplink)` may end in drops by name too: the
node's own connections (its processes, hostNetwork pods), every one of
them, held at the uplink's egress (fwl's park for the box's own
sockets); its tail goes at the end of the node's uplink @tc_egress with
no selector, the nodeSelector picking the nodes. A pods block by name
that selects a hostNetwork pod on the node decides that pod's
connections there too (`Embedded.hostnet_lines`): such a pod crosses no
veth, and its sockets are the node's, so its drops by name go at the
end of the uplink's @tc_egress as well, selecting the pod by the cgroup
kubelet made for it (fwl's `pkt.cgroup in`, a table of the pod's cgroup
ids, `<prefix>_cg`, which the agent finds under the node's root cgroup:
cgroups.py). Its rules above the first rule by name, and its `default
drop`, decide the pod's packets there too
(`Embedded.hostnet_packet_lines`): each as the veth reads it, the
cgroup table where the veth reads the selector. Where the node cannot
(cgroup v1, the pod's cgroup not there yet, no uplink), or a rule
cannot mean for the pod what it means at a veth (it reads the sender's
address, the node's for such a pod: `Embedded.hostnet_unreadable`; a
@tc_egress(pods) block, what is delivered), it says so, `PARTIAL`
(`translate._hostnet`).

**Handing connections to a proxy** (docs/kubernetes.md, "Handing
connections to a proxy"). The tail may also say `proxy to <upstream>`,
reading the protocol, the destination (its ports and addresses) and
the name (`_check_proxy_rule`): the selected pods' connections its
destination part takes are terminated on the node by f-l7, which hands
those whose name the rule takes to the upstream with a PROXY v2 header
(the pod's address, the original destination, the name), resets what
a drop by name above it drops, and has fwd connect the rest onward
from the node's address. The upstreams are the spec's
(`spec.upstreams`: an address, or a Service the agent resolves to its
ClusterIP), declared in the node's text under the policy's prefix; the
program declares none. The selected pods' addresses are then tables
the datapath reads too (not `l7_only`): it decides at the SYN which
connections are terminated (fwl's rule 9 at an endpoints zone: the
rule's packet part, an allow above it carried in as `not (A)`). A node
that cannot hand them over fails closed and says so (`Health`,
`PARTIAL`): without Layer 7 the head drops what the rule's packet part
takes, its name unread (`packet_tokens`); with it, an upstream that
does not resolve, or a pods' program past the verifier's 64 maps, has
f-l7 reset them (`translate._proxy_modes`).
"""

import argparse
import dataclasses
import hashlib
import ipaddress
import json
import logging
import os
import pathlib
import re
import sys
import tempfile

from f_agent import events
from f_agent import labels

LOG = logging.getLogger("f-agent.firewall")

GROUP = "f.einheit.dev"
VERSION = "v1alpha1"
KIND = "FirewallPolicy"
PLURAL = "firewallpolicies"
API_PATH = f"/apis/{GROUP}/{VERSION}/{PLURAL}"

# The endpoints zones a policy may name: the pods' veths and the node's
# uplink, as the agent's own policy names them (translate.py).
POD_ZONE = "pods"
HOST_ZONE = "uplink"
ZONES = (POD_ZONE, HOST_ZONE)
HOOKS = ("tc_ingress", "tc_egress")

# Table kinds a policy may declare. A learned table is written by its
# own `remember`; a fed one holds the spec's `tables` entries, written
# by the agent as fd's runtime writes (no compile when they change).
LEARNED_KINDS = ("ipv4", "ipv6")
FED_KINDS = ("cidr4", "cidr6", "ipv4", "ipv6", "port", "fqdn")
# A fed table of names (`tls.sni in <table>`): each entry a name, `*.`
# and a name, or `*`, as fwl's fqdn kind takes them, written with the
# one class every entry has (a rule by name reads membership alone).
NAMES_KIND = "fqdn"
NAME_CLASS = 1
# The tables f-l7 alone reads that hold the selected pods' addresses on
# a node, for the policy's rules by name.
L7_SRC = "l7src"
L7_SRC6 = "l7src6"
# The table of the cgroups of the hostNetwork pods it selects on a
# node, which the uplink's @tc_egress reads (fwl's `pkt.cgroup in`).
L7_CGROUP = "cg"
# Where rules by name may stand: the park sits at the pods' @tc_ingress,
# what a selected pod sends.
L7_BLOCK = (POD_ZONE, "tc_ingress")
# ... and at the uplink's @tc_egress, what the node's own sockets send
# out of it (its processes and hostNetwork pods): decided by name there
# for every one of them, on the nodes the policy's nodeSelector picks.
L7_NODE_BLOCK = (HOST_ZONE, "tc_egress")
L7_BLOCKS = (L7_BLOCK, L7_NODE_BLOCK)
# The address a Service upstream is checked with (TEST-NET-1): the
# policy's own check and tests run before the agent resolves it.
UPSTREAM_PLACEHOLDER = "192.0.2.1"
# The packet fields a FirewallPolicy's `proxy to` may read besides the
# name (`tls.*`, `http.*`): the agent selects the pods, so not the
# source.
PROXY_FIELDS = ("pkt.proto", "pkt.dst_port", "pkt.dst_ip", "pkt.dst_ip6")

# Tokens a policy may not use, and why (the node's policy owns them).
_REFUSED = {
  "GEOIP": "geoip() is not available to a FirewallPolicy: the agent's "
           "bundle has no GeoIP database",
  "IDENT": "ident() reads the agent's identity tables, which are not a "
           "FirewallPolicy's to read; select pods with the selectors",
  "ENDPOINT_FIELD": "pkt.endpoint is the agent's identity numbering; "
                    "select pods with the selectors",
  "ZONE_FIELD": "pkt.zone is refused: a block already is one zone",
  "OBSERVE": "observe is refused: what the pods learn from DNS is "
             "FQDNPolicy's",
  "REDIRECT": "redirect is refused: delivery is the agent's",
  "MASQUERADE": "masquerade is refused: the uplink's translations are "
                "the agent's",
  "SNAT": "snat is refused: NAT is not a rule action at a tc hook",
  "DNAT": "dnat is refused: NAT is not a rule action at a tc hook",
  "DEF": "a def (Tier 2 or a helper) is refused: a FirewallPolicy is "
         "a list of rules (Tier 1)",
  "CHAIN": "chain is refused: the node's policy is split by the compiler",
  "ZONE": "a listed zone is refused: name `endpoints pods` or "
          "`endpoints uplink`",
  "UPSTREAM": "an upstream is declared in spec.upstreams (an address or "
              "a Service, and its port), not in the program",
  "CGROUP_FIELD": "pkt.cgroup is the agent's (a selected hostNetwork "
                  "pod's sockets); select pods with the selectors",
}

# The rule actions a policy may take. allow and drop are terminal;
# the others record and fall through.
_ACTIONS = ("ALLOW", "DROP", "LOG", "COUNT", "REMEMBER")

class PolicyError(ValueError):
  """Why a FirewallPolicy cannot be put in force, in one sentence."""

@dataclasses.dataclass
class FirewallPolicy:
  """An f.einheit.dev/v1alpha1 FirewallPolicy (cluster-scoped)."""
  name: str
  spec: dict
  generation: int = 0
  # For an Event's involvedObject: `kubectl describe` finds a cluster-
  # scoped object's Events by uid (and an empty namespace).
  uid: str = dataclasses.field(default="", compare=False)

  @property
  def key(self):
    """The policy's name: it is cluster-scoped."""
    return self.name

  @classmethod
  def from_api(cls, obj):
    """From the API object."""
    meta = obj.get("metadata") or {}
    spec = obj.get("spec")
    return cls(name=meta.get("name", ""),
               spec=spec if isinstance(spec, dict) else {},
               generation=int(meta.get("generation") or 0),
               uid=meta.get("uid", "") or "")

def digest(spec):
  """A spec, as one comparable string: what a check is cached by."""
  return hashlib.sha256(json.dumps(spec, sort_keys=True, default=str)
                        .encode()).hexdigest()[:16]

def prefix_for(name):
  """The prefix of every name a policy declares in the node's policy,
  and the name of its selector table: `fwp_`, the policy's name as an
  identifier, and 4 hex digits of its digest (two names that read the
  same as identifiers stay apart)."""
  slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:24]
  return f"fwp_{slug}_{hashlib.sha256(name.encode()).hexdigest()[:4]}"

@dataclasses.dataclass(frozen=True)
class TableSpec:
  """A table a policy declares. `ttl` set: learned; else fed with
  `entries`."""
  name: str
  kind: str
  max_entries: int
  ttl: int | None = None
  entries: tuple = ()

  @property
  def learned(self):
    """Whether rules write it (`remember`), rather than the agent."""
    return self.ttl is not None

  @property
  def role(self):
    """The reconciler's role for a fed table's entries."""
    if self.kind == NAMES_KIND:
      return "names"
    return "fw_port" if self.kind == "port" else "fw_addr"

@dataclasses.dataclass(frozen=True)
class UpstreamSpec:
  """One of `spec.upstreams`: the proxy a `proxy to <name>` hands
  connections to, at `address` or at the ClusterIP of the Service
  `service` ((namespace, name)), on `port`."""
  name: str
  port: int
  address: str | None = None
  service: tuple | None = None

  def describe(self):
    """The upstream as a person reads it."""
    where = (self.address if self.address is not None
             else f"Service {self.service[0]}/{self.service[1]}")
    return f"{self.name} ({where} port {self.port})"

@dataclasses.dataclass(frozen=True)
class Rule:
  """One rule of a policy's block, as written and as embedded.

  `emitted` is None for a rule that is not a rule of its own in the
  node's policy: an allow (it becomes a negated guard of the rules
  after it) or a `default allow`. `by_name`: a drop by name or a
  `proxy to`, which goes to the node's L7 section; its `emitted`
  starts with `drop if <SRC_GUARD>`, or `proxy to <upstream> if
  <SRC_GUARD>`, the selected pods' addresses (`Embedded.l7_lines`).
  `proxy`: the upstream a `proxy to` names, as the policy names it;
  `head`, its drop where the node cannot hand connections over (no
  Layer 7), read per packet at the top of the hook. `named`: a `proxy
  to` that reads a name, whose connections it does not hand over are
  connected onward from the node (`Embedded.l7_lines`' `onward`).
  `reads_source`: it reads the sender's address (`pkt.src_ip`,
  `pkt.src_ip6`, a rate limit `per=src_ip`), which for a hostNetwork
  pod is the node's (`Embedded.hostnet_unreadable`). `carried`: an
  allow above the rules by name that they carry as `not (A)`.
  """
  index: int
  line: int
  text: str
  emitted: str | None
  by_name: bool = False
  proxy: str = ""
  head: str | None = None
  named: bool = False
  reads_source: bool = False
  carried: bool = False

# A condition true of every frame that names an IPv6 field: a block
# with it parses IPv6, and tracks IPv6 flows where it reads conntrack
# (`Embedded.hostnet_packet_lines`).
PARSE6 = "pkt.dst_ip6 in [::/0] or not pkt.dst_ip6 in [::/0]"

# Where a rule by name's selector goes, filled in per node (the tables
# it names depend on the node's families).
SRC_GUARD = "@SRC@"
# A destination part no packet has (no packet is of both families): a
# `proxy to` by name's bound on a node that masquerades neither family,
# which then terminates nothing.
NO_ONWARD = "pkt.dst_ip in [0.0.0.0/0] and pkt.dst_ip6 in [::/0]"

@dataclasses.dataclass(frozen=True)
class Embedded:
  """A checked FirewallPolicy, ready for the node's policy text."""
  name: str
  digest: str
  prefix: str
  pod_selector: object = None
  ns_selector: object = None
  node_selector: object = None
  # ((zone, hook), (Rule, ...)), in the program's order.
  blocks: tuple = ()
  tables: tuple = ()
  # (passed, total) of its own tests.
  tests: tuple = (0, 0)
  # The tables only its rules by name read (by the policy's names): a
  # node that leaves those rules out declares none of them.
  by_name_tables: frozenset = frozenset()
  # Its spec.upstreams (UpstreamSpec), in order of name.
  upstreams: tuple = ()
  # spec.hostNetwork: its pods block's rules that decide every packet
  # decide those of the hostNetwork pods it selects too, at the uplink
  # (`hostnet_packet_lines`); without it they are left to the node, as
  # through 0.18. Its rules by name decide such pods either way.
  host_network: bool = False

  def proxies(self):
    """Its `proxy to` rules, every block's, in order."""
    return [r for r in self.by_name() if r.proxy]

  def upstream_name(self, name):
    """The node's name for one of its upstreams."""
    return f"{self.prefix}_{name}"

  def zones(self):
    """The zones the policy has blocks for."""
    return {z for (z, _h), _r in self.blocks}

  def table_name(self, table):
    """The node's name for one of the policy's tables."""
    return f"{self.prefix}_{table}"

  def selects_node(self, node_labels):
    """Whether the policy is put on a node with these labels."""
    if self.node_selector is None:
      return True
    return labels.matches(self.node_selector, node_labels or {})

  def rules(self, zone, hook):
    """The policy's rules of one block, () when it has none."""
    for (z, h), rules in self.blocks:
      if (z, h) == (zone, hook):
        return rules
    return ()

  def lines(self, zone, hook, l7=True):
    """The policy's text for one hook of the node's policy: a comment
    naming the policy and the rule before each embedded rule (which
    `f-agent explain` reads back), nothing for a hook it has no block
    for. Its rules by name are `l7_lines`'; without `l7` (they are not
    in force on the node) its `proxy to` rules drop here instead what
    they would hand over, in their place among the rules."""
    out = []
    for r in self.rules(zone, hook):
      if r.proxy and not l7:
        out.append(comment(self.name, r))
        out.append(r.head)
        continue
      if r.emitted is None or r.by_name:
        continue
      out.append(comment(self.name, r))
      out.append(r.emitted)
    return out

  def by_name(self):
    """The policy's rules by name, every block's, in order."""
    return [r for _zh, rules in self.blocks for r in rules if r.by_name]

  def pods_by_name(self):
    """Its rules by name in @tc_ingress(pods): those that read the
    selected pods' addresses (`l7_src`)."""
    return [r for r in self.rules(*L7_BLOCK) if r.by_name]

  def node_by_name(self):
    """Its rules by name in @tc_egress(uplink): the node's own
    connections, every one of them."""
    return [r for r in self.rules(*L7_NODE_BLOCK) if r.by_name]

  def l7_src(self, family=4):
    """The node's name of the table of the selected pods' addresses its
    rules by name read (f-l7's alone)."""
    return f"{self.prefix}_{L7_SRC if family == 4 else L7_SRC6}"

  def cgroup_table(self):
    """The node's name of the table of the cgroups of the hostNetwork
    pods it selects there, which its rules by name read at the uplink's
    @tc_egress (`hostnet_lines`)."""
    return f"{self.prefix}_{L7_CGROUP}"

  def hostnet_lines(self):
    """Its drops by name of @tc_ingress(pods) for the end of the
    uplink's @tc_egress, selecting the hostNetwork pods it selects on
    the node by their cgroups (`cgroup_table`): such a pod's sockets
    are the node's, from the node's address, and cross no veth, and the
    park there reads the cgroup each socket was made in. A `proxy to`
    is not among them: the node's own connections are not handed to a
    proxy (`translate._hostnet`)."""
    guard = f"pkt.cgroup in {self.cgroup_table()}"
    out = []
    for r in self.pods_by_name():
      if r.proxy:
        continue
      out.append(comment(self.name, r))
      out.append(r.emitted.replace(SRC_GUARD, guard, 1))
    return out

  def pods_packet_rules(self):
    """Its rules of @tc_ingress(pods) that decide every packet: those
    above its first rule by name, and its `default drop`, each a rule
    of its own in the node's text (an allow is the negated guard of the
    rules after it, not a rule). Not a `proxy to`'s drop where the node
    has no Layer 7: that is about handing connections over."""
    return [r for r in self.rules(*L7_BLOCK)
            if r.emitted is not None and not r.by_name]

  def delivered_rules(self):
    """Its rules of @tc_egress(pods), what is delivered to the selected
    pods, each a rule of its own in the node's text."""
    return [r for r in self.rules(POD_ZONE, "tc_egress")
            if r.emitted is not None]

  def hostnet_unreadable(self):
    """(the rules above its first rule by name, its allows among them,
    that read the sender's address; its rules by name, and the allows
    they carry, that do) of @tc_ingress(pods). A hostNetwork pod sends
    from the node's address, so such a rule cannot be read for it as
    it is for a pod at its veth (`translate._hostnet`)."""
    packet, named = [], []
    for r in self.rules(*L7_BLOCK):
      if not r.reads_source:
        continue
      if r.by_name:
        named.append(r)
        continue
      packet.append(r)
      if r.carried:
        named.append(r)
    return packet, named

  def hostnet_packet_lines(self, unless=(), parse6=False):
    """Its rules of @tc_ingress(pods) that decide every packet
    (`pods_packet_rules`), each after its comment, for the uplink's
    @tc_egress, selecting the hostNetwork pods it selects on the node
    by their cgroups (`cgroup_table`) where the veth selects pods by
    identity: each is the rule as the veth reads it, the allows above
    it carried in alike. `unless`: packets the rules leave alone,
    written as `not (U)` after the selector (`translate._hostnet`: the
    pod's packets the node carries to another node's pods, which leave
    the uplink encapsulated, the pod's socket still theirs). `parse6`:
    the first rule also names an IPv6 field, in a condition true of
    every frame, so that the block reads IPv6 as the veth's does: one
    that names none tracks no IPv6 flow, and its IPv6 answers would
    read `new` (fwl's `_tracks_v6`)."""
    guard = f"pkt.cgroup in {self.cgroup_table()}"
    for u in unless:
      guard += f" and not ({u})"
    selector = f"pkt.endpoint in {self.prefix}"
    out = []
    for r in self.pods_packet_rules():
      first = guard
      if parse6 and not out:
        first += f" and ({PARSE6})"
      out.append(comment(self.name, r))
      out.append(r.emitted.replace(selector, first, 1))
    return out

  def named_proxies(self):
    """Its `proxy to` rules that read a name."""
    return [r for r in self.proxies() if r.named]

  def l7_lines(self, zone, hook, dual=False, proxy=True, onward=None):
    """The policy's rules by name for the node's L7 section of one
    hook, each after its comment, selecting the pods by their addresses
    (`l7_src`; with `dual`, either family's). Without `proxy` (the node
    cannot hand its connections over) a `proxy to` is a drop: f-l7
    resets what it would have handed to the upstream.

    `onward` (with `proxy`): the destinations a connection may be
    connected onward to from the node, the node's text for them
    (`translate.onward_guard`: those its masquerade gives the node's
    address anyway). A `proxy to` that reads a name hands some of the
    connections it terminates to no proxy, and they go on from the
    node, so it takes only those destinations: the rest (a pod, a node,
    the cluster's ranges, a link-local service) are not terminated and
    keep the pod's address. None: no such bound (fwl's own checks)."""
    guard = f"pkt.src_ip in {self.l7_src(4)}"
    if dual:
      guard = f"({guard} or pkt.src_ip6 in {self.l7_src(6)})"
    out = []
    for r in self.rules(zone, hook):
      if not r.by_name:
        continue
      if zone == HOST_ZONE:
        # The node's own connections: every one the hook holds, on the
        # nodes the nodeSelector picks. Nothing to select them by.
        text = r.emitted.replace(f"{SRC_GUARD} and ", "", 1)
      else:
        text = r.emitted.replace(SRC_GUARD, guard, 1)
      if r.proxy and r.named and proxy and onward is not None:
        text += f" and ({onward or NO_ONWARD})"
      if r.proxy and not proxy:
        # A rule by name reads a Layer 7 field: this one any opening
        # bytes satisfy, so f-l7 resets every connection it holds.
        text = ("drop if " + text.split(" if ", 1)[1]
                + " and (tls.present or not tls.present)")
      out.append(comment(self.name, r))
      out.append(text)
    return out

  def upstream_lines(self, addresses):
    """The node's `upstream` declarations of the policy's upstreams,
    `addresses` {name: address} as resolved for the node."""
    return [f"upstream {self.upstream_name(u.name)} {{ address = "
            f"{addresses[u.name]} port = {u.port} }}\n"
            for u in self.upstreams]

  def declarations(self, table_dir, selector_max, dual=False, l7=False,
                   proxy=False):
    """The table declarations the policy adds to the node's policy:
    its selector, then its own tables under their node names, and with
    `l7` (its rules by name are in force on the node) the tables of the
    selected pods' addresses they read, which f-l7 alone reads; with
    `proxy` too (its `proxy to` rules hand connections over), the
    datapath reads them as well, deciding at the SYN which it
    terminates."""
    out = [_decl(self.prefix, "ident", selector_max,
                 source=f"{table_dir}/{self.prefix}.txt")]
    if l7 and self.pods_by_name():
      families = (4, 6) if dual else (4,)
      for f in families:
        name = self.l7_src(f)
        out.append(_decl(name, "cidr4" if f == 4 else "cidr6",
                         selector_max, source=f"{table_dir}/{name}.txt",
                         l7_only=not (proxy and self.proxies())))
    for t in self.tables:
      if t.name in self.by_name_tables and not l7:
        continue
      name = self.table_name(t.name)
      if t.learned:
        out.append(_decl(name, t.kind, t.max_entries, ttl=t.ttl))
      else:
        out.append(_decl(name, t.kind, t.max_entries,
                         source=f"{table_dir}/{name}.txt"))
    return out

def _decl(name, kind, max_entries, source=None, ttl=None, l7_only=False):
  body = f"table {name} {{\n  kind = {kind}\n  max = {max_entries}\n"
  if ttl is not None:
    body += f"  ttl = {ttl}\n"
  else:
    body += f"  source = \"{source}\"\n  writable = true\n"
  if l7_only:
    body += "  l7_only = true\n"
  return body + "}\n"

# The comment the agent writes above each embedded rule.
_COMMENT = "# FirewallPolicy {name} rule {index} (line {line}): {text}"
_COMMENT_RE = re.compile(
  r"^# FirewallPolicy (\S+) rule (\d+|default) \(line (\d+)\): (.*)$")

def comment(name, rule):
  """The comment line naming where an embedded rule came from."""
  return _COMMENT.format(name=name, index=rule.index, line=rule.line,
                         text=rule.text)

def origin(text_lines, line):
  """{policy, index, line, text} of the FirewallPolicy rule at `line`
  (1-based) of the node's policy text, from the comment above it; None
  for a rule that is not a FirewallPolicy's."""
  if line < 2 or line - 2 >= len(text_lines):
    return None
  m = _COMMENT_RE.match(text_lines[line - 2].strip())
  if m is None:
    return None
  index = m.group(2)
  return {"policy": m.group(1),
          "index": index if index == "default" else int(index),
          "line": int(m.group(3)), "text": m.group(4)}

def policies_in(lines):
  """The names of the FirewallPolicies whose rules the node's policy
  text embeds, from the comments above them, sorted."""
  names = set()
  for line in lines:
    m = _COMMENT_RE.match(line.strip())
    if m is not None:
      names.add(m.group(1))
  return sorted(names)

# ---------------------------------------------------------------------------
# Checking a policy
# ---------------------------------------------------------------------------

def load_fwl():
  """fwl's modules this needs, imported only when a policy exists."""
  from fwl import analyzer, parser, pkt, runner  # noqa: PLC0415
  from fwl import ast, l7_rules, table_entries  # noqa: PLC0415
  from fwl.errors import FwlException  # noqa: PLC0415
  return type("Fwl", (), {
    "analyzer": analyzer, "parser": parser, "pkt": pkt, "runner": runner,
    "table_entries": table_entries, "FwlException": FwlException,
    "ast": ast, "l7_rules": l7_rules})

def _selector(spec, field, where):
  sel = spec.get(field)
  if sel is None:
    return None
  if not isinstance(sel, dict):
    raise PolicyError(f"{where}: {field} is not a label selector")
  try:
    labels.matches(sel, {})
  except labels.SelectorError as exc:
    raise PolicyError(f"{where}: {field}: {exc}") from exc
  return labels.canonical(sel)

def _one_line(exc):
  return " ".join(str(exc).split())

def _pos(tok):
  return (tok.line, tok.column)

def _first_by_name(zp, fwl):
  """The index of a block's first rule by name, None without one."""
  return next((i for i, r in enumerate(zp.rules)
               if fwl.l7_rules.is_l7_rule(r)), None)

def _says_not_held(cond, fwl):
  """Whether a condition has `not l7` as one of its `and` operands: it
  is false for every connection the block holds."""
  return any(isinstance(c, fwl.ast.NotOp)
             and isinstance(c.inner, fwl.ast.L7Held)
             for c in fwl.l7_rules.conjuncts(cond))

def _check_proxy_rule(r, where, fwl, decls):
  """A FirewallPolicy's `proxy to` reads the protocol, the destination
  (its ports and address, against literals or the policy's fed tables
  of those) and the name (`tls.*`, `http.*`): the agent adds the
  selector, so not the source. The node terminates the selected pods'
  connections its packet part takes; one f-l7 does not hand to the
  proxy goes on from the node's address."""
  for c in fwl.l7_rules.conjuncts(r.condition):
    if fwl.l7_rules.reads_l7(c):
      continue
    leaves = [n for n in fwl.l7_rules.walk(c)
              if not isinstance(n, (fwl.ast.AndOp, fwl.ast.OrOp,
                                    fwl.ast.NotOp))]
    if (all(isinstance(n, fwl.ast.Comparison) and n.lookup is None
            and n.field.name in PROXY_FIELDS for n in leaves)
        and _f_l7_reads(c, decls, fwl)):
      continue
    raise PolicyError(
      f"{where}: line {r.span.line}: a `proxy to` in a FirewallPolicy "
      "reads the protocol, the destination's ports and address (against "
      "literals or the policy's fed tables of those) and the name "
      "(tls.*, http.*): the agent selects the pods, and f-l7 decides the "
      "rule on the connection's tuple and first bytes")

def _f_l7_reads(cond, decls, fwl):
  """Whether f-l7 can answer `cond` from a connection's tuple: its
  addresses, ports and protocol, against literals or fed tables of
  those (fwl's rule 5, `l7_rules._check_tuple_leaf`)."""
  a = fwl.ast
  for n in fwl.l7_rules.walk(cond):
    if isinstance(n, (a.AndOp, a.OrOp, a.NotOp)):
      continue
    if not (isinstance(n, a.Comparison) and n.lookup is None
            and n.field.name in fwl.l7_rules._TUPLE_FIELDS
            and not isinstance(n.operand, a.GeoIp)):
      return False
    if isinstance(n.operand, a.TableRef):
      d = decls.get(n.operand.name)
      if (d is None or d.source is None or d.ttl_s is not None
          or d.kind not in fwl.l7_rules._TUPLE_TABLE_KINDS):
        return False
  return True

def _check_by_name_blocks(parsed, where, fwl):
  """Where a policy's rules by name may stand, and what may stand
  beside them (module docstring, "Rules by name"). {block index:
  (index of its first rule by name, {index of an allow above it: True
  when the tail carries it as `not (A)`, False when it says `and not
  l7`})} of the blocks with any."""
  decls = {t.name: t for t in parsed.tables}
  out = {}
  for b, zp in enumerate(parsed.programs):
    first = _first_by_name(zp, fwl)
    if first is None:
      continue
    r0 = zp.rules[first]
    line = r0.span.line
    if (zp.zone_name, zp.hook.kind) not in L7_BLOCKS:
      if zp.zone_name == HOST_ZONE:
        why = ("the node's uplink is where the pods' masqueraded replies "
               "and NodePort connections arrive, translated at its "
               "@tc_ingress, where f-l7 cannot hold a connection, and a "
               "connection from outside to the node itself is never "
               "held")
      else:
        why = ("a connection is held where it enters, and what is "
               "delivered to a pod entered at its client's veth, the "
               "node's uplink or the tunnel")
      raise PolicyError(
        f"{where}: line {line}: a rule by name in "
        f"@{zp.hook.kind}({zp.zone_name}): {why}. Rules by name go in "
        f"@tc_ingress({POD_ZONE}), what the selected pods send, or "
        f"@tc_egress({HOST_ZONE}), what the node's own sockets send")
    for r in zp.rules[first:]:
      if not fwl.l7_rules.is_l7_rule(r):
        raise PolicyError(
          f"{where}: line {r.span.line}: a rule after the first rule by "
          f"name (line {line}) is decided by f-l7 once per connection; "
          "in a FirewallPolicy every rule from there on is a drop by "
          "name or a `proxy to`. Move it above line "
          f"{line}")
      if fwl.l7_rules.is_proxy_rule(r):
        if zp.zone_name == HOST_ZONE:
          raise PolicyError(
            f"{where}: line {r.span.line}: `proxy to` in "
            f"@tc_egress({HOST_ZONE}): the node's own connections are "
            "not handed to a proxy; a `proxy to` stands in "
            f"@tc_ingress({POD_ZONE}), for the selected pods'")
        _check_proxy_rule(r, where, fwl, decls)
        continue
      if r.action != fwl.ast.Action.DROP:
        raise PolicyError(
          f"{where}: line {r.span.line}: a rule by name in a "
          "FirewallPolicy drops (a FirewallPolicy only takes traffic "
          f"away) or hands to a proxy (`proxy to`), not "
          f"{r.action.value}")
      held = [n for n in fwl.l7_rules.walk(r.condition)
              if isinstance(n, fwl.ast.L7Held)]
      if held:
        raise PolicyError(
          f"{where}: line {r.span.line}: `l7` in a rule by name; it "
          "belongs to a rule above the first rule by name")
    if (zp.default is not None
        and zp.default.action == fwl.ast.Action.DROP):
      raise PolicyError(
        f"{where}: line {zp.default.span.line}: `default drop` in a block "
        "with rules by name would be decided by f-l7 for every held "
        "connection; write the drops it means as rules above line "
        f"{line}")
    carry = {}
    for i, r in enumerate(zp.rules[:first]):
      if r.action != fwl.ast.Action.ALLOW or r.condition is None:
        continue
      if _says_not_held(r.condition, fwl):
        carry[i] = False
      elif _f_l7_reads(r.condition, decls, fwl):
        carry[i] = True
      else:
        raise PolicyError(
          f"{where}: line {r.span.line}: this allow comes before the "
          f"rules by name (line {line}), which f-l7 decides once per "
          "connection from its addresses, ports and protocol and fed "
          "tables of those; write it with those alone, or add `and not "
          "l7` to leave held connections to the rules by name")
    out[b] = (first, carry)
  return out

def _cond_tokens(rt):
  """The tokens of a rule's condition: after `if`, up to `limited`."""
  types = [t.type for t in rt]
  if "IF" not in types:
    return []
  start = types.index("IF") + 1
  end = types.index("LIMITED") if "LIMITED" in types else len(rt)
  return rt[start:end]

def _top_conjuncts(tokens):
  """A condition's tokens split at its top-level `and`s; one part when
  it has a top-level `or`."""
  depth = 0
  parts, cur = [], []
  for t in tokens:
    if t.type in ("LPAR", "LSQB"):
      depth += 1
    elif t.type in ("RPAR", "RSQB"):
      depth -= 1
    elif t.type == "OR" and depth == 0:
      return [list(tokens)]
    if t.type == "AND" and depth == 0:
      parts.append(cur)
      cur = []
      continue
    cur.append(t)
  parts.append(cur)
  return [p for p in parts if p]

def _hold_text(tails, renames):
  """The block's hold predicate as fwl derives it (`l7_rules._hold`):
  each rule by name's packet part, with the protocols it holds when it
  names none (TCP, and UDP for QUIC when it reads `tls.*`), any of
  them. What `l7` means in the policy's own program."""
  alts = []
  for rt in tails:
    conds = _top_conjuncts(_cond_tokens(rt))
    part = [c for c in conds
            if not any(t.type == "L7_FIELD" for t in c)]
    texts = [_join(c, renames) for c in part]
    if not any(c[0].type == "PROTO_FIELD" for c in part):
      tls = any(t.type == "L7_FIELD" and str(t).startswith("tls.")
                for c in conds for t in c)
      # Spelled as an `or` of `==`: fwl's guard analysis takes that as
      # guarding the ports, and not `pkt.proto in [tcp, udp]`.
      texts.insert(0, "(pkt.proto == tcp or pkt.proto == udp)" if tls
                   else "pkt.proto == tcp")
    alt = " and ".join(texts)
    if alt not in alts:
      alts.append(alt)
  if len(alts) == 1:
    return alts[0]
  return " or ".join(f"({a})" for a in alts)

def compile_policy(policy, fwl=None):
  """The Embedded form of `policy`, its tests not run; PolicyError
  when the spec, the program or what the node can embed refuses it."""
  fwl = fwl or load_fwl()
  spec = policy.spec or {}
  where = f"FirewallPolicy {policy.name}"
  text = spec.get("policy")
  if not isinstance(text, str) or not text.strip():
    raise PolicyError(f"{where}: spec.policy, the FWL program, is "
                      "missing")
  upstreams = _upstreams(spec, where)
  try:
    own = list(fwl.parser._PARSER.lex(text))
  except Exception as exc:  # noqa: BLE001 - lark's lexer errors vary
    raise PolicyError(f"{where}: the program does not compile: "
                      f"{_one_line(exc)}") from exc
  for t in own:
    if t.type == "UPSTREAM":
      raise PolicyError(f"{where}: line {t.line}: {_REFUSED[t.type]}")
  text = with_upstreams(text, upstreams)
  try:
    parsed = fwl.parser.parse(text)
  except fwl.FwlException as exc:
    raise PolicyError(f"{where}: the program does not compile: "
                      f"{_one_line(exc)}") from exc
  _check_upstream_names(parsed, upstreams, where, fwl)
  by_name = _check_by_name_blocks(parsed, where, fwl)
  try:
    fwl.analyzer.analyze(fwl.parser.parse(text))
  except fwl.FwlException as exc:
    raise PolicyError(f"{where}: the program does not compile: "
                      f"{_one_line(exc)}") from exc
  toks = list(fwl.parser._PARSER.lex(text))
  for i, t in enumerate(toks):
    if t.type in _REFUSED and t.type != "UPSTREAM":
      raise PolicyError(f"{where}: line {t.line}: {_REFUSED[t.type]}")
    if (t.type == "ENDPOINTS" and i + 2 < len(toks)
        and toks[i + 2].type == "LBRACE"):
      raise PolicyError(
        f"{where}: line {t.line}: an endpoints zone's attributes are the "
        "agent's; write `endpoints pods` or `endpoints uplink`")
  if parsed.table_aliases:
    raise PolicyError(f"{where}: a table alias is refused; name the table")
  names = [e.name for e in parsed.endpoints]
  bad = [n for n in names if n not in ZONES]
  if bad or not names:
    raise PolicyError(
      f"{where}: the program names the endpoints zones {names or 'none'}; "
      f"a FirewallPolicy names `{POD_ZONE}` (the selected pods), "
      f"`{HOST_ZONE}` (the node's uplink) or both")
  zones = {zp.zone_name for zp in parsed.programs}
  pod_selector = _selector(spec, "podSelector", where)
  ns_selector = _selector(spec, "namespaceSelector", where)
  node_selector = _selector(spec, "nodeSelector", where)
  host_network = spec.get("hostNetwork", False)
  if not isinstance(host_network, bool):
    raise PolicyError(f"{where}: spec.hostNetwork is true or false, not "
                      f"{host_network!r}")
  if host_network and POD_ZONE not in zones:
    raise PolicyError(f"{where}: spec.hostNetwork with no `{POD_ZONE}` "
                      "block decides nothing: it puts the pods block's "
                      "rules at the uplink for the hostNetwork pods the "
                      "selectors select")
  if POD_ZONE in zones and pod_selector is None:
    raise PolicyError(f"{where}: it has `{POD_ZONE}` blocks and no "
                      "podSelector ({} is every pod)")
  if POD_ZONE not in zones and (pod_selector is not None
                                or ns_selector is not None):
    raise PolicyError(f"{where}: a pod or namespace selector with no "
                      f"`{POD_ZONE}` block selects nothing")
  tables = _tables(parsed, spec, where, fwl)
  table_names = {t.name for t in tables}
  learned = {t.name for t in tables if t.learned}
  # Rule boundaries: every rule's first token, each `default`, and the
  # hooks; a rule's tokens run to the next boundary.
  starts = {}
  for zp in parsed.programs:
    for i, r in enumerate(zp.rules):
      starts[(r.span.line, r.span.column)] = (zp, i)
  bounds = sorted(set(starts) | {_pos(t) for t in toks
                                 if t.type in ("DEFAULT", "TC_HOOK")})
  hooks = [_pos(t) for t in toks if t.type == "TC_HOOK"]
  # Each `default` belongs to the block of the last hook before it.
  defaults = {}
  for t in toks:
    if t.type == "DEFAULT":
      defaults[sum(1 for h in hooks if h < _pos(t)) - 1] = _pos(t)

  def tokens_of(start):
    nxt = next((b for b in bounds if b > start), None)
    return [t for t in toks
            if _pos(t) >= start and (nxt is None or _pos(t) < nxt)]

  counters = set()
  per_block = []
  for b, zp in enumerate(parsed.programs):
    rules = []
    for i, r in enumerate(zp.rules):
      pos = (r.span.line, r.span.column)
      rules.append((i, pos, tokens_of(pos)))
    if b in defaults:
      rules.append(("default", defaults[b], tokens_of(defaults[b])))
    for _i, _p, rt in rules:
      for a, b in zip(rt, rt[1:]):
        if a.type == "COUNT" and b.type == "IDENTIFIER":
          counters.add(b.value)
    per_block.append((zp, rules))
  renames = {n: f"{prefix_for(policy.name)}_{n}"
             for n in table_names | counters | {u.name for u in upstreams}}
  blocks = []
  for b, (zp, rules) in enumerate(per_block):
    blocks.append(((zp.zone_name, zp.hook.kind),
                   tuple(_embed_block(zp, rules, renames, learned,
                                      prefix_for(policy.name), where,
                                      by_name.get(b)))))
  read, read_by_name = set(), set()
  for b, (_zp, rules) in enumerate(per_block):
    first = by_name.get(b, (None,))[0]
    for i, _p, rt in rules:
      names = {t.value for t in rt if t.type == "IDENTIFIER"}
      if first is not None and isinstance(i, int) and i >= first:
        read_by_name |= names
      else:
        read |= names
  for t in tables:
    if not t.learned and t.name not in read | read_by_name:
      raise PolicyError(f"{where}: table {t.name} is read by no rule")
  return Embedded(name=policy.name, digest=digest(spec),
                  prefix=prefix_for(policy.name), pod_selector=pod_selector,
                  ns_selector=ns_selector, node_selector=node_selector,
                  blocks=tuple(blocks), tables=tuple(tables),
                  by_name_tables=frozenset(
                    t.name for t in tables
                    if t.name in read_by_name and t.name not in read),
                  upstreams=tuple(upstreams), host_network=host_network)

def _upstreams(spec, where):
  """spec.upstreams as UpstreamSpecs, in order of name: each an
  `address` or a `service` (`{namespace, name}`), and a `port`."""
  data = spec.get("upstreams") or {}
  if not isinstance(data, dict):
    raise PolicyError(f"{where}: spec.upstreams is not a map of upstream "
                      "name to {address or service, port}")
  out = []
  for name in sorted(data):
    u = data[name]
    at = f"{where}: spec.upstreams.{name}"
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", str(name)):
      raise PolicyError(f"{at}: the name is not an FWL name (lowercase "
                        "letters, digits and _, not first a digit)")
    if not isinstance(u, dict):
      raise PolicyError(f"{at} is not {{address or service, port}}")
    extra = sorted(set(u) - {"address", "service", "port", "mode"})
    if extra:
      raise PolicyError(f"{at}: unknown field {', '.join(extra)}")
    # `mode: transparent` (a gateway's leg from the client's own
    # address) cannot work in a cluster: the proxy's replies to a pod's
    # address are routed to the pod, never back through f-l7.
    mode = u.get("mode", "proxy_v2")
    if mode == "transparent":
      raise PolicyError(
        f"{at}: mode transparent is not built in a cluster: the proxy "
        "pod's replies to a pod's address are routed to that pod, never "
        "back to the node that connected from it; leave mode out (or "
        "proxy_v2), and the proxy reads the pod's address from the PROXY "
        "protocol v2 header")
    if mode != "proxy_v2":
      raise PolicyError(f"{at}: mode is proxy_v2, the only one in a "
                        f"cluster, not {mode!r}")
    port = u.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not (
        1 <= port <= 65535):
      raise PolicyError(f"{at}: port is a number from 1 to 65535")
    if ("address" in u) == ("service" in u):
      raise PolicyError(f"{at}: give an address or a service, one of them")
    if "address" in u:
      try:
        addr = str(ipaddress.ip_address(str(u["address"]).strip()))
      except ValueError as exc:
        raise PolicyError(f"{at}: address {u['address']!r} is not an IPv4 "
                          "or IPv6 address") from exc
      out.append(UpstreamSpec(str(name), port, address=addr))
      continue
    svc = u["service"]
    if (not isinstance(svc, dict) or set(svc) != {"namespace", "name"}
        or not all(isinstance(v, str) and v for v in svc.values())):
      raise PolicyError(f"{at}: service is {{namespace, name}}, the Service "
                        "whose ClusterIP the proxy listens on")
    out.append(UpstreamSpec(str(name), port,
                            service=(svc["namespace"], svc["name"])))
  return out

def with_upstreams(text, upstreams, addresses=None):
  """The program with its upstreams declared on its first line (so no
  line of it moves): at `addresses` {name: address} where given, else
  at their own address or, for a Service, at UPSTREAM_PLACEHOLDER."""
  addresses = addresses or {}
  decls = "".join(
    f"upstream {u.name} {{ address = "
    f"{addresses.get(u.name) or u.address or UPSTREAM_PLACEHOLDER} "
    f"port = {u.port} }} " for u in upstreams)
  return decls + text

def _check_upstream_names(parsed, upstreams, where, fwl):
  """Each `proxy to` names one of spec.upstreams, and each of those is
  named by some `proxy to`."""
  known = {u.name for u in upstreams}
  used = set()
  for zp in parsed.programs:
    for r in zp.rules:
      if not fwl.l7_rules.is_proxy_rule(r):
        continue
      if r.upstream not in known:
        raise PolicyError(
          f"{where}: line {r.span.line}: proxy to {r.upstream}: "
          f"spec.upstreams names no {r.upstream} "
          f"({', '.join(sorted(known)) or 'it names none'})")
      used.add(r.upstream)
  unused = sorted(known - used)
  if unused:
    raise PolicyError(f"{where}: spec.upstreams.{unused[0]} is named by no "
                      "`proxy to`")

def _tables(parsed, spec, where, fwl):
  data = spec.get("tables") or {}
  if not isinstance(data, dict):
    raise PolicyError(f"{where}: spec.tables is not a map of table "
                      "name to entries")
  out = []
  declared = {}
  for t in parsed.tables:
    declared[t.name] = t
    if t.name in (L7_SRC, L7_SRC6):
      raise PolicyError(f"{where}: table {t.name}: the name is the "
                        "agent's (the selected pods' addresses its rules "
                        "by name read); name it otherwise")
    if getattr(t, "l7_only", False):
      raise PolicyError(f"{where}: table {t.name}: l7_only is the "
                        "agent's; a FirewallPolicy's tables are read as "
                        "written")
    if t.ttl_s is not None:
      if t.kind not in LEARNED_KINDS:
        raise PolicyError(f"{where}: table {t.name}: a learned table is "
                          f"{' or '.join(LEARNED_KINDS)}")
      if t.name in data:
        raise PolicyError(f"{where}: table {t.name} is learned (ttl): its "
                          "rules write it, and spec.tables may not")
      out.append(TableSpec(t.name, t.kind, t.max_entries, ttl=t.ttl_s))
      continue
    # A table of names carries its class, as fwl's fqdn kind always does.
    valued = t.value is not None and t.kind != NAMES_KIND
    if t.kind not in FED_KINDS or valued:
      raise PolicyError(
        f"{where}: table {t.name}: kind {t.kind}"
        + (f" with value = {t.value}" if t.value else "")
        + " is refused; a fed table is one of " + ", ".join(FED_KINDS))
    entries = data.get(t.name) or []
    if not isinstance(entries, list):
      raise PolicyError(f"{where}: spec.tables.{t.name} is not a list")
    norm = set()
    for e in entries:
      if t.kind == NAMES_KIND and "=" in str(e):
        raise PolicyError(f"{where}: spec.tables.{t.name}: {e!r}: a "
                          "table of names holds names, with no class")
      try:
        parsed_e = fwl.table_entries.parse(t.kind, None,
                                           _entry_text(t.kind, e))
      except fwl.table_entries.EntryError as exc:
        raise PolicyError(f"{where}: spec.tables.{t.name}: {e!r}: "
                          f"{_one_line(exc)}") from exc
      if parsed_e is None:
        raise PolicyError(f"{where}: spec.tables.{t.name}: {e!r} is not "
                          f"of the table's family ({t.kind})")
      norm.add(_norm_entry(t.kind, str(e)))
    if len(norm) > t.max_entries:
      raise PolicyError(f"{where}: spec.tables.{t.name} has {len(norm)} "
                        f"entries and the table holds {t.max_entries}")
    out.append(TableSpec(t.name, t.kind, t.max_entries,
                         entries=tuple(sorted(norm))))
  extra = sorted(set(data) - set(declared))
  if extra:
    raise PolicyError(f"{where}: spec.tables names {', '.join(extra)}, "
                      "which the program does not declare")
  return out

def _entry_text(kind, entry):
  """A spec.tables entry as fwl's table entries spell it: a name of a
  table of names with its class."""
  text = str(entry).strip()
  if kind == NAMES_KIND and "=" not in text:
    return f"{text}={NAME_CLASS}"
  return text

def _norm_entry(kind, text):
  """An entry as the agent writes it and fd prints it."""
  if kind == "port":
    return str(int(text.strip(), 0))
  if kind == NAMES_KIND:
    return f"{text.strip().lower().rstrip('.')}={NAME_CLASS}"
  return str(ipaddress.ip_network(text.strip(), strict=False))

def _join(tokens, renames, held=None):
  """Tokens as the node's text writes them: the policy's names renamed,
  and with `held` (the block's hold predicate, `_hold_text`) `l7`
  written out as it, since the node's own `l7` holds more."""
  out = []
  for i, t in enumerate(tokens):
    value = str(t)
    # A rate_limit option is no name of the policy's: neither `scope=`'s
    # value nor `precision=` and its value, whatever the policy calls
    # its tables and counters.
    option = i >= 2 and tokens[i - 1].type == "EQUAL" and (
      tokens[i - 2].type == "SCOPE" or str(tokens[i - 2]) == "precision")
    option = option or (value == "precision" and i + 1 < len(tokens)
                        and tokens[i + 1].type == "EQUAL")
    if t.type == "IDENTIFIER" and value in renames and not option:
      value = renames[value]
    elif t.type == "IDENTIFIER" and value == "l7" and held is not None:
      value = f"({held})"
    out.append(value)
  return " ".join(out)

def packet_tokens(cond):
  """A rule's condition tokens less its conjuncts by name: the `and`
  operands at the top level that read no Layer 7 field (fwl refuses a
  name and a packet field in one `or` or `not`), joined by `and`."""
  groups, cur, depth = [], [], 0
  for t in cond:
    if t.type in ("LPAR", "LSQB", "LBRACE"):
      depth += 1
    elif t.type in ("RPAR", "RSQB", "RBRACE"):
      depth -= 1
    if t.type == "AND" and depth == 0:
      groups.append(cur)
      cur = []
      continue
    cur.append(t)
  groups.append(cur)
  out = []
  for g in groups:
    if any(t.type == "L7_FIELD" for t in g):
      continue
    if out:
      out.append(_AND)
    out += g
  return out

class _Word:
  """A token the agent writes itself, as lark's would read."""

  def __init__(self, kind, value):
    self.type = kind
    self.value = value

  def __str__(self):
    return self.value

_AND = _Word("AND", "and")

def _check_allow(cond, later, learned, where, line):
  """Refuse an allow condition that could read otherwise at a later
  rule: the allow is written as `not (<cond>)` in each of them."""
  kinds = {t.type for t in cond}
  if "RATE_LIMIT" in kinds:
    raise PolicyError(f"{where}: line {line}: an allow may not read "
                      "rate_limit(): in a FirewallPolicy an allow is the "
                      "negated guard of every rule after it, and a "
                      "limiter read twice counts twice")
  if "COUNT" in kinds:
    raise PolicyError(f"{where}: line {line}: an allow may not read a "
                      "counter: a later count rule would change what it "
                      "reads")
  reads = {str(t) for t in cond if t.type == "IDENTIFIER"} & learned
  written = set()
  for rt in later:
    if rt and rt[0].type == "REMEMBER":
      written |= {str(t) for t in rt if t.type == "IDENTIFIER"}
  clash = sorted(reads & written)
  if clash:
    raise PolicyError(f"{where}: line {line}: an allow may not read "
                      f"{', '.join(clash)}, which a later rule remembers "
                      "into")

# What reads the sender's address: its fields, and a rate limit keyed
# by it.
_SOURCE_FIELDS = ("pkt.src_ip", "pkt.src_ip6")

def reads_source(tokens):
  """Whether a rule's tokens read the sender's address: `pkt.src_ip`,
  `pkt.src_ip6`, or a rate limit `per=src_ip`."""
  return any(str(t) in _SOURCE_FIELDS
             or (t.type == "RL_FIELD" and str(t) == "src_ip")
             for t in tokens)

def _embed_block(zp, rules, renames, learned, guard_table, where,
                 by_name=None):
  """The block's rules as the node's policy writes them (module
  docstring, "How it composes" and "Rules by name"). `by_name`: (index
  of the first rule by name, {allow above it: carried into the tail})
  of a block with rules by name (`_check_by_name_blocks`)."""
  guard = f"pkt.endpoint in {guard_table}"
  first, carry = by_name if by_name is not None else (None, {})
  held = None
  if first is not None:
    held = _hold_text([rt for i, _p, rt in rules
                       if isinstance(i, int) and i >= first], renames)
  allows = []
  # The allows above the tail that f-l7 reads too, as the tail reads
  # them.
  tail_allows = []
  out = []
  stopped = False
  for n, (index, _pos_, rt) in enumerate(rules):
    line = rt[0].line
    text = " ".join(str(t) for t in rt)
    if stopped:
      out.append(Rule(index, line, text, None))
      continue
    if first is not None and isinstance(index, int) and index >= first:
      cond = _cond_tokens(rt)
      parts = [SRC_GUARD] + [f"not ({a})" for a in tail_allows]
      parts.append(f"({_join(cond, renames)})")
      if rt[0].type == "PROXY":
        # `proxy to <upstream> if ...`: the upstream under the policy's
        # prefix; where the node cannot hand connections over (no
        # Layer 7), a drop of the connections it could hand over among
        # the head's rules, read per packet, its names unread
        # (`Embedded.lines`).
        upstream = str(rt[2])
        head = [guard] + [f"not ({a})" for a in allows]
        head.append(f"({_join(packet_tokens(cond), renames, held)})")
        out.append(Rule(index, line, text,
                        f"proxy to {renames[upstream]} if "
                        + " and ".join(parts), by_name=True,
                        proxy=upstream,
                        head="drop if " + " and ".join(head),
                        named=any(t.type == "L7_FIELD" for t in cond),
                        reads_source=reads_source(cond)))
        continue
      out.append(Rule(index, line, text, "drop if " + " and ".join(parts),
                      by_name=True, reads_source=reads_source(cond)))
      continue
    if rt[0].type == "DEFAULT":
      if rt[1].type == "DROP":
        parts = [guard] + [f"not ({a})" for a in allows]
        out.append(Rule("default", line, text,
                        "drop if " + " and ".join(parts)))
      else:
        out.append(Rule("default", line, text, None))
      stopped = True
      continue
    if rt[0].type not in _ACTIONS:
      raise PolicyError(f"{where}: line {line}: {rt[0].value} is not a "
                        "FirewallPolicy action (allow, drop, log, count, "
                        "remember)")
    types = [t.type for t in rt]
    at_if = types.index("IF") if "IF" in types else None
    at_lim = types.index("LIMITED") if "LIMITED" in types else None
    end_action = min(x for x in (at_if, at_lim, len(rt)) if x is not None)
    action = rt[:end_action]
    cond = (rt[at_if + 1:at_lim if at_lim is not None else len(rt)]
            if at_if is not None else [])
    mod = rt[at_lim:] if at_lim is not None else []
    if rt[0].type == "ALLOW":
      if mod:
        raise PolicyError(f"{where}: line {line}: `allow ... limited by` "
                          "is refused: it allows the excess (see "
                          "docs/fwl/07-rate-limiting.md); write `drop if "
                          "... limited by` instead")
      if not cond:
        out.append(Rule(index, line, text, None))
        stopped = True
        continue
      _check_allow(cond, [r for _i, _p, r in rules[n + 1:]], learned,
                   where, line)
      allows.append(_join(cond, renames, held))
      if carry.get(index):
        tail_allows.append(_join(cond, renames))
      out.append(Rule(index, line, text, None,
                      reads_source=reads_source(cond),
                      carried=bool(carry.get(index))))
      continue
    parts = [guard] + [f"not ({a})" for a in allows]
    if cond:
      parts.append(f"({_join(cond, renames, held)})")
    emitted = f"{_join(action, renames, held)} if {' and '.join(parts)}"
    if mod:
      emitted += f" {_join(mod, renames, held)}"
    out.append(Rule(index, line, text, emitted,
                    reads_source=reads_source(rt)))
  return out

def _test_source(text, fwl):
  """The program as its tests run it: every endpoints zone with its
  source check off, on the line it is declared on. The tests judge the
  policy's rules; the source check is the node's, and runs before
  them."""
  lines = text.split("\n")
  for t in fwl.parser._PARSER.lex(text):
    if t.type != "ENDPOINTS":
      continue
    row = lines[t.line - 1]
    m = re.match(r"(\s*endpoints\s+[a-z_][a-z0-9_]*)", row[t.column - 1:])
    if m:
      at = t.column - 1 + len(m.group(1))
      lines[t.line - 1] = (row[:at] + " { source_check = off }" + row[at:])
  return "\n".join(lines)

@dataclasses.dataclass
class TestResult:
  """One of a policy's own tests."""
  name: str
  passed: bool
  detail: str = ""

def run_tests(policy, fwl=None, bpf=False):
  """Run the policy's own `.pkt` cases; [TestResult]. `bpf`: the BPF
  oracle too, where the kernel lets this process load a program."""
  fwl = fwl or load_fwl()
  spec = policy.spec or {}
  cases = spec.get("tests") or []
  where = f"FirewallPolicy {policy.name}"
  if not isinstance(cases, list):
    raise PolicyError(f"{where}: spec.tests is not a list of .pkt cases")
  source = _test_source(
    with_upstreams(spec.get("policy") or "", _upstreams(spec, where)), fwl)
  data = spec.get("tables") or {}
  try:
    kinds = {t.name: t.kind
             for t in fwl.parser.parse(spec.get("policy") or "").tables}
  except fwl.FwlException:
    kinds = {}

  def entries(name, values):
    # A table of names' entries carry the class the agent writes.
    return [_entry_text(kinds.get(name), v) for v in values]
  out = []
  with tempfile.TemporaryDirectory(prefix="f-fwpol-") as d:
    for i, case in enumerate(cases):
      name = (case or {}).get("name") if isinstance(case, dict) else None
      name = name or f"tests[{i}]"
      if not isinstance(case, dict):
        out.append(TestResult(name, False, "not a .pkt case"))
        continue
      if "source_fw" in case:
        out.append(TestResult(name, False, "a test has no source_fw: the "
                              "policy is its source"))
        continue
      doc = dict(case)
      doc["name"] = name
      doc["source_fw"] = source
      tdata = {k: entries(k, v) for k, v in data.items()}
      own = doc.get("table_data") or {}
      if not isinstance(own, dict):
        out.append(TestResult(name, False, "table_data is not a map of "
                              "table name to entries"))
        continue
      tdata.update({k: entries(k, v) if isinstance(v, list) else v
                    for k, v in own.items()})
      if tdata:
        doc["table_data"] = tdata
      path = os.path.join(d, f"{i:03d}.pkt")
      with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
      try:
        loaded = fwl.pkt.load(pathlib.Path(path))
      except (ValueError, KeyError, TypeError) as exc:
        out.append(TestResult(name, False,
                              f"does not load: {_one_line(exc)}"))
        continue
      try:
        r = fwl.runner.run_case(loaded, bpf=bpf)
      except Exception as exc:  # noqa: BLE001 - a case never kills a pass
        out.append(TestResult(name, False, f"error: {_one_line(exc)}"))
        continue
      bad = [f"{o.name}: {_one_line(o.detail)}" for o in r.oracles
             if o.status not in ("pass", "skip")]
      out.append(TestResult(name, r.passed, "; ".join(bad)))
  return out

@dataclasses.dataclass
class Checked:
  """The outcome of checking one policy."""
  name: str
  digest: str
  embedded: Embedded | None = None
  error: str | None = None
  results: list = dataclasses.field(default_factory=list)

  @property
  def ok(self):
    """Whether it may be put in force."""
    return self.embedded is not None and self.error is None

def check(policy, fwl=None, bpf=False):
  """Compile `policy` and run its tests: a Checked."""
  d = digest(policy.spec or {})
  try:
    fwl = fwl or load_fwl()
    emb = compile_policy(policy, fwl)
    results = run_tests(policy, fwl, bpf)
  except PolicyError as exc:
    return Checked(policy.name, d, error=str(exc))
  failed = [r for r in results if not r.passed]
  if failed:
    first = failed[0]
    return Checked(
      policy.name, d, results=results,
      error=(f"FirewallPolicy {policy.name}: {len(failed)} of "
             f"{len(results)} of its tests fail; the first, "
             f"{first.name!r}: {first.detail or 'failed'}"))
  emb = dataclasses.replace(emb, tests=(len(results), len(results)))
  return Checked(policy.name, d, embedded=emb, results=results)

# ---------------------------------------------------------------------------
# Which version of each policy is in force
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Status:
  """One policy's standing on this node."""
  name: str
  digest: str
  # "enforced": the current spec; "previous": the current spec is
  # refused and the last that passed is in force; "refused": refused,
  # and nothing of it is in force.
  state: str
  reason: str = ""
  # The digest in force when it is not the current one.
  in_force: str = ""
  tests: tuple = (0, 0)

@dataclasses.dataclass
class Resolution:
  """Which policies are in force, and every policy's Status."""
  embedded: dict
  status: dict

  def in_force(self):
    """The Embedded policies to write, in order of name."""
    return [self.embedded[n] for n in sorted(self.embedded)]

class Registry:
  """The last version of each policy that passed its check, kept
  across passes (and, with `path`, across restarts of the agent), so a
  policy changed into one that fails leaves the one that passed in
  force."""

  def __init__(self, path=None, checker=check):
    self.path = path
    self.checker = checker
    # (name, digest) -> Checked.
    self._checked = {}
    # name -> (digest, spec) of the last version that passed.
    self.good = {}
    self._load()

  def _load(self):
    if not self.path:
      return
    try:
      with open(self.path, encoding="utf-8") as fh:
        doc = json.load(fh)
      self.good = {n: (v["digest"], v["spec"]) for n, v in doc.items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
      self.good = {}

  def _save(self):
    if not self.path:
      return
    try:
      d = os.path.dirname(self.path) or "."
      os.makedirs(d, exist_ok=True)
      fd, tmp = tempfile.mkstemp(dir=d, prefix=".firewall.")
      with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({n: {"digest": dg, "spec": s}
                   for n, (dg, s) in sorted(self.good.items())}, fh,
                  sort_keys=True, indent=1)
      os.replace(tmp, self.path)
    except OSError as exc:
      LOG.warning("firewall: cannot record the policies in force at %s: "
                  "%s", self.path, exc)

  def _check(self, policy):
    key = (policy.name, digest(policy.spec or {}))
    got = self._checked.get(key)
    if got is None:
      try:
        got = self.checker(policy)
      except Exception as exc:  # noqa: BLE001 - one policy, not the pass
        LOG.exception("firewall: checking FirewallPolicy %s failed",
                      policy.name)
        got = Checked(policy.name, key[1],
                      error=f"FirewallPolicy {policy.name}: the check "
                      f"failed: {_one_line(exc)}")
      self._checked[key] = got
    return got

  def resolve(self, cluster):
    """A Resolution for the cluster's FirewallPolicies."""
    policies = getattr(cluster, "firewall_policies", None) or {}
    embedded, status = {}, {}
    changed = False
    for name in sorted(policies):
      p = policies[name]
      c = self._check(p)
      if c.ok:
        embedded[name] = c.embedded
        status[name] = Status(name, c.digest, "enforced",
                              tests=c.embedded.tests)
        if self.good.get(name, (None,))[0] != c.digest:
          self.good[name] = (c.digest, p.spec)
          changed = True
        continue
      prev = self.good.get(name)
      if prev is not None:
        old = self._check(FirewallPolicy(name, prev[1]))
        if old.ok:
          embedded[name] = old.embedded
          status[name] = Status(name, c.digest, "previous", c.error or "",
                                in_force=old.digest,
                                tests=old.embedded.tests)
          continue
      status[name] = Status(name, c.digest, "refused", c.error or "")
    gone = set(self.good) - set(policies)
    for name in gone:
      del self.good[name]
      changed = True
    keep = {(n, s.digest) for n, s in status.items()} | {
      (n, dg) for n, (dg, _s) in self.good.items()}
    self._checked = {k: v for k, v in self._checked.items() if k in keep}
    if changed:
      self._save()
    return Resolution(embedded, status)

def recorded(path):
  """The last version of each policy that passed, as an agent recorded
  them at `path` ({name: (digest, spec)}; {} without a record). Only
  read: the record stays the agent's."""
  return Registry(path).good

# The checks of explain's model views, shared by every node it models.
_MODEL = Registry()

def resolve_for_model(cluster, good=None):
  """The policies in force as a node's agent would have them: `good`
  is the last version of each that passed (`recorded`), which an agent
  keeps in force while the current one fails; None, no history -- a
  policy whose current version fails has nothing in force. For a model
  of a node (explain, simulate). The checks themselves are kept, by
  version."""
  _MODEL.good = dict(good or {})
  return _MODEL.resolve(cluster)

# ---------------------------------------------------------------------------
# Saying so
# ---------------------------------------------------------------------------

def _stamp():
  import datetime  # noqa: PLC0415
  return datetime.datetime.now(datetime.timezone.utc).strftime(
    "%Y-%m-%dT%H:%M:%SZ")

class Health:
  """Says, once per version, when a FirewallPolicy is not in force as
  written on this node: an ERROR line and a Warning Event on the policy
  (`FirewallPolicyRefused`). `f_agent_firewall_policies` counts them as
  /status says them (status.policy_samples)."""

  def __init__(self, stats, node_name, post=None, now=_stamp):
    self.stats = stats
    self.node_name = node_name
    self.post = post
    self.now = now
    # (name, digest, reason) said.
    self.said = set()

  def observe(self, resolution, skipped=None, uids=None, partial=None):
    """One pass. `skipped`: {name: why} of the policies in force that
    this node's policy left out (translate.Plan.firewall_skipped);
    `partial`: {name: why} of those whose rules by name it left out
    (translate.Plan.firewall_partial); `uids`: {name: the object's uid},
    for the Event's reference."""
    skipped = skipped or {}
    partial = partial or {}
    uids = uids or {}
    for name, st in sorted(resolution.status.items()):
      state = st.state
      if name in skipped:
        state = "skipped"
      elif name in partial and st.state == "enforced":
        state = "partial"
      if state == "enforced":
        continue
      why = skipped.get(name) or (partial.get(name) if state == "partial"
                                  else st.reason)
      mark = (name, st.digest, why)
      if mark in self.said:
        continue
      self.said.add(mark)
      if state == "partial":
        LOG.warning("firewall: FirewallPolicy %s on node %s: %s", name,
                    self.node_name, why)
        self._event(name, "Warning", "FirewallPolicyPartlyEnforced",
                    f"f-agent on node {self.node_name}: {why}.",
                    uid=uids.get(name, ""))
        continue
      if state == "previous":
        tail = (f"the version that last passed (digest {st.in_force}) "
                "stays in force")
      elif state == "skipped":
        tail = "it is not in force on this node"
      else:
        tail = "nothing of it is in force"
      LOG.error("firewall: FirewallPolicy %s is refused on node %s: %s; "
                "%s", name, self.node_name, why, tail)
      self._event(name, "Warning", "FirewallPolicyRefused",
                  f"f-agent on node {self.node_name}: {why}; {tail}.",
                  uid=uids.get(name, ""))
    live = {n: s.digest for n, s in resolution.status.items()}
    self.said = {m for m in self.said if live.get(m[0]) == m[1]}

  def _event(self, name, kind, reason, message, uid=""):
    if self.post is None:
      return
    stamp = self.now()
    # A cluster-scoped object's Events live in `default`; `kubectl
    # describe firewallpolicy` finds them by the policy's uid.
    event = {
      "apiVersion": "v1", "kind": "Event",
      "metadata": {"generateName": f"{name}.", "namespace": "default"},
      "involvedObject": events.reference(f"{GROUP}/{VERSION}", KIND, name,
                                         uid=uid),
      "type": kind, "reason": reason, "message": message[:1024],
      "source": {"component": "f-agent", "host": self.node_name},
      "reportingComponent": "f-agent",
      "reportingInstance": self.node_name,
      "firstTimestamp": stamp, "lastTimestamp": stamp, "count": 1,
    }
    try:
      self.post("default", event)
    except Exception as exc:  # noqa: BLE001 - an Event never fails a pass
      LOG.warning("firewall: cannot post the %s Event: %s", reason, exc)

# What the node's policy says of a FirewallPolicy while the bundle that
# carries its version is compiled and loaded (`facts`, "pending").
COMPILING = ("the node's policy with this version is being compiled and "
             "loaded")
# ... and while the tables of the running bundle are written with it
# (a version that changes no text).
WRITING = "the node's tables with this version are being written"
TAKING_OUT = "in force until the node's policy without it is loaded"
REMOVING = "deleted; " + TAKING_OUT
# Its in-force words then.
WAS_DELETED = "the deleted version"
# What is in force of a policy whose rules by name the node does not
# enforce (`facts`, "partial").
PARTIAL = "all of it but its rules by name"

def _not_loaded(failure):
  """Why a version the node's policy should carry is not in force,
  after a pass whose compile, load or table write failed
  (reconcile.Reconciler's `failure`, or ("tables_refused", why))."""
  why, detail = failure or ("", "")
  said = {"compile_failed": "fwl refused the node's policy with it",
          "load_failed": "fd refused to load the node's policy with it",
          "tables_refused": "fd refused the node's tables with it"}
  head = said.get(why, "the node's policy with it is not loaded")
  return head + (f" ({detail.splitlines()[-1][:200]})"
                 if detail and detail.strip() else "")

def _without(failure):
  """_not_loaded, of the node's policy without a version."""
  return _not_loaded(failure).replace(" with it", " without it")

class Versions:
  """What /status says of policies whose versions a bundle carries
  (`facts`, fqdn.facts): each wanted version against the running
  bundle's (`carried`, {name: digest}; None: not known), into `out`'s
  `enforced` (and `digests`), `pending` and `refused`. Each row says
  its `state` too, which f_agent_firewall_policies and
  f_agent_fqdn_policies count."""

  def __init__(self, out, carried, loading, failure):
    self.out = out
    self.carried = carried
    self.loading = loading
    self.failure = failure
    self.reason = loading if isinstance(loading, str) else COMPILING
    out.setdefault("digests", {})

  def known(self):
    """Whether the running bundle's versions are known."""
    return self.carried is not None

  def have(self, name):
    """The version of `name` the running bundle carries, or None."""
    return (self.carried or {}).get(name)

  def row(self, key, name, reason, in_force, state):
    """A row of `pending` or `refused`."""
    self.out[key].append({"name": name, "reason": reason,
                          "in_force": in_force, "state": state})

  def enforced(self, name, digest):
    """`name` in force at `digest`."""
    self.out["enforced"].append(name)
    if digest is not None:
      self.out["digests"][name] = digest

  def want(self, name, digest):
    """`name` wanted in force at `digest`: True when the running bundle
    carries it (or what it carries is not known), else said pending or
    refused here, with what of it is in force."""
    have = self.have(name)
    if not self.known() or have == digest:
      return True
    words = "the previous version" if have else "none"
    if self.loading:
      self.row("pending", name, self.reason, words, "pending")
    else:
      self.row("refused", name, _not_loaded(self.failure), words,
               "previous" if have else "refused")
    return False

  def out_of_force(self, name, why):
    """`name` wanted out of force (refused or left out, `why`): True
    when the running bundle no longer carries it, else said pending or
    refused here, its previous version in force."""
    if self.have(name) is None:
      return True
    if self.loading:
      self.row("pending", name, f"{why}; {TAKING_OUT}",
               "the previous version", "pending")
    else:
      self.row("refused", name, f"{why}; " + _without(self.failure),
               "the previous version", "previous")
    return False

  def deleted(self, names):
    """Those the running bundle carries and none of `names` is: deleted,
    pending (then refused) until fd runs the bundle without them."""
    for name in sorted(set(self.carried or ()) - set(names)):
      if self.loading:
        self.row("pending", name, REMOVING, WAS_DELETED, "pending")
      else:
        self.row("refused", name, "deleted; " + _without(self.failure),
                 WAS_DELETED, "previous")

def facts(resolution, skipped=None, partial=None, carried=None,
          loading=False, failure=None, bundle=None):
  """The `firewall` fact of /status. A policy whose rules by name are
  not in force on the node (`partial`) is not in force as written, and
  is listed with the refused, with what of it is.

  `carried`: {name: digest} of the policies the datapath fd runs
  carries (reconcile.Reconciler.carried), the bundle `bundle`; a
  policy is `enforced` only when it carries the version the agent
  wants in force (the current one, or the one that last passed its
  check), so never before fd has loaded the bundle with it. Until then
  it is `pending` while that bundle is compiled and loaded (`loading`:
  True, or the reason to give, WRITING), else refused, saying why
  (`failure`, the compile, load or table write that failed) and what
  of it is in force. A policy deleted is pending (then refused) while
  the running bundle still carries it. `carried` None: what the bundle
  carries is not known, and the resolution alone is said. `digests`:
  the version of each one listed `enforced`. Each row of `pending` and
  `refused` has its `state`: pending, previous, refused, skipped or
  partial (f_agent_firewall_policies).
  """
  skipped = skipped or {}
  partial = partial or {}
  out = {"policies": len(resolution.status), "enforced": [],
         "refused": [], "pending": []}
  if bundle is not None:
    out["bundle"] = bundle
  if carried is not None and loading:
    out["loading"] = True
  v = Versions(out, carried, loading, failure)
  for name, st in sorted(resolution.status.items()):
    want = (None if name in skipped
            else st.digest if st.state == "enforced"
            else st.in_force if st.state == "previous" else None)
    if want is not None and not v.want(name, want):
      continue
    if want is None and not v.out_of_force(
        name, skipped.get(name) or st.reason):
      continue
    if name in skipped:
      v.row("refused", name, skipped[name], "none on this node",
            "skipped")
    elif name in partial and st.state == "enforced":
      v.row("refused", name, partial[name], PARTIAL, "partial")
    elif st.state == "enforced":
      v.enforced(name, st.digest)
    else:
      v.row("refused", name, st.reason,
            "the previous version" if st.state == "previous" else "none",
            st.state)
  v.deleted(resolution.status)
  return out

# ---------------------------------------------------------------------------
# f-agent firewall test: the same check, offline
# ---------------------------------------------------------------------------

def load_documents(text):
  """The FirewallPolicy objects in a YAML or JSON stream (a List's
  items too); ValueError when it is neither."""
  docs = None
  try:
    import yaml  # noqa: PLC0415 - fwl's dependency, there when fwl is
    docs = [d for d in yaml.safe_load_all(text) if d]
  except ImportError:
    docs = [json.loads(text)]
  except Exception as exc:  # noqa: BLE001 - yaml's errors, as one
    raise ValueError(f"not YAML: {_one_line(exc)}") from exc
  out = []
  for d in docs:
    if not isinstance(d, dict):
      raise ValueError("a document is not an object")
    if d.get("kind") == "List":
      out += [i for i in d.get("items") or [] if i.get("kind") == KIND]
    elif d.get("kind") == KIND:
      out.append(d)
  return out

def format_check(c):
  """A Checked, for a person."""
  lines = [f"{'PASS' if c.ok else 'FAIL'}  FirewallPolicy {c.name}"]
  for r in c.results:
    lines.append(f"  {'pass' if r.passed else 'FAIL'}  {r.name}"
                 + (f" -- {r.detail}" if r.detail else ""))
  if c.error:
    lines.append(f"  refused: {c.error}")
  elif c.embedded is not None:
    for (zone, hook), rules in c.embedded.blocks:
      n = sum(1 for r in rules if r.emitted is not None)
      m = sum(1 for r in rules if getattr(r, "by_name", False))
      lines.append(f"  @{hook}({zone}): {n} rule{'' if n == 1 else 's'} "
                   "in the node's policy"
                   + (f", {m} by name (decided by f-l7, where the node "
                      "has Layer 7)" if m else ""))
  return "\n".join(lines)

def test_cli(argv=None, out=None, err=None, stdin=None, checker=check):
  """`f-agent firewall test FILE...`: 0 every policy passes, 1 some is
  refused, 2 nothing to check."""
  out, err = out or sys.stdout, err or sys.stderr
  stdin = stdin or sys.stdin
  ap = argparse.ArgumentParser(
    prog="f-agent firewall test",
    description="Check FirewallPolicies as f-agent does before putting "
    "them in force -- the spec, the program, what a node can embed, and "
    "the policy's own .pkt tests -- with fwl's BPF oracle too where the "
    "kernel allows it.")
  ap.add_argument("files", nargs="+", metavar="FILE",
                  help="YAML or JSON with FirewallPolicy objects; - is "
                  "standard input")
  ap.add_argument("--no-bpf", action="store_true",
                  help="the specification and interpreter oracles only, "
                  "as the agent runs them")
  ap.add_argument("--json", action="store_true", help="JSON output")
  args = ap.parse_args(argv)
  objs = []
  for f in args.files:
    try:
      text = stdin.read() if f == "-" else open(f, encoding="utf-8").read()
      objs += load_documents(text)
    except (OSError, ValueError) as exc:
      print(f"f-agent firewall test: {f}: {exc}", file=err)
      return 2
  if not objs:
    print("f-agent firewall test: no FirewallPolicy in "
          + ", ".join(args.files), file=err)
    return 2
  checks = [checker(FirewallPolicy.from_api(o), bpf=not args.no_bpf)
            for o in objs]
  if args.json:
    print(json.dumps([{
      "name": c.name, "ok": c.ok, "error": c.error,
      "tests": [dataclasses.asdict(r) for r in c.results]}
      for c in checks], indent=2, sort_keys=True), file=out)
  else:
    print("\n".join(format_check(c) for c in checks), file=out)
  return 0 if all(c.ok for c in checks) else 1

def cli(argv=None, out=None, err=None):
  """`f-agent firewall ...`."""
  err = err or sys.stderr
  argv = list(sys.argv[1:] if argv is None else argv)
  if argv[:1] == ["test"]:
    return test_cli(argv[1:], out, err)
  print("usage: f-agent firewall test FILE...", file=err)
  return 2
