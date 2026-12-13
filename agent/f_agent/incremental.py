"""Incremental translation: a change costs what it changes.

docs/performance.md, "Cluster size", finding 4 and follow-up 9. A full
translation (translate.translate) reads the whole cluster: at 30 pods a
node it is about half a second per 1,000 nodes, so before this every
event that changed anything -- a pod replaced anywhere, a Service, a
node joining -- cost a whole-cluster pass, and with pods churning the
agent ran them back to back.

`Engine` keeps what a translation derives -- which pod holds each
address and with which identity, which identities each selector holds,
every table as counted entries -- and takes a change as the keys of the
objects that changed (agent.Store.take). Each table entry is counted
once per thing that produces it, so a change is the entries its old
objects produced taken away and its new ones' added, and the tables'
delta since the last pass is what crossed zero. That delta is what the
reconciler writes (reconcile.Reconciler.sync), instead of diffing every
table whole.

**What each change costs.** A pod added, deleted or relabelled: its
address's entry, and if its label set is new or the last of its kind,
that identity matched against the selectors of its own namespace and
the cluster-wide ones, and each term over a selector that gained or
lost it written for that identity alone. A namespace relabelled: its
pods, as relabels. A NetworkPolicy: its terms, their selectors matched
against their own namespace's identities. A Service or EndpointSlice:
that Service (services.Planner, given what changed). A node: its rows
in the node tables and its addresses' ipcache entries; Services with
NodePorts or external frontends are planned again, since they read the
other nodes.

**What it does not take** (`NeedFull`; the agent runs translate.translate
and diffs every table, as before, and builds the engine again): any
FQDNPolicy in the cluster (fqdn.py's tables read the DNS Service's
backends and every pod's address; not worth the machinery while they
are rare); a change to the FirewallPolicies in force on this node, or
one of them with rules by name (whose tables hold this node's pods'
addresses, as FQDNPolicy's tls does); this
node's own Node object changing; the cluster's address families
changing (a first IPv6 podCIDR); a Services table too small for what
the cluster wants (services.Planner._fit). None of those is churn.

**Equal to a full translation, by construction and by test.** Every
table entry is produced by the same functions translate.py uses
(terms_for, PodSel.matches, _port_texts, render, the node tables'
helpers over one node at a time); what this module adds is only which
of them to call again. tests/test_incremental.py applies random event
sequences and compares the engine's plan with translate.translate's
after every step -- two allocators side by side, so new identities and
Service numbers are numbered in the same order -- and the agent
compares the two at every periodic full pass, and on a sample of
incremental passes with `--verify-incremental` (agent.py).

The tables of the plan it returns are live views of its counts: valid
until the next `update`.
"""

import dataclasses
import ipaddress
import types

from f_agent import firewall as fwpol
from f_agent import identity as ids
from f_agent import model
from f_agent import services as svcs
from f_agent import translate

class NeedFull(Exception):
  """The change is one the engine does not take: translate whole.
  `code` names why, for a metric's label."""

  def __init__(self, message, code="unsupported"):
    super().__init__(message)
    self.code = code

@dataclasses.dataclass
class Changes:
  """What changed in the store since its last `take` (agent.Store):
  {Cluster attribute: keys of the objects added, changed or deleted};
  whether the identity numbering may have changed; and which take this
  is, so that a pass knows none was missed."""
  keys: dict
  touched: bool = False
  seq: int = 0

class Peek:
  """An allocator that numbers nothing: what `allocator` has, and for
  anything it has not, a number no identity has. A translation over it
  changes nothing the agent keeps (the agent's check of the engine:
  an identity the engine did not number shows as a difference)."""

  def __init__(self, allocator):
    self.allocator = allocator
    self.made = 0

  def get(self, space, key):
    """The allocator's identity of `key`, or a number nobody has."""
    peek = getattr(self.allocator, "peek", None)
    n = peek(space, key) if peek is not None else None
    if n is None:
      self.made += 1
      n = 0xFFFF0000 + self.made
    return n

  def retain(self, live):
    """Nothing: the allocator keeps what it has."""

class Counted:
  """A table as counted entries: an entry is in it while something
  produces it. `take` is what crossed zero since the last `take`."""

  __slots__ = ("count", "added", "removed")

  def __init__(self):
    self.count = {}
    self.added = set()
    self.removed = set()

  def add(self, entry):
    """One more producer of `entry`."""
    c = self.count.get(entry)
    if c:
      self.count[entry] = c + 1
      return
    self.count[entry] = 1
    if entry in self.removed:
      self.removed.discard(entry)
    else:
      self.added.add(entry)

  def remove(self, entry):
    """One producer of `entry` fewer."""
    c = self.count[entry]
    if c > 1:
      self.count[entry] = c - 1
      return
    del self.count[entry]
    if entry in self.added:
      self.added.discard(entry)
    else:
      self.removed.add(entry)

  def entries(self):
    """The entries, as a live view."""
    return self.count.keys()

  def take(self):
    """(added, removed) since the last take."""
    out = (self.added, self.removed)
    self.added, self.removed = set(), set()
    return out

class _Sel:
  """A selector the tables read, and the identities it holds."""

  __slots__ = ("sel", "refs", "members", "terms", "iso", "fw")

  def __init__(self, sel):
    self.sel = sel
    self.refs = 0
    self.members = set()
    # (direction, Term) of every term over it.
    self.terms = {}
    # The directions it is a policy's subject in (iso_in, iso_eg).
    self.iso = set()
    # The FirewallPolicy selector tables it is.
    self.fw = []

@dataclasses.dataclass
class _Policy:
  """What one NetworkPolicy contributes."""
  terms: list
  # (direction, selector name) per direction it isolates.
  subjects: list
  warnings: list
  # The names of the named ports its rules use: its terms depend on
  # which identities have them (translate._expand).
  named: frozenset

@dataclasses.dataclass
class _Picked:
  """The pod an address resolves to (translate._pick_pods)."""
  address: str
  pod: object
  key: object
  # Its IPv6 address, canonical, on a dual-stack cluster; "" otherwise.
  ip6: str

def _one(node):
  """A cluster of `node` alone, for translate's node-table helpers."""
  return types.SimpleNamespace(nodes={node.name: node})

def _canon6(addr):
  return str(ipaddress.IPv6Address(addr))

# The node tables, by name: translate's helper for each, given a
# cluster of one node. All are kept; the plan holds those its
# configuration has.
_NODE_TABLES = {
  "cluster": lambda one: translate.cluster_ranges(one),
  "cluster6": lambda one: translate.cluster_ranges6(one),
  "podnets": lambda one: translate.pod_ranges(one, 4),
  "dsr_peers": translate.dsr_ranges,
  "podnets6": lambda one: translate.pod_ranges(one, 6),
  "nodes": translate.node_map,
  "nodes6": translate.node_map6,
}

def everything(cluster):
  """A change of every object `cluster` has: what `Engine.build`
  takes."""
  return {f.name: set(getattr(cluster, f.name))
          for f in dataclasses.fields(model.Cluster)}

class Engine:
  """Incremental translation (the module docstring).

  `allocator`, `numbers` and `planner` are the agent's own, shared with
  its full passes: what one numbered or planned, the other reads.
  """

  def __init__(self, config, allocator, numbers, planner):
    self.config = config
    self.allocator = allocator
    self.numbers = numbers
    self.planner = planner
    self.live = False
    # Counts the plans made; a plan's deltas are from `base`.
    self.version = 0
    self._reset()

  # -- State -----------------------------------------------------------------

  def _reset(self):
    self.live = False
    self.built = False
    self.dual = False
    self.fw_sig = None
    self.fw_here = []
    self.fw_skipped = {}
    # Inputs as last taken.
    self.pods = {}
    self.namespaces = {}
    self.nodes = {}
    self.slices = {}
    self.extra = {}
    self.extra6 = {}
    self.n_nodes = 0
    self.n4 = 0
    self.n6 = 0
    # Pods by namespace (every pod, to relabel on a namespace change).
    self.ns_pods = {}
    # Address resolution: pod key -> (address, pod as found) of every
    # pod with an address; address -> the pod keys claiming it; address
    # -> the pod key that holds it, and what it was picked as.
    self.claim = {}
    self.claims = {}
    self.winner = {}
    self.picked = {}
    # IPv6 address (canonical) -> the picked pods that have it.
    self.ip6_owners = {}
    # Addresses of nodes and of f-cni's records, to their owners.
    self.node_addr4 = {}
    self.node_addr6 = {}
    self.extra_by4 = {}
    self.extra_by6 = {}
    # The ipcache entries each address makes.
    self.ipc4 = {}
    self.ipc6 = {}
    # Identities: IdentityKey -> picked pod keys; its number; by number;
    # the selectors it is in. Keys by namespace.
    self.key_pods = {}
    self.ident_of = {}
    self.key_by_ident = {}
    self.member_of = {}
    self.keys_by_ns = {}
    self.alloc_version = None
    # The outputs translate.Plan carries.
    self.pod_idents = {}
    self.identities = {}
    self.selectors = {}
    # Selectors: name -> _Sel; PodSels by namespace (None: every one).
    self.sels = {}
    self.sels_by_ns = {}
    # Selector name -> how many distinct terms name it.
    self.sel_terms = {}
    # Distinct terms, by direction: Term -> how many policies make it.
    self.terms = {"Ingress": {}, "Egress": {}}
    # Policy subjects, by direction: selector name -> policies.
    self.subjects = {"Ingress": {}, "Egress": {}}
    self.policies = {}
    # The ipBlock families of the distinct terms, by direction.
    self.block_fams = {"Ingress": {}, "Egress": {}}
    # ipBlock prefixes: prefix -> selectors naming it; its identity.
    self.prefix_refs = {}
    self.cidr_ids = {}
    # Services: slices by Service, those classified by source.
    self.index = {}
    self.classified = set()
    self.ctx = None
    # The tables.
    self.tables = {name: Counted() for name in (
      "ipcache", "ipcache6", "cluster", "cluster6", "podnets",
      "podnets6", "dsr_peers", "nodes", "nodes6", "cidrcache",
      "cidrcache6",
      "iso_in", "iso_eg", "pol_in", "pol_eg")}
    # translate's isolation sets always hold `init`.
    for name in ("iso_in", "iso_eg"):
      self.tables[name].add(str(ids.INIT))
    self.node_rows = {}
    self.fw_tables = {}

  # -- Selectors -------------------------------------------------------------

  def _register(self, sel):
    """One more reference to `sel`: its record, matched when new."""
    name = sel.name()
    rec = self.sels.get(name)
    if rec is None:
      rec = self.sels[name] = _Sel(sel)
      if isinstance(sel, translate.PodSel):
        self.sels_by_ns.setdefault(sel.namespace, {})[name] = rec
        keys = (self.keys_by_ns.get(sel.namespace, ())
                if sel.namespace is not None else self.key_pods)
        for key in keys:
          if sel.matches(key):
            rec.members.add(self.ident_of[key])
            self.member_of[key].add(name)
      else:
        rec.members = {i for p, i in self.cidr_ids.items()
                       if sel.contains(p)}
    rec.refs += 1
    return rec

  def _unregister(self, name):
    rec = self.sels[name]
    rec.refs -= 1
    if rec.refs:
      return
    del self.sels[name]
    if isinstance(rec.sel, translate.PodSel):
      del self.sels_by_ns[rec.sel.namespace][name]
      if not self.sels_by_ns[rec.sel.namespace]:
        del self.sels_by_ns[rec.sel.namespace]
      for ident in rec.members:
        self.member_of[self.key_by_ident[ident]].discard(name)

  def _peers(self, term):
    if term.peer == "any":
      return ("*",)
    return [str(i) for i in self.sels[term.peer.name()].members]

  def _term_rows(self, term, pairs, add):
    table = self.tables["pol_in" if term[0] == "Ingress" else "pol_eg"]
    op = table.add if add else table.remove
    for tail in translate._port_texts(term[1]):
      for local, peer in pairs:
        op(f"{local}/{peer}/{tail}")

  def _member(self, name, ident, add):
    """`ident` joins (`add`) or leaves selector `name`: every term over
    it, the isolation sets it is a subject of, its FirewallPolicy
    tables."""
    rec = self.sels[name]
    if not add:
      rec.members.discard(ident)
    for dt in rec.terms:
      t = dt[1]
      lname = t.local.name()
      pname = None if t.peer == "any" else t.peer.name()
      pairs = []
      if lname == name:
        pairs += [(ident, p) for p in self._peers(t)]
      if pname == name:
        pairs += [(loc, ident) for loc in self.sels[lname].members]
        if lname == name:
          pairs.append((ident, ident))
      self._term_rows(dt, pairs, add)
    for d in rec.iso:
      table = self.tables["iso_in" if d == "Ingress" else "iso_eg"]
      (table.add if add else table.remove)(str(ident))
    for prefix in rec.fw:
      table = self.fw_tables[prefix]
      (table.add if add else table.remove)(str(ident))
    if add:
      rec.members.add(ident)

  def _term(self, direction, term, add):
    """A distinct term appears or goes: its rows, its selectors."""
    dt = (direction, term)
    names = [term.local.name()]
    if term.peer != "any":
      names.append(term.peer.name())
    if add:
      for sel, name in zip((term.local, term.peer), names):
        rec = self._register(sel)
        rec.terms[dt] = None
        self._sel_term(name, sel, 1)
      fam = self._block_family(term)
      if fam:
        c = self.block_fams[direction]
        c[fam] = c.get(fam, 0) + 1
    pairs = [(loc, p) for loc in self.sels[names[0]].members
             for p in self._peers(term)]
    self._term_rows(dt, pairs, add)
    if not add:
      for name in names:
        rec = self.sels[name]
        rec.terms.pop(dt, None)
        self._sel_term(name, rec.sel, -1)
        self._unregister(name)
      fam = self._block_family(term)
      if fam:
        c = self.block_fams[direction]
        c[fam] -= 1
        if not c[fam]:
          del c[fam]

  @staticmethod
  def _block_family(term):
    if isinstance(term.peer, translate.BlockSel):
      return term.peer.family
    return None

  def _sel_term(self, name, sel, sign):
    n = self.sel_terms.get(name, 0) + sign
    if n:
      self.sel_terms[name] = n
      if sign > 0 and n == 1:
        self.selectors[name] = sel.describe()
        if isinstance(sel, translate.BlockSel):
          for p in (sel.cidr,) + sel.excepts:
            self.prefix_refs[p] = self.prefix_refs.get(p, 0) + 1
    else:
      del self.sel_terms[name]
      del self.selectors[name]
      if isinstance(sel, translate.BlockSel):
        for p in (sel.cidr,) + sel.excepts:
          self.prefix_refs[p] -= 1
          if not self.prefix_refs[p]:
            del self.prefix_refs[p]

  def _subject(self, direction, sel, add):
    name = sel.name()
    counts = self.subjects[direction]
    if add:
      n = counts.get(name, 0) + 1
      counts[name] = n
      if n > 1:
        return
      rec = self._register(sel)
      rec.iso.add(direction)
      table = self.tables["iso_in" if direction == "Ingress" else "iso_eg"]
      for i in rec.members:
        table.add(str(i))
      return
    counts[name] -= 1
    if counts[name]:
      return
    del counts[name]
    rec = self.sels[name]
    rec.iso.discard(direction)
    table = self.tables["iso_in" if direction == "Ingress" else "iso_eg"]
    for i in rec.members:
      table.remove(str(i))
    self._unregister(name)

  # -- Policies --------------------------------------------------------------

  def _policy(self, key, policy, add):
    if add:
      warnings = []
      spec = policy.spec
      subject = translate.PodSel.make(policy.namespace,
                                      spec.get("podSelector") or {})
      subjects = [(d, subject) for d in translate.policy_types(spec)
                  if d in ("Ingress", "Egress")]
      terms = translate.terms_for(policy, self.key_pods, warnings,
                                  self.dual)
      rec = _Policy(terms, subjects, warnings, _named_ports(spec))
      self.policies[key] = rec
    else:
      rec = self.policies.pop(key)
    for d, sel in rec.subjects:
      self._subject(d, sel, add)
    for d, t in rec.terms:
      counts = self.terms[d]
      if add:
        n = counts.get(t, 0) + 1
        counts[t] = n
        if n == 1:
          self._term(d, t, True)
      else:
        counts[t] -= 1
        if not counts[t]:
          del counts[t]
          self._term(d, t, False)

  def _blocks(self):
    """The ipBlock prefixes after the policies changed: new ones
    numbered (in translate's order), every block selector's members
    brought to them, the cidrcaches."""
    want = set(self.prefix_refs)
    have = set(self.cidr_ids)
    if want == have:
      return False
    for p in have - want:
      ident = self.cidr_ids.pop(p)
      name = "cidrcache" if ipaddress.ip_network(p).version == 4 else (
        "cidrcache6")
      self.tables[name].remove(f"{p}={ident}")
    for p in sorted(want - have, key=lambda p: (
        ipaddress.ip_network(p).version, ipaddress.ip_network(p))):
      ident = self.cidr_ids[p] = self.allocator.get("cidr", p)
      name = "cidrcache" if ipaddress.ip_network(p).version == 4 else (
        "cidrcache6")
      self.tables[name].add(f"{p}={ident}")
    for name, rec in list(self.sels.items()):
      if not isinstance(rec.sel, translate.BlockSel):
        continue
      now = {i for p, i in self.cidr_ids.items() if rec.sel.contains(p)}
      for i in rec.members - now:
        self._member(name, i, False)
      for i in now - rec.members:
        self._member(name, i, True)
    return True

  # -- Nodes -----------------------------------------------------------------

  def _node(self, name, old, new, d4, d6):
    if old is not None:
      for table, rows in self.node_rows.pop(name).items():
        for r in rows:
          self.tables[table].remove(r)
      for a in old.internal_ips:
        _drop(self.node_addr4, a, name)
        d4.add(a)
      for a in old.internal_ips6:
        a = _canon6(a)
        _drop(self.node_addr6, a, name)
        d6.add(a)
    if new is not None:
      one = _one(new)
      rows = {t: f(one) for t, f in _NODE_TABLES.items()}
      self.node_rows[name] = rows
      for table, entries in rows.items():
        for r in entries:
          self.tables[table].add(r)
      for a in new.internal_ips:
        self.node_addr4.setdefault(a, set()).add(name)
        d4.add(a)
      for a in new.internal_ips6:
        a = _canon6(a)
        self.node_addr6.setdefault(a, set()).add(name)
        d6.add(a)
      self.nodes[name] = new
    else:
      self.nodes.pop(name, None)

  def _dual(self, n, n4, n6):
    """translate.dual_stack, from the counts."""
    config = self.config
    if not n:
      return bool(config.ipv6_api)
    if n6 and not n4:
      return True
    return bool(config.ipv6 and n6)

  # -- Pods and addresses ----------------------------------------------------

  def _claim_of(self, pod, extra, extra6):
    """(address, pod as found) as translate._pick_pods finds `pod`, or
    None for a pod it leaves out."""
    if pod is None:
      return None
    if not pod.has_network() and not pod.host_network and (
        pod.key in extra or pod.key in extra6):
      found = dataclasses.replace(pod, ip=extra.get(pod.key, ""),
                                  ip6=pod.ip6 or extra6.get(pod.key, ""))
      return found.address, found
    if not pod.has_network():
      return None
    return pod.address, pod

  def _pick(self, pk, address, cluster, d4, d6, before, fresh):
    found = self.claim[pk][1]
    key = cluster.identity_key(found)
    ip6 = ""
    if self.dual:
      raw = found.ip6 or self.extra6.get(pk, "")
      ip6 = _canon6(raw) if raw else ""
    self.picked[pk] = _Picked(address, found, key, ip6)
    self.winner[address] = pk
    pods = self.key_pods.get(key)
    if pods is None:
      pods = self.key_pods[key] = set()
    before.setdefault(key, len(pods))
    pods.add(pk)
    fresh.append(pk)
    if found.ip:
      d4.add(found.ip)
    if ip6:
      self.ip6_owners.setdefault(ip6, set()).add(pk)
      d6.add(ip6)
    if pk in self.extra6:
      d6.add(_canon6(self.extra6[pk]))

  def _unpick(self, pk, d4, d6, before):
    p = self.picked.pop(pk)
    del self.winner[p.address]
    pods = self.key_pods[p.key]
    before.setdefault(p.key, len(pods))
    pods.discard(pk)
    self.pod_idents.pop(pk, None)
    if p.pod.ip:
      d4.add(p.pod.ip)
    if p.ip6:
      _drop(self.ip6_owners, p.ip6, pk)
      d6.add(p.ip6)
    if pk in self.extra6:
      d6.add(_canon6(self.extra6[pk]))

  def _select(self, address):
    """The claimant translate._pick_pods keeps: the first running one
    by key, else the first."""
    cand = self.claims.get(address)
    if not cand:
      return None
    running = [pk for pk in cand if self.claim[pk][1].phase == "Running"]
    return min(running or cand)

  def _rank(self, pk):
    """Where `pk`'s address comes in translate's by-address order: the
    first pod (by key) claiming it."""
    return min(self.claims[self.picked[pk].address])

  def _ipc4(self, addr, cluster):
    pk = self.winner.get(addr)
    if pk is not None and self.picked[pk].pod.ip == addr:
      return (f"{addr}/32={self.pod_idents[pk]}",)
    nodes = self.node_addr4.get(addr)
    if nodes:
      n = min(nodes)
      return (f"{addr}/32="
              f"{ids.HOST if n == self.config.node_name else ids.REMOTE_NODE}",)
    if any(k not in cluster.pods for k in self.extra_by4.get(addr, ())):
      return (f"{addr}/32={ids.INIT}",)
    return ()

  def _ipc6(self, addr):
    owners = self.ip6_owners.get(addr)
    if owners:
      pk = min(owners, key=self._rank) if len(owners) > 1 else (
        next(iter(owners)))
      return (f"{addr}/128={self.pod_idents.get(pk, ids.INIT)}",)
    if any(k not in self.picked for k in self.extra_by6.get(addr, ())):
      return (f"{addr}/128={ids.INIT}",)
    nodes = self.node_addr6.get(addr)
    if not nodes:
      return ()
    n = min(nodes)
    return (f"{addr}/128="
            f"{ids.HOST if n == self.config.node_name else ids.REMOTE_NODE}",)

  # -- Identities ------------------------------------------------------------

  def _number(self, key):
    """The allocator's number for `key` without making one, or None."""
    number = getattr(self.allocator, "number", None)
    return number(key) if number is not None else None

  def _identity(self, key, ident, add):
    """Identity `ident` (of `key`) enters or leaves the cluster's
    universe: the selectors that hold it."""
    if add:
      self.ident_of[key] = ident
      self.key_by_ident[ident] = key
      self.identities[ident] = key.to_json()
      self.keys_by_ns.setdefault(key.namespace, set()).add(key)
      names = self.member_of[key] = set()
      for group in (self.sels_by_ns.get(key.namespace),
                    self.sels_by_ns.get(None)):
        for name, rec in list((group or {}).items()):
          if rec.sel.matches(key):
            names.add(name)
            self._member(name, ident, True)
      return
    for name in self.member_of.pop(key):
      self._member(name, ident, False)
    del self.ident_of[key]
    self.key_by_ident.pop(ident, None)
    self.identities.pop(ident, None)
    ns = self.keys_by_ns[key.namespace]
    ns.discard(key)
    if not ns:
      del self.keys_by_ns[key.namespace]

  def slice_index(self):
    """services.slice_index of the last pass's cluster, as kept."""
    return _Index(self.index)

  # -- The pass --------------------------------------------------------------

  def build(self, cluster, extra=None, extra6=None, sizes=None,
            resize=True, firewall=()):
    """The plan of `cluster` from nothing, as translate.translate makes
    it (with every identity and Service number it would make). The
    engine is live from here."""
    self._reset()
    try:
      plan = self._step(cluster, everything(cluster), False, extra or {},
                        extra6 or {}, sizes, resize, list(firewall))
    except Exception:
      self._reset()
      raise
    plan.deltas = None
    self.live = True
    return plan

  def update(self, cluster, changes, touched=False, extra=None,
             extra6=None, sizes=None, resize=True, firewall=()):
    """The plan of `cluster`, which is the last pass's but for the
    objects `changes` names ({Cluster attribute: keys}); `touched`: the
    identity numbering may have changed. Raises NeedFull for a change
    it does not take (the module docstring); the engine is then not
    live until it is built again."""
    if not self.live:
      raise NeedFull("not built", "not_built")
    try:
      return self._step(cluster, changes, touched, extra or {},
                        extra6 or {}, sizes, resize, list(firewall))
    except Exception:
      self.live = False
      raise

  def _step(self, cluster, changes, touched, extra, extra6, sizes, resize,
            firewall):
    config = self.config
    me = config.node_name
    if getattr(cluster, "fqdn_policies", None):
      raise NeedFull("FQDNPolicies are translated whole", "fqdn")
    node_keys = changes.get("nodes", ())
    if self.built and me in node_keys:
      raise NeedFull("this node's Node changed", "node")
    n, n4, n6 = self.n_nodes, self.n4, self.n6
    for name in node_keys:
      for node, sign in ((self.nodes.get(name), -1),
                         (cluster.nodes.get(name), 1)):
        if node is not None:
          n += sign
          n4 += sign * bool(node.pod_cidr)
          n6 += sign * bool(node.pod_cidr6)
    dual = self._dual(n, n4, n6)
    if self.built and dual != self.dual:
      raise NeedFull("the cluster's address families changed",
                     "families")
    fw_here, fw_skipped = translate._node_firewall(cluster, config, dual,
                                                   firewall)
    fw_sig = (tuple((fw.name, fw.digest) for fw in fw_here),
              tuple(sorted(fw_skipped.items())))
    if self.built and fw_sig != self.fw_sig:
      raise NeedFull("the FirewallPolicies in force changed",
                     "firewall")
    if any(fw.by_name() for fw in fw_here):
      # Their source tables hold this node's pods' addresses
      # (translate._firewall_partial), as an FQDNPolicy's tls does.
      raise NeedFull("FirewallPolicies with rules by name are translated "
                     "whole", "firewall")
    # From here the engine changes: an exception leaves it not live.
    self.live = False
    first = not self.built
    if first:
      self.dual = dual
      self.fw_sig = fw_sig
      self.fw_here, self.fw_skipped = fw_here, fw_skipped
      for row in translate.cluster_ranges(
          types.SimpleNamespace(nodes={}), config.cluster_cidrs):
        self.tables["cluster"].add(row)
      for row in translate.cluster_ranges6(
          types.SimpleNamespace(nodes={}), config.cluster_cidrs):
        self.tables["cluster6"].add(row)
      self._firewall(fw_here)
    self.n_nodes, self.n4, self.n6 = n, n4, n6
    d4, d6 = set(), set()
    for name in node_keys:
      self._node(name, self.nodes.get(name), cluster.nodes.get(name), d4,
                 d6)

    # f-cni's records: an address each, which reads `init` until its pod
    # is known (and on IPv6 until it holds the address).
    dirty_pods = set(changes.get("pods", ()))
    for old_map, new_map, index, canon, marks in (
        (self.extra, extra, self.extra_by4, str, d4),
        (self.extra6, extra6, self.extra_by6, _canon6, d6)):
      for k in set(old_map) | set(new_map):
        a, b = old_map.get(k), new_map.get(k)
        if a == b:
          continue
        if a:
          _drop(index, canon(a), k)
          marks.add(canon(a))
        if b:
          index.setdefault(canon(b), set()).add(k)
          marks.add(canon(b))
        dirty_pods.add(k)
    self.extra, self.extra6 = dict(extra), dict(extra6)
    claim6 = self.extra6 if dual else {}

    for ns in changes.get("namespaces", ()):
      new = cluster.namespaces.get(ns)
      if new is None:
        self.namespaces.pop(ns, None)
      else:
        self.namespaces[ns] = new
      dirty_pods |= self.ns_pods.get(ns, set())

    touched_addrs = set()
    for pk in dirty_pods:
      pod = cluster.pods.get(pk)
      old = self.pods.get(pk)
      if (pod is None) != (old is None) and pk in self.extra:
        d4.add(self.extra[pk])
      if old is not None:
        _drop(self.ns_pods, old.namespace, pk)
      if pod is not None:
        self.ns_pods.setdefault(pod.namespace, set()).add(pk)
        self.pods[pk] = pod
      else:
        self.pods.pop(pk, None)
      was = self.claim.pop(pk, None)
      if was is not None:
        _drop(self.claims, was[0], pk)
        touched_addrs.add(was[0])
      now = self._claim_of(pod, self.extra, claim6)
      if now is not None:
        self.claim[pk] = now
        self.claims.setdefault(now[0], set()).add(pk)
        touched_addrs.add(now[0])

    before = {}
    fresh = []
    for address in touched_addrs:
      old = self.winner.get(address)
      if old is not None:
        self._unpick(old, d4, d6, before)
    for address in touched_addrs:
      new = self._select(address)
      if new is not None:
        self._pick(new, address, cluster, d4, d6, before, fresh)

    # Identities: the label sets new to the cluster numbered, in the
    # order translate.translate meets them (by address).
    entering = [k for k, was in before.items()
                if not was and self.key_pods.get(k)]
    leaving = [k for k, was in before.items()
               if was and not self.key_pods.get(k)]
    for k in leaving:
      del self.key_pods[k]
    for k in [k for k, was in before.items()
              if not was and not self.key_pods.get(k)]:
      self.key_pods.pop(k, None)
    renumber = []
    version = getattr(self.allocator, "version", None)
    if touched or version != self.alloc_version:
      for k, ident in self.ident_of.items():
        if k in self.key_pods and self._number(k) != ident:
          renumber.append(k)
    self.alloc_version = version
    prepare = getattr(self.allocator, "prepare", None)
    if prepare is not None and (entering or renumber):
      prepare(entering + renumber)
    entering.sort(key=lambda k: min(self._rank(pk)
                                    for pk in self.key_pods[k]))
    for k in leaving:
      self._identity(k, self.ident_of[k], False)
    for k in renumber:
      self._identity(k, self.ident_of[k], False)
    for k in entering + renumber:
      self._identity(k, self.allocator.get("pod", k), True)
      for pk in self.key_pods[k]:
        p = self.picked[pk]
        self.pod_idents[pk] = self.ident_of[k]
        if p.pod.ip:
          d4.add(p.pod.ip)
        if p.ip6:
          d6.add(p.ip6)
    for pk in fresh:
      if pk in self.picked:
        self.pod_idents[pk] = self.ident_of[self.picked[pk].key]

    # NetworkPolicies: those that changed, and those whose named ports
    # resolve against identities that came or went.
    dirty_pols = set(changes.get("policies", ()))
    moved = entering + leaving + renumber
    if moved:
      for key, rec in self.policies.items():
        if rec.named and any(name == port[0] for k in moved
                             for port in k.ports for name in rec.named):
          dirty_pols.add(key)
    for key in sorted(dirty_pols):
      if key in self.policies:
        self._policy(key, None, False)
      policy = cluster.policies.get(key)
      if policy is not None:
        self._policy(key, policy, True)
    blocks_moved = self._blocks()
    if first or entering or leaving or renumber or blocks_moved:
      self.allocator.retain(
        [("pod", k) for k in self.key_pods]
        + [("cidr", p) for p in self.cidr_ids])

    for addr in d4:
      self._replace(self.ipc4, "ipcache", addr, self._ipc4(addr, cluster))
    if dual:
      for addr in d6:
        self._replace(self.ipc6, "ipcache6", addr, self._ipc6(addr))

    svc_tables, svc_warnings = self._services(cluster, changes, node_keys,
                                              dual, sizes, resize, first)
    self.built = True
    plan = self._plan(cluster, dual, svc_tables, svc_warnings)
    self.live = True
    return plan

  def _replace(self, rows, table, addr, new):
    old = rows.get(addr, ())
    if old == new:
      return
    t = self.tables[table]
    for r in old:
      t.remove(r)
    for r in new:
      t.add(r)
    if new:
      rows[addr] = new
    else:
      rows.pop(addr, None)

  def _firewall(self, fw_here):
    """The FirewallPolicies' tables: each one's selector and its own
    tables (translate.translate's)."""
    for fw in fw_here:
      table = self.fw_tables[fw.prefix] = Counted()
      if fw.pod_selector is not None:
        sel = translate.PodSel.make(None, fw.pod_selector or {},
                                    fw.ns_selector or {})
        rec = self._register(sel)
        rec.fw.append(fw.prefix)
        for i in rec.members:
          table.add(str(i))
      if fwpol.HOST_ZONE in fw.zones():
        table.add(str(ids.HOST))
      for t in fw.tables:
        if not t.learned:
          static = self.fw_tables[fw.table_name(t.name)] = Counted()
          for e in t.entries:
            static.add(e)

  def _services(self, cluster, changes, node_keys, dual, sizes, resize,
                first):
    config = self.config
    keys = set(changes.get("services", ()))
    for sk in changes.get("slices", ()):
      old = self.slices.get(sk)
      new = cluster.slices.get(sk)
      for sl in (old, new):
        if sl is not None:
          keys.add(f"{sl.namespace}/{sl.service}")
      if old is not None and old.proxied:
        group = self.index.get((old.namespace, old.service))
        if new is None or not new.proxied or (
            (new.namespace, new.service) != (old.namespace, old.service)):
          group.pop(sk, None)
          if not group:
            del self.index[(old.namespace, old.service)]
      if new is not None:
        self.slices[sk] = new
        if new.proxied:
          self.index.setdefault((new.namespace, new.service), {})[sk] = new
      else:
        self.slices.pop(sk, None)
    origins_was = bool(self.classified)
    for key in changes.get("services", ()):
      svc = cluster.services.get(key)
      if svc is not None and svcs.classified(svc):
        self.classified.add(key)
      else:
        self.classified.discard(key)
    if (first or node_keys or self.ctx is None
        or (config.nodeports and origins_was != bool(self.classified))):
      self.ctx = svcs._Context.of(
        cluster, config.node_name, config.nodeports, dual,
        config.remote_nodeports,
        origins=config.nodeports and bool(self.classified))
    tables, warnings = self.planner.plan(
      cluster, self.numbers, config.node_name, config.nodeports,
      ipv6=dual, remote_nodeports=config.remote_nodeports,
      sizes=sizes, ceiling=config.services_max, resize=resize,
      changed=None if first else keys, index=_Index(self.index),
      ctx=self.ctx, views=True)
    if self.planner.dropped:
      raise NeedFull("a Services table is too small for the cluster",
                     "services_max")
    return tables, warnings

  def _plan(self, cluster, dual, svc_tables, svc_warnings):
    config = self.config
    tables, roles = {}, {}
    t = self.tables

    def put(name, role):
      tables[name] = t[name].entries()
      roles[name] = role
    put("ipcache", "ipcache")
    if dual:
      put("ipcache6", "ipcache")
    if config.masquerade:
      put("cluster", "cluster")
    if dual and config.masq6:
      put("cluster6", "cluster")
    if config.dsr:
      put("dsr_peers", "cluster")
    if config.wireguard:
      put("podnets", "cluster")
      if dual:
        put("podnets6", "cluster")
    if config.tunnel:
      put("nodes", "nodes")
      if dual:
        put("nodes6", "nodes")
    for name, entries in svc_tables.items():
      tables[name] = entries
      roles[name] = ("backend" if name.startswith("svc_backends")
                     else "origin" if name.startswith("svc_origins")
                     else "affinity" if name == "svc_affinity"
                     else "service")
    blocks = tuple(f for f in (4, 6)
                   if f in self.block_fams["Ingress"]
                   or f in self.block_fams["Egress"])
    if 4 in blocks:
      put("cidrcache", "cidrcache")
    if 6 in blocks:
      put("cidrcache6", "cidrcache")
    for fw in self.fw_here:
      tables[fw.prefix] = self.fw_tables[fw.prefix].entries()
      roles[fw.prefix] = "selector"
      for tb in fw.tables:
        if not tb.learned:
          name = fw.table_name(tb.name)
          tables[name] = self.fw_tables[name].entries()
          roles[name] = tb.role
    put("iso_in", "iso")
    put("iso_eg", "iso")
    put("pol_in", "policy")
    put("pol_eg", "policy")
    warnings = [w for key in sorted(k for k, p in self.policies.items()
                                    if p.warnings)
                for w in self.policies[key].warnings]
    warnings += svc_warnings
    for name in ("pol_in", "pol_eg"):
      if len(tables[name]) > translate.POLICY_MAX:
        warnings.append(
          f"{name}: the NetworkPolicies admit {len(tables[name])} (local, "
          f"peer, port) entries and the table holds "
          f"{translate.POLICY_MAX}; fd will refuse the write and the node "
          f"keeps enforcing what it had")
    planner = self.planner
    text = translate.render(
      config, dual=dual, origins="svc_origins" in svc_tables,
      affinity="svc_affinity" in svc_tables, blocks=blocks,
      blocks_in=tuple(sorted(self.block_fams["Ingress"])),
      blocks_eg=tuple(sorted(self.block_fams["Egress"])),
      sizes=planner.sizes, fqdn_on=False, firewall=self.fw_here)
    deltas = {}
    for name, table in t.items():
      delta = table.take()
      if name in tables:
        deltas[name] = delta
    for name, table in self.fw_tables.items():
      deltas[name] = table.take()
    if planner.delta is None:
      deltas = None
    else:
      for name in svc_tables:
        deltas[name] = planner.delta.get(name, (set(), set()))
    base = self.version
    self.version += 1
    plan = translate.Plan(
      text=text, tables=tables, roles=roles,
      selectors=dict(self.selectors), pod_idents=self.pod_idents,
      warnings=warnings, identities=self.identities,
      sizes=dict(planner.sizes), dropped=planner.dropped,
      wanted=dict(planner.wanted),
      firewall={fw.name: fw.digest for fw in self.fw_here},
      firewall_skipped=dict(self.fw_skipped))
    plan.version = self.version
    plan.base = base
    plan.deltas = deltas
    return plan

class _Index:
  """services.slice_index's shape over the engine's slices by Service."""

  def __init__(self, groups):
    self.groups = groups

  def get(self, key, default=()):
    """The slices of Service `key` ((namespace, name))."""
    group = self.groups.get(key)
    return list(group.values()) if group else default

def _drop(index, key, value):
  """`value` out of the set `index[key]`, and the key with its last."""
  group = index.get(key)
  if group is None:
    return
  group.discard(value)
  if not group:
    del index[key]

def _named_ports(spec):
  """The names of the named ports a NetworkPolicy's rules use."""
  out = set()
  for field in ("ingress", "egress"):
    for rule in spec.get(field) or []:
      for port in (rule or {}).get("ports") or []:
        value = (port or {}).get("port")
        if isinstance(value, str) and not value.isdigit():
          out.add(value)
  return frozenset(out)

def equal(a, b):
  """What differs between plans `a` and `b`, as a list of names
  (empty: the same plan). The tables are compared as sets."""
  out = []
  for field in ("text", "roles", "selectors", "pod_idents", "warnings",
                "identities", "sizes", "dropped", "wanted", "firewall",
                "firewall_skipped"):
    if _plain(getattr(a, field)) != _plain(getattr(b, field)):
      out.append(field)
  for name in sorted(set(a.tables) | set(b.tables)):
    if set(a.tables.get(name, ())) != set(b.tables.get(name, ())) or (
        (name in a.tables) != (name in b.tables)):
      out.append(f"tables.{name}")
  return out

def _plain(value):
  if isinstance(value, dict):
    return dict(value)
  if isinstance(value, (list, tuple)):
    return list(value)
  return value
