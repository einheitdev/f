"""FQDNPolicy: egress to DNS names, learned from the answers pods get.

docs/kubernetes.md § "Egress to DNS names". NetworkPolicy has no field
for a name, so a namespaced resource of f's own says which names a set
of pods may reach:

    apiVersion: f.einheit.dev/v1alpha1
    kind: FQDNPolicy
    metadata: {namespace: shop, name: payments-out}
    spec:
      podSelector: {matchLabels: {app: checkout}}
      egress:
        - names: ["api.stripe.com", "*.paypal.com"]
          ports: [{port: 443, protocol: TCP}]

**How it combines with NetworkPolicy.** An FQDNPolicy is read as an
egress NetworkPolicy whose peers are names: a pod it selects is
isolated for egress, exactly as NetworkPolicy defines isolation (a pod
is isolated for egress when some policy of Egress type selects it), and
what the pod may send is the union of everything every NetworkPolicy
and every FQDNPolicy selecting it allows. A name allows an address only
for as long as the pod was told it (below); an FQDNPolicy never removes
an allowance a NetworkPolicy makes, and a pod no egress policy selects
stays open. An FQDNPolicy also allows what makes it usable: DNS (UDP
and TCP port 53) to the cluster's DNS Service's backends.

**What a name allows.** The pods' @tc_egress (what is delivered to a
pod) observes every DNS response from a trusted server -- the DNS
Service's backends and ClusterIPs, and `dns-upstream` -- to a flow the
pod opened (conntrack established), and learns each A / AAAA answer
under the class of the name the pod asked for (fwl's `observe
dns_responses`, docs/FWL_V04_SPEC.md § DNS-observed tables). Its
@tc_ingress admits a packet to an address the pod learned when the
policy table holds (the pod's identity, that class, the port). Every
pattern is a class; a pod allowed a pattern is admitted for every class
whose names the pattern covers (`covers`), because the trie classes a
name by its most specific entry and two policies may name overlapping
patterns.

Nothing of this is on the DNS path in userspace: the agent writes the
names, the classes and the trusted servers, and the datapath learns.

**The name the connection says (`tls`).** An address is often shared:
a CDN or a cloud load balancer serves thousands of names from one, and
an answer for `api.stripe.com` admits the pod to every name on it. With

    spec:
      tls: {requireSNIMatch: true}

a TCP connection one of the policy's names admits is also held at the
pod's veth until f-l7 has read its TLS ClientHello (a QUIC connection,
on a UDP port the policy lists, until it has read the ClientHello in
its Initial packets), and is let through
only when the server name it carries (SNI) is one of the names of the
FQDNPolicies that check it and select the pod. `sniSuffices: true`
(off by default: an SNI is the client's claim) admits, on the policy's
TCP and UDP ports, a connection to any address whose SNI is one of those names,
with no answer observed: a client with a long-lived cache, or a
hard-coded address. Either needs Layer 7 on the node (fd.yaml `l7`,
the chart's `l7.enabled`); without it a policy that asks for one
admits nothing by its names, and says so. `sni_plan` below is what
translate.py renders from them.
"""

import dataclasses
import hashlib
import ipaddress
import json
import re

from f_agent import firewall as fwpol
from f_agent import identity as ids

GROUP = "f.einheit.dev"
VERSION = "v1alpha1"
KIND = "FQDNPolicy"
PLURAL = "fqdnpolicies"
API_PATH = f"/apis/{GROUP}/{VERSION}/{PLURAL}"

# The Service whose backends answer the pods' DNS: trusted, and allowed
# to every pod an FQDNPolicy isolates.
DEFAULT_DNS_SERVICE = "kube-system/kube-dns"
DNS_PORT = 53

# One label: letters, digits, `-`, `_`, 1..63 of them; a name of at most
# 253 characters (fwl's table_entries.parse_fqdn_key, the same rule).
_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")
_NAME_MAX = 253


@dataclasses.dataclass
class FQDNPolicy:
  """An f.einheit.dev/v1alpha1 FQDNPolicy."""
  namespace: str
  name: str
  spec: dict
  # For an Event's involvedObject (`kubectl describe` matches by uid).
  uid: str = dataclasses.field(default="", compare=False)

  @property
  def key(self):
    """namespace/name."""
    return f"{self.namespace}/{self.name}"

  @classmethod
  def from_api(cls, obj):
    """From the API object."""
    meta = obj.get("metadata", {})
    return cls(namespace=meta.get("namespace", "default"),
               name=meta.get("name", ""), spec=obj.get("spec") or {},
               uid=meta.get("uid", "") or "")


def parse_pattern(text):
  """A name, `*.` and a name, or `*`, canonical (lowercase, no trailing
  dot); None for anything else."""
  if not isinstance(text, str):
    return None
  t = text.strip().lower().rstrip(".")
  if t == "*":
    return t
  name = t[2:] if t.startswith("*.") else t
  if (not name or len(name) > _NAME_MAX
      or not all(_LABEL_RE.match(lb) for lb in name.split("."))):
    return None
  return t


def covers(q, p):
  """Whether every name pattern `p` is the most specific entry for is a
  name pattern `q` allows.

  A name `p` is covered by itself, by `*` and by `*.s` for every proper
  suffix `s`; a wildcard `*.t` by itself, by `*`, and by `*.s` for `s`
  equal to `t` or a proper suffix of it.
  """
  if q == p or q == "*":
    return True
  if not q.startswith("*."):
    return False
  s = q[2:]
  body = p[2:] if p.startswith("*.") else p
  if p == "*":
    return False
  if p.startswith("*.") and body == s:
    return True
  return body.endswith("." + s)


@dataclasses.dataclass(frozen=True)
class Term:
  """One way an FQDNPolicy allows egress: its pods, to a pattern, on a
  protocol (None: every one) and port (None: every one).

  `sni`: the connection's SNI must be one of the policy's names as well
  (`tls.requireSNIMatch`); `suffices`: a connection whose SNI is one of
  them is admitted to any address (`tls.sniSuffices`). Either only on a
  TCP term with a port, or a UDP one (QUIC) (`terms_for`)."""
  local: object
  pattern: str
  proto: str | None = None
  port: int | None = None
  end_port: int | None = None
  origin: tuple = dataclasses.field(default=(), compare=False)
  sni: bool = False
  suffices: bool = False

  @property
  def by_name(self):
    """Whether f-l7 reads the connection's name for this term."""
    return self.sni or self.suffices

# The fields of an FQDNPolicy's `spec.tls`.
TLS_FIELDS = ("requireSNIMatch", "sniSuffices")

def tls_of(policy, warnings):
  """(requireSNIMatch, sniSuffices) of a policy's `spec.tls`. A value
  that is not a bool is read the stricter way: a requirement as on, a
  relaxation as off."""
  spec = policy.spec if isinstance(policy.spec, dict) else {}
  tls = spec.get("tls")
  if tls is None:
    return False, False
  where = f"FQDNPolicy {policy.key} tls"
  if not isinstance(tls, dict):
    warnings.append(f"{where}: not an object; it is ignored")
    return False, False
  for k in sorted(set(tls) - set(TLS_FIELDS)):
    warnings.append(f"{where}: {k!r} is not a field (one of "
                    f"{', '.join(TLS_FIELDS)}); it is ignored")
  require = tls.get("requireSNIMatch", False)
  if not isinstance(require, bool):
    warnings.append(f"{where}.requireSNIMatch: {require!r} is not true "
                    "or false; read as true")
    require = True
  suffices = tls.get("sniSuffices", False)
  if not isinstance(suffices, bool):
    warnings.append(f"{where}.sniSuffices: {suffices!r} is not true or "
                    "false; read as false")
    suffices = False
  return require, suffices


def _port(port, warnings, where):
  """(proto, port, end) of one `ports` item, or None."""
  if not isinstance(port, dict):
    warnings.append(f"{where}: a port that is not an object allows nothing")
    return None
  proto = (port.get("protocol") or "TCP").upper()
  if proto not in ("TCP", "UDP"):
    warnings.append(f"{where}: protocol {proto} is not enforced; the port "
                    "allows nothing")
    return None
  value = port.get("port")
  if isinstance(value, str) and value.isdigit():
    value = int(value)
  if value is not None and not (isinstance(value, int)
                                and 0 < value < 65536):
    warnings.append(f"{where}: port {value!r} is not a number 1..65535 "
                    "(a named port has no pod to resolve it against); it "
                    "allows nothing")
    return None
  end = port.get("endPort")
  if end is not None and (value is None or not isinstance(end, int)
                          or end < value or end > 65535):
    warnings.append(f"{where}: endPort {end!r} is not a port at or past "
                    f"{value!r}; it is ignored")
    end = None
  return proto.lower(), value, end


def terms_for(policy, podsel, warnings, l7=True):
  """The Terms one FQDNPolicy allows. `podsel(namespace, selector)` is
  translate.PodSel.make: the policy's pods. `l7`: whether the node has
  Layer 7 (f-l7), without which `tls` cannot be enforced: a policy that
  requires the SNI then allows nothing by its names, and `sniSuffices`
  adds nothing."""
  spec = policy.spec if isinstance(policy.spec, dict) else {}
  subject = podsel(policy.namespace, spec.get("podSelector") or {})
  require, suffices = tls_of(policy, warnings)
  if (require or suffices) and not l7:
    said = ("requireSNIMatch: its names allow nothing" if require
            else "sniSuffices is ignored")
    warnings.append(f"FQDNPolicy {policy.key} tls: this node has no "
                    "Layer 7 (the chart's l7.enabled, kubectl f install "
                    f"--l7), so the SNI cannot be read; {said}")
    if require:
      return []
    suffices = False
  out = []
  egress = spec.get("egress")
  if not isinstance(egress, list):
    egress = []
  for i, rule in enumerate(egress):
    rule = rule if isinstance(rule, dict) else {}
    where = f"FQDNPolicy {policy.key} egress[{i}]"
    names = rule.get("names") or []
    patterns = []
    for n in names if isinstance(names, list) else []:
      p = parse_pattern(n)
      if p is None:
        warnings.append(f"{where}: {n!r} is not a DNS name, `*.` and a "
                        "name, or `*`; it allows nothing")
        continue
      patterns.append(p)
    if not patterns:
      warnings.append(f"{where}: no names; the rule allows nothing")
      continue
    ports = rule.get("ports") or []
    port_list = [(None, None, None)] if not ports else [
      p for p in (_port(x, warnings, where) for x in ports)
      if p is not None]
    kept = []
    for proto, port, end in port_list:
      # TLS on TCP, and TLS in QUIC on UDP.
      held = proto in ("tcp", "udp") and port is not None
      if require and not held:
        warnings.append(f"{where}: tls.requireSNIMatch reads the SNI of "
                        "TCP and QUIC connections to named ports, and "
                        f"{_port_words(proto, port)} is not one; it "
                        "allows nothing")
        continue
      if suffices and not held:
        warnings.append(f"{where}: tls.sniSuffices reads the SNI of TCP "
                        f"and QUIC connections to named ports; on "
                        f"{_port_words(proto, port)} the names allow "
                        "only the addresses DNS gave")
      kept.append((proto, port, end, require and held, suffices and held))
    for pattern in sorted(set(patterns)):
      for proto, port, end, sni, suff in kept:
        out.append(Term(subject, pattern, proto, port, end,
                        origin=(policy.key, f"egress[{i}]"), sni=sni,
                        suffices=suff))
  return out


def _port_words(proto, port):
  """A port of a rule, as a warning says it."""
  if proto is None:
    return "every port of every protocol"
  if port is None:
    return f"every {proto.upper()} port"
  return f"{proto.upper()} {port}"


def classes(terms, allocator):
  """{pattern: name class} for every pattern a term names, numbered in
  the allocator's per-node `fqdn` space; and the (space, key) pairs to
  keep."""
  out = {}
  for p in sorted({t.pattern for t in terms}):
    out[p] = allocator.get("fqdn", p)
  return out, {("fqdn", p) for p in out}


def names_entries(cls):
  """The `names` table: `<pattern>=<class>` per pattern."""
  return {f"{p}={c}" for p, c in cls.items()}


def policy_entries(terms, members, cls, port_texts):
  """The `pol_eg` entries the terms admit: each term's pods, to every
  class its pattern covers, at each of its port blocks. `port_texts` is
  translate._port_texts over a term's (proto, port, end_port). A term
  that requires the SNI is `sni_entries`' instead."""
  out = set()
  for t in terms:
    if t.sni:
      continue
    locals_ = members(t.local)
    if not locals_:
      continue
    peers = [c for p, c in cls.items() if covers(t.pattern, p)]
    tails = port_texts(t)
    for local in locals_:
      for peer in peers:
        for tail in tails:
          out.add(f"{local}/{peer}/{tail}")
  return out


def sni_entries(terms, members, cls, port_texts):
  """The `pol_sni` entries: what is admitted only to be held for its
  SNI. A term that requires the SNI admits its pods to every class its
  pattern covers, as in `pol_eg`; one where the SNI suffices admits
  them to every peer (`*`), the address unread."""
  out = set()
  for t in terms:
    if not t.by_name:
      continue
    locals_ = members(t.local)
    if not locals_:
      continue
    peers = [c for p, c in cls.items() if covers(t.pattern, p)] if (
      t.sni) else []
    if t.suffices:
      peers.append("*")
    tails = port_texts(t)
    for local in locals_:
      for peer in peers:
        for tail in tails:
          out.add(f"{local}/{peer}/{tail}")
  return out


# How many sets of names the pods' rules by name tell apart: one rule a
# set, which f-l7 alone reads (its source tables are `l7_only`, so a
# set costs the datapath nothing). A set is the names of one
# FQDNPolicy that reads the SNI (policies with the same names share
# one). f-l7 numbers at most 253 rules a zone; past this many sets the
# rest are merged into the last, which then admits each of its pods
# the names of all of them.
SNI_SLOTS_MAX = 64
# The ports held for the SNI, TCP's and UDP's (QUIC) together, every
# policy's; a range is written port by port.
SNI_PORTS_MAX = 1024


@dataclasses.dataclass
class SniSlot:
  """One set of names, and the pods of this node held to it."""
  patterns: frozenset
  src4: set = dataclasses.field(default_factory=set)
  src6: set = dataclasses.field(default_factory=set)
  policies: tuple = ()


@dataclasses.dataclass
class SniPlan:
  """What the pods' rules by name read: the slots and the ports."""
  slots: list
  ports: set

  def __bool__(self):
    return bool(self.slots)


def sni_plan(terms, addresses, warnings):
  """The SniPlan of the terms that read the SNI. `addresses(sel)` is
  ({IPv4}, {IPv6}) of this node's pods a selector selects: only they
  are held here."""
  groups = {}
  for t in terms:
    if not t.by_name:
      continue
    groups.setdefault(t.origin[0], []).append(t)
  by_names = {}
  for key in sorted(groups):
    pats = frozenset(t.pattern for t in groups[key])
    by_names.setdefault(pats, []).append(key)
  slots = []
  for pats in sorted(by_names, key=lambda s: sorted(s)):
    slot = SniSlot(pats, policies=tuple(by_names[pats]))
    for key in slot.policies:
      for sel in dict.fromkeys(t.local for t in groups[key]):
        v4, v6 = addresses(sel)
        slot.src4 |= set(v4)
        slot.src6 |= set(v6)
    slots.append(slot)
  if len(slots) > SNI_SLOTS_MAX:
    last = slots[SNI_SLOTS_MAX - 1]
    merged = slots[SNI_SLOTS_MAX - 1:]
    names = sorted(k for s in merged for k in s.policies)
    warnings.append(
      f"FQDNPolicy tls: {len(slots)} different sets of names read the "
      f"SNI, and a node tells {SNI_SLOTS_MAX} apart; those of "
      f"{', '.join(names)} are merged: a pod one of them selects may "
      "name any of their names")
    for s in merged[1:]:
      last.patterns = last.patterns | s.patterns
      last.src4 |= s.src4
      last.src6 |= s.src6
    last.policies = tuple(names)
    slots = slots[:SNI_SLOTS_MAX]
  ports = set()
  for t in terms:
    if not t.by_name:
      continue
    end = t.end_port if t.end_port and t.end_port > t.port else t.port
    ports.update(range(t.port, end + 1))
  if len(ports) > SNI_PORTS_MAX:
    warnings.append(
      f"FQDNPolicy tls: {len(ports)} ports read the SNI, and a node "
      f"holds {SNI_PORTS_MAX}; the ports past {SNI_PORTS_MAX} are held "
      "nowhere, and what their names admit there is refused")
    ports = set(sorted(ports)[:SNI_PORTS_MAX])
  return SniPlan(slots, ports)


def dns_entries(locals_, dns_idents):
  """DNS for every pod an FQDNPolicy isolates: UDP and TCP port 53 to
  every identity the DNS Service's backends read as."""
  out = set()
  for local in locals_:
    for peer in dns_idents:
      for proto in ("udp", "tcp"):
        out.add(f"{local}/{peer}/{proto}/{DNS_PORT}")
  return out


def dns_servers(cluster, service_key, upstream=()):
  """(IPv4, IPv6) prefixes whose responses are believed: the DNS
  Service's ClusterIPs and every backend of its slices, and `upstream`
  (addresses or prefixes the operator names: the nodes' resolvers, for
  pods with `dnsPolicy: Default`)."""
  v4, v6 = set(), set()

  def add(text):
    try:
      net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
      return False
    (v4 if net.version == 4 else v6).add(str(net))
    return True

  ns, _, name = service_key.partition("/")
  svc = cluster.services.get(service_key)
  if svc is not None:
    for ip in list(svc.cluster_ips) + list(svc.cluster_ips6):
      add(ip)
  for sl in cluster.slices.values():
    if sl.namespace == ns and sl.service == name:
      for ep in sl.endpoints:
        add(ep.address)
  for u in upstream:
    add(u)
  return v4, v6


def dns_backend_addresses(cluster, service_key):
  """Every backend address of the DNS Service's slices."""
  ns, _, name = service_key.partition("/")
  out = set()
  for sl in cluster.slices.values():
    if sl.namespace == ns and sl.service == name:
      out.update(ep.address for ep in sl.endpoints)
  return out


def spec_digest(policy):
  """An FQDNPolicy's spec, as one comparable string."""
  return hashlib.sha256(json.dumps(policy.spec, sort_keys=True,
                                   default=str).encode()).hexdigest()[:16]


def by_name(policy):
  """Whether f-l7 decides some of an FQDNPolicy's connections by name:
  its `tls` asks for the SNI to match, or lets it suffice."""
  require, suffices = tls_of(policy, [])
  return require or suffices


def facts(cluster, plan, carried=None, loading=False, failure=None,
          bundle=None):
  """The `fqdn` fact of /status: how many FQDNPolicies the node's
  policy holds, what the translation said of them (a name that is not
  one, a port that allows nothing), and which are in force.

  As a FirewallPolicy's (firewall.facts): `carried`, {namespace/name:
  digest} of those the bundle fd runs (`bundle`) carries
  (reconcile.Reconciler.carried("fqdn")); one is `enforced` only once
  it carries the policy's current version, `pending` while the bundle
  or the tables with it are compiled, loaded or written (`loading`),
  else refused, saying why (`failure`) and what of it is in force; a
  deleted one is pending (then refused) while the running bundle
  still carries it. `carried` None (not known): each one in the
  node's policy is said in force, as the NetworkPolicies are (the
  `policy` fact). `digests`: the version of each one enforced."""
  policies = getattr(cluster, "fqdn_policies", None) or {}
  said = [w for w in getattr(plan, "warnings", None) or ()
          if str(w).startswith("FQDNPolicy ")]
  out = {"policies": len(policies), "warnings": said[:20],
         "enforced": [], "pending": [], "refused": []}
  if bundle is not None:
    out["bundle"] = bundle
  if carried is not None and loading:
    out["loading"] = True
  v = fwpol.Versions(out, carried, loading, failure)
  keys = {p.key: p for p in policies.values()}
  for key in sorted(keys):
    digest = spec_digest(keys[key])
    if v.want(key, digest):
      v.enforced(key, digest)
  v.deleted(keys)
  return out


# What a name class looks like, for `explain` and the metrics.
def is_class(ident):
  """Whether `ident` is a name class rather than a pod or a prefix."""
  return ids.FIRST_FQDN <= int(ident) < 0xFFFFFFFF
