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
"""

import dataclasses
import hashlib
import ipaddress
import json
import re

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
  protocol (None: every one) and port (None: every one)."""
  local: object
  pattern: str
  proto: str | None = None
  port: int | None = None
  end_port: int | None = None
  origin: tuple = dataclasses.field(default=(), compare=False)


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


def terms_for(policy, podsel, warnings):
  """The Terms one FQDNPolicy allows. `podsel(namespace, selector)` is
  translate.PodSel.make: the policy's pods."""
  spec = policy.spec if isinstance(policy.spec, dict) else {}
  subject = podsel(policy.namespace, spec.get("podSelector") or {})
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
    for pattern in sorted(set(patterns)):
      for proto, port, end in port_list:
        out.append(Term(subject, pattern, proto, port, end,
                        origin=(policy.key, f"egress[{i}]")))
  return out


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
  translate._port_texts over a term's (proto, port, end_port)."""
  out = set()
  for t in terms:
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


def facts(cluster, plan):
  """The `fqdn` fact of /status: how many FQDNPolicies the node's
  policy holds, and what the translation said of them (a name that is
  not one, a port that allows nothing). They are in force when the
  NetworkPolicies are: one table holds both (the `policy` fact)."""
  policies = getattr(cluster, "fqdn_policies", None) or {}
  said = [w for w in getattr(plan, "warnings", None) or ()
          if str(w).startswith("FQDNPolicy ")]
  return {"policies": len(policies), "warnings": said[:20]}


# What a name class looks like, for `explain` and the metrics.
def is_class(ident):
  """Whether `ident` is a name class rather than a pod or a prefix."""
  return ids.FIRST_FQDN <= int(ident) < 0xFFFFFFFF
