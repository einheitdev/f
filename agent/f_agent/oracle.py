"""IV-A6: the translation as a verified component.

The three oracles of fwl prove that a compiled policy, given the
contents of its tables, does what its text says. They cannot prove that
the agent wrote the right text and the right contents for a cluster's
NetworkPolicies -- that translation is a new trusted component, and this
is its oracle (RELEASE_GAP_MAP.md IV-A6):

  * `Reference` evaluates Kubernetes NetworkPolicy semantics directly,
    from the API objects, with its own selector matching: no code is
    shared with translate.py, so a misreading there is not repeated
    here.
  * `Datapath` runs what the agent produced -- the policy text through
    fwl's parser, analyzer and interpreter, the tables as `table_data`,
    `pkt.endpoint` as the endpoint's identity -- one plan PER NODE, with
    each node's own identity numbering, conntrack shared between the
    hooks of one node exactly as the BPF map is.
  * `check` compares the two over every (source, destination, protocol,
    port) of a cluster: the SYN, a retransmitted SYN (which must not
    pass where the first did not -- the conntrack bypass the sender-side
    ingress check exists to close), and the reply of every connection
    that was allowed.

The truth tables in agent/tests/corpus anchor `Reference` itself: each
case states the expected connectivity, in the style of the upstream
`network-policy-api` / cyclonus matrices, and the reference must
reproduce it before the datapath is compared against it.

**IPv6.** Both sides take a family: `check(..., family=6)` probes every
pair by the pods' IPv6 addresses (a dual-stack cluster's), through the
IPv6 half of the generated policy, and the reference matches ipBlocks
against those addresses -- so an IPv4 block admits no IPv6 connection,
as Kubernetes says. A dual-stack Service's IPv6 ClusterIP is probed over
IPv6 as its IPv4 one is over IPv4: the sender's hook must translate it
to the backend before the rules judge the sender's egress (`check`'s
`services`, given the IPv6 ClusterIPs for `family=6`).

**Deliberate differences**, which both sides encode and docs/kubernetes.md
states: traffic from the node itself to its own pods is always allowed
(kubelet probes), and SCTP is not enforced -- a port with protocol SCTP
allows nothing. The corpus probes neither SCTP nor the node's other
addresses.
"""

import dataclasses
import ipaddress

from f_agent import identity as ids
from f_agent import model
from f_agent import translate

# ---------------------------------------------------------------------------
# The reference
# ---------------------------------------------------------------------------

def _sel(selector, lbls):
  """LabelSelector semantics, written again on purpose (see above)."""
  for k, v in (selector.get("matchLabels") or {}).items():
    if k not in lbls or lbls[k] != v:
      return False
  for e in selector.get("matchExpressions") or []:
    k, op, vals = e["key"], e["operator"], set(e.get("values") or [])
    present = k in lbls
    if op == "In" and not (present and lbls[k] in vals):
      return False
    if op == "NotIn" and present and lbls[k] in vals:
      return False
    if op == "Exists" and not present:
      return False
    if op == "DoesNotExist" and present:
      return False
  return True

@dataclasses.dataclass(frozen=True)
class End:
  """One end of a connection: a pod (by key) or a bare address."""
  pod: str | None = None
  ip: str | None = None
  # This address is a node's own.
  node: str | None = None

class Reference:
  """NetworkPolicy semantics, straight from the API objects.

  `family`: which of a pod's addresses a connection uses, 4 or 6.
  """

  def __init__(self, cluster, family=4):
    self.c = cluster
    self.family = family

  def _ns_labels(self, ns):
    n = self.c.namespaces.get(ns)
    return n.labels if n else {"kubernetes.io/metadata.name": ns}

  def _ip(self, end):
    if not end.pod:
      return end.ip
    pod = self.c.pods[end.pod]
    return pod.ip6 if self.family == 6 else pod.ip

  def _policies(self, pod, ptype):
    out = []
    for pol in self.c.policies.values():
      if pol.namespace != pod.namespace:
        continue
      spec = pol.spec
      types = spec.get("policyTypes") or (
        ["Ingress"] + (["Egress"] if "egress" in spec else []))
      if ptype in types and _sel(spec.get("podSelector") or {}, pod.labels):
        out.append(pol)
    return out

  def _peer_ok(self, peer, pol_ns, other):
    if "ipBlock" in peer:
      blk = peer["ipBlock"]
      addr = ipaddress.ip_address(self._ip(other))
      if addr not in ipaddress.ip_network(blk["cidr"], strict=False):
        return False
      return not any(addr in ipaddress.ip_network(e, strict=False)
                     for e in blk.get("except") or [])
    if other.pod is None:
      return False
    p = self.c.pods[other.pod]
    nsel = peer.get("namespaceSelector")
    psel = peer.get("podSelector")
    if nsel is None:
      if p.namespace != pol_ns:
        return False
    elif not _sel(nsel, self._ns_labels(p.namespace)):
      return False
    return psel is None or _sel(psel, p.labels)

  def _port_ok(self, port, proto, number, target):
    if (port.get("protocol") or "TCP") != proto:
      return False
    want = port.get("port")
    if want is None:
      return True
    if isinstance(want, str) and not want.isdigit():
      if target.pod is None:
        return False
      for name, pr, n in self.c.pods[target.pod].ports:
        if name == want and pr == proto:
          return n == number
      return False
    want = int(want)
    end = port.get("endPort")
    if end is not None:
      return want <= number <= int(end)
    return number == want

  def _direction_ok(self, subject, other, ptype, proto, number):
    """Whether `subject`'s own policies allow it, in one direction."""
    if subject.pod is None:
      return True
    pod = self.c.pods[subject.pod]
    pols = self._policies(pod, ptype)
    if not pols:
      return True
    field, peers_f = (("ingress", "from") if ptype == "Ingress"
                      else ("egress", "to"))
    # Named ports resolve on the pod the traffic goes to.
    target = subject if ptype == "Ingress" else other
    for pol in pols:
      for rule in pol.spec.get(field) or []:
        rule = rule or {}
        peers = rule.get(peers_f) or []
        ports = rule.get("ports") or []
        if peers and not any(self._peer_ok(p or {}, pol.namespace, other)
                             for p in peers):
          continue
        if ports and not any(self._port_ok(q or {}, proto, number, target)
                             for q in ports):
          continue
        return True
    return False

  def allowing(self, subject, other, ptype, proto, number):
    """Which of `subject`'s policies allow `other` in `ptype`
    ("Ingress" or "Egress") on proto/number: None when none selects
    the subject for that direction (it is not isolated: everything is
    allowed), else [(policy name, rule index)], one per policy whose
    rule allows it, sorted. An empty list: isolated, and nothing
    allows it. `proto` is "TCP", "UDP" or anything else (ICMP), which
    only a rule without ports allows."""
    if subject.pod is None or subject.pod not in self.c.pods:
      return None
    pod = self.c.pods[subject.pod]
    pols = self._policies(pod, ptype)
    if not pols:
      return None
    field, peers_f = (("ingress", "from") if ptype == "Ingress"
                      else ("egress", "to"))
    target = subject if ptype == "Ingress" else other
    out = []
    for pol in pols:
      for i, rule in enumerate(pol.spec.get(field) or []):
        rule = rule or {}
        peers = rule.get(peers_f) or []
        ports = rule.get("ports") or []
        if peers and not any(self._peer_ok(p or {}, pol.namespace, other)
                             for p in peers):
          continue
        if ports and not any(self._port_ok(q or {}, proto, number, target)
                             for q in ports):
          continue
        out.append((pol.name, i))
        break
    return sorted(out)

  def allowed(self, src, dst, proto, number):
    """Whether `src` may open a connection to `dst` on proto/number."""
    if proto not in ("TCP", "UDP"):
      raise ValueError("the reference models TCP and UDP")
    if dst.pod and src.node and src.node == self.c.pods[dst.pod].node:
      ingress = True
    else:
      ingress = self._direction_ok(dst, src, "Ingress", proto, number)
    return ingress and self._direction_ok(src, dst, "Egress", proto, number)

# ---------------------------------------------------------------------------
# The datapath, through fwl's interpreter
# ---------------------------------------------------------------------------

class Datapath:
  """Each node's plan, run by fwl's interpreter.

  `fwl` is the imported fwl package root (fwl.parser, fwl.analyzer,
  fwl.interpreter, fwl.pkt, fwl.ast) -- passed in so the agent does not
  import the compiler at run time.
  """

  def __init__(self, cluster, fwl_modules, config=None, plans=None,
               allocators=None, family=4):
    self.c = cluster
    self.fwl = fwl_modules
    self.family = family
    self.nodes = {}
    self.tunnel = bool(config and config.tunnel)
    # With a tunnel the sender's identity travels, so every node must
    # number alike: one allocator for the cluster, as the ConfigMap is.
    # `allocators` (node -> Allocator) overrides that, for the test that
    # plants a per-node numbering.
    shared = ids.Allocator()
    for name in sorted(cluster.nodes):
      cfg = dataclasses.replace(config or translate.Config(),
                                node_name=name)
      # (An empty Allocator is falsy: it has a length.)
      alloc = (allocators or {}).get(name)
      if alloc is None:
        alloc = shared if self.tunnel else ids.Allocator()
      plan = (plans or {}).get(name) or translate.translate(
        cluster, alloc, cfg)
      program = self.fwl.analyzer.analyze(self.fwl.parser.parse(plan.text))
      self.nodes[name] = {
        "plan": plan,
        "ingress": self._block(program, cfg.zone, "tc_ingress"),
        "egress": self._block(program, cfg.zone, "tc_egress"),
        "tables": self._table_data(plan),
        "ct": self.fwl.interpreter.ConntrackTable(),
        "svc": self.fwl.interpreter.ServiceState(),
      }

  def _block(self, program, zone, hook):
    ast = self.fwl.ast
    for zp in program.programs:
      if zp.hook.kind == hook and zp.zone_name == zone:
        return ast.Program(programs=[zp], zones=program.zones,
                           helpers=program.helpers, tables=program.tables,
                           table_aliases=program.table_aliases,
                           endpoints=program.endpoints)
    raise ValueError(f"the plan has no @{hook}({zone})")

  @staticmethod
  def _table_data(plan):
    data = {}
    for name, entries in plan.tables.items():
      if plan.roles[name] in ("iso", "selector"):
        data[name] = sorted(int(e) for e in entries)
      else:
        data[name] = sorted(entries)
    return data

  def reset(self):
    """Forget every flow, on every node."""
    for n in self.nodes.values():
      n["ct"] = self.fwl.interpreter.ConntrackTable()
      n["svc"] = self.fwl.interpreter.ServiceState()

  def _node_of(self, end):
    if end.pod:
      return self.c.pods[end.pod].node
    return end.node

  def _ip(self, end):
    if not end.pod:
      return end.ip
    pod = self.c.pods[end.pod]
    return pod.ip6 if self.family == 6 else pod.ip

  def _eval(self, node, hook, end, packet, carried=None):
    n = self.nodes[node]
    # What f-cni recorded for the pod's veth: its addresses, one per
    # family, which the @tc_ingress source check holds what it sends
    # to. The Services flow maps are the node's, shared by its hooks as
    # the BPF maps are.
    pod = self.c.pods[end.pod]
    return self.fwl.interpreter.evaluate_full(
      n[hook], packet, conntrack=n["ct"], table_data=n["tables"],
      endpoint_ident=n["plan"].pod_idents[end.pod],
      endpoint_addrs=tuple(a for a in (pod.ip, pod.ip6) if a),
      services=n["svc"], carried_ident=carried)

  def _run(self, node, hook, end, packet, carried=None):
    result = self._eval(node, hook, end, packet, carried)
    return result.action != self.fwl.interpreter.XdpAction.DROP

  def _carried(self, src, src_node, dst_node):
    """The identity a packet from `src` arrives with on `dst_node`: the
    one its own node numbered it with, when it crossed the tunnel."""
    if not self.tunnel or not src.pod or src_node == dst_node:
      return None
    return self.nodes[src_node]["plan"].pod_idents[src.pod]

  def forged(self, src, dst, proto, dport, as_ip):
    """Whether `src`'s hook lets out a packet claiming to be `as_ip`."""
    packet = self._packet(proto, as_ip, self._ip(dst), 40000, dport, True,
                          False)
    return self._run(self._node_of(src), "ingress", src, packet)

  def _packet(self, proto, src_ip, dst_ip, sport, dport, syn, ack):
    builder = proto.lower() + ("6" if self.family == 6 else "")
    fields = {"proto": builder, "src_ip": src_ip, "dst_ip": dst_ip,
              "src_port": sport, "dst_port": dport}
    if proto == "TCP":
      fields.update(syn=syn, ack=ack)
    return self.fwl.pkt.build_packet(fields).fields

  def send(self, src, dst, proto, sport, dport, syn=True, ack=False,
           vip=None):
    """One packet from `src` to `dst`: whether it is delivered.

    `vip`: the sender addressed a Service's ClusterIP, and the sender's
    own hook must translate it to `dst` -- a packet that leaves the
    sender's veth still addressed to the ClusterIP is not delivered.
    """
    src_node, dst_node = self._node_of(src), self._node_of(dst)
    first = self._packet(proto, self._ip(src), vip or self._ip(dst),
                         sport, dport, syn, ack)
    # The sender's veth, on the sender's node.
    if src.pod:
      out = self._eval(src_node, "ingress", src, first)
      if out.action == self.fwl.interpreter.XdpAction.DROP:
        return False
      if vip and not self._same(
          (out.output_packet or {}).get(self._dst_key), self._ip(dst)):
        return False
    second = self._packet(proto, self._ip(src), self._ip(dst), sport,
                          dport, syn, ack)
    # The receiver's veth, on the receiver's node: its own conntrack.
    if dst.pod and not self._run(dst_node, "egress", dst, second,
                                 self._carried(src, src_node, dst_node)):
      return False
    return True

  def reply_via_service(self, backend, client, proto, port, vip):
    """A backend's reply to a connection made through a ClusterIP.

    It leaves the backend's veth from the backend's own address, and
    reaches the client only if the client's veth translates it back to
    the ClusterIP -- what the client's socket is connected to.
    """
    out = self._packet(proto, self._ip(backend), self._ip(client), port,
                       40000, True, True)
    if not self._run(self._node_of(backend), "ingress", backend, out):
      return False
    seen = self._eval(
      self._node_of(client), "egress", client, out,
      self._carried(backend, self._node_of(backend), self._node_of(client)))
    if seen.action == self.fwl.interpreter.XdpAction.DROP:
      return False
    return self._same((seen.output_packet or {}).get(self._src_key), vip)

  @property
  def _src_key(self):
    return "src_ip6" if self.family == 6 else "src_ip"

  @property
  def _dst_key(self):
    return "dst_ip6" if self.family == 6 else "dst_ip"

  @staticmethod
  def _same(a, b):
    """Two addresses alike, whatever their spelling (IPv6's vary)."""
    if a is None or b is None:
      return False
    return ipaddress.ip_address(str(a)) == ipaddress.ip_address(str(b))

# ---------------------------------------------------------------------------
# The comparison
# ---------------------------------------------------------------------------

def check(cluster, fwl_modules, ends, probes, config=None, services=(),
          allocators=None, family=4):
  """Every mismatch between Reference and Datapath, as strings.

  `ends` are End values; `probes` (proto, port) pairs; `services`
  (ClusterIP, backend End) pairs, each probed from every pod through
  the ClusterIP, which the sender's own hook must translate.
  `allocators` (node -> Allocator) numbers each node its own way.
  `family` 6 probes by the pods' IPv6 addresses (`ends` that are bare
  addresses are IPv6 too), and `services` are then IPv6 ClusterIPs.
  """
  ref = Reference(cluster, family)
  dp = Datapath(cluster, fwl_modules, config, allocators=allocators,
                family=family)
  bad = []
  for proto, port in probes:
    for vip, backend in services:
      for src in ends:
        if src.pod is None or src == backend:
          continue
        want = ref.allowed(src, backend, proto, port)
        dp.reset()
        got = dp.send(src, backend, proto, 40000, port, vip=vip)
        label = f"{_name(src)} -> {vip} ({_name(backend)}) {proto}/{port}"
        if got != want:
          bad.append(f"{label}: reference {want}, datapath {got}")
        elif got and not _reply_via(dp, backend, src, proto, port, vip):
          bad.append(f"{label}: allowed, but the reply was dropped")
  for proto, port in probes:
    for src in ends:
      for dst in ends:
        if src == dst or (src.pod is None and dst.pod is None):
          continue
        want = ref.allowed(src, dst, proto, port)
        dp.reset()
        got = dp.send(src, dst, proto, 40000, port)
        again = dp.send(src, dst, proto, 40000, port)
        label = f"{_name(src)} -> {_name(dst)} {proto}/{port}"
        if got != want:
          bad.append(f"{label}: reference {want}, datapath {got}")
        elif not got and again:
          bad.append(f"{label}: denied, but the retransmission passed")
        elif got and not dp.send(dst, src, proto, port, 40000, syn=True,
                                 ack=True):
          bad.append(f"{label}: allowed, but the reply was dropped")
  return bad

def _reply_via(dp, backend, src, proto, port, vip):
  """The backend's reply to a connection made through a ClusterIP.

  The backend's hook and the client's rules see the real addresses; the
  client's hook gives the reply the ClusterIP back.
  """
  return dp.reply_via_service(backend, src, proto, port, vip)

def _name(end):
  if end.pod:
    return end.pod
  return f"node:{end.node}" if end.node else end.ip

def matrix(cluster, ends, proto, port):
  """The reference's answer for every pair, as {(src, dst): bool}."""
  ref = Reference(cluster)
  return {(_name(s), _name(d)): ref.allowed(s, d, proto, port)
          for s in ends for d in ends
          if s != d and not (s.pod is None and d.pod is None)}

def cluster_from_doc(doc):
  """A Cluster from a corpus document's `cluster` and `policies`."""
  c = model.Cluster()
  for name, n in doc["cluster"]["nodes"].items():
    c.nodes[name] = model.Node(name, tuple(n["ips"]), n.get("podCIDR", ""),
                               tuple(n.get("ips6") or ()),
                               n.get("podCIDR6", ""))
  for name, lbls in doc["cluster"]["namespaces"].items():
    c.namespaces[name] = model.Namespace(
      name, {"kubernetes.io/metadata.name": name, **(lbls or {})})
  for key, p in doc["cluster"]["pods"].items():
    ns, name = key.split("/")
    ports = tuple(sorted((x["name"], x.get("protocol", "TCP"), x["port"])
                         for x in p.get("ports", [])))
    c.pods[key] = model.Pod(ns, name, labels=dict(p.get("labels", {})),
                            ip=p["ip"], node=p["node"], phase="Running",
                            ports=ports, ip6=p.get("ip6", ""))
  # A Service per ClusterIP, exposing the model's ports by number (a
  # numeric targetPort, as the e2e suite's Services have), and its
  # EndpointSlice naming the one backend.
  ports = tuple(sorted((x["name"], x["port"], x.get("protocol", "TCP"))
                       for x in doc["cluster"].get("ports") or []))
  # A dual-stack corpus (`services6`, IPv6 ClusterIP -> the same backend)
  # gives each Service an IPv6 ClusterIP and an IPv6 slice as well.
  vip6_of = {b: v for v, b in (doc["cluster"].get("services6")
                               or {}).items()}
  for i, (vip, backend) in enumerate(
      sorted((doc["cluster"].get("services") or {}).items())):
    name = f"svc{i}"
    vip6 = vip6_of.get(backend)
    c.services[f"svc/{name}"] = model.Service(
      "svc", name, (vip,),
      tuple(model.ServicePort(n, port, proto, port)
            for n, port, proto in ports),
      cluster_ips6=(vip6,) if vip6 else ())
    c.slices[f"svc/{name}-1"] = model.EndpointSlice(
      "svc", f"{name}-1", name, ports,
      (model.Endpoint(c.pods[backend].ip, node=c.pods[backend].node),))
    if vip6:
      c.slices[f"svc/{name}-6"] = model.EndpointSlice(
        "svc", f"{name}-6", name, ports,
        (model.Endpoint(c.pods[backend].ip6, node=c.pods[backend].node),),
        family=6)
  for i, pol in enumerate(doc.get("policies") or []):
    meta = pol.get("metadata", {})
    ns = meta.get("namespace", "default")
    name = meta.get("name", f"p{i}")
    c.policies[f"{ns}/{name}"] = model.Policy(ns, name, pol.get("spec", {}))
  return c
