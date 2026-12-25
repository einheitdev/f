"""Gateway API TLS passthrough: what f's GatewayClass makes of the API.

Pure functions over the API's objects (as dicts), no I/O: gateway.py
reads the objects and writes what these decide. f serves `TLSRoute`s
attached to `TLS` listeners in `Passthrough` mode of the Gateways of a
GatewayClass whose `controllerName` is f's (`CONTROLLER`):

  * **status**: the GatewayClass accepted; each Gateway's listeners
    validated (protocol, TLS mode, route kinds, conflicts), its
    addresses and conditions; each route's parent statuses (Accepted
    with the Gateway API's reasons, ResolvedRefs with the first backend
    reference that does not resolve);
  * **the Service** that gives a Gateway its address: a selector-less
    LoadBalancer Service, one port per listener port, each sent to a
    node port of f's own (`node_ports`), kept across passes;
  * **the routes document** fwd hands f-l7 (f/l7/gateway.h): per
    Gateway and port, the names in the order they are tried (the most
    specific listener hostname first, then within it the most specific
    route hostname, then the oldest route, then by namespace and name),
    each to its backends' ready endpoints by weight.

Hostnames follow the Gateway API: a route's hostnames intersected with
the listener's (`intersect`); `*.example.com` matches any name ending in
`.example.com`, never `example.com` itself.
"""

import dataclasses
import hashlib
import ipaddress
import json

from f_agent import lbpool

GROUP = "gateway.networking.k8s.io"
VERSION = "v1"
API = f"{GROUP}/{VERSION}"
CONTROLLER = "f.einheit.dev/gateway"
ROUTE_KIND = "TLSRoute"
# The features f's GatewayClass says it supports (status.supportedFeatures,
# the conformance suite's names).
FEATURES = ("Gateway", "GatewayRouteHostnameIntersectionPrecedence",
            "ReferenceGrant", "TLSRoute")
# The Gateway API's bound on a backendRef's weight.
WEIGHT_MAX = 1000000
# What f labels and names its own objects with.
LABEL_GATEWAY = "f.einheit.dev/gateway"
LABEL_NODE = "f.einheit.dev/node"
MANAGED_BY = "gateway.f.einheit.dev"
# Node ports f's listeners are given, unless f-cni-config says otherwise
# (`gateway-ports`): below Kubernetes' NodePort range and Linux's
# ephemeral ports.
NODE_PORTS = (29000, 29999)

def _cond(kind, ok, reason, message, generation):
  return {"type": kind, "status": "True" if ok else "False",
          "reason": reason, "message": message,
          "observedGeneration": generation}

def _meta(obj):
  return obj.get("metadata") or {}

def key_of(obj):
  """namespace/name of a namespaced object."""
  m = _meta(obj)
  return f"{m.get('namespace', 'default')}/{m.get('name', '')}"

def _generation(obj):
  return int(_meta(obj).get("generation") or 0)

# -- hostnames ---------------------------------------------------------------

def _labels_match(name, wildcard):
  """Whether `name` is under `wildcard` (`*.suffix`)."""
  return name.endswith("." + wildcard[2:]) and len(name) > len(wildcard) - 1

def intersect(listener_host, route_host):
  """The hostname a route's `route_host` takes on a listener of
  `listener_host` (either may be None: any), or None for none."""
  if not listener_host:
    return route_host or "*"
  if not route_host:
    return listener_host
  if listener_host == route_host:
    return route_host
  lw, rw = listener_host.startswith("*."), route_host.startswith("*.")
  if lw and rw:
    ls, rs = listener_host[1:], route_host[1:]
    if rs.endswith(ls):
      return route_host
    if ls.endswith(rs):
      return listener_host
    return None
  if lw:
    return route_host if _labels_match(route_host, listener_host) else None
  if rw:
    return listener_host if _labels_match(listener_host, route_host) else None
  return None

def specificity(host):
  """A sort key, smallest first, most specific first: an exact name,
  then wildcards by length, longest first, then `*`."""
  if not host or host == "*":
    return (2, 0)
  if host.startswith("*."):
    return (1, -len(host))
  return (0, -len(host))

# -- objects -----------------------------------------------------------------

@dataclasses.dataclass
class Listener:
  """A Gateway listener as f reads it."""
  name: str
  port: int
  protocol: str
  hostname: str = None
  mode: str = None
  # allowedRoutes: "Same", "All" or "Selector", and the selector.
  namespaces_from: str = "Same"
  selector: dict = None
  # The kinds asked for (group, kind), or None for the protocol's own.
  kinds: list = None

  @classmethod
  def from_api(cls, obj):
    """From one of a Gateway's `spec.listeners`."""
    tls = obj.get("tls") or {}
    allowed = obj.get("allowedRoutes") or {}
    ns = allowed.get("namespaces") or {}
    kinds = allowed.get("kinds")
    return cls(name=obj.get("name", ""), port=int(obj.get("port") or 0),
               protocol=obj.get("protocol", ""),
               hostname=obj.get("hostname") or None,
               mode=(tls.get("mode") or "Terminate")
               if obj.get("protocol") == "TLS" else None,
               namespaces_from=ns.get("from") or "Same",
               selector=ns.get("selector"),
               kinds=None if kinds is None else [
                 (k.get("group", GROUP), k.get("kind", "")) for k in kinds])

def _selects(selector, labels):
  """A LabelSelector against `labels`."""
  if selector is None:
    return False
  for k, v in (selector.get("matchLabels") or {}).items():
    if labels.get(k) != v:
      return False
  for e in selector.get("matchExpressions") or []:
    k, op, vals = e.get("key"), e.get("operator"), e.get("values") or []
    if op == "In" and labels.get(k) not in vals:
      return False
    if op == "NotIn" and k in labels and labels[k] in vals:
      return False
    if op == "Exists" and k not in labels:
      return False
    if op == "DoesNotExist" and k in labels:
      return False
  return True

@dataclasses.dataclass
class ListenerState:
  """What validation made of a listener."""
  listener: Listener
  accepted: bool = True
  reason: str = "Accepted"
  message: str = "Listener is accepted"
  conflicted: str = ""
  supported_kinds: list = dataclasses.field(default_factory=list)
  invalid_kinds: bool = False
  attached: int = 0

  @property
  def serves(self):
    """Whether routes may attach and f serves it."""
    return self.accepted and bool(self.supported_kinds)

def validate_listeners(listeners):
  """Each listener's state: conflicts on a port first (two protocols or
  TLS modes on one port, one hostname twice), then what f serves: `TLS`
  in `Passthrough` alone."""
  out = [ListenerState(listener=li) for li in listeners]
  by_port = {}
  for st in out:
    by_port.setdefault(st.listener.port, []).append(st)
  for group in by_port.values():
    shapes = {(s.listener.protocol, s.listener.mode) for s in group}
    if len(shapes) > 1:
      for s in group:
        s.accepted, s.reason, s.conflicted = (
          False, "ProtocolConflict", "ProtocolConflict")
        s.message = (f"port {s.listener.port} has listeners of more than "
                     "one protocol or TLS mode")
      continue
    seen = {}
    for s in group:
      seen.setdefault(s.listener.hostname or "", []).append(s)
    for same in seen.values():
      if len(same) > 1:
        for s in same:
          s.accepted, s.reason, s.conflicted = (
            False, "HostnameConflict", "HostnameConflict")
          s.message = "another listener on this port has the same hostname"
  for s in out:
    li = s.listener
    if s.conflicted:
      continue
    if li.protocol != "TLS":
      s.accepted, s.reason = False, "UnsupportedProtocol"
      s.message = (f"f serves TLS listeners in Passthrough mode only, not "
                   f"{li.protocol}")
      continue
    if li.mode != "Passthrough":
      s.accepted, s.reason = False, "UnsupportedValue"
      s.message = ("f does not terminate TLS: tls.mode must be "
                   "Passthrough")
      continue
  for s in out:
    li = s.listener
    # Only a listener f serves takes a kind of route: a TLS listener in
    # Terminate mode says none, as an HTTP one does.
    if li.protocol != "TLS" or li.mode != "Passthrough" or s.conflicted:
      continue
    if li.kinds is None:
      s.supported_kinds = [(GROUP, ROUTE_KIND)]
      continue
    for group, kind in li.kinds:
      if (group or GROUP) == GROUP and kind == ROUTE_KIND:
        if (GROUP, ROUTE_KIND) not in s.supported_kinds:
          s.supported_kinds.append((GROUP, ROUTE_KIND))
      else:
        s.invalid_kinds = True
  return out

def namespace_allowed(listener, gateway_ns, route_ns, namespaces):
  """Whether `listener`'s allowedRoutes admits a route of `route_ns`
  (`namespaces`: name to labels)."""
  how = listener.namespaces_from
  if how == "All":
    return True
  if how == "Selector":
    return _selects(listener.selector, namespaces.get(route_ns, {
      "kubernetes.io/metadata.name": route_ns}))
  return route_ns == gateway_ns

# -- references --------------------------------------------------------------

def granted(grants, route_ns, svc_ns, svc_name):
  """Whether a ReferenceGrant in `svc_ns` lets TLSRoutes of `route_ns`
  refer to Service `svc_name` there."""
  for g in grants:
    if _meta(g).get("namespace") != svc_ns:
      continue
    spec = g.get("spec") or {}
    ok_from = any(f.get("group") == GROUP and f.get("kind") == ROUTE_KIND
                  and f.get("namespace") == route_ns
                  for f in spec.get("from") or [])
    ok_to = any((t.get("group") or "") == "" and t.get("kind") == "Service"
                and (not t.get("name") or t.get("name") == svc_name)
                for t in spec.get("to") or [])
    if ok_from and ok_to:
      return True
  return False

def resolve_refs(route, services, grants):
  """[(ref, problem)] for a route's backendRefs, problem None where the
  reference resolves; and the ResolvedRefs condition's (ok, reason,
  message)."""
  route_ns = _meta(route).get("namespace", "default")
  out = []
  first = None
  for rule in (route.get("spec") or {}).get("rules") or []:
    for ref in rule.get("backendRefs") or []:
      ns = ref.get("namespace") or route_ns
      name = ref.get("name", "")
      problem = None
      if (ref.get("group") or "") != "" or (
          ref.get("kind") or "Service") != "Service":
        problem = ("InvalidKind", f"backendRef {name}: f routes to Services "
                   f"only, not {ref.get('group') or 'core'}/"
                   f"{ref.get('kind')}")
      elif ns != route_ns and not granted(grants, route_ns, ns, name):
        problem = ("RefNotPermitted", f"backendRef {ns}/{name}: no "
                   f"ReferenceGrant in {ns} lets TLSRoutes of {route_ns} "
                   "refer to it")
      elif f"{ns}/{name}" not in services:
        problem = ("BackendNotFound", f"backendRef {ns}/{name}: no such "
                   "Service")
      elif not ref.get("port"):
        problem = ("UnsupportedValue", f"backendRef {ns}/{name}: a port is "
                   "required")
      out.append((ref, problem))
      if problem and first is None:
        first = problem
  if first is None:
    return out, (True, "ResolvedRefs", "every backendRef resolves")
  return out, (False, first[0], first[1])

def endpoints_of(svc, port, slices):
  """The ready endpoints [(address, port)] of Service `svc` (a
  model.Service) behind its port `port`, both families."""
  sp = next((p for p in svc.ports if p.port == port and p.protocol == "TCP"),
            None)
  if sp is None:
    return []
  out = set()
  for s in slices:
    if (s.namespace != svc.namespace or s.service != svc.name
        or not s.proxied):
      continue
    target = next((p for n, p, proto in s.ports
                   if n == sp.name and proto == "TCP"), None)
    if target is None:
      continue
    for e in s.endpoints:
      if e.ready:
        out.add((e.address, target))
  return sorted(out)

# -- one pass ----------------------------------------------------------------

@dataclasses.dataclass
class Plan:
  """What a pass decides."""
  # GatewayClass name: its status.
  classes: dict = dataclasses.field(default_factory=dict)
  # Gateway key: its status.
  gateways: dict = dataclasses.field(default_factory=dict)
  # TLSRoute key: f's parent statuses ([RouteParentStatus]).
  routes: dict = dataclasses.field(default_factory=dict)
  # Gateway key: {listener port: node port} of its Service.
  ports: dict = dataclasses.field(default_factory=dict)
  # The routes document for fwd (f/l7/gateway.h).
  document: dict = dataclasses.field(default_factory=dict)
  # Gateway key: what its spec.addresses asks (AddressRequest).
  requests: dict = dataclasses.field(default_factory=dict)

# -- spec.addresses ----------------------------------------------------------

ADDRESS_TYPE = "IPAddress"
# What f's own allocator says of a requested address it cannot give
# (lbpool.allocate's reasons): the address is unusable, as against one
# not given yet.
LB_UNUSABLE = ("AddressNotInPool", "AddressInUse")

@dataclasses.dataclass(frozen=True)
class AddressRequest:
  """What a Gateway's `spec.addresses` asks of f.

  `ips`: the addresses f asks the load balancer for, the first of each
  family in the order written. `unsupported`: why entries are of a kind
  f does not take (a type other than IPAddress, a routability): the
  Gateway is not accepted. `unusable`: why entries f takes cannot be
  used (no address, a family the cluster has not, a second of one
  family): the Gateway is not programmed.
  """
  ips: tuple = ()
  unsupported: tuple = ()
  unusable: tuple = ()

  @property
  def families(self):
    """The families asked for, 4 and 6, in order."""
    return tuple(ip.version for ip in self.ips)

def _family_name(version):
  return "IPv6" if version == 6 else "IPv4"

def address_request(gateway, families=None):
  """The AddressRequest of `gateway`'s `spec.addresses`; `families`: the
  cluster's address families ({4, 6}), None for any."""
  ips, unsupported, unusable = [], [], []
  for entry in (gateway.get("spec") or {}).get("addresses") or []:
    kind = entry.get("type") or ADDRESS_TYPE
    value = str(entry.get("value") or "").strip()
    if kind != ADDRESS_TYPE:
      unsupported.append(f"{kind} {value!r}: f takes addresses of type "
                         "IPAddress only")
      continue
    if entry.get("routability"):
      unsupported.append(f"{value or 'an address'} with routability "
                         f"{entry['routability']}: f takes no routability")
      continue
    if not value:
      # An IPAddress with no value: the load balancer picks it, as it
      # does with no spec.addresses.
      continue
    try:
      ip = ipaddress.ip_address(value)
    except ValueError:
      unusable.append(f"{value!r} is not an IP address")
      continue
    fam = _family_name(ip.version)
    if families is not None and ip.version not in families:
      unusable.append(f"{value}: the cluster's nodes have no {fam} "
                      "address")
      continue
    first = next((x for x in ips if x.version == ip.version), None)
    if first is not None:
      unusable.append(f"{value}: a Gateway of f's gets one {fam} address, "
                      f"and it asks for {first} first")
      continue
    ips.append(ip)
  return AddressRequest(tuple(ips), tuple(unsupported), tuple(unusable))

def ours(classes):
  """The names of the GatewayClasses f serves."""
  return {_meta(c).get("name") for c in classes
          if (c.get("spec") or {}).get("controllerName") == CONTROLLER}

def class_status(cls):
  """A GatewayClass of f's: accepted, unless it asks for parameters f
  has none of."""
  gen = _generation(cls)
  if (cls.get("spec") or {}).get("parametersRef"):
    accepted = _cond("Accepted", False, "InvalidParameters",
                     "f's GatewayClass takes no parameters", gen)
  else:
    accepted = _cond("Accepted", True, "Accepted",
                     "f serves TLSRoutes on TLS listeners in Passthrough "
                     "mode", gen)
  return {"conditions": [
    accepted,
    _cond("SupportedVersion", True, "SupportedVersion",
          "Gateway API v1", gen)],
          "supportedFeatures": [{"name": f} for f in FEATURES]}

def allocate(gateways_ports, existing, port_range=NODE_PORTS):
  """{gateway key: {listener port: node port}}: what each Gateway's
  Service already sends each port to is kept, a new port is given the
  lowest node port nobody has."""
  used = {p for m in existing.values() for p in m.values()}
  out = {}
  for gw in sorted(gateways_ports):
    have = existing.get(gw, {})
    mine = {}
    for port in sorted(gateways_ports[gw]):
      if port in have:
        mine[port] = have[port]
    out[gw] = mine
  for gw in sorted(gateways_ports):
    for port in sorted(gateways_ports[gw]):
      if port in out[gw]:
        continue
      nxt = next((p for p in range(port_range[0], port_range[1] + 1)
                  if p not in used), None)
      if nxt is None:
        continue
      used.add(nxt)
      out[gw][port] = nxt
  return out

def _ref_echo(ref, route_ns):
  """The parentRef as a parent status repeats it, defaults written."""
  out = {"group": ref.get("group", GROUP), "kind": ref.get("kind", "Gateway"),
         "name": ref.get("name", "")}
  out["namespace"] = ref.get("namespace") or route_ns
  for k in ("sectionName", "port"):
    if ref.get(k) is not None:
      out[k] = ref[k]
  return out

def plan(classes, gateways, routes, grants, services, slices, namespaces,
         existing_ports, addresses, ready_nodes, port_range=NODE_PORTS,
         families=None, lb_pending=None):
  """One pass.

  `services`: Service key to model.Service; `slices`: model
  EndpointSlices; `namespaces`: name to labels; `existing_ports`:
  {gateway key: {port: node port}} its Service has now; `addresses`:
  {gateway key: [address]} its Service's load balancer gives;
  `ready_nodes`: {gateway key: nodes whose listener is ready};
  `families`: the cluster's address families ({4, 6}; None: any);
  `lb_pending`: {gateway key: (reason, message)} f's own allocator says
  of its Service, while it gives it no address or not all it asks.
  """
  result = Plan()
  mine = ours(classes)
  for c in classes:
    if _meta(c).get("name") in mine:
      result.classes[_meta(c)["name"]] = class_status(c)
  accepted_classes = {n for n in mine
                      if result.classes[n]["conditions"][0]["status"]
                      == "True"}
  gws = {key_of(g): g for g in gateways
         if (g.get("spec") or {}).get("gatewayClassName") in mine}
  lb_pending = lb_pending or {}
  states = {}
  for k, g in gws.items():
    result.requests[k] = address_request(g, families)
    states[k] = validate_listeners(
      [Listener.from_api(li) for li in (g.get("spec") or {}).get(
        "listeners") or []])
  # Routes onto listeners.
  attached = {k: {} for k in gws}
  for r in sorted(routes, key=lambda r: (
      _meta(r).get("creationTimestamp", ""), key_of(r))):
    rkey = key_of(r)
    rns = _meta(r).get("namespace", "default")
    spec = r.get("spec") or {}
    refs, resolved = resolve_refs(r, services, grants)
    parents = []
    for pref in spec.get("parentRefs") or []:
      if (pref.get("group", GROUP) != GROUP
          or pref.get("kind", "Gateway") != "Gateway"):
        continue
      gkey = f"{pref.get('namespace') or rns}/{pref.get('name', '')}"
      g = gws.get(gkey)
      if g is None:
        continue
      gen = _generation(r)
      echo = _ref_echo(pref, rns)
      cands = [s for s in states[gkey]
               if (pref.get("sectionName") is None
                   or s.listener.name == pref["sectionName"])
               and (pref.get("port") is None
                    or s.listener.port == pref["port"])]
      took, by_host, allowed_any = [], False, False
      gclass = (g.get("spec") or {}).get("gatewayClassName")
      for s in cands:
        if (gclass not in accepted_classes or not s.serves
            or not namespace_allowed(s.listener, _meta(g).get("namespace"),
                                     rns, namespaces)):
          continue
        allowed_any = True
        # (the name matched, the route's own hostname): precedence reads
        # the route's own, so `abc.example.com` written as such goes
        # before `*.example.com` narrowed to it by the listener.
        hosts = []
        for h in spec.get("hostnames") or [None]:
          x = intersect(s.listener.hostname, h)
          if x and x not in [y for y, _o in hosts]:
            hosts.append((x, h or "*"))
        if not hosts:
          by_host = True
          continue
        took.append((s, hosts))
      if not cands:
        acc = _cond("Accepted", False, "NoMatchingParent",
                    "no listener of the Gateway has that sectionName or "
                    "port", gen)
      elif took:
        acc = _cond("Accepted", True, "Accepted", "attached", gen)
      elif allowed_any and by_host:
        acc = _cond("Accepted", False, "NoMatchingListenerHostname",
                    "no hostname of the route intersects a listener's",
                    gen)
      else:
        acc = _cond("Accepted", False, "NotAllowedByListeners",
                    "no listener it names takes TLSRoutes from its "
                    "namespace in Passthrough mode", gen)
      ok, reason, message = resolved
      parents.append({
        "parentRef": echo, "controllerName": CONTROLLER,
        "conditions": [acc, _cond("ResolvedRefs", ok, reason, message,
                                  gen)]})
      for s, hosts in took:
        s.attached += 1
        attached[gkey].setdefault(s.listener.name, []).append(
          (r, hosts, refs))
    if parents:
      result.routes[rkey] = parents
  # Ports, the Services' node ports, and the document.
  want = {}
  for k, sts in states.items():
    gclass = (gws[k].get("spec") or {}).get("gatewayClassName")
    if gclass not in accepted_classes or result.requests[k].unsupported:
      # Not accepted: no Service, so no address.
      continue
    ports = {s.listener.port for s in sts if s.serves}
    if ports:
      want[k] = ports
  result.ports = allocate(want, existing_ports, port_range)
  listeners_doc = []
  for k in sorted(result.ports):
    for port, node_port in sorted(result.ports[k].items()):
      listeners_doc.append({
        "port": node_port, "name": f"{k}:{port}",
        "routes": _entries(states[k], port, attached[k], services,
                           slices)})
  result.document = {"v": 1, "listeners": listeners_doc}
  for k, g in gws.items():
    result.gateways[k] = _gateway_status(
      g, states[k], (g.get("spec") or {}).get("gatewayClassName")
      in accepted_classes, result.ports.get(k, {}),
      addresses.get(k, []), ready_nodes.get(k, 0), result.requests[k],
      lb_pending.get(k))
  return result

def _entries(sts, port, attached, services, slices):
  """The routes document's entries for one Gateway port (above)."""
  out = []
  on_port = [s for s in sts if s.serves and s.listener.port == port]
  on_port.sort(key=lambda s: specificity(s.listener.hostname))
  for s in on_port:
    mine = []
    for r, hosts, refs in attached.get(s.listener.name, []):
      backends = _backends(r, refs, services, slices)
      for h, own in hosts:
        mine.append((specificity(own), _meta(r).get("creationTimestamp", ""),
                     key_of(r), h, backends))
    mine.sort(key=lambda e: e[:3])
    for _spec, _ts, rkey, h, backends in mine:
      out.append({"route": rkey, "host": h, "backends": backends})
    # A name this listener takes and no route of it does is reset here,
    # not decided by a less specific listener's route.
    out.append({"route": "", "host": s.listener.hostname or "*",
                "backends": []})
  return out

def _backends(route, refs, services, slices):
  """A route's backends: each reference's weight and its ready
  endpoints (none where it does not resolve, so its share resets)."""
  out = []
  route_ns = _meta(route).get("namespace", "default")
  for ref, problem in refs:
    weight = int(ref.get("weight", 1) if ref.get("weight") is not None
                 else 1)
    weight = max(0, min(weight, WEIGHT_MAX))
    eps = []
    if problem is None:
      svc = services[f"{ref.get('namespace') or route_ns}/{ref['name']}"]
      eps = [{"address": a, "port": p}
             for a, p in endpoints_of(svc, int(ref["port"]), slices)]
    out.append({"weight": weight, "endpoints": eps})
  return out

def _gateway_status(g, sts, class_ok, ports, addresses, ready,
                    request=None, lb_pending=None):
  gen = _generation(g)
  request = request or AddressRequest()
  any_ok = any(s.serves for s in sts)
  if not class_ok:
    accepted = _cond("Accepted", False, "InvalidParameters",
                     "its GatewayClass is not accepted", gen)
  elif request.unsupported:
    accepted = _cond("Accepted", False, "UnsupportedAddress",
                     "spec.addresses: " + "; ".join(request.unsupported),
                     gen)
  elif not any_ok:
    accepted = _cond("Accepted", False, "ListenersNotValid",
                     "no listener is one f serves (TLS, Passthrough)", gen)
  elif not all(s.accepted for s in sts):
    accepted = _cond("Accepted", True, "ListenersNotValid",
                     "some listeners are not served", gen)
  else:
    accepted = _cond("Accepted", True, "Accepted", "accepted", gen)
  prog = _programmed(gen, class_ok, any_ok, addresses, ready, request,
                     lb_pending)
  programmed = prog["status"] == "True"
  listeners = []
  for s in sts:
    li = s.listener
    conds = [
      _cond("Accepted", s.accepted, s.reason, s.message, gen),
      _cond("Conflicted", bool(s.conflicted), s.conflicted or "NoConflicts",
            s.message if s.conflicted else "no conflict", gen),
      _cond("ResolvedRefs", not s.invalid_kinds,
            "InvalidRouteKinds" if s.invalid_kinds else "ResolvedRefs",
            "f's TLS listeners take TLSRoutes only" if s.invalid_kinds
            else "resolved", gen),
      _cond("Programmed", s.serves and programmed,
            "Programmed" if s.serves and programmed
            else ("Invalid" if not s.serves else "Pending"),
            f"served on node port {ports.get(li.port)}" if s.serves
            and programmed else "not served", gen)]
    listeners.append({
      "name": li.name,
      "supportedKinds": [{"group": gr, "kind": k}
                         for gr, k in s.supported_kinds],
      "attachedRoutes": s.attached, "conditions": conds})
  return {"conditions": [accepted, prog],
          "addresses": [{"type": "IPAddress" if _is_ip(a) else "Hostname",
                         "value": a} for a in addresses],
          "listeners": listeners}

def _programmed(gen, class_ok, any_ok, addresses, ready, request,
                lb_pending):
  """The Gateway's Programmed condition."""
  if not class_ok or request.unsupported:
    return _cond("Programmed", False, "Invalid",
                 "the Gateway is not accepted", gen)
  if not any_ok:
    # Said before the address: a Gateway with no listener f serves gets
    # no Service, so no address is ever coming.
    return _cond("Programmed", False, "Invalid",
                 "no listener is one f serves (TLS, Passthrough), so f "
                 "gives the Gateway no address", gen)
  if request.unusable:
    return _cond("Programmed", False, "AddressNotUsable",
                 "spec.addresses: " + "; ".join(request.unusable), gen)
  reason, message = lb_pending or ("", "")
  if request.ips and reason in LB_UNUSABLE:
    return _cond("Programmed", False, "AddressNotUsable",
                 "spec.addresses: " + message, gen)
  missing = [str(ip) for ip in request.ips
             if str(ip) not in [_canonical(a) for a in addresses]]
  if missing:
    have = f" (it has {', '.join(addresses)})" if addresses else ""
    return _cond("Programmed", False, "AddressNotAssigned",
                 "waiting for the load balancer to give the Gateway's "
                 f"Service {', '.join(missing)}{have}; a load balancer "
                 "other than f's LoadBalancerPools is asked in "
                 "spec.infrastructure.annotations", gen)
  if not addresses:
    return _cond("Programmed", False, "AddressNotAssigned",
                 "waiting for the load balancer to give the Service an "
                 "address" + (f": {message}" if message else ""), gen)
  if not ready:
    return _cond("Programmed", False, "Pending",
                 "no node serves it yet (Layer 7 on, f-l7 connected)", gen)
  return _cond("Programmed", True, "Programmed",
               f"served by {ready} node(s)", gen)

def _canonical(text):
  """An address as ipaddress writes it, or the text as it is."""
  try:
    return str(ipaddress.ip_address(text))
  except ValueError:
    return text

def _is_ip(text):
  try:
    ipaddress.ip_address(text)
    return True
  except ValueError:
    return False

# -- the API's shapes --------------------------------------------------------

def service_name(gateway_key):
  """The name of a Gateway's Service: short, stable, unique per Gateway."""
  _ns, name = gateway_key.split("/", 1)
  digest = hashlib.sha256(gateway_key.encode()).hexdigest()[:8]
  return f"f-gw-{name[:40]}-{digest}".lower().rstrip("-")

def service_port_name(port):
  """A Service port's name for a listener port."""
  return f"tls-{port}"

def service_families(request, dual):
  """(ipFamilyPolicy, ipFamilies) of a Gateway's Service, either None
  for the API server's default: the families its spec.addresses asks
  for, those alone; else both where the cluster has both."""
  fams = request.families if request is not None else ()
  if fams:
    return ("SingleStack" if len(fams) == 1 else "RequireDualStack",
            [_family_name(v) for v in fams])
  return ("PreferDualStack" if dual else None, None)

def service_body(gateway, ports, dual, request=None):
  """The Service that gives `gateway` its address: LoadBalancer, no
  selector (its endpoints are the nodes, written by each node's agent),
  each listener port to its node port; the Gateway's
  `spec.infrastructure` labels and annotations carried over, so a load
  balancer is told what it reads there. The addresses `request` (an
  AddressRequest) names are asked of f's LoadBalancerPools by their
  annotation, `f.einheit.dev/lb-address`, in place of one the
  infrastructure annotations hold, and the Service has their families
  alone."""
  m = _meta(gateway)
  infra = (gateway.get("spec") or {}).get("infrastructure") or {}
  labels = dict(infra.get("labels") or {})
  labels[LABEL_GATEWAY] = m.get("name", "")[:63]
  annotations = dict(infra.get("annotations") or {})
  if request is not None and request.ips:
    annotations[lbpool.ADDRESS_ANNOTATION] = ",".join(
      str(ip) for ip in request.ips)
  spec = {"type": "LoadBalancer",
          "ports": [{"name": service_port_name(p), "port": p,
                     "targetPort": np, "protocol": "TCP"}
                    for p, np in sorted(ports.items())]}
  policy, families = service_families(request, dual)
  if policy:
    spec["ipFamilyPolicy"] = policy
  if families:
    spec["ipFamilies"] = families
  return {"apiVersion": "v1", "kind": "Service",
          "metadata": {"name": service_name(key_of(gateway)),
                       "namespace": m.get("namespace", "default"),
                       "labels": labels,
                       "annotations": annotations,
                       "ownerReferences": [{
                         "apiVersion": API, "kind": "Gateway",
                         "name": m.get("name", ""), "uid": m.get("uid", ""),
                         "controller": True}]},
          "spec": spec}

def family_patch(want, have):
  """What of a Service's families a merge patch from spec `have` to
  spec `want` (service_body's) sets: the policy, the families, and,
  going to one family, the first ClusterIP alone (the API server keeps
  the first family; a Service that must change it is made again)."""
  out = {}
  policy, fams = want.get("ipFamilyPolicy"), want.get("ipFamilies")
  if policy and policy != have.get("ipFamilyPolicy"):
    out["ipFamilyPolicy"] = policy
  if fams and fams != have.get("ipFamilies"):
    out["ipFamilies"] = fams
    ips = have.get("clusterIPs") or []
    if len(fams) < len(ips):
      out["clusterIPs"] = ips[:len(fams)]
  return out

def service_ports(svc):
  """{listener port: node port} a Service of a Gateway sends."""
  out = {}
  for p in (svc.get("spec") or {}).get("ports") or []:
    tp = p.get("targetPort")
    if isinstance(tp, int) and p.get("port"):
      out[int(p["port"])] = tp
  return out

def service_addresses(svc):
  """The addresses a Service's load balancer gives."""
  out = []
  for ing in ((svc.get("status") or {}).get("loadBalancer") or {}).get(
      "ingress") or []:
    v = ing.get("ip") or ing.get("hostname")
    if v and v not in out:
      out.append(v)
  return out

def slice_name(service, node, family):
  """The EndpointSlice a node writes for a Gateway's Service."""
  digest = hashlib.sha256(f"{service}/{node}".encode()).hexdigest()[:8]
  return f"{service[:200]}-{digest}-v{family}"

def slice_body(svc, node, family, address, ready):
  """A node's EndpointSlice for a Gateway's Service: its address, ready
  while its listeners are, at each port's node port."""
  m = _meta(svc)
  return {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
          "metadata": {
            "name": slice_name(m.get("name", ""), node, family),
            "namespace": m.get("namespace", "default"),
            "labels": {"kubernetes.io/service-name": m.get("name", ""),
                       "endpointslice.kubernetes.io/managed-by": MANAGED_BY,
                       LABEL_NODE: node},
            "ownerReferences": [{"apiVersion": "v1", "kind": "Service",
                                 "name": m.get("name", ""),
                                 "uid": m.get("uid", ""),
                                 "controller": True}]},
          "addressType": "IPv6" if family == 6 else "IPv4",
          "endpoints": [{"addresses": [address], "nodeName": node,
                         "conditions": {"ready": ready, "serving": ready,
                                        "terminating": False}}],
          "ports": [{"name": service_port_name(p), "port": np,
                     "protocol": "TCP"}
                    for p, np in sorted(service_ports(svc).items())]}

def digest(document):
  """The document's digest, as fwd keeps it."""
  return hashlib.sha256(json.dumps(document, sort_keys=True).encode()
                        ).hexdigest()

def same_status(want, have):
  """Whether a status written is the one wanted, transition times
  aside."""
  def strip(v):
    if isinstance(v, dict):
      return {k: strip(x) for k, x in v.items()
              if k != "lastTransitionTime"}
    if isinstance(v, list):
      return [strip(x) for x in v]
    return v
  return strip(want) == strip(have)

def stamp_conditions(want, have, now):
  """`want` with each condition's lastTransitionTime: kept from `have`
  where the condition's status did not change, else `now`."""
  def walk(w, h):
    if isinstance(w, dict):
      if "type" in w and "status" in w and "reason" in w:
        old = h if isinstance(h, dict) else {}
        w = dict(w)
        w["lastTransitionTime"] = (old.get("lastTransitionTime") or now
                                   if old.get("status") == w["status"]
                                   else now)
        return w
      return {k: walk(v, (h or {}).get(k) if isinstance(h, dict) else None)
              for k, v in w.items()}
    if isinstance(w, list):
      hs = h if isinstance(h, list) else []
      out = []
      for i, x in enumerate(w):
        match = None
        if isinstance(x, dict) and "type" in x:
          match = next((y for y in hs if isinstance(y, dict)
                        and y.get("type") == x["type"]), None)
        elif isinstance(x, dict) and "name" in x:
          match = next((y for y in hs if isinstance(y, dict)
                        and y.get("name") == x["name"]), None)
        elif isinstance(x, dict) and "parentRef" in x:
          match = next((y for y in hs if isinstance(y, dict)
                        and y.get("parentRef") == x["parentRef"]), None)
        elif i < len(hs):
          match = hs[i]
        out.append(walk(x, match))
      return out
    return w
  return walk(want, have)
