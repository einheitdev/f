"""Gateway API TLS passthrough, served by f: the agent's side.

One thread beside the agent's loop, on every node (gwapi.py decides,
this reads and writes). It reads f's GatewayClasses, their Gateways,
the TLSRoutes and ReferenceGrants, the Services f made for the Gateways
and the nodes' EndpointSlices for them, and the agent's own store (the
backends' Services and EndpointSlices, the namespaces, the nodes).

  * **As the controller, on one node** (the Lease `f-lb/gateway`): the
    statuses of the GatewayClasses, Gateways and TLSRoutes; for each
    Gateway with a listener f serves, a LoadBalancer Service with no
    selector that gives it its address (the cluster's load balancer:
    f's own pools, or MetalLB, or a cloud's), one port per listener
    port, each to a node port f keeps for it; the Service goes with the
    Gateway (its owner). Slices of nodes that are gone are deleted.
    A Gateway's `spec.addresses` (type IPAddress) are asked of the load
    balancer by the annotation f's LoadBalancerPools read
    (`f.einheit.dev/lb-address`), and the Service has their families
    alone; what f's own allocator says of them (`lb_pending`, lb.py)
    is the Gateway's Programmed condition while it gives them not.
  * **On every node with Layer 7 on**: the routes document (every
    Gateway port's node port, names and backends' ready endpoints) sent
    to fd when it changed (`set_gateway`), and an EndpointSlice per
    family for each Gateway's Service with this node's address at the
    node ports, ready while fd says f-l7 is connected and every one of
    them listens. A node without Layer 7, or whose f-l7 is gone, is no
    ready endpoint, so the Services translation sends nothing there.
    While fd does not answer (it restarts), the node's slices are left
    as they are, for at most FD_AWAY: f-l7 holds the listeners for
    the next fd, and a connection to them waits rather than fails.
    For FD_BACK after fd answers again, until its f-l7 is connected
    and has its listeners back, a ready slice is not made not ready
    either.

While no GatewayClass names f's controller it does nothing.
"""

import logging
import threading
import time

from f_agent import gwapi
from f_agent import kube
from f_agent import lbpool
from f_agent import lease

LOG = logging.getLogger("f-agent.gateway")

BASE = f"/apis/{gwapi.GROUP}/{gwapi.VERSION}"
CLASSES = "gatewayclasses"
GATEWAYS = "gateways"
TLSROUTES = "tlsroutes"
GRANTS = "referencegrants"
SERVICES = "gateway-services"
SLICES = "gateway-slices"
LEASES = "gateway-leases"
LEASE_NAME = "gateway"
# The controller's Lease, as client-go's defaults have it.
DURATION = 15.0
RENEW = 2.0
TICK = 1.0
# fd restarting: how long its slices are left as they were while it
# does not answer (f-l7 holds the listeners as long, `f-l7
# --gateway-hold-ms`), and after it answers again.
FD_AWAY = 60.0
FD_BACK = 5.0

def _ready(endpoint_slice):
  """Whether a node's EndpointSlice says the node is ready."""
  eps = endpoint_slice.get("endpoints") or []
  return bool(eps) and all((e.get("conditions") or {}).get("ready")
                           for e in eps)

def _now():
  return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def _ns_path(plural, namespace=None, name=None, group=BASE):
  p = group
  if namespace is not None:
    p += f"/namespaces/{namespace}"
  p += f"/{plural}"
  if name is not None:
    p += f"/{name}"
  return p

class Controller(threading.Thread):
  """The thread. Everything that touches the world is injected, so the
  tests run `step` by hand on fakes."""

  def __init__(self, client, store, fd, node_name, l7=False,
               port_range=gwapi.NODE_PORTS, monotonic=time.monotonic,
               now=_now, stats=None, lb_pending=lambda _key: None):
    super().__init__(name="gateway", daemon=True)
    self.client = client
    self.store = store
    self.fd = fd
    self.node_name = node_name
    self.l7 = l7
    self.port_range = port_range
    self.monotonic = monotonic
    self.now = now
    self.stats = stats
    # Service key: (reason, message) of f's allocator for a Service it
    # gives no address, or not all it asks (lb.Controller.pending).
    self.lb_pending = lb_pending
    self.stop_event = threading.Event()
    self.wake = threading.Event()
    self._lock = threading.Lock()
    self.objects = {k: {} for k in (CLASSES, GATEWAYS, TLSROUTES, GRANTS,
                                    SERVICES, SLICES)}
    self.leases = lease.Leases(monotonic)
    self.leases.on_change = self.wake.set
    self.holder = lease.Holder(client, self.leases, LEASE_NAME, node_name,
                               DURATION, RENEW, contested=True, margin=5.0,
                               monotonic=monotonic)
    self._informers = []
    self._active = False
    self._was_leader = False
    # What was last written, so a pass writes only what changed.
    self._sent_digest = None
    self.last_plan = None
    # fd restarting: when it stopped answering, when it answered again.
    self._fd_gone_at = None
    self._fd_back_at = None

  # -- what the watches say -------------------------------------------------

  def _sink(self, kind):
    def sink(event):
      etype, _k, payload = event
      with self._lock:
        if etype == "sync":
          self.objects[kind] = {}
          items = payload
        else:
          items = [payload]
        for obj in items:
          key = self._key(kind, obj)
          if etype == "DELETED":
            self.objects[kind].pop(key, None)
          else:
            self.objects[kind][key] = obj
      self.wake.set()
    return sink

  @staticmethod
  def _key(kind, obj):
    m = obj.get("metadata") or {}
    if kind == CLASSES:
      return m.get("name", "")
    return f"{m.get('namespace', '')}/{m.get('name', '')}"

  def informers(self):
    """The informers this needs beside the agent's own."""
    self._informers = [
      kube.Informer(self.client, _ns_path(CLASSES), CLASSES,
                    self._sink(CLASSES), optional=True),
      kube.Informer(self.client, _ns_path(GATEWAYS), GATEWAYS,
                    self._sink(GATEWAYS), optional=True),
      kube.Informer(self.client, _ns_path(TLSROUTES), TLSROUTES,
                    self._sink(TLSROUTES), optional=True),
      kube.Informer(self.client, _ns_path(GRANTS), GRANTS,
                    self._sink(GRANTS), optional=True),
      kube.Informer(self.client, "/api/v1/services", SERVICES,
                    self._sink(SERVICES), label_selector=gwapi.LABEL_GATEWAY),
      kube.Informer(self.client, "/apis/discovery.k8s.io/v1/endpointslices",
                    SLICES, self._sink(SLICES),
                    label_selector="endpointslice.kubernetes.io/managed-by="
                    + gwapi.MANAGED_BY),
      kube.Informer(self.client, lease.path(lease.NAMESPACE), LEASES,
                    self.leases.sink, optional=True),
    ]
    return self._informers

  def informers_held(self):
    """The informers `informers` made: the node's network does not wait
    for their first list."""
    return list(self._informers)

  # -- one pass -------------------------------------------------------------

  def _snapshot(self):
    with self._lock:
      objs = {k: list(v.values()) for k, v in self.objects.items()}
    with self.store.lock:
      c = self.store.cluster
      services = dict(c.services)
      slices = list(c.slices.values())
      namespaces = {n.name: n.labels for n in c.namespaces.values()}
      nodes = {n.name: n for n in c.nodes.values()}
    return objs, services, slices, namespaces, nodes

  def step(self):
    """One pass; the seconds until the next is due."""
    if not all(i.synced.is_set() for i in self._informers):
      return TICK
    objs, services, slices, namespaces, nodes = self._snapshot()
    if not gwapi.ours(objs[CLASSES]):
      self._idle(objs)
      return TICK
    self._active = True
    leader = self.holder.step()
    if leader != self._was_leader:
      LOG.info("gateway: this node %s", "is the Gateway controller now"
               if leader else "is no longer the Gateway controller")
      self._was_leader = leader
    by_gateway = self._services_by_gateway(objs)
    existing = {k: gwapi.service_ports(s) for k, s in by_gateway.items()}
    addresses = {k: gwapi.service_addresses(s)
                 for k, s in by_gateway.items()}
    ready = self._ready_nodes(objs, by_gateway)
    families = {f for n in nodes.values()
                for f, have in ((4, n.internal_ips), (6, n.internal_ips6))
                if have}
    pending = {}
    for k, s in by_gateway.items():
      why = self.lb_pending(gwapi.key_of(s))
      if why:
        pending[k] = why
    p = gwapi.plan(objs[CLASSES], objs[GATEWAYS], objs[TLSROUTES],
                   objs[GRANTS], services, slices, namespaces, existing,
                   addresses, ready, port_range=self.port_range,
                   families=families or None, lb_pending=pending)
    self.last_plan = p
    if leader:
      self._write_statuses(p, objs)
      self._write_services(p, objs, by_gateway, nodes)
      self._collect_slices(objs, nodes)
    status = self._serve(p, existing)
    held = self._fd_held(status)
    if status is None:
      status = {}
    self._write_own_slices(objs, by_gateway, nodes, status, held=held)
    left = self.leases.next_expiry()
    return TICK if left is None else max(0.05, min(TICK, left + 0.01))

  def _idle(self, objs):
    """No class of f's: nothing served here, nothing held."""
    if not self._active:
      return
    self._active = False
    self.holder.release()
    self._was_leader = False
    if self.l7:
      self._push({"v": 1, "listeners": []})
    for s in objs[SLICES]:
      if ((s.get("metadata") or {}).get("labels") or {}).get(
          gwapi.LABEL_NODE) == self.node_name:
        self._delete(s, "discovery.k8s.io/v1", "endpointslices")

  def _services_by_gateway(self, objs):
    """{gateway key: its Service}, by the name f gives it."""
    names = {}
    for g in objs[GATEWAYS]:
      k = gwapi.key_of(g)
      names[f"{k.split('/', 1)[0]}/{gwapi.service_name(k)}"] = k
    out = {}
    for s in objs[SERVICES]:
      k = names.get(gwapi.key_of(s))
      if k is not None:
        out[k] = s
    return out

  @staticmethod
  def _ready_nodes(objs, by_gateway):
    """{gateway key: how many nodes have a ready endpoint for it}."""
    svc_to_gw = {gwapi.key_of(s): k for k, s in by_gateway.items()}
    nodes = {}
    for sl in objs[SLICES]:
      m = sl.get("metadata") or {}
      name = (m.get("labels") or {}).get("kubernetes.io/service-name", "")
      k = svc_to_gw.get(f"{m.get('namespace', '')}/{name}")
      if k is None:
        continue
      for e in sl.get("endpoints") or []:
        if (e.get("conditions") or {}).get("ready"):
          nodes.setdefault(k, set()).add(e.get("nodeName", ""))
    return {k: len(v) for k, v in nodes.items()}

  # -- the controller -------------------------------------------------------

  def _patch_status(self, path, obj, want):
    have = obj.get("status") or {}
    if gwapi.same_status(want, {k: have.get(k) for k in want}):
      return
    body = {"status": gwapi.stamp_conditions(want, have, self.now())}
    try:
      self.client.send("PATCH", path + "/status", body,
                       content_type="application/merge-patch+json")
    except (OSError, kube.ApiError) as exc:
      LOG.warning("gateway: %s: status not written: %s", path, exc)

  def _write_statuses(self, p, objs):
    for c in objs[CLASSES]:
      name = (c.get("metadata") or {}).get("name")
      if name in p.classes:
        self._patch_status(_ns_path(CLASSES, name=name), c, p.classes[name])
    for g in objs[GATEWAYS]:
      k = gwapi.key_of(g)
      if k in p.gateways:
        ns, name = k.split("/", 1)
        self._patch_status(_ns_path(GATEWAYS, ns, name), g, p.gateways[k])
    for r in objs[TLSROUTES]:
      k = gwapi.key_of(r)
      have = ((r.get("status") or {}).get("parents") or [])
      others = [x for x in have
                if x.get("controllerName") != gwapi.CONTROLLER]
      mine = p.routes.get(k, [])
      if not mine and len(others) == len(have):
        continue
      ns, name = k.split("/", 1)
      self._patch_status(_ns_path(TLSROUTES, ns, name), r,
                         {"parents": others + mine})

  def _write_services(self, p, objs, by_gateway, nodes):
    dual = any(n.internal_ips6 for n in nodes.values()) and any(
      n.internal_ips for n in nodes.values())
    gws = {gwapi.key_of(g): g for g in objs[GATEWAYS]}
    for k, ports in p.ports.items():
      if not ports:
        continue
      want = gwapi.service_body(gws[k], ports, dual, p.requests.get(k))
      have = by_gateway.get(k)
      ns = k.split("/", 1)[0]
      if have is None:
        try:
          self.client.send("POST", f"/api/v1/namespaces/{ns}/services", want)
          LOG.info("gateway: %s: Service %s made", k,
                   want["metadata"]["name"])
        except (OSError, kube.ApiError) as exc:
          LOG.warning("gateway: %s: Service not made: %s", k, exc)
        continue
      hm = have.get("metadata") or {}
      hs = have.get("spec") or {}
      same_ports = [(x.get("name"), x.get("port"), x.get("targetPort"))
                    for x in hs.get("ports") or []] == [
                      (x["name"], x["port"], x["targetPort"])
                      for x in want["spec"]["ports"]]
      ws = want["spec"]
      fams = ws.get("ipFamilies")
      if fams and (hs.get("ipFamilies") or fams)[0] != fams[0]:
        # A Service's first family is for good: it is made again.
        LOG.info("gateway: %s: Service made again for %s", k,
                 ", ".join(fams))
        self._delete(have, "v1", "services")
        continue
      annotations = dict(want["metadata"]["annotations"])
      asked = annotations.get(lbpool.ADDRESS_ANNOTATION)
      had = (hm.get("annotations") or {}).get(lbpool.ADDRESS_ANNOTATION)
      if asked is None and had is not None:
        annotations[lbpool.ADDRESS_ANNOTATION] = None
      same_families = (
        ws.get("ipFamilyPolicy") in (None, hs.get("ipFamilyPolicy"))
        and fams in (None, hs.get("ipFamilies")))
      if (same_ports and hs.get("type") == "LoadBalancer" and asked == had
          and same_families
          and all((hm.get("labels") or {}).get(a) == b
                  for a, b in want["metadata"]["labels"].items())):
        continue
      body = {"metadata": {"labels": want["metadata"]["labels"],
                           "annotations": annotations},
              "spec": {"type": "LoadBalancer",
                       "ports": [dict(x, **({"nodePort": o["nodePort"]}
                                            if o.get("nodePort") else {}))
                                 for x in want["spec"]["ports"]
                                 for o in [next(
                                   (y for y in hs.get("ports") or []
                                    if y.get("port") == x["port"]), {})]]}}
      body["spec"].update(gwapi.family_patch(ws, hs))
      try:
        self.client.send("PATCH", f"/api/v1/namespaces/{ns}/services/"
                         f"{want['metadata']['name']}", body,
                         content_type="application/merge-patch+json")
      except (OSError, kube.ApiError) as exc:
        LOG.warning("gateway: %s: Service not updated: %s", k, exc)
    for k, s in by_gateway.items():
      if not p.ports.get(k):
        self._delete(s, "v1", "services")

  def _collect_slices(self, objs, nodes):
    """Slices of nodes that are gone."""
    for s in objs[SLICES]:
      node = ((s.get("metadata") or {}).get("labels") or {}).get(
        gwapi.LABEL_NODE)
      if node and node not in nodes:
        self._delete(s, "discovery.k8s.io/v1", "endpointslices")

  def _delete(self, obj, api, plural):
    m = obj.get("metadata") or {}
    base = "/api/v1" if api == "v1" else f"/apis/{api}"
    try:
      self.client.send("DELETE", f"{base}/namespaces/{m.get('namespace')}/"
                       f"{plural}/{m.get('name')}", None)
    except (OSError, kube.ApiError) as exc:
      if getattr(exc, "status", None) != 404:
        LOG.warning("gateway: %s %s/%s not deleted: %s", plural,
                    m.get("namespace"), m.get("name"), exc)

  # -- every node -----------------------------------------------------------

  def _fd_held(self, status):
    """Whether this node's slices are held as they are: fd does not
    answer (`status` None) and went less than FD_AWAY ago, or answers
    again since less than FD_BACK ago."""
    now = self.monotonic()
    if status is None:
      if self._fd_gone_at is None:
        self._fd_gone_at = now
        LOG.info("gateway: fd does not answer; this node's Gateway "
                 "endpoints are left as they are for up to %.0f s",
                 FD_AWAY)
      self._fd_back_at = None
      return now - self._fd_gone_at < FD_AWAY
    if self._fd_gone_at is not None:
      self._fd_gone_at = None
      self._fd_back_at = now
    if self._fd_back_at is not None:
      if now - self._fd_back_at < FD_BACK:
        return True
      self._fd_back_at = None
    return False

  def _push(self, document):
    """The document to fd, when it is not what fd holds; fd's gateway
    status, None when fd does not answer."""
    try:
      st = (((self.fd.status() or {}).get("l7") or {}).get("handoff")
            or {}).get("gateway") or {}
    except Exception as exc:  # noqa: BLE001 - fd unreachable is a pass
      LOG.debug("gateway: fd: %s", exc)
      return None
    want = gwapi.digest(document)
    if st.get("digest") == want:
      return st
    try:
      reply = self.fd.set_gateway(document, want)
    except Exception as exc:  # noqa: BLE001
      LOG.warning("gateway: fd did not take the routes: %s", exc)
      return st
    if "error" in reply:
      if want != self._sent_digest:
        LOG.warning("gateway: fd refused the routes: %s", reply["error"])
      self._sent_digest = want
      return st
    self._sent_digest = want
    LOG.info("gateway: fd serves %d Gateway listener(s)",
             len(document.get("listeners") or []))
    return reply.get("gateway") or st

  def _serve(self, p, existing):
    """This node's part: the routes document to fd, for the node ports
    the Services have (a port the controller has not written yet is not
    served before it is)."""
    if not self.l7:
      return {}
    doc = dict(p.document)
    keep = {np for m in existing.values() for np in m.values()}
    doc["listeners"] = [li for li in doc.get("listeners") or []
                        if li["port"] in keep]
    return self._push(doc)

  def _write_own_slices(self, objs, by_gateway, nodes, status,
                        held=False):
    """This node's EndpointSlices for the Gateways' Services; `held`:
    none that is ready is made not ready (fd restarting)."""
    me = nodes.get(self.node_name)
    listening = {li.get("port") for li in status.get("listeners") or []
                 if li.get("listening")}
    serving = bool(status.get("serving"))
    have = {gwapi.key_of(s): s for s in objs[SLICES]
            if ((s.get("metadata") or {}).get("labels") or {}).get(
              gwapi.LABEL_NODE) == self.node_name}
    want = {}
    if self.l7 and me is not None:
      for svc in by_gateway.values():
        ports = set(gwapi.service_ports(svc).values())
        ready = serving and bool(ports) and ports <= listening
        for family, addrs in ((4, me.internal_ips), (6, me.internal_ips6)):
          if not addrs:
            continue
          body = gwapi.slice_body(svc, self.node_name, family, addrs[0],
                                  ready)
          want[gwapi.key_of(body)] = body
    for k, body in want.items():
      old = have.get(k)
      if held and old is not None and _ready(old) and (
          not _ready(body)):
        continue
      if old is not None and all(old.get(f) == body[f] for f in (
          "endpoints", "ports", "addressType")):
        continue
      ns = body["metadata"]["namespace"]
      base = f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices"
      try:
        if old is None:
          self.client.send("POST", base, body)
        else:
          self.client.send("PUT", f"{base}/{body['metadata']['name']}",
                           dict(body, metadata=dict(
                             body["metadata"], resourceVersion=(
                               old.get("metadata") or {}).get(
                                 "resourceVersion"))))
      except (OSError, kube.ApiError) as exc:
        LOG.warning("gateway: EndpointSlice %s not written: %s", k, exc)
    for k, old in have.items():
      if k not in want:
        self._delete(old, "discovery.k8s.io/v1", "endpointslices")

  # -- the thread -----------------------------------------------------------

  def run(self):
    """Until stopped; then give the Lease up."""
    while not self.stop_event.is_set():
      try:
        wait = self.step()
      except Exception:  # noqa: BLE001 - one bad pass must not end it
        LOG.exception("gateway: pass failed; retrying")
        wait = 2.0
      if self.wake.wait(timeout=wait):
        self.stop_event.wait(0.05)
      self.wake.clear()
    self.holder.release()
