"""LoadBalancer addresses, given out and announced by f itself.

One thread beside the agent's loop (docs/design/lb-pools.md). On every
node it:

  * reads the LoadBalancerPools, the LoadBalancer Services (the agent's
    own Service watch, shared) and the `f-lb` Leases;
  * says it is alive (its node's Lease, lease.py) while the node can
    carry LoadBalancer traffic, and tries for the allocator's Lease;
  * **as the allocator, on one node:** writes the addresses
    lbpool.allocate decides into the Services' status, says on a
    Service why it has none, and keeps each pool's counts in its
    status;
  * **on every node:** works out, from the same Services, pools and
    live nodes as every other node, which addresses are its own to
    announce (lbpool.choose), answers ARP and neighbour solicitations
    for exactly those (l2.py), and says so unasked when it takes one
    over.

While there is no pool it does nothing at all: no Lease, no socket.

**Failover.** A node's Lease is renewed every `RENEW` seconds and runs
`DEAD_AFTER` seconds; the others take the node for dead that long after
its last renewal reached them, pick again, and the new announcer sends
its gratuitous frames at once. An agent that is stopped gives its
Lease up, which is seen at once.
"""

import logging
import threading
import time

from f_agent import events as kevents
from f_agent import kube
from f_agent import l2
from f_agent import lbpool
from f_agent import lease

LOG = logging.getLogger("f-agent.lb")

POOLS = "loadbalancerpools"
LEASES = "leases"
# A node's Lease: renewed every RENEW seconds, dead DEAD_AFTER seconds
# after the last renewal seen. The failover time of a node that dies
# without a word is at most DEAD_AFTER plus a tick.
RENEW = 1.0
DEAD_AFTER = 4.0
# The allocator's Lease, as client-go's defaults have it (15, 2): an
# allocator that dies delays new addresses, not traffic.
ALLOCATOR_DURATION = 15.0
ALLOCATOR_RENEW = 2.0
TICK = 0.5
# After taking an address over: the takeover frames again, this many
# seconds later (a frame lost, a neighbour that was busy).
REPEATS = (0.0, 1.0, 3.0)
# How long the node's passes may be failing before it stops saying it
# is alive (the agent's loop makes one every five seconds at rest).
READY_WITHIN = 20.0
# How often MetalLB's API group is looked for.
PROBE_EVERY = 60.0
METALLB = "/apis/metallb.io"
# A status written is not written again for this long, while the watch
# has not yet said it is there.
REWRITE_AFTER = 5.0

class Controller(threading.Thread):
  """The thread. Everything that touches the world is injected, so the
  tests run `step` by hand on fakes."""

  def __init__(self, client, store, node_name, stats, state=None,
               nodeports=True, uplink=lambda: None, responder=None,
               namespace=lease.NAMESPACE, monotonic=time.monotonic,
               interfaces=l2.interfaces, owner=None):
    super().__init__(name="lb", daemon=True)
    self.client = client
    self.store = store
    self.node_name = node_name
    self.stats = stats
    self.state = state
    self.nodeports = nodeports
    self.uplink = uplink
    self.responder = responder if responder is not None else l2.Responder()
    self.monotonic = monotonic
    self.interfaces = interfaces
    self.stop_event = threading.Event()
    self.wake = threading.Event()
    self._lock = threading.Lock()
    self._services = {}
    self._pools = {}
    self.leases = lease.Leases(monotonic)
    self.leases.on_change = self.wake.set
    self.node_lease = lease.Holder(
      client, self.leases, lease.NODE_PREFIX + node_name, node_name,
      DEAD_AFTER, RENEW, namespace=namespace, owner=owner,
      monotonic=monotonic)
    self.allocator = lease.Holder(
      client, self.leases, lease.ALLOCATOR, node_name, ALLOCATOR_DURATION,
      ALLOCATOR_RENEW, namespace=namespace, contested=True, margin=5.0,
      monotonic=monotonic)
    self.liveness = lease.Liveness(self.leases, node_name, DEAD_AFTER)
    # Why class-less Services are not served ("" when they are), and
    # when that was last asked.
    self.default_refused = ""
    self._probed = None
    # Service key: (addresses, when) last written to its status.
    self._written = {}
    # (namespace, name, reason) said in an Event and still true.
    self._said = set()
    # (interface, address): the candidates when it was last announced.
    self._mine = {}
    # (due, interface, address): takeover frames still to send.
    self._repeats = []
    self._was_leader = False
    self._pool_gauges = set()
    self._active = False
    # Its own informers (`informers`): nothing is decided before each
    # has listed once.
    self._informers = []
    # The last pass's lbpool.Result, on every node (the allocation is
    # the same on each), for `pending`; None while there is no pool.
    self.last_result = None

  # -- what the watches say -------------------------------------------------

  def service_sink(self, event):
    """The agent's Service informer, shared: the LoadBalancers."""
    etype, _kind, payload = event
    with self._lock:
      if etype == "sync":
        self._services = {}
        items = payload
      else:
        items = [payload]
      for obj in items:
        svc = lbpool.Svc.from_api(obj)
        if etype == "DELETED" or svc.type != "LoadBalancer":
          self._services.pop(svc.key, None)
        else:
          self._services[svc.key] = svc
    self.wake.set()

  def pool_sink(self, event):
    """The LoadBalancerPool informer."""
    etype, _kind, payload = event
    with self._lock:
      if etype == "sync":
        self._pools = {}
        items = payload
      else:
        items = [payload]
      for obj in items:
        pool = lbpool.Pool.from_api(obj)
        if etype == "DELETED":
          self._pools.pop(pool.name, None)
        else:
          self._pools[pool.name] = pool
    self.wake.set()

  def informers(self):
    """The informers this needs beside the agent's own."""
    self._informers = [
      kube.Informer(self.client, lbpool.API_PATH, POOLS, self.pool_sink,
                    optional=True),
      kube.Informer(self.client, lease.path(self.node_lease.namespace),
                    LEASES, self.leases.sink, optional=True),
    ]
    return self._informers

  # -- one pass -------------------------------------------------------------

  def _cluster(self):
    """(namespace labels, node labels, {Service key: nodes with a ready
    endpoint}) from the agent's store."""
    with self.store.lock:
      c = self.store.cluster
      namespaces = {n.name: n.labels for n in c.namespaces.values()}
      nodes = {n.name: n.labels for n in c.nodes.values()}
      slices = list(c.slices.values())
    local = {}
    for s in slices:
      for e in s.endpoints:
        if e.ready and e.node:
          local.setdefault(f"{s.namespace}/{s.service}", set()).add(e.node)
    return namespaces, nodes, local

  def _ready(self):
    age = self.stats.last_sync_age() if self.stats is not None else 0.0
    return age is not None and age < READY_WITHIN

  def _probe(self):
    """Whether something else is this cluster's default LoadBalancer:
    MetalLB's API group is served. Asked every PROBE_EVERY seconds; an
    answer that does not come changes nothing."""
    now = self.monotonic()
    if self._probed is not None and now - self._probed < PROBE_EVERY:
      return
    self._probed = now
    try:
      self.client.get(METALLB)
      refused = ("MetalLB is installed (the API serves metallb.io): f "
                 "leaves Services with no loadBalancerClass to it")
    except kube.ApiError as exc:
      if exc.status != 404:
        return
      refused = ""
    except (OSError, kube.Gone, ValueError):
      return
    if refused != self.default_refused:
      LOG.log(logging.WARNING if refused else logging.INFO, "lb: %s",
              refused or "MetalLB is gone: default pools serve "
              "class-less Services again")
    self.default_refused = refused

  def step(self):
    """One pass; the seconds until the next is due."""
    if not all(i.synced.is_set() for i in self._informers):
      return TICK
    with self._lock:
      pools = list(self._pools.values())
      services = list(self._services.values())
    if not pools:
      self._idle()
      return TICK
    self._active = True
    namespaces, node_labels, local = self._cluster()
    ifnames = self.interfaces()
    uplink = self.uplink()
    able = bool(self.nodeports and uplink and self._ready()
                and any(p.selects_node(node_labels.get(self.node_name))
                        for p in pools))
    if able:
      self.node_lease.annotations = {lease.INTERFACES: ",".join(ifnames)}
      self.node_lease.step()
    elif self.node_lease.holding():
      self.node_lease.release()
    leader = self._ready() and self.allocator.step()
    if leader != self._was_leader:
      LOG.info("lb: this node %s", "allocates LoadBalancer addresses now"
               if leader else "no longer allocates")
      self._was_leader = leader
    self._probe()
    result = lbpool.allocate(pools, services, namespaces,
                             default_ok=not self.default_refused)
    self.last_result = result
    if leader:
      self._write(result, pools, services)
    alive = self.liveness.view(able, ifnames)
    announcing = self._announce(result, pools, services, alive,
                                node_labels, local, uplink)
    self._report(pools, result, leader, able, announcing)
    left = self.leases.next_expiry()
    return TICK if left is None else max(0.05, min(TICK, left + 0.01))

  def _idle(self):
    """No pool: nothing held, nothing answered."""
    if not self._active:
      return
    self._active = False
    self.last_result = None
    self.node_lease.release()
    self.allocator.release()
    self.responder.set({})
    self._mine, self._repeats, self._written = {}, [], {}
    self._was_leader = False
    self._drop_pool_gauges(())
    if self.stats is not None:
      self.stats.set("lb_allocator", 0)
      self.stats.set("lb_announced_addresses", 0)
      self.stats.set("lb_services_pending", 0)
    if self.state is not None:
      self.state.set("lb", None)

  def pending(self, key):
    """(reason, message) for Service `key` ("namespace/name") when the
    last pass gave it no address or not all it asks, else None. Read by
    the Gateway controller (gateway.py), on any thread."""
    result = self.last_result
    return None if result is None else result.pending.get(key)

  # -- the allocator --------------------------------------------------------

  def _write(self, result, pools, services):
    """Bring the API to `result`: Services' status, Events, pools'
    status. Each write only while the allocator's Lease is surely
    ours."""
    now = self.monotonic()
    by_key = {s.key: s for s in services}
    for key, want in sorted(result.assign.items()):
      svc = by_key[key]
      if tuple(str(ip) for ip in svc.ingress) == want:
        self._written.pop(key, None)
        continue
      last = self._written.get(key)
      if last is not None and last[0] == want and (
          now - last[1] < REWRITE_AFTER):
        continue
      if not self.allocator.holding():
        return
      body = {"status": {"loadBalancer": {
        "ingress": [{"ip": ip} for ip in want]}}}
      try:
        self.client.send(
          "PATCH", f"/api/v1/namespaces/{svc.namespace}/services/"
          f"{svc.name}/status", body,
          content_type="application/merge-patch+json")
      except (OSError, kube.ApiError) as exc:
        LOG.warning("lb: %s: status not written: %s", key, exc)
        continue
      self._written[key] = (want, now)
      LOG.info("lb: %s: %s", key, ", ".join(want) or "no address")
      if want:
        self._event(svc, "Normal", "AddressAssigned",
                    "f assigned " + ", ".join(want))
    for key in [k for k in self._written if k not in result.assign]:
      del self._written[key]
    said = set()
    for key, (reason, message) in sorted(result.pending.items()):
      svc = by_key[key]
      mark = (svc.namespace, svc.name, reason)
      said.add(mark)
      if mark not in self._said:
        self._event(svc, "Warning", reason, message)
    self._said = said
    shared = lbpool.overlaps(pools)
    for pool in pools:
      status = lbpool.pool_status(pool, result.used.get(pool.name, 0),
                                  shared.get(pool.name, ()),
                                  self.default_refused)
      if all(pool.status.get(k) == v for k, v in status.items()):
        continue
      if not self.allocator.holding():
        return
      try:
        self.client.send("PATCH", f"{lbpool.API_PATH}/{pool.name}/status",
                         {"status": status},
                         content_type="application/merge-patch+json")
        pool.status = status
      except (OSError, kube.ApiError) as exc:
        LOG.warning("lb: pool %s: status not written: %s", pool.name, exc)

  def _event(self, svc, kind, reason, message):
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    body = {
      "apiVersion": "v1", "kind": "Event",
      "metadata": {"generateName": f"{svc.name}.",
                   "namespace": svc.namespace},
      "involvedObject": kevents.reference("v1", "Service", svc.name,
                                          svc.namespace, svc.uid),
      "reason": reason, "message": message, "type": kind,
      "source": {"component": "f-agent", "host": self.node_name},
      "reportingComponent": "f-agent",
      "reportingInstance": self.node_name,
      "firstTimestamp": stamp, "lastTimestamp": stamp, "count": 1}
    try:
      self.client.send("POST",
                       f"/api/v1/namespaces/{svc.namespace}/events", body)
    except (OSError, kube.ApiError) as exc:
      LOG.warning("lb: event %s on %s: %s", reason, svc.key, exc)

  # -- the announcer --------------------------------------------------------

  def _announce(self, result, pools, services, alive, node_labels, local,
                uplink):
    """Answer for the addresses that are this node's; what they are:
    [{"address", "service", "pool", "interface"}]."""
    by_name = {p.name: p for p in pools}
    by_key = {s.key: s for s in services}
    wanted, rows, mine = {}, [], {}
    for address, (key, pool_name) in sorted(result.kept.items()):
      pool, svc = by_name[pool_name], by_key[key]
      nodes = lbpool.candidates(pool, svc, alive, node_labels,
                                local.get(key, ()))
      if lbpool.choose(key, nodes) != self.node_name:
        continue
      ifname = pool.interface or uplink
      if not ifname:
        continue
      wanted.setdefault(ifname, set()).add(address)
      mine[(ifname, address)] = tuple(nodes)
      rows.append({"address": address, "service": key, "pool": pool_name,
                   "interface": ifname})
    now = self.monotonic()
    fresh = set(self.responder.set(wanted))
    gone = set(self._mine) - set(mine)
    # The candidates changed under an address this node keeps: say it
    # again, for neighbours another node's frames reached meanwhile.
    again = {k for k in mine if k not in fresh and k in self._mine
             and self._mine[k] != mine[k]}
    for ifname, address in sorted(fresh):
      LOG.info("lb: announcing %s on %s", address, ifname)
    for ifname, address in sorted(gone):
      LOG.info("lb: no longer announcing %s on %s", address, ifname)
    if self.stats is not None:
      if fresh:
        self.stats.inc("lb_announcer_changes", len(fresh), change="taken")
      if gone:
        self.stats.inc("lb_announcer_changes", len(gone), change="released")
    self._repeats = [r for r in self._repeats if (r[1], r[2]) in mine
                     and (r[1], r[2]) not in fresh | again]
    self._repeats += [(now + after, i, a) for i, a in sorted(fresh | again)
                      for after in REPEATS]
    due = [r for r in self._repeats if r[0] <= now]
    self._repeats = [r for r in self._repeats if r[0] > now]
    for _when, ifname, address in due:
      self.responder.announce(ifname, address)
    self._mine = mine
    return rows

  # -- what it says ---------------------------------------------------------

  def _drop_pool_gauges(self, keep):
    if self.stats is None:
      return
    for pool, state in self._pool_gauges - set(keep):
      self.stats.unset("lb_pool_addresses", pool=pool, state=state)
    self._pool_gauges = set(keep)

  def _report(self, pools, result, leader, able, announcing):
    if self.stats is not None:
      self.stats.set("lb_allocator", 1 if leader else 0)
      self.stats.set("lb_announced_addresses", len(announcing))
      self.stats.set("lb_services_pending",
                     len(result.pending) if leader else 0)
      keep = set()
      if leader:
        for pool in pools:
          status = lbpool.pool_status(pool, result.used.get(pool.name, 0))
          for state in ("used", "free"):
            self.stats.set("lb_pool_addresses", status[state],
                           pool=pool.name, state=state)
            keep.add((pool.name, state))
      self._drop_pool_gauges(keep)
    if self.state is not None:
      self.state.set("lb", {
        "pools": len(pools), "allocator": bool(leader),
        "alive": bool(able), "nodeports": bool(self.nodeports),
        "frozen": self.liveness.frozen and able,
        "announcing": announcing,
        "errors": dict(self.responder.errors),
        "default_refused": self.default_refused})

  # -- the thread -----------------------------------------------------------

  def run(self):
    """Until stopped; then give the Leases up."""
    self.responder.start()
    while not self.stop_event.is_set():
      try:
        wait = self.step()
      except Exception:  # noqa: BLE001 - one bad pass must not end it
        LOG.exception("lb: pass failed; retrying")
        wait = 2.0
      if self.wake.wait(timeout=wait):
        # A burst of events is one pass.
        self.stop_event.wait(0.05)
      self.wake.clear()
    self.close()

  def close(self):
    """Stop answering and give the Leases up, so the next node takes
    over now and not when they run out."""
    self.responder.close()
    self.node_lease.release()
    self.allocator.release()

def node_owner(client, node_name):
  """An ownerReference to this node's Node, for its Lease; None when
  the Node cannot be read (the Lease is then nobody's, and stays when
  the node is deleted)."""
  try:
    node = client.get(f"/api/v1/nodes/{node_name}")
  except (OSError, kube.ApiError, kube.Gone, ValueError):
    return None
  uid = (node.get("metadata") or {}).get("uid")
  if not uid:
    return None
  return {"apiVersion": "v1", "kind": "Node", "name": node_name,
          "uid": uid}
