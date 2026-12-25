"""lb.py: the allocator and the announcers, several nodes on one fake
API and one clock: exactly one node writes addresses, exactly one
announces each, and a node that dies or stops is replaced within the
time lb.py promises."""

import copy

from f_agent import agent as agent_mod
from f_agent import lb
from f_agent import lbpool
from f_agent import lease
from f_agent import metrics
from f_agent import status

from lbfakes import Api, Clock, Responder

POOL = {"metadata": {"name": "lan"},
        "spec": {"addresses": ["192.0.2.10-192.0.2.11",
                               "2001:db8::10-2001:db8::11"]}}

def service(name, cls=lbpool.LB_CLASS, ns="demo", **spec):
  body = {"type": "LoadBalancer", "ipFamilies": ["IPv4"], **spec}
  if cls is not None:
    body["loadBalancerClass"] = cls
  return {"metadata": {"name": name, "namespace": ns, "uid": f"u-{name}",
                       "creationTimestamp": f"2026-01-01T00:00:0{name}Z"},
          "spec": body, "status": {"loadBalancer": {}}}

def node_doc(name, labels=None):
  return {"metadata": {"name": name, "labels": labels or {}},
          "status": {"addresses": [{"type": "InternalIP",
                                    "address": "10.0.0.1"}]}}

def slice_doc(svc, node, ready=True, ns="demo"):
  return {"metadata": {"name": f"{svc}-{node}", "namespace": ns,
                       "labels": {"kubernetes.io/service-name": svc}},
          "addressType": "IPv4",
          "endpoints": [{"addresses": ["10.244.0.5"], "nodeName": node,
                         "conditions": {"ready": ready}}],
          "ports": [{"name": "", "port": 80}]}

class World:
  """Nodes' controllers around one Api, and the objects they watch."""

  def __init__(self, names=("n1", "n2", "n3"), pools=(POOL,), **kw):
    self.api = Api()
    self.clock = Clock()
    self.services = {}
    self.pools = {p["metadata"]["name"]: copy.deepcopy(p) for p in pools}
    self.nodes = {n: node_doc(n) for n in names}
    self.slices = {}
    self.ctl = {}
    self.stats = {}
    self.seen = 0
    for name in names:
      self.add(name, **kw)

  def add(self, name, **kw):
    """Start node `name`'s controller."""
    store = agent_mod.Store()
    stats = metrics.AgentStats(monotonic=self.clock)
    stats.sync_ok()
    c = lb.Controller(self.api.client(name), store, name, stats,
                      state=status.NodeState(name), uplink=lambda: "eth0",
                      responder=Responder(), monotonic=self.clock,
                      interfaces=lambda: ("eth0", "lo"), **kw)
    self.api.watch(name, c.leases)
    self.ctl[name], self.stats[name] = c, stats
    self.push(name)
    return c

  def push(self, only=None):
    """Hand every object to the controllers (or one), as watches do."""
    for name, c in self.ctl.items():
      if only not in (None, name):
        continue
      c.store.apply(("sync", "nodes", list(self.nodes.values())))
      c.store.apply(("sync", "endpointslices", list(self.slices.values())))
      c.service_sink(("sync", "services",
                      copy.deepcopy(list(self.services.values()))))
      c.pool_sink(("sync", lb.POOLS,
                   copy.deepcopy(list(self.pools.values()))))

  def put(self, *docs):
    """Create or replace Services."""
    for d in docs:
      self.services[f"{d['metadata']['namespace']}/"
                    f"{d['metadata']['name']}"] = d
    self.push()

  def echo(self):
    """What the allocator wrote reaches every watch."""
    for key, body in self.api.patches[self.seen:]:
      if key.startswith("pool/"):
        self.pools[key[5:]]["status"] = body["status"]
      elif key in self.services:
        self.services[key]["status"] = body["status"]
    self.seen = len(self.api.patches)
    self.push()

  def run(self, seconds, step=0.25, down=()):
    """Let `seconds` pass, every node but `down` making its passes."""
    t = 0.0
    while True:
      for name, c in self.ctl.items():
        if name not in down:
          self.stats[name].sync_ok()
          c.step()
      self.echo()
      if t >= seconds:
        return
      self.clock.tick(step)
      t += step

  def announcers(self, address):
    """The nodes that answer for `address`."""
    return sorted(n for n, c in self.ctl.items()
                  if any(address in a for a in c.responder.wanted.values()))

  def ingress(self, key):
    """A Service's addresses in its status."""
    return [i["ip"] for i in self.services[key]["status"].get(
      "loadBalancer", {}).get("ingress") or []]

  def leaders(self):
    """The nodes that believe they allocate."""
    return [n for n, c in self.ctl.items() if c.allocator.holding()]

def test_without_a_pool_nothing_is_held_written_or_answered():
  w = World(pools=())
  w.put(service("1"))
  w.run(5)
  assert w.api.calls == [] and w.api.leases == {}
  assert all(c.responder.wanted == {} for c in w.ctl.values())
  assert w.ctl["n1"].state.facts()["lb"] is None

def test_one_node_allocates_and_one_announces_each_address():
  w = World()
  w.put(service("1"), service("2", ipFamilies=["IPv4", "IPv6"]))
  w.run(3)
  assert len(w.leaders()) == 1
  assert w.ingress("demo/1") == ["192.0.2.10"]
  assert w.ingress("demo/2") == ["192.0.2.11", "2001:db8::10"]
  for address in ("192.0.2.10", "192.0.2.11", "2001:db8::10"):
    assert len(w.announcers(address)) == 1, address
  # Both families of a Service from the same node.
  assert w.announcers("192.0.2.11") == w.announcers("2001:db8::10")
  # Each status was written once, by the one allocator.
  writes = [k for k, _b in w.api.patches if not k.startswith("pool/")]
  assert sorted(writes) == ["demo/1", "demo/2"]
  assert w.pools["lan"]["status"] == {"total": 4, "used": 3, "free": 1,
                                      "problem": ""}

def test_the_announcer_says_so_unasked_and_again():
  w = World()
  w.put(service("1"))
  w.run(5)
  (owner,) = w.announcers("192.0.2.10")
  sent = w.ctl[owner].responder.sent
  assert sent == [("eth0", "192.0.2.10")] * len(lb.REPEATS)
  assert all(c.responder.sent == [] for n, c in w.ctl.items()
             if n != owner)

def test_a_node_that_dies_is_replaced_within_the_promised_time():
  w = World()
  w.put(service("1"))
  w.run(3)
  (owner,) = w.announcers("192.0.2.10")
  died = w.clock()
  took = None
  for _ in range(100):
    w.run(0.1, step=0.1, down={owner})
    others = [n for n in w.announcers("192.0.2.10") if n != owner]
    if others:
      took = w.clock() - died
      break
  assert took is not None and took <= lb.DEAD_AFTER + lb.TICK
  assert len(others) == 1
  heir = w.ctl[others[0]]
  assert heir.responder.sent[0] == ("eth0", "192.0.2.10")
  assert heir.stats.counter("lb_announcer_changes", change="taken") == 1

def test_a_node_that_stops_is_replaced_at_once():
  w = World()
  w.put(service("1"))
  w.run(3)
  (owner,) = w.announcers("192.0.2.10")
  w.ctl[owner].close()
  assert w.ctl[owner].responder.closed
  w.run(0, down={owner})
  others = w.announcers("192.0.2.10")
  assert len(others) == 1 and others != [owner]

def test_the_allocator_s_death_delays_addresses_not_announcements():
  w = World()
  w.put(service("1"))
  w.run(3)
  (leader,) = w.leaders()
  w.put(service("2"))
  w.run(lb.ALLOCATOR_DURATION + 3, down={leader})
  assert w.ingress("demo/2") == ["192.0.2.11"]
  assert w.ingress("demo/1") == ["192.0.2.10"]
  assert [n for n in w.leaders() if n != leader]
  assert len([n for n in w.announcers("192.0.2.10") if n != leader]) == 1

def test_a_restart_changes_no_address():
  w = World()
  w.put(service("1"), service("2"))
  w.run(3)
  before = {k: w.ingress(k) for k in w.services}
  writes = len(w.api.patches)
  # Every agent is replaced by a new process that knows nothing.
  for name in list(w.ctl):
    w.ctl[name].close()
    w.add(name)
  w.run(lb.ALLOCATOR_DURATION + 3)
  assert {k: w.ingress(k) for k in w.services} == before
  assert len(w.api.patches) == writes
  assert len(w.leaders()) == 1

def test_a_deleted_service_frees_its_address_for_the_next():
  w = World()
  w.put(service("1"), service("2"), service("3"))
  w.run(3)
  assert w.ingress("demo/3") == []
  reasons = [(e["involvedObject"]["name"], e["type"], e["reason"])
             for e in w.api.events]
  assert ("3", "Warning", "NoAddressAvailable") in reasons
  assert ("1", "Normal", "AddressAssigned") in reasons
  assert w.api.events[0]["involvedObject"]["uid"].startswith("u-")
  leader = w.ctl[w.leaders()[0]]
  assert leader.stats.gauge("lb_services_pending") == 1
  assert leader.stats.gauge("lb_pool_addresses", pool="lan",
                            state="free") == 2
  del w.services["demo/1"]
  w.push()
  w.run(3)
  assert w.ingress("demo/3") == ["192.0.2.10"]
  assert w.announcers("192.0.2.10") and leader.stats.gauge(
    "lb_services_pending") == 0
  # The Event was said once, not at every pass.
  assert len([r for r in reasons if r[2] == "NoAddressAvailable"]) == 1

def test_a_service_that_stops_being_a_loadbalancer_is_no_longer_announced():
  w = World()
  w.put(service("1"))
  w.run(3)
  assert w.announcers("192.0.2.10")
  # The API server empties the status with the type.
  w.put(service("1", type="ClusterIP"))
  w.run(1)
  assert w.announcers("192.0.2.10") == []
  assert w.pools["lan"]["status"]["used"] == 0

def test_a_local_service_is_announced_where_its_endpoint_is_ready():
  w = World()
  w.slices = {"a": slice_doc("1", "n2")}
  w.put(service("1", externalTrafficPolicy="Local"))
  w.run(3)
  assert w.announcers("192.0.2.10") == ["n2"]
  # The endpoint moves: so does the announcement, with its frames.
  w.slices = {"a": slice_doc("1", "n2", ready=False),
              "b": slice_doc("1", "n3")}
  w.push()
  w.run(1)
  assert w.announcers("192.0.2.10") == ["n3"]
  assert w.ctl["n3"].responder.sent[0] == ("eth0", "192.0.2.10")
  w.slices = {}
  w.push()
  w.run(1)
  assert w.announcers("192.0.2.10") == []

def test_classless_services_only_from_a_default_pool_and_not_beside_metallb():
  w = World()
  w.put(service("1", cls=None))
  w.run(3)
  assert w.ingress("demo/1") == []
  assert not [k for k, _ in w.api.patches if k == "demo/1"]
  w.pools["lan"]["spec"]["default"] = True
  w.push()
  w.run(3)
  assert w.ingress("demo/1") == ["192.0.2.10"]
  # MetalLB arrives: f lets go of nothing it gave, gives nothing new,
  # and announces class-less Services no longer.
  w.api.groups.add("metallb.io")
  w.run(lb.PROBE_EVERY + 1)
  assert w.announcers("192.0.2.10") == []
  assert w.ingress("demo/1") == ["192.0.2.10"]
  w.put(service("2", cls=None), service("3"))
  w.run(3)
  assert w.ingress("demo/2") == []
  # f's own class is served as before, from what is free.
  assert w.ingress("demo/3") == ["192.0.2.11"]
  assert "MetalLB" in w.pools["lan"]["status"]["problem"]
  assert "MetalLB" in w.ctl["n1"].state.facts()["lb"]["default_refused"]

def test_the_pool_s_node_selector_and_interface_choose_the_announcers():
  pool = copy.deepcopy(POOL)
  pool["spec"]["announce"] = {
    "interface": "bond0",
    "nodeSelector": {"matchLabels": {"edge": "yes"}}}
  w = World(pools=(pool,))
  w.nodes["n1"] = node_doc("n1", {"edge": "yes"})
  w.nodes["n2"] = node_doc("n2", {"edge": "yes"})
  w.ctl["n1"].interfaces = lambda: ("bond0", "eth0")
  w.put(service("1"), service("2"))
  w.run(3)
  # n2 is selected but has no bond0; n3 is not selected, and holds no
  # Lease at all.
  for address in ("192.0.2.10", "192.0.2.11"):
    assert w.announcers(address) == ["n1"]
  assert w.ctl["n1"].responder.wanted == {
    "bond0": {"192.0.2.10", "192.0.2.11"}}
  assert sorted(w.api.leases) == ["allocator", "node-n1", "node-n2"]

def test_a_node_without_nodeports_or_whose_passes_fail_does_not_announce():
  w = World(names=("n1",))
  w.add("n2", nodeports=False)
  w.put(service("1"), service("2"), service("3"))
  w.run(3)
  assert "node-n2" not in w.api.leases
  assert w.announcers("192.0.2.10") == w.announcers("192.0.2.11") == ["n1"]
  doc = w.ctl["n2"].state.facts()
  assert any("NodePorts are off" in p for p in status.problems(
    {**doc, "fd": {"up": True}, "sync": {"last_ok_age_s": 1},
     "cni": {"configured": True}}))
  # n1's passes stop succeeding: it gives its Lease up.
  w.add("n3")
  w.run(2)
  for _ in range(int((lb.READY_WITHIN + 2) / 0.25)):
    w.ctl["n1"].step()
    w.stats["n3"].sync_ok()
    w.ctl["n3"].step()
    w.clock.tick(0.25)
  assert w.announcers("192.0.2.10") == ["n3"]

def test_an_interface_that_cannot_be_opened_is_a_problem_of_the_node():
  w = World(names=("n1",))
  w.put(service("1"))
  w.ctl["n1"].responder.errors = {"eth0": "[Errno 1] not permitted"}
  w.run(1)
  doc = w.ctl["n1"].state.facts()
  assert doc["lb"]["announcing"] == [{
    "address": "192.0.2.10", "service": "demo/1", "pool": "lan",
    "interface": "eth0"}]
  (problem,) = [p for p in status.problems(doc) if "announced" in p]
  assert "eth0" in problem and "not permitted" in problem

def test_pools_deleted_give_everything_up():
  w = World()
  w.put(service("1"))
  w.run(3)
  w.pools = {}
  w.push()
  w.run(1)
  assert w.announcers("192.0.2.10") == []
  assert all(not c.node_lease.holding() and not c.allocator.holding()
             for c in w.ctl.values())
  assert all(held["spec"]["holderIdentity"] == ""
             for held in w.api.leases.values())
  assert w.ctl["n1"].state.facts()["lb"] is None
  text = metrics.render(w.stats["n1"].samples())
  assert "f_agent_lb_pool_addresses" not in text
  assert "\nf_agent_lb_allocator 0\n" in text

def test_the_metrics_render():
  w = World()
  w.put(service("1"))
  w.run(3)
  texts = [metrics.render(s.samples()) for s in w.stats.values()]
  assert sum('f_agent_lb_pool_addresses{pool="lan",state="used"} 1' in t
             for t in texts) == 1
  assert sum("\nf_agent_lb_allocator 1\n" in t for t in texts) == 1
  assert sum("\nf_agent_lb_announced_addresses 1\n" in t
             for t in texts) == 1
  assert sum('f_agent_lb_announcer_changes_total{change="taken"} 1' in t
             for t in texts) == 1

def test_nothing_is_decided_before_the_watches_have_listed():
  w = World(names=("n1",))
  c = w.ctl["n1"]
  (pools, leases) = c.informers()
  assert (pools.kind, pools.path, pools.optional) == (
    lb.POOLS, lbpool.API_PATH, True)
  assert leases.path == lease.path("f-lb")
  w.put(service("1"))
  w.run(2)
  assert w.api.calls == []
  pools.synced.set()
  leases.synced.set()
  w.run(2)
  assert w.ingress("demo/1") == ["192.0.2.10"]

def test_the_node_s_lease_is_owned_by_its_node():
  class Nodes:
    def get(self, path, params=None):
      del params
      assert path == "/api/v1/nodes/n1"
      return {"metadata": {"name": "n1", "uid": "abc"}}
  owner = lb.node_owner(Nodes(), "n1")
  assert owner == {"apiVersion": "v1", "kind": "Node", "name": "n1",
                   "uid": "abc"}
  w = World(names=())
  w.add("n1", owner=owner)
  w.put(service("1"))
  w.run(1)
  assert w.api.leases["node-n1"]["metadata"]["ownerReferences"] == [owner]
  assert w.api.leases["node-n1"]["metadata"]["annotations"] == {
    lease.INTERFACES: "eth0,lo"}
  assert "ownerReferences" not in w.api.leases["allocator"]["metadata"]

def test_the_thread_runs_and_gives_everything_up_when_stopped():
  w = World(names=("n1",))
  w.put(service("1"))
  c = w.ctl["n1"]
  c.start()
  for _ in range(200):
    if c.responder.wanted:
      break
    c.wake.set()
    c.stop_event.wait(0.01)
    w.echo()
  assert c.responder.wanted == {"eth0": {"192.0.2.10"}}
  c.stop_event.set()
  c.wake.set()
  c.join(timeout=5)
  assert not c.is_alive() and c.responder.closed
  assert w.api.leases["node-n1"]["spec"]["holderIdentity"] == ""
  assert w.api.leases["allocator"]["spec"]["holderIdentity"] == ""

def test_every_node_says_why_a_service_has_not_the_address_it_asks():
  # The Gateway controller reads it on whichever node it runs.
  w = World()
  w.put(service("1"),
        dict(service("2"), metadata=dict(service("2")["metadata"],
             annotations={lbpool.ADDRESS_ANNOTATION: "198.51.100.1"})))
  w.run(2)
  for c in w.ctl.values():
    assert c.pending("demo/1") is None
    reason, message = c.pending("demo/2")
    assert reason == "AddressNotInPool" and "198.51.100.1" in message
  w.pools.clear()
  w.push()
  w.run(1)
  assert all(c.pending("demo/2") is None for c in w.ctl.values())
