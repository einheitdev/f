"""Incremental translation equals the whole translation, step by step.

incremental.Engine keeps what translate.translate derives and takes a
change as the keys of the objects that changed. These hold it to the
one property that matters: after every change, its plan is the plan a
full translation of the same cluster makes -- text, every table, every
pod's identity, the warnings -- and the reconciler, writing only the
deltas, leaves fd's tables where a whole diff would.

The differential test runs two worlds side by side from the same
random event sequence: one translates whole at every step, the other
incrementally (with a full pass and a build where the engine gives
way, as the agent does). Each has its own identity allocator, Service
numbering and planner, so a label set or a frontend new at a step must
be numbered the same in both, as a node that had only ever made full
passes would have numbered it.
"""

import dataclasses
import json
import logging
import os
import random

import pytest

from f_agent import agent as agent_mod
from f_agent import identity as ids
from f_agent import incremental as inc
from f_agent import model
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import translate
from test_idle import idle  # noqa: F401 - the fixture
from test_idle import inputs
from test_reconcile import env  # noqa: F401 - the fixture
from test_reconcile import FakeFd
from test_service_scale import agent_pass  # noqa: F401 - the fixture
from test_service_scale import capped  # noqa: F401 - the fixture

ME = "n1"

# -- the random cluster ------------------------------------------------------

NAMESPACES = ("ns0", "ns1", "ns2", "ns3")
APPS = ("a", "b", "c")

def pod_addr(rng, dual, v6only=False):
  """(ip, ip6) from small pools, so addresses collide now and then."""
  n = rng.randint(1, 3)
  k = rng.randint(1, 10)
  ip = "" if v6only else f"10.244.{n}.{k}"
  ip6 = f"fd00:{n}::{k:x}" if (dual or v6only) else ""
  return ip, ip6

def make_pod(rng, name, dual, v6only=False):
  ns = rng.choice(NAMESPACES)
  labels = {"app": rng.choice(APPS)}
  if rng.random() < 0.5:
    labels["tier"] = rng.choice(("x", "y"))
  ports = ()
  if rng.random() < 0.4:
    ports = (("http", "TCP", rng.choice((8080, 9090))),)
  ip, ip6 = pod_addr(rng, dual, v6only)
  r = rng.random()
  if r < 0.08:
    ip, ip6 = "", ""
  phase = rng.choice(("Running",) * 6 + ("Pending", "Succeeded"))
  return model.Pod(ns, name, labels=labels, ip=ip, ip6=ip6,
                   node=f"n{rng.randint(1, 3)}", phase=phase,
                   host_network=rng.random() < 0.05, ports=ports)

def make_namespace(rng, name):
  labels = {"kubernetes.io/metadata.name": name}
  if rng.random() < 0.6:
    labels["team"] = rng.choice(("red", "blue"))
  return model.Namespace(name, labels)

def make_node(rng, i, dual, v6only=False):
  name = f"n{i}"
  ips = () if v6only else (f"172.18.0.{i + 1}",)
  cidr = "" if v6only else f"10.244.{i}.0/24"
  ips6 = (f"fc00::{i}",) if dual or v6only else ()
  cidr6 = f"fd00:{i}::/64" if dual or v6only else ""
  role = rng.choice(("web", "db"))
  # Some nodes read direct server return, and a node made again may
  # change its mind (no draw of its own: the other configurations'
  # sequences stay what they were).
  return model.Node(name, ips, cidr, ips6, cidr6, labels={"role": role},
                    dsr="on" if role == "web" else "")

def selector(rng):
  r = rng.random()
  if r < 0.25:
    return {}
  if r < 0.75:
    return {"matchLabels": {"app": rng.choice(APPS)}}
  return {"matchExpressions": [{"key": "tier", "operator": rng.choice(
    ("In", "NotIn", "Exists", "DoesNotExist")), "values": ["x"]}]}

BLOCKS = ("10.244.0.0/16", "10.244.1.0/24", "0.0.0.0/0", "10.0.0.0/8",
          "fd00::/16", "fd00:1::/64")

def make_peer(rng, dual):
  r = rng.random()
  if r < 0.4:
    return {"podSelector": selector(rng)}
  if r < 0.65:
    out = {"namespaceSelector": rng.choice(
      ({}, {"matchLabels": {"team": rng.choice(("red", "blue"))}}))}
    if rng.random() < 0.5:
      out["podSelector"] = selector(rng)
    return out
  if r < 0.95:
    cidr = rng.choice(BLOCKS)
    block = {"cidr": cidr}
    if rng.random() < 0.4:
      block["except"] = [rng.choice(("10.244.1.0/24", "10.244.2.0/25",
                                     "fd00:1::/64"))]
    return {"ipBlock": block}
  return {}

def make_port(rng):
  r = rng.random()
  proto = rng.choice(("TCP", "TCP", "UDP", "SCTP"))
  if r < 0.3:
    return {"protocol": proto, "port": rng.choice((80, 8080, 53))}
  if r < 0.5:
    return {"protocol": proto, "port": "http"}
  if r < 0.65:
    return {"protocol": proto, "port": 8000, "endPort": 8100}
  if r < 0.75:
    return {"protocol": proto}
  return {"port": "8080"}

def make_policy(rng, name, dual):
  ns = rng.choice(NAMESPACES)
  spec = {"podSelector": selector(rng)}
  types = rng.choice((None, ["Ingress"], ["Egress"], ["Ingress", "Egress"]))
  if types:
    spec["policyTypes"] = types
  for field, peer in (("ingress", "from"), ("egress", "to")):
    if rng.random() < 0.7:
      rules = []
      for _ in range(rng.randint(0, 2)):
        rule = {}
        if rng.random() < 0.8:
          rule[peer] = [make_peer(rng, dual)
                        for _ in range(rng.randint(1, 2))]
        if rng.random() < 0.6:
          rule["ports"] = [make_port(rng) for _ in range(rng.randint(1, 2))]
        rules.append(rule)
      spec[field] = rules
  return model.Policy(ns, name, spec)

def make_service(rng, i, dual):
  ns = rng.choice(NAMESPACES[:2])
  kind = rng.choice(("ClusterIP",) * 3 + ("NodePort", "LoadBalancer"))
  ports = [model.ServicePort("http", 80, "TCP", "http",
                             30000 + i if kind != "ClusterIP" else 0)]
  if rng.random() < 0.3:
    ports.append(model.ServicePort("dns", 53, rng.choice(("UDP", "SCTP")),
                                   53))
  affinity = rng.random() < 0.2
  local = kind != "ClusterIP" and rng.random() < 0.5
  lb = (f"192.0.2.{i}",) if kind == "LoadBalancer" else ()
  return model.Service(
    ns, f"s{i}", (f"10.96.0.{i + 10}",), tuple(ports),
    affinity=affinity, affinity_timeout=300 if affinity else 0, type=kind,
    local_only=local, internal_local=rng.random() < 0.1,
    proxied=rng.random() < 0.95,
    cluster_ips6=(f"fd96::{i + 10:x}",) if dual else (),
    external_ips=(f"198.51.100.{i}",) if rng.random() < 0.15 else (),
    lb_ips=lb,
    source_ranges=("203.0.113.0/24",) if lb and rng.random() < 0.3 else (),
    health_check_node_port=31000 + i if lb and local else 0)

def make_slice(rng, svc_name, ns, j, dual, family=4):
  eps = []
  for _ in range(rng.randint(0, 3)):
    ip, ip6 = pod_addr(rng, True)
    eps.append(model.Endpoint(
      ip6 if family == 6 else ip, ready=rng.random() < 0.8,
      serving=rng.random() < 0.9, terminating=rng.random() < 0.2,
      node=f"n{rng.randint(1, 3)}"))
  return model.EndpointSlice(ns, f"{svc_name}-{j}", svc_name,
                             (("http", rng.choice((8080, 9090)), "TCP"),
                              ("dns", 53, "UDP")),
                             tuple(eps), proxied=rng.random() < 0.95,
                             family=family)

@dataclasses.dataclass
class World:
  """The random cluster and f-cni's records, and what each step
  changed."""
  rng: random.Random
  dual: bool
  v6only: bool = False
  cluster: model.Cluster = dataclasses.field(default_factory=model.Cluster)
  extra: dict = dataclasses.field(default_factory=dict)
  extra6: dict = dataclasses.field(default_factory=dict)
  changed: dict = dataclasses.field(default_factory=dict)
  serial: int = 0

  def mark(self, attr, key):
    self.changed.setdefault(attr, set()).add(key)

  def put(self, attr, key, obj):
    table = getattr(self.cluster, attr)
    if obj is None:
      table.pop(key, None)
    else:
      table[key] = obj
    self.mark(attr, key)

  def take(self):
    """(a snapshot, its changes) as agent.Store.take gives them."""
    snap = model.Cluster(**{f.name: dict(getattr(self.cluster, f.name))
                            for f in dataclasses.fields(model.Cluster)})
    changed, self.changed = self.changed, {}
    return snap, changed

  def name(self, prefix):
    self.serial += 1
    return f"{prefix}{self.serial}"

  def seed(self, pods=30, policies=6, services=6, nodes=4):
    rng = self.rng
    for ns in NAMESPACES:
      if rng.random() < 0.8:
        self.put("namespaces", ns, make_namespace(rng, ns))
    for i in range(1, nodes + 1):
      n = make_node(rng, i, self.dual, self.v6only)
      self.put("nodes", n.name, n)
    for _ in range(pods):
      p = make_pod(rng, self.name("p"), self.dual, self.v6only)
      self.put("pods", p.key, p)
    for _ in range(policies):
      p = make_policy(rng, self.name("np"), self.dual)
      self.put("policies", p.key, p)
    for i in range(services):
      self.service(i)
    for _ in range(4):
      self.record()

  def service(self, i):
    s = make_service(self.rng, i, self.dual)
    self.put("services", s.key, s)
    for j in range(self.rng.randint(0, 2)):
      sl = make_slice(self.rng, s.name, s.namespace, j, self.dual)
      self.put("slices", sl.key, sl)
    if self.dual and self.rng.random() < 0.5:
      sl = make_slice(self.rng, s.name, s.namespace, 9, self.dual, 6)
      self.put("slices", sl.key, sl)

  def record(self):
    """f-cni's record of a pod: one the API knows, or one it does not
    yet (an address only the record has)."""
    rng = self.rng
    if self.cluster.pods and rng.random() < 0.6:
      key = rng.choice(sorted(self.cluster.pods))
    else:
      key = f"{rng.choice(NAMESPACES)}/{self.name('cni')}"
    ip, ip6 = pod_addr(rng, self.dual, self.v6only)
    if ip:
      self.extra[key] = ip
    if ip6 and rng.random() < 0.8:
      self.extra6[key] = ip6

  def event(self, allow_me=False, allow_families=False):
    """One random change."""
    rng = self.rng
    c = self.cluster
    r = rng.random()
    if r < 0.30:
      kind = rng.random()
      if kind < 0.35 or not c.pods:
        p = make_pod(rng, self.name("p"), self.dual, self.v6only)
        self.put("pods", p.key, p)
      elif kind < 0.55:
        self.put("pods", rng.choice(sorted(c.pods)), None)
      else:
        key = rng.choice(sorted(c.pods))
        p = c.pods[key]
        what = rng.random()
        if what < 0.4:
          labels = dict(p.labels)
          labels["app"] = rng.choice(APPS)
          p = dataclasses.replace(p, labels=labels)
        elif what < 0.6:
          p = dataclasses.replace(p, phase=rng.choice(
            ("Running", "Pending", "Failed")))
        elif what < 0.8:
          ip, ip6 = pod_addr(rng, self.dual, self.v6only)
          p = dataclasses.replace(p, ip=ip, ip6=ip6)
        else:
          p = dataclasses.replace(p, ports=(("http", "TCP", rng.choice(
            (8080, 9090, 7070))),))
        self.put("pods", key, p)
    elif r < 0.38:
      ns = rng.choice(NAMESPACES)
      if ns in c.namespaces and rng.random() < 0.2:
        self.put("namespaces", ns, None)
      else:
        self.put("namespaces", ns, make_namespace(rng, ns))
    elif r < 0.53:
      if c.policies and rng.random() < 0.5:
        key = rng.choice(sorted(c.policies))
        if rng.random() < 0.4:
          self.put("policies", key, None)
        else:
          old = c.policies[key]
          new = make_policy(rng, old.name, self.dual)
          self.put("policies", key, model.Policy(old.namespace, old.name,
                                                 new.spec))
      else:
        p = make_policy(rng, self.name("np"), self.dual)
        self.put("policies", p.key, p)
    elif r < 0.63:
      i = rng.randint(0, 9)
      key = next((k for k in c.services if k.endswith(f"/s{i}")), None)
      if key is not None and rng.random() < 0.3:
        self.put("services", key, None)
      else:
        if key is not None:
          self.put("services", key, None)
        self.service(i)
    elif r < 0.75:
      if c.slices and rng.random() < 0.5:
        key = rng.choice(sorted(c.slices))
        old = c.slices[key]
        if rng.random() < 0.3:
          self.put("slices", key, None)
        else:
          sl = make_slice(rng, old.service, old.namespace,
                          old.name.rsplit("-", 1)[1], self.dual, old.family)
          self.put("slices", key, sl)
      elif c.services:
        svc = c.services[rng.choice(sorted(c.services))]
        sl = make_slice(rng, svc.name, svc.namespace, rng.randint(0, 3),
                        self.dual)
        self.put("slices", sl.key, sl)
    elif r < 0.85:
      i = rng.randint(2, 6)
      if f"n{i}" in c.nodes and rng.random() < 0.4:
        self.put("nodes", f"n{i}", None)
      else:
        n = make_node(rng, i, self.dual, self.v6only)
        self.put("nodes", n.name, n)
    elif r < 0.95:
      if rng.random() < 0.3 and (self.extra or self.extra6):
        key = rng.choice(sorted(set(self.extra) | set(self.extra6)))
        self.extra.pop(key, None)
        self.extra6.pop(key, None)
      else:
        self.record()
    elif allow_me and r < 0.97:
      n = make_node(rng, 1, self.dual, self.v6only)
      self.put("nodes", ME, n)
    elif allow_families:
      # A node with an IPv6 podCIDR in an IPv4 cluster, or its going.
      i = 7
      if f"n{i}" in c.nodes:
        self.put("nodes", f"n{i}", None)
      else:
        self.put("nodes", f"n{i}", make_node(rng, i, True))

# -- the two worlds ----------------------------------------------------------

def compiler_for(config, paths):
  """A compiler that makes the bundle fd would load: its manifest."""
  def compiler(fwl, source, bundle):
    # A text back to one of a second ago has its bundle's name again.
    os.makedirs(bundle, exist_ok=True)
    tables = {}
    for line in open(source, encoding="utf-8"):
      if line.startswith("table "):
        name = line.split()[1]
        tables[name] = {"source": f"{config.table_dir}/{name}.txt"}
    with open(os.path.join(bundle, "manifest.json"), "w",
              encoding="utf-8") as fh:
      json.dump({"version": os.path.basename(bundle), "tables": tables}, fh)
    current = os.path.join(paths.compiled_dir, "current")
    if os.path.lexists(current):
      os.unlink(current)
    os.symlink(os.path.basename(bundle), current)
  return compiler

class Side:
  """One world's agent state: allocator, numbering, planner, reconciler
  over a fake fd."""

  def __init__(self, config, tmp, allocator=None):
    # One table directory for both worlds: it is in the policy text.
    self.config = dataclasses.replace(
      config, table_dir=str(tmp.parent / "tables"))
    paths = reconcile.Paths(state_dir=str(tmp / "agent"),
                            compiled_dir=str(tmp / "compiled"),
                            record_dir=str(tmp / "cni"))
    self.alloc = allocator if allocator is not None else ids.Allocator()
    self.numbers = svcs.Numbers()
    self.planner = svcs.Planner()
    self.fd = FakeFd()
    self.rec = reconcile.Reconciler(self.fd, self.config, paths,
                                    compiler=compiler_for(self.config,
                                                          paths))

  def full(self, snap, extra, extra6, firewall):
    return translate.translate(snap, self.alloc, self.config, dict(extra),
                               numbers=self.numbers,
                               extra_pod_ips6=dict(extra6),
                               planner=self.planner,
                               sizes=self.rec.sizes(), firewall=firewall)

  def sync(self, plan):
    return self.rec.sync(plan, {}, lambda _n: True)

class Incremental(Side):
  """The incremental world: the engine, and a full pass and a build
  where it gives way, as agent.Agent does."""

  def __init__(self, config, tmp, allocator=None):
    super().__init__(config, tmp, allocator)
    self.engine = inc.Engine(self.config, self.alloc, self.numbers,
                             self.planner)
    self.incremental = 0
    self.fallbacks = {}
    self.deltas_written = 0

  def step(self, snap, changed, extra, extra6, firewall, touched=False):
    plan = None
    if self.engine.live:
      try:
        plan = self.engine.update(snap, changed, touched, dict(extra),
                                  dict(extra6), sizes=self.rec.sizes(),
                                  firewall=firewall)
        self.incremental += 1
      except inc.NeedFull as exc:
        self.fallbacks[exc.code] = self.fallbacks.get(exc.code, 0) + 1
    if plan is None:
      plan = self.full(snap, extra, extra6, firewall)
      if not plan.dropped and not snap.fqdn_policies:
        built = self.engine.build(snap, dict(extra), dict(extra6),
                                  sizes=self.rec.sizes(), firewall=firewall)
        assert inc.equal(built, plan) == []
        plan.version = built.version
    stats = self.sync(plan)
    if self.rec.wrote_deltas:
      self.deltas_written += 1
    return plan, stats

CONFIGS = {
  "native": translate.Config(node_name=ME),
  "dual-nodeports": translate.Config(node_name=ME, nodeports=True),
  "tunnel": translate.Config(node_name=ME, routing="tunnel",
                             nodeports=True, masquerade=False),
  "wireguard": translate.Config(node_name=ME, encryption="wireguard",
                                nodeports=True,
                                cluster_cidrs=("10.96.0.0/16", "fd96::/64")),
  "no-ipv6": translate.Config(node_name=ME, ipv6=False, masquerade6=False),
  "dsr": translate.Config(node_name=ME, nodeports=True,
                          nodeport_mode="dsr"),
}

def run(config, seed, steps, tmp_path, dual=False, v6only=False,
        firewall=(), per_step=3, allow_me=True, allow_families=False):
  """`steps` random batches of changes; the worlds compared after each.
  Returns the incremental world, for its counts."""
  rng = random.Random(seed)
  world = World(rng, dual, v6only)
  world.seed()
  full = Side(config, tmp_path / "full")
  incr = Incremental(config, tmp_path / "incr")
  firewall = list(firewall)
  for step in range(steps):
    if step:
      for _ in range(rng.randint(1, per_step)):
        world.event(allow_me=allow_me, allow_families=allow_families)
    snap, changed = world.take()
    want = full.full(snap, world.extra, world.extra6, firewall)
    got, _stats = incr.step(snap, changed, world.extra, world.extra6,
                            firewall)
    diff = inc.equal(got, want)
    assert diff == [], (seed, step, diff, _detail(got, want, diff))
    full.sync(want)
    assert incr.rec.have == full.rec.have, (seed, step)
  return incr

def _detail(got, want, diff):
  out = {}
  for d in diff:
    if d.startswith("tables."):
      n = d.split(".", 1)[1]
      a, b = set(got.tables.get(n, ())), set(want.tables.get(n, ()))
      out[n] = {"extra": sorted(a - b)[:5], "missing": sorted(b - a)[:5]}
    else:
      out[d] = (str(getattr(got, d))[:300], str(getattr(want, d))[:300])
  return out

@pytest.mark.parametrize("seed", range(12))
@pytest.mark.parametrize("name", sorted(CONFIGS))
def test_every_step_equals_a_full_translation(name, seed, tmp_path):
  dual = name in ("dual-nodeports", "wireguard", "tunnel")
  incr = run(CONFIGS[name], seed, 40, tmp_path, dual=dual)
  # It was incremental, not full passes compared with themselves.
  assert incr.incremental >= 25, incr.fallbacks
  assert incr.deltas_written >= 20

@pytest.mark.parametrize("seed", range(4))
def test_an_ipv6_only_cluster(seed, tmp_path):
  incr = run(CONFIGS["native"], 100 + seed, 30, tmp_path, v6only=True)
  assert incr.incremental >= 20

@pytest.mark.parametrize("seed", range(4))
def test_one_change_at_a_time(seed, tmp_path):
  run(CONFIGS["dual-nodeports"], 200 + seed, 80, tmp_path, dual=True,
      per_step=1)

@pytest.mark.parametrize("seed", range(3))
def test_the_address_families_changing_is_a_full_pass(seed, tmp_path):
  incr = run(CONFIGS["native"], 300 + seed, 60, tmp_path,
             allow_families=True)
  assert incr.fallbacks.get("families") or incr.fallbacks.get("node") or (
    incr.incremental == 59)

@pytest.mark.parametrize("seed", range(3))
def test_with_a_firewall_policy_in_force(seed, tmp_path):
  from f_agent import firewall
  from test_firewall import fp
  checked = firewall.check(fp(podSelector={"matchLabels": {"app": "a"}},
                              namespaceSelector={}))
  assert checked.ok
  run(CONFIGS["dual-nodeports"], 400 + seed, 30, tmp_path, dual=True,
      firewall=[checked.embedded])

# -- the cluster's identity numbering -----------------------------------------

class SharedMap:
  """The identity ConfigMap, shared by two allocators as by two nodes."""

  def __init__(self):
    self.data = {}
    self.rv = 0

  def read(self):
    return dict(self.data), str(self.rv)

  def write(self, data, rv):
    if rv != str(self.rv):
      return False
    self.data = dict(data)
    self.rv += 1
    return True

def test_cluster_identities_and_a_label_set_renumbered(tmp_path):
  """Cluster-wide numbering: a label set forgotten and numbered again
  elsewhere while this node has its pods (a collection racing a new
  pod) changes its identity; the next pass takes it."""
  store = SharedMap()
  alloc = ids.ClusterAllocator(store)
  side = Incremental(CONFIGS["native"], tmp_path, allocator=alloc)
  ref = ids.ClusterAllocator(store)
  rng = random.Random(7)
  world = World(rng, False)
  world.seed()
  for step in range(30):
    if step:
      world.event()
    touched = False
    if step == 15:
      # Another node forgets one of the live label sets and numbers it
      # again: this node's watch sees the map change.
      data, rv = store.read()
      digest = sorted(k for k in data if k != "next")[0]
      n = int(data["next"])
      data[digest] = str(n)
      data["next"] = str(n + 1)
      assert store.write(data, rv)
      alloc.observe(*store.read())
      touched = True
    snap, changed = world.take()
    got, _ = side.step(snap, changed, world.extra, world.extra6, [],
                       touched=touched)
    ref.refresh()
    want = translate.translate(snap, inc.Peek(ref), side.config,
                               dict(world.extra),
                               numbers=side.numbers.copy(),
                               extra_pod_ips6=dict(world.extra6),
                               planner=svcs.Planner(),
                               sizes=side.rec.sizes(), firewall=[])
    assert inc.equal(got, want) == [], (step, inc.equal(got, want))
  assert side.incremental >= 25

def test_the_engine_reads_the_numbering_again_when_it_moved(tmp_path):
  """Without a touch, a numbering at a new resourceVersion is read
  again all the same (the watch can be ahead of the store's flag)."""
  store = SharedMap()
  alloc = ids.ClusterAllocator(store)
  side = Incremental(CONFIGS["native"], tmp_path, allocator=alloc)
  world = World(random.Random(3), False)
  world.seed(pods=10, policies=2)
  snap, changed = world.take()
  side.step(snap, changed, {}, {}, [])
  data, rv = store.read()
  live = sorted(k for k in data if k != "next")[0]
  data[live] = str(int(data["next"]))
  data["next"] = str(int(data["next"]) + 1)
  store.write(data, rv)
  alloc.refresh()
  world.event()
  snap, changed = world.take()
  got, _ = side.step(snap, changed, {}, {}, [])
  assert int(data[live]) in got.identities

# -- the parts ---------------------------------------------------------------

def test_counted_entries_and_their_delta():
  t = inc.Counted()
  t.add("a")
  t.add("a")
  t.add("b")
  assert t.take() == ({"a", "b"}, set())
  t.remove("a")
  assert set(t.entries()) == {"a", "b"}
  t.remove("a")
  t.add("c")
  t.remove("c")
  assert t.take() == (set(), {"a"})
  # Gone and back within one pass is no change.
  t.remove("b")
  t.add("b")
  assert t.take() == (set(), set())

def test_the_store_hands_out_what_changed_with_its_snapshot():
  store = agent_mod.Store()
  pod = {"metadata": {"namespace": "x", "name": "p", "labels": {"a": "1"}},
         "status": {"podIP": "10.0.0.1", "phase": "Running"}}
  store.apply(("ADDED", "pods", pod))
  store.apply(("ADDED", "namespaces", {"metadata": {"name": "x"}}))
  snap, ch = store.take()
  assert ch.keys["pods"] == {"x/p"} and ch.keys["namespaces"] == {"x"}
  assert "x/p" in snap.pods and ch.seq == 0 and not ch.touched
  # The same object again changes nothing.
  store.apply(("MODIFIED", "pods", pod))
  _snap, ch = store.take()
  assert not any(ch.keys.values()) and ch.seq == 1
  # A re-list names what it changed and what it dropped, nothing else.
  store.apply(("ADDED", "pods", {"metadata": {"namespace": "x",
                                              "name": "q"}}))
  store.take()
  store.apply(("sync", "pods", [pod]))
  _snap, ch = store.take()
  assert ch.keys["pods"] == {"x/q"}
  store.touch()
  _snap, ch = store.take()
  assert ch.touched

def test_a_planner_given_what_changed_plans_only_that(tmp_path):
  from test_service_scale import set_endpoints
  from test_service_scale import synthetic
  c = synthetic(50)
  numbers = svcs.Numbers()
  p = svcs.Planner()
  p.plan(c, numbers, "n1")
  set_endpoints(c, 7, ("10.244.1.99",))
  n = numbers.get("10.96.0.8:80/tcp")
  tables, _ = p.plan(c, numbers, "n1", changed={"web/s7"}, views=True)
  assert p.planned == 1
  assert p.delta["svc_backends"] == (
    {f"{n}/10.244.1.99:8080"},
    {f"{n}/10.244.1.17:8080", f"{n}/10.244.2.17:8080"})
  assert f"{n}/10.244.1.99:8080" in tables["svc_backends"]

def test_a_node_joining_replans_only_services_that_read_other_nodes():
  from test_service_scale import synthetic
  c = synthetic(30)
  c.services["web/np"] = model.Service(
    "web", "np", ("10.96.9.9",),
    (model.ServicePort("http", 80, "TCP", 8080, 30080),), type="NodePort")
  numbers = svcs.Numbers()
  p = svcs.Planner()
  p.plan(c, numbers, "n1", nodeports=True, remote_nodeports=True)
  c.nodes["n9"] = model.Node("n9", ("172.18.0.99",), "10.244.9.0/24")
  tables, _ = p.plan(c, numbers, "n1", nodeports=True,
                     remote_nodeports=True)
  assert p.planned == 1
  assert any(e.startswith("172.18.0.99:30080/") for e in tables["services"])

def test_the_reconciler_writes_deltas_only_from_what_fd_holds(tmp_path):
  side = Incremental(CONFIGS["native"], tmp_path)
  world = World(random.Random(5), False)
  world.seed()
  snap, changed = world.take()
  side.step(snap, changed, {}, {}, [])
  assert not side.rec.wrote_deltas
  world.event()
  snap, changed = world.take()
  plan, _ = side.step(snap, changed, {}, {}, [])
  assert side.rec.wrote_deltas
  # A failed write: fd's tables are not known to be the last plan's, so
  # the next one is diffed whole.
  side.rec.synced = None
  world.event()
  snap, changed = world.take()
  side.step(snap, changed, {}, {}, [])
  assert not side.rec.wrote_deltas
  assert side.rec.synced is not None

def test_peek_numbers_nothing():
  a = ids.Allocator()
  key = model.IdentityKey("x", (("a", "1"),), ())
  n = a.get("pod", key)
  peek = inc.Peek(a)
  assert peek.get("pod", key) == n
  other = model.IdentityKey("x", (("a", "2"),), ())
  assert peek.get("pod", other) >= 0xFFFF0000
  assert a.number(other) is None
  numbers = svcs.Numbers()
  numbers.get("x")
  copy = numbers.copy()
  copy.get("y")
  assert "y" not in numbers._n and copy.get("x") == numbers.get("x")

# -- the agent's passes -------------------------------------------------------

def pod_event(name, app="fe", ip="10.244.1.60"):
  return ("ADDED", "pods", {
    "metadata": {"namespace": "web", "name": name, "labels": {"app": app}},
    "spec": {"nodeName": "n2"},
    "status": {"podIP": ip, "phase": "Running"}})

def test_a_change_is_an_incremental_pass_that_writes_its_deltas(
    idle):  # noqa: F811
  a = idle.a
  assert a.step(inputs(a)) == "full"
  # The first full pass built the engine and compared it.
  assert a.stats.counter("incremental_checks", result="equal") == 1
  idle.fd.calls.clear()
  a.store.apply(pod_event("new", app="be"))
  assert a.step(inputs(a)) == "incremental"
  assert len(idle.translated) == 1
  assert a.rec.wrote_deltas
  written = [(op, t, e) for c in idle.fd.calls if c[0] == "batch"
             for op, t, es in c[1] for e in es]
  ident = a.last[1].pod_idents["web/new"]
  assert ("add", "ipcache", f"10.244.1.60/32={ident}") in written
  assert a.stats.counter("incremental_passes") == 1
  assert a.step(inputs(a)) == "check"

def test_the_periodic_full_pass_checks_the_engine_kept(idle):  # noqa: F811
  a = idle.a
  a.step(inputs(a))
  a.store.apply(pod_event("x"))
  assert a.step(inputs(a)) == "incremental"
  idle.clock[0] = 61.0
  a.store.apply(pod_event("y", ip="10.244.1.61"))
  assert a.step(inputs(a)) == "full"
  assert a.stats.counter("incremental_checks", result="equal") == 2
  # Kept, not built again: the next change is incremental.
  a.store.apply(pod_event("z", ip="10.244.1.62"))
  assert a.step(inputs(a)) == "incremental"

def test_a_sampled_check_of_every_incremental_pass(idle):  # noqa: F811
  a = idle.a
  a.verify_every = 1
  a.step(inputs(a))
  for i in range(3):
    a.store.apply(pod_event(f"p{i}x", ip=f"10.244.1.{70 + i}"))
    assert a.step(inputs(a)) == "incremental"
  assert a.stats.counter("incremental_checks", result="equal") == 4
  assert a.stats.counter("incremental_checks", result="differs") == 0

def test_an_engine_that_differs_is_caught_and_the_pass_made_full(
    idle, caplog):  # noqa: F811
  a = idle.a
  a.verify_every = 1
  a.step(inputs(a))
  real = a.engine._ipc4
  a.engine._ipc4 = lambda addr, cluster: tuple(
    e.replace("/32=", "/32=9") for e in real(addr, cluster))
  a.store.apply(pod_event("bad"))
  assert a.step(inputs(a)) == "full"
  # The sampled pass, and the build at the full pass after it (the
  # broken engine is still broken): not live, full passes from here.
  assert a.stats.counter("incremental_checks", result="differs") == 2
  assert a.stats.counter("full_passes", reason="differs") == 1
  assert not a.engine.live
  assert "tables.ipcache" in caplog.text
  # What fd got is the full translation's.
  ident = a.last[1].pod_idents["web/bad"]
  assert a.rec.have["ipcache"]["10.244.1.60/32"] == ident

def test_fqdn_policies_are_translated_whole(idle):  # noqa: F811
  from f_agent import fqdn
  a = idle.a
  a.step(inputs(a))
  a.store.cluster.fqdn_policies["web/f"] = fqdn.FQDNPolicy("web", "f", {
    "podSelector": {}, "egress": [{"toFQDNs": [{"matchName": "x.io"}]}]})
  a.store.touch()
  for i in range(3):
    a.store.apply(pod_event(f"q{i}", ip=f"10.244.1.{80 + i}"))
    assert a.step(inputs(a)) == "full"
  # Every pass with one in the cluster says why it is full: the first
  # when the engine gives way, the rest while it stays unbuilt.
  assert a.stats.counter("full_passes", reason="fqdn") == 3
  assert a.stats.counter("full_passes", reason="not_built") == 1
  assert len(idle.translated) == 4
  assert not a.engine.live

def test_an_fqdn_policy_from_the_start_is_the_reason_given(
    idle, caplog):  # noqa: F811
  # The 0.11.0 release check on kind: an agent that started with an
  # FQDNPolicy in the cluster counted every pass as `not_built` and
  # logged "the engine is built at this pass", forever.
  from f_agent import fqdn
  a = idle.a
  a.store.cluster.fqdn_policies["web/f"] = fqdn.FQDNPolicy("web", "f", {
    "podSelector": {}, "egress": [{"toFQDNs": [{"matchName": "x.io"}]}]})
  a.store.touch()
  caplog.set_level(logging.INFO)
  assert a.step(inputs(a)) == "full"
  for i in range(2):
    a.store.apply(pod_event(f"r{i}", ip=f"10.244.1.{90 + i}"))
    assert a.step(inputs(a)) == "full"
  assert a.stats.counter("full_passes", reason="fqdn") == 3
  assert a.stats.counter("full_passes", reason="not_built") == 0
  assert "the engine is built at this pass" not in caplog.text
  assert caplog.text.count("FQDNPolicies are translated whole") == 1
  # The last one gone, the engine is built again and takes changes.
  del a.store.cluster.fqdn_policies["web/f"]
  a.store.touch()
  a.store.apply(pod_event("s", ip="10.244.1.95"))
  assert a.step(inputs(a)) == "full"
  assert a.engine.live
  a.store.apply(pod_event("t", ip="10.244.1.96"))
  assert a.step(inputs(a)) == "incremental"

def test_without_the_engine_every_change_is_full(idle):  # noqa: F811
  a = idle.a
  a.engine = None
  a.step(inputs(a))
  a.store.apply(pod_event("x"))
  assert a.step(inputs(a)) == "full"
  assert a.stats.counter("full_passes", reason="off") == 2

def test_a_missed_change_is_a_full_pass(idle):  # noqa: F811
  a = idle.a
  a.step(inputs(a))
  # A take whose changes never reached the engine (a pass that failed
  # before it).
  a.store.apply(pod_event("lost"))
  a.store.take()
  a.store.apply(pod_event("next", ip="10.244.1.61"))
  assert a.step(inputs(a)) == "full"
  assert "web/lost" in a.last[1].pod_idents

def test_a_refused_batch_leaves_the_next_pass_diffing_whole(
    idle):  # noqa: F811
  a = idle.a
  a.step(inputs(a))
  a.store.apply(pod_event("x"))
  idle.fd.refuse_batch = True
  with pytest.raises(reconcile.TableWriteError):
    a.step(inputs(a))
  idle.fd.refuse_batch = False
  a.store.apply(pod_event("y", ip="10.244.1.61"))
  assert a.step(inputs(a)) == "incremental"
  assert not a.rec.wrote_deltas
  assert "10.244.1.60/32" in a.rec.have["ipcache"]
  a.store.apply(pod_event("z", ip="10.244.1.62"))
  a.step(inputs(a))
  assert a.rec.wrote_deltas

def test_node_routes_follow_the_nodes_not_every_change(
    idle, monkeypatch):  # noqa: F811
  a = idle.a
  synced = []
  monkeypatch.setattr(a, "sync_node_routes",
                      lambda cluster, me: synced.append(len(cluster.nodes)))
  a.step(inputs(a))
  assert synced == [3]
  a.store.apply(pod_event("x"))
  a.step(inputs(a))
  assert synced == [3]
  a.store.apply(("ADDED", "nodes", {
    "metadata": {"name": "n9"}, "spec": {"podCIDR": "10.244.9.0/24"},
    "status": {"addresses": [{"type": "InternalIP",
                              "address": "172.18.0.99"}]}}))
  assert a.step(inputs(a)) == "incremental"
  assert synced == [3, 4]
  # And every --resync seconds while other things change.
  idle.clock[0] = 10.0
  a.store.apply(pod_event("y", ip="10.244.1.61"))
  a.step(inputs(a))
  assert synced == [3, 4, 4]

def test_services_left_out_for_want_of_room_are_translated_whole(tmp_path):
  from test_service_scale import add_service
  from test_service_scale import synthetic
  config = translate.Config(node_name="n1", services_max=8)
  side = Incremental(config, tmp_path)
  c = synthetic(6)
  plan, _ = side.step(c, inc.everything(c), {}, {}, [])
  assert side.engine.live and not plan.dropped
  for i in range(6, 10):
    add_service(c, i)
  plan, _ = side.step(c, {"services": {f"web/s{i}" for i in range(6, 10)},
                          "slices": {f"web/s{i}-x" for i in range(6, 10)}},
                      {}, {}, [])
  assert side.fallbacks == {"services_max": 1}
  assert plan.dropped == ("web/s8", "web/s9")
  # Not built while Services are left out: every pass is whole.
  assert not side.engine.live
