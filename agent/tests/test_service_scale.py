"""Services at scale, without a cluster: a pass plans the Services that
changed and writes the rows that changed, the tables grow with the
cluster, and a Service that does not fit is left out loudly."""

import dataclasses
import json
import os
import random
import time
import types

import pytest

from f_agent import agent as agent_mod
from f_agent import events as kevents
from f_agent import identity as ids
from f_agent import kube
from f_agent import model
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import translate
from test_reconcile import FakeFd
from test_reconcile import env  # noqa: F401 - the fixture

def _ip(i, base="10.96"):
  return f"{base}.{i // 250}.{i % 250 + 1}"

def synthetic(n, nodes=3, pods=50):
  """A cluster of `n` Services, each with one port and a slice of two
  ready endpoints on two nodes."""
  c = model.Cluster()
  for k in range(1, nodes + 1):
    c.nodes[f"n{k}"] = model.Node(f"n{k}", (f"172.18.0.{k + 1}",),
                                  f"10.244.{k}.0/24")
  c.namespaces["web"] = model.Namespace(
    "web", {"kubernetes.io/metadata.name": "web"})
  for i in range(pods):
    c.pods[f"web/p{i}"] = model.Pod("web", f"p{i}", labels={"app": "fe"},
                                    ip=f"10.244.1.{10 + i}", node="n1",
                                    phase="Running")
  for i in range(n):
    add_service(c, i)
  return c

def add_service(c, i, endpoints=None):
  s = model.Service("web", f"s{i}", (_ip(i),),
                    (model.ServicePort("http", 80, "TCP"),))
  c.services[s.key] = s
  set_endpoints(c, i, endpoints or (f"10.244.1.{10 + i % 50}",
                                    f"10.244.2.{10 + i % 50}"))

def set_endpoints(c, i, addrs):
  """A new slice object for Service `s<i>`, as an informer event gives."""
  sl = model.EndpointSlice(
    "web", f"s{i}-x", f"s{i}", (("http", 8080, "TCP"),),
    tuple(model.Endpoint(a, node=f"n{a.split('.')[2]}") for a in addrs))
  c.slices[sl.key] = sl

def snapshot(c):
  """What Store.snapshot gives: new dicts, the same objects."""
  return model.Cluster(**{f.name: dict(getattr(c, f.name))
                          for f in dataclasses.fields(model.Cluster)})

class Pass:
  """The agent's pass, cut to translation and the reconciler."""

  def __init__(self, rec):
    self.rec = rec
    self.alloc = ids.Allocator()
    self.numbers = svcs.Numbers()
    self.planner = svcs.Planner()

  def __call__(self, c, resize=True):
    plan = translate.translate(snapshot(c), self.alloc, self.rec.config,
                               numbers=self.numbers, planner=self.planner,
                               sizes=self.rec.sizes(), resize=resize)
    return plan, self.rec.sync(plan, {}, lambda _n: True)

def written(fd):
  """[(op, table, entry)] of every batch since the calls were cleared."""
  return [(op, t, e) for c in fd.calls if c[0] == "batch"
          for op, t, es in c[1] for e in es]

# -- the per-event work is bounded -------------------------------------------

def test_a_change_among_10000_services_plans_one_and_writes_its_rows(
    env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  run = Pass(rec)
  c = synthetic(10000)
  plan, stats = run(c)
  assert stats["compiled"] and len(compiled) == 1
  assert len(plan.tables["services"]) == 10000
  # Grown from the floor: an eighth free, a power of two.
  assert plan.sizes["services"] == 16384
  assert run.planner.planned == 10000

  # A backend change: one slice replaced.
  n = run.numbers.get("10.96.0.8:80/tcp")
  fd.calls.clear()
  t0 = time.perf_counter()
  set_endpoints(c, 7, ("10.244.1.99",))
  plan, stats = run(c)
  took = time.perf_counter() - t0
  assert run.planner.planned == 1
  assert not stats["compiled"] and len(compiled) == 1
  assert sorted(written(fd)) == sorted([
    ("add", "svc_backends", f"{n}/10.244.1.99:8080"),
    ("del", "svc_backends", f"{n}/10.244.1.17:8080"),
    ("del", "svc_backends", f"{n}/10.244.2.17:8080")])
  # About 15 ms on a laptop; the old pass took three seconds here.
  assert took < 0.5, took

  # A new Service, created: its frontend and backends, nothing else.
  fd.calls.clear()
  t0 = time.perf_counter()
  add_service(c, 10000)
  plan, stats = run(c)
  took = time.perf_counter() - t0
  assert run.planner.planned == 1
  rows = written(fd)
  assert [(op, t) for op, t, _e in rows] == [
    ("add", "svc_backends"), ("add", "svc_backends"), ("add", "services")]
  assert rows[-1][2].startswith(f"{_ip(10000)}:80/tcp=")
  assert took < 0.5, took

  # And deleted.
  fd.calls.clear()
  del c.services["web/s10000"]
  del c.slices["web/s10000-x"]
  plan, stats = run(c)
  assert run.planner.planned == 0
  assert [(op, t) for op, t, _e in written(fd)] == [
    ("del", "services"), ("del", "svc_backends"), ("del", "svc_backends")]

  # A pass with nothing new plans nothing and writes nothing.
  fd.calls.clear()
  run(c)
  assert run.planner.planned == 0 and not written(fd)

def test_a_relist_of_equal_objects_plans_nothing():
  c = synthetic(200)
  planner, numbers = svcs.Planner(), svcs.Numbers()
  first, _ = planner.plan(c, numbers, "n1")
  # A re-list makes every object anew, equal to the last.
  again = model.Cluster(
    nodes=dict(c.nodes),
    services={k: dataclasses.replace(s) for k, s in c.services.items()},
    slices={k: dataclasses.replace(s) for k, s in c.slices.items()})
  second, _ = planner.plan(again, numbers, "n1")
  assert planner.planned == 0 and second == first

def test_a_node_change_plans_every_service_again():
  c = synthetic(50)
  planner, numbers = svcs.Planner(), svcs.Numbers()
  planner.plan(c, numbers, "n1", nodeports=True)
  c.nodes["n1"] = dataclasses.replace(c.nodes["n1"],
                                      internal_ips=("172.18.0.9",))
  planner.plan(c, numbers, "n1", nodeports=True)
  assert planner.planned == 50
  # A node's taints are no input: nothing is planned again.
  c.nodes["n2"] = dataclasses.replace(c.nodes["n2"], taints=("x",))
  planner.plan(c, numbers, "n1", nodeports=True)
  assert planner.planned == 0

def test_the_snapshot_shares_the_objects_and_not_the_collections():
  store = agent_mod.Store()
  store.apply(("ADDED", "services", {
    "metadata": {"namespace": "web", "name": "a"},
    "spec": {"clusterIP": "10.96.0.1", "ports": [{"port": 80}]}}))
  one = store.snapshot()
  two = store.snapshot()
  assert one.services is not two.services
  assert one.services["web/a"] is two.services["web/a"]
  store.apply(("DELETED", "services", {
    "metadata": {"namespace": "web", "name": "a"}, "spec": {}}))
  assert "web/a" in one.services and not store.snapshot().services

def test_numbers_are_written_only_when_they_change(tmp_path, monkeypatch):
  path = str(tmp_path / "services.json")
  numbers = svcs.Numbers(path)
  numbers.get("a")
  numbers.save()
  writes = []
  real = os.replace
  monkeypatch.setattr(svcs.os, "replace",
                      lambda a, b: (writes.append(b), real(a, b)))
  numbers.get("a")
  numbers.retain({"a"})
  numbers.save()
  assert writes == []
  numbers.retain(set())
  numbers.save()
  assert writes == [path]
  assert json.load(open(path, encoding="utf-8"))["numbers"] == {}

# -- the incremental tables are the whole tables ------------------------------

def _random_service(rng, i, ipv6):
  ports = [model.ServicePort("p", 80 + rng.randrange(3),
                             rng.choice(("TCP", "TCP", "UDP", "SCTP")),
                             node_port=30000 + i)]
  if rng.random() < 0.3:
    ports.append(model.ServicePort("q", 443, "TCP", node_port=31000 + i))
  kind = rng.choice(("ClusterIP", "NodePort", "LoadBalancer"))
  lb = (f"192.0.2.{i % 250 + 1}",) if kind == "LoadBalancer" else ()
  return model.Service(
    "web", f"s{i}", (_ip(i),), tuple(ports),
    affinity=rng.random() < 0.2, affinity_timeout=100 + i,
    type=kind, local_only=rng.random() < 0.3,
    internal_local=rng.random() < 0.2, proxied=rng.random() < 0.9,
    cluster_ips6=(f"fd00::{i + 1:x}",) if ipv6 and rng.random() < 0.5
    else (),
    external_ips=(f"198.51.100.{i % 250 + 1}",) if rng.random() < 0.2
    else (),
    lb_ips=lb,
    source_ranges=("203.0.113.0/24",) if lb and rng.random() < 0.4
    else ())

def _random_slice(rng, i, family=4):
  eps = []
  for _ in range(rng.randrange(4)):
    node = rng.randrange(1, 4)
    addr = (f"10.244.{node}.{rng.randrange(2, 250)}" if family == 4
            else f"fd10:{node}::{rng.randrange(2, 250):x}")
    eps.append(model.Endpoint(addr, ready=rng.random() < 0.7,
                              serving=True,
                              terminating=rng.random() < 0.3,
                              node=f"n{node}"))
  return model.EndpointSlice(
    "web", f"s{i}-{family}", f"s{i}",
    (("p", 8080, "TCP"), ("p", 8080, "UDP"), ("q", 8443, "TCP")),
    tuple(eps), proxied=rng.random() < 0.95, family=family)

@pytest.mark.parametrize("nodeports,ipv6,remote", [
  (False, False, False), (True, False, False), (True, True, False),
  (True, True, True)])
@pytest.mark.parametrize("seed", range(3))
def test_planning_what_changed_gives_what_planning_everything_gives(
    nodeports, ipv6, remote, seed):
  rng = random.Random(seed)
  c = model.Cluster()
  for k in range(1, 4):
    c.nodes[f"n{k}"] = model.Node(
      f"n{k}", (f"172.18.0.{k + 1}",), f"10.244.{k}.0/24",
      (f"fd00:18::{k + 1}",), f"fd10:{k}::/64")
  planner, numbers = svcs.Planner(), svcs.Numbers()
  for step in range(60):
    i = rng.randrange(12)
    what = rng.random()
    if what < 0.35:
      s = _random_service(rng, i, ipv6)
      c.services[s.key] = s
    elif what < 0.7:
      sl = _random_slice(rng, i, rng.choice((4, 6)) if ipv6 else 4)
      c.slices[sl.key] = sl
    elif what < 0.85:
      c.services.pop(f"web/s{i}", None)
    elif what < 0.95:
      c.slices.pop(f"web/s{i}-{rng.choice((4, 6))}", None)
    else:
      k = rng.randrange(1, 4)
      c.nodes[f"n{k}"] = dataclasses.replace(
        c.nodes[f"n{k}"], internal_ips=(f"172.18.1.{step}",))
    got = planner.plan(c, numbers, "n1", nodeports, ipv6, remote)
    want = svcs.plan_tables(c, numbers, "n1", nodeports, ipv6, remote)
    assert got == want, step

# -- sizes ---------------------------------------------------------------------

def test_a_table_grows_by_doubling_and_shrinks_only_when_mostly_empty():
  size = svcs.size_table
  assert size(0, None, 4096, 65536) == 4096
  assert size(3584, None, 4096, 65536) == 4096
  assert size(3585, None, 4096, 65536) == 8192
  assert size(10000, None, 4096, 65536) == 16384
  # Kept while between a quarter and seven eighths full...
  assert size(2100, 8192, 4096, 65536) == 8192
  assert size(7168, 8192, 4096, 65536) == 8192
  # ...and resized past either.
  assert size(7169, 8192, 4096, 65536) == 16384
  assert size(2047, 8192, 4096, 65536) == 4096
  # The floor is kept however empty.
  assert size(0, 4096, 4096, 65536) == 4096
  # Never past the ceiling, which may be under the floor.
  assert size(10 ** 6, None, 4096, 65536) == 65536
  assert size(50, None, 4096, 8) == 8

def test_backends_grow_past_the_frontends_ceiling():
  sizes = svcs.table_sizes({"services": 70000, "svc_backends": 300000},
                           ceiling=65536)
  assert sizes == {"services": 65536, "svc_backends": 524288}

def test_the_policy_text_names_the_sizes_and_stays_put_below_the_floor():
  config = translate.Config(node_name="n1")
  small = translate.translate(synthetic(10), ids.Allocator(), config)
  assert "  kind = service\n  max = 4096\n" in small.text
  assert "  kind = backend\n  max = 65536\n" in small.text
  big = translate.translate(synthetic(5000), ids.Allocator(), config)
  assert "  kind = service\n  max = 8192\n" in big.text

class CappedFd(FakeFd):
  """FakeFd that refuses a batch past a table's size, whole, as fd
  does; `sizes()` is what fd's maps hold."""

  def __init__(self, sizes):
    super().__init__()
    self.sizes = sizes

  def table_batch(self, ops):
    tables = {n: dict(t) for n, t in self.tables.items()}
    for o in ops:
      t = tables.setdefault(o["table"], {})
      for e in o["entries"]:
        k = e.split("=")[0]
        if o["op"] == "add":
          t[k] = e
        else:
          t.pop(k, None)
      cap = self.sizes().get(o["table"])
      if cap is not None and len(t) > cap:
        self.calls.append(("refused", o["table"]))
        return {"error": f"table '{o['table']}' would not fit"}
    return super().table_batch(ops)

@pytest.fixture
def capped(env):  # noqa: F811
  fd, rec, config, paths, compiled, tmp = env
  capped_fd = CappedFd(rec.sizes)
  rec.fd = capped_fd
  return capped_fd, rec, config, paths, compiled, tmp

def test_a_growing_table_is_resized_by_one_compile_and_its_file(capped):
  fd, rec, config, paths, compiled, _tmp = capped
  run = Pass(rec)
  c = synthetic(100)
  run(c)
  assert rec.sizes()["services"] == 4096 and len(compiled) == 1
  seen = {}
  real = rec.compiler

  def compiler(fwl, source, bundle):
    # The resized table's file is whole before the bundle loads.
    with open(f"{config.table_dir}/services.txt", encoding="utf-8") as fh:
      seen["lines"] = sum(1 for line in fh if not line.startswith("#"))
    real(fwl, source, bundle)

  rec.compiler = compiler
  for i in range(100, 3600):
    add_service(c, i)
  fd.calls.clear()
  plan, stats = run(c)
  assert stats["compiled"] and len(compiled) == 2
  assert plan.sizes["services"] == 8192 and rec.sizes()["services"] == 8192
  assert seen["lines"] == 3600
  # Nothing went to the running table, which could not have held it.
  assert not [r for r in written(fd) if r[1] == "services"]
  assert "refused" not in [c[0] for c in fd.calls]
  with open(os.path.join(paths.state_dir, "loaded.json"),
            encoding="utf-8") as fh:
    assert json.load(fh)["sizes"]["services"] == 8192
  # A restarted agent knows the sizes it runs, and does not compile.
  again = reconcile.Reconciler(fd, config, paths, compiler=real)
  again.adopt()
  assert again.sizes()["services"] == 8192

def test_a_refused_resize_keeps_the_running_sizes_and_leaves_out_the_newest(
    capped):
  fd, rec, config, _paths, compiled, _tmp = capped
  run = Pass(rec)
  c = synthetic(100)
  run(c)
  for i in range(100, 4200):
    add_service(c, i)

  def refuse(fwl, source, bundle):
    raise reconcile.CompileError("no room")

  rec.compiler = refuse
  _plan, stats = run(c)
  assert not stats["compiled"]
  # Nothing went to the running table, which could not hold the plan.
  assert len(rec.have["services"]) == 100
  assert "refused" not in [c[0] for c in fd.calls]
  # The resized table's file is back to what the running map holds.
  with open(f"{config.table_dir}/services.txt", encoding="utf-8") as fh:
    assert sum(1 for line in fh if not line.startswith("#")) == 100
  plan = translate.translate(snapshot(c), run.alloc, config,
                             numbers=run.numbers, planner=run.planner,
                             sizes=rec.sizes())
  assert rec.resize_failed(plan)
  # What the agent then does: plan at the sizes fd has.
  plan, stats = run(c, resize=False)
  assert plan.sizes["services"] == 4096
  assert len(plan.tables["services"]) == 4096
  assert len(plan.dropped) == 104
  # The newest are left out: the highest numbers.
  newest = sorted(c.services, key=lambda k: run.numbers.get(
    f"{c.services[k].cluster_ips[0]}:80/tcp"))[-104:]
  assert plan.dropped == tuple(sorted(newest))
  assert len(rec.have["services"]) == 4096
  assert len(compiled) == 1

def test_a_full_table_takes_a_replacement_removal_first(env):  # noqa: F811
  fd, rec, config, _paths, _compiled, _tmp = env
  config.services_max = 8
  rec.fd = fd = CappedFd(rec.sizes)
  run = Pass(rec)
  c = synthetic(8)
  run(c)
  assert rec.sizes()["services"] == 8 and len(rec.have["services"]) == 8
  # What fd loaded from the tables' files.
  for name, have in rec.have.items():
    fd.tables[name] = {k: k for k in have}
  del c.services["web/s3"]
  del c.slices["web/s3-x"]
  add_service(c, 100)
  fd.calls.clear()
  plan, _stats = run(c)
  assert not plan.dropped
  assert "refused" not in [c[0] for c in fd.calls]
  first = [c for c in fd.calls if c[0] == "batch"][0]
  assert first[1][0][:2] == ("del", "services")
  assert len(fd.tables["services"]) == 8

# -- loud overflow -------------------------------------------------------------

class Events:
  """events.Recorder's interface, remembered."""

  def __init__(self):
    self.warned = []
    self.kept = None

  def forget(self, keep):
    self.kept = list(keep)

  def warn_all(self, items):
    self.warned += list(items)

def test_a_service_left_out_is_logged_counted_and_an_event(caplog):
  config = translate.Config(node_name="n1", services_max=8)
  c = synthetic(10)
  plan = translate.translate(c, ids.Allocator(), config,
                             numbers=svcs.Numbers())
  assert plan.dropped == ("web/s8", "web/s9")
  assert len(plan.tables["services"]) == 8
  # Their backends are left out with them.
  assert not any(e.startswith(("9/", "10/"))
                 for e in plan.tables["svc_backends"])
  rec = types.SimpleNamespace(config=config, stats=None)
  events = Events()
  a = agent_mod.Agent(types.SimpleNamespace(node_name="n1"), None, None,
                      rec, None, health=object(), events=events)
  a.report_dropped(c, plan)
  assert a.stats.gauge("services_unprogrammed") == 2
  assert a.stats.gauge("service_table_size", table="services") == 8
  assert a.stats.gauge("service_table_wanted", table="services") == 10
  assert [w[:4] for w in events.warned] == [
    ("web", "Service", "s8", "NotTranslated"),
    ("web", "Service", "s9", "NotTranslated")]
  assert "services-max" in events.warned[0][4]
  assert "2 Services are not translated" in caplog.text
  # Said once: the same set again logs nothing new.
  caplog.clear()
  a.report_dropped(c, plan)
  assert "not translated" not in caplog.text

class Client:
  """kube.Client's send, remembered; refuses when told to."""

  def __init__(self, refuse=False):
    self.sent = []
    self.refuse = refuse

  def send(self, method, path, body):
    if self.refuse:
      raise kube.ApiError(403, "forbidden")
    self.sent.append((method, path, body))
    return {}

def test_an_event_is_posted_once_and_a_burst_at_most():
  client = Client()
  rec = kevents.Recorder(client, "n1", burst=2)
  items = [("web", "Service", f"s{i}", "NotTranslated", "full")
           for i in range(3)]
  assert rec.warn_all(items) == 2
  assert rec.warn_all(items) == 1
  assert rec.warn_all(items) == 0
  method, path, body = client.sent[0]
  assert (method, path) == ("POST", "/api/v1/namespaces/web/events")
  assert body["involvedObject"] == {"apiVersion": "v1", "kind": "Service",
                                    "namespace": "web", "name": "s0"}
  assert body["type"] == "Warning" and body["source"]["host"] == "n1"
  # Forgotten once it no longer holds, and said again if it comes back.
  rec.forget([])
  assert rec.warn_all(items[:1]) == 1

def test_a_refused_event_fails_nothing():
  rec = kevents.Recorder(Client(refuse=True), "n1")
  assert rec.warn("web", "Service", "s0", "NotTranslated", "full") is False

# -- the agent's pass ----------------------------------------------------------

@pytest.fixture
def agent_pass(capped, tmp_path, monkeypatch):
  """An Agent over the capped fd and the real reconciler; its clock."""
  fd, rec, _config, _paths, compiled, _tmp = capped
  monkeypatch.setattr(agent_mod.node, "uplink_and_address_of",
                      lambda _a: ("eth0", "172.18.0.2"))
  monkeypatch.setattr(agent_mod.node, "link_mtu", lambda _i: 1500)
  monkeypatch.setattr(agent_mod.node, "mac_of", lambda _i: "02:00:00:00:00:01",
                      raising=False)
  args = agent_mod.build_parser().parse_args(
    ["--node-name", "n1", "--run-dir", str(tmp_path),
     "--record-dir", str(tmp_path / "records"),
     "--cni-conf-dir", str(tmp_path / "net.d"), "--no-routes",
     "--full-resync", "60"])
  clock = [0.0]
  events = Events()
  a = agent_mod.Agent(args, fd, agent_mod.Store(), rec, ids.Allocator(),
                      health=types.SimpleNamespace(update=lambda *a, **k: 0),
                      events=events, monotonic=lambda: clock[0])
  return a, rec, compiled, clock, events

def test_the_agent_plans_at_the_running_sizes_after_a_refused_resize(
    agent_pass):
  a, rec, compiled, _clock, events = agent_pass
  c = synthetic(100)
  a.once(snapshot(c))
  assert len(compiled) == 1
  for i in range(100, 4200):
    add_service(c, i)

  def refuse(fwl, source, bundle):
    raise reconcile.CompileError("no room")

  rec.compiler = refuse
  # The resize is refused, and the next pass plans at fd's sizes.
  a.once(snapshot(c))
  assert len(rec.have["services"]) == 100
  a.once(snapshot(c))
  assert len(rec.have["services"]) == 4096
  assert a.stats.gauge("services_unprogrammed") == 104
  assert len(events.warned) == 104

def test_the_agent_plans_every_service_again_now_and_then(agent_pass):
  a, _rec, _compiled, clock, _events = agent_pass
  c = synthetic(300)
  a.once(snapshot(c))
  assert a.planner.planned == 300
  set_endpoints(c, 1, ("10.244.1.99",))
  a.once(snapshot(c))
  assert a.planner.planned == 1
  clock[0] = 61.0
  a.once(snapshot(c))
  assert a.planner.planned == 300

def test_a_local_address_second_number_counts_toward_the_size():
  c = synthetic(0)
  s = model.Service("web", "lb", ("10.96.0.10",),
                    (model.ServicePort("http", 80, "TCP", node_port=30080),),
                    type="LoadBalancer", local_only=True,
                    lb_ips=("192.0.2.80",))
  c.services[s.key] = s
  planner = svcs.Planner()
  tables, _ = planner.plan(c, svcs.Numbers(), "n1", nodeports=True)
  # The ClusterIP, the node's NodePort and the address: three frontends,
  # and two `Local` second numbers (the NodePort's and the address's).
  assert len(tables["services"]) == 3
  assert planner.wanted["services"] == 5
  del c.services[s.key]
  planner.plan(c, svcs.Numbers(), "n1", nodeports=True)
  assert planner.wanted["services"] == 0

def test_a_refused_policy_and_resize_are_not_tried_every_pass(agent_pass):
  a, rec, compiled, _clock, _events = agent_pass
  c = synthetic(100)
  a.once(snapshot(c))
  for i in range(100, 4200):
    add_service(c, i)
  # A policy change in the same pass that changes the text (the first
  # ipBlock), which fwl refuses as well.
  c.policies["web/fe"] = model.Policy("web", "fe", {
    "podSelector": {"matchLabels": {"app": "fe"}},
    "ingress": [{"from": [{"ipBlock": {"cidr": "192.0.2.0/24"}}]}]})
  tried = []

  def refuse(fwl, source, bundle):
    tried.append(source)
    raise reconcile.CompileError("no")

  rec.compiler = refuse
  for _ in range(5):
    a.once(snapshot(c))
  # The resized text, then the text at the running sizes: twice, not
  # once a pass.
  assert len(tried) == 2 and len(compiled) == 1
  assert len(rec.have["services"]) == 4096

class RefreshCounting(ids.Allocator):
  """A local allocator that counts reads of the cluster's numbering."""

  def __init__(self, fail=False):
    super().__init__()
    self.refreshes = 0
    self.fail = fail

  def refresh(self):
    self.refreshes += 1
    if self.fail:
      raise OSError("API down")

def test_the_identity_numbering_is_not_read_every_pass(agent_pass):
  """One GET of kube-system/f-identities per pass, on every event in the
  cluster, is what N agents cost the API server most: it is read again
  at most every --identity-refresh seconds."""
  a, _rec, _compiled, clock, _events = agent_pass
  a.allocator = RefreshCounting()
  c = synthetic(10)
  for _ in range(5):
    a.once(snapshot(c))
  assert a.allocator.refreshes == 1
  clock[0] = 9.9
  a.once(snapshot(c))
  assert a.allocator.refreshes == 1
  clock[0] = 10.0
  a.once(snapshot(c))
  a.once(snapshot(c))
  assert a.allocator.refreshes == 2

def test_a_failed_read_of_the_numbering_is_tried_again_next_pass(
    agent_pass):
  a, _rec, _compiled, _clock, _events = agent_pass
  a.allocator = RefreshCounting(fail=True)
  c = synthetic(10)
  a.once(snapshot(c))
  a.once(snapshot(c))
  assert a.allocator.refreshes == 2
