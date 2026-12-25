"""A pass at rest translates nothing, and the identity numbering is
watched rather than read on a timer.

At 5,000 nodes a full pass is 2.5 s of one core, and the agent ran one
every 5 s with nothing changed; every agent read the whole identity
ConfigMap every 10 s (docs/performance.md, kwok). These hold what
replaced both: the check at rest, what it still repairs, and the watch.
"""

import json
import os
import threading
import types

import pytest

from f_agent import agent as agent_mod
from f_agent import identity as ids
from f_agent import model
from f_agent import reconcile
from test_encap import FakeStore
from test_reconcile import env  # noqa: F401 - the fixture
from test_service_scale import agent_pass  # noqa: F401 - the fixture
from test_service_scale import capped  # noqa: F401 - the fixture
from test_service_scale import set_endpoints
from test_service_scale import synthetic

# -- the check at rest ---------------------------------------------------------

@pytest.fixture
def idle(agent_pass, monkeypatch):  # noqa: F811
  """The agent of `agent_pass` over a store holding a small cluster with
  one pod of this node attached; and a count of its translations."""
  a, rec, compiled, clock, _events = agent_pass
  c = synthetic(20)
  for kind, attr in (("pods", "pods"), ("nodes", "nodes"),
                     ("services", "services"), ("namespaces", "namespaces"),
                     ("endpointslices", "slices")):
    getattr(a.store.cluster, attr).update(getattr(c, attr))
  os.makedirs(a.args.record_dir, exist_ok=True)
  with open(os.path.join(a.args.record_dir, "fp0.json"), "w",
            encoding="utf-8") as fh:
    json.dump({"hostInterface": "fp0", "address": "10.244.1.10",
               "mac": "02:00:00:00:00:02", "namespace": "web",
               "pod": "p0"}, fh)
  monkeypatch.setattr(agent_mod.node, "link_exists", lambda _n: True)
  translated = []
  real = agent_mod.translate.translate

  def counting(*args, **kw):
    translated.append(1)
    return real(*args, **kw)
  monkeypatch.setattr(agent_mod.translate, "translate", counting)
  return types.SimpleNamespace(a=a, rec=rec, fd=rec.fd, clock=clock,
                               compiled=compiled, translated=translated)

def inputs(a):
  """What the loop hands `step`."""
  return (a.store.generation,
          reconcile.records_signature(a.args.record_dir))

def test_a_pass_with_nothing_changed_translates_nothing(idle):
  a = idle.a
  assert a.step(inputs(a)) == "full"
  assert len(idle.translated) == 1
  assert idle.fd.endpoints["fp0"]["ident"] >= ids.FIRST_POD
  idle.fd.calls.clear()
  for _ in range(5):
    assert a.step(inputs(a)) == "check"
  # Five checks: no translation, no compile, no table write, no attach.
  assert len(idle.translated) == 1
  assert idle.fd.calls == []
  assert a.stats.counter("checks") == 5
  assert a.stats.gauge("last_sync_seconds") is not None

def test_any_informer_event_is_a_pass(idle):
  a = idle.a
  a.step(inputs(a))
  a.store.apply(("MODIFIED", "namespaces", {
    "metadata": {"name": "web", "labels": {"team": "a"}}}))
  # A pass, of the change alone (incremental.py): no whole translation.
  assert a.step(inputs(a)) == "incremental"
  assert len(idle.translated) == 1
  assert a.step(inputs(a)) == "check"

def test_any_informer_event_is_a_full_pass_without_the_engine(idle):
  a = idle.a
  a.engine = None
  a.step(inputs(a))
  a.store.apply(("MODIFIED", "namespaces", {
    "metadata": {"name": "web", "labels": {"team": "a"}}}))
  assert a.step(inputs(a)) == "full"
  assert len(idle.translated) == 2
  assert a.step(inputs(a)) == "check"

def test_a_record_written_by_f_cni_is_a_pass(idle):
  a = idle.a
  a.step(inputs(a))
  with open(os.path.join(a.args.record_dir, "fp1.json"), "w",
            encoding="utf-8") as fh:
    json.dump({"hostInterface": "fp1", "address": "10.244.1.11",
               "mac": "02:00:00:00:00:03", "namespace": "web",
               "pod": "p1"}, fh)
  assert a.step(inputs(a)) == "incremental"
  assert "fp1" in idle.fd.endpoints

def test_a_full_pass_runs_every_full_resync_all_the_same(idle):
  a = idle.a
  a.step(inputs(a))
  idle.clock[0] = 59.0
  assert a.step(inputs(a)) == "check"
  idle.clock[0] = 60.0
  assert a.step(inputs(a)) == "full"
  # Every Service planned again, as the safety net under planning only
  # what changed.
  assert a.planner.planned == 20
  assert a.step(inputs(a)) == "check"

def test_endpoints_an_fd_restart_dropped_are_attached_again(idle):
  a = idle.a
  a.step(inputs(a))
  ident = idle.fd.endpoints["fp0"]["ident"]
  # fd restarted: its tables come back from their files, its endpoints
  # do not.
  idle.fd.endpoints.clear()
  idle.fd.calls.clear()
  assert a.step(inputs(a)) == "incremental"
  assert ("attach", "fp0", ident, True) in idle.fd.calls
  assert a.step(inputs(a)) == "check"

def test_an_endpoint_with_another_identity_is_put_right(idle):
  a = idle.a
  a.step(inputs(a))
  ident = idle.fd.endpoints["fp0"]["ident"]
  idle.fd.endpoints["fp0"]["ident"] = ids.INIT
  assert a.step(inputs(a)) == "incremental"
  assert idle.fd.endpoints["fp0"]["ident"] == ident

def test_the_check_rewrites_a_removed_cni_configuration(idle):
  a = idle.a
  a.step(inputs(a))
  conf = os.path.join(a.args.cni_conf_dir, agent_mod.node.CONFLIST)
  assert os.path.exists(conf)
  os.unlink(conf)
  assert a.step(inputs(a)) == "check"
  assert os.path.exists(conf)

def test_the_check_puts_the_nodes_routes_back(idle, monkeypatch):
  a = idle.a
  a.args.routes = True
  synced = []
  monkeypatch.setattr(agent_mod.node, "sync_routes",
                      lambda nodes, *_a, **_k: synced.append(len(nodes)))
  a.step(inputs(a))
  a.step(inputs(a))
  assert synced == [3, 3]

def test_a_policy_not_in_force_is_tried_again_every_pass(idle):
  a = idle.a

  def refuse(fwl, source, bundle):
    raise reconcile.CompileError("no")
  idle.rec.compiler = refuse
  assert a.step(inputs(a)) == "full"
  assert a.settled is None
  assert a.step(inputs(a)) == "full"

def test_a_host_pods_cgroup_to_come_is_looked_for_every_pass(
    idle, monkeypatch):
  # A FirewallPolicy decides a hostNetwork pod by name whose cgroup the
  # node has not got yet: every pass is full until it has.
  a = idle.a
  real = agent_mod.translate.translate
  pending = [True]
  seen = []

  def with_cgroups(*args, **kw):
    seen.append(kw.get("host_cgroups"))
    plan = real(*args, **kw)
    plan.cgroups_pending = pending[0]
    return plan
  monkeypatch.setattr(agent_mod.translate, "translate", with_cgroups)
  assert a.step(inputs(a)) == "full"
  assert a.settled is None
  assert a.step(inputs(a)) == "full"
  pending[0] = False
  assert a.step(inputs(a)) == "full"
  assert a.step(inputs(a)) == "check"
  # Each pass reads the node's cgroups where the agent mounts them.
  assert all(lk.root == a.args.cgroup_root for lk in seen)
  assert a.args.cgroup_root == "/host/sys/fs/cgroup"

def test_each_pass_tells_the_cgroup_feed_what_it_wants(idle, monkeypatch):
  # cgroups.Feed writes a wanted pod's cgroup as it appears: each pass
  # says which it wants, and what its cgroup tables hold.
  a = idle.a
  real = agent_mod.translate.translate
  told = []

  class Feed:
    def publish(self, wants, tables, active=True):
      told.append((wants, tables, active))

  def with_cgroups(*args, **kw):
    plan = real(*args, **kw)
    plan.tables["fwp_x_cg"] = {"77"}
    plan.roles["fwp_x_cg"] = "cgroup"
    plan.cgroup_wants = {"u1": ["fwp_x_cg"], "u2": ["fwp_x_cg"]}
    return plan
  a.cgroup_feed = Feed()
  monkeypatch.setattr(agent_mod.translate, "translate", with_cgroups)
  assert a.step(inputs(a)) == "full"
  assert told == [({"u1": ["fwp_x_cg"], "u2": ["fwp_x_cg"]},
                   {"fwp_x_cg": {"77"}}, True)]
  monkeypatch.setattr(agent_mod.translate, "translate", real)
  a.settled = None
  a.step(inputs(a))
  assert told[-1] == ({}, {}, False)

def test_events_left_over_from_a_burst_are_a_full_pass(idle):
  a = idle.a
  posted = []

  class Burst:
    burst = 2

    def forget(self, _keep):
      pass

    def warn_all(self, items):
      todo = [i for i in items if i[2] not in posted][:self.burst]
      posted.extend(i[2] for i in todo)
      return len(todo)
  a.events = Burst()
  c = synthetic(3)
  plan = types.SimpleNamespace(dropped=("web/s0", "web/s1", "web/s2"),
                               sizes={}, wanted={})
  a.pending = False
  a.report_dropped(c, plan)
  assert a.pending
  a.pending = False
  a.report_dropped(c, plan)
  assert not a.pending and posted == ["s0", "s1", "s2"]

def test_a_failed_pass_forgets_what_was_settled(idle):
  a = idle.a
  a.step(inputs(a))
  assert a.settled is not None

  def fail(_inputs):
    a.stop.set()
    raise RuntimeError("boom")
  a.step = fail
  a.args.debounce = 0.0
  a.run()
  assert a.settled is None
  assert a.stats.counter("syncs", result="failed") == 1

def test_fd_not_answering_forgets_what_was_settled(idle):
  a = idle.a
  a.step(inputs(a))
  a.health = types.SimpleNamespace(update=lambda *_a, **_k: 0,
                                   checks=lambda: {})

  def gone(_inputs):
    a.stop.set()
    raise agent_mod.fdctl.FdUnreachable("no socket")
  a.step = gone
  a.args.debounce = 0.0
  a.run()
  assert a.settled is None

def test_the_loop_checks_when_nothing_changed(idle):
  """run() itself: a first full pass, then checks on the resync timer."""
  a = idle.a
  a.args.debounce = 0.0
  a.args.tick = 0.01
  a.args.resync = 0.0
  seen = []
  real = a.step

  def step(i):
    seen.append(real(i))
    if len(seen) == 3:
      a.stop.set()
    return seen[-1]
  a.step = step
  a.run()
  assert seen == ["full", "check", "check"]

def test_endpoints_settled_lists_once_and_writes_nothing(env):  # noqa: F811
  fd, rec, _config, _paths, _compiled, _tmp = env
  c = synthetic(0)
  plan = agent_mod.translate.translate(c, ids.Allocator(), rec.config)
  records = {"fp0": {"hostInterface": "fp0", "address": "10.244.1.10",
                     "mac": "02:00:00:00:00:02", "namespace": "web",
                     "pod": "p0"}}
  rec.sync(plan, records, lambda _n: True)
  fd.calls.clear()
  assert rec.endpoints_settled(plan, records, lambda _n: True)
  assert fd.calls == []
  # The pod's interface is gone: its record is stale, a full pass
  # removes it.
  assert not rec.endpoints_settled(plan, records, lambda _n: False)
  fd.endpoints.clear()
  assert not rec.endpoints_settled(plan, records, lambda _n: True)

# -- the identity numbering, watched -------------------------------------------

def _key(app):
  return model.IdentityKey("x", (("app", app),), (), ())

def test_store_touch_counts_and_wakes_the_loop():
  s = agent_mod.Store()
  g = s.generation
  s.touch()
  assert s.generation == g + 1 and s.changed.is_set()

def test_the_watch_keeps_the_numbering_and_never_goes_back():
  a = ids.ClusterAllocator(FakeStore())
  assert not a.watched
  assert a.observe({ids.digest(_key("a")): "256", "next": "257"}, "10")
  assert a.watched
  assert a.number(_key("a")) == 256
  # The same map again (the event of this node's own write): no change.
  assert not a.observe({ids.digest(_key("a")): "256", "next": "257"}, "11")
  # An event older than what the node has is ignored.
  assert not a.observe({}, "9")
  assert a.number(_key("a")) == 256
  # The ConfigMap deleted: nothing numbered.
  assert a.observe({}, None)
  assert a.number(_key("a")) is None

def test_a_write_after_the_watch_is_against_its_version():
  store = FakeStore()
  a = ids.ClusterAllocator(store)
  b = ids.ClusterAllocator(store)
  b.refresh()
  b.prepare([_key("b")])
  # `a` never read the map: the watch told it.
  assert a.observe(*store.read())
  a.prepare([_key("a")])
  assert store.writes == 2
  assert a.number(_key("b")) == 256 and a.number(_key("a")) == 257

def test_a_refresh_older_than_the_watch_does_not_undo_it():
  store = FakeStore()
  a = ids.ClusterAllocator(store)
  a.observe({"x": "1"}, "5")
  store.data, store.rv = {}, "4"
  a.refresh()
  assert a._state() == ({"x": "1"}, "5")

def test_a_watched_numbering_is_not_read_on_a_timer(agent_pass):  # noqa: F811
  a, _rec, _compiled, clock, _events = agent_pass
  store = FakeStore()
  a.allocator = ids.ClusterAllocator(store)
  reads = []
  real = store.read

  def counting():
    reads.append(1)
    return real()
  store.read = counting
  c = synthetic(5)
  a.once(c)
  # Not yet watched: read once, as before.
  assert len(reads) == 2
  a.allocator.observe(*real())
  reads.clear()
  for t in (100.0, 200.0, 300.0):
    clock[0] = t
    set_endpoints(c, 1, (f"10.244.1.{int(t) // 100}",))
    a.once(c)
  assert reads == []

def test_the_sink_feeds_the_allocator_and_wakes_the_loop_on_a_change():
  alloc = ids.ClusterAllocator(FakeStore())
  store = agent_mod.Store()
  sink = agent_mod.identity_sink(alloc, store)
  cm = {"metadata": {"name": "f-identities", "resourceVersion": "7"},
        "data": {"next": "257", ids.digest(_key("a")): "256"}}
  sink(("sync", agent_mod.IDENTITIES, [cm]))
  assert alloc.number(_key("a")) == 256
  assert store.changed.is_set()
  g = store.generation
  store.changed.clear()
  sink(("MODIFIED", agent_mod.IDENTITIES,
        dict(cm, metadata={"name": "f-identities", "resourceVersion": "8"})))
  assert store.generation == g and not store.changed.is_set()
  sink(("DELETED", agent_mod.IDENTITIES, cm))
  assert alloc.number(_key("a")) is None and store.changed.is_set()
  sink(("sync", agent_mod.IDENTITIES, []))
  assert alloc.number(_key("a")) is None

def test_the_informer_watches_the_one_configmap_by_name():
  inf = agent_mod.identity_informer(object(), "kube-system",
                                    ids.ClusterAllocator(FakeStore()),
                                    agent_mod.Store())
  assert inf.path == "/api/v1/namespaces/kube-system/configmaps"
  assert inf.field_selector == "metadata.name=f-identities"
  assert inf.kind == agent_mod.IDENTITIES
  assert inf._params(watch="1")["fieldSelector"] == (
    "metadata.name=f-identities")

def test_the_watch_and_a_pass_do_not_tear_the_numbering():
  """observe() on the informer's thread while prepare() writes on the
  loop's: every write is against a (data, version) pair that belong
  together, so no number is given twice."""
  store = FakeStore()
  a = ids.ClusterAllocator(store)
  stop = threading.Event()

  def watch():
    while not stop.is_set():
      a.observe(*store.read())
  t = threading.Thread(target=watch)
  t.start()
  try:
    for i in range(200):
      a.prepare([_key(f"k{i}")])
  finally:
    stop.set()
    t.join()
  numbers = [v for k, v in store.data.items() if k != "next"]
  assert len(numbers) == len(set(numbers)) == 200

# -- events that change nothing the agent reads --------------------------------

def _node(name="n1", ip="172.18.0.2", heartbeat="t0", key="", taints=()):
  return {"metadata": {"name": name, "resourceVersion": heartbeat,
                       "annotations": {model.WG_KEY_ANNOTATION: key}},
          "spec": {"podCIDR": "10.244.1.0/24",
                   "taints": [{"key": t} for t in taints]},
          "status": {"addresses": [{"type": "InternalIP", "address": ip}],
                     "conditions": [{"type": "Ready",
                                     "lastHeartbeatTime": heartbeat}]}}

def test_a_status_heartbeat_is_no_change():
  s = agent_mod.Store()
  s.apply(("ADDED", "nodes", _node()))
  g = s.generation
  first = s.cluster.nodes["n1"]
  s.changed.clear()
  s.apply(("MODIFIED", "nodes", _node(heartbeat="t1")))
  assert s.generation == g and not s.changed.is_set()
  # The object is kept, so a snapshot shares it as before.
  assert s.cluster.nodes["n1"] is first
  assert s.events == 2

@pytest.mark.parametrize("change", [
  {"ip": "172.18.0.9"}, {"key": "k2"}, {"taints": ("t",)}])
def test_what_the_agent_reads_is_a_change(change):
  """Including the fields Node's own == leaves out: a WireGuard key and
  the taints matter to the node's peers and to its CNI configuration."""
  s = agent_mod.Store()
  s.apply(("ADDED", "nodes", _node()))
  g = s.generation
  s.apply(("MODIFIED", "nodes", _node(**change)))
  assert s.generation == g + 1 and s.changed.is_set()

def test_a_relist_of_what_the_store_has_is_no_change():
  s = agent_mod.Store()
  s.apply(("sync", "nodes", [_node("a"), _node("b", "172.18.0.3")]))
  g = s.generation
  a = s.cluster.nodes["a"]
  s.apply(("sync", "nodes", [_node("a", heartbeat="t1"),
                             _node("b", "172.18.0.3", heartbeat="t1")]))
  assert s.generation == g
  s.apply(("sync", "nodes", [_node("a", heartbeat="t2")]))
  assert s.generation == g + 1
  assert list(s.cluster.nodes) == ["a"] and s.cluster.nodes["a"] is a

def test_deleting_what_the_store_has_not_got_is_no_change():
  s = agent_mod.Store()
  s.apply(("DELETED", "nodes", _node("ghost")))
  assert s.generation == 0 and not s.changed.is_set()
  s.apply(("ADDED", "nodes", _node()))
  s.apply(("DELETED", "nodes", _node()))
  assert s.generation == 2

def test_same_compares_every_field_and_the_type():
  n = model.Node("n1", ("172.18.0.2",))
  assert agent_mod.same(n, model.Node("n1", ("172.18.0.2",)))
  # Node's == leaves the key out; `same` does not.
  other = model.Node("n1", ("172.18.0.2",), wg_key="k")
  assert n == other and not agent_mod.same(n, other)
  assert not agent_mod.same(None, n)
  assert not agent_mod.same(model.Namespace("n1"), n)

def test_the_feed_is_made_where_the_node_has_cgroup_v2(tmp_path):
  from f_agent import cgroups  # noqa: PLC0415
  store = agent_mod.Store()
  assert agent_mod.cgroup_feed(str(tmp_path), None, store,
                               moder=lambda _r: cgroups.V1) is None
  (tmp_path / "cgroup.controllers").write_text("cpu\n")
  feed = agent_mod.cgroup_feed(str(tmp_path), None, store)
  assert isinstance(feed, cgroups.Feed) and not feed.started
  # Its wake is a pass.
  feed._wake()
  assert store.changed.is_set()
