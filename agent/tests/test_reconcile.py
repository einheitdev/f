"""The reconciler against a fake fd and a fake compiler: what is written,
in what order, and when a compile happens."""

import dataclasses
import datetime
import json
import os

import pytest

from f_agent import identity as ids
from f_agent import model
from f_agent import reconcile
from f_agent import translate

class FakeFd:
  """fd's table, endpoint and load verbs, in memory, every call logged."""

  def __init__(self):
    self.calls = []
    self.tables = {}
    self.endpoints = {}
    self.loaded = None
    self.refuse_load = False
    self.refuse_batch = False

  def table_batch(self, ops):
    self.calls.append(("batch", [(o["op"], o["table"], tuple(o["entries"]))
                                 for o in ops]))
    if self.refuse_batch:
      return {"error": "table pol_in: 262145 entries, max 262144"}
    for o in ops:
      t = self.tables.setdefault(o["table"], {})
      for e in o["entries"]:
        k = e.split("=")[0]
        if o["op"] == "add":
          t[k] = e
        else:
          t.pop(k, None)
    return {"ok": True}

  def load_bundle(self, version):
    self.calls.append(("load", version))
    if self.refuse_load:
      return {"error": "verifier said no"}
    self.loaded = version
    return {"status": "loaded", "version": version}

  def endpoint_list(self):
    return {"endpoints": [dict(v, endpoint=k)
                          for k, v in self.endpoints.items()],
            "zones": ["pods"]}

  def endpoint_attach(self, ifname, ident, zone=None, addrs=None, mac=None):
    self.calls.append(("attach", ifname, ident, addrs is not None))
    row = self.endpoints.setdefault(ifname, {"present": True})
    row["ident"] = ident
    # As fd's endpoint list shows it: the zone named, or the one it had.
    if zone is not None:
      row["zone"] = zone
    if addrs is not None:
      row["addrs"] = addrs
    return {"ok": True}

@pytest.fixture
def env(tmp_path):
  paths = reconcile.Paths(state_dir=str(tmp_path / "agent"),
                          compiled_dir=str(tmp_path / "compiled"),
                          record_dir=str(tmp_path / "cni"))
  config = translate.Config(node_name="n1",
                            table_dir=str(tmp_path / "tables"))
  compiled = []

  def compiler(fwl, source, bundle):
    compiled.append(source)
    os.makedirs(bundle)
    tables = {}
    for line in open(source, encoding="utf-8"):
      if line.startswith("table "):
        name = line.split()[1]
        tables[name] = {"source": f"{config.table_dir}/{name}.txt"}
    with open(os.path.join(bundle, "manifest.json"), "w") as fh:
      json.dump({"version": os.path.basename(bundle), "tables": tables},
                fh)
    current = os.path.join(paths.compiled_dir, "current")
    if os.path.lexists(current):
      os.unlink(current)
    os.symlink(os.path.basename(bundle), current)

  fd = FakeFd()
  rec = reconcile.Reconciler(fd, config, paths, compiler=compiler)
  return fd, rec, config, paths, compiled, tmp_path

def cluster(n=2, labels=None, policy=True):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  c.namespaces["web"] = model.Namespace(
    "web", {"kubernetes.io/metadata.name": "web"})
  for i in range(n):
    c.pods[f"web/p{i}"] = model.Pod("web", f"p{i}",
                                    labels=labels or {"app": "fe"},
                                    ip=f"10.244.1.{10 + i}", node="n1",
                                    phase="Running")
  if policy:
    c.policies["web/fe"] = model.Policy("web", "fe", {
      "podSelector": {"matchLabels": {"app": "fe"}},
      "ingress": [{"from": [{"podSelector": {"matchLabels":
                                             {"app": "fe"}}}]}]})
  return c

def sync(rec, alloc, c, records=None, links=None):
  plan = translate.translate(c, alloc, rec.config)
  links = links if links is not None else set((records or {}).keys())
  return plan, rec.sync(plan, records or {}, lambda n: n in links)

def test_first_sync_compiles_once_with_tables_prefilled(env):
  fd, rec, config, _paths, compiled, _tmp = env
  plan, stats = sync(rec, ids.Allocator(), cluster())
  assert stats["compiled"] and len(compiled) == 1
  assert fd.calls[0][0] == "load"
  # The new tables were written to their files before the load, full.
  with open(f"{config.table_dir}/ipcache.txt", encoding="utf-8") as fh:
    body = fh.read()
  assert "10.244.1.10/32" in body
  # Nothing left to write after the load.
  assert not [c for c in fd.calls if c[0] == "batch"]

def test_churn_is_table_writes_and_no_compile(env):
  fd, rec, _config, _paths, compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(2))
  fd.calls.clear()
  _plan, stats = sync(rec, alloc, cluster(6))
  assert not stats["compiled"] and len(compiled) == 1
  batches = [c for c in fd.calls if c[0] == "batch"]
  assert len(batches) == 1
  ((op, table, entries),) = batches[0][1]
  assert (op, table) == ("add", "ipcache") and len(entries) == 4
  fd.calls.clear()
  sync(rec, alloc, cluster(1))
  batches = [c for c in fd.calls if c[0] == "batch"]
  assert batches[0][1][0][:2] == ("del", "ipcache")
  assert len(compiled) == 1

def test_a_new_identity_enters_selectors_before_the_ipcache(env):
  fd, rec, _c, _p, _compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(1))
  fd.calls.clear()
  c = cluster(1)
  c.pods["web/new"] = model.Pod("web", "new", labels={"app": "fe",
                                                      "v": "2"},
                                ip="10.244.1.50", node="n1",
                                phase="Running")
  sync(rec, alloc, c)
  (batch,) = [x for x in fd.calls if x[0] == "batch"]
  tables = [t for _op, t, _e in batch[1]]
  assert tables.index("ipcache") == len(tables) - 1
  assert "iso_in" in tables

def test_removal_leaves_the_ipcache_first(env):
  fd, rec, _c, _p, _compiled, _tmp = env
  alloc = ids.Allocator()
  c = cluster(1)
  c.pods["web/old"] = model.Pod("web", "old", labels={"app": "fe", "v": "1"},
                                ip="10.244.1.60", node="n1", phase="Running")
  sync(rec, alloc, c)
  fd.calls.clear()
  sync(rec, alloc, cluster(1))
  (batch,) = [x for x in fd.calls if x[0] == "batch"]
  assert batch[1][0][:2] == ("del", "ipcache")
  assert all(op == "del" for op, _t, _e in batch[1])

def test_a_policy_change_is_tables_admissions_before_isolation(env):
  fd, rec, _c, _p, compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(2, policy=False))
  fe = str(translate.translate(cluster(2), alloc,
                               rec.config).pod_idents["web/p0"])
  fd.calls.clear()
  _plan, stats = sync(rec, alloc, cluster(2, policy=True))
  assert not stats["compiled"] and len(compiled) == 1
  assert stats["in_force"]
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  tables = [t for _op, t, _e in batch[1]]
  # What the policy admits lands before the isolation that needs it.
  assert tables.index("pol_in") < tables.index("iso_in")
  assert any(t == "iso_in" and fe in e for _op, t, e in batch[1])
  assert any(t == "pol_in" and f"{fe}/{fe}/any" in e
             for _op, t, e in batch[1])
  # And leaves after it.
  fd.calls.clear()
  sync(rec, alloc, cluster(2, policy=False))
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  tables = [t for _op, t, _e in batch[1]]
  assert tables.index("iso_in") < tables.index("pol_in")

def test_records_relabel_init_and_reattach_after_an_fd_restart(env):
  fd, rec, _c, paths, _compiled, _tmp = env
  alloc = ids.Allocator()
  records = {"fabc": {"hostInterface": "fabc", "address": "10.244.1.10",
                      "mac": "02:00:00:00:00:02", "namespace": "web",
                      "pod": "p0"}}
  fd.endpoints["fabc"] = {"present": True, "ident": ids.INIT,
                          "addrs": ["10.244.1.10"]}
  plan, stats = sync(rec, alloc, cluster(1), records)
  want = plan.pod_idents["web/p0"]
  assert ("attach", "fabc", want, False) in fd.calls
  assert fd.endpoints["fabc"]["ident"] == want
  # fd restarted and lost its endpoints: re-attached, addresses included.
  fd.endpoints.clear()
  fd.calls.clear()
  sync(rec, alloc, cluster(1), records)
  assert ("attach", "fabc", want, True) in fd.calls
  # Nothing to do the next time.
  fd.calls.clear()
  sync(rec, alloc, cluster(1), records)
  assert not [c for c in fd.calls if c[0] == "attach"]

def test_a_record_whose_veth_is_gone_is_removed(env):
  fd, rec, _c, paths, _compiled, _tmp = env
  os.makedirs(paths.record_dir)
  path = os.path.join(paths.record_dir, "fgone.json")
  with open(path, "w") as fh:
    json.dump({"hostInterface": "fgone", "address": "10.244.1.99",
               "mac": "02:00:00:00:00:09"}, fh)
  records = reconcile.read_records(paths.record_dir)
  sync(rec, ids.Allocator(), cluster(1), records, links=set())
  assert not os.path.exists(path)
  assert not [c for c in fd.calls if c[0] == "attach"]

def with_block(c):
  """`c` with a NetworkPolicy naming the cluster's first ipBlock: a text
  change that adds a table (the cidrcache)."""
  c.policies["web/blk"] = model.Policy("web", "blk", {
    "podSelector": {}, "ingress": [{"from": [
      {"ipBlock": {"cidr": "192.0.2.0/24"}}]}]})
  return c

def test_a_refused_compile_or_load_keeps_the_running_policy(env):
  fd, rec, _c, _p, compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(1, policy=False))
  first = rec.loaded["version"]
  fd.refuse_load = True
  # A text change with a new table the running program lacks.
  _plan, stats = sync(rec, alloc, with_block(cluster(1)))
  assert not stats["compiled"]
  assert rec.loaded["version"] == first
  assert not stats["in_force"]
  assert stats["stale_reason"] == ("load_failed", "verifier said no")
  # The same text is not retried in a loop, and stays stale.
  n = len(compiled)
  _plan, stats = sync(rec, alloc, with_block(cluster(1)))
  assert len(compiled) == n and not stats["in_force"]
  # A text change that adds no table leaves the policy whole: the tables
  # are written, and in force, whatever fd thinks of the text.
  rec.config.drop_events = 5
  _plan, stats = sync(rec, alloc, cluster(1, policy=True))
  assert not stats["compiled"] and stats["in_force"]
  # The ipBlock in a text that loads ends it.
  fd.refuse_load = False
  _plan, stats = sync(rec, alloc, with_block(cluster(1)))
  assert stats["compiled"] and stats["in_force"]
  assert stats["stale_reason"] is None

def test_a_refused_compile_says_why(env):
  _fd, rec, _c, _p, _compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(1))

  def refuse(fwl, source, bundle):
    raise reconcile.CompileError("rule 3 is too large")
  rec.compiler = refuse
  _plan, stats = sync(rec, alloc, with_block(cluster(1)))
  assert not stats["in_force"]
  assert stats["stale_reason"] == ("compile_failed", "rule 3 is too large")

def test_isolation_only_shrinks_under_a_program_without_the_plans_tables(
    env):
  fd, rec, _c, _p, _compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(2, policy=False))
  fd.refuse_load = True
  plan = translate.translate(cluster(2, policy=True), alloc, rec.config)
  # A plan with a table the running program does not have, whose text
  # fd refuses: the running program cannot express its admissions.
  plan.text += "\n# another table\n"
  plan.tables["pol_more"] = set()
  plan.roles["pol_more"] = "policy"
  fe = str(plan.pod_idents["web/p0"])
  fd.calls.clear()
  stats = rec.sync(plan, {}, lambda n: False)
  assert not stats["in_force"]
  added = [(t, e) for c in fd.calls if c[0] == "batch"
           for op, t, e in c[1] if op == "add"]
  assert not any(t == "iso_in" and fe in e for t, e in added)
  # The admissions are written all the same: they only admit.
  assert any(t == "pol_in" for t, _e in added)

def test_a_refused_table_batch_raises_and_writes_nothing(env):
  fd, rec, _c, _p, _compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(2, policy=False))
  have = {k: dict(v) for k, v in rec.have.items()}
  fd.refuse_batch = True
  with pytest.raises(reconcile.TableWriteError):
    sync(rec, alloc, cluster(2, policy=True))
  assert rec.have == have

def test_a_restarted_agent_adopts_and_writes_nothing(env):
  fd, rec, config, paths, compiled, _tmp = env
  alloc_path = os.path.join(paths.state_dir, "ids.json")
  alloc = ids.Allocator(alloc_path)
  sync(rec, alloc, cluster(3))
  alloc.save()
  # What fd wrote to the files is what the agent pre-filled; simulate
  # fd having taken the runtime writes into them (it writes through).
  again = reconcile.Reconciler(fd, config, paths, compiler=rec.compiler)
  again.adopt()
  assert again.loaded["version"] == rec.loaded["version"]
  fd.calls.clear()
  _plan, stats = sync(again, ids.Allocator(alloc_path), cluster(3))
  assert not stats["compiled"] and stats["entries"] == 0
  assert len(compiled) == 1

def test_table_files_read_both_forms(tmp_path):
  p = tmp_path / "t.txt"
  p.write_text("# header\n10.0.0.1/32 300\n10.0.0.0/8=400\n")
  assert reconcile.read_table_file(str(p), "ipcache") == {
    "10.0.0.1/32": 300, "10.0.0.0/8": 400}
  q = tmp_path / "s.txt"
  q.write_text("# header\n256\n0x101\n")
  assert reconcile.read_table_file(str(q), "selector") == {
    "256": None, "257": None}
  r = tmp_path / "p.txt"
  r.write_text("# header\n5/300/tcp/80\n5/4294967295/6/0-65535\n"
               "0x10/7/17/8080-8087\n5/300/udp/53-53\n5/*/any\n")
  assert reconcile.read_table_file(str(r), "policy") == {
    "5/300/tcp/80": None, "5/*/tcp": None, "16/7/udp/8080-8087": None,
    "5/300/udp/53": None, "5/*/any": None}

def _attempt(paths, version, attempts=1):
  """fd's bundle guard began to start `version` and never armed it."""
  with open(os.path.join(paths.compiled_dir, reconcile.ATTEMPT_RECORD),
            "w", encoding="utf-8") as fh:
    json.dump({"version": version, "attempts": attempts, "first_s": 1,
               "last_s": 1, "last_error": ""}, fh)

def test_bootstrap_keeps_an_armed_policy_and_restages_one_never_armed(env):
  fd, rec, config, paths, compiled, _tmp = env
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  assert rec.bootstrap(empty)
  first = os.readlink(os.path.join(paths.compiled_dir, "current"))
  # Not started yet: kept, fd starts it.
  assert not rec.bootstrap(empty)
  # fd failed to start it (its attempt record names it): a fresh name,
  # so fd's guard does not hold a failure outside the bundle against it
  # forever.
  _attempt(paths, first)
  rec.now = lambda: datetime.datetime(2030, 1, 1)
  assert rec.bootstrap(empty)
  second = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert second != first
  os.symlink(second, os.path.join(paths.compiled_dir, "last-known-good"))
  assert not rec.bootstrap(empty)
  # Armed is armed, even with a record of an attempt left behind.
  _attempt(paths, second)
  assert not rec.bootstrap(empty)
  assert len(compiled) == 2
  # Until fd's guard quarantines it: a cause outside the bundle (Cilium's
  # socket load balancer, cleaned up since) must not hold it for good.
  _attempt(paths, second, attempts=reconcile.GUARD_ATTEMPTS)
  rec.now = lambda: datetime.datetime(2031, 1, 1)
  assert rec.bootstrap(empty)
  assert os.readlink(os.path.join(paths.compiled_dir, "current")) != second
  assert len(compiled) == 3

def test_bootstrap_keeps_a_policy_loaded_at_runtime(env):
  # The upgrade from 0.8.2 (the 0.9.0 release check): fd moved
  # last-known-good only at a cold boot, so it names the bootstrap's
  # bundle while `current` is the one the agent loaded later. That one
  # ran; staging the empty policy over it booted the node on empty
  # tables and broke pods' connections across nodes.
  fd, rec, config, paths, compiled, _tmp = env
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  assert rec.bootstrap(empty)
  boot = os.readlink(os.path.join(paths.compiled_dir, "current"))
  os.symlink(boot, os.path.join(paths.compiled_dir, "last-known-good"))
  # The first ipBlock changes the policy's text: a compile, loaded.
  c = cluster(n=1, policy=False)
  c.policies["web/out"] = model.Policy("web", "out", {
    "podSelector": {}, "egress": [{"to": [
      {"ipBlock": {"cidr": "198.51.100.0/24"}}]}]})
  rec.now = lambda: datetime.datetime(2030, 1, 1)
  plan = translate.translate(c, ids.Allocator(), config)
  assert rec.sync(plan, {}, lambda _n: True)["compiled"]
  loaded = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert loaded != boot
  tables = {n: open(os.path.join(config.table_dir, f"{n}.txt"),
                    encoding="utf-8").read() for n in plan.tables}
  fresh = reconcile.Reconciler(fd, config, paths, compiler=rec.compiler)
  assert not fresh.bootstrap(empty)
  assert os.readlink(os.path.join(paths.compiled_dir, "current")) == loaded
  assert {n: open(os.path.join(config.table_dir, f"{n}.txt"),
                  encoding="utf-8").read() for n in plan.tables} == tables

def test_bootstrap_restages_a_policy_by_name_once_layer7_is_off(env):
  # helm upgrade with l7.enabled false while an FQDNPolicy's tls was in
  # force (docs/conformance.md, "0.18.0-dev with L7 on"): `current` held
  # connections for f-l7, fd with Layer 7 off refused it at every start
  # without counting a failed start, and the new f pod crash-looped.
  fd, rec, config, paths, compiled, _tmp = env
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  assert rec.bootstrap(empty)
  first = os.readlink(os.path.join(paths.compiled_dir, "current"))
  os.symlink(first, os.path.join(paths.compiled_dir, "last-known-good"))
  open(os.path.join(paths.compiled_dir, first, "l7.json"), "w").close()
  layer7 = dataclasses.replace(config, l7=True)
  with_l7 = reconcile.Reconciler(fd, layer7, paths, compiler=rec.compiler)
  # Layer 7 on: kept, armed and not failed.
  assert not with_l7.bootstrap(empty)
  assert os.readlink(os.path.join(paths.compiled_dir, "current")) == first
  # Layer 7 off: restaged under a new name, which holds nothing.
  rec.now = lambda: datetime.datetime(2030, 1, 1)
  assert rec.bootstrap(empty)
  second = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert second != first
  assert not reconcile.bundle_holds(
    os.path.join(paths.compiled_dir, second))
  assert not rec.bootstrap(empty)
  assert len(compiled) == 2

def _holding(rec, config, paths):
  """`current` an armed bundle that holds connections for f-l7, on a
  node whose Layer 7 is now off; its version."""
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  assert rec.bootstrap(empty)
  first = os.readlink(os.path.join(paths.compiled_dir, "current"))
  os.symlink(first, os.path.join(paths.compiled_dir, "last-known-good"))
  open(os.path.join(paths.compiled_dir, first, "l7.json"), "w").close()
  rec.now = lambda: datetime.datetime(2030, 1, 1)
  return first

def _loaded(paths):
  with open(os.path.join(paths.state_dir, "loaded.json"),
            encoding="utf-8") as fh:
    return json.load(fh)

def test_bootstrap_restages_the_clusters_policy_once_layer7_is_off(env):
  # The window docs/conformance.md measured ("0.18.0-dev with L7 on"):
  # the empty policy in place of one that held connections left the
  # node's pods without their NetworkPolicies and their connections to
  # other nodes until the agent's first pass. The cluster's own policy,
  # as the agent translates it, is staged instead, its tables full.
  fd, rec, config, paths, compiled, _tmp = env
  first = _holding(rec, config, paths)
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  want = translate.translate(cluster(), ids.Allocator(), config)
  asked = []

  def listed():
    asked.append(1)
    return want
  assert rec.bootstrap(empty, cluster=listed)
  assert asked == [1]
  second = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert second != first
  assert open(compiled[-1], encoding="utf-8").read() == want.text
  # NetworkPolicies are tables, not text: what the empty policy lacks.
  assert any(want.tables[n] for n in want.tables)
  for n in want.tables:
    assert reconcile.read_table_file(
      os.path.join(config.table_dir, f"{n}.txt"), want.roles[n]) == (
        reconcile._desired(want, n))
  assert _loaded(paths)["staged"] == "cluster"
  # The agent adopts it: same text, its first pass compiles nothing.
  agent_rec = reconcile.Reconciler(fd, config, paths, compiler=rec.compiler)
  agent_rec.adopt()
  assert agent_rec.loaded["text_hash"] == want.text_hash
  stats = agent_rec.sync(want, {}, lambda _n: True)
  assert not stats["compiled"] and stats["in_force"]
  assert len(compiled) == 2

def test_bootstrap_falls_back_to_the_empty_policy_without_the_api(env):
  _fd, rec, config, paths, _compiled, _tmp = env
  first = _holding(rec, config, paths)
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)

  def unreachable():
    raise TimeoutError("no answer within 10 s")
  assert rec.bootstrap(empty, cluster=unreachable)
  second = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert second != first
  assert _loaded(paths)["staged"] == "empty"
  assert not reconcile.bundle_holds(
    os.path.join(paths.compiled_dir, second))

def test_bootstrap_falls_back_when_fwl_refuses_the_clusters_policy(env):
  _fd, rec, config, paths, _compiled, _tmp = env
  _holding(rec, config, paths)
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  want = translate.translate(cluster(), ids.Allocator(), config)
  inner = rec.compiler
  calls = []

  def picky(fwl, source, bundle):
    calls.append(source)
    if len(calls) == 1:
      raise reconcile.CompileError("no")
    inner(fwl, source, bundle)
  rec.compiler = picky
  assert rec.bootstrap(empty, cluster=lambda: want)
  assert len(calls) == 2
  assert _loaded(paths)["staged"] == "empty"

def test_bootstrap_falls_back_when_the_clusters_policy_still_holds(env):
  _fd, rec, config, paths, _compiled, _tmp = env
  _holding(rec, config, paths)
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  want = translate.translate(cluster(), ids.Allocator(), config)
  inner = rec.compiler
  calls = []

  def holding(fwl, source, bundle):
    calls.append(source)
    inner(fwl, source, bundle)
    if len(calls) == 1:
      open(os.path.join(bundle, "l7.json"), "w").close()
  rec.compiler = holding
  assert rec.bootstrap(empty, cluster=lambda: want)
  assert len(calls) == 2
  current = os.path.join(paths.compiled_dir, "current")
  assert not reconcile.bundle_holds(current)
  assert _loaded(paths)["staged"] == "empty"

def test_bootstrap_lists_nothing_on_a_new_node(env):
  # A brand-new node has no pods to protect: the empty policy, and no
  # wait for the API.
  _fd, rec, config, paths, _compiled, _tmp = env
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)

  def listed():
    raise AssertionError("a new node listed the cluster")
  assert rec.bootstrap(empty, cluster=listed)
  assert _loaded(paths)["staged"] == "empty"
  # Nor when the agent's bundle is kept.
  assert not rec.bootstrap(empty, cluster=listed)

def test_bootstrap_restages_the_clusters_policy_fd_failed_to_start(env):
  # fd failed to start `current` (no bpffs yet): the cluster's policy
  # under a new name. If fd fails to start that one too and never ran
  # it, the cause may be its text: the empty policy, which every fd
  # starts, and the agent's first pass.
  _fd, rec, config, paths, _compiled, _tmp = env
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  assert rec.bootstrap(empty)
  first = os.readlink(os.path.join(paths.compiled_dir, "current"))
  _attempt(paths, first)
  want = translate.translate(cluster(), ids.Allocator(), config)
  rec.now = lambda: datetime.datetime(2030, 1, 1)
  assert rec.bootstrap(empty, cluster=lambda: want)
  second = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert _loaded(paths)["staged"] == "cluster"
  _attempt(paths, second)

  def listed():
    raise AssertionError("listed again for a policy fd never ran")
  rec.now = lambda: datetime.datetime(2031, 1, 1)
  assert rec.bootstrap(empty, cluster=listed)
  third = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert third != second
  assert _loaded(paths)["staged"] == "empty"
  # A bundle fd ran once and has since quarantined: the cluster's again.
  os.symlink(third, os.path.join(paths.compiled_dir, "last-known-good"))
  _attempt(paths, third, attempts=reconcile.GUARD_ATTEMPTS)
  rec.now = lambda: datetime.datetime(2032, 1, 1)
  assert rec.bootstrap(empty, cluster=lambda: want)
  assert _loaded(paths)["staged"] == "cluster"

def test_bootstrap_never_reuses_the_name_it_replaces(env):
  _fd, rec, config, paths, _compiled, _tmp = env
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  rec.now = lambda: datetime.datetime(2030, 1, 1)
  assert rec.bootstrap(empty)
  first = os.readlink(os.path.join(paths.compiled_dir, "current"))
  _attempt(paths, first)
  assert rec.bootstrap(empty)
  assert os.readlink(os.path.join(paths.compiled_dir, "current")) != first

def test_bundle_holds_reads_the_l7_ruleset(tmp_path):
  assert not reconcile.bundle_holds(str(tmp_path))
  (tmp_path / "l7.json").write_text("{}")
  assert reconcile.bundle_holds(str(tmp_path))

def test_failed_start_reads_only_a_record_naming_the_version(tmp_path):
  d = str(tmp_path)
  assert not reconcile.failed_start(d, "v1")
  (tmp_path / reconcile.ATTEMPT_RECORD).write_text('{"version": "v1"}')
  assert reconcile.failed_start(d, "v1")
  assert not reconcile.failed_start(d, "v2")
  (tmp_path / reconcile.ATTEMPT_RECORD).write_text("not json")
  assert not reconcile.failed_start(d, "v1")
  (tmp_path / reconcile.ATTEMPT_RECORD).write_text("[1]")
  assert not reconcile.failed_start(d, "v1")

def test_start_attempts_counts_the_records_attempts(tmp_path):
  d = str(tmp_path)
  assert reconcile.start_attempts(d, "v1") == 0
  (tmp_path / reconcile.ATTEMPT_RECORD).write_text(
    '{"version": "v1", "attempts": 2}')
  assert reconcile.start_attempts(d, "v1") == 2
  assert reconcile.start_attempts(d, "v2") == 0
  # A record without a count is one attempt.
  (tmp_path / reconcile.ATTEMPT_RECORD).write_text('{"version": "v1"}')
  assert reconcile.start_attempts(d, "v1") == 1
  (tmp_path / reconcile.ATTEMPT_RECORD).write_text(
    '{"version": "v1", "attempts": "x"}')
  assert reconcile.start_attempts(d, "v1") == 0

# -- A bundle another fwl compiled --------------------------------------------

def _stamping(compiler, version):
  """`compiler`, its manifest recording fwl `version` as fwl 0.18.2 on
  does (or nothing, for "", as fwl before 0.18.2)."""
  def run(fwl, source, bundle):
    compiler(fwl, source, bundle)
    if version:
      path = os.path.join(bundle, "manifest.json")
      with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
      doc["fwl_version"] = version
      with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
  return run

def _upgraded(env, old, new, compiler=None):
  """A node whose agent with fwl `old` brought fd to the cluster, and
  the agent of the upgrade (fwl `new`) that adopted its bundle."""
  fd, rec, config, paths, compiled, _tmp = env
  first = reconcile.Reconciler(fd, config, paths,
                               compiler=_stamping(rec.compiler, old),
                               fwl_version=lambda: old)
  alloc_path = os.path.join(paths.state_dir, "ids.json")
  alloc = ids.Allocator(alloc_path)
  sync(first, alloc, cluster(3))
  alloc.save()
  again = reconcile.Reconciler(
    fd, config, paths, compiler=compiler or _stamping(rec.compiler, new),
    fwl_version=lambda: new)
  again.adopt()
  fd.calls.clear()
  del compiled[:]
  return again, ids.Allocator(alloc_path), first.loaded["version"]

def test_an_adopted_bundle_of_an_older_fwl_is_compiled_again(env):
  fd, _rec, _config, paths, compiled, _tmp = env
  again, alloc, old = _upgraded(env, "", "0.19.0")
  assert again.loaded["fwl_version"] == ""
  assert again.recompile_due() == ("", "0.19.0")
  _plan, stats = sync(again, alloc, cluster(3))
  # The same text, compiled once more and loaded; nothing else to write.
  assert stats["compiled"] and stats["in_force"]
  assert stats["stale_reason"] is None
  assert len(compiled) == 1
  assert [c for c in fd.calls if c[0] == "load"] == [
    ("load", again.loaded["version"])]
  assert again.loaded["version"] != old
  assert os.path.basename(os.path.realpath(
    os.path.join(paths.compiled_dir, "current"))) == again.loaded["version"]
  facts = again.datapath_facts()
  assert facts["compiled_by"] == facts["fwl"] == "0.19.0"
  assert facts["recompile"] == {"from": "", "to": "0.19.0", "result": "ok",
                                "detail": ""}
  # Once: the next pass of the same cluster compiles nothing.
  fd.calls.clear()
  _plan, stats = sync(again, alloc, cluster(3))
  assert not stats["compiled"] and len(compiled) == 1
  # And an agent restarted on it adopts it as its own fwl's.
  third = reconcile.Reconciler(fd, again.config, paths,
                               compiler=again.compiler,
                               fwl_version=lambda: "0.19.0")
  third.adopt()
  assert third.recompile_due() is None

def test_an_adopted_bundle_of_another_release_is_compiled_again(env):
  _fd, _rec, _config, _paths, compiled, _tmp = env
  again, alloc, _old = _upgraded(env, "0.19.0", "0.19.1")
  assert again.recompile_due() == ("0.19.0", "0.19.1")
  _plan, stats = sync(again, alloc, cluster(3))
  assert stats["compiled"] and len(compiled) == 1

def test_an_adopted_bundle_of_the_same_fwl_is_not_compiled(env):
  fd, _rec, _config, _paths, compiled, _tmp = env
  again, alloc, old = _upgraded(env, "0.19.0", "0.19.0")
  assert again.recompile_due() is None
  _plan, stats = sync(again, alloc, cluster(3))
  assert not stats["compiled"] and not compiled
  assert not [c for c in fd.calls if c[0] == "load"]
  assert again.loaded["version"] == old
  assert again.datapath_facts()["recompile"] is None

def test_an_agent_that_cannot_ask_its_fwl_compiles_nothing_again(env):
  _fd, _rec, _config, _paths, compiled, _tmp = env
  again, alloc, _old = _upgraded(env, "", None)
  assert again.recompile_due() is None
  _plan, stats = sync(again, alloc, cluster(3))
  assert not stats["compiled"] and not compiled

def test_a_failed_recompile_keeps_the_running_bundle(env):
  fd, rec, _config, paths, compiled, _tmp = env

  def refuses(fwl, source, bundle):
    compiled.append(source)
    raise reconcile.CompileError("clang: out of memory")
  again, alloc, old = _upgraded(env, "", "0.19.0", compiler=refuses)
  _plan, stats = sync(again, alloc, cluster(3))
  # The running bundle stays, and runs the cluster's policy as written:
  # it is the same text.
  assert not stats["compiled"] and stats["in_force"]
  assert stats["stale_reason"] is None
  assert again.loaded["version"] == old
  assert again.failure is None and not again.failed
  assert os.path.basename(os.path.realpath(
    os.path.join(paths.compiled_dir, "current"))) == old
  assert not [c for c in fd.calls if c[0] == "load"]
  again_said = again.datapath_facts()["recompile"]
  assert again_said["result"] == "failed"
  assert "compile_failed" in again_said["detail"]
  assert "out of memory" in again_said["detail"]
  # Tried once: the next pass does not compile again.
  _plan, stats = sync(again, alloc, cluster(3))
  assert len(compiled) == 1
  # A change of the text compiles as ever, with this fwl.
  again.compiler = _stamping(rec.compiler, "0.19.0")
  again.config = dataclasses.replace(again.config, masquerade=False)
  _plan, stats = sync(again, alloc, cluster(3))
  assert stats["compiled"] and len(compiled) == 2
  assert again.loaded["fwl_version"] == "0.19.0"

def test_a_recompile_fd_refuses_keeps_the_running_bundle(env):
  fd, _rec, _config, _paths, _compiled, _tmp = env
  again, alloc, old = _upgraded(env, "", "0.19.0")
  fd.refuse_load = True
  _plan, stats = sync(again, alloc, cluster(3))
  assert not stats["compiled"] and stats["in_force"]
  assert again.loaded["version"] == old
  said = again.datapath_facts()["recompile"]
  assert said["result"] == "failed" and "load_failed" in said["detail"]
  # A restarted agent tries again.
  fd.refuse_load = False
  third = reconcile.Reconciler(fd, again.config, again.paths,
                               compiler=again.compiler,
                               fwl_version=lambda: "0.19.0")
  third.adopt()
  _plan, stats = sync(third, alloc, cluster(3))
  assert stats["compiled"]

def test_a_recompile_is_tried_even_when_the_text_was_refused_before(env):
  _fd, _rec, _config, _paths, compiled, _tmp = env
  again, alloc, _old = _upgraded(env, "", "0.19.0")
  plan = translate.translate(cluster(3), alloc, again.config)
  again.failed = [plan.text_hash]
  _plan, stats = sync(again, alloc, cluster(3))
  assert stats["compiled"] and len(compiled) == 1
  assert again.failed == [plan.text_hash]

def test_a_bootstrap_records_its_own_fwl(env):
  _fd, rec, config, paths, _compiled, _tmp = env
  boot = reconcile.Reconciler(None, config, paths,
                              compiler=_stamping(rec.compiler, "0.19.0"),
                              fwl_version=lambda: "0.19.0")
  plan = translate.translate(model.Cluster(), ids.Allocator(), config)
  assert boot.bootstrap(plan)
  assert boot.loaded["fwl_version"] == "0.19.0"
  assert boot.recompile_due() is None

def test_bundle_fwl_version(tmp_path):
  assert reconcile.bundle_fwl_version(str(tmp_path)) is None
  (tmp_path / "manifest.json").write_text('{"version": "0.4"}')
  assert reconcile.bundle_fwl_version(str(tmp_path)) == ""
  (tmp_path / "manifest.json").write_text(
    '{"version": "0.4", "fwl_version": "0.19.0"}')
  assert reconcile.bundle_fwl_version(str(tmp_path)) == "0.19.0"
  (tmp_path / "manifest.json").write_text("[]")
  assert reconcile.bundle_fwl_version(str(tmp_path)) is None

def test_run_fwl_version(tmp_path):
  fwl = tmp_path / "fwl"
  fwl.write_text("#!/bin/sh\necho 0.19.0\n")
  fwl.chmod(0o755)
  assert reconcile.run_fwl_version(str(fwl)) == "0.19.0"
  bad = tmp_path / "bad"
  bad.write_text("#!/bin/sh\nexit 3\n")
  bad.chmod(0o755)
  assert reconcile.run_fwl_version(str(bad)) is None
  assert reconcile.run_fwl_version(str(tmp_path / "none")) is None

def test_a_compiler_handed_in_has_no_release_unless_said(env):
  fd, rec, config, paths, _compiled, _tmp = env
  assert rec.own_fwl() is None
  real = reconcile.Reconciler(fd, config, paths, fwl=str(paths.state_dir))
  assert real.compiler is reconcile.run_fwl
  # The real compiler is asked (here a path that is no fwl: unknown).
  assert real.own_fwl() is None
