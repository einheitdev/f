"""The reconciler against a fake fd and a fake compiler: what is written,
in what order, and when a compile happens."""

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

  def table_batch(self, ops):
    self.calls.append(("batch", [(o["op"], o["table"], tuple(o["entries"]))
                                 for o in ops]))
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

def test_a_policy_change_compiles_and_isolation_only_shrinks_first(env):
  fd, rec, _c, _p, compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(2, policy=False))
  fe = str(translate.translate(cluster(2), alloc,
                               rec.config).pod_idents["web/p0"])
  fd.calls.clear()
  _plan, stats = sync(rec, alloc, cluster(2, policy=True))
  assert stats["compiled"] and len(compiled) == 2
  load = [i for i, c in enumerate(fd.calls) if c[0] == "load"][0]
  before = [c for c in fd.calls[:load] if c[0] == "batch"]
  after = [c for c in fd.calls[load:] if c[0] == "batch"]
  # The pods join iso_in only after the rules that admit them loaded.
  assert not any(t == "iso_in" and fe in e and op == "add"
                 for b in before for op, t, e in b[1])
  assert any(t == "iso_in" and fe in e and op == "add"
             for b in after for op, t, e in b[1])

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

def test_a_refused_compile_or_load_keeps_the_running_policy(env):
  fd, rec, _c, _p, compiled, _tmp = env
  alloc = ids.Allocator()
  sync(rec, alloc, cluster(1, policy=False))
  first = rec.loaded["version"]
  fd.refuse_load = True
  _plan, stats = sync(rec, alloc, cluster(1, policy=True))
  assert not stats["compiled"]
  assert rec.loaded["version"] == first
  # The same text is not retried in a loop.
  n = len(compiled)
  sync(rec, alloc, cluster(1, policy=True))
  assert len(compiled) == n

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

def test_bootstrap_keeps_an_armed_policy_and_restages_one_never_armed(env):
  fd, rec, config, paths, compiled, _tmp = env
  empty = translate.translate(model.Cluster(), ids.Allocator(), config)
  assert rec.bootstrap(empty)
  first = os.readlink(os.path.join(paths.compiled_dir, "current"))
  # fd never armed it (no last-known-good): a fresh name, so fd's guard
  # does not hold a failure outside the bundle against it forever.
  rec.now = lambda: datetime.datetime(2030, 1, 1)
  assert rec.bootstrap(empty)
  second = os.readlink(os.path.join(paths.compiled_dir, "current"))
  assert second != first
  os.symlink(second, os.path.join(paths.compiled_dir, "last-known-good"))
  assert not rec.bootstrap(empty)
  assert len(compiled) == 2
