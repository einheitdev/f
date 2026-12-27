"""When /status says a FirewallPolicy is in force: once fd runs the
bundle that carries its version, never as the pass takes it.

docs/kubernetes.md, "Checked before it is in force" ("in force" in
`/status` and `kubectl f status`).
"""

import json
import os

from f_agent import agent as agent_mod
from f_agent import firewall
from f_agent import identity as ids
from f_agent import reconcile
from f_agent import status
from f_agent import translate

from test_firewall import cluster, fp
from test_reconcile import FakeFd

def resolve(*policies):
  return firewall.Registry().resolve(cluster(*policies))

def digest(policy):
  return firewall.digest(policy.spec)

# --- firewall.facts ---------------------------------------------------------

def test_without_what_the_bundle_carries_the_resolution_is_said():
  facts = firewall.facts(resolve(fp()))
  assert facts["enforced"] == ["ssh-guard"]
  assert facts["pending"] == [] and facts["refused"] == []

def test_enforced_only_when_the_running_bundle_carries_the_version():
  res = resolve(fp())
  facts = firewall.facts(res, carried={"ssh-guard": digest(fp())},
                         bundle="b1")
  assert facts["enforced"] == ["ssh-guard"] and facts["bundle"] == "b1"
  # A bundle with another version of it, or without it.
  for carried, words in (({"ssh-guard": "0" * 16}, "the previous version"),
                         ({}, "none")):
    facts = firewall.facts(res, carried=carried, loading=True)
    assert facts["enforced"] == []
    assert facts["pending"] == [{"name": "ssh-guard",
                                 "reason": firewall.COMPILING,
                                 "in_force": words, "state": "pending"}]
    assert facts["loading"]

def test_a_version_of_tables_alone_is_pending_while_they_are_written():
  facts = firewall.facts(resolve(fp()), carried={"ssh-guard": "0" * 16},
                         loading=firewall.WRITING)
  assert facts["pending"][0]["reason"] == firewall.WRITING

def test_a_compile_or_load_that_failed_is_said_with_what_is_in_force():
  res = resolve(fp())
  for failure, said in ((("compile_failed", "error: 3:1: no"),
                         "fwl refused the node's policy with it (error: "
                         "3:1: no)"),
                        (("load_failed", "verifier\nsaid no"),
                         "fd refused to load the node's policy with it "
                         "(said no)"),
                        (None, "the node's policy with it is not loaded")):
    facts = firewall.facts(res, carried={"ssh-guard": "0" * 16},
                           failure=failure)
    assert facts["enforced"] == [] and facts["pending"] == []
    assert facts["refused"] == [{"name": "ssh-guard", "reason": said,
                                 "in_force": "the previous version",
                                 "state": "previous"}]
  facts = firewall.facts(res, carried={}, failure=("compile_failed", ""))
  assert facts["refused"][0]["in_force"] == "none"
  assert "loading" not in facts

def test_a_deleted_policy_is_pending_until_the_bundle_without_it():
  carried = {"gone": "1" * 16}
  facts = firewall.facts(resolve(), carried=carried, loading=True)
  assert facts["pending"] == [{"name": "gone", "reason": firewall.REMOVING,
                               "in_force": firewall.WAS_DELETED,
                               "state": "pending"}]
  facts = firewall.facts(resolve(), carried=carried,
                         failure=("load_failed", "no"))
  assert facts["refused"] == [{
    "name": "gone", "in_force": firewall.WAS_DELETED, "state": "previous",
    "reason": "deleted; fd refused to load the node's policy without it "
    "(no)"}]
  # Gone once the running bundle does not carry it.
  facts = firewall.facts(resolve(), carried={})
  assert not facts["pending"] and not facts["refused"]

def test_one_left_out_now_is_in_force_until_the_bundle_without_it():
  res = resolve(fp())
  carried = {"ssh-guard": digest(fp())}
  facts = firewall.facts(res, {"ssh-guard": "no uplink"}, carried=carried,
                         loading=True)
  assert facts["pending"] == [{
    "name": "ssh-guard", "in_force": "the previous version",
    "reason": "no uplink; " + firewall.TAKING_OUT, "state": "pending"}]
  facts = firewall.facts(res, {"ssh-guard": "no uplink"}, carried={})
  assert facts["refused"] == [{"name": "ssh-guard", "reason": "no uplink",
                               "in_force": "none on this node",
                               "state": "skipped"}]

def test_a_version_refused_by_its_check_is_said_as_before():
  reg = firewall.Registry()
  reg.resolve(cluster(fp()))
  res = reg.resolve(cluster(fp(tables={"blocklist": []})))
  facts = firewall.facts(res, carried={"ssh-guard": digest(fp())})
  (row,) = facts["refused"]
  assert row["in_force"] == "the previous version"
  assert row["reason"] == res.status["ssh-guard"].reason

def test_partial_stays_partial_once_carried():
  res = resolve(fp())
  facts = firewall.facts(res, partial={"ssh-guard": "no Layer 7"},
                         carried={"ssh-guard": digest(fp())})
  assert facts["refused"] == [{"name": "ssh-guard", "reason": "no Layer 7",
                               "in_force": "all of it but its rules by "
                               "name", "state": "partial"}]

# --- status: against the bundle fd says runs ---------------------------------

def test_fd_running_another_bundle_takes_enforced_back():
  fact = firewall.facts(resolve(fp()), carried={"ssh-guard": digest(fp())},
                        bundle="agent-b1")
  out = status.firewall_against_fd(fact, "agent-b0")
  assert out["enforced"] == []
  assert out["refused"] == [{
    "name": "ssh-guard", "in_force": "unknown", "state": "unknown",
    "reason": "fd runs the bundle agent-b0, not agent-b1, which the agent "
    "loaded with it"}]
  assert status.firewall_against_fd(fact, "agent-b1") is fact
  # fd says nothing (older), or the agent is loading: as it is.
  assert status.firewall_against_fd(fact, None) is fact
  loading = dict(fact, loading=True)
  assert status.firewall_against_fd(loading, "agent-b0") is loading

class StatusFd:
  """fd's status verb, with the bundle in the packet path."""

  def __init__(self, running):
    self.running = running

  def call(self, op, timeout=None):
    assert op == "status"
    return {"fd_version": "0.19.0", "uptime_s": 1,
            "bundle": {"running": self.running}}

def test_the_document_reads_the_running_bundle_from_fd():
  state = status.NodeState("n1")
  state.set("firewall", firewall.facts(
    resolve(fp()), carried={"ssh-guard": digest(fp())}, bundle="b1"))
  doc = status.document(state, None, StatusFd("b1"))
  assert doc["fd"]["bundle"] == "b1"
  assert doc["firewall"]["enforced"] == ["ssh-guard"]
  doc = status.document(state, None, StatusFd("b0"))
  assert doc["firewall"]["enforced"] == []
  assert any("not in force as written" in p for p in doc["problems"])

def test_pending_is_counted_and_is_no_problem():
  fact = firewall.facts(resolve(fp()), carried={}, loading=True)
  doc = {"fd": {"up": True}, "sync": {"last_ok_age_s": 1},
         "cni": {"configured": True}, "firewall": fact}
  assert status.problems(doc) == []
  assert ("0 FirewallPolicies in force, 1 pending (the node's policy "
          "with it is being loaded)") in status.policy_counts(doc)

# --- The reconciler: what the running bundle carries --------------------------

def make_reconciler(tmp_path, fd=None, on_compile=None):
  paths = reconcile.Paths(state_dir=str(tmp_path / "agent"),
                          compiled_dir=str(tmp_path / "compiled"),
                          record_dir=str(tmp_path / "cni"))
  config = translate.Config(node_name="n1",
                            table_dir=str(tmp_path / "tables"))

  def compiler(_fwl, source, bundle):
    if on_compile is not None:
      on_compile()
    os.makedirs(bundle)
    tables = {}
    for line in open(source, encoding="utf-8"):
      if line.startswith("table "):
        name = line.split()[1]
        tables[name] = {"source": f"{config.table_dir}/{name}.txt"}
    with open(os.path.join(bundle, "manifest.json"), "w") as fh:
      json.dump({"version": os.path.basename(bundle), "tables": tables}, fh)
    current = os.path.join(paths.compiled_dir, "current")
    if os.path.lexists(current):
      os.unlink(current)
    os.symlink(os.path.basename(bundle), current)
  return reconcile.Reconciler(fd or FakeFd(), config, paths,
                              compiler=compiler)

def plan_of(rec, alloc, c, fw=None):
  fw = fw if fw is not None else firewall.Registry().resolve(c)
  return translate.translate(c, alloc, rec.config, firewall=fw.in_force())

def test_the_reconciler_carries_each_bundles_policies(tmp_path):
  rec = make_reconciler(tmp_path)
  alloc = ids.Allocator()
  assert rec.carried() == (None, None)
  p = plan_of(rec, alloc, cluster())
  assert rec.will_load(p)
  rec.sync(p, {}, lambda h: True)
  assert rec.carried() == (rec.loaded["version"], {})
  assert not rec.will_load(p)
  p = plan_of(rec, alloc, cluster(fp()))
  assert rec.will_load(p)
  rec.sync(p, {}, lambda h: True)
  version, have = rec.carried()
  assert have == {"ssh-guard": digest(fp())}
  # Recorded with the bundle, and adopted by the next agent.
  again = make_reconciler(tmp_path)
  again.adopt()
  assert again.carried() == (version, have)
  # A version of its tables alone: no compile, carried once written.
  new = fp(tables={"blocklist": ["198.51.100.0/25"]})
  p = plan_of(rec, alloc, cluster(new))
  assert not rec.will_load(p)
  rec.sync(p, {}, lambda h: True)
  assert rec.carried() == (version, {"ssh-guard": digest(new)})

def test_a_refused_text_keeps_what_the_running_bundle_carries(tmp_path):
  fd = FakeFd()
  rec = make_reconciler(tmp_path, fd)
  alloc = ids.Allocator()
  rec.sync(plan_of(rec, alloc, cluster()), {}, lambda h: True)
  before = rec.carried()
  fd.refuse_load = True
  p = plan_of(rec, alloc, cluster(fp()))
  rec.sync(p, {}, lambda h: True)
  assert rec.carried() == before
  assert rec.failure == ("load_failed", "verifier said no")
  # Not tried again: nothing is about to load.
  assert not rec.will_load(p)

def test_an_adopted_bundle_without_the_record_carries_what_is_unknown(
    tmp_path):
  rec = make_reconciler(tmp_path)
  alloc = ids.Allocator()
  rec.sync(plan_of(rec, alloc, cluster(fp())), {}, lambda h: True)
  path = tmp_path / "agent" / "loaded.json"
  doc = json.loads(path.read_text())
  del doc["firewall"]
  path.write_text(json.dumps(doc))
  again = make_reconciler(tmp_path)
  again.adopt()
  assert again.carried()[1] is None
  # The first pass that writes its tables knows.
  again.sync(plan_of(again, alloc, cluster(fp())), {}, lambda h: True)
  assert again.carried()[1] == {"ssh-guard": digest(fp())}

# --- The agent: /status through a pass ---------------------------------------

class WatchedFd(FakeFd):
  """FakeFd, saying what the agent's /status said when fd was asked to
  load a bundle and when it wrote a table batch."""

  def __init__(self):
    super().__init__()
    self.seen = []
    self.state = None

  def said(self, what):
    if self.state is not None:
      self.seen.append((what, self.state.facts()["firewall"]))

  def load_bundle(self, version):
    self.said("load")
    return super().load_bundle(version)

  def table_batch(self, ops):
    self.said("batch")
    return super().table_batch(ops)

def make_agent(tmp_path):
  fd = WatchedFd()
  seen = []
  rec = make_reconciler(tmp_path, fd, on_compile=lambda: seen.append(
    a.state.facts()["firewall"]))
  args = agent_mod.build_parser().parse_args([
    "--node-name", "n1", "--record-dir", str(tmp_path / "cni"),
    "--state-dir", str(tmp_path / "agent")])
  args.routes = False
  args.cni_conf_dir = ""
  a = agent_mod.Agent(args, fd, None, rec, ids.Allocator())
  fd.state = a.state
  return a, fd, seen

def test_the_agent_says_in_force_only_once_fd_loaded_it(tmp_path):
  a, fd, seen = make_agent(tmp_path)
  a.once(cluster())
  assert a.state.facts()["firewall"]["enforced"] == []
  seen.clear()
  fd.seen.clear()
  a.once(cluster(fp()))
  # While fwl compiled and fd loaded: pending, nothing of it in force.
  (during,) = seen
  assert during["enforced"] == [] and during["loading"]
  assert during["pending"] == [{"name": "ssh-guard",
                                "reason": firewall.COMPILING,
                                "in_force": "none", "state": "pending"}]
  assert [s for w, s in fd.seen if w == "load"] == [during]
  # Once fd answered the load: in force, in the bundle fd runs.
  after = a.state.facts()["firewall"]
  assert after["enforced"] == ["ssh-guard"] and after["pending"] == []
  assert after["bundle"] == fd.loaded and "loading" not in after

def test_the_agent_says_a_deleted_policy_gone_once_fd_loaded_without(
    tmp_path):
  a, _fd, seen = make_agent(tmp_path)
  a.once(cluster(fp()))
  seen.clear()
  a.once(cluster())
  (during,) = seen
  assert during["pending"] == [{"name": "ssh-guard",
                                "reason": firewall.REMOVING,
                                "in_force": firewall.WAS_DELETED,
                                "state": "pending"}]
  after = a.state.facts()["firewall"]
  assert after["pending"] == [] and after["refused"] == []

def test_the_agent_says_a_load_fd_refused_and_what_runs(tmp_path):
  a, fd, _seen = make_agent(tmp_path)
  a.once(cluster())
  fd.refuse_load = True
  a.once(cluster(fp()))
  after = a.state.facts()["firewall"]
  assert after["enforced"] == [] and after["pending"] == []
  assert after["refused"] == [{
    "name": "ssh-guard", "in_force": "none", "state": "refused",
    "reason": "fd refused to load the node's policy with it (verifier "
    "said no)"}]
  # And again at the next pass, which does not try the text again.
  a.once(cluster(fp()))
  assert a.state.facts()["firewall"]["refused"] == after["refused"]

def test_the_agent_says_a_tables_version_in_force_once_written(tmp_path):
  a, fd, seen = make_agent(tmp_path)
  a.once(cluster(fp()))
  seen.clear()
  fd.seen.clear()
  new = fp(tables={"blocklist": ["198.51.100.0/25"]})
  a.once(cluster(new))
  # No compile; while its table was written, pending.
  assert seen == []
  batches = [s for w, s in fd.seen if w == "batch"]
  assert batches and all(
    s["pending"] == [{"name": "ssh-guard", "reason": firewall.WRITING,
                      "in_force": "the previous version",
                      "state": "pending"}] for s in batches)
  assert a.state.facts()["firewall"]["enforced"] == ["ssh-guard"]

def test_a_pass_with_nothing_new_never_says_pending(tmp_path):
  a, fd, _seen = make_agent(tmp_path)
  a.once(cluster(fp()))
  fd.seen.clear()
  a.once(cluster(fp()))
  assert all(s["enforced"] == ["ssh-guard"] and not s["pending"]
             for _w, s in fd.seen)
