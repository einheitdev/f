"""A node that cannot enforce the cluster's NetworkPolicies says so:
the gauge, the Events, the log -- once per state -- and that the agent's
pass drives it from the reconciler's outcome."""

import dataclasses
import json
import logging
import os

import pytest

from f_agent import agent as agent_mod
from f_agent import identity as ids
from f_agent import metrics
from f_agent import model
from f_agent import reconcile
from f_agent import stale
from f_agent import translate

from test_reconcile import FakeFd

def cluster(*names):
  c = model.Cluster()
  for n in names:
    c.policies[f"web/{n}"] = model.Policy("web", n, {
      "podSelector": {"matchLabels": {"app": n}}, "ingress": [{}]})
  return c

def gauge(stats, key):
  return stats._gauges.get((key, ()))

def health():
  posted = []
  stats = metrics.AgentStats()
  h = stale.PolicyHealth(stats, "n1",
                         post=lambda ns, ev: posted.append((ns, ev)),
                         now=lambda: "2026-12-02T00:00:00Z")
  return h, stats, posted

def test_in_force_is_quiet():
  h, stats, posted = health()
  assert h.observe(cluster("a", "b"), True) == []
  assert gauge(stats, "policy_stale") == 0
  assert not posted

def test_stale_names_what_changed_since_the_last_pass_in_force(caplog):
  h, stats, posted = health()
  h.observe(cluster("a", "b"), True)
  c = cluster("a", "c")
  c.policies["web/a"] = dataclasses.replace(
    c.policies["web/a"], spec={"podSelector": {}, "ingress": [{}]})
  with caplog.at_level(logging.ERROR):
    got = h.observe(c, False, "compile_failed", "rule 3 is too large")
  # a changed, c is new, b was deleted and is still enforced.
  assert got == ["web/a", "web/b", "web/c"]
  assert gauge(stats, "policy_stale") == 1
  assert gauge(stats, "policy_stale_policies") == 3
  (line,) = [r.message for r in caplog.records]
  assert "policy STALE on node n1" in line and "fwl refused" in line
  assert "web/c" in line and "rule 3 is too large" in line
  kinds = [(ns, ev["involvedObject"]["kind"], ev["reason"], ev["type"])
           for ns, ev in posted]
  assert kinds == [("default", "Node", "NetworkPolicyStale", "Warning"),
                   ("web", "NetworkPolicy", "NetworkPolicyNotEnforced",
                    "Warning")] + [
                     ("web", "NetworkPolicy", "NetworkPolicyNotEnforced",
                      "Warning")] * 2
  deleted = [ev for _ns, ev in posted
             if ev["involvedObject"].get("name") == "b"]
  assert "deleted and is still enforced" in deleted[0]["message"]
  ev = posted[0][1]
  assert ev["metadata"] == {"generateName": "f-agent-",
                            "namespace": "default"}
  assert ev["source"] == {"component": "f-agent", "host": "n1"}
  # A Node's Events carry its name as uid, as the kubelet's do: `kubectl
  # describe node` asks for that uid.
  assert ev["involvedObject"] == {"apiVersion": "v1", "kind": "Node",
                                  "name": "n1", "uid": "n1"}

def test_a_policys_event_carries_its_uid_for_kubectl_describe():
  # `kubectl describe` selects Events by involvedObject.uid: without it
  # an Event is in `kubectl get events` and never under the object.
  h, _stats, posted = health()
  h.observe(cluster("a"), True)
  c = cluster("a", "b")
  c.policies["web/b"] = dataclasses.replace(c.policies["web/b"],
                                            uid="u-b")
  h.observe(c, False, "load_failed")
  (ev,) = [ev for _ns, ev in posted
           if ev["involvedObject"].get("name") == "b"]
  assert ev["involvedObject"] == {
    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
    "namespace": "web", "name": "b", "uid": "u-b"}

def test_the_models_keep_the_uid_without_comparing_it():
  obj = {"metadata": {"namespace": "web", "name": "a", "uid": "u1"},
         "spec": {"podSelector": {}}}
  p = model.Policy.from_api(obj)
  assert p.uid == "u1"
  # A uid is not policy: the same spec under another object is equal.
  assert p == dataclasses.replace(p, uid="u2")

def test_a_state_is_said_once_and_a_new_one_again(caplog):
  h, _stats, posted = health()
  h.observe(cluster("a"), True)
  with caplog.at_level(logging.ERROR):
    h.observe(cluster("a", "b"), False, "load_failed")
    h.observe(cluster("a", "b"), False, "load_failed")
  assert len(caplog.records) == 1 and len(posted) == 2
  with caplog.at_level(logging.ERROR):
    h.observe(cluster("a", "b", "c"), False, "load_failed")
  assert len(caplog.records) == 2
  # b already had its Event; only the Node's and c's are new.
  assert [ev["involvedObject"].get("name") for _n, ev in posted[2:]] == [
    "n1", "c"]

def test_back_in_force_says_so_and_clears(caplog):
  h, stats, posted = health()
  h.observe(cluster("a"), True)
  h.observe(cluster("a", "b"), False, "tables_refused")
  posted.clear()
  with caplog.at_level(logging.INFO):
    h.observe(cluster("a", "b"), True)
  assert gauge(stats, "policy_stale") == 0
  assert gauge(stats, "policy_stale_policies") == 0
  assert [(ev["reason"], ev["type"]) for _n, ev in posted] == [
    ("NetworkPolicyEnforced", "Normal")]
  assert any("in force again" in r.message for r in caplog.records)
  # The same trouble later is said afresh.
  posted.clear()
  h.observe(cluster("a", "b", "c"), False, "tables_refused")
  assert posted

def test_never_in_force_names_every_policy():
  h, stats, _posted = health()
  assert h.observe(cluster("a", "b"), False, "compile_failed") == [
    "web/a", "web/b"]
  assert gauge(stats, "policy_stale_policies") == 2

def test_many_policies_are_counted_and_some_named(caplog):
  h, stats, posted = health()
  names = [f"p{i:03d}" for i in range(120)]
  with caplog.at_level(logging.ERROR):
    h.observe(cluster(*names), False, "tables_refused")
  assert gauge(stats, "policy_stale_policies") == 120
  assert len(posted) == 1 + stale.MAX_NAMED
  assert "and 70 more" in caplog.records[0].message

def test_an_event_that_cannot_be_posted_fails_nothing(caplog):
  def refuse(_ns, _ev):
    raise OSError("connection refused")
  h = stale.PolicyHealth(metrics.AgentStats(), "n1", post=refuse)
  with caplog.at_level(logging.WARNING):
    h.observe(cluster("a"), False, "compile_failed")
  assert any("cannot post" in r.message for r in caplog.records)

def test_the_poster_posts_to_the_namespace():
  sent = []
  client = type("C", (), {"send": lambda self, *a: sent.append(a)})()
  stale.poster(client)("web", {"kind": "Event"})
  assert sent == [("POST", "/api/v1/namespaces/web/events",
                   {"kind": "Event"})]

def test_the_gauges_are_in_the_catalogue():
  for name in ("f_agent_policy_stale", "f_agent_policy_stale_policies"):
    assert metrics.CATALOGUE[name][0] == metrics.GAUGE

# --- The agent's pass -------------------------------------------------------

class _Args:
  node_name = "n1"
  routes = False
  cni_conf_dir = None

@pytest.fixture
def setup(tmp_path):
  paths = reconcile.Paths(state_dir=str(tmp_path / "agent"),
                          compiled_dir=str(tmp_path / "compiled"),
                          record_dir=str(tmp_path / "cni"))
  config = translate.Config(node_name="n1", masquerade=False,
                            table_dir=str(tmp_path / "tables"))

  def compiler(fwl, source, bundle):
    os.makedirs(bundle)
    tables = {}
    for line in open(source, encoding="utf-8"):
      if line.startswith("table "):
        name = line.split()[1]
        tables[name] = {"source": f"{config.table_dir}/{name}.txt"}
    with open(os.path.join(bundle, "manifest.json"), "w") as fh:
      json.dump({"version": os.path.basename(bundle), "tables": tables},
                fh)

  fd = FakeFd()
  rec = reconcile.Reconciler(fd, config, paths, compiler=compiler)
  args = _Args()
  args.record_dir = paths.record_dir
  args.run_dir = str(tmp_path / "run")
  posted = []
  h = stale.PolicyHealth(rec.stats, "n1",
                         post=lambda ns, ev: posted.append((ns, ev)))
  a = agent_mod.Agent(args, fd, None, rec, ids.Allocator(),
                      ipv6_forwarding=lambda: "on", policy_health=h)
  return a, fd, rec, posted

def _cluster(policy=True):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  c.namespaces["web"] = model.Namespace(
    "web", {"kubernetes.io/metadata.name": "web"})
  c.pods["web/p0"] = model.Pod("web", "p0", labels={"app": "fe"},
                               ip="10.244.1.10", node="n1",
                               phase="Running")
  if policy:
    c.policies["web/fe"] = model.Policy("web", "fe", {
      "podSelector": {"matchLabels": {"app": "fe"}}, "ingress": [{}]})
  return c

def test_a_refused_table_batch_makes_the_node_stale(setup):
  a, fd, rec, posted = setup
  a.once(_cluster(policy=False))
  assert gauge(rec.stats, "policy_stale") == 0
  fd.refuse_batch = True
  with pytest.raises(reconcile.TableWriteError):
    a.once(_cluster())
  assert gauge(rec.stats, "policy_stale") == 1
  assert {ev["reason"] for _n, ev in posted} == {
    "NetworkPolicyStale", "NetworkPolicyNotEnforced"}
  fd.refuse_batch = False
  a.once(_cluster())
  assert gauge(rec.stats, "policy_stale") == 0

def test_a_refused_load_makes_the_node_stale(setup):
  a, fd, rec, posted = setup
  a.once(_cluster())
  fd.refuse_load = True
  c = _cluster()
  # The cluster's first ipBlock: a text with a table fd does not have.
  c.policies["web/blk"] = model.Policy("web", "blk", {
    "podSelector": {}, "ingress": [{"from": [
      {"ipBlock": {"cidr": "192.0.2.0/24"}}]}]})
  a.once(c)
  assert gauge(rec.stats, "policy_stale") == 1
  (node_event,) = [ev for _n, ev in posted
                   if ev["reason"] == "NetworkPolicyStale"]
  assert "fd refused to load" in node_event["message"]

def test_a_changed_set_in_force_is_said_once(caplog):
  h, _stats, _posted = health()
  with caplog.at_level(logging.INFO):
    h.observe(cluster(), True)
    h.observe(cluster("a", "b"), True)
    h.observe(cluster("a", "b"), True)
    h.observe(cluster("a"), True)
  said = [r.message for r in caplog.records
          if r.message.startswith(stale.IN_FORCE)]
  assert said == [f"{stale.IN_FORCE} 2 NetworkPolicies (2 new or changed, "
                  "0 deleted)",
                  f"{stale.IN_FORCE} 1 NetworkPolicies (0 new or changed, "
                  "1 deleted)"]

def test_a_pass_digests_only_the_policies_that_are_new(monkeypatch):
  h, _stats, _posted = health()
  digested = []
  real = stale.spec_digest

  def counting(p):
    digested.append(p.name)
    return real(p)
  monkeypatch.setattr(stale, "spec_digest", counting)
  c = cluster("a", "b")
  h.observe(c, True)
  assert sorted(digested) == ["a", "b"]
  digested.clear()
  h.observe(c, True)
  assert digested == []
  # A changed policy is a new object (an informer replaces it).
  c.policies["web/a"] = model.Policy("web", "a", {
    "podSelector": {}, "ingress": []})
  assert h.observe(c, False, "tables_refused") == ["web/a"]
  assert digested == ["a"]
