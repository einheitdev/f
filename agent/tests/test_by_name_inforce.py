"""When /status says an FQDNPolicy, or a version with rules by name, is
in force: once fd runs the bundle and tables that carry its version,
and f-l7 holds the table generation fd sent it with them.

docs/kubernetes.md, "Checked before it is in force"; the metric of
both, f_agent_firewall_policies and f_agent_fqdn_policies,
docs/observability.md.
"""

import os

from f_agent import agent as agent_mod
from f_agent import firewall
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import metrics
from f_agent import reconcile
from f_agent import status
from f_agent import translate

from test_firewall import cluster as fw_cluster, fp
from test_firewall_l7 import tiktok
from test_firewall_inforce import WatchedFd, make_reconciler
from test_fqdn import cluster, spec, tls_spec

def version(c, key):
  return fqdn.spec_digest(c.fqdn_policies[key])

# --- fqdn.facts --------------------------------------------------------------

def test_without_what_the_bundle_carries_each_one_is_said_in_force():
  c = cluster(spec(["www.example.com"]))
  facts = fqdn.facts(c, None)
  assert facts["policies"] == 1 and facts["enforced"] == ["shop/f0"]
  assert facts["digests"] == {"shop/f0": version(c, "shop/f0")}
  assert facts["pending"] == [] and facts["refused"] == []

def test_an_fqdnpolicy_is_enforced_once_the_bundle_carries_its_version():
  c = cluster(spec(["www.example.com"]))
  have = {"shop/f0": version(c, "shop/f0")}
  facts = fqdn.facts(c, None, carried=have, bundle="b1")
  assert facts["enforced"] == ["shop/f0"] and facts["bundle"] == "b1"
  for carried, words in (({"shop/f0": "0" * 16}, "the previous version"),
                         ({}, "none")):
    facts = fqdn.facts(c, None, carried=carried, loading=True)
    assert facts["enforced"] == [] and facts["digests"] == {}
    assert facts["pending"] == [{"name": "shop/f0",
                                 "reason": firewall.COMPILING,
                                 "in_force": words, "state": "pending"}]
  facts = fqdn.facts(c, None, carried={"shop/f0": "0" * 16},
                     loading=firewall.WRITING)
  assert facts["pending"][0]["reason"] == firewall.WRITING

def test_an_fqdnpolicy_whose_bundle_was_refused_is_refused():
  c = cluster(spec(["www.example.com"]))
  facts = fqdn.facts(c, None, carried={"shop/f0": "0" * 16},
                     failure=("load_failed", "verifier said no"))
  assert facts["refused"] == [{
    "name": "shop/f0", "in_force": "the previous version",
    "state": "previous",
    "reason": "fd refused to load the node's policy with it (verifier "
    "said no)"}]
  facts = fqdn.facts(c, None, carried={},
                     failure=("tables_refused", "table full"))
  assert facts["refused"][0]["state"] == "refused"
  assert facts["refused"][0]["reason"] == (
    "fd refused the node's tables with it (table full)")

def test_a_deleted_fqdnpolicy_is_pending_until_the_bundle_without_it():
  c = cluster()
  facts = fqdn.facts(c, None, carried={"shop/gone": "1" * 16},
                     loading=True)
  assert facts["pending"] == [{"name": "shop/gone",
                               "reason": firewall.REMOVING,
                               "in_force": firewall.WAS_DELETED,
                               "state": "pending"}]
  assert fqdn.facts(c, None, carried={})["pending"] == []

def test_by_name_is_the_tls_part():
  assert fqdn.by_name(fqdn.FQDNPolicy("shop", "a", tls_spec(
    ["www.example.com"], {"requireSNIMatch": True})))
  assert fqdn.by_name(fqdn.FQDNPolicy("shop", "a", tls_spec(
    ["www.example.com"], {"sniSuffices": True})))
  assert not fqdn.by_name(fqdn.FQDNPolicy("shop", "a",
                                          spec(["www.example.com"])))

# --- The reconciler: FQDNPolicies carried with the bundle --------------------

def reconciler(tmp_path, fd=None, on_compile=None):
  rec = make_reconciler(tmp_path, fd, on_compile)
  rec.config = translate.Config(node_name="a", l7=True,
                                table_dir=rec.config.table_dir)
  return rec

def plan_of(rec, alloc, c):
  return translate.translate(c, alloc, rec.config,
                             firewall=firewall.Registry().resolve(c)
                             .in_force())

def test_the_reconciler_carries_each_bundles_fqdnpolicies(tmp_path):
  rec = reconciler(tmp_path)
  alloc = ids.Allocator()
  c = cluster(spec(["www.example.com"]))
  p = plan_of(rec, alloc, c)
  assert p.fqdn == {"shop/f0": version(c, "shop/f0")}
  rec.sync(p, {}, lambda h: True)
  bundle, have = rec.carried("fqdn")
  assert have == p.fqdn
  # The FirewallPolicies' record beside it.
  assert rec.carried("firewall") == (bundle, {})
  again = reconciler(tmp_path)
  again.adopt()
  assert again.carried("fqdn") == (bundle, have)
  # Another name: the tables change, the text not; carried once written.
  c2 = cluster(spec(["api.example.com"]))
  p2 = plan_of(rec, alloc, c2)
  assert p2.text_hash == p.text_hash and not rec.will_load(p2)
  rec.sync(p2, {}, lambda h: True)
  assert rec.carried("fqdn")[1] == {"shop/f0": version(c2, "shop/f0")}

# --- The agent: an FQDNPolicy through a pass ---------------------------------

def make_agent(tmp_path, fd=None):
  fd = fd or WatchedFd()
  seen = []
  rec = reconciler(tmp_path, fd, on_compile=lambda: seen.append(
    a.state.facts()["fqdn"]))
  args = agent_mod.build_parser().parse_args([
    "--node-name", "a", "--record-dir", str(tmp_path / "cni"),
    "--state-dir", str(tmp_path / "agent")])
  args.routes = False
  args.cni_conf_dir = ""
  a = agent_mod.Agent(args, fd, None, rec, ids.Allocator())
  fd.state = a.state
  return a, fd, seen

def test_the_agent_says_an_fqdnpolicy_in_force_only_once_fd_loaded_it(
    tmp_path):
  a, _fd, seen = make_agent(tmp_path)
  a.once(cluster())
  seen.clear()
  c = cluster(spec(["www.example.com"]))
  a.once(c)
  (during,) = seen
  assert during["enforced"] == [] and during["loading"]
  assert during["pending"][0]["name"] == "shop/f0"
  after = a.state.facts()["fqdn"]
  assert after["enforced"] == ["shop/f0"] and after["pending"] == []
  assert after["digests"] == {"shop/f0": version(c, "shop/f0")}

class L7Fd(WatchedFd):
  """WatchedFd with fd's `l7` op: the table generation fd sent f-l7,
  whether more is due, and the one f-l7 holds; `fqdn` facts seen at
  each table batch."""

  def __init__(self, generation=4, held=3, pending=False,
               connected=True):
    super().__init__()
    self.l7 = {"enabled": True, "connected": connected, "state": "up",
               "handoff": {"table_sends": {
                 "generation": generation, "held": held,
                 "pending": pending}}}
    self.asked = 0

  def call(self, op, timeout=None):
    if op == "l7":
      self.asked += 1
      return self.l7
    assert op == "status"
    return {"fd_version": "0.19.0", "uptime_s": 1, "l7": self.l7,
            "bundle": {"running": self.loaded}}

  def said(self, what):
    if self.state is not None:
      self.seen.append((what, self.state.facts()["fqdn"]))

def test_a_tls_name_taken_out_waits_for_f_l7_to_hold_its_tables(tmp_path):
  fd = L7Fd()
  a, fd, _seen = make_agent(tmp_path, fd)
  both = tls_spec(["www.example.com", "api.example.com"],
                  {"requireSNIMatch": True})
  a.once(cluster(both))
  fd.seen.clear()
  one = cluster(tls_spec(["www.example.com"], {"requireSNIMatch": True}))
  # fd has the write in a send still to go: the generation after.
  fd.l7["handoff"]["table_sends"].update(generation=7, held=7,
                                         pending=True)
  a.once(one)
  # While its tables were written: pending; then in force by the
  # bundle, and waiting for f-l7.
  assert any(s["pending"] and s["pending"][0]["reason"] == firewall.WRITING
             for w, s in fd.seen if w == "batch")
  fact = a.state.facts()["fqdn"]
  assert fact["enforced"] == ["shop/f0"]
  assert fact["l7_waits"] == {"shop/f0": 8}
  doc = status.document(a.state, None, fd)
  assert doc["fqdn"]["enforced"] == []
  assert doc["fqdn"]["pending"] == [{
    "name": "shop/f0", "reason": status.L7_TAKING,
    "in_force": status.L7_IN_FORCE, "state": "pending"}]
  assert not doc["problems"] or all("FQDNPolicy" not in p
                                    for p in doc["problems"])
  # f-l7 says it holds it.
  fd.l7["handoff"]["table_sends"].update(generation=8, held=8,
                                         pending=False)
  doc = status.document(a.state, None, fd)
  assert doc["fqdn"]["enforced"] == ["shop/f0"]
  assert doc["fqdn"]["digests"] == {"shop/f0": version(one, "shop/f0")}
  # A pass that changes nothing asks fd nothing more, and keeps the wait.
  asked = fd.asked
  a.once(one)
  assert fd.asked == asked
  assert a.state.facts()["fqdn"]["l7_waits"] == {"shop/f0": 8}

def test_a_policy_without_names_never_waits_for_f_l7(tmp_path):
  fd = L7Fd()
  a, fd, _seen = make_agent(tmp_path, fd)
  a.once(cluster(spec(["www.example.com"])))
  assert fd.asked == 0
  assert "l7_waits" not in a.state.facts()["fqdn"]

def test_f_l7_not_connected_is_not_waited_for(tmp_path):
  fd = L7Fd(connected=False)
  a, fd, _seen = make_agent(tmp_path, fd)
  a.once(cluster(tls_spec(["www.example.com"], {"requireSNIMatch": True})))
  assert fd.asked == 1
  assert "l7_waits" not in a.state.facts()["fqdn"]
  assert status.document(a.state, None, fd)["fqdn"]["enforced"] == [
    "shop/f0"]

def test_a_firewallpolicy_by_name_waits_for_f_l7_too(tmp_path):
  fd = L7Fd(generation=2, held=1)
  rec = make_reconciler(tmp_path, fd)
  rec.config = translate.Config(node_name="n1", l7=True,
                                table_dir=rec.config.table_dir)
  args = agent_mod.build_parser().parse_args([
    "--node-name", "n1", "--record-dir", str(tmp_path / "cni"),
    "--state-dir", str(tmp_path / "agent")])
  args.routes = False
  args.cni_conf_dir = ""
  a = agent_mod.Agent(args, fd, None, rec, ids.Allocator())
  a.once(fw_cluster(tiktok()))
  fact = a.state.facts()["firewall"]
  assert fact["enforced"] == ["no-tiktok"]
  assert fact["l7_waits"] == {"no-tiktok": 2}
  doc = status.document(a.state, None, fd)
  assert doc["firewall"]["enforced"] == []
  assert doc["firewall"]["pending"][0]["reason"] == status.L7_TAKING
  fd.l7["handoff"]["table_sends"]["held"] = 2
  doc = status.document(a.state, None, fd)
  assert doc["firewall"]["enforced"] == ["no-tiktok"]
  # A FirewallPolicy without rules by name waits for nothing.
  a.once(fw_cluster(tiktok(), fp()))
  assert set(a.state.facts()["firewall"]["l7_waits"]) == {"no-tiktok"}

# --- status: f-l7's table generation -----------------------------------------

def l7(generation, held, pending=False, connected=True, state="up",
       enabled=True, refused=None):
  sends = {"generation": generation, "held": held, "pending": pending}
  if refused is not None:
    sends["refused"] = refused
  return {"enabled": enabled, "connected": connected, "state": state,
          "handoff": {"table_sends": sends}}

def refusal(what, generation, held, reason="its tables hold 9 entries, "
            "more than f-l7's --max-table-entries 4"):
  return {"what": what, "generation": generation, "held": held,
          "reason": reason}

def test_the_target_is_the_send_that_carries_the_last_write():
  assert status.l7_target(l7(5, 5)) == 5
  assert status.l7_target(l7(5, 4, pending=True)) == 6
  # Nothing to wait for: off, not connected, or an f-l7 that does not
  # say what it holds.
  assert status.l7_target(l7(5, 5, enabled=False)) is None
  assert status.l7_target(l7(5, 5, connected=False)) is None
  assert status.l7_target(l7(5, None)) is None
  assert status.l7_target(None) is None

def test_f_l7_holds_a_generation_once_it_says_so():
  def holds(doc, gen):
    return status.l7_holds(status.l7_facts(doc), gen)
  assert not holds(l7(6, 5), 6)
  assert holds(l7(6, 6), 6)
  assert holds(l7(9, 7, pending=True), 6)
  # fd started again (its generations from 1): f-l7 holds all it sent.
  assert holds(l7(2, 2), 6)
  assert not holds(l7(2, 1), 6)
  assert not holds(l7(2, 2, pending=True), 6)
  # Not deciding: the zones' fail mode decides (closed: reset).
  assert holds(l7(6, 5, connected=False), 6)
  assert holds(l7(6, 5, state="stale"), 6)
  assert holds(l7(6, 5, enabled=False), 6)
  assert holds(l7(6, None), 6)
  assert status.l7_holds(None, 6)

def test_by_name_against_fd_moves_what_f_l7_lacks_to_pending():
  fact = {"enforced": ["a", "b"], "digests": {"a": "1", "b": "2"},
          "pending": [], "refused": [], "l7_waits": {"a": 6}}
  out = status.by_name_against_fd(fact, status.l7_facts(l7(6, 5)))
  assert out["enforced"] == ["b"] and out["digests"] == {"b": "2"}
  assert [p["name"] for p in out["pending"]] == ["a"]
  assert status.by_name_against_fd(
    fact, status.l7_facts(l7(6, 6))) is fact
  no_waits = dict(fact, l7_waits={})
  assert status.by_name_against_fd(no_waits, None) is no_waits

def test_fd_facts_say_f_l7s_generations():
  got = status.fd_facts_of({"fd_version": "x", "l7": l7(3, 2, True)})
  assert got["l7"] == {"enabled": True, "connected": True, "state": "up",
                       "generation": 3, "pending": True, "held": 2,
                       "refused": None}
  # An fd before the generations: none said.
  old = {"enabled": True, "connected": True, "state": "up",
         "handoff": {"table_sends": {"generation": 3}}}
  assert status.fd_facts_of({"l7": old})["l7"]["held"] is None
  assert "l7" not in status.fd_facts_of({"fd_version": "x"})

# --- The metrics: by state, as /status says it -------------------------------

def test_the_metrics_count_each_state_as_status_says_it():
  state = status.NodeState("n1")
  res = firewall.Registry().resolve(fw_cluster(fp()))
  state.set("firewall", firewall.facts(
    res, carried={"ssh-guard": firewall.digest(fp().spec)}, bundle="b1"))
  c = cluster(spec(["www.example.com"]))
  state.set("fqdn", fqdn.facts(c, None, carried={}, loading=True,
                               bundle="b1"))

  def counts(st):
    return {(s.name, s.labels["state"]): s.value
            for s in status.policy_samples(state, st)}
  got = counts({"bundle": {"running": "b1"}})
  assert got[("f_agent_firewall_policies", "enforced")] == 1
  assert got[("f_agent_firewall_policies", "pending")] == 0
  assert got[("f_agent_fqdn_policies", "pending")] == 1
  assert got[("f_agent_fqdn_policies", "enforced")] == 0
  # fd started again on another bundle: what was in force is unknown.
  got = counts({"bundle": {"running": "b0"}})
  assert got[("f_agent_firewall_policies", "enforced")] == 0
  assert got[("f_agent_firewall_policies", "unknown")] == 1
  # fd did not answer: as the loop said it.
  assert counts(None)[("f_agent_firewall_policies", "enforced")] == 1
  text = metrics.render(status.policy_samples(state, None))
  assert 'f_agent_fqdn_policies{state="pending"} 1' in text
  assert 'f_agent_firewall_policies{state="skipped"} 0' in text

def test_an_older_agents_rows_are_counted_by_their_words():
  fact = {"enforced": [], "pending": [], "refused": [
    {"name": "a", "in_force": "all of it but its rules by name"},
    {"name": "b", "in_force": "none on this node"},
    {"name": "c", "in_force": "the previous version"},
    {"name": "d", "in_force": "none"},
    {"name": "e", "in_force": "unknown"}]}
  got = status.state_counts(fact, "firewall")
  assert got == {"enforced": 0, "pending": 0, "previous": 1, "refused": 1,
                 "skipped": 1, "partial": 1, "unknown": 1}

def test_the_exporter_gives_its_derived_samples_fds_status():
  seen = []

  class Fd:
    def call(self, op, timeout=None):
      if op == "status":
        return {"fd_version": "x", "bundle": {"running": "b1"}}
      return {}

  def derived(st):
    seen.append(st)
    return [metrics.Sample("f_agent_fqdn_policies", 2, state="enforced")]
  ex = metrics.Exporter(Fd(), metrics.AgentStats(), derived=[derived])
  text = ex.text()
  assert seen == [{"fd_version": "x", "bundle": {"running": "b1"}}]
  assert 'f_agent_fqdn_policies{state="enforced"} 2' in text

def test_the_reconciler_records_both_kinds(tmp_path):
  rec = reconciler(tmp_path)
  alloc = ids.Allocator()
  rec.sync(plan_of(rec, alloc, cluster(spec(["www.example.com"]))), {},
           lambda h: True)
  path = os.path.join(str(tmp_path / "agent"), "loaded.json")
  text = open(path, encoding="utf-8").read()
  assert '"fqdn"' in text and '"firewall"' in text
  assert reconcile.VERSIONED == ("firewall", "fqdn")

# --- f-l7 refusing what fd sent it -------------------------------------------

def test_fd_says_what_f_l7_refused_while_it_stands():
  doc = l7(4, 3, refused=refusal("handoff", 4, 3))
  got = status.l7_facts(doc)["refused"]
  assert got == refusal("handoff", 4, 3)
  # Anything else of it is not one.
  for bad in ({"what": "else", "generation": 4, "held": 3},
              {"what": "tables", "generation": "4", "held": 3},
              {"what": "tables", "held": 3}, "handoff", None):
    assert status.l7_facts(l7(4, 3, refused=bad))["refused"] is None

def test_a_refused_handoff_refuses_every_version_with_rules_by_name():
  r = refusal("handoff", 6, 5)
  facts = status.l7_facts(l7(8, 8, refused=r))
  # Whatever f-l7 says it holds since (tables taken with the ruleset
  # before), none of the node's policy's rules by name is in force.
  for gen in (None, 3, 6):
    assert status.l7_refusal(facts, gen) == r
    if gen is not None:
      assert not status.l7_holds(facts, gen)
  # One sent after it (a fixed version on its way): not answered yet.
  assert status.l7_refusal(status.l7_facts(l7(7, 5, refused=r)), 7) is None
  assert not status.l7_holds(status.l7_facts(l7(7, 5, refused=r)), 7)
  # f-l7 not deciding at all: the zones' fail mode, as before.
  assert status.l7_refusal(
    status.l7_facts(l7(6, 5, state="stale", refused=r)), 6) is None

def test_a_refused_table_update_refuses_the_versions_it_carried():
  r = refusal("tables", 6, 4)
  facts = status.l7_facts(l7(6, 4, refused=r))
  # Its writes: after what f-l7 held, up to the one refused.
  assert status.l7_refusal(facts, 5) == r
  assert status.l7_refusal(facts, 6) == r
  assert not status.l7_holds(facts, 6)
  # Before it, or with no generation waited for: in force as they were.
  assert status.l7_refusal(facts, 4) is None
  assert status.l7_holds(facts, 4)
  assert status.l7_refusal(facts, None) is None
  # After it: pending.
  assert status.l7_refusal(facts, 7) is None
  assert not status.l7_holds(facts, 7)

def test_by_name_against_fd_says_the_refusal_and_its_reason():
  fact = {"enforced": ["a", "b", "c"],
          "digests": {"a": "1", "b": "2", "c": "3"},
          "pending": [], "refused": [], "l7_waits": {"a": 6},
          "l7_names": ["a", "b"]}
  r = refusal("handoff", 6, 5)
  out = status.by_name_against_fd(fact,
                                  status.l7_facts(l7(6, 5, refused=r)))
  # c has no rules by name: f-l7 refusing takes nothing of it.
  assert out["enforced"] == ["c"] and out["digests"] == {"c": "3"}
  assert out["pending"] == []
  assert out["refused"] == [
    {"name": n, "reason": "f-l7 refused the node's ruleset and tables "
     "with it (its tables hold 9 entries, more than f-l7's "
     "--max-table-entries 4)",
     "in_force": status.L7_REFUSED_IN_FORCE["handoff"], "state": "refused"}
    for n in ("a", "b")]
  # A table update refused: the version that came with it alone.
  out = status.by_name_against_fd(fact, status.l7_facts(
    l7(6, 5, refused=refusal("tables", 6, 5, "x"))))
  assert out["enforced"] == ["b", "c"]
  assert out["refused"] == [{
    "name": "a", "reason": "f-l7 refused the node's tables with it (x)",
    "in_force": status.L7_IN_FORCE, "state": "refused"}]
  # Taken since: in force.
  assert status.by_name_against_fd(
    fact, status.l7_facts(l7(7, 7))) is fact

def test_the_problems_and_the_metric_say_f_l7s_refusal(tmp_path):
  fd = L7Fd(generation=2, held=1)
  rec = make_reconciler(tmp_path, fd)
  rec.config = translate.Config(node_name="n1", l7=True,
                                table_dir=rec.config.table_dir)
  args = agent_mod.build_parser().parse_args([
    "--node-name", "n1", "--record-dir", str(tmp_path / "cni"),
    "--state-dir", str(tmp_path / "agent")])
  args.routes = False
  args.cni_conf_dir = ""
  posted = []
  from f_agent import l7refusal  # noqa: PLC0415 - the module under test
  said = l7refusal.Refusals("n1", post=lambda ns, ev: posted.append(
    (ns, ev)), now=lambda: "2026-12-29T00:00:00Z")
  a = agent_mod.Agent(args, fd, None, rec, ids.Allocator(),
                      l7_refusals=said)
  a.once(fw_cluster(tiktok()))
  fact = a.state.facts()["firewall"]
  assert fact["l7_names"] == ["no-tiktok"]
  sends = fd.l7["handoff"]["table_sends"]
  sends["refused"] = refusal("handoff", 2, 1)
  doc = status.document(a.state, None, fd)
  assert doc["firewall"]["enforced"] == []
  (row,) = doc["firewall"]["refused"]
  assert row["name"] == "no-tiktok" and row["state"] == "refused"
  assert row["reason"].startswith("f-l7 refused the node's ruleset")
  assert any(p.startswith("f-l7 refused the node's ruleset and tables "
                          "(its tables hold 9 entries")
             for p in doc["problems"])
  assert any(p.startswith("1 FirewallPolicy is not in force as written: "
                          "no-tiktok (f-l7 refused")
             for p in doc["problems"])
  assert not doc["healthy"]
  got = {(s.name, s.labels["state"]): s.value
         for s in status.policy_samples(a.state, fd.call("status"))}
  assert got[("f_agent_firewall_policies", "refused")] == 1
  assert got[("f_agent_firewall_policies", "enforced")] == 0
  # Said once, with an Event on the policy; not again while it stands.
  a.say_l7_refusals()
  a.say_l7_refusals()
  assert len(posted) == 1
  ns, ev = posted[0]
  assert ns == "default" and ev["reason"] == "FirewallPolicyRefused"
  assert ev["type"] == "Warning"
  assert ev["involvedObject"]["kind"] == "FirewallPolicy"
  assert ev["involvedObject"]["name"] == "no-tiktok"
  assert "f-l7 refused the node's ruleset" in ev["message"]
  # The next generation on its way: pending, nothing said yet.
  del sends["refused"]
  sends.update(generation=3, held=1)
  assert status.document(a.state, None, fd)["firewall"]["pending"]
  a.say_l7_refusals()
  assert len(posted) == 1
  # Taken: in force, said once more.
  sends.update(generation=3, held=3)
  doc = status.document(a.state, None, fd)
  assert doc["firewall"]["enforced"] == ["no-tiktok"]
  assert doc["healthy"] or all("f-l7" not in p for p in doc["problems"])
  a.say_l7_refusals()
  assert [e["reason"] for _ns, e in posted] == [
    "FirewallPolicyRefused", "FirewallPolicyEnforced"]
  a.say_l7_refusals()
  assert len(posted) == 2

def test_an_fqdnpolicys_refusal_is_said_on_it():
  posted = []
  from f_agent import l7refusal  # noqa: PLC0415 - the module under test
  said = l7refusal.Refusals("n1", post=lambda ns, ev: posted.append(
    (ns, ev)), now=lambda: "t")
  facts = {"fqdn": {"enforced": [], "refused": [
    {"name": "shop/f0", "reason": "f-l7 refused the node's tables with it "
     "(x)", "in_force": status.L7_IN_FORCE, "state": "refused"},
    # Another refusal: the pass's own, said by the pass.
    {"name": "shop/f1", "reason": "fd refused the node's tables with it "
     "(y)", "in_force": "none", "state": "refused"}]}}
  assert said.observe(facts, {("fqdn", "shop/f0"): "u1"}) == [
    ("fqdn", "shop/f0")]
  ((ns, ev),) = posted
  assert ns == "shop" and ev["reason"] == "FQDNPolicyNotEnforced"
  assert ev["involvedObject"] == {
    "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
    "name": "f0", "namespace": "shop", "uid": "u1"}
  # Gone with the policy: nothing more said.
  assert said.observe({"fqdn": {"enforced": [], "refused": []}}) == []
  assert len(posted) == 1
