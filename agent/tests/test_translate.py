"""Translation: what changes the policy text (a compile) and what only
changes table contents (no compile)."""

import dataclasses

from f_agent import identity as ids
from f_agent import labels
from f_agent import model
from f_agent import translate

def cluster(npods=3, policies=()):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  c.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24")
  for ns in ("web", "db"):
    c.namespaces[ns] = model.Namespace(
      ns, {"kubernetes.io/metadata.name": ns, "team": ns})
  for i in range(npods):
    c.pods[f"web/fe-{i}"] = model.Pod(
      "web", f"fe-{i}", labels={"app": "fe"}, ip=f"10.244.1.{10 + i}",
      node="n1", phase="Running",
      ports=(("http", "TCP", 8080),))
  c.pods["db/pg-0"] = model.Pod("db", "pg-0", labels={"app": "pg"},
                                ip="10.244.2.20", node="n2",
                                phase="Running",
                                ports=(("pg", "TCP", 5432),))
  for p in policies:
    c.policies[f"{p.namespace}/{p.name}"] = p
  return c

DB_FROM_WEB = model.Policy("db", "from-web", {
  "podSelector": {"matchLabels": {"app": "pg"}},
  "ingress": [{"from": [{"namespaceSelector": {"matchLabels":
                                               {"team": "web"}}}],
               "ports": [{"port": "pg"}]}]})

def peers_of(p, local, table="pol_in"):
  """The peers `local`'s entries in a policy table admit."""
  return {e.split("/")[1] for e in p.tables[table]
          if e.split("/")[0] == str(local)}

def plan(c, alloc=None, node="n1"):
  alloc = alloc if alloc is not None else ids.Allocator()
  return translate.translate(c, alloc, translate.Config(node_name=node))

def test_scaling_a_deployment_changes_tables_not_the_text():
  alloc = ids.Allocator()
  small = plan(cluster(2, [DB_FROM_WEB]), alloc)
  big = plan(cluster(50, [DB_FROM_WEB]), alloc)
  back = plan(cluster(1, [DB_FROM_WEB]), alloc)
  assert small.text == big.text == back.text
  assert len(big.tables["ipcache"]) == 50 + 1 + 2
  assert len(back.tables["ipcache"]) == 1 + 1 + 2
  # Every replica of one label set is one identity.
  fe = {big.pod_idents[f"web/fe-{i}"] for i in range(50)}
  assert len(fe) == 1

def test_a_new_label_set_or_namespace_is_table_contents():
  base = cluster(2, [DB_FROM_WEB])
  before = plan(base)
  c = cluster(2, [DB_FROM_WEB])
  c.namespaces["ops"] = model.Namespace(
    "ops", {"kubernetes.io/metadata.name": "ops", "team": "web"})
  c.pods["ops/tool"] = model.Pod("ops", "tool", labels={"app": "tool"},
                                 ip="10.244.1.99", node="n1",
                                 phase="Running")
  after = plan(c)
  assert after.text == before.text
  # ops is labelled team=web, so its pod is a peer pg admits on 5432.
  pg = after.pod_idents["db/pg-0"]
  tool = after.pod_idents["ops/tool"]
  assert f"{pg}/{tool}/tcp/5432" in after.tables["pol_in"]
  assert len(peers_of(after, pg)) == len(peers_of(before, pg)) + 1

def test_relabelling_a_namespace_is_a_relabel_not_a_compile():
  c = cluster(2, [DB_FROM_WEB])
  alloc = ids.Allocator()
  before = plan(c, alloc)
  c.namespaces["web"].labels["team"] = "other"
  after = plan(c, alloc)
  assert after.text == before.text
  assert after.pod_idents["web/fe-0"] != before.pod_idents["web/fe-0"]
  pg = after.pod_idents["db/pg-0"]
  assert str(before.pod_idents["web/fe-0"]) in peers_of(before, pg)
  assert str(after.pod_idents["web/fe-0"]) not in peers_of(after, pg)

def test_a_policy_or_selector_change_is_table_contents_not_a_compile():
  alloc = ids.Allocator()
  before = plan(cluster(2, [DB_FROM_WEB]), alloc)
  edited = dataclasses.replace(DB_FROM_WEB, spec={
    **DB_FROM_WEB.spec,
    "podSelector": {"matchLabels": {"app": "pg", "tier": "primary"}}})
  after = plan(cluster(2, [edited]), alloc)
  gone = plan(cluster(2), alloc)
  assert after.text == before.text == gone.text
  # pg is not tier=primary: the edited policy selects no pod.
  assert before.tables["pol_in"] and not after.tables["pol_in"]
  assert not gone.tables["pol_in"]
  pg = str(before.pod_idents["db/pg-0"])
  assert pg in before.tables["iso_in"] and pg not in gone.tables["iso_in"]

def test_selectors_that_mean_the_same_share_a_table():
  a = translate.PodSel.make("x", {"matchExpressions": [
    {"key": "k", "operator": "In", "values": ["b", "a"]}]})
  b = translate.PodSel.make("x", {"matchExpressions": [
    {"key": "k", "operator": "In", "values": ["a", "b"]}]})
  assert a.name() == b.name()
  assert a.name() != translate.PodSel.make("y", {}).name()

def test_a_named_port_compiles_once_per_number():
  alloc = ids.Allocator()
  web = model.Policy("web", "http", {
    "podSelector": {}, "ingress": [{"ports": [{"port": "http"}]}]})
  first = plan(cluster(3, [web]), alloc)
  fe = first.pod_idents["web/fe-0"]
  assert f"{fe}/*/tcp/8080" in first.tables["pol_in"]
  # Another replica with the same number: nothing changes.
  assert plan(cluster(9, [web]), alloc).tables["pol_in"] == (
    first.tables["pol_in"])
  # A pod whose `http` is 8081: its own label set (its ports are part of
  # its identity), admitted on 8081 -- entries, no compile.
  c = cluster(3, [web])
  c.pods["web/fe-new"] = model.Pod("web", "fe-new", labels={"app": "fe"},
                                   ip="10.244.1.77", node="n1",
                                   phase="Running",
                                   ports=(("http", "TCP", 8081),))
  second = plan(c, alloc)
  assert second.text == first.text
  new = second.pod_idents["web/fe-new"]
  assert new != fe
  assert f"{new}/*/tcp/8081" in second.tables["pol_in"]
  assert f"{new}/*/tcp/8080" not in second.tables["pol_in"]

def test_identities_are_per_node_and_stable_across_a_restart(tmp_path):
  path = tmp_path / "ids.json"
  a1 = ids.Allocator(str(path))
  p1 = plan(cluster(3, [DB_FROM_WEB]), a1)
  a1.save()
  a2 = ids.Allocator(str(path))
  p2 = plan(cluster(3, [DB_FROM_WEB]), a2)
  assert p1.pod_idents == p2.pod_idents
  assert p1.tables == p2.tables
  # Each node's own addresses are host there and remote-node elsewhere.
  n2 = plan(cluster(3, [DB_FROM_WEB]), node="n2")
  assert f"172.18.0.2/32={ids.HOST}" in p1.tables["ipcache"]
  assert f"172.18.0.3/32={ids.REMOTE_NODE}" in p1.tables["ipcache"]
  assert f"172.18.0.3/32={ids.HOST}" in n2.tables["ipcache"]

def test_init_is_isolated_both_ways_and_reserved_ids_are_not_allocated():
  p = plan(cluster(1))
  assert str(ids.INIT) in p.tables["iso_in"]
  assert str(ids.INIT) in p.tables["iso_eg"]
  assert all(i >= ids.FIRST_POD for i in p.pod_idents.values())

def test_a_pod_only_fcni_knows_reads_as_init():
  c = cluster(1)
  p = translate.translate(c, ids.Allocator(),
                          translate.Config(node_name="n1"),
                          {"web/brand-new": "10.244.1.200"})
  assert f"10.244.1.200/32={ids.INIT}" in p.tables["ipcache"]
  # Known to the API but without an address yet: its record's.
  c.pods["web/pending"] = model.Pod("web", "pending", labels={"app": "fe"},
                                    node="n1", phase="Pending")
  p = translate.translate(c, ids.Allocator(),
                          translate.Config(node_name="n1"),
                          {"web/pending": "10.244.1.201"})
  assert "web/pending" in p.pod_idents
  assert (f"10.244.1.201/32={p.pod_idents['web/pending']}"
          in p.tables["ipcache"])

def test_what_is_not_enforced_is_said_and_allows_nothing():
  sctp = model.Policy("db", "sctp", {
    "podSelector": {},
    "ingress": [{"ports": [{"protocol": "SCTP", "port": 9}]},
                {"from": [{"ipBlock": {"cidr": "fd00::/64"}}]}]})
  p = plan(cluster(1, [sctp]))
  assert any("SCTP" in w for w in p.warnings)
  assert any("IPv6" in w for w in p.warnings)
  # Both rules collapse to nothing: db's pods are isolated, no entry.
  assert str(p.pod_idents["db/pg-0"]) in p.tables["iso_in"]
  assert not p.tables["pol_in"]

def test_an_ipblock_is_cidrcache_and_policy_entries():
  # The cidrcache is declared only while an ipBlock is in use.
  plain = plan(cluster(1, [DB_FROM_WEB]))
  assert "cidrcache" not in plain.text and "cidrcache" not in plain.tables
  blk = model.Policy("db", "blk", {
    "podSelector": {},
    "ingress": [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8",
                                       "except": ["10.1.0.0/16"]}}]}]})
  p = plan(cluster(1, [blk]))
  # The first ipBlock declares the cidrcache: one compile.
  assert "table cidrcache" in p.text
  assert "(pkt.endpoint, ident(pkt.src_ip, cidrcache)) in pol_in" in p.text
  # Another one is entries.
  blk2 = model.Policy("db", "blk2", {
    "podSelector": {},
    "ingress": [{"from": [{"ipBlock": {"cidr": "192.168.0.0/16"}}]}]})
  assert plan(cluster(1, [blk, blk2])).text == p.text
  cid = {e.split("=")[0]: int(e.split("=")[1])
         for e in p.tables["cidrcache"]}
  assert set(cid) == {"10.0.0.0/8", "10.1.0.0/16"}
  # The block's own prefix is a peer; its except is not.
  assert peers_of(p, p.pod_idents["db/pg-0"]) == {str(cid["10.0.0.0/8"])}

def test_the_text_is_deterministic():
  a = plan(cluster(5, [DB_FROM_WEB]))
  b = plan(cluster(5, [DB_FROM_WEB]))
  assert a.text == b.text and a.text_hash == b.text_hash

def test_delivery_is_the_admitting_action():
  c = cluster(1)
  on = translate.translate(c, ids.Allocator(),
                           translate.Config(node_name="n1", deliver=True))
  assert "\nredirect to pods\n" in on.text
  assert "\nredirect to" not in plan(c).text

def test_label_selector_operators():
  m = labels.matches
  assert m({}, {})
  assert m({"matchLabels": {"a": "1"}}, {"a": "1", "b": "2"})
  assert not m({"matchLabels": {"a": "1"}}, {"a": "2"})
  e = {"matchExpressions": [{"key": "a", "operator": "NotIn",
                             "values": ["1"]}]}
  assert m(e, {}) and m(e, {"a": "2"}) and not m(e, {"a": "1"})
  assert m({"matchExpressions": [{"key": "a", "operator": "Exists"}]},
           {"a": ""})
  assert m({"matchExpressions": [{"key": "a", "operator": "DoesNotExist"}]},
           {"b": "1"})
