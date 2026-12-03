"""NetworkPolicy as policy-table entries: the text does not grow with the
policies, and the entries say exactly what the terms did.

docs/performance.md, "101 NetworkPolicies on one pod": 0.8.1 wrote one
rule term per (peer selector, protocol, port), so the program grew by
about 500 instructions a selector, the verifier refused it from about
35 and fwl from 54, and the node kept an older policy. These hold the
shape that measurement used -- N policies selecting one server, each
admitting a label no pod has on four ports, and one admitting the
client -- to the lowering: one text for every N, and entries that admit
the client and nobody else.
"""

import random

import pytest

from f_agent import identity as ids
from f_agent import model
from f_agent import translate

# tests/perf/cni_bench.py: netperf's control and data ports, iperf3's.
PORTS = [{"protocol": "TCP", "port": p} for p in (12865, 12866, 5201)]
PORTS.append({"protocol": "UDP", "port": 5201})

def bench(n):
  """The benchmark's cluster with `n` + 1 policies on the server."""
  c = model.Cluster()
  c.nodes["a"] = model.Node("a", ("10.0.0.2",), "10.244.1.0/24")
  c.nodes["b"] = model.Node("b", ("10.0.0.3",), "10.244.2.0/24")
  c.namespaces["bench"] = model.Namespace(
    "bench", {"kubernetes.io/metadata.name": "bench"})
  c.pods["bench/srv"] = model.Pod("bench", "srv", labels={"app": "bench-srv"},
                                  ip="10.244.2.10", node="b",
                                  phase="Running")
  c.pods["bench/cli"] = model.Pod("bench", "cli", labels={"role": "client"},
                                  ip="10.244.1.10", node="a",
                                  phase="Running")
  c.pods["bench/other"] = model.Pod("bench", "other", labels={"x": "y"},
                                    ip="10.244.1.11", node="a",
                                    phase="Running")

  def pol(name, peer):
    return model.Policy("bench", name, {
      "podSelector": {"matchLabels": {"app": "bench-srv"}},
      "policyTypes": ["Ingress"],
      "ingress": [{"from": [{"podSelector": {"matchLabels": peer}}],
                   "ports": PORTS}]})
  for i in range(n):
    c.policies[f"bench/np-{i}"] = pol(f"np-{i}", {"bench-np": str(i)})
  c.policies["bench/allow-client"] = pol("allow-client", {"role": "client"})
  return c

def plan(c, node="b"):
  return translate.translate(c, ids.Allocator(),
                             translate.Config(node_name=node))

@pytest.mark.parametrize("n", [0, 20, 35, 54, 101, 1000])
def test_the_text_is_the_same_for_any_number_of_policies(n):
  assert plan(bench(n)).text == plan(bench(0)).text

def test_the_text_names_no_policy_and_no_selector():
  p = plan(bench(101))
  assert "s_" not in p.text and "bench" not in p.text
  assert "table pol_in {\n  kind = policy\n" in p.text
  assert len(p.selector_names()) == 101 + 2

@pytest.mark.parametrize("n", [20, 101, 1000])
def test_the_entries_admit_the_client_and_nobody_else(n):
  p = plan(bench(n))
  srv, cli = p.pod_idents["bench/srv"], p.pod_idents["bench/cli"]
  # The other policies' peers have no pod: no entry at all.
  assert p.tables["pol_in"] == {f"{srv}/{cli}/tcp/12865",
                                f"{srv}/{cli}/tcp/12866",
                                f"{srv}/{cli}/tcp/5201",
                                f"{srv}/{cli}/udp/5201"}
  assert str(srv) in p.tables["iso_in"]
  assert not p.tables["pol_eg"]

def test_a_peer_gaining_a_pod_is_entries():
  c = bench(101)
  c.pods["bench/np7"] = model.Pod("bench", "np7", labels={"bench-np": "7"},
                                  ip="10.244.1.70", node="a",
                                  phase="Running")
  p = plan(c)
  srv, np7 = p.pod_idents["bench/srv"], p.pod_idents["bench/np7"]
  assert f"{srv}/{np7}/udp/5201" in p.tables["pol_in"]
  assert len(p.tables["pol_in"]) == 8

@pytest.mark.parametrize("lo,hi", [(1, 1), (1, 1023), (8080, 8087),
                                   (8081, 8088), (0, 65535), (32768, 60999),
                                   (65535, 65535), (100, 65535)])
def test_port_blocks_cover_the_range_exactly(lo, hi):
  blocks = translate.port_blocks(lo, hi)
  covered = [p for a, b in blocks for p in range(a, b + 1)]
  assert covered == list(range(lo, hi + 1))
  for a, b in blocks:
    size = b - a + 1
    assert size & (size - 1) == 0 and a % size == 0

def test_port_blocks_random():
  rng = random.Random(3)
  for _ in range(300):
    lo = rng.randrange(65536)
    hi = rng.randrange(lo, 65536)
    blocks = translate.port_blocks(lo, hi)
    assert blocks[0][0] == lo and blocks[-1][1] == hi
    assert all(b[1] + 1 == c[0] for b, c in zip(blocks, blocks[1:]))
    # Never more than two per bit of the port.
    assert len(blocks) <= 32

def test_an_end_port_is_aligned_blocks():
  c = bench(0)
  c.policies["bench/range"] = model.Policy("bench", "range", {
    "podSelector": {"matchLabels": {"app": "bench-srv"}},
    "ingress": [{"ports": [{"protocol": "TCP", "port": 8081,
                            "endPort": 8088}]}]})
  p = plan(c)
  srv = p.pod_idents["bench/srv"]
  got = {e for e in p.tables["pol_in"] if "/*/" in e}
  assert got == {f"{srv}/*/tcp/8081", f"{srv}/*/tcp/8082-8083",
                 f"{srv}/*/tcp/8084-8087", f"{srv}/*/tcp/8088"}

def test_an_any_peer_and_any_port_and_any_protocol():
  c = bench(0)
  c.policies["bench/all"] = model.Policy("bench", "all", {
    "podSelector": {"matchLabels": {"app": "bench-srv"}},
    "ingress": [{}]})
  c.policies["bench/udp"] = model.Policy("bench", "udp", {
    "podSelector": {"matchLabels": {"app": "bench-srv"}},
    "egress": [{"ports": [{"protocol": "UDP"}]}],
    "policyTypes": ["Egress"]})
  p = plan(c)
  srv = p.pod_idents["bench/srv"]
  assert f"{srv}/*/any" in p.tables["pol_in"]
  assert p.tables["pol_eg"] == {f"{srv}/*/udp"}

def test_more_entries_than_the_table_holds_is_said(monkeypatch):
  monkeypatch.setattr(translate, "POLICY_MAX", 3)
  p = plan(bench(1))
  assert any("pol_in" in w and "holds 3" in w for w in p.warnings)

def test_the_oracle_agrees_at_101_and_1000_policies():
  # The datapath model (fwl's interpreter over every node's plan) against
  # the NetworkPolicy reference, on the benchmark's own shape: the
  # client reaches the server on its four ports, nobody else does.
  from fwl import analyzer, ast, interpreter, parser, pkt
  from f_agent import oracle
  fwl = type("Fwl", (), {"analyzer": analyzer, "ast": ast,
                         "interpreter": interpreter, "parser": parser,
                         "pkt": pkt})
  for n in (101, 1000):
    c = bench(n)
    ends = [oracle.End(pod=k) for k in sorted(c.pods)]
    probes = [("TCP", 12865), ("TCP", 5201), ("UDP", 5201), ("TCP", 22)]
    assert not oracle.check(c, fwl, ends, probes)

@pytest.mark.parametrize("defect", ["no entries", "every peer"])
def test_the_oracle_sees_wrong_entries(monkeypatch, defect):
  # Vacuity for the test above: entries that admit nobody refuse the
  # client, entries that admit everybody admit the other pod.
  from fwl import analyzer, ast, interpreter, parser, pkt
  from f_agent import oracle
  fwl = type("Fwl", (), {"analyzer": analyzer, "ast": ast,
                         "interpreter": interpreter, "parser": parser,
                         "pkt": pkt})
  real = translate.policy_entries

  def wrong(terms, members):
    out = real(terms, members)
    if defect == "no entries":
      return set()
    return {"/".join([e.split("/")[0], "*"] + e.split("/")[2:])
            for e in out}
  monkeypatch.setattr(translate, "policy_entries", wrong)
  c = bench(101)
  ends = [oracle.End(pod=k) for k in sorted(c.pods)]
  bad = oracle.check(c, fwl, ends, [("TCP", 5201)])
  want = "bench/cli" if defect == "no entries" else "bench/other"
  assert bad and all(b.startswith(want) for b in bad), bad

# -- many namespaces: what a pass matches ------------------------------------

def namespaced(namespaces, apps=6):
  """A cluster of `namespaces` namespaces, `apps` label sets each, one
  policy per namespace admitting the namespace's own pods on tcp/8080,
  and one admitting a labelled namespace's pods from anywhere -- the
  shape docs/performance.md's kwok runs grow."""
  c = model.Cluster()
  c.nodes["a"] = model.Node("a", ("10.0.0.2",), "10.244.0.0/16")
  for n in range(namespaces):
    ns = f"ns{n}"
    c.namespaces[ns] = model.Namespace(
      ns, {"kubernetes.io/metadata.name": ns, "team": str(n % 3)})
    for a in range(apps):
      c.pods[f"{ns}/p{a}"] = model.Pod(
        ns, f"p{a}", labels={"app": f"a{a}"},
        ip=f"10.244.{n}.{a + 10}", node="a", phase="Running")
    c.policies[f"{ns}/same"] = model.Policy(ns, "same", {
      "podSelector": {}, "policyTypes": ["Ingress"],
      "ingress": [{"from": [{"podSelector": {}}],
                   "ports": [{"protocol": "TCP", "port": 8080}]}]})
  c.policies["ns0/team"] = model.Policy("ns0", "team", {
    "podSelector": {"matchLabels": {"app": "a0"}},
    "policyTypes": ["Ingress"],
    "ingress": [{"from": [{"namespaceSelector": {
      "matchLabels": {"team": "1"}}}]}]})
  return c

def test_the_namespace_index_changes_no_entry(monkeypatch):
  """Offering a namespaced selector only its namespace's identities is
  what matching every identity gave: every table the same."""
  c = namespaced(12)
  got = plan(c, node="a")
  monkeypatch.setattr(translate, "candidates",
                      lambda _sel, universe, _index: universe.items())
  want = plan(c, node="a")
  assert got.tables == want.tables
  assert got.text == want.text
  # ns1's identities reach ns0/a0 through the namespaceSelector; ns2's
  # (team 2) do not.
  a0 = got.pod_idents["ns0/p0"]
  assert any(e.startswith(f"{a0}/{got.pod_idents['ns1/p3']}/")
             for e in got.tables["pol_in"])
  assert not any(e.startswith(f"{a0}/{got.pod_idents['ns2/p3']}/")
                 for e in got.tables["pol_in"])

def test_a_pass_matches_each_namespace_against_its_own(monkeypatch):
  """Selectors x identities a pass was quadratic in the cluster: 500
  namespaces' policies against 15,000 label sets, 7.5 million matches,
  in kwok's run at 5,000 nodes. A namespaced selector meets its own
  namespace's identities, so the matches grow with the cluster, not
  with its square."""
  calls = [0]
  real = translate.PodSel.matches

  def counting(self, key):
    calls[0] += 1
    return real(self, key)
  monkeypatch.setattr(translate.PodSel, "matches", counting)
  per = {}
  for n in (20, 80):
    calls[0] = 0
    plan(namespaced(n), node="a")
    per[n] = calls[0]
  # Four times the namespaces, about four times the matches (the one
  # namespaceSelector peer meets every identity), not sixteen.
  assert per[80] <= 5 * per[20], per

# -- the tables' bounds against a cluster's size ------------------------------

def declared_max(text, table):
  """The `max` the policy text gives `table`."""
  block = text[text.index(f"table {table} {{"):]
  return int(block[:block.index("}")].split("max = ")[1].split()[0])

def test_the_tables_hold_a_5000_node_cluster():
  """docs/performance.md, "Cluster size": at 30 pods a node, 4,096
  entries of `cluster` (two a node) ran out at 2,047 nodes and refused
  every table write after, and the ipcache's 65,536 at about 2,100. The
  bounds hold 5,000 nodes of 30 pods and a label set per 10 of them."""
  c = model.Cluster()
  nodes, pods_per_node = 5000, 30
  for i in range(nodes):
    c.nodes[f"n{i}"] = model.Node(
      f"n{i}", (f"100.64.{i // 250}.{i % 250 + 1}",),
      f"10.{128 + i // 256}.{i % 256}.0/24")
  p = translate.translate(c, ids.Allocator(), translate.Config(
    node_name="n0", encryption="wireguard"))
  for table in ("cluster", "podnets"):
    assert len(p.tables[table]) <= declared_max(p.text, table)
  assert nodes * (pods_per_node + 1) <= declared_max(p.text, "ipcache")
  assert nodes * pods_per_node // 10 <= declared_max(p.text, "iso_in")
  # A policy per namespace of 30 label sets admitting its own: 30 x 30
  # entries a namespace, 500 namespaces.
  assert 500 * 30 * 30 <= declared_max(p.text, "pol_in")
