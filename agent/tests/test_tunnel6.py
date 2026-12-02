"""IPv6 through the tunnel: what the agent does for a dual-stack cluster
with `routing: tunnel`.

The datapath half is fwl's (`tunnel6`, docs/FWL_V04_SPEC.md
§ Encapsulation). This is the agent's: the IPv6 node map and the tunnel
zone naming it, the receiver's carried read of an IPv6 sender, the IPv6
routes into the device, and -- through the translation oracle -- every
truth table of the corpus over IPv6 across the tunnel, with the
vacuity checks that show the carried identity is what decides.
"""

import json

from f_agent import agent
from f_agent import identity as ids
from f_agent import model
from f_agent import node
from f_agent import oracle
from f_agent import reconcile
from f_agent import translate

import test_dualstack as dual
import test_oracle as truth

TUNNEL = translate.Config(routing="tunnel")

def _cluster():
  return dual.small()

def _plan(c, **config):
  return translate.translate(c, ids.Allocator(), translate.Config(
    node_name="n1", routing="tunnel", **config))

# --- The policy -------------------------------------------------------------

def test_a_dual_stack_tunnel_carries_ipv6():
  p = _plan(_cluster())
  assert translate.dual_stack(_cluster(), translate.Config(routing="tunnel"))
  assert "endpoints overlay { tunnel = nodes tunnel6 = nodes6 }" in p.text
  assert "table nodes6 {\n  kind = cidr6\n  value = ipv4\n" in p.text
  # An IPv6 ipBlock is about addresses wherever the sender is, as an
  # IPv4 one is: never a carried read.
  assert "ident(pkt.src_ip6, cidrcache6)) in pol_in" in p.text
  assert "cidrcache6, tunnel" not in p.text
  assert p.roles["nodes6"] == "nodes"
  assert "ipcache6" in p.tables and not p.warnings

def test_the_receivers_ipv6_read_is_the_carried_one():
  c = _cluster()
  c.policies["db/q"] = model.Policy("db", "q", {
    "podSelector": {"matchLabels": {"app": "pg"}},
    "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "x"}}}]}]})
  p = _plan(c)
  egress = p.text.split("@tc_egress(pods)")[1]
  assert "ident(pkt.src_ip6, ipcache6, tunnel)) in pol_in" in egress
  assert "ident(pkt.src_ip, ipcache, tunnel)) in pol_in" in egress
  # Natively the same rule reads the ipcache by address.
  native = translate.translate(c, ids.Allocator(),
                               translate.Config(node_name="n1"))
  assert ", tunnel)" not in native.text

def test_an_ipv4_only_tunnel_keeps_its_text():
  single = _plan(dual.small(dual=False))
  assert "tunnel6" not in single.text and "nodes6" not in single.tables
  assert _plan(_cluster(), ipv6=False).text == single.text

def test_the_ipv6_node_map_points_at_the_ipv4_underlay():
  got = translate.node_map6(_cluster())
  assert got == {"fd00:10:244:1::/64=172.18.0.2", "fc00::2/128=172.18.0.2",
                 "fd00:10:244:2::/64=172.18.0.3", "fc00::3/128=172.18.0.3"}

def test_a_node_with_no_ipv4_address_is_not_in_the_ipv6_node_map():
  c = _cluster()
  c.nodes["n3"] = model.Node("n3", (), "", ("fc00::4",),
                             "fd00:10:244:3::/64")
  assert not any("fc00::4" in e or "244:3::" in e
                 for e in translate.node_map6(c))

def test_the_ipv6_node_map_is_read_back_as_a_node_map(tmp_path):
  path = tmp_path / "nodes6.txt"
  path.write_text("fd00:10:244:2::/64=172.18.0.3\nfc00::3/128=172.18.0.3\n")
  assert reconcile.read_table_file(str(path), "nodes") == {
    "fd00:10:244:2::/64": "172.18.0.3", "fc00::3/128": "172.18.0.3"}

# --- The node ---------------------------------------------------------------

def test_ipv6_routes_go_into_the_device_from_the_nodes_ipv6_address():
  ran = []

  def run(argv):
    ran.append(argv)
    return "[]" if argv[:3] == ["ip", "-j", "-6"] else ""
  changes = node.sync_routes(_cluster().nodes, "n1", run,
                             tunnel={"dev": "f_vxlan", "src": "fc00::2"},
                             family=6)
  assert changes == ["+fd00:10:244:2::/64 dev f_vxlan src fc00::2"]
  assert ["ip", "-6", "route", "replace", "fd00:10:244:2::/64", "dev",
          "f_vxlan", "src", "fc00::2", "proto",
          str(node.ROUTE_PROTO)] in ran

def test_a_node_the_underlay_cannot_reach_gets_no_tunnel_route():
  c = _cluster()
  c.nodes["n3"] = model.Node("n3", (), "", ("fc00::4",),
                             "fd00:10:244:3::/64")
  got = node.desired_routes(c.nodes, "n1",
                            {"dev": "f_vxlan", "src": "fc00::2"}, family=6)
  assert set(got) == {"fd00:10:244:2::/64"}

def test_current_ipv6_tunnel_routes_are_read_back():
  out = json.dumps([{"dst": "fd00:10:244:2::/64", "dev": "f_vxlan",
                     "prefsrc": "fc00::2"}])
  assert node.current_routes(lambda _argv: out, family=6) == {
    "fd00:10:244:2::/64": {"dev": "f_vxlan", "src": "fc00::2"}}

def test_the_tunnel_route_of_each_family_has_its_own_source():
  args = agent.build_parser().parse_args(["--node-name", "n1",
                                          "--routing", "tunnel"])

  class Rec:
    config = translate.Config(node_name="n1", routing="tunnel")
    tunnel_dev = "f_vxlan"
  a = agent.Agent(args, None, agent.Store(), Rec(), None)
  me = _cluster().nodes["n1"]
  assert a.tunnel_route(me) == {"dev": "f_vxlan", "src": "172.18.0.2"}
  assert a.tunnel_route(me, 6) == {"dev": "f_vxlan", "src": "fc00::2"}
  bare = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  try:
    a.tunnel_route(bare, 6)
  except RuntimeError as exc:
    assert "no IPv6 InternalIP" in str(exc)
  else:
    raise AssertionError("a node with no IPv6 address got an IPv6 route")

# --- The oracle: every truth table over IPv6, across the tunnel -----------

def _case(name):
  return next(c for c in truth.CASES if c["name"] == name)

def test_the_datapath_agrees_over_ipv6_through_the_tunnel():
  """Every corpus case, probed by IPv6 between every pair of ends, with
  the receiver judging a pod on another node by the identity its node
  carried, and through every IPv6 ClusterIP."""
  bad = []
  for case in truth.CASES:
    cluster = oracle.cluster_from_doc(dual.dual_doc(case, v6_blocks=True))
    got = oracle.check(cluster, truth.FWL, dual.ends6(cluster),
                       truth.PROBES, config=TUNNEL,
                       services=dual.services6_of(), family=6)
    bad += [f"{case['name']}: {b}" for b in got]
  assert not bad, "\n".join(bad[:40])

def test_the_oracle_catches_per_node_numbering_over_ipv6():
  """Vacuity: over IPv6 too, a carried identity must mean the same on
  every node -- and natively the same numbering is harmless."""
  case = _case("matchExpressions In, from any namespace")
  cluster = oracle.cluster_from_doc(dual.dual_doc(case, v6_blocks=True))
  ends = dual.ends6(cluster)
  per_node = truth._per_node_numbering
  bad = oracle.check(cluster, truth.FWL, ends, [("TCP", 80)], config=TUNNEL,
                     allocators=per_node(cluster), family=6)
  assert bad, "per-node numbering went unnoticed through the IPv6 tunnel"
  native = oracle.check(cluster, truth.FWL, ends, [("TCP", 80)],
                        allocators=per_node(cluster), family=6)
  assert not native, native

def test_the_oracle_catches_an_ipv6_receiver_that_reads_the_ipcache():
  """Vacuity: with the IPv6 carried read spelled as an address read, the
  per-node numbering goes unnoticed again -- so it is the IPv6 carried
  read, and not the IPv4 one, that the test above depends on."""
  case = _case("matchExpressions In, from any namespace")
  cluster = oracle.cluster_from_doc(dual.dual_doc(case, v6_blocks=True))
  real = translate._SITES

  def address_read(reads):
    local, peers = reads
    return local, tuple(p.replace(", ipcache6, tunnel)", ", ipcache6)")
                        for p in peers)
  translate._SITES = {
    site: (table, {4: reads[4], 6: address_read(reads[6])})
    for site, (table, reads) in real.items()}
  try:
    bad = oracle.check(cluster, truth.FWL, dual.ends6(cluster),
                       [("TCP", 80)], config=TUNNEL,
                       allocators=truth._per_node_numbering(cluster),
                       family=6)
  finally:
    translate._SITES = real
  assert not bad, bad
