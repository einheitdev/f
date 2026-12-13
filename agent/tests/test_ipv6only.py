"""IPv6-only clusters: no node has an IPv4 podCIDR (kind's `ipFamily:
ipv6`).

The policy is the two-family one with its IPv4 tables empty; pods are
keyed by their IPv6 addresses; f-cni gets the IPv6 range alone and
records an IPv6 address alone; the uplink is found by the node's IPv6
InternalIP and recorded with its IPv6 address only; the kubernetes
Service's IPv6 ClusterIP is seeded into `services6`, which the init
container's policy has when the API's ClusterIP is IPv6. And through
the translation oracle, every truth table of the corpus on an IPv6-only
cluster, natively routed.
"""

import argparse
import json
import logging

from f_agent import agent
from f_agent import identity as ids
from f_agent import model
from f_agent import node
from f_agent import oracle
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import translate

import test_dualstack as dual
import test_oracle as truth
from test_socklb import TableFd

def only6():
  """Two IPv6-only nodes, a pod with an IPv6 address on n2, and a
  policy that admits it from an IPv6 range."""
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", (), "", ("fc00::2",),
                             "fd00:10:244:1::/64")
  c.nodes["n2"] = model.Node("n2", (), "", ("fc00::3",),
                             "fd00:10:244:2::/64")
  c.namespaces["db"] = model.Namespace(
    "db", {"kubernetes.io/metadata.name": "db"})
  c.pods["db/pg"] = model.Pod("db", "pg", labels={"app": "pg"}, node="n2",
                              phase="Running", ip6="fd00:10:244:2::14")
  c.policies["db/p"] = model.Policy("db", "p", {
    "podSelector": {"matchLabels": {"app": "pg"}},
    "ingress": [{"from": [{"ipBlock": {"cidr": "fd00::/16"}}]}]})
  return c

def _plan(c, **config):
  return translate.translate(c, ids.Allocator(),
                             translate.Config(node_name="n1", **config))

# --- The model --------------------------------------------------------------

def test_the_model_reads_an_ipv6_only_pod_and_node():
  pod = model.Pod.from_api({
    "metadata": {"name": "a", "namespace": "x"},
    "spec": {"nodeName": "n1"},
    "status": {"podIP": "fd00:10:244:1::5", "phase": "Running",
               "podIPs": [{"ip": "fd00:10:244:1::5"}]}})
  assert (pod.ip, pod.ip6) == ("", "fd00:10:244:1::5")
  assert pod.has_network() and pod.address == "fd00:10:244:1::5"
  n = model.Node.from_api({
    "metadata": {"name": "n1"},
    "spec": {"podCIDR": "fd00:10:244:1::/64",
             "podCIDRs": ["fd00:10:244:1::/64"]},
    "status": {"addresses": [
      {"type": "InternalIP", "address": "fc00::2"}]}})
  assert (n.internal_ips, n.pod_cidr) == ((), "")
  assert (n.internal_ips6, n.pod_cidr6) == (("fc00::2",),
                                            "fd00:10:244:1::/64")

def test_a_pod_with_no_address_or_a_bad_one_has_no_network():
  assert not model.Pod("x", "a").has_network()
  assert not model.Pod("x", "a", ip6="not-an-address").has_network()
  assert not model.Pod("x", "a", ip6="fd00::5",
                       host_network=True).has_network()
  assert model.Pod("x", "a", ip="10.0.0.5", ip6="fd00::5").address == (
    "10.0.0.5")

# --- The policy -------------------------------------------------------------

def test_an_ipv6_only_cluster_is_ipv6_whatever_ipv6_says():
  c = only6()
  assert translate.ipv6_only(c)
  assert not translate.ipv6_only(dual.small())
  for ipv6 in (True, False):
    assert translate.dual_stack(c, translate.Config(ipv6=ipv6))
  assert not translate.ipv6_only(model.Cluster())

def test_the_policy_is_the_two_family_one_with_ipv4_empty():
  p = _plan(only6())
  assert p.tables["ipcache"] == set()
  assert p.tables["ipcache6"] == {
    "fd00:10:244:2::14/128=256", "fc00::2/128=1", "fc00::3/128=2"}
  assert p.pod_idents == {"db/pg": 256}
  assert p.tables["cluster"] == set()
  assert p.tables["cluster6"] == {
    "fd00:10:244:1::/64", "fd00:10:244:2::/64", "fc00::2/128",
    "fc00::3/128"}
  assert "services = services services6 = services6" in p.text
  assert "masquerade6 = cluster6" in p.text
  assert not p.warnings
  # The same text as a dual-stack cluster with the same policy: only
  # the table contents differ.
  c = dual.small()
  c.policies = only6().policies
  assert p.text == _plan(c).text

def test_an_ipv6_only_pod_the_api_has_not_addressed_reads_init():
  c = only6()
  p = translate.translate(c, ids.Allocator(),
                          translate.Config(node_name="n1"),
                          extra_pod_ips={},
                          extra_pod_ips6={"db/new": "fd00:10:244:1::32"})
  assert f"fd00:10:244:1::32/128={ids.INIT}" in p.tables["ipcache6"]
  # A local pod the API knows without an address yet, recorded by f-cni.
  c.pods["db/new"] = model.Pod("db", "new", labels={"app": "x"}, node="n1",
                               phase="Pending")
  p = translate.translate(c, ids.Allocator(),
                          translate.Config(node_name="n1"),
                          extra_pod_ips6={"db/new": "fd00:10:244:1::32"})
  ident = p.pod_idents["db/new"]
  assert f"fd00:10:244:1::32/128={ident}" in p.tables["ipcache6"]

def test_ipv6_services_are_translated_on_an_ipv6_only_cluster():
  c = only6()
  c.services["db/pg"] = model.Service(
    "db", "pg", (), (model.ServicePort("", 5432, "TCP", 5432),),
    cluster_ips6=("fd00:10:96::20",))
  c.slices["db/pg-6"] = model.EndpointSlice(
    "db", "pg-6", "pg", (("", 5432, "TCP"),),
    (model.Endpoint("fd00:10:244:2::14", node="n2"),), family=6)
  p = _plan(c)
  assert any(e.startswith("[fd00:10:96::20]:5432/tcp=")
             for e in p.tables["services6"])
  assert any(e.endswith("/[fd00:10:244:2::14]:5432")
             for e in p.tables["svc_backends6"])
  assert p.tables["services"] == set()

def test_the_init_containers_policy_follows_the_apis_family():
  four = translate.translate(model.Cluster(), ids.Allocator(),
                             translate.Config(node_name="n1"))
  assert "services6" not in four.text
  six = translate.translate(model.Cluster(), ids.Allocator(),
                            translate.Config(node_name="n1", ipv6_api=True))
  assert "services = services services6 = services6" in six.text
  # Once the nodes are known they decide, not the hint.
  assert "services6" not in _plan(dual.small(dual=False),
                                  ipv6_api=True).text

def test_a_tunnel_on_an_ipv6_only_cluster_has_no_underlay():
  p = _plan(only6(), routing="tunnel")
  assert p.tables["nodes"] == set() and p.tables["nodes6"] == set()

# --- The node and f-cni's records -------------------------------------------

def test_the_conflist_has_the_ipv6_range_alone():
  doc = node.conflist(None, pod_cidr6="fd00:10:244:3::/64")
  assert doc["plugins"][0]["ipam"]["ranges"] == [
    [{"subnet": "fd00:10:244:3::/64"}]]

def test_native_ipv6_routes_go_via_the_nodes_ipv6_addresses():
  assert node.desired_routes(only6().nodes, "n1", family=6) == {
    "fd00:10:244:2::/64": {"via": "fc00::3"}}
  assert node.desired_routes(only6().nodes, "n1") == {}

def test_the_uplink_is_found_by_the_nodes_ipv6_address():
  asked = []

  def run(argv):
    asked.append(argv[2])
    if argv[2] == "-4":
      return json.dumps([{"ifname": "eth0", "addr_info": [
        {"local": "172.18.0.2"}]}])
    return json.dumps([{"ifname": "lo", "addr_info": [{"local": "::1"}]},
                       {"ifname": "eth0", "addr_info": [
                         {"local": "fc00:0::2"}]}])
  # The IPv4 address on eth0 is not an InternalIP: there is none.
  assert node.uplink_and_address_of(("fc00::2",), run) == ("eth0", None)
  assert asked == ["-6"]
  assert node.uplink_and_address_of(("fc00::9",), run) == (None, None)
  assert node.uplink_and_address_of(("172.18.0.2", "fc00::2"), run) == (
    "eth0", "172.18.0.2")

def test_an_ipv6_only_record_is_read_and_reattached(tmp_path):
  (tmp_path / "f0123.json").write_text(json.dumps({
    "hostInterface": "f0123", "namespace": "db", "pod": "pg",
    "address6": "fd00:10:244:1::9", "mac": "02:00:00:00:00:09"}))
  (tmp_path / "junk.json").write_text(json.dumps({"hostInterface": "x"}))
  records = reconcile.read_records(str(tmp_path))
  assert set(records) == {"f0123"}
  config = translate.Config(node_name="n1", masquerade=False)
  rec = reconcile.Reconciler(None, config, reconcile.Paths(
    state_dir=str(tmp_path), compiled_dir=str(tmp_path),
    record_dir=str(tmp_path)))
  plan = _plan(only6())
  attaches, _ = rec.endpoint_moves(plan, records, {"endpoints": []},
                                   lambda host: True)
  assert attaches == [{"ifname": "f0123", "ident": plan.pod_idents["db/pg"],
                       "zone": "pods",
                       "addrs": ["fd00:10:244:1::9"],
                       "mac": "02:00:00:00:00:09"}]

def test_the_uplink_of_an_ipv6_only_node_is_attached_with_its_ipv6(tmp_path):
  config = translate.Config(node_name="n1", nodeports=True)
  rec = reconcile.Reconciler(None, config, reconcile.Paths(
    state_dir=str(tmp_path), compiled_dir=str(tmp_path),
    record_dir=str(tmp_path)))
  rec.uplink, rec.uplink_mac = "eth0", "02:00:00:00:00:01"
  rec.uplink_addr6 = "fc00::2"
  attaches, _ = rec.endpoint_moves(_plan(only6(), nodeports=True), {},
                                   {"endpoints": []}, lambda host: True)
  assert attaches == [{"ifname": "eth0", "ident": ids.HOST,
                       "zone": translate.UPLINK_ZONE,
                       "addrs": ["fc00::2"], "mac": "02:00:00:00:00:01"}]

# --- The agent --------------------------------------------------------------

class _Args:
  node_name = "n1"

def _agent(config, forwarding="on"):
  rec = type("Rec", (), {"config": config})()
  raised = []
  a = agent.Agent(_Args(), None, None, rec, None,
                  ipv6_forwarding=lambda: raised.append(1) or forwarding)
  return a, raised

def test_the_agent_says_ipv6_only_once_and_raises_forwarding(caplog):
  a, raised = _agent(translate.Config(node_name="n1", ipv6=False))
  c = only6()
  with caplog.at_level(logging.INFO):
    a.check_ipv6(c, c.nodes["n1"])
    a.check_ipv6(c, c.nodes["n1"])
  assert raised == [1, 1]
  assert sum("IPv6-only" in r.message for r in caplog.records) == 1

def test_the_agent_refuses_to_pretend_the_tunnel_works_ipv6_only(caplog):
  a, _ = _agent(translate.Config(node_name="n1", routing="tunnel"))
  c = only6()
  with caplog.at_level(logging.ERROR):
    a.check_ipv6(c, c.nodes["n1"])
  assert any("routing: native" in r.message for r in caplog.records)

def test_the_kubernetes_services_ipv6_clusterip_is_seeded_in_services6():
  fd = TableFd()
  numbers = svcs.Numbers()
  said = svcs.seed_api(fd, numbers, ("fd00:10:96::1", "443"),
                       ("fc00:0::2", "6443"))
  n = numbers.get("[fd00:10:96::1]:443/tcp")
  assert fd.tables["services6"] == [f"[fd00:10:96::1]:443/tcp={n}"]
  assert fd.tables["svc_backends6"] == [f"{n}/[fc00::2]:6443"]
  assert fd.tables["services"] == [] and "written" in said
  # Already there: nothing written.
  assert "already" in svcs.seed_api(fd, numbers, ("fd00:10:96::1", "443"),
                                    ("fc00::2", "6443"))
  assert len(fd.batches) == 1

def test_an_api_host_of_the_other_family_is_refused():
  try:
    svcs.seed_api(TableFd(), svcs.Numbers(), ("fd00:10:96::1", "443"),
                  ("172.18.0.2", "6443"))
  except RuntimeError as exc:
    assert "family" in str(exc)
  else:
    raise AssertionError("an IPv4 backend was seeded for an IPv6 frontend")

def test_main_takes_the_apis_family_from_the_environment(monkeypatch):
  seen = []

  class Rec:

    def __init__(self, _fd, config, *_a, **_k):
      seen.append(config)

    def bootstrap(self, plan, cluster=None):
      seen.append(plan)
  monkeypatch.setattr(agent.reconcile, "Reconciler", Rec)
  monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "fd00:10:96::1")
  assert agent.main(["--node-name", "n1", "--bootstrap"]) == 0
  assert seen[0].ipv6_api
  assert "services6 = services6" in seen[1].text
  seen.clear()
  monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
  assert agent.main(["--node-name", "n1", "--bootstrap"]) == 0
  assert not seen[0].ipv6_api and "services6" not in seen[1].text

# --- The oracle: every truth table on an IPv6-only cluster -----------------

def only6_of(case):
  """A corpus case's cluster with IPv4 taken away: the dual-stack
  mapping's IPv6 addresses, ranges and ClusterIPs alone."""
  c = oracle.cluster_from_doc(dual.dual_doc(case, v6_blocks=True))
  for name, n in list(c.nodes.items()):
    c.nodes[name] = model.Node(name, (), "", n.internal_ips6, n.pod_cidr6)
  for p in c.pods.values():
    p.ip = ""
  for s in c.services.values():
    s.cluster_ips = ()
  for key in [k for k, s in c.slices.items() if s.family == 4]:
    del c.slices[key]
  return c

def test_the_datapath_agrees_on_an_ipv6_only_cluster():
  bad = []
  for case in truth.CASES:
    cluster = only6_of(case)
    assert translate.ipv6_only(cluster)
    got = oracle.check(cluster, truth.FWL, dual.ends6(cluster), truth.PROBES,
                       services=dual.services6_of(), family=6)
    bad += [f"{case['name']}: {b}" for b in got]
  assert not bad, "\n".join(bad[:40])

def test_the_oracle_sees_an_ipv6_only_cluster_policed():
  """Vacuity: with the IPv6 sender-side and receiver-side checks
  removed from the policy, the IPv6-only verdicts go wrong -- so the
  test above is not passing on IPv4 rules that never see a packet."""
  case = next(c for c in truth.CASES if c["name"] == "matchExpressions In, "
              "from any namespace")
  cluster = only6_of(case)
  real = translate._drop_unless

  def v4_only(guard, site, families=(4,), blocks=(), **kw):
    # The IPv6 pairs gone: an IPv6 packet's peers are never asked.
    if families == (6,):
      return [f"drop if {guard}"]
    return real(guard, site, tuple(f for f in families if f != 6), blocks,
                **kw)
  translate._drop_unless = v4_only
  try:
    bad = oracle.check(cluster, truth.FWL, dual.ends6(cluster),
                       [("TCP", 80)], family=6)
  finally:
    translate._drop_unless = real
  assert bad, "the IPv6-only verdicts did not depend on the IPv6 rules"

def test_the_args_namespace_still_parses():
  # The flags an IPv6-only install sets: nothing new is needed.
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert isinstance(args, argparse.Namespace) and args.ipv6
