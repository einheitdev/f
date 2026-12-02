"""IPv6 Services: a dual-stack Service's IPv6 ClusterIP and its IPv6
EndpointSlice into the `services6` and `svc_backends6` tables, the
policy that names them, and what an IPv4-only cluster keeps."""

import pytest

from f_agent import identity as ids
from f_agent import model
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import translate
from test_reconcile import env  # noqa: F401 - the fixture

WEB = {
  "metadata": {"namespace": "web", "name": "web"},
  "spec": {"clusterIP": "10.96.0.10",
           "clusterIPs": ["10.96.0.10", "fd00:10:96::a"],
           "ipFamilies": ["IPv4", "IPv6"],
           "type": "ClusterIP",
           "ports": [{"name": "http", "port": 80, "protocol": "TCP",
                      "targetPort": "http"},
                     {"name": "dns", "port": 53, "protocol": "UDP",
                      "targetPort": 5353}]},
}

def slice_doc(name, addrs, family="IPv4", ready=True, terminating=False,
              node="n1", service="web"):
  return {
    "metadata": {"namespace": "web", "name": name,
                 "labels": {"kubernetes.io/service-name": service}},
    "addressType": family,
    "ports": [{"name": "http", "port": 8080, "protocol": "TCP"},
              {"name": "dns", "port": 5353, "protocol": "UDP"}],
    "endpoints": [{"addresses": [a], "nodeName": node,
                   "conditions": {"ready": ready, "serving": True,
                                  "terminating": terminating}}
                  for a in addrs],
  }

def cluster(svc=None, slices=None):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24",
                             ("fc00::2",), "fd00:10:244:1::/64")
  c.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24",
                             ("fc00::3",), "fd00:10:244:2::/64")
  s = model.Service.from_api(svc or WEB)
  c.services[s.key] = s
  if slices is None:
    slices = [slice_doc("web-4", ["10.244.1.20"]),
              slice_doc("web-4b", ["10.244.2.21"], node="n2"),
              slice_doc("web-6", ["fd00:10:244:1::14"], "IPv6"),
              slice_doc("web-6b", ["fd00:10:244:2::15"], "IPv6",
                        node="n2")]
  for doc in slices:
    sl = model.EndpointSlice.from_api(doc)
    c.slices[sl.key] = sl
  return c

def test_the_api_objects_are_read_by_family():
  s = model.Service.from_api(WEB)
  assert s.cluster_ips == ("10.96.0.10",)
  assert s.cluster_ips6 == ("fd00:10:96::a",)
  v6 = model.EndpointSlice.from_api(slice_doc("x", ["fd00:10:244:1::14"],
                                              "IPv6"))
  assert v6.family == 6
  assert v6.endpoints[0].address == "fd00:10:244:1::14"
  # A non-canonical spelling is canonical in the tables.
  odd = model.EndpointSlice.from_api(
    slice_doc("y", ["FD00:10:244:1:0:0:0:14"], "IPv6"))
  assert odd.endpoints[0].address == "fd00:10:244:1::14"
  # An IPv4 slice keeps only IPv4 endpoints, and the other way round.
  assert model.EndpointSlice.from_api(
    slice_doc("z", ["fd00::1"])).endpoints == ()
  assert model.EndpointSlice.from_api(
    slice_doc("w", ["10.0.0.1"], "IPv6")).endpoints == ()
  assert model.EndpointSlice.from_api(
    slice_doc("f", ["a.example"], "FQDN")).endpoints == ()

def test_ipv6_clusterips_are_their_own_frontends():
  tables, warnings = svcs.plan_tables(cluster(), svcs.Numbers(), "n1",
                                      ipv6=True)
  assert not warnings
  assert tables["services"] == {"10.96.0.10:80/tcp=1",
                                "10.96.0.10:53/udp=3"}
  assert tables["services6"] == {"[fd00:10:96::a]:80/tcp=2",
                                 "[fd00:10:96::a]:53/udp=4"}
  assert tables["svc_backends6"] == {
    "2/[fd00:10:244:1::14]:8080", "2/[fd00:10:244:2::15]:8080",
    "4/[fd00:10:244:1::14]:5353", "4/[fd00:10:244:2::15]:5353"}
  # The IPv4 slice serves the IPv4 frontend only.
  assert not any(":" in b.split("/", 1)[1].rsplit(":", 1)[0]
                 for b in tables["svc_backends"])

def test_without_ipv6_the_tables_are_the_ipv4_ones():
  tables, _ = svcs.plan_tables(cluster(), svcs.Numbers(), "n1")
  assert set(tables) == {"services", "svc_backends"}
  fronts, backs, _ = svcs.plan(cluster(), svcs.Numbers(), "n1")
  assert (fronts, backs) == (tables["services"], tables["svc_backends"])

def test_ipv6_affinity_and_internal_local():
  doc = {**WEB, "spec": {**WEB["spec"], "sessionAffinity": "ClientIP",
                         "internalTrafficPolicy": "Local"}}
  tables, _ = svcs.plan_tables(cluster(svc=doc), svcs.Numbers(), "n1",
                               ipv6=True)
  assert all(f.endswith("+affinity") for f in tables["services6"])
  # Local: n1's endpoint only.
  assert all("fd00:10:244:1::14" in b for b in tables["svc_backends6"])

def test_an_ipv6_frontend_with_no_endpoint_keeps_its_frontend():
  c = cluster(slices=[slice_doc("web-4", ["10.244.1.20"])])
  tables, _ = svcs.plan_tables(c, svcs.Numbers(), "n1", ipv6=True)
  assert len(tables["services6"]) == 2
  assert tables["svc_backends6"] == set()

def test_terminating_ipv6_endpoints_stand_in_only_when_none_is_ready():
  c = cluster(slices=[
    slice_doc("a", ["fd00:10:244:1::14"], "IPv6"),
    slice_doc("b", ["fd00:10:244:1::15"], "IPv6", ready=False,
              terminating=True)])
  tables, _ = svcs.plan_tables(c, svcs.Numbers(), "n1", ipv6=True)
  assert not any("::15" in b for b in tables["svc_backends6"])
  c = cluster(slices=[slice_doc("b", ["fd00:10:244:1::15"], "IPv6",
                                ready=False, terminating=True)])
  tables, _ = svcs.plan_tables(c, svcs.Numbers(), "n1", ipv6=True)
  assert any("::15" in b for b in tables["svc_backends6"])

@pytest.mark.parametrize("label", ["service.kubernetes.io/headless",
                                   "service.kubernetes.io/service-proxy-name"])
def test_a_service_for_another_proxy_has_no_ipv6_frontend(label):
  doc = {**WEB, "metadata": {**WEB["metadata"], "labels": {label: "x"}}}
  tables, _ = svcs.plan_tables(cluster(svc=doc), svcs.Numbers(), "n1",
                               ipv6=True)
  assert tables["services6"] == set() and tables["svc_backends6"] == set()

def _nodeport(policy):
  spec = {**WEB["spec"], "type": "NodePort",
          "externalTrafficPolicy": policy,
          "ports": [{"name": "http", "port": 80, "protocol": "TCP",
                     "targetPort": "http", "nodePort": 30080}]}
  return {**WEB, "spec": spec}

@pytest.mark.parametrize("policy", ["Local", "Cluster"])
def test_an_ipv6_nodeport_keeps_its_traffic_policy(policy):
  # As over IPv4: `Local` reaches this node's endpoints only, `Cluster`
  # every endpoint -- one on another node through the uplink's IPv6
  # source NAT (`snat_remote` over `services6`).
  tables, _ = svcs.plan_tables(cluster(svc=_nodeport(policy)),
                               svcs.Numbers(), "n1", nodeports=True,
                               ipv6=True)

  def outside(table, origins, key, everyone):
    # The number a source outside the cluster is given: the frontend's
    # own (Cluster), or the one its origins name for "everyone" (Local).
    n = next(int(f.split("=")[1].split("+")[0]) for f in tables[table]
             if f.startswith(key))
    if policy == "Cluster":
      return n
    return next(int(o.split("=")[1]) for o in tables[origins]
                if o.startswith(f"{n}/{everyone}="))
  n = outside("services6", "svc_origins6", "[fc00::2]:30080/tcp", "::/0")
  want6 = ({f"{n}/[fd00:10:244:1::14]:8080"} if policy == "Local"
           else {f"{n}/[fd00:10:244:1::14]:8080",
                 f"{n}/[fd00:10:244:2::15]:8080"})
  assert {b for b in tables["svc_backends6"]
          if b.startswith(f"{n}/")} == want6
  n4 = outside("services", "svc_origins", "172.18.0.2:30080/tcp",
               "0.0.0.0/0")
  want4 = ({f"{n4}/10.244.1.20:8080"} if policy == "Local"
           else {f"{n4}/10.244.1.20:8080", f"{n4}/10.244.2.21:8080"})
  assert {b for b in tables["svc_backends"]
          if b.startswith(f"{n4}/")} == want4

def test_numbers_are_shared_and_survive_a_restart(tmp_path):
  path = tmp_path / "services.json"
  a = svcs.Numbers(str(path))
  first, _ = svcs.plan_tables(cluster(), a, "n1", ipv6=True)
  a.save()
  b = svcs.Numbers(str(path))
  again, _ = svcs.plan_tables(cluster(), b, "n1", ipv6=True)
  assert first == again
  numbers = [int(f.split("=")[1]) for t in ("services", "services6")
             for f in first[t]]
  assert len(numbers) == len(set(numbers))

def plan(c, **config):
  return translate.translate(c, ids.Allocator(),
                             translate.Config(node_name="n1", **config))

def test_a_dual_stack_policy_names_both_families():
  p = plan(cluster())
  assert ("endpoints pods { services = services services6 = services6 "
          "sockets = host }") in p.text
  assert "kind = service6\n  max = 4096\n  backends = svc_backends6" in (
    p.text)
  assert p.roles["services6"] == "service"
  assert p.roles["svc_backends6"] == "backend"
  assert p.tables["services6"]

def test_an_ipv4_only_cluster_keeps_its_text():
  single = cluster()
  for n in single.nodes.values():
    n.internal_ips6, n.pod_cidr6 = (), ""
  p = plan(single)
  assert "services6" not in p.text and "services6" not in p.tables
  # The IPv6 ClusterIP is there; with no IPv6 pod network it is not
  # translated, and the IPv4 text is the one IPv6 turned off gives.
  assert plan(cluster(), ipv6=False).text == p.text

@pytest.mark.parametrize("nodeports,masquerade,sockets", [
  (False, False, True), (True, False, True), (True, True, False),
  (False, True, True)])
def test_the_dual_stack_policy_compiles(nodeports, masquerade, sockets):
  from fwl import analyzer, emitter, parser
  p = plan(cluster(), nodeports=nodeports, masquerade=masquerade,
           sockets=sockets)
  program = analyzer.analyze(parser.parse(p.text))
  zones = {e.name: e for e in program.endpoints}
  assert zones["pods"].services6.resolved == "services6"
  if nodeports:
    assert zones["uplink"].services6.resolved == "services6"
    assert zones["uplink"].snat_remote
  elif "uplink" in zones:
    assert zones["uplink"].services6 is None
  files = emitter.emit_bundle(program)
  assert "fwl_svc6_xlate" in files["pods.tc_ingress.bpf.c"]
  if sockets:
    assert "fwl_sock_conn6" in files[emitter.SOCK_SOURCE]

def test_the_tables_files_read_back_ipv6(tmp_path):
  p = tmp_path / "services6.txt"
  p.write_text("# fd\n[FD00:10:96::A]:80/tcp 2+affinity\n"
               "[fd00:10:96::a]:53/udp=4\n")
  assert reconcile.read_table_file(str(p), "service") == {
    "[fd00:10:96::a]:80/tcp": "2+affinity",
    "[fd00:10:96::a]:53/udp": "4"}
  q = tmp_path / "svc_backends6.txt"
  q.write_text("2/[fd00:10:244:1:0::14]:8080\n")
  assert reconcile.read_table_file(str(q), "backend") == {
    "2/[fd00:10:244:1::14]:8080": None}

def sync(rec, c):
  p = translate.translate(c, ids.Allocator(), rec.config)
  return rec.sync(p, {}, lambda n: True)

def test_ipv6_backends_land_before_their_frontend(env):  # noqa: F811
  fd, rec, _config, _paths, _compiled, _tmp = env
  empty = cluster()
  empty.services.clear()
  empty.slices.clear()
  sync(rec, empty)
  fd.calls.clear()
  sync(rec, cluster())
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  tables = [t for _op, t, _e in batch[1]]
  assert tables.index("svc_backends6") < tables.index("services6")
  fd.calls.clear()
  sync(rec, empty)
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  tables = [t for _op, t, _e in batch[1]]
  assert tables.index("services6") < tables.index("svc_backends6")

def test_the_uplink_carries_the_nodes_ipv6_address(env):  # noqa: F811
  _fd, rec, _config, _paths, _compiled, _tmp = env
  p = plan(cluster(), nodeports=True)
  rec.config = translate.Config(node_name="n1", nodeports=True)
  rec.uplink = "eth0"
  rec.uplink_addr, rec.uplink_mac = "172.18.0.2", "02:42:ac:12:00:02"
  rec.uplink_addr6 = "fc00::2"
  attaches, _ = rec.endpoint_moves(p, {}, {"endpoints": []},
                                   lambda n: True)
  assert attaches == [{"ifname": "eth0", "ident": ids.HOST,
                       "zone": translate.UPLINK_ZONE,
                       "addrs": ["172.18.0.2", "fc00::2"],
                       "mac": "02:42:ac:12:00:02"}]
  listed = {"endpoints": [{"endpoint": "eth0", "zone": "uplink",
                           "present": True, "ident": 1,
                           "addrs": ["172.18.0.2"]}]}
  # Attached with IPv4 alone (before the cluster had IPv6): again.
  assert rec.endpoint_moves(p, {}, listed, lambda n: True)[0]

# --- Another node's NodePort, through the tunnel ----------------------------

def _backends_of(tables, ftable, btable, key):
  """The backends of frontend `key` in `ftable`."""
  n = next(int(f.split("=")[1].split("+")[0]) for f in tables[ftable]
           if f.startswith(key))
  return {b.split("/", 1)[1] for b in tables[btable]
          if b.startswith(f"{n}/")}

@pytest.mark.parametrize("policy", ["Local", "Cluster"])
def test_with_a_tunnel_another_nodes_nodeport_is_a_frontend_here(policy):
  # A pod's packet to n2's NodePort is translated at the pod's own veth:
  # left to n2's uplink, the reply of n2's backend would be routed into
  # the tunnel, past the uplink that gives it the NodePort back. It
  # reaches what n2's uplink would give the pod: every backend
  # (`Cluster`) or n2's own (`Local`), never through origins.
  tables, _ = svcs.plan_tables(cluster(svc=_nodeport(policy)),
                               svcs.Numbers(), "n1", nodeports=True,
                               ipv6=True, remote_nodeports=True)
  four = {"10.244.2.21:8080"} if policy == "Local" else {
    "10.244.1.20:8080", "10.244.2.21:8080"}
  six = {"[fd00:10:244:2::15]:8080"} if policy == "Local" else {
    "[fd00:10:244:1::14]:8080", "[fd00:10:244:2::15]:8080"}
  assert _backends_of(tables, "services", "svc_backends",
                      "172.18.0.3:30080/tcp") == four
  assert _backends_of(tables, "services6", "svc_backends6",
                      "[fc00::3]:30080/tcp") == six
  peers = [f for t in ("services", "services6") for f in tables[t]
           if f.startswith(("172.18.0.3:", "[fc00::3]:"))]
  assert len(peers) == 2
  assert not any("+origins" in f for f in peers)
  # This node's own NodePort is what it was.
  mine = [f for f in tables["services"] if f.startswith("172.18.0.2:")]
  assert len(mine) == 1
  assert mine[0].endswith("+origins") == (policy == "Local")

def test_without_a_tunnel_only_this_nodes_nodeports_are_frontends():
  tables, _ = svcs.plan_tables(cluster(svc=_nodeport("Cluster")),
                               svcs.Numbers(), "n1", nodeports=True,
                               ipv6=True)
  assert not any(f.startswith(("172.18.0.3:", "[fc00::3]:"))
                 for t in ("services", "services6") for f in tables[t])

def test_another_nodes_nodeport_needs_nodeports_on():
  tables, _ = svcs.plan_tables(cluster(svc=_nodeport("Cluster")),
                               svcs.Numbers(), "n1", ipv6=True,
                               remote_nodeports=True)
  assert not any(f.startswith(("172.18.0.3:", "[fc00::3]:"))
                 for t in ("services", "services6") for f in tables[t])

@pytest.mark.parametrize("routing,peers", [("tunnel", True),
                                           ("native", False)])
def test_the_routing_decides_whether_peers_nodeports_are_here(routing,
                                                              peers):
  p = plan(cluster(svc=_nodeport("Cluster")), nodeports=True,
           routing=routing)
  assert any(f.startswith("172.18.0.3:30080/") for f in
             p.tables["services"]) == peers
  assert any(f.startswith("[fc00::3]:30080/") for f in
             p.tables["services6"]) == peers
