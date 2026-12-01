"""Services and EndpointSlices into the frontend and backend tables:
what is written, what never compiles, and in what order fd sees it."""

import os

import pytest

from f_agent import identity as ids
from f_agent import model
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import translate
from test_reconcile import env  # noqa: F401 - the fixture

WEB = {
  "metadata": {"namespace": "web", "name": "web"},
  "spec": {"clusterIP": "10.96.0.10", "clusterIPs": ["10.96.0.10"],
           "type": "ClusterIP",
           "ports": [{"name": "http", "port": 80, "protocol": "TCP",
                      "targetPort": "http"},
                     {"name": "dns", "port": 53, "protocol": "UDP",
                      "targetPort": 5353}]},
}

def slice_doc(name, addrs, ready=True, terminating=False, node="n1",
              service="web"):
  return {
    "metadata": {"namespace": "web", "name": name,
                 "labels": {"kubernetes.io/service-name": service}},
    "addressType": "IPv4",
    "ports": [{"name": "http", "port": 8080, "protocol": "TCP"},
              {"name": "dns", "port": 5353, "protocol": "UDP"}],
    "endpoints": [{"addresses": [a], "nodeName": node,
                   "conditions": {"ready": ready, "serving": True,
                                  "terminating": terminating}}
                  for a in addrs],
  }

def cluster(addrs=("10.244.1.20", "10.244.1.21"), svc=None, slices=None):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  c.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24")
  s = model.Service.from_api(svc or WEB)
  c.services[s.key] = s
  for doc in slices if slices is not None else [slice_doc("web-1", addrs)]:
    sl = model.EndpointSlice.from_api(doc)
    c.slices[sl.key] = sl
  return c

def test_the_api_objects_are_read():
  s = model.Service.from_api(WEB)
  assert s.cluster_ips == ("10.96.0.10",)
  assert [(p.name, p.port, p.protocol) for p in s.ports] == [
    ("http", 80, "TCP"), ("dns", 53, "UDP")]
  sl = model.EndpointSlice.from_api(slice_doc("x", ["10.244.1.20"]))
  assert sl.service == "web"
  assert sl.endpoints[0] == model.Endpoint("10.244.1.20", True, True, False,
                                           "n1")
  v6 = dict(slice_doc("y", ["10.244.1.20"]), addressType="IPv6")
  assert model.EndpointSlice.from_api(v6).endpoints == ()

def test_each_port_is_a_frontend_with_its_backends():
  fronts, backs, warnings = svcs.plan(cluster(), svcs.Numbers())
  assert fronts == {"10.96.0.10:80/tcp=1", "10.96.0.10:53/udp=2"}
  assert backs == {"1/10.244.1.20:8080", "1/10.244.1.21:8080",
                   "2/10.244.1.20:5353", "2/10.244.1.21:5353"}
  assert not warnings

def test_affinity_marks_the_frontend():
  doc = {**WEB, "spec": {**WEB["spec"], "sessionAffinity": "ClientIP"}}
  fronts, _, _ = svcs.plan(cluster(svc=doc), svcs.Numbers())
  assert all(f.endswith("+affinity") for f in fronts)

def test_only_ready_endpoints_and_terminating_ones_as_a_last_resort():
  c = cluster(slices=[slice_doc("a", ["10.244.1.20"]),
                      slice_doc("b", ["10.244.1.21"], ready=False,
                                terminating=True)])
  _, backs, _ = svcs.plan(c, svcs.Numbers())
  assert not any("10.244.1.21" in b for b in backs)
  c = cluster(slices=[slice_doc("b", ["10.244.1.21"], ready=False,
                                terminating=True)])
  _, backs, _ = svcs.plan(c, svcs.Numbers())
  assert "1/10.244.1.21:8080" in backs

def test_a_service_with_no_endpoint_keeps_its_frontend():
  fronts, backs, _ = svcs.plan(cluster(slices=[]), svcs.Numbers())
  assert len(fronts) == 2 and not backs

def test_a_headless_service_and_another_services_slice_add_nothing():
  doc = {**WEB, "spec": {**WEB["spec"], "clusterIP": "None",
                         "clusterIPs": ["None"]}}
  fronts, _, _ = svcs.plan(cluster(svc=doc), svcs.Numbers())
  assert not fronts
  c = cluster(slices=[slice_doc("x", ["10.244.9.9"], service="other")])
  _, backs, _ = svcs.plan(c, svcs.Numbers())
  assert not backs

def test_sctp_is_said_and_skipped():
  doc = {**WEB, "spec": {**WEB["spec"], "ports": [
    {"name": "s", "port": 9, "protocol": "SCTP"}]}}
  fronts, _, warnings = svcs.plan(cluster(svc=doc), svcs.Numbers())
  assert not fronts and "SCTP" in warnings[0]

def _nodeport(policy=None):
  spec = {**WEB["spec"], "type": "NodePort", "ports": [
    {"name": "http", "port": 80, "protocol": "TCP", "nodePort": 30080}]}
  if policy is not None:
    spec["externalTrafficPolicy"] = policy
  return cluster(svc={**WEB, "spec": spec}, slices=[
    slice_doc("a", ["10.244.1.20"], node="n1"),
    slice_doc("b", ["10.244.2.20"], node="n2")])

def _backends_of(fronts, backs, prefix):
  n = next(f for f in fronts if f.startswith(prefix)).split("=")[1]
  return {b for b in backs if b.startswith(f"{n}/")}, n

def test_a_local_nodeport_goes_to_this_nodes_backends_but_for_the_node():
  c = _nodeport("Local")
  tables, _ = svcs.plan_tables(c, svcs.Numbers(), "n1", nodeports=True)
  fronts, backs = tables["services"], tables["svc_backends"]
  key = next(f for f in fronts if f.startswith("172.18.0.2:30080"))
  n = key.split("=")[1].split("+")[0]
  assert key.endswith("+origins")
  # From anywhere but this node: this node's backends, under a number
  # of their own; from the node itself: every backend.
  local = next(o.split("=")[1] for o in tables["svc_origins"]
               if o.startswith(f"{n}/0.0.0.0/0="))
  assert {b for b in backs if b.startswith(f"{local}/")} == {
    f"{local}/10.244.1.20:8080"}
  assert {b for b in backs if b.startswith(f"{n}/")} == {
    f"{n}/10.244.1.20:8080", f"{n}/10.244.2.20:8080"}
  fronts, backs, _ = svcs.plan(c, svcs.Numbers(), "n1", nodeports=True)
  # The ClusterIP still reaches both.
  got, m = _backends_of(fronts, backs, "10.96.0.10:80")
  assert got == {f"{m}/10.244.1.20:8080", f"{m}/10.244.2.20:8080"}
  off, _, _ = svcs.plan(c, svcs.Numbers(), "n1", nodeports=False)
  assert not any("30080" in f for f in off)

@pytest.mark.parametrize("policy", [None, "Cluster"])
def test_a_cluster_nodeport_goes_to_every_backend(policy):
  # The default: another node's backend is reached from this node's
  # address (the uplink's snat_remote), so every backend is the port's.
  c = _nodeport(policy)
  fronts, backs, _ = svcs.plan(c, svcs.Numbers(), "n1", nodeports=True)
  got, n = _backends_of(fronts, backs, "172.18.0.2:30080")
  assert got == {f"{n}/10.244.1.20:8080", f"{n}/10.244.2.20:8080"}

def test_numbers_survive_a_restart_and_are_forgotten_with_the_service(
    tmp_path):
  path = str(tmp_path / "services.json")
  numbers = svcs.Numbers(path)
  fronts, _, _ = svcs.plan(cluster(), numbers)
  numbers.save()
  again, _, _ = svcs.plan(cluster(), svcs.Numbers(path))
  assert again == fronts
  empty = model.Cluster()
  numbers.retain(set())
  numbers.save()
  assert svcs.plan(empty, svcs.Numbers(path))[0] == set()
  # A number is not reused for a different frontend.
  n = svcs.Numbers(path)
  assert n.get("10.96.0.99:80/tcp") == 3

def test_scaling_a_service_is_table_contents_never_text():
  a = translate.translate(cluster(("10.244.1.20",)), ids.Allocator(),
                          translate.Config(node_name="n1"))
  b = translate.translate(cluster(("10.244.1.20", "10.244.1.21",
                                   "10.244.1.22")), ids.Allocator(),
                          translate.Config(node_name="n1"))
  none = translate.translate(model.Cluster(), ids.Allocator(),
                             translate.Config(node_name="n1"))
  assert a.text == b.text == none.text
  assert len(b.tables["svc_backends"]) == 6
  assert a.roles["services"] == "service"
  assert a.roles["svc_backends"] == "backend"

def test_the_policy_names_the_tables_and_judges_after_translation():
  p = translate.translate(cluster(), ids.Allocator(),
                          translate.Config(node_name="n1"))
  assert "endpoints pods { services = services sockets = host }" in p.text
  assert "kind = service\n  max = 4096\n  backends = svc_backends" in p.text
  assert "svc_vips" not in p.text
  # The sender's egress is no longer re-judged at the receiver.
  assert "ident(pkt.src_ip, ipcache) in iso_eg" not in p.text

@pytest.mark.parametrize("nodeports,masquerade", [
  (False, False), (True, False), (False, True), (True, True)])
def test_the_generated_policy_compiles(nodeports, masquerade):
  from fwl import analyzer, parser
  p = translate.translate(cluster(), ids.Allocator(),
                          translate.Config(node_name="n1",
                                           nodeports=nodeports,
                                           masquerade=masquerade))
  program = analyzer.analyze(parser.parse(p.text))
  zones = {e.name: e for e in program.endpoints}
  assert zones["pods"].services.resolved == "services"
  assert ("uplink" in zones) == (nodeports or masquerade)
  if "uplink" in zones:
    up = zones["uplink"]
    assert up.source_check is False
    assert (up.services is not None) == nodeports
    assert up.snat_remote == nodeports
    assert (up.masquerade is not None) == masquerade
  assert ("cluster" in p.tables) == masquerade

def sync(rec, c):
  plan = translate.translate(c, ids.Allocator(), rec.config)
  return rec.sync(plan, {}, lambda n: True)

def test_backends_land_before_their_frontend_and_go_after_it(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  sync(rec, model.Cluster())
  fd.calls.clear()
  stats = sync(rec, cluster())
  assert not stats["compiled"] and len(compiled) == 1
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  tables = [t for _op, t, _e in batch[1]]
  assert tables.index("svc_backends") < tables.index("services")
  fd.calls.clear()
  sync(rec, model.Cluster())
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  tables = [t for _op, t, _e in batch[1]]
  assert all(op == "del" for op, _t, _e in batch[1])
  assert tables.index("services") < tables.index("svc_backends")

def test_a_scale_event_is_one_backend_entry(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  sync(rec, cluster(("10.244.1.20",)))
  fd.calls.clear()
  sync(rec, cluster(("10.244.1.20", "10.244.1.21")))
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  assert batch[1] == [("add", "svc_backends",
                       ("1/10.244.1.21:8080", "2/10.244.1.21:5353"))]
  assert len(compiled) == 1

def test_the_tables_files_read_back(tmp_path):
  p = tmp_path / "services.txt"
  p.write_text("# fd\n10.96.0.10:80/tcp 2+affinity\n10.96.0.10:53/udp=1\n")
  assert reconcile.read_table_file(str(p), "service") == {
    "10.96.0.10:80/tcp": "2+affinity", "10.96.0.10:53/udp": "1"}
  q = tmp_path / "svc_backends.txt"
  q.write_text("2/10.244.1.20:8080\n")
  assert reconcile.read_table_file(str(q), "backend") == {
    "2/10.244.1.20:8080": None}
  assert os.path.exists(q)

def test_the_uplink_is_the_interface_with_the_nodes_address():
  from f_agent import node
  out = ('[{"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]},'
         ' {"ifname": "eth0", "addr_info": [{"local": "172.18.0.2"}]}]')
  assert node.uplink_of(("172.18.0.2",), run=lambda argv: out) == "eth0"
  assert node.uplink_of(("10.9.9.9",), run=lambda argv: out) is None

def test_the_uplink_is_attached_to_its_zone_with_the_nodes_address(
    env):  # noqa: F811
  _fd, rec, config, _paths, _compiled, _tmp = env
  plan = translate.translate(cluster(), ids.Allocator(), config)
  rec.uplink = "eth0"
  rec.config = translate.Config(node_name="n1", nodeports=False,
                                masquerade=False)
  attaches, _ = rec.endpoint_moves(plan, {}, {"endpoints": []},
                                   lambda n: True)
  assert attaches == []
  rec.uplink_addr, rec.uplink_mac = "172.18.0.2", "02:42:ac:12:00:02"
  for nodeports, masquerade in ((True, False), (False, True)):
    rec.config = translate.Config(node_name="n1", nodeports=nodeports,
                                  masquerade=masquerade)
    attaches, _ = rec.endpoint_moves(plan, {}, {"endpoints": []},
                                     lambda n: True)
    assert attaches == [{"ifname": "eth0", "ident": ids.HOST,
                         "zone": translate.UPLINK_ZONE,
                         "addrs": ["172.18.0.2"],
                         "mac": "02:42:ac:12:00:02"}]
  listed = {"endpoints": [{"endpoint": "eth0", "zone": "uplink",
                           "present": True, "ident": 1,
                           "addrs": ["172.18.0.2"]}]}
  assert rec.endpoint_moves(plan, {}, listed, lambda n: True)[0] == []
  # Attached before it had an address (an older agent): attached again,
  # with it.
  listed["endpoints"][0]["addrs"] = []
  assert rec.endpoint_moves(plan, {}, listed, lambda n: True)[0]

def _internal(policy, slices):
  spec = {**WEB["spec"], "ports": [
    {"name": "http", "port": 80, "protocol": "TCP"}]}
  if policy is not None:
    spec["internalTrafficPolicy"] = policy
  return cluster(svc={**WEB, "spec": spec}, slices=slices)

def test_an_internal_local_clusterip_goes_to_this_nodes_backends_only():
  both = [slice_doc("a", ["10.244.1.20"], node="n1"),
          slice_doc("b", ["10.244.2.20"], node="n2")]
  fronts, backs, _ = svcs.plan(_internal("Local", both), svcs.Numbers(),
                               "n1")
  got, n = _backends_of(fronts, backs, "10.96.0.10:80")
  assert got == {f"{n}/10.244.1.20:8080"}
  fronts, backs, _ = svcs.plan(_internal("Cluster", both), svcs.Numbers(),
                               "n1")
  got, n = _backends_of(fronts, backs, "10.96.0.10:80")
  assert len(got) == 2

def test_an_internal_local_clusterip_with_none_here_refuses():
  # The frontend stays, with no backend: its connections are refused.
  there = [slice_doc("b", ["10.244.2.20"], node="n2")]
  fronts, backs, _ = svcs.plan(_internal("Local", there), svcs.Numbers(),
                               "n1")
  assert fronts == {"10.96.0.10:80/tcp=1"} and not backs

def test_an_internal_local_clusterip_falls_back_to_local_terminating():
  # A terminating endpoint here stands in, never a ready one elsewhere.
  c = _internal("Local", [
    slice_doc("a", ["10.244.1.20"], node="n1", ready=False,
              terminating=True),
    slice_doc("b", ["10.244.2.20"], node="n2")])
  fronts, backs, _ = svcs.plan(c, svcs.Numbers(), "n1")
  got, n = _backends_of(fronts, backs, "10.96.0.10:80")
  assert got == {f"{n}/10.244.1.20:8080"}

@pytest.mark.parametrize("label", ["service.kubernetes.io/service-proxy-name",
                                   "service.kubernetes.io/headless"])
def test_a_service_labelled_for_another_proxy_is_left_alone(label):
  # As kube-proxy does: no frontend, so its ClusterIP is not translated.
  doc = {"metadata": {**WEB["metadata"], "labels": {label: "x"}},
         "spec": WEB["spec"]}
  fronts, backs, _ = svcs.plan(cluster(svc=doc), svcs.Numbers())
  assert not fronts and not backs
  # Removing the label brings it back.
  fronts, _, _ = svcs.plan(cluster(svc=WEB), svcs.Numbers())
  assert len(fronts) == 2

@pytest.mark.parametrize("label", ["service.kubernetes.io/service-proxy-name",
                                   "service.kubernetes.io/headless"])
def test_a_slice_labelled_for_another_proxy_adds_no_backend(label):
  # kube-proxy filters EndpointSlices by the same labels as Services.
  doc = slice_doc("web-1", ["10.244.1.20"])
  doc["metadata"]["labels"][label] = "x"
  c = cluster(slices=[doc, slice_doc("web-2", ["10.244.1.21"])])
  fronts, backs, _ = svcs.plan(c, svcs.Numbers())
  assert len(fronts) == 2
  assert backs == {"1/10.244.1.21:8080", "2/10.244.1.21:5353"}
