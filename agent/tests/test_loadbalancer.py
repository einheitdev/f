"""LoadBalancer addresses and externalIPs: frontends, origins, and the
order fd sees them in.

A LoadBalancer's ingress addresses and a Service's externalIPs are
frontends like a NodePort's, served with `nodeports`. With
`externalTrafficPolicy: Cluster` and no source ranges they are a
ClusterIP's twins; otherwise they carry `+origins` and the origin tables
classify their sources: source ranges admit, and with `Local` the
cluster's own sources reach a ClusterIP's backends while the wire's
reach this node's (services.py).
"""

import datetime
import ipaddress
import random

import pytest

from f_agent import healthcheck
from f_agent import identity as ids
from f_agent import model
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import translate
from test_reconcile import env  # noqa: F401 - the fixture

def lb_doc(ips=("192.0.2.80",), policy=None, ranges=None, ext=None,
           mode=None, kind="LoadBalancer", internal=None, hc=0):
  spec = {"clusterIP": "10.96.0.10", "clusterIPs": ["10.96.0.10"],
          "type": kind,
          "ports": [{"name": "http", "port": 80, "protocol": "TCP",
                     "targetPort": "http", "nodePort": 30080}]}
  if policy:
    spec["externalTrafficPolicy"] = policy
  if internal:
    spec["internalTrafficPolicy"] = internal
  if ranges is not None:
    spec["loadBalancerSourceRanges"] = list(ranges)
  if ext is not None:
    spec["externalIPs"] = list(ext)
  if hc:
    spec["healthCheckNodePort"] = hc
  ingress = []
  for ip in ips:
    ing = {"ip": ip}
    if mode:
      ing["ipMode"] = mode
    ingress.append(ing)
  return {"metadata": {"namespace": "web", "name": "web"}, "spec": spec,
          "status": {"loadBalancer": {"ingress": ingress}}}

def slice_doc(name, addrs, node, family="IPv4", ready=True):
  return {
    "metadata": {"namespace": "web", "name": name,
                 "labels": {"kubernetes.io/service-name": "web"}},
    "addressType": family,
    "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
    "endpoints": [{"addresses": [a], "nodeName": node,
                   "conditions": {"ready": ready, "serving": True,
                                  "terminating": not ready}}
                  for a in addrs],
  }

def cluster(doc=None, dual=False):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24",
                             ("fc00::2",) if dual else (),
                             "fd00:10:244:1::/64" if dual else "")
  c.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24",
                             ("fc00::3",) if dual else (),
                             "fd00:10:244:2::/64" if dual else "")
  if doc is not None:
    s = model.Service.from_api(doc)
    c.services[s.key] = s
  docs = [slice_doc("web-a", ["10.244.1.20"], "n1"),
          slice_doc("web-b", ["10.244.2.21"], "n2")]
  if dual:
    docs += [slice_doc("web-6a", ["fd00:10:244:1::14"], "n1", "IPv6"),
             slice_doc("web-6b", ["fd00:10:244:2::15"], "n2", "IPv6")]
  for d in docs:
    sl = model.EndpointSlice.from_api(d)
    c.slices[sl.key] = sl
  return c

def tables(c, nodeports=True, ipv6=False, numbers=None):
  out, warnings = svcs.plan_tables(c, numbers or svcs.Numbers(), "n1",
                                   nodeports, ipv6=ipv6)
  assert not warnings
  return out

def number_of(fronts, key):
  """The number of frontend `key` and its flags."""
  for f in fronts:
    k, v = f.split("=", 1)
    if k == key:
      n, _, flags = v.partition("+")
      return int(n), flags
  raise KeyError(key)

def backends(tabs, n, table="svc_backends"):
  return {b.split("/", 1)[1] for b in tabs[table]
          if int(b.split("/", 1)[0]) == n}

def origins(tabs, n, table="svc_origins"):
  out = {}
  for e in tabs.get(table, ()):
    k, v = e.split("=")
    num, net = k.split("/", 1)
    if int(num) == n:
      out[net] = int(v)
  return out

# -- The API objects -----------------------------------------------------------

def test_the_api_objects_are_read():
  s = model.Service.from_api(lb_doc(
    ips=("192.0.2.80", "2001:db8::80"), ranges=["203.0.113.9/24", "bad",
                                                "2001:db8:5::/48"],
    ext=["198.51.100.1", "2001:DB8::1"], policy="Local", hc=31999))
  assert s.lb_ips == ("192.0.2.80",) and s.lb_ips6 == ("2001:db8::80",)
  assert s.external_ips == ("198.51.100.1",)
  assert s.external_ips6 == ("2001:db8::1",)
  assert s.source_ranges == ("203.0.113.0/24", "2001:db8:5::/48")
  assert s.health_check_node_port == 31999 and s.local_only

def test_a_proxying_load_balancer_address_is_not_ours():
  s = model.Service.from_api(lb_doc(mode="Proxy"))
  assert s.lb_ips == ()
  assert model.Service.from_api(lb_doc(mode="VIP")).lb_ips == (
    "192.0.2.80",)

def test_only_a_load_balancer_has_load_balancer_addresses():
  # A Service turned from LoadBalancer to NodePort keeps a stale status
  # for a moment; its addresses are not frontends any longer.
  assert model.Service.from_api(lb_doc(kind="NodePort")).lb_ips == ()

# -- Frontends -----------------------------------------------------------------

def test_without_nodeports_no_external_address_is_served():
  t = tables(cluster(lb_doc(ext=["198.51.100.1"])), nodeports=False)
  assert not any(f.startswith(("192.0.2.80", "198.51.100.1"))
                 for f in t["services"])
  assert "svc_origins" not in t

def test_a_cluster_lb_is_a_clusterips_twin():
  t = tables(cluster(lb_doc()))
  n, flags = number_of(t["services"], "192.0.2.80:80/tcp")
  assert flags == ""
  assert backends(t, n) == {"10.244.1.20:8080", "10.244.2.21:8080"}
  assert "svc_origins" not in t

def test_a_cluster_lb_changes_no_policy_text():
  none = translate.translate(cluster(), ids.Allocator(),
                             translate.Config(node_name="n1", nodeports=True))
  lb = translate.translate(cluster(lb_doc(ext=["198.51.100.1"])),
                           ids.Allocator(),
                           translate.Config(node_name="n1", nodeports=True))
  assert lb.text == none.text
  assert set(lb.tables) == set(none.tables)

def test_source_ranges_admit_only_their_sources():
  t = tables(cluster(lb_doc(ranges=["203.0.113.0/24", "198.51.100.7/32"])))
  n, flags = number_of(t["services"], "192.0.2.80:80/tcp")
  assert flags == "origins"
  assert origins(t, n) == {"203.0.113.0/24": n, "198.51.100.7/32": n}
  assert backends(t, n) == {"10.244.1.20:8080", "10.244.2.21:8080"}

def test_local_splits_the_cluster_from_the_wire():
  t = tables(cluster(lb_doc(policy="Local")))
  n, flags = number_of(t["services"], "192.0.2.80:80/tcp")
  assert flags == "origins"
  got = origins(t, n)
  local = got["0.0.0.0/0"]
  assert local != n
  assert got == {"0.0.0.0/0": local, "10.244.1.0/24": n,
                 "10.244.2.0/24": n, "172.18.0.2/32": n}
  # The cluster's own sources: every backend. The wire: this node's.
  assert backends(t, n) == {"10.244.1.20:8080", "10.244.2.21:8080"}
  assert backends(t, local) == {"10.244.1.20:8080"}

def test_local_with_internal_local_keeps_the_cluster_on_this_node():
  t = tables(cluster(lb_doc(policy="Local", internal="Local")))
  n, _ = number_of(t["services"], "192.0.2.80:80/tcp")
  assert backends(t, n) == {"10.244.1.20:8080"}

def test_local_on_a_node_without_a_backend_has_an_empty_local_set():
  c = cluster(lb_doc(policy="Local"))
  for k in list(c.slices):
    if c.slices[k].name == "web-a":
      del c.slices[k]
  t = tables(c)
  n, _ = number_of(t["services"], "192.0.2.80:80/tcp")
  local = origins(t, n)["0.0.0.0/0"]
  assert backends(t, local) == set()
  assert backends(t, n) == {"10.244.2.21:8080"}

def test_local_with_ranges_nests_them_with_the_cluster():
  t = tables(cluster(lb_doc(policy="Local", ranges=[
    "203.0.113.0/24", "10.244.0.0/16", "10.244.2.128/25"])))
  n, _ = number_of(t["services"], "192.0.2.80:80/tcp")
  got = origins(t, n)
  local = got["203.0.113.0/24"]
  assert local != n
  # A range inside the cluster is the cluster's; the pod CIDRs inside
  # a range are too; this node's address is in no range, so it has no
  # entry and is refused, as kube-proxy's firewall refuses it.
  assert got == {"203.0.113.0/24": local, "10.244.0.0/16": local,
                 "10.244.2.128/25": n, "10.244.1.0/24": n,
                 "10.244.2.0/24": n}

def test_ranges_do_not_apply_to_external_ips():
  t = tables(cluster(lb_doc(ips=(), ranges=["203.0.113.0/24"],
                            ext=["198.51.100.1"])))
  n, flags = number_of(t["services"], "198.51.100.1:80/tcp")
  assert flags == "" and backends(t, n) == {"10.244.1.20:8080",
                                            "10.244.2.21:8080"}

def test_a_local_external_ip_is_split_like_a_load_balancer():
  t = tables(cluster(lb_doc(ips=(), policy="Local", ext=["198.51.100.1"],
                            kind="ClusterIP")))
  n, flags = number_of(t["services"], "198.51.100.1:80/tcp")
  assert flags == "origins"
  local = origins(t, n)["0.0.0.0/0"]
  assert backends(t, local) == {"10.244.1.20:8080"}

def test_a_proxying_address_has_no_frontend():
  t = tables(cluster(lb_doc(mode="Proxy", policy="Local")))
  assert not any(f.startswith("192.0.2.80") for f in t["services"])
  # The only origins are the `Local` NodePort's, not the address's.
  n, _ = number_of(t["services"], "172.18.0.2:30080/tcp")
  assert {e.split("/", 1)[0] for e in t["svc_origins"]} == {str(n)}

def test_ipv6_addresses_are_ipv6_frontends_with_ipv6_origins():
  t = tables(cluster(lb_doc(ips=("192.0.2.80", "2001:db8::80"),
                            policy="Local",
                            ranges=["2001:db8:5::/48", "203.0.113.0/24"]),
                     dual=True), ipv6=True)
  n6, flags = number_of(t["services6"], "[2001:db8::80]:80/tcp")
  assert flags == "origins"
  got = origins(t, n6, "svc_origins6")
  local = got["2001:db8:5::/48"]
  assert got == {"2001:db8:5::/48": local}
  assert backends(t, local, "svc_backends6") == {"[fd00:10:244:1::14]:8080"}
  assert backends(t, n6, "svc_backends6") == {
    "[fd00:10:244:1::14]:8080", "[fd00:10:244:2::15]:8080"}
  n4, _ = number_of(t["services"], "192.0.2.80:80/tcp")
  assert set(origins(t, n4)) == {"203.0.113.0/24"}

def test_an_ipv6_local_lb_without_ranges_splits_by_the_ipv6_cluster():
  t = tables(cluster(lb_doc(ips=("2001:db8::80",), policy="Local"),
                     dual=True), ipv6=True)
  n6, _ = number_of(t["services6"], "[2001:db8::80]:80/tcp")
  got = origins(t, n6, "svc_origins6")
  assert got["fd00:10:244:1::/64"] == n6 == got["fd00:10:244:2::/64"]
  assert got["fc00::2/128"] == n6
  assert got["::/0"] != n6

def test_a_local_nodeport_short_circuits_the_node_only():
  # kube-proxy's short circuit for a NodePort is `--src-type LOCAL`: the
  # node itself reaches every backend through a `Local` NodePort
  # (upstream: "should implement NodePort and HealthCheckNodePort
  # correctly when ExternalTrafficPolicy changes", from a hostNetwork
  # pod on a node with no endpoint), while a pod, like the wire, gets
  # this node's backends and is refused on a node with none (upstream:
  # "should fallback to local terminating endpoints when there are no
  # ready endpoints with externalTrafficPolicy=Local").
  for doc in (lb_doc(ips=(), policy="Local"), lb_doc(policy="Local")):
    t = tables(cluster(doc))
    n, flags = number_of(t["services"], "172.18.0.2:30080/tcp")
    assert flags == "origins"
    got = origins(t, n)
    local = got["0.0.0.0/0"]
    assert got == {"0.0.0.0/0": local, "172.18.0.2/32": n}
    assert backends(t, n) == {"10.244.1.20:8080", "10.244.2.21:8080"}
    assert backends(t, local) == {"10.244.1.20:8080"}

def test_a_cluster_nodeport_needs_no_origins():
  t = tables(cluster(lb_doc(ips=())))
  n, flags = number_of(t["services"], "172.18.0.2:30080/tcp")
  assert flags == "" and "svc_origins" not in t
  assert backends(t, n) == {"10.244.1.20:8080", "10.244.2.21:8080"}

def test_an_address_change_moves_the_frontend_and_forgets_the_old():
  numbers = svcs.Numbers()
  before = tables(cluster(lb_doc(policy="Local")), numbers=numbers)
  after = tables(cluster(lb_doc(ips=("192.0.2.81",), policy="Local")),
                 numbers=numbers)
  assert not any(f.startswith("192.0.2.80") for f in after["services"])
  n, _ = number_of(after["services"], "192.0.2.81:80/tcp")
  assert origins(after, n)
  old, _ = number_of(before["services"], "192.0.2.80:80/tcp")
  assert not origins(after, old)
  assert "192.0.2.80:80/tcp" not in numbers._n
  assert "local:192.0.2.80:80/tcp" not in numbers._n

def test_removing_the_service_removes_everything():
  numbers = svcs.Numbers()
  tables(cluster(lb_doc(policy="Local", ranges=["203.0.113.0/24"])),
         numbers=numbers)
  gone = tables(cluster(), numbers=numbers)
  assert gone == {"services": set(), "svc_backends": set()}
  assert numbers._n == {}

def test_the_origins_say_what_kube_proxy_says():
  # Every source a random set of ranges and the cluster could meet,
  # through the longest-prefix reading the datapath does, against the
  # chains kube-proxy writes: the firewall, then the short circuit.
  rng = random.Random(7)
  inside = [ipaddress.ip_network(p) for p in (
    "10.244.1.0/24", "10.244.2.0/24", "172.18.0.2/32")]
  pool = ["10.0.0.0/8", "10.244.0.0/16", "10.244.1.128/25",
          "172.18.0.0/16", "203.0.113.0/24", "0.0.0.0/0",
          "10.244.2.7/32"]
  for _ in range(200):
    ranges = [ipaddress.ip_network(p)
              for p in rng.sample(pool, rng.randrange(0, 4))]
    local = rng.choice([None, 9])
    got = svcs.origin_entries(7, local, ranges, set(inside))
    for _ in range(30):
      src = ipaddress.IPv4Address(rng.choice([
        "10.244.1.5", "10.244.1.200", "10.244.2.7", "10.244.3.1",
        "172.18.0.2", "172.18.0.3", "203.0.113.5", "198.51.100.1",
        "10.1.2.3"]))
      hits = [n for n in got if src in n]
      reading = got[max(hits, key=lambda n: n.prefixlen)] if hits else None
      allowed = not ranges or any(src in r for r in ranges)
      if not allowed:
        want = None
      elif local is not None and not any(src in c for c in inside):
        want = local
      else:
        want = 7
      assert reading == want, (ranges, local, src, got)

# -- A hostname, no address (AWS) ---------------------------------------------
#
# AWS's classic and network load balancers write `hostname` and no `ip`
# into the status. kube-proxy keeps only entries with an `ip` and a VIP
# mode (pkg/proxy/serviceport.go, newBaseServiceInfo), and applies
# loadBalancerSourceRanges only to those addresses (its firewall chain
# is for LoadBalancer VIPs). Such a load balancer reaches the nodes at
# the node port; f serves that exactly as it serves any NodePort.

def aws_doc(policy=None, ranges=None, hc=0, extra=()):
  doc = lb_doc(ips=(), policy=policy, ranges=ranges, hc=hc)
  doc["status"]["loadBalancer"]["ingress"] = [
    {"hostname": "a1b2-123.eu-west-1.elb.amazonaws.com"}] + list(extra)
  return doc

def test_a_hostname_is_no_load_balancer_address():
  s = model.Service.from_api(aws_doc())
  assert s.lb_ips == () and s.lb_ips6 == ()
  # An entry with both is an address, as for kube-proxy.
  both = model.Service.from_api(aws_doc(extra=[
    {"hostname": "x.example", "ip": "192.0.2.90"}]))
  assert both.lb_ips == ("192.0.2.90",)

def test_a_hostname_only_lb_is_its_nodeport():
  t = tables(cluster(aws_doc()))
  assert {f.split("=")[0] for f in t["services"]} == {
    "10.96.0.10:80/tcp", "172.18.0.2:30080/tcp"}
  n, flags = number_of(t["services"], "172.18.0.2:30080/tcp")
  assert flags == "" and "svc_origins" not in t
  assert backends(t, n) == {"10.244.1.20:8080", "10.244.2.21:8080"}

def test_a_hostname_only_lb_compiles_to_what_a_nodeport_does():
  nodeport = plan(cluster(lb_doc(ips=(), kind="NodePort")))
  aws = plan(cluster(aws_doc()))
  assert aws.text == nodeport.text
  assert aws.tables == nodeport.tables

def test_a_hostname_only_local_lb_keeps_the_client_on_this_node():
  t = tables(cluster(aws_doc(policy="Local", hc=31999)))
  n, flags = number_of(t["services"], "172.18.0.2:30080/tcp")
  assert flags == "origins"
  got = origins(t, n)
  local = got["0.0.0.0/0"]
  assert got == {"0.0.0.0/0": local, "172.18.0.2/32": n}
  assert backends(t, local) == {"10.244.1.20:8080"}
  # The load balancer's health check finds the nodes with a backend.
  c = cluster(aws_doc(policy="Local", hc=31999))
  assert healthcheck.desired(c, "n1")[31999].endpoints == 1
  for k in list(c.slices):
    if c.slices[k].name == "web-a":
      del c.slices[k]
  assert healthcheck.desired(c, "n1")[31999].endpoints == 0

@pytest.mark.parametrize("policy", [None, "Local"])
def test_source_ranges_do_not_apply_at_the_nodeport(policy):
  # As under kube-proxy: the cloud filters at the load balancer (AWS
  # writes the ranges into its security groups), and a NodePort is
  # reachable from anywhere that reaches the node.
  t = tables(cluster(aws_doc(policy=policy, ranges=["203.0.113.0/24"])))
  n, flags = number_of(t["services"], "172.18.0.2:30080/tcp")
  if policy is None:
    assert flags == "" and "svc_origins" not in t
  else:
    assert "203.0.113.0/24" not in origins(t, n)
    assert set(origins(t, n)) == {"0.0.0.0/0", "172.18.0.2/32"}

# -- The policy text, and fd ---------------------------------------------------

def plan(c, dual=False, **config):
  return translate.translate(c, ids.Allocator(),
                             translate.Config(node_name="n1", nodeports=True,
                                              ipv6=dual, **config))

def test_origins_join_the_policy_only_when_a_frontend_needs_them():
  p = plan(cluster(lb_doc(policy="Local")))
  assert "  origins = svc_origins\n" in p.text
  assert "table svc_origins {\n  kind = origin\n" in p.text
  assert p.roles["svc_origins"] == "origin"
  assert "svc_origins6" not in p.text
  assert plan(cluster(lb_doc())).text == plan(cluster()).text

@pytest.mark.parametrize("dual", [False, True])
def test_the_policy_with_origins_compiles(dual):
  from fwl import analyzer, emitter, parser
  p = plan(cluster(lb_doc(ips=("192.0.2.80", "2001:db8::80"),
                          policy="Local", ranges=["203.0.113.0/24"]),
                   dual=dual), dual=dual)
  program = analyzer.analyze(parser.parse(p.text))
  zones = {e.name: e for e in program.endpoints}
  for zone in ("pods", "uplink"):
    assert zones[zone].origins.resolved == "svc_origins"
    if dual:
      assert zones[zone].origins6.resolved == "svc_origins6"
  files = emitter.emit_bundle(program)
  assert "FWL_SVC_STAT_FILTERED" in files["uplink.tc_ingress.bpf.c"]
  assert ("svc_origins6" in p.tables) == dual

def test_a_local_nodeport_alone_brings_the_origins_and_compiles():
  from fwl import analyzer, emitter, parser
  p = plan(cluster(lb_doc(ips=(), policy="Local")))
  assert "  origins = svc_origins\n" in p.text
  program = analyzer.analyze(parser.parse(p.text))
  zones = {e.name: e for e in program.endpoints}
  assert zones["uplink"].origins.resolved == "svc_origins"
  assert emitter.emit_bundle(program)

def test_the_tables_files_read_back(tmp_path):
  p = tmp_path / "svc_origins.txt"
  p.write_text("# fd\n7/10.244.1.9/24 7\n7/0.0.0.0/0=8\n")
  assert reconcile.read_table_file(str(p), "origin") == {
    "7/10.244.1.0/24": 7, "7/0.0.0.0/0": 8}
  q = tmp_path / "svc_origins6.txt"
  q.write_text("3/FD00::/8=4\n")
  assert reconcile.read_table_file(str(q), "origin") == {"3/fd00::/8": 4}

def sync(rec, c):
  p = translate.translate(c, ids.Allocator(), rec.config)
  return rec.sync(p, {}, lambda n: True)

def test_origins_land_between_backends_and_frontends(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  rec.config.nodeports = True
  sync(rec, cluster(lb_doc(policy="Local", ips=("192.0.2.90",))))
  assert len(compiled) == 1
  fd.calls.clear()
  # A second Local address: tables only, no compile.
  doc = lb_doc(policy="Local", ips=("192.0.2.90", "192.0.2.91"))
  stats = sync(rec, cluster(doc))
  assert not stats["compiled"] and len(compiled) == 1
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  order = [t for _op, t, _e in batch[1]]
  assert order.index("svc_backends") < order.index("svc_origins")
  assert order.index("svc_origins") < order.index("services")
  fd.calls.clear()
  sync(rec, cluster(lb_doc(policy="Local", ips=("192.0.2.90",))))
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  order = [t for op, t, _e in batch[1] if op == "del"]
  assert order.index("services") < order.index("svc_origins")
  assert order.index("svc_origins") < order.index("svc_backends")

def test_the_first_and_last_origin_compile_once_each(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  rec.config.nodeports = True
  # Each bundle is named for its time: let the clock move between them.
  ticks = iter(range(10))
  start = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
  rec.now = lambda: start + datetime.timedelta(minutes=next(ticks))
  sync(rec, cluster(lb_doc()))
  assert len(compiled) == 1
  sync(rec, cluster(lb_doc(policy="Local")))
  assert len(compiled) == 2
  assert rec.have["svc_origins"]
  sync(rec, cluster())
  assert len(compiled) == 3
  assert "svc_origins" not in rec.have
