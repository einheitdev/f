"""ClientIP session affinity with its timeout: the API, the tables, the
policy text, and the order fd sees them in.

A Service with `sessionAffinity: ClientIP` marks each of its frontends
`+affinity`, and puts each frontend's number in `svc_affinity` with the
Service's `sessionAffinityConfig.clientIP.timeoutSeconds` (10800 unless
it says otherwise). The policy names that table only while some Service
has ClientIP affinity, so a cluster without one compiles to the text it
always did (services.py, docs/FWL_V04_SPEC.md § Services).
"""

import datetime

import pytest

from f_agent import identity as ids
from f_agent import model
from f_agent import reconcile
from f_agent import services as svcs
from f_agent import translate
from test_loadbalancer import cluster, lb_doc, number_of, tables
from test_reconcile import env  # noqa: F401 - the fixture

def with_affinity(doc, timeout=None, affinity="ClientIP"):
  """`doc` with sessionAffinity and, if given, its timeout."""
  spec = dict(doc["spec"])
  spec["sessionAffinity"] = affinity
  if timeout is not None:
    spec["sessionAffinityConfig"] = {"clientIP": {"timeoutSeconds": timeout}}
  return {**doc, "spec": spec}

def timeouts(tabs):
  """{number: seconds} of the affinity table."""
  return {int(k): int(v) for k, v in
          (e.split("=") for e in tabs.get("svc_affinity", ()))}

# -- The API object ------------------------------------------------------------

@pytest.mark.parametrize("timeout,want", [
  (None, 10800), (5, 5), (86400, 86400), (999999, 86400), (0, 10800)])
def test_the_timeout_is_read_as_the_api_server_defaults_it(timeout, want):
  s = model.Service.from_api(with_affinity(lb_doc(), timeout))
  assert s.affinity and s.affinity_timeout == want

def test_no_affinity_has_no_timeout():
  doc = lb_doc()
  doc["spec"]["sessionAffinityConfig"] = {"clientIP": {"timeoutSeconds": 9}}
  s = model.Service.from_api(doc)
  assert not s.affinity and s.affinity_timeout == 0
  s = model.Service.from_api(with_affinity(lb_doc(), 9, affinity="None"))
  assert not s.affinity and s.affinity_timeout == 0

# -- The tables ----------------------------------------------------------------

def test_every_frontend_of_the_service_carries_its_timeout():
  t = tables(cluster(with_affinity(lb_doc(), 30)))
  fronts = {f.split("=")[0] for f in t["services"]}
  assert fronts == {"10.96.0.10:80/tcp", "172.18.0.2:30080/tcp",
                    "192.0.2.80:80/tcp"}
  got = timeouts(t)
  for key in fronts:
    n, flags = number_of(t["services"], key)
    assert flags == "affinity"
    assert got[n] == 30
  assert len(got) == 3

def test_the_default_timeout_is_three_hours():
  t = tables(cluster(with_affinity(lb_doc())))
  assert set(timeouts(t).values()) == {10800}

def test_without_client_ip_there_is_no_affinity_table():
  assert "svc_affinity" not in tables(cluster(lb_doc()))
  assert "svc_affinity" not in tables(cluster())

def test_behind_origins_the_frontends_own_number_has_the_timeout():
  doc = with_affinity(lb_doc(policy="Local"), 30)
  t = tables(cluster(doc))
  n, flags = number_of(t["services"], "192.0.2.80:80/tcp")
  assert flags == "affinity+origins"
  assert timeouts(t)[n] == 30
  # The `Local` number is no frontend: it reads the frontend's timeout.
  local = [int(e.split("=")[1]) for e in t["svc_origins"]
           if e.startswith(f"{n}/0.0.0.0/0")]
  assert local and local[0] not in timeouts(t)

def test_ipv6_frontends_share_the_table():
  t = tables(cluster(with_affinity(lb_doc(ips=("192.0.2.80",
                                               "2001:db8::80")), 60),
                     dual=True), ipv6=True)
  n6, flags = number_of(t["services6"], "[2001:db8::80]:80/tcp")
  assert flags == "affinity"
  assert timeouts(t)[n6] == 60
  assert "svc_affinity6" not in t

def test_two_services_keep_their_own_timeouts():
  c = cluster(with_affinity(lb_doc(), 30))
  other = with_affinity(lb_doc(), 600)
  other["metadata"] = {"namespace": "web", "name": "api"}
  other["spec"] = {**other["spec"], "clusterIP": "10.96.0.11",
                   "clusterIPs": ["10.96.0.11"], "type": "ClusterIP"}
  s = model.Service.from_api(other)
  c.services[s.key] = s
  t = tables(c)
  n_web, _ = number_of(t["services"], "10.96.0.10:80/tcp")
  n_api, _ = number_of(t["services"], "10.96.0.11:80/tcp")
  assert timeouts(t)[n_web] == 30 and timeouts(t)[n_api] == 600

def test_a_service_for_another_proxy_adds_no_timeout():
  doc = with_affinity(lb_doc(), 30)
  doc["metadata"]["labels"] = {
    "service.kubernetes.io/service-proxy-name": "other"}
  assert "svc_affinity" not in tables(cluster(doc))

# -- The policy text, and fd ---------------------------------------------------

def plan(c, dual=False):
  return translate.translate(c, ids.Allocator(),
                             translate.Config(node_name="n1", nodeports=True,
                                              ipv6=dual))

def test_the_table_joins_the_policy_only_with_client_ip():
  p = plan(cluster(with_affinity(lb_doc(), 30)))
  assert "  affinity = svc_affinity\n" in p.text
  assert "table svc_affinity {\n  kind = affinity\n" in p.text
  assert p.roles["svc_affinity"] == "affinity"
  assert plan(cluster(lb_doc())).text == plan(cluster()).text
  assert "affinity" not in plan(cluster(lb_doc())).text

def test_a_timeout_change_is_a_table_write_not_text():
  assert (plan(cluster(with_affinity(lb_doc(), 30))).text
          == plan(cluster(with_affinity(lb_doc(), 600))).text)

@pytest.mark.parametrize("dual", [False, True])
def test_the_policy_with_affinity_compiles(dual):
  from fwl import analyzer, emitter, parser
  p = plan(cluster(with_affinity(lb_doc(ips=("192.0.2.80",
                                             "2001:db8::80")), 30),
                   dual=dual), dual=dual)
  program = analyzer.analyze(parser.parse(p.text))
  zones = {e.name: e for e in program.endpoints}
  for zone in ("pods", "uplink"):
    assert zones[zone].affinity.resolved == "svc_affinity"
    if dual:
      assert zones[zone].affinity6.resolved == "svc_affinity"
  files = emitter.emit_bundle(program)
  assert "fwl_svc_choose(&f, front" in files["uplink.tc_ingress.bpf.c"]
  assert "fwl_svc_choose(&f, front" in files["pods.tc_ingress.bpf.c"]
  persistent = emitter.persistent_map_names(program)
  assert "fwl_svc_aff" in persistent
  assert ("fwl_svc6_aff" in persistent) == dual

def test_the_table_file_reads_back(tmp_path):
  p = tmp_path / "svc_affinity.txt"
  p.write_text("# fd\n7 30\n8=10800\n")
  assert reconcile.read_table_file(str(p), "affinity") == {
    "7": 30, "8": 10800}

def sync(rec, c):
  p = translate.translate(c, ids.Allocator(), rec.config)
  return rec.sync(p, {}, lambda n: True)

def test_timeouts_land_between_backends_and_frontends(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  rec.config.nodeports = True
  sync(rec, cluster(with_affinity(lb_doc(ips=("192.0.2.90",)), 30)))
  assert len(compiled) == 1
  fd.calls.clear()
  # A second address: tables only, no compile.
  doc = with_affinity(lb_doc(ips=("192.0.2.90", "192.0.2.91")), 30)
  stats = sync(rec, cluster(doc))
  assert not stats["compiled"] and len(compiled) == 1
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  order = [t for _op, t, _e in batch[1]]
  assert order.index("svc_backends") < order.index("svc_affinity")
  assert order.index("svc_affinity") < order.index("services")
  fd.calls.clear()
  sync(rec, cluster(with_affinity(lb_doc(ips=("192.0.2.90",)), 30)))
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  order = [t for op, t, _e in batch[1] if op == "del"]
  assert order.index("services") < order.index("svc_affinity")
  assert order.index("svc_affinity") < order.index("svc_backends")

def test_a_new_timeout_is_one_table_write(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  rec.config.nodeports = True
  sync(rec, cluster(with_affinity(lb_doc(), 30)))
  fd.calls.clear()
  stats = sync(rec, cluster(with_affinity(lb_doc(), 5)))
  assert not stats["compiled"] and len(compiled) == 1
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  assert {t for _op, t, _e in batch[1]} == {"svc_affinity"}
  assert set(rec.have["svc_affinity"].values()) == {5}

def test_the_first_and_last_client_ip_compile_once_each(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env
  rec.config.nodeports = True
  ticks = iter(range(10))
  start = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
  rec.now = lambda: start + datetime.timedelta(minutes=next(ticks))
  sync(rec, cluster(lb_doc()))
  assert len(compiled) == 1
  sync(rec, cluster(with_affinity(lb_doc(), 30)))
  assert len(compiled) == 2
  assert rec.have["svc_affinity"]
  sync(rec, cluster(lb_doc()))
  assert len(compiled) == 3
  assert "svc_affinity" not in rec.have

def test_the_table_is_used_where_kube_proxy_would():
  # services.uses_affinity is what joins the table to the policy.
  c = cluster(with_affinity(lb_doc(), 30))
  assert svcs.uses_affinity(c)
  assert not svcs.uses_affinity(cluster(lb_doc()))
