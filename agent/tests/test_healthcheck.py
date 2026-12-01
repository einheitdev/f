"""Health-check node ports: kube-proxy's answers, from f-agent.

The servers are real (stdlib HTTP on loopback, on ports picked free for
the test), so what is checked is what a load balancer would read.
"""

import http.client
import socket

import pytest

from f_agent import healthcheck as hc
from f_agent import model

def svc_doc(name="web", policy="Local", kind="LoadBalancer", port=31001,
            labels=None):
  meta = {"namespace": "web", "name": name}
  if labels:
    meta["labels"] = labels
  spec = {"clusterIP": "10.96.0.10", "clusterIPs": ["10.96.0.10"],
          "type": kind, "externalTrafficPolicy": policy,
          "ports": [{"name": "http", "port": 80, "protocol": "TCP",
                     "nodePort": 30080}]}
  if port:
    spec["healthCheckNodePort"] = port
  return {"metadata": meta, "spec": spec}

def slice_doc(name, eps, service="web", family="IPv4"):
  return {
    "metadata": {"namespace": "web", "name": name,
                 "labels": {"kubernetes.io/service-name": service}},
    "addressType": family,
    "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
    "endpoints": [{"addresses": [a], "nodeName": node,
                   "conditions": {"ready": ready, "serving": True,
                                  "terminating": not ready}}
                  for a, node, ready in eps],
  }

def cluster(services=(), slices=()):
  c = model.Cluster()
  for d in services:
    s = model.Service.from_api(d)
    c.services[s.key] = s
  for d in slices:
    sl = model.EndpointSlice.from_api(d)
    c.slices[sl.key] = sl
  return c

def free_port():
  with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    return s.getsockname()[1]

def get(port, path="/healthz", host="127.0.0.1"):
  conn = http.client.HTTPConnection(host, port, timeout=5)
  try:
    conn.request("GET", path)
    r = conn.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode()
  finally:
    conn.close()

# -- What is answered ----------------------------------------------------------

def test_the_body_is_kube_proxys():
  check = hc.Check("web", "front-end", 2)
  assert hc.body(check, True).decode() == (
    '{\n\t"service": {\n\t\t"namespace": "web",\n'
    '\t\t"name": "front-end"\n\t},\n\t"localEndpoints": 2,\n'
    '\t"serviceProxyHealthy": true\n}')
  assert b'"serviceProxyHealthy": false' in hc.body(check, False)

@pytest.mark.parametrize("endpoints,healthy,want", [
  (1, True, 200), (3, True, 200), (0, True, 503), (1, False, 503),
  (0, False, 503)])
def test_the_status(endpoints, healthy, want):
  assert hc.status(hc.Check("a", "b", endpoints), healthy) == want

def test_only_local_ready_endpoints_count():
  c = cluster([svc_doc()], [slice_doc("s1", [
    ("10.244.1.5", "n1", True), ("10.244.1.6", "n1", False),
    ("10.244.2.7", "n2", True)]), slice_doc("s2", [
      ("10.244.1.5", "n1", True)])])
  assert hc.desired(c, "n1") == {31001: hc.Check("web", "web", 1)}
  assert hc.desired(c, "n2") == {31001: hc.Check("web", "web", 1)}
  assert hc.desired(c, "n3") == {31001: hc.Check("web", "web", 0)}

def test_only_terminating_endpoints_is_unhealthy():
  # The upstream spec "should fail health check node port if there are
  # only terminating endpoints".
  c = cluster([svc_doc()], [slice_doc("s1", [("10.244.1.6", "n1", False)])])
  (check,) = hc.desired(c, "n1").values()
  assert check.endpoints == 0 and hc.status(check, True) == 503

def test_a_dual_stack_service_counts_its_first_family_once():
  c = cluster([svc_doc()], [
    slice_doc("v4", [("10.244.1.5", "n1", True)]),
    slice_doc("v6", [("fd00::5", "n1", True), ("fd00::6", "n1", True)],
              family="IPv6")])
  assert hc.desired(c, "n1")[31001].endpoints == 1

@pytest.mark.parametrize("doc", [
  svc_doc(policy="Cluster"), svc_doc(kind="NodePort"), svc_doc(port=0),
  svc_doc(labels={"service.kubernetes.io/service-proxy-name": "other"})])
def test_only_a_local_load_balancer_has_one(doc):
  assert hc.desired(cluster([doc]), "n1") == {}

def test_two_services_on_one_port_answer_for_the_first():
  c = cluster([svc_doc("a"), svc_doc("b")])
  assert hc.desired(c, "n1") == {31001: hc.Check("web", "a", 0)}

# -- Served --------------------------------------------------------------------

@pytest.fixture
def checks():
  h = hc.HealthChecks()
  yield h
  h.close()

def test_a_node_with_an_endpoint_answers_200(checks):
  port = free_port()
  checks.update({port: hc.Check("web", "web", 2)}, healthy=True)
  status, headers, body = get(port)
  assert status == 200
  assert headers["Content-Type"] == "application/json"
  assert headers["X-Content-Type-Options"] == "nosniff"
  assert headers["X-Load-Balancing-Endpoint-Weight"] == "2"
  assert body == hc.body(hc.Check("web", "web", 2), True).decode()
  # Any path: kube-proxy's handler is mounted at `/`.
  assert get(port, "/")[0] == 200

def test_the_answer_follows_each_update(checks):
  port = free_port()
  checks.update({port: hc.Check("web", "web", 1)}, healthy=True)
  assert get(port)[0] == 200
  checks.update({port: hc.Check("web", "web", 0)}, healthy=True)
  status, _, body = get(port)
  assert status == 503 and '"localEndpoints": 0' in body
  checks.update({port: hc.Check("web", "web", 1)}, healthy=False)
  status, _, body = get(port)
  assert status == 503 and '"serviceProxyHealthy": false' in body
  assert checks.ports() == [port]

def test_a_port_is_closed_when_its_service_goes(checks):
  a, b = free_port(), free_port()
  checks.update({a: hc.Check("web", "a", 1), b: hc.Check("web", "b", 1)},
                healthy=True)
  assert get(a)[0] == get(b)[0] == 200
  checks.update({b: hc.Check("web", "b", 1)}, healthy=True)
  assert checks.ports() == [b]
  with pytest.raises(OSError):
    get(a)
  assert get(b)[0] == 200
  checks.update({}, healthy=True)
  assert checks.ports() == []
  with pytest.raises(OSError):
    get(b)

def test_ipv6_is_answered_on_the_same_port(checks):
  try:
    with socket.socket(socket.AF_INET6) as s:
      s.bind(("::1", 0))
  except OSError:
    pytest.skip("no IPv6 loopback here")
  port = free_port()
  checks.update({port: hc.Check("web", "web", 1)}, healthy=True)
  assert get(port, host="::1")[0] == 200
  assert get(port)[0] == 200

def test_a_port_in_use_is_said_and_tried_again(checks, caplog):
  holder = socket.socket()
  holder.bind(("0.0.0.0", 0))
  holder.listen()
  port = holder.getsockname()[1]
  checks.update({port: hc.Check("web", "web", 1)}, healthy=True)
  assert checks.ports() == []
  assert "cannot listen on port" in caplog.text
  # Said once while it stays held (kube-proxy bound it first), not at
  # every pass.
  checks.update({port: hc.Check("web", "web", 1)}, healthy=True)
  assert caplog.text.count("cannot listen on port") == 1
  holder.close()
  checks.update({port: hc.Check("web", "web", 1)}, healthy=True)
  assert checks.ports() == [port]
  assert get(port)[0] == 200

# -- The agent -----------------------------------------------------------------

class FakeChecks:
  """Records what the agent asks to be served."""

  def __init__(self):
    self.updates = []

  def update(self, checks, healthy):
    self.updates.append((dict(checks), healthy))

  def checks(self):
    return self.updates[-1][0] if self.updates else {}

  def close(self):
    pass

def test_the_agent_serves_what_each_pass_says(tmp_path):
  from f_agent import agent as agent_mod
  from f_agent import identity as ids
  from f_agent import reconcile
  from f_agent import translate
  from test_reconcile import FakeFd

  fake = FakeChecks()
  args = agent_mod.build_parser().parse_args([
    "--node-name", "n1", "--record-dir", str(tmp_path / "cni"),
    "--state-dir", str(tmp_path / "agent")])
  args.routes = False
  args.cni_conf_dir = ""
  config = translate.Config(node_name="n1", nodeports=True,
                            table_dir=str(tmp_path / "tables"))
  paths = reconcile.Paths(state_dir=str(tmp_path / "agent"),
                          compiled_dir=str(tmp_path / "compiled"),
                          record_dir=str(tmp_path / "cni"))
  rec = reconcile.Reconciler(FakeFd(), config, paths,
                             compiler=lambda *a: None)
  rec.sync = lambda plan, records, exists: {"compiled": False,
                                            "entries": 0, "relabels": 0}
  a = agent_mod.Agent(args, FakeFd(), None, rec, ids.Allocator(),
                      health=fake)
  c = cluster([svc_doc()], [slice_doc("s1", [("10.244.1.5", "n1", True)])])
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  a.once(c)
  assert fake.updates[-1] == ({31001: hc.Check("web", "web", 1)}, True)
  a.once(cluster())
  assert fake.updates[-1] == ({}, True)
  rec.config = translate.Config(node_name="n1", nodeports=False)
  a.once(c)
  assert fake.updates[-1] == ({}, True)
