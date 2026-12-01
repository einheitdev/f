"""kube-proxy's /healthz, answered by f-agent where kube-proxy is gone."""

import http.client
import json
import socket

from f_agent import agent
from f_agent import proxyhealth

class Clock:
  """A clock the test moves."""

  def __init__(self, t=1_800_000_000.0):
    self.t = t

  def __call__(self):
    return self.t

def test_unhealthy_until_the_first_pass_then_healthy():
  clock = Clock()
  s = proxyhealth.State("n1", stale=60, clock=clock)
  status, data = s.answer("/healthz")
  assert status == 503
  assert json.loads(data)["nodeHealthy"] is False
  s.ok()
  status, data = s.answer("/healthz")
  doc = json.loads(data)
  assert status == 200
  assert doc["nodeName"] == "n1"
  assert doc["nodeHealthy"] is True and doc["nodeEligible"] is True
  assert doc["lastUpdated"] == doc["currentTime"]
  assert doc["currentTime"].endswith("Z")

def test_stale_after_the_bound():
  # The agent stopped reaching fd: the load balancer must drain the node.
  clock = Clock()
  s = proxyhealth.State("n1", stale=60, clock=clock)
  s.ok()
  clock.t += 60
  assert s.answer("/healthz")[0] == 200
  clock.t += 1
  assert s.answer("/healthz")[0] == 503
  assert s.answer("/livez")[0] == 503

def test_a_node_the_autoscaler_removes_is_drained_but_alive():
  clock = Clock()
  s = proxyhealth.State("n1", clock=clock)
  s.ok()
  s.node_taints(("ToBeDeletedByClusterAutoscaler",))
  status, data = s.answer("/healthz")
  assert status == 503 and json.loads(data)["nodeEligible"] is False
  status, data = s.answer("/livez")
  assert status == 200 and "nodeEligible" not in json.loads(data)
  s.node_taints(())
  assert s.answer("/healthz")[0] == 200

def test_a_held_port_is_asked_for_again(caplog):
  made = []

  def make(port, state):
    made.append(port)
    raise OSError(98, "Address already in use")
  e = proxyhealth.Endpoint(10256, proxyhealth.State("n1"), make_server=make)
  assert not e.bind()
  assert not e.bind()
  assert made == [10256, 10256]
  # Said once, not per try.
  said = [r for r in caplog.records if "cannot listen" in r.getMessage()]
  assert len(said) == 1

def test_served_over_http():
  # A real server on a free port of the loopback.
  with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
  state = proxyhealth.State("n1")
  state.ok()
  e = proxyhealth.Endpoint(
    port, state,
    make_server=lambda p, s: proxyhealth._Server(p, s, socket.AF_INET))
  assert e.bind()
  try:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/healthz")
    resp = conn.getresponse()
    assert resp.status == 200
    assert resp.getheader("Content-Type") == "application/json"
    assert json.loads(resp.read())["nodeHealthy"] is True
    conn.close()
  finally:
    e.close()

def test_the_flag(monkeypatch):
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.proxy_healthz_port == 0
  monkeypatch.setenv("F_PROXY_HEALTHZ", "10256")
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.proxy_healthz_port == proxyhealth.KUBE_PROXY_PORT
