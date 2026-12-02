"""Socket-level Services in the agent: the policy, and the API's address.

With `sockets = host` in the policy, fd translates a ClusterIP for every
socket of the node -- this agent's included -- so the agent reaches the
API server through the `kubernetes` Service's ClusterIP. A new node's
fd holds no frontend yet, so `api-host` seeds one; and an address that
does not answer falls back to the next.
"""

import argparse
import http.server
import json
import socket
import threading

import pytest

from f_agent import agent
from f_agent import kube
from f_agent import model
from f_agent import identity as ids
from f_agent import services as svcs
from f_agent import translate

ENV = {"KUBERNETES_SERVICE_HOST": "10.96.0.1",
       "KUBERNETES_SERVICE_PORT": "443"}


def _args(**kw):
  base = {"socket_lb": True, "api_host": None, "api_port": None}
  base.update(kw)
  return argparse.Namespace(**base)


class TableFd:
  """fd's table verbs, in memory."""

  def __init__(self, entries=()):
    self.tables = {"services": list(entries), "svc_backends": []}
    self.batches = []

  def table_list(self, name=None):
    return {"name": name, "entries": list(self.tables.get(name, []))}

  def table_batch(self, ops):
    self.batches.append(ops)
    for o in ops:
      self.tables.setdefault(o["table"], []).extend(o["entries"])
    return {"ok": True}


def test_the_policy_translates_the_nodes_sockets_by_default():
  plan = translate.translate(model.Cluster(), ids.Allocator(),
                             translate.Config(node_name="n1"))
  assert "endpoints pods { services = services sockets = host }" in (
    plan.text)
  off = translate.translate(model.Cluster(), ids.Allocator(),
                            translate.Config(node_name="n1", sockets=False))
  assert "endpoints pods { services = services }" in off.text
  assert "sockets" not in off.text.split("endpoints pods", 1)[1].split(
    "\n", 1)[0]


def test_the_generated_policy_compiles_with_its_socket_object(tmp_path):
  """fwl accepts what the agent writes, and the bundle has the object."""
  fwl = pytest.importorskip("fwl")
  from fwl import analyzer, emitter, parser
  del fwl
  plan = translate.translate(model.Cluster(), ids.Allocator(),
                             translate.Config(node_name="n1",
                                              table_dir=str(tmp_path),
                                              nodeports=True))
  program = analyzer.analyze(parser.parse(plan.text))
  assert analyzer.socket_zone(program).name == "pods"
  assert emitter.SOCK_SOURCE in emitter.emit_bundle(program)


def test_with_socket_lb_the_api_is_its_clusterip_then_api_host():
  addrs = agent.api_addresses(_args(api_host="172.18.0.2",
                                    api_port="6443"), ENV)
  assert addrs == [("10.96.0.1", "443"), ("172.18.0.2", "6443")]
  assert agent.api_addresses(_args(), ENV) == [("10.96.0.1", "443")]


def test_without_socket_lb_api_host_is_the_only_address():
  addrs = agent.api_addresses(_args(socket_lb=False, api_host="172.18.0.2",
                                    api_port="6443"), ENV)
  assert addrs == [("172.18.0.2", "6443")]
  assert agent.api_addresses(_args(socket_lb=False), ENV) == [
    ("10.96.0.1", "443")]


def test_a_new_node_seeds_the_kubernetes_frontend(tmp_path):
  fd = TableFd()
  numbers = svcs.Numbers(str(tmp_path / "services.json"))
  said = svcs.seed_api(fd, numbers, ("10.96.0.1", "443"),
                       ("172.18.0.2", "6443"))
  n = numbers.get("10.96.0.1:443/tcp")
  assert fd.tables["services"] == [f"10.96.0.1:443/tcp={n}"]
  assert fd.tables["svc_backends"] == [f"{n}/172.18.0.2:6443"]
  # Backends before the frontend that reads them, in one batch.
  assert [o["table"] for o in fd.batches[0]] == ["svc_backends", "services"]
  assert "written" in said
  # The number is kept, so the first sync rewrites no frontend.
  again = svcs.Numbers(str(tmp_path / "services.json"))
  assert again.get("10.96.0.1:443/tcp") == n


def test_a_node_whose_fd_has_the_frontend_writes_nothing(tmp_path):
  fd = TableFd(["10.96.0.1:443/tcp=9"])
  said = svcs.seed_api(fd, svcs.Numbers(), ("10.96.0.1", 443),
                       ("172.18.0.2", 6443))
  assert fd.batches == []
  assert "already" in said


def test_the_first_sync_replaces_the_seed_with_the_endpointslice(tmp_path):
  """The seed's number is the one the translation gives the frontend,
  so the sync only swaps the backend."""
  numbers = svcs.Numbers(str(tmp_path / "services.json"))
  fd = TableFd()
  svcs.seed_api(fd, numbers, ("10.96.0.1", "443"), ("172.18.0.2", "6443"))
  cluster = model.Cluster()
  cluster.services["default/kubernetes"] = model.Service.from_api({
    "metadata": {"namespace": "default", "name": "kubernetes"},
    "spec": {"clusterIP": "10.96.0.1", "clusterIPs": ["10.96.0.1"],
             "ports": [{"name": "https", "port": 443, "protocol": "TCP"}]}})
  cluster.slices["default/kubernetes"] = model.EndpointSlice.from_api({
    "metadata": {"namespace": "default", "name": "kubernetes",
                 "labels": {"kubernetes.io/service-name": "kubernetes"}},
    "addressType": "IPv4",
    "ports": [{"name": "https", "port": 6443, "protocol": "TCP"}],
    "endpoints": [{"addresses": ["172.18.0.3"],
                   "conditions": {"ready": True}}]})
  fronts, backs, _ = svcs.plan(cluster, numbers)
  assert fronts == set(fd.tables["services"])
  n = numbers.get("10.96.0.1:443/tcp")
  assert backs == {f"{n}/172.18.0.3:6443"}


def test_a_refusal_is_raised(tmp_path):
  class Refusing(TableFd):
    def table_batch(self, ops):
      return {"error": "no such table"}
  with pytest.raises(RuntimeError, match="no such table"):
    svcs.seed_api(Refusing(), svcs.Numbers(), ("10.96.0.1", 443),
                  ("172.18.0.2", 6443))


def test_the_agents_seed_is_only_with_socket_lb_and_api_host(tmp_path):
  fd = TableFd()
  numbers = svcs.Numbers(str(tmp_path / "s.json"))
  agent.seed_api(_args(), fd, numbers, ENV)
  agent.seed_api(_args(socket_lb=False, api_host="172.18.0.2"), fd,
                 numbers, ENV)
  assert fd.batches == []
  agent.seed_api(_args(api_host="172.18.0.2", api_port="6443"), fd,
                 numbers, ENV)
  assert len(fd.batches) == 1


class _Api:
  """An HTTP server answering every GET with one JSON document."""

  def __init__(self):
    class Handler(http.server.BaseHTTPRequestHandler):
      def do_GET(self):  # noqa: N802 - the stdlib's name
        body = json.dumps({"kind": "Status", "ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

      def log_message(self, *_a):
        pass
    self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self.port = self.server.server_address[1]
    threading.Thread(target=self.server.serve_forever, daemon=True).start()

  def close(self):
    self.server.shutdown()


def _closed_port():
  s = socket.socket()
  s.bind(("127.0.0.1", 0))
  port = s.getsockname()[1]
  s.close()
  return port


def test_an_address_that_does_not_answer_falls_back_and_sticks():
  api = _Api()
  try:
    dead = _closed_port()
    client = kube.Client("127.0.0.1", dead, scheme="http", timeout=2,
                         fallbacks=[("127.0.0.1", api.port)])
    assert client.get("/version")["ok"] is True
    # The address that answered is tried first from now on.
    assert client.addrs[client._good] == ("127.0.0.1", api.port)
    assert client.get("/version")["ok"] is True
  finally:
    api.close()


def test_no_address_answering_raises_the_last_error():
  client = kube.Client("127.0.0.1", _closed_port(), scheme="http",
                       timeout=2, fallbacks=[("127.0.0.1", _closed_port())])
  with pytest.raises(OSError):
    client.get("/version")

def test_api_host_may_be_a_name_the_node_resolves(tmp_path):
  fd = TableFd()
  numbers = svcs.Numbers(str(tmp_path / "s.json"))
  asked = []

  def resolve(host, port):
    asked.append((host, port))
    return "192.168.84.2"
  agent.seed_api(_args(api_host="api.example", api_port="443"), fd,
                 numbers, ENV, resolve=resolve)
  assert asked == [("api.example", "443")]
  n = numbers.get("10.96.0.1:443/tcp")
  assert fd.tables["svc_backends"] == [f"{n}/192.168.84.2:443"]

def test_a_name_that_resolves_to_nothing_seeds_nothing(tmp_path):
  fd = TableFd()
  agent.seed_api(_args(api_host="api.example"), fd, svcs.Numbers(), ENV,
                 resolve=lambda h, p: None)
  assert fd.batches == []

def test_resolve_api_host():
  assert agent.resolve_api_host("172.18.0.2", 6443) == "172.18.0.2"

  def gai(host, port, type=0):
    del type
    assert (host, port) == ("api.example", 443)
    return [(10, 1, 6, "", ("2001:db8::1", 443, 0, 0)),
            (2, 1, 6, "", ("192.0.2.9", 443)),
            (2, 1, 6, "", ("192.0.2.7", 443))]
  assert agent.resolve_api_host("api.example", "443", gai) == "192.0.2.7"

  def fail(*_a, **_k):
    raise OSError("no such name")
  assert agent.resolve_api_host("api.example", 443, fail) is None
