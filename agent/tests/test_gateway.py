"""The Gateway controller's thread (gateway.py) on fakes: what it writes
to the API and to fd, as the controller and as a node."""

import threading

from f_agent import gateway
from f_agent import gwapi
from f_agent import model
from lbfakes import Clock

class FakeClient:
  """Records every write; a POST answers with the body."""

  def __init__(self):
    self.sent = []

  def send(self, method, path, body, content_type="application/json"):
    self.sent.append((method, path, body))
    return body

  def paths(self, method):
    return [p for m, p, _b in self.sent if m == method]

class FakeFd:
  """fd's gateway status and what it was sent."""

  def __init__(self, listening=True):
    self.digest = ""
    self.doc = None
    self.listening = listening

  def status(self):
    ls = [{"port": li["port"], "listening": self.listening}
          for li in (self.doc or {}).get("listeners") or []]
    return {"l7": {"handoff": {"gateway": {
      "digest": self.digest, "serving": True, "listeners": ls}}}}

  def set_gateway(self, document, digest):
    self.doc, self.digest = document, digest
    return {"ok": True, "gateway": self.status()["l7"]["handoff"]["gateway"]}

class FakeStore:
  def __init__(self, cluster):
    self.lock = threading.Lock()
    self.cluster = cluster

class Synced:
  def __init__(self):
    self.synced = threading.Event()
    self.synced.set()

CLASS = {"metadata": {"name": "f", "generation": 1},
         "spec": {"controllerName": gwapi.CONTROLLER}}
GW = {"metadata": {"name": "gw", "namespace": "app", "generation": 1,
                   "uid": "u1"},
      "spec": {"gatewayClassName": "f", "listeners": [
        {"name": "tls", "port": 443, "protocol": "TLS",
         "tls": {"mode": "Passthrough"}}]}}
ROUTE = {"metadata": {"name": "r", "namespace": "app", "generation": 1},
         "spec": {"parentRefs": [{"name": "gw"}], "hostnames": ["a.test"],
                  "rules": [{"backendRefs": [{"name": "one", "port": 443}]}]}}

def make(leader=True, l7=True, objs=None, fd=None):
  cluster = model.Cluster()
  cluster.nodes["n1"] = model.Node("n1", internal_ips=("172.18.0.2",),
                                   internal_ips6=("fc00::2",))
  cluster.services["app/one"] = model.Service(
    "app", "one", ports=(model.ServicePort("https", 443, "TCP", 8443),))
  cluster.slices["app/one-a"] = model.EndpointSlice(
    "app", "one-a", service="one", ports=(("https", 8443, "TCP"),),
    endpoints=(model.Endpoint("10.244.1.5"),))
  client = FakeClient()
  fd = fd or FakeFd()
  c = gateway.Controller(client, FakeStore(cluster), fd, "n1", l7=l7,
                         monotonic=Clock(), now=lambda: "t")
  c._informers = [Synced()]
  c.holder.step = lambda: leader
  c.holder.release = lambda: None
  for kind, items in (objs or {}).items():
    c.objects[kind] = {c._key(kind, o): o for o in items}
  return c, client, fd

def test_idle_without_a_class_of_its_own():
  c, client, fd = make(objs={gateway.GATEWAYS: [GW]})
  c.step()
  assert client.sent == [] and fd.doc is None

def test_the_controller_makes_the_service_and_writes_statuses():
  c, client, _fd = make(objs={gateway.CLASSES: [CLASS],
                              gateway.GATEWAYS: [GW],
                              gateway.TLSROUTES: [ROUTE]})
  c.step()
  posts = [(p, b) for m, p, b in client.sent if m == "POST"]
  [(path, body)] = posts
  assert path == "/api/v1/namespaces/app/services"
  assert body["spec"]["ports"][0]["targetPort"] == gwapi.NODE_PORTS[0]
  assert body["spec"]["ipFamilyPolicy"] == "PreferDualStack"
  patched = client.paths("PATCH")
  assert f"{gateway.BASE}/gatewayclasses/f/status" in patched
  assert f"{gateway.BASE}/namespaces/app/gateways/gw/status" in patched
  assert f"{gateway.BASE}/namespaces/app/tlsroutes/r/status" in patched
  route_patch = next(b for m, p, b in client.sent
                     if p.endswith("tlsroutes/r/status"))
  [parent] = route_patch["status"]["parents"]
  assert parent["conditions"][0]["lastTransitionTime"] == "t"

def test_a_follower_writes_no_status_and_no_service():
  c, client, _fd = make(leader=False, objs={gateway.CLASSES: [CLASS],
                                            gateway.GATEWAYS: [GW]})
  c.step()
  assert not client.paths("PATCH") and not client.paths("POST")

def service_for(gw, ports):
  svc = gwapi.service_body(gw, ports, dual=True)
  svc["metadata"]["uid"] = "s1"
  svc["status"] = {"loadBalancer": {"ingress": [{"ip": "172.18.255.1"}]}}
  return svc

def test_a_node_serves_the_routes_and_says_it_is_ready():
  svc = service_for(GW, {443: 29000})
  c, client, fd = make(leader=False, objs={
    gateway.CLASSES: [CLASS], gateway.GATEWAYS: [GW],
    gateway.TLSROUTES: [ROUTE], gateway.SERVICES: [svc]})
  c.step()
  [li] = fd.doc["listeners"]
  assert li["port"] == 29000
  assert li["routes"][0]["backends"][0]["endpoints"] == [
    {"address": "10.244.1.5", "port": 8443}]
  slices = [b for m, _p, b in client.sent if m == "POST"]
  assert sorted(s["addressType"] for s in slices) == ["IPv4", "IPv6"]
  assert all(s["endpoints"][0]["conditions"]["ready"] for s in slices)
  assert all(s["ports"] == [{"name": "tls-443", "port": 29000,
                             "protocol": "TCP"}] for s in slices)
  # Nothing changed: nothing sent again.
  before = len(client.sent)
  digest = fd.digest
  c.objects[gateway.SLICES] = {gwapi.key_of(s): s for s in slices}
  c.step()
  assert len(client.sent) == before and fd.digest == digest

def test_a_node_whose_listener_is_not_up_is_not_ready():
  svc = service_for(GW, {443: 29000})
  c, client, _fd = make(leader=False, fd=FakeFd(listening=False), objs={
    gateway.CLASSES: [CLASS], gateway.GATEWAYS: [GW],
    gateway.SERVICES: [svc]})
  c.step()
  slices = [b for m, _p, b in client.sent if m == "POST"]
  assert slices and not any(s["endpoints"][0]["conditions"]["ready"]
                            for s in slices)

def test_a_node_without_layer_7_serves_nothing_and_drops_its_slices():
  svc = service_for(GW, {443: 29000})
  mine = gwapi.slice_body(svc, "n1", 4, "172.18.0.2", True)
  c, client, fd = make(leader=False, l7=False, objs={
    gateway.CLASSES: [CLASS], gateway.GATEWAYS: [GW],
    gateway.SERVICES: [svc], gateway.SLICES: [mine]})
  c.step()
  assert fd.doc is None
  assert client.paths("DELETE") == [
    "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/"
    + mine["metadata"]["name"]]

def test_the_controller_deletes_slices_of_nodes_that_are_gone():
  svc = service_for(GW, {443: 29000})
  gone = gwapi.slice_body(svc, "n9", 4, "172.18.0.9", True)
  c, client, _fd = make(objs={gateway.CLASSES: [CLASS],
                              gateway.GATEWAYS: [GW],
                              gateway.SERVICES: [svc],
                              gateway.SLICES: [gone]})
  c.step()
  assert any(p.endswith(gone["metadata"]["name"])
             for p in client.paths("DELETE"))

def test_a_gateway_that_serves_nothing_loses_its_service():
  gw = {"metadata": GW["metadata"],
        "spec": {"gatewayClassName": "f", "listeners": [
          {"name": "h", "port": 80, "protocol": "HTTP"}]}}
  svc = service_for(GW, {443: 29000})
  c, client, _fd = make(objs={gateway.CLASSES: [CLASS],
                              gateway.GATEWAYS: [gw],
                              gateway.SERVICES: [svc]})
  c.step()
  assert f"/api/v1/namespaces/app/services/{svc['metadata']['name']}" in (
    client.paths("DELETE"))

def test_a_ports_change_keeps_the_node_ports_the_api_gave():
  gw = {"metadata": GW["metadata"], "spec": {
    "gatewayClassName": "f", "listeners": GW["spec"]["listeners"] + [
      {"name": "b", "port": 8443, "protocol": "TLS",
       "tls": {"mode": "Passthrough"}}]}}
  svc = service_for(GW, {443: 29000})
  svc["spec"]["ports"][0]["nodePort"] = 31000
  c, client, _fd = make(objs={gateway.CLASSES: [CLASS],
                              gateway.GATEWAYS: [gw],
                              gateway.SERVICES: [svc]})
  c.step()
  body = next(b for m, p, b in client.sent
              if m == "PATCH" and "/services/" in p)
  assert body["spec"]["ports"] == [
    {"name": "tls-443", "port": 443, "targetPort": 29000, "protocol": "TCP",
     "nodePort": 31000},
    {"name": "tls-8443", "port": 8443, "targetPort": 29001,
     "protocol": "TCP"}]
