"""Encapsulation and cluster-wide identities: what the agent does for them.

The datapath half is `fwl/tests/unit/test_encap.py` and the `35_encap`
corpus; the cross-node verdicts are the oracle's
(`test_oracle.py`, through the tunnel). This is the agent's: the node
map kept in step with the nodes by table writes and no compile, the
tunnel zone and the receiver's read of the carried identity in the
generated policy, the device and its routes, the pods' MTU, the device
attached to the tunnel zone, and the numbering every node shares.
"""

import dataclasses
import json
import pathlib
import subprocess

import pytest

from f_agent import agent
from f_agent import identity as ids
from f_agent import model
from f_agent import node
from f_agent import translate
from test_reconcile import env  # noqa: F401 - the fixture

FWL = pathlib.Path(__file__).resolve().parent.parent.parent / "fwl"


def _cluster(nodes=2):
  c = model.Cluster()
  for i in range(1, nodes + 1):
    c.nodes[f"n{i}"] = model.Node(f"n{i}", (f"172.18.0.{i + 1}",),
                                  f"10.244.{i}.0/24")
  return c


def _tunnel(**kw):
  return translate.Config(node_name="n1", routing="tunnel", **kw)


# --- The policy -------------------------------------------------------------


def test_the_node_map_is_every_node_including_this_one():
  got = translate.node_map(_cluster())
  assert got == {"10.244.1.0/24=172.18.0.2", "172.18.0.2/32=172.18.0.2",
                 "10.244.2.0/24=172.18.0.3", "172.18.0.3/32=172.18.0.3"}


def test_native_routing_writes_no_tunnel():
  p = translate.translate(_cluster(), ids.Allocator(),
                          translate.Config(node_name="n1"))
  assert "tunnel" not in p.text and "nodes" not in p.tables


def test_tunnel_routing_writes_the_zone_and_the_carried_read():
  c = _cluster()
  c.namespaces["x"] = model.Namespace("x", {})
  c.pods["x/a"] = model.Pod("x", "a", labels={"app": "a"}, ip="10.244.1.5",
                            node="n1", phase="Running")
  c.policies["x/p"] = model.Policy("x", "p", {
    "podSelector": {}, "ingress": [{"from": [{"podSelector": {}}]}]})
  p = translate.translate(c, ids.Allocator(), _tunnel())
  assert "endpoints overlay { tunnel = nodes }" in p.text
  assert "@tc_ingress(overlay)\nredirect to pods" in p.text
  assert "value = ipv4" in p.text
  assert p.roles["nodes"] == "nodes"
  # The receiver's check reads the sender as carried; the sender's
  # side still reads addresses, and the node itself is still by address.
  egress = p.text[p.text.index("@tc_egress(pods)"):]
  assert ("(pkt.endpoint, ident(pkt.src_ip, ipcache, tunnel)) in pol_in"
          in egress)
  assert "allow if ident(pkt.src_ip, ipcache) == 1" in egress
  ingress = p.text[p.text.index("@tc_ingress(pods)"):
                   p.text.index("@tc_egress(pods)")]
  assert ", tunnel)" not in ingress


def test_the_tunnel_policy_compiles(tmp_path):
  fwl = FWL / ".venv" / "bin" / "fwl"
  if not fwl.exists():
    pytest.skip("no fwl venv beside the agent")
  p = translate.translate(_cluster(), ids.Allocator(),
                          _tunnel(nodeports=True))
  src = tmp_path / "p.fw"
  src.write_text(p.text)
  r = subprocess.run([str(fwl), "compile", str(src), "--bundle",
                      str(tmp_path / "b")], capture_output=True, text=True,
                     check=False)
  assert r.returncode == 0, r.stdout + r.stderr
  m = json.loads((tmp_path / "b" / "manifest.json").read_text())
  assert m["tables"]["nodes"]["value"] == "ipv4"
  assert "overlay" in m["endpoints"]["zones"]


def test_a_node_joining_is_a_node_map_write_and_no_compile(env):  # noqa: F811
  fd, rec, config, _paths, compiled, _tmp = env
  rec.config = dataclasses.replace(config, routing="tunnel")

  def sync(c):
    plan = translate.translate(c, ids.Allocator(), rec.config)
    return rec.sync(plan, {}, lambda n: True)
  sync(_cluster(1))
  assert len(compiled) == 1
  fd.calls.clear()
  stats = sync(_cluster(2))
  assert not stats["compiled"] and len(compiled) == 1
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  added = {(t, e) for op, t, es in batch[1] if op == "add" for e in es}
  assert ("nodes", "10.244.2.0/24=172.18.0.3") in added
  assert ("nodes", "172.18.0.3/32=172.18.0.3") in added
  # The node map goes in first: a new node's pods are reachable before
  # anything names them.
  assert batch[1][0][1] == "nodes"
  fd.calls.clear()
  sync(_cluster(1))
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  assert batch[1][-1][1] == "nodes"
  assert ("del", "nodes", ("10.244.2.0/24", "172.18.0.3/32")) in batch[1]


def test_the_device_is_attached_to_the_tunnel_zone(env):  # noqa: F811
  fd, rec, config, _paths, _compiled, _tmp = env
  rec.config = dataclasses.replace(config, routing="tunnel")
  plan = translate.translate(_cluster(), ids.Allocator(), rec.config)
  rec.sync(plan, {}, lambda n: True)
  assert node.TUNNEL_DEVICE not in fd.endpoints
  rec.tunnel_dev = node.TUNNEL_DEVICE
  rec.sync(plan, {}, lambda n: True)
  assert fd.endpoints[node.TUNNEL_DEVICE]["ident"] == ids.REMOTE_NODE
  attaches = [c for c in fd.calls if c[0] == "attach"]
  assert attaches[-1][:3] == ("attach", node.TUNNEL_DEVICE, ids.REMOTE_NODE)


# --- The node -----------------------------------------------------------------


def test_tunnel_routes_go_into_the_device_from_the_node():
  nodes = _cluster(3).nodes
  have = [{"dst": "10.244.2.0/24", "gateway": "172.18.0.3"},
          {"dst": "10.244.3.0/24", "dev": "f_vxlan", "prefsrc": "172.18.0.2"}]
  ran = []

  def run(argv):
    ran.append(argv)
    if argv[:3] == ["ip", "-j", "-4"]:
      return json.dumps(have)
    return ""
  changes = node.sync_routes(nodes, "n1", run,
                             tunnel={"dev": "f_vxlan", "src": "172.18.0.2"})
  # The native route is replaced in place; the tunnel one is left.
  assert changes == ["+10.244.2.0/24 dev f_vxlan src 172.18.0.2"]
  assert ["ip", "-4", "route", "replace", "10.244.2.0/24", "dev", "f_vxlan",
          "src", "172.18.0.2", "proto", str(node.ROUTE_PROTO)] in ran


def test_the_device_is_made_once_and_sized(monkeypatch):
  ran = []
  exists = {"f_vxlan": False}
  monkeypatch.setattr(node, "link_exists", lambda n: exists.get(n, False))
  assert node.ensure_tunnel(1450, run=ran.append)
  assert ran[0] == ["ip", "link", "add", "f_vxlan", "type", "vxlan",
                    "external", "dstport", "8472", "nolearning"]
  assert ran[1] == ["ip", "link", "set", "f_vxlan", "mtu", "1450", "arp",
                    "off", "up"]
  exists["f_vxlan"] = True
  ran.clear()
  assert not node.ensure_tunnel(1450, run=ran.append)
  assert ran == [["ip", "link", "set", "f_vxlan", "mtu", "1450", "arp",
                  "off", "up"]]


def test_the_pods_mtu_leaves_room_for_the_tunnel(monkeypatch, tmp_path):
  args = agent.build_parser().parse_args(["--node-name", "n1",
                                          "--routing", "tunnel"])

  class Rec:
    config = _tunnel()
    tunnel_dev = None

  a = agent.Agent(args, None, agent.Store(), Rec(), None)
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: ("eth0", "172.18.0.2"))
  monkeypatch.setattr(node, "link_mtu", lambda _i: 1500)
  monkeypatch.setattr(node, "link_exists", lambda _n: True)
  monkeypatch.setattr(node, "ensure_tunnel", lambda mtu: True)
  a.ensure_tunnel(_cluster(1).nodes["n1"])
  assert a.pod_mtu() == 1450
  assert a.rec.tunnel_dev == node.TUNNEL_DEVICE
  assert a.tunnel_route(_cluster(1).nodes["n1"]) == {
    "dev": "f_vxlan", "src": "172.18.0.2"}
  # Native: 1500 unless told.
  args = agent.build_parser().parse_args(["--node-name", "n1"])

  class Native:
    config = translate.Config(node_name="n1")
    tunnel_dev = None
  assert agent.Agent(args, None, agent.Store(), Native(), None).pod_mtu() \
    == 1500
  args = agent.build_parser().parse_args(["--node-name", "n1", "--mtu",
                                          "9000"])
  assert agent.Agent(args, None, agent.Store(), Native(), None).pod_mtu() \
    == 9000


def test_native_pods_get_the_uplinks_mtu(monkeypatch):
  # Google Cloud's networks carry 1460 bytes: a pod at 1500 would send
  # segments the network between the nodes drops.
  args = agent.build_parser().parse_args(["--node-name", "n1"])

  class Native:
    config = translate.Config(node_name="n1")
    tunnel_dev = None
  me = _cluster(1).nodes["n1"]
  asked = []

  def uplink(addresses):
    asked.append(addresses)
    return "eth0", addresses[0]
  monkeypatch.setattr(node, "uplink_and_address_of", uplink)
  monkeypatch.setattr(node, "link_mtu",
                      lambda i: 1460 if i == "eth0" else None)
  a = agent.Agent(args, None, agent.Store(), Native(), None)
  assert a.pod_mtu(me) == 1460
  # Found once, not per pass.
  assert a.pod_mtu(me) == 1460 and len(asked) == 1
  # --mtu wins.
  args = agent.build_parser().parse_args(["--node-name", "n1", "--mtu",
                                          "1400"])
  assert agent.Agent(args, None, agent.Store(), Native(),
                     None).pod_mtu(me) == 1400
  # No interface holds the address yet: 1500, and asked again later.
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: (None, None))
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  a = agent.Agent(args, None, agent.Store(), Native(), None)
  assert a.pod_mtu(me) == 1500
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: ("ens4", "10.0.0.2"))
  monkeypatch.setattr(node, "link_mtu", lambda _i: 1460)
  assert a.pod_mtu(me) == 1460


def test_the_flags(monkeypatch):
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.routing == "native" and args.identities == "cluster"
  monkeypatch.setenv("F_ROUTING", "tunnel")
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.routing == "tunnel"
  with pytest.raises(SystemExit):
    agent.build_parser().parse_args(["--node-name", "n1", "--routing",
                                     "geneve"])


def test_a_tunnel_needs_cluster_wide_identities():
  assert agent.main(["--node-name", "n1", "--routing", "tunnel",
                     "--identities", "node"]) == 2


# --- Cluster-wide identities ----------------------------------------------


class FakeStore:
  """The ConfigMap, with a resourceVersion and a way to lose races."""

  def __init__(self):
    self.data = {}
    self.rv = None
    self.writes = 0
    # Writes by "another node" to apply just before our next write.
    self.race = []

  def read(self):
    return dict(self.data), self.rv

  def write(self, data, rv):
    if self.race:
      other = self.race.pop(0)
      self.data.update(other)
      self.rv = str(int(self.rv or 0) + 1)
    if rv != self.rv:
      return False
    self.data = dict(data)
    self.rv = str(int(self.rv or 0) + 1)
    self.writes += 1
    return True


def _key(app, ns="x"):
  return model.IdentityKey(ns, (("app", app),), (), ())


def test_new_label_sets_are_numbered_in_one_write():
  store = FakeStore()
  a = ids.ClusterAllocator(store)
  a.refresh()
  a.prepare([_key("a"), _key("b"), _key("c")])
  assert store.writes == 1
  got = sorted(a.get("pod", k) for k in (_key("a"), _key("b"), _key("c")))
  assert got == [256, 257, 258]
  assert store.data["next"] == "259"


def test_two_nodes_agree_on_every_number():
  store = FakeStore()
  n1, n2 = ids.ClusterAllocator(store), ids.ClusterAllocator(store)
  n1.refresh()
  n2.refresh()
  assert n1.get("pod", _key("a")) == 256
  # n2 read before n1 wrote: its write conflicts, it re-reads, adopts.
  assert n2.get("pod", _key("a")) == 256
  assert n2.get("pod", _key("b")) == 257
  n1.refresh()
  assert n1.get("pod", _key("b")) == 257


def test_a_label_set_another_node_numbered_mid_write_is_adopted():
  store = FakeStore()
  a = ids.ClusterAllocator(store)
  a.refresh()
  store.race.append({ids.digest(_key("a")): "300", "next": "301"})
  a.prepare([_key("a"), _key("b")])
  assert a.get("pod", _key("a")) == 300
  assert a.get("pod", _key("b")) == 301


def test_ipblock_identities_stay_the_nodes():
  store = FakeStore()
  a = ids.ClusterAllocator(store)
  a.refresh()
  assert a.get("cidr", "10.0.0.0/8") == ids.FIRST_CIDR
  assert store.data == {}


def test_numbers_wrap_and_skip_the_living():
  store = FakeStore()
  store.data = {"next": str(ids.LAST_POD + 1), ids.digest(_key("a")): "256"}
  store.rv = "1"
  a = ids.ClusterAllocator(store)
  a.refresh()
  assert a.get("pod", _key("b")) == 257


def test_a_label_set_nobody_has_is_forgotten_after_the_grace():
  store = FakeStore()
  now = [0.0]
  a = ids.ClusterAllocator(store, clock=lambda: now[0])
  a.refresh()
  a.prepare([_key("a"), _key("b")])
  a.retain([("pod", _key("a"))])
  assert a.collect() == 0
  now[0] = ids.GC_GRACE_S - 1
  assert a.collect() == 0
  now[0] = ids.GC_GRACE_S + 1
  assert a.collect() == 1
  assert ids.digest(_key("b")) not in store.data
  assert ids.digest(_key("a")) in store.data
  # A number freed is not given out again before the counter wraps.
  assert a.get("pod", _key("c")) == 258


def test_a_label_set_back_in_use_is_not_forgotten():
  store = FakeStore()
  now = [0.0]
  a = ids.ClusterAllocator(store, clock=lambda: now[0])
  a.refresh()
  a.prepare([_key("a")])
  a.retain([])
  a.collect()
  now[0] = ids.GC_GRACE_S / 2
  a.retain([("pod", _key("a"))])
  a.collect()
  now[0] = ids.GC_GRACE_S * 2
  a.retain([])
  assert a.collect() == 0


def test_the_configmap_store_creates_then_swaps():
  calls = []

  class Client:
    def get(self, path):
      calls.append(("GET", path))
      from f_agent import kube
      raise kube.ApiError(404, "not found")

    def send(self, method, path, body):
      calls.append((method, path, body["metadata"].get("resourceVersion")))
      return {}
  s = ids.ConfigMapStore(Client(), "kube-system")
  assert s.read() == ({}, None)
  assert s.write({"next": "257"}, None)
  assert s.write({"next": "258"}, "41")
  assert calls[1] == ("POST", "/api/v1/namespaces/kube-system/configmaps",
                      None)
  assert calls[2] == ("PUT",
                      "/api/v1/namespaces/kube-system/configmaps/"
                      "f-identities", "41")


def test_a_conflict_is_false_not_an_error():
  from f_agent import kube

  class Client:
    def send(self, method, path, body):
      raise kube.ApiError(409, "conflict")
  assert not ids.ConfigMapStore(Client(), "kube-system").write({}, "1")


def test_translation_numbers_the_cluster_alike_on_every_node():
  """Two nodes' agents over one ConfigMap give every pod one number."""
  c = _cluster()
  c.namespaces["x"] = model.Namespace("x", {})
  for i, app in enumerate(("a", "b", "c")):
    c.pods[f"x/{app}"] = model.Pod("x", app, labels={"app": app},
                                   ip=f"10.244.{1 + i % 2}.{10 + i}",
                                   node=f"n{1 + i % 2}", phase="Running")
  store = FakeStore()
  plans = []
  for name in ("n2", "n1"):
    a = ids.ClusterAllocator(store)
    a.refresh()
    plans.append(translate.translate(
      c, a, translate.Config(node_name=name, routing="tunnel")))
  assert plans[0].pod_idents == plans[1].pod_idents
  assert store.writes == 1
