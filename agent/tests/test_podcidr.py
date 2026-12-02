"""Pod CIDRs from the agent's pool, for nodes the cluster gives none."""

import ipaddress

import pytest

from f_agent import agent
from f_agent import identity
from f_agent import kube
from f_agent import model
from f_agent import node
from f_agent import podcidr
from f_agent import translate

class FakeApi:
  """Nodes, a merge PATCH of a node's podCIDR, and the claims ConfigMap
  through identity.ConfigMapStore's GET / POST / PUT."""

  def __init__(self, nodes):
    self.nodes = {n: dict(c) for n, c in nodes.items()}
    self.cm = None
    self.rv = 0
    self.patches = []
    # Called before a ConfigMap write: another agent's write first.
    self.before_write = None

  def get(self, path, params=None):
    del params
    if path == "/api/v1/nodes":
      return {"items": [{"metadata": {"name": n}, "spec": dict(s)}
                        for n, s in self.nodes.items()]}
    if path.endswith("/configmaps/f-pod-cidrs"):
      if self.cm is None:
        raise kube.ApiError(404, "not found")
      return {"metadata": {"resourceVersion": str(self.rv)},
              "data": dict(self.cm)}
    raise AssertionError(path)

  def send(self, method, path, body, content_type="application/json"):
    if method == "PATCH":
      name = path.rsplit("/", 1)[1]
      assert content_type == podcidr.MERGE_PATCH
      if self.nodes[name].get("podCIDR"):
        raise kube.ApiError(422, "may not change podCIDR")
      self.nodes[name].update(body["spec"])
      self.patches.append((name, body["spec"]["podCIDR"]))
      return {}
    if self.before_write is not None:
      hook, self.before_write = self.before_write, None
      hook()
    if method == "POST":
      if self.cm is not None:
        raise kube.ApiError(409, "exists")
    elif body["metadata"]["resourceVersion"] != str(self.rv):
      raise kube.ApiError(409, "conflict")
    self.cm = dict(body["data"])
    self.rv += 1
    return {}

def allocator(api, name, pool="10.244.0.0/16", size=24):
  return podcidr.Allocator(api, "kube-system", name, pool, size)

def test_a_node_without_one_gets_the_first_free_block():
  api = FakeApi({"a": {"podCIDR": "10.244.0.0/24"}, "b": {}})
  assert allocator(api, "b").ensure() == "10.244.1.0/24"
  assert api.nodes["b"]["podCIDRs"] == ["10.244.1.0/24"]
  assert api.cm == {"b": "10.244.1.0/24"}

def test_a_node_with_one_is_never_patched():
  api = FakeApi({"a": {"podCIDR": "10.9.0.0/24"}})
  assert allocator(api, "a").ensure() == "10.9.0.0/24"
  assert not api.patches and api.cm is None

def test_another_nodes_claim_is_not_taken():
  api = FakeApi({"a": {}, "b": {}})
  api.cm = {"a": "10.244.0.0/24"}
  assert allocator(api, "b").ensure() == "10.244.1.0/24"

def test_a_gone_nodes_claim_is_given_back():
  api = FakeApi({"b": {}})
  api.cm = {"gone": "10.244.0.0/24"}
  assert allocator(api, "b").ensure() == "10.244.0.0/24"
  assert api.cm == {"b": "10.244.0.0/24"}

def test_its_own_claim_is_patched_again():
  # A claim written by an agent that stopped before its patch.
  api = FakeApi({"a": {}, "b": {}})
  api.cm = {"b": "10.244.7.0/24"}
  assert allocator(api, "b").ensure() == "10.244.7.0/24"
  assert api.patches == [("b", "10.244.7.0/24")]

def test_a_race_is_reread_and_lost_gracefully():
  api = FakeApi({"a": {}, "b": {}})
  api.cm = {}
  api.rv = 1

  def other_agent_claims():
    api.cm = {"a": "10.244.0.0/24"}
    api.rv += 1
  api.before_write = other_agent_claims
  assert allocator(api, "b").ensure() == "10.244.1.0/24"
  assert api.cm == {"a": "10.244.0.0/24", "b": "10.244.1.0/24"}

def test_two_nodes_at_once_get_different_blocks():
  api = FakeApi({"a": {}, "b": {}})
  got = {allocator(api, n).ensure() for n in ("a", "b")}
  assert got == {"10.244.0.0/24", "10.244.1.0/24"}

def test_overlap_with_a_bigger_range_counts():
  api = FakeApi({"a": {"podCIDR": "10.244.0.0/23"}, "b": {}})
  assert allocator(api, "b").ensure() == "10.244.2.0/24"

def test_an_exhausted_pool_is_said_not_raised():
  api = FakeApi({"a": {"podCIDR": "10.244.0.0/24"}, "b": {}})
  alloc = allocator(api, "b", pool="10.244.0.0/24", size=24)
  with pytest.raises(podcidr.PoolExhausted):
    alloc.ensure()
  assert alloc.update("") is None

def test_update_leaves_a_node_with_one_alone():
  api = FakeApi({"a": {}})
  assert allocator(api, "a").update("10.1.0.0/24") == "10.1.0.0/24"
  assert not api.patches

def test_a_missing_node_is_retried_not_raised():
  api = FakeApi({})
  assert allocator(api, "a").update("") is None

def test_parse_pool():
  assert podcidr.parse_pool("10.244.0.0/16", 24) == ipaddress.ip_network(
    "10.244.0.0/16")
  for pool, size in (("10.244.0.0/16", 12), ("10.244.0.0/16", 31),
                     ("fd00::/48", 64), ("10.244.0.1/16", 24)):
    with pytest.raises(ValueError):
      podcidr.parse_pool(pool, size)

def test_choose_ignores_the_other_family():
  pool = ipaddress.ip_network("10.0.0.0/30")
  used = [ipaddress.ip_network("fd00::/64")]
  assert str(podcidr.choose(pool, 30, used)) == "10.0.0.0/30"

def test_the_store_is_its_own_configmap():
  alloc = allocator(FakeApi({}), "a")
  assert isinstance(alloc.store, identity.ConfigMapStore)
  assert alloc.store.name == "f-pod-cidrs"

class Recorder:
  """Stands in for podcidr.Allocator in the agent's pass."""

  def __init__(self):
    self.calls = []

  def update(self, pod_cidr):
    self.calls.append(pod_cidr)

class _Rec:
  config = None
  ready = True

  def sync(self, plan, records, exists):
    del plan, records, exists
    return {"compiled": False, "entries": 0, "relabels": 0}

class _Alloc:
  def save(self):
    pass

def test_parser_reads_the_configmap_keys(monkeypatch):
  monkeypatch.setenv("F_POD_CIDR_POOL", "10.244.0.0/16")
  monkeypatch.setenv("F_POD_CIDR_SIZE", "25")
  args = agent.build_parser().parse_args([])
  assert (args.pod_cidr_pool, args.pod_cidr_size) == ("10.244.0.0/16", 25)
  monkeypatch.delenv("F_POD_CIDR_POOL")
  monkeypatch.delenv("F_POD_CIDR_SIZE")
  args = agent.build_parser().parse_args([])
  assert (args.pod_cidr_pool, args.pod_cidr_size) == ("", 24)

def test_main_refuses_a_bad_pool():
  assert agent.main(["--node-name", "a", "--pod-cidr-pool",
                     "10.244.0.0/16", "--pod-cidr-size", "8"]) == 2

def test_the_pass_allocates_then_writes_the_configuration(
    tmp_path, monkeypatch):
  conf = tmp_path / "net.d"
  conf.mkdir()
  args = agent.build_parser().parse_args(
    ["--node-name", "a", "--cni-conf-dir", str(conf), "--run-dir",
     str(tmp_path), "--record-dir", str(tmp_path / "records"),
     "--no-routes"])
  monkeypatch.setattr(translate, "translate", lambda *a, **k: object())
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: ("eth0", "192.168.1.5"))
  monkeypatch.setattr(node, "link_mtu", lambda _i: 9001)
  rec = Recorder()
  cluster = model.Cluster()
  cluster.nodes["a"] = model.Node("a", ("192.168.1.5",), "")
  a = agent.Agent(args, None, agent.Store(), _Rec(), _Alloc(),
                  pod_cidrs=rec)
  # No podCIDR yet: asked for one, and nothing for f-cni to use.
  a.once(cluster)
  assert rec.calls == [""]
  assert not (conf / node.CONFLIST).exists()
  # The informer shows the patched one: the configuration, no more asks.
  cluster.nodes["a"] = model.Node("a", ("192.168.1.5",), "10.244.3.0/24")
  a.once(cluster)
  assert rec.calls == [""]
  assert "10.244.3.0/24" in (conf / node.CONFLIST).read_text()
