"""The node's not-ready taint: removed once the node's network is f's."""

from f_agent import agent
from f_agent import kube
from f_agent import model
from f_agent import node
from f_agent import taint
from f_agent import translate

class FakeClient:
  """One node; PATCH applies a JSON Patch's test and replace."""

  def __init__(self, taints, refuse=None):
    self.node = {"metadata": {"name": "n1"},
                 "spec": {"taints": list(taints)}}
    self.refuse = refuse
    self.sent = []

  def get(self, path, params=None):
    del params
    assert path == "/api/v1/nodes/n1"
    return {"metadata": dict(self.node["metadata"]),
            "spec": {"taints": list(self.node["spec"]["taints"])}}

  def send(self, method, path, body, content_type="application/json"):
    self.sent.append((method, path, body, content_type))
    if self.refuse is not None:
      raise self.refuse
    for op in body:
      if op["op"] == "test":
        if self.node["spec"]["taints"] != op["value"]:
          raise kube.ApiError(422, "test failed")
      elif op["op"] in ("replace", "add"):
        self.node["spec"]["taints"] = op["value"]
    return self.node

OURS = {"key": taint.DEFAULT_KEY, "value": "true", "effect": "NoExecute"}
OTHER = {"key": "dedicated", "value": "gpu", "effect": "NoSchedule"}

def test_removes_only_its_own_taint():
  client = FakeClient([OTHER, OURS])
  assert taint.remove(client, "n1")
  assert client.node["spec"]["taints"] == [OTHER]
  method, path, body, ctype = client.sent[0]
  assert (method, path, ctype) == ("PATCH", "/api/v1/nodes/n1",
                                   "application/json-patch+json")
  # The patch tests what it read: a taint added in between is not lost.
  assert body[0] == {"op": "test", "path": "/spec/taints",
                     "value": [OTHER, OURS]}

def test_a_node_without_it_is_left_alone():
  client = FakeClient([OTHER])
  assert not taint.remove(client, "n1")
  assert not client.sent

def test_a_race_is_refused_not_overwritten():
  client = FakeClient([OURS])
  real_get = client.get

  def get_then_change(path, params=None):
    doc = real_get(path, params)
    client.node["spec"]["taints"].append(OTHER)
    return doc
  client.get = get_then_change
  try:
    taint.remove(client, "n1")
    raise AssertionError("the patch must fail its test")
  except kube.ApiError as exc:
    assert exc.status == 422
  assert client.node["spec"]["taints"] == [OURS, OTHER]

def test_remover_acts_only_when_the_node_has_it():
  client = FakeClient([OURS])
  r = taint.Remover(client, "n1")
  assert not r.update(("dedicated",))
  assert not client.sent
  assert r.update((taint.DEFAULT_KEY,))
  assert client.node["spec"]["taints"] == []

def test_remover_never_raises():
  client = FakeClient([OURS], refuse=kube.ApiError(403, "forbidden"))
  r = taint.Remover(client, "n1")
  assert not r.update((taint.DEFAULT_KEY,))
  assert r.failures == 1

def test_an_empty_key_touches_nothing():
  client = FakeClient([OURS])
  r = taint.Remover(client, "n1", key="")
  assert not r.update((taint.DEFAULT_KEY, ""))
  assert not client.sent

def test_the_model_keeps_the_keys_and_ignores_them_in_comparisons():
  obj = {"metadata": {"name": "n1"},
         "spec": {"podCIDR": "10.4.0.0/24", "taints": [OURS, OTHER]},
         "status": {"addresses": [{"type": "InternalIP",
                                   "address": "10.132.0.2"}]}}
  n = model.Node.from_api(obj)
  assert n.taints == (taint.DEFAULT_KEY, "dedicated")
  obj["spec"]["taints"] = []
  assert model.Node.from_api(obj) == n

def test_the_flag_defaults_to_the_key_and_can_be_emptied(monkeypatch):
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.ready_taint == taint.DEFAULT_KEY
  monkeypatch.setenv("F_READY_TAINT", "")
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.ready_taint == ""

class _Rec:
  config = None

  def __init__(self, ready):
    self.ready = ready

  def sync(self, plan, records, exists):
    del plan, records, exists
    return {"compiled": False, "entries": 0, "relabels": 0}

class _Alloc:
  def save(self):
    pass

class _Taints:
  def __init__(self):
    self.calls = []

  def update(self, keys):
    self.calls.append(keys)

def test_the_agent_removes_it_only_with_the_configuration_written(
    tmp_path, monkeypatch):
  conf = tmp_path / "net.d"
  conf.mkdir()
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--cni-conf-dir", str(conf), "--run-dir",
     str(tmp_path), "--record-dir", str(tmp_path / "records"),
     "--no-routes"])
  monkeypatch.setattr(translate, "translate", lambda *a, **k: object())
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: ("eth0", "10.132.0.2"))
  monkeypatch.setattr(node, "link_mtu", lambda _i: 1460)
  cluster = model.Cluster()
  cluster.nodes["n1"] = model.Node("n1", ("10.132.0.2",), "10.4.0.0/24",
                                   taints=(taint.DEFAULT_KEY,))
  # fd does not run the cluster's policy yet: no configuration, and the
  # pods keep waiting.
  seen = _Taints()
  agent.Agent(args, None, agent.Store(), _Rec(False), _Alloc(),
              taints=seen).once(cluster)
  assert not (conf / node.CONFLIST).exists()
  assert seen.calls == []
  # It does: the configuration, at the uplink's MTU, then the taint.
  agent.Agent(args, None, agent.Store(), _Rec(True), _Alloc(),
              taints=seen).once(cluster)
  doc = (conf / node.CONFLIST).read_text()
  assert '"mtu": 1460' in doc
  assert seen.calls == [(taint.DEFAULT_KEY,)]

def test_add_puts_a_noschedule_taint_beside_the_others():
  client = FakeClient([OTHER])
  assert taint.add(client, "n1")
  assert client.node["spec"]["taints"] == [
    OTHER, {"key": taint.DEFAULT_KEY, "value": "true",
            "effect": "NoSchedule"}]
  # Once is enough, whatever the effect of the one there.
  assert not taint.add(client, "n1")
  client = FakeClient([OURS])
  assert not taint.add(client, "n1") and not client.sent

def test_hold_never_raises_and_an_empty_key_holds_nothing():
  client = FakeClient([], refuse=kube.ApiError(403, "forbidden"))
  r = taint.Remover(client, "n1")
  assert not r.hold("testing") and r.failures == 1
  client = FakeClient([])
  assert not taint.Remover(client, "n1", key="").hold("testing")
  assert not client.sent

def test_held_then_removed_by_the_next_update():
  client = FakeClient([])
  r = taint.Remover(client, "n1")
  assert r.hold("f-agent is starting")
  assert r.update((taint.DEFAULT_KEY,))
  assert client.node["spec"]["taints"] == []

class _Holds:
  def __init__(self):
    self.held = []

  def hold(self, why):
    self.held.append(why)
    return True

def test_fd_down_past_the_grace_holds_the_node_once(tmp_path):
  now = [100.0]
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--state-dir", str(tmp_path)])
  holds = _Holds()
  a = agent.Agent(args, fd=None, store=None, reconciler=_Rec(True),
                  allocator=_Alloc(), taints=holds,
                  monotonic=lambda: now[0])
  a.fd_down(since=95.0)
  assert holds.held == []
  now[0] = 95.0 + taint.FD_GRACE
  a.fd_down(since=95.0)
  a.fd_down(since=95.0)
  assert holds.held == ["fd has not answered for 15 s"]
