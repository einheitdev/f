"""Removing f as the CNI: the pre-stop hook's decision and its cleanup."""

import json
import threading

import pytest

from f_agent import agent
from f_agent import kube
from f_agent import model
from f_agent import node
from f_agent import translate
from f_agent import uninstall

class FakeClient:
  """GET answers one status (and document) for the DaemonSet."""

  def __init__(self, status, document=None, error=None):
    self.status = status
    self.document = document
    self.error = error
    self.paths = []

  def get(self, path, params=None):
    del params
    self.paths.append(path)
    if self.error is not None:
      raise self.error
    if self.status != 200:
      raise kube.ApiError(self.status, "nope")
    return self.document

@pytest.mark.parametrize("status,doc,want", [
  (404, None, True),
  (401, None, True),
  (403, None, True),
  (200, {"metadata": {"deletionTimestamp": "2026-11-30T12:00:00Z"}}, True),
  (200, {"metadata": {"name": "f"}}, False),
  (500, None, False),
  (None, None, False),
])
def test_only_a_deletion_is_an_uninstall(status, doc, want):
  uninstall_, why = uninstall.decide(status, doc)
  assert uninstall_ is want
  assert why

def _node(tmp_path, conflist_type="f-cni"):
  conf = tmp_path / "net.d"
  bins = tmp_path / "bin"
  run = tmp_path / "run"
  for d in (conf, bins, run):
    d.mkdir()
  doc = node.conflist("10.244.1.0/24")
  doc["plugins"][0]["type"] = conflist_type
  node.write_conflist(str(conf), doc)
  (bins / "f-cni").write_text("#!/bin/false\n")
  (bins / "bridge").write_text("#!/bin/false\n")
  return conf, bins, run

def test_an_uninstall_removes_the_conflist_plugin_and_routes(tmp_path):
  conf, bins, run = _node(tmp_path)
  routed = []
  client = FakeClient(404)
  assert uninstall.pre_stop(
    client, "kube-system", "f", str(conf), str(bins), str(run),
    node_name="n1",
    sync_routes=lambda nodes, me, family=4: routed.append(
      (nodes, me, family)))
  assert client.paths == ["/apis/apps/v1/namespaces/kube-system/"
                          "daemonsets/f"]
  assert not (conf / node.CONFLIST).exists()
  assert not (bins / "f-cni").exists()
  # Another plugin is not f's to remove.
  assert (bins / "bridge").exists()
  # Every route of the agent's goes, of both families: no node wants
  # any.
  assert routed == [({}, "n1", 4), ({}, "n1", 6)]
  assert uninstall.uninstalling(str(run))
  assert (run / uninstall.DECISION).read_text() == "uninstall\n"

def test_an_update_keeps_everything(tmp_path):
  conf, bins, run = _node(tmp_path)
  client = FakeClient(200, {"metadata": {"name": "f"}})
  assert not uninstall.pre_stop(client, "kube-system", "f", str(conf),
                                str(bins), str(run), routes=False)
  assert (conf / node.CONFLIST).exists()
  assert (bins / "f-cni").exists()
  assert not uninstall.uninstalling(str(run))
  # fd's preStop is told either way, so it never waits out its timeout.
  assert (run / uninstall.DECISION).read_text() == "keep\n"

def test_an_unreachable_api_keeps_everything(tmp_path):
  conf, bins, run = _node(tmp_path)
  client = FakeClient(None, error=OSError("connection refused"))
  assert not uninstall.pre_stop(client, "kube-system", "f", str(conf),
                                str(bins), str(run), routes=False)
  assert (conf / node.CONFLIST).exists()

def test_another_cnis_conflist_of_that_name_is_left(tmp_path):
  conf, bins, run = _node(tmp_path, conflist_type="bridge")
  uninstall.pre_stop(FakeClient(404), "kube-system", "f", str(conf),
                     str(bins), str(run), routes=False)
  assert (conf / node.CONFLIST).exists()
  assert json.loads((conf / node.CONFLIST).read_text())[
    "plugins"][0]["type"] == "bridge"

def test_the_agent_does_not_write_the_conflist_back(tmp_path, monkeypatch):
  # The pre-stop hook took it away; the agent's loop, still running
  # until its SIGTERM, must not put it back on its next pass.
  conf, _bins, run = _node(tmp_path)
  node.remove_conflist(str(conf))
  (run / uninstall.UNINSTALL_MARKER).write_text("test\n")
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--cni-conf-dir", str(conf), "--run-dir",
     str(run), "--record-dir", str(tmp_path / "records"), "--no-routes"])

  class Rec:
    ready = True
    config = None

    def sync(self, plan, records, exists):
      del plan, records, exists
      return {"compiled": False, "entries": 0, "relabels": 0}

  class Alloc:
    def save(self):
      pass

  monkeypatch.setattr(translate, "translate", lambda *a, **k: object())
  a = agent.Agent(args, None, agent.Store(), Rec(), Alloc())
  cluster = model.Cluster()
  cluster.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  a.once(cluster)
  assert a.removing
  assert not (conf / node.CONFLIST).exists()
  # Without the marker the same pass writes it.
  (run / uninstall.UNINSTALL_MARKER).unlink()
  b = agent.Agent(args, None, agent.Store(), Rec(), Alloc())
  b.once(cluster)
  assert (conf / node.CONFLIST).exists()

def test_a_stale_decision_is_cleared_at_start(tmp_path):
  # fd's preStop proceeds on any decision it finds; one left by an
  # earlier stop must not stand in for this pod's.
  (tmp_path / uninstall.DECISION).write_text("keep\n")
  uninstall.clear_stale(str(tmp_path))
  assert not (tmp_path / uninstall.DECISION).exists()
  uninstall.clear_stale(str(tmp_path))

@pytest.mark.parametrize("marked", [True, False])
@pytest.mark.parametrize("mode", [{"routing": "tunnel"},
                                  {"encryption": "wireguard"}])
def test_the_agent_does_not_put_routes_or_devices_back(
    tmp_path, monkeypatch, marked, mode):
  # The pre-stop hook removed the routes to the other nodes' pods and
  # the tunnel or WireGuard device; a pass of the loop before SIGTERM
  # must not make them again (kind_dualstack.py D7 found routes left).
  conf, _bins, run = _node(tmp_path)
  if marked:
    (run / uninstall.UNINSTALL_MARKER).write_text("test\n")
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--cni-conf-dir", str(conf), "--run-dir",
     str(run), "--record-dir", str(tmp_path / "records")])
  assert args.routes
  made = []

  class Rec:
    ready = True
    config = translate.Config(node_name="n1", masquerade=False, **mode)
    tunnel_dev = None
    uplink = "eth0"
    uplink_addr6 = None

    def sync(self, plan, records, exists):
      del plan, records, exists
      return {"compiled": False, "entries": 0, "relabels": 0}

  class Alloc:
    def save(self):
      pass

  monkeypatch.setattr(translate, "translate", lambda *a, **k: object())
  monkeypatch.setattr(translate, "dual_stack", lambda *a: True)
  monkeypatch.setattr(node, "sync_routes", lambda *a, **k: made.append(
    ("routes", k.get("family", 4))))
  monkeypatch.setattr(agent.Agent, "ensure_tunnel",
                      lambda self, me: made.append(("tunnel",)))
  monkeypatch.setattr(agent.Agent, "ensure_wireguard",
                      lambda self, me: made.append(("wireguard",)))
  monkeypatch.setattr(agent.Agent, "sync_wireguard",
                      lambda self, c, me: made.append(("peers",)))
  monkeypatch.setattr(agent.Agent, "tunnel_route",
                      lambda self, me, family=4: None)
  a = agent.Agent(args, None, agent.Store(), Rec(), Alloc())
  cluster = model.Cluster()
  cluster.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  cluster.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24")
  a.once(cluster)
  a.once(cluster)
  assert a.removing is marked
  if marked:
    assert made == []
  else:
    assert ("routes", 4) in made and ("routes", 6) in made
    assert ("wireguard",) in made
    assert (("tunnel",) in made) is (mode.get("routing") == "tunnel")

def test_a_hook_in_the_middle_of_a_pass_wins(tmp_path, monkeypatch):
  # The race kind found: the pass began before the hook wrote its
  # marker and would have written the routes and the configuration back
  # after the hook took them away. Here the hook fires while the pass is
  # translating, between its first node change and the routes.
  conf, _bins, run = _node(tmp_path)
  node.remove_conflist(str(conf))
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--cni-conf-dir", str(conf), "--run-dir",
     str(run), "--record-dir", str(tmp_path / "records")])
  made = []

  class Rec:
    ready = True
    config = translate.Config(node_name="n1", masquerade=False)
    tunnel_dev = None
    uplink = "eth0"
    uplink_addr6 = None

    def sync(self, plan, records, exists):
      del plan, records, exists
      return {"compiled": False, "entries": 0, "relabels": 0}

  class Alloc:
    def save(self):
      pass

  def translate_and_hook(*a, **k):
    del a, k
    uninstall.pre_stop(FakeClient(404), "kube-system", "f", str(conf),
                       str(tmp_path / "bin"), str(run), node_name="n1",
                       sync_routes=lambda *a, **k: made.append("removed"),
                       remove_tunnel=lambda: None)
    return object()

  monkeypatch.setattr(translate, "translate", translate_and_hook)
  monkeypatch.setattr(node, "sync_routes",
                      lambda *a, **k: made.append("routed"))
  monkeypatch.setattr(agent.Agent, "ensure_wireguard",
                      lambda self, me: None)
  monkeypatch.setattr(agent.Agent, "tunnel_route",
                      lambda self, me, family=4: None)
  a = agent.Agent(args, None, agent.Store(), Rec(), Alloc())
  cluster = model.Cluster()
  cluster.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  cluster.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24")
  a.once(cluster)
  assert a.removing
  assert "routed" not in made and "removed" in made
  assert not (conf / node.CONFLIST).exists()

def test_the_hook_waits_for_a_node_change_in_progress(tmp_path):
  conf, bins, run = _node(tmp_path)
  done = threading.Event()

  def hook():
    uninstall.pre_stop(FakeClient(404), "kube-system", "f", str(conf),
                       str(bins), str(run), routes=False)
    done.set()

  with uninstall.node_lock(str(run)):
    t = threading.Thread(target=hook)
    t.start()
    assert not done.wait(0.3)
    assert not (run / uninstall.UNINSTALL_MARKER).exists()
    assert (conf / node.CONFLIST).exists()
  assert done.wait(5)
  t.join()
  assert (run / uninstall.UNINSTALL_MARKER).exists()
  assert not (conf / node.CONFLIST).exists()

def test_no_run_directory_is_no_lock(tmp_path):
  with uninstall.node_lock(str(tmp_path / "absent")):
    with uninstall.node_lock(str(tmp_path / "absent")):
      pass

def test_a_lock_that_cannot_be_made_is_no_lock(tmp_path, monkeypatch):
  def refuse(*a, **k):
    raise PermissionError(13, "Permission denied")
  monkeypatch.setattr("builtins.open", refuse)
  with uninstall.node_lock(str(tmp_path)):
    pass

class _TaintedClient(FakeClient):
  """404 for the DaemonSet; the node n1 with f's taint."""

  def __init__(self):
    super().__init__(404)
    self.patched = []

  def get(self, path, params=None):
    if path == "/api/v1/nodes/n1":
      return {"spec": {"taints": [{"key": "f.einheit.dev/agent-not-ready",
                                   "effect": "NoSchedule"}]}}
    return super().get(path, params)

  def send(self, method, path, body, content_type=None):
    self.patched.append((method, path, body[-1]["value"]))

def test_an_uninstall_takes_the_taint_off_the_node(tmp_path):
  conf, bins, run = _node(tmp_path)
  client = _TaintedClient()
  assert uninstall.pre_stop(client, "kube-system", "f", str(conf),
                            str(bins), str(run), node_name="n1",
                            routes=False,
                            ready_taint="f.einheit.dev/agent-not-ready")
  assert client.patched == [("PATCH", "/api/v1/nodes/n1", [])]
