"""The agent's readiness and what it says when the API cannot be
reached: a pod is not Ready before its first pass has brought fd to the
cluster, and a cluster without kube-proxy whose f-cni-config names no
api-host is told so in words."""

import socket
import types

from f_agent import agent as agent_mod
from f_agent import kube

from test_stale import _cluster, setup  # noqa: F401 - the fixture

ENV = {"KUBERNETES_SERVICE_HOST": "10.96.0.1",
       "KUBERNETES_SERVICE_PORT": "443"}

def test_no_errors_is_no_problem():
  assert agent_mod.api_problem([("10.96.0.1", "443")], [None], ENV) is None
  assert agent_mod.api_problem([("10.96.0.1", "443")], [], ENV) is None

def test_the_kubernetes_service_unreachable_names_api_host():
  said = agent_mod.api_problem([("10.96.0.1", "443")],
                               [socket.timeout("timed out")], ENV)
  assert said.startswith("cannot reach the API server at 10.96.0.1:443 "
                         "(the `kubernetes` Service): timed out")
  assert "no kube-proxy" in said
  assert "set api-host and api-port in f-cni-config" in said
  assert "--set-string config.api-host=ADDRESS" in said
  assert "/docs/kubernetes.md#without-kube-proxy" in said
  assert said.startswith("cannot reach") and "https://github.com/" in said

def test_an_api_host_that_is_unreachable_is_named_as_such():
  said = agent_mod.api_problem(
    [("172.18.0.9", "6443")], [ConnectionRefusedError(111, "refused")],
    ENV, api_host="172.18.0.9")
  assert "at 172.18.0.9:6443 (api-host and api-port in f-cni-config)" in (
    said)
  assert "set api-host" not in said

def test_both_addresses_are_named_with_socket_lb():
  said = agent_mod.api_problem(
    [("10.96.0.1", "443"), ("172.18.0.9", "6443")], [OSError("down")], ENV,
    api_host="172.18.0.9")
  assert "at 10.96.0.1:443 nor at 172.18.0.9:6443" in said

def test_a_refusal_by_the_api_is_rbac_not_reachability():
  said = agent_mod.api_problem([("10.96.0.1", "443")],
                               [kube.ApiError(403, "forbidden")], ENV)
  assert "refused the agent (403)" in said

def test_another_error_is_not_a_reachability_problem():
  assert agent_mod.api_problem([("10.96.0.1", "443")],
                               [ValueError("bad json")], ENV) is None

def test_an_informer_keeps_its_last_error_until_it_lists():
  calls = []

  class Client:
    def get(self, path, params):
      calls.append(path)
      if len(calls) == 1:
        raise socket.timeout("timed out")
      inf.stop_event.set()
      return {"items": [], "metadata": {"resourceVersion": "1"}}

    def watch(self, path, params, read_timeout):
      return iter(())

  inf = kube.Informer(Client(), "/api/v1/nodes", "nodes", lambda e: None,
                      backoff=(0.0, 0.0))
  seen = []
  orig = inf.stop_event.wait

  def wait(t):
    seen.append(inf.last_error)
    return orig(0)
  inf.stop_event.wait = wait
  inf.run()
  assert isinstance(seen[0], socket.timeout)
  assert inf.last_error is None and inf.synced.is_set()

def test_clear_ready_removes_a_previous_runs_file(tmp_path):
  path = tmp_path / "ready"
  path.write_text("1\n")
  agent_mod.clear_ready(str(path))
  assert not path.exists()
  agent_mod.clear_ready(str(path))
  agent_mod.clear_ready("")

def test_the_ready_file_comes_with_the_first_pass_that_runs_the_policy(
    setup, tmp_path):  # noqa: F811 - the fixture
  a, _fd, rec, _posted = setup
  a.args.ready_file = str(tmp_path / "ready")
  rec.ready = False
  a.mark_ready()
  assert not (tmp_path / "ready").exists()
  a.once(_cluster())
  assert rec.ready
  a.mark_ready()
  assert (tmp_path / "ready").exists()

def test_no_ready_file_when_none_is_asked(setup):  # noqa: F811
  a, _fd, _rec, _posted = setup
  a.args = types.SimpleNamespace(**{**vars(type(a.args)), "ready_file": ""})
  a.mark_ready()
  assert not a._ready_written

def test_the_parser_defaults_to_the_pods_tmp():
  args = agent_mod.build_parser().parse_args([])
  assert args.ready_file == "/tmp/f-agent-ready"
