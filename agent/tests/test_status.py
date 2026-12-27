"""GET /status and `f-agent status`: what the node's agent knows, and
the judgement every client of it repeats."""

import io
import json
import urllib.error

import pytest

from f_agent import agent as agent_mod
from f_agent import fdctl
from f_agent import metrics
from f_agent import model
from f_agent import reconcile
from f_agent import status

from test_stale import _cluster, setup  # noqa: F401 - the fixture

class StatusFd:
  """fd's `status`, or no fd at all."""

  def __init__(self, up=True):
    self.up = up

  def call(self, op, body=None, timeout=15.0):
    del body, timeout
    assert op == "status"
    if not self.up:
      raise fdctl.FdUnreachable("no socket")
    return {"fd_version": "0.8.2", "uptime_s": 9}

def healthy_doc(**over):
  doc = {"fd": {"up": True}, "sync": {"last_ok_age_s": 1.0},
         "cni": {"configured": True},
         "policy": {"in_force": True, "not_in_force": []},
         "services": {"unprogrammed": []}, "wireguard": None}
  doc.update(over)
  return doc

def test_a_healthy_node_has_no_problems():
  assert status.problems(healthy_doc()) == []

@pytest.mark.parametrize("over, needle", [
  ({"fd": {"up": False, "error": "gone"}}, "does not answer (gone)"),
  ({"sync": {"last_ok_age_s": None}}, "has not set this node up yet"),
  ({"sync": {"last_ok_age_s": 600.0}}, "600 s ago"),
  ({"api": {"problem": "cannot reach the API server at x"}},
   "cannot reach the API server at x"),
  ({"cni": {"configured": False, "reason": "the node has no podCIDR"}},
   "no podCIDR"),
  ({"policy": {"in_force": False, "stale_reason": "fwl refused",
               "not_in_force": ["web/a"]}}, "web/a"),
  ({"services": {"unprogrammed": ["web/s"]}}, "1 Service does not"),
  ({"services": {"unprogrammed": ["web/s", "web/t"]}}, "2 Services do"),
  ({"firewall": {"refused": [{"name": "a"}]}}, "1 FirewallPolicy is not"),
  ({"wireguard": {"up": True, "peers": ["n2"], "expected": ["n2", "n3"]}},
   "no WireGuard tunnel yet to n3"),
  ({"wireguard": {"up": False, "peers": [], "expected": []}},
   "WireGuard (encryption: wireguard) is not up"),
  ({"datapath": {"recompile": {"from": "", "to": "0.19.0",
                               "result": "failed",
                               "detail": "compile_failed: clang"}}},
   "compiled by fwl from before 0.18.2, not this node's 0.19.0, and "
   "compiling it again failed"),
  ({"config": {"unknown_keys": ["flow-records"]}, "version": "0.11.0"},
   "f-cni-config sets flow-records, which this agent (0.11.0) does not "
   "know: it does nothing"),
])
def test_each_fact_that_is_wrong_is_a_problem(over, needle):
  found = status.problems(healthy_doc(**over))
  assert len(found) == 1 and needle in found[0], found

def test_a_recompiled_or_current_datapath_is_no_problem():
  for facts in ({"recompile": None, "compiled_by": "0.19.0"},
                {"recompile": {"from": "", "to": "0.19.0",
                               "result": "ok", "detail": ""}}):
    assert status.problems(healthy_doc(datapath=facts)) == []

def test_an_unreachable_api_comes_first_and_says_why_no_pass():
  found = status.problems(healthy_doc(
    api={"reachable": False, "problem": "cannot reach the API server"},
    sync={"last_ok_age_s": None}))
  assert found[0] == "cannot reach the API server"
  assert "a minute at most" not in found[1]

def test_a_long_list_of_stale_policies_is_cut():
  names = [f"web/p{i}" for i in range(13)]
  (p,) = status.problems(healthy_doc(policy={
    "in_force": False, "stale_reason": "x", "not_in_force": names}))
  assert "web/p9" in p and "web/p10" not in p and "3 more" in p

def test_the_document_asks_fd_now_and_reads_the_passes():
  stats = metrics.AgentStats(monotonic=lambda: 100.0)
  state = status.NodeState("n1", routing="tunnel", encryption="wireguard",
                           version="9.9.9")
  doc = status.document(state, stats, StatusFd())
  assert doc["fd"] == {"up": True, "version": "0.8.2", "uptime_s": 9}
  assert doc["sync"]["last_ok_age_s"] is None
  assert doc["version"] == "9.9.9" and doc["routing"] == "tunnel"
  assert not doc["healthy"]
  stats.sync_ok()
  state.set("cni", {"configured": True, "reason": None})
  doc = status.document(state, stats, StatusFd())
  assert doc["healthy"] and doc["sync"]["ok"] == 1, doc["problems"]
  doc = status.document(state, stats, StatusFd(up=False))
  assert doc["problems"][0].startswith(
    "fd, f's datapath on this node, does not answer")

def test_the_route_serves_json():
  state = status.NodeState("n1", version="1")
  code, body, ctype = status.route(state, metrics.AgentStats(),
                                   StatusFd())("/status")
  assert code == 200 and ctype == "application/json"
  assert json.loads(body)["node"] == "n1"

def test_the_exporter_serves_status_beside_metrics():
  class Args:
    metrics_port = 1
    metrics_address = ""
    node_name = "n1"

  made = {}

  class Exporter:
    def __init__(self, fd, stats, extra=None, routes=None, derived=None):
      made["routes"] = routes

    def start(self, port, host=None):
      return port

  state = status.NodeState("n1", version="1")
  agent_mod.start_metrics(Args(), StatusFd(), metrics.AgentStats(),
                          make=Exporter, state=state)
  code, body, _ = made["routes"]["/status"]("/status")
  assert code == 200 and json.loads(body)["node"] == "n1"

def test_the_url_follows_the_containers_settings():
  assert status.status_url({}) == "http://127.0.0.1:9890/status"
  assert status.status_url({"F_METRICS_PORT": "9999"}) == (
    "http://127.0.0.1:9999/status")
  assert status.status_url({"F_METRICS_ADDRESS": "node",
                            "F_HOST_IP": "172.18.0.3"}) == (
    "http://172.18.0.3:9890/status")
  assert status.status_url({"F_METRICS_ADDRESS": "fc00::2"}) == (
    "http://[fc00::2]:9890/status")
  assert status.status_url({"F_METRICS_PORT": "0"}) is None

class Reply(io.BytesIO):
  def __enter__(self):
    return self

  def __exit__(self, *exc):
    return False

def test_the_cli_exits_by_the_verdict():
  asked = []

  def opener(doc):
    def open_(url, timeout):
      asked.append((url, timeout))
      return Reply(json.dumps(doc).encode())
    return open_
  out = io.StringIO()
  assert status.cli(["--json"], out=out, environ={},
                    opener=opener({"healthy": True, "node": "n1"})) == 0
  assert json.loads(out.getvalue())["node"] == "n1"
  assert asked[0][0] == "http://127.0.0.1:9890/status"
  out = io.StringIO()
  assert status.cli([], out=out, environ={}, opener=opener(
    {"healthy": False, "node": "n1", "problems": ["fd is down"]})) == 1
  assert "PROBLEMS" in out.getvalue() and "fd is down" in out.getvalue()

def test_the_cli_says_when_nothing_answers():
  def refuse(url, timeout):
    raise urllib.error.URLError("refused")
  err = io.StringIO()
  assert status.cli([], err=err, environ={}, opener=refuse) == 2
  assert "refused" in err.getvalue()
  err = io.StringIO()
  assert status.cli([], err=err, environ={"F_METRICS_PORT": "0"}) == 2
  assert "metrics are off" in err.getvalue()

def test_main_dispatches_status(monkeypatch):
  monkeypatch.setattr(status, "cli", lambda argv: 7 if argv == ["--json"]
                      else 0)
  assert agent_mod.main(["status", "--json"]) == 7

@pytest.mark.parametrize("ready, me, removing, wg, conf, reason", [
  (True, model.Node("n1", ("10.0.0.1",), "10.244.1.0/24"), False, True,
   "/etc/cni/net.d", None),
  (False, model.Node("n1", ("10.0.0.1",), "10.244.1.0/24"), False, True,
   "/c", "fd does not run"),
  (True, model.Node("n1", ("10.0.0.1",), ""), False, True, "/c",
   "no podCIDR"),
  (True, None, False, True, "/c", "not in the API"),
  (True, model.Node("n1", ("10.0.0.1",), "10.244.1.0/24"), True, True,
   "/c", "being removed"),
  (True, model.Node("n1", ("10.0.0.1",), "10.244.1.0/24"), False, False,
   "/c", "WireGuard"),
])
def test_the_cni_fact_says_why_not(ready, me, removing, wg, conf, reason):
  got = agent_mod.cni_state(ready, me, removing, wg, conf)
  assert got["configured"] is (reason is None)
  if reason:
    assert reason in got["reason"]

def test_a_pass_records_the_policy_and_services(setup):  # noqa: F811
  a, fd, rec, _posted = setup
  a.once(_cluster(policy=False))
  facts = a.state.facts()
  assert facts["policy"] == {"in_force": True, "network_policies": 0,
                             "stale_reason": None, "not_in_force": [],
                             "digest": status.cluster_digest(
                               _cluster(policy=False))}
  assert facts["services"] == {"total": 0, "unprogrammed": []}
  assert facts["fqdn"] == {"policies": 0, "warnings": [], "enforced": [],
                           "pending": [], "refused": [], "digests": {},
                           "bundle": rec.loaded["version"]}
  assert facts["config"] == {"unknown_keys": []}
  # No CNI directory in this harness: said, not hidden.
  assert facts["cni"]["configured"] is False
  # The bundle in force and the fwl that compiled it.
  assert facts["datapath"]["bundle"] == rec.loaded["version"]
  assert facts["datapath"]["recompile"] is None
  fd.refuse_batch = True
  with pytest.raises(reconcile.TableWriteError):
    a.once(_cluster())
  policy = a.state.facts()["policy"]
  assert policy["in_force"] is False
  assert policy["not_in_force"] == ["web/fe"]
  assert "tables" in policy["stale_reason"]

def test_unknown_config_keys_are_listed(tmp_path):
  # A mounted ConfigMap: one file per key, and the kubelet's own
  # `..data` and timestamped directory beside them.
  for name in ("routing", "fd.yaml", "flow-recrods", "zz-new", "..data",
               "..2026_12_04_10_00_00.1"):
    (tmp_path / name).write_text("x")
  assert agent_mod.unknown_config_keys(str(tmp_path)) == [
    "flow-recrods", "zz-new"]
  assert agent_mod.unknown_config_keys(str(tmp_path / "none")) == []

def test_each_unknown_key_is_a_warning(caplog):
  with caplog.at_level("WARNING", logger="f-agent"):
    agent_mod.warn_unknown_config(["flow-records"], "0.11.0")
  assert len(caplog.records) == 1
  assert ("'flow-records' is not a setting f-agent 0.11.0 knows"
          in caplog.records[0].getMessage())

def test_the_config_dir_is_the_containers_setting(monkeypatch):
  assert agent_mod.build_parser().parse_args([]).config_dir == (
    "/etc/f-cni-config")
  monkeypatch.setenv("F_CONFIG_DIR", "/x")
  assert agent_mod.build_parser().parse_args([]).config_dir == "/x"

def test_the_text_counts_the_policies():
  doc = healthy_doc(node="n1", version="0.12.0", healthy=True,
                    routing="native", encryption="none",
                    policy={"in_force": True, "network_policies": 3},
                    firewall={"policies": 2, "enforced": ["a"],
                              "refused": [{"name": "b"}]},
                    fqdn={"policies": 1})
  text = status.format_text(doc)
  assert ("3 NetworkPolicies, 1 FirewallPolicy in force and 1 refused, "
          "1 FQDNPolicy") in text

def test_the_policies_digest_is_kubectl_fs():
  # The same value kubectl-f/tests/test_status.py pins for the same
  # objects: the two hash alike, or --wait never ends.
  got = status.policies_digest(
    {"web/a": {"podSelector": {}, "policyTypes": ["Ingress"]}},
    {"web/f": {"egress": [{"names": ["example.com"]}]}},
    {"guard": {"policy": "allow"}})
  assert got == DIGEST

DIGEST = "6cbfd4b68da2cb7b"

def test_the_digest_of_a_cluster_follows_its_specs():
  c = model.Cluster()
  c.policies["web/a"] = model.Policy("web", "a", {"podSelector": {}})
  before = status.cluster_digest(c)
  c.policies["web/a"] = model.Policy("web", "a", {"podSelector": {
    "matchLabels": {"x": "y"}}})
  assert status.cluster_digest(c) != before
