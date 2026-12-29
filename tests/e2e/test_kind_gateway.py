"""kind_gateway.py's own parts: the objects it applies, read by the
agent's Gateway logic as the controller would, and how it reads its
client's answers."""

import ipaddress
import json
import pathlib
import sys
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "agent"))
import kind_gateway as kg  # noqa: E402

from f_agent import gwapi  # noqa: E402
from f_agent import model  # noqa: E402

def test_the_gateway_and_routes_are_what_f_serves():
  objs = kg.gateway_objects()
  [cls] = [o for o in objs if o["kind"] == "GatewayClass"]
  [gw] = [o for o in objs if o["kind"] == "Gateway"]
  routes = [o for o in objs if o["kind"] == "TLSRoute"]
  assert cls["spec"]["controllerName"] == gwapi.CONTROLLER
  services = {f"{ns}/{n}": model.Service(
    ns, n, ports=(model.ServicePort("tls", 443, "TCP", 8443),))
    for ns, n in ((kg.GW_NS, "one"), (kg.GW_NS, "two"), (kg.FAR_NS, "far"))}
  p = gwapi.plan([cls], [gw], routes, [], services, [], {}, {}, {}, {})
  [listener] = p.gateways[f"{kg.GW_NS}/gw"]["listeners"]
  assert listener["attachedRoutes"] == 5
  reasons = {k.split("/")[1]: v[0]["conditions"][1]["reason"]
             for k, v in p.routes.items()}
  assert reasons == {"one": "ResolvedRefs", "two": "ResolvedRefs",
                     "wild": "ResolvedRefs", "split": "ResolvedRefs",
                     "far": "RefNotPermitted"}
  # The grant the script applies makes the far route resolve.
  p = gwapi.plan([cls], [gw], routes, [kg.GRANT], services, [], {}, {}, {},
                 {})
  assert p.routes[f"{kg.GW_NS}/far"][0]["conditions"][1]["status"] == "True"

def test_the_backends_and_clients_run_the_image_asked():
  objs = kg.backend("gw", "one", "img:x", replicas=2)
  dep, svc = objs
  pod = dep["spec"]["template"]["spec"]
  assert dep["spec"]["replicas"] == 2
  assert pod["containers"][0]["image"] == "img:x"
  assert pod["containers"][0]["command"][:2] == ["python3", "-c"]
  assert svc["spec"]["ports"] == [{"name": "tls", "port": 443,
                                   "targetPort": 8443}]
  pods = kg.clients(["n1", "n2"], "img:x")
  assert [p["spec"]["nodeName"] for p in pods] == ["n1", "n2"]

def test_the_clients_answers_are_read_by_their_first_word():
  assert kg.parse("OK one one.example.test 172.18.0.3 ping 812 0.01") == (
    "OK", ["one", "one.example.test", "172.18.0.3", "ping", "812", "0.01"])
  assert kg.parse("RST 0.002") == ("RST", ["0.002"])
  assert kg.parse("") == ("ERR", [])

def test_conditions_are_found_by_type():
  route = {"status": {"parents": [
    {"controllerName": "other", "conditions": [
      {"type": "Accepted", "status": "False"}]},
    {"controllerName": kg.CONTROLLER, "conditions": [
      {"type": "Accepted", "status": "True"}]}]}}
  assert kg.parent_cond(route, "Accepted")["status"] == "True"
  assert kg.parent_cond({}, "Accepted") == {}
  assert kg.cond([], "Programmed") == {}

def test_the_static_gateway_asks_what_the_conformance_suite_asks():
  ends = {4: (ipaddress.ip_address("172.18.255.200"),
              ipaddress.ip_address("172.18.255.215")),
          6: (ipaddress.ip_address("fc00:f853:ccd:e793::ffff:100"),
              ipaddress.ip_address("fc00:f853:ccd:e793::ffff:10f"))}
  outside, usable4, usable6, other4 = kg.static_addresses(ends)
  assert (outside, usable4, other4) == (
    "172.18.255.199", "172.18.255.215", "172.18.255.214")
  assert usable6 == "fc00:f853:ccd:e793::ffff:10f"
  gw = kg.static_gateway([("Hostname", "gw.example.test"), (None, usable4)],
                         annotations={kg.LB_ADDRESS: other4})
  assert gw["spec"]["addresses"] == [
    {"type": "Hostname", "value": "gw.example.test"},
    {"value": usable4}]
  # What the agent makes of it: not accepted for the Hostname; then the
  # spec's address asked of the pool over the annotation's.
  p = gwapi.plan([{"metadata": {"name": "f"},
                   "spec": {"controllerName": gwapi.CONTROLLER}}],
                 [gw], [kg.STATIC_ROUTE], [], {}, [], {}, {}, {}, {})
  key = f"{kg.GW_NS}/static"
  assert p.gateways[key]["conditions"][0]["reason"] == "UnsupportedAddress"
  gw = kg.static_gateway([(None, usable4)],
                         annotations={kg.LB_ADDRESS: other4})
  body = gwapi.service_body(gw, {443: 29000}, dual=True,
                            request=gwapi.address_request(gw))
  assert body["metadata"]["annotations"][kg.LB_ADDRESS] == usable4

def test_only_conditions_of_the_gateway_s_generation_are_read():
  gw = {"metadata": {"generation": 2}, "status": {"conditions": [
    {"type": "Accepted", "status": "True", "observedGeneration": 1}]}}
  assert kg.latest(gw, "Accepted") == {}
  gw["status"]["conditions"][0]["observedGeneration"] = 2
  assert kg.latest(gw, "Accepted")["status"] == "True"

def test_g11_targets_the_gateways_addresses_and_each_nodes_node_port():
  ports, gateway = kg.restart_targets(
    ["172.18.255.200", "fc00::100"], {"172.18.0.3", "fc00:f853::3"}, 29000)
  assert ports == ["172.18.0.3:29000", "[fc00:f853::3]:29000"]
  assert gateway == ["172.18.255.200:443", "[fc00::100]:443"]

def test_g11_fails_on_any_connection_lost_or_held_one_cut():
  row = {"counts": {"ok": 40}, "failed": 0, "max_ok_s": 3.2,
         "fails": [], "held": [{"end": "ok", "at": None}]}
  ok, detail = kg.judge_restart({"targets": {"a:443": row}}, 4.0)
  assert ok and "3.2 s" in detail and "4.0 s" in detail
  refused = dict(row, counts={"ok": 30, "refused": 12}, failed=12,
                 fails=[[1.0, "refused"]])
  both = {"targets": {"a:443": row, "b:443": refused}}
  assert not kg.judge_restart(both, 4.0)[0]
  assert kg.judge_restart(both, 4.0, only={"a:443"})[0]
  assert not kg.judge_restart(both, 4.0, only={"c:443"})[0]
  cut = dict(row, held=[{"end": "reset", "at": 2.0}])
  assert not kg.judge_restart({"targets": {"a:443": cut}}, 4.0)[0]
  assert not kg.judge_restart({"error": "no output"}, 4.0)[0]

def test_the_backend_echoes_a_held_connection():
  assert 'if data == b"hold":' in kg.SERVER
  assert kg.LOAD.exists()

def test_g12_says_when_a_nodes_slice_was_not_ready():
  samples = [(10.0, {("n1", "IPv4"): True, ("n2", "IPv4"): True}),
             (11.0, {("n1", "IPv4"): False, ("n2", "IPv4"): True}),
             (12.5, {("n1", "IPv4"): True, ("n2", "IPv4"): False})]
  assert kg.not_ready_spans(samples, 10.0) == {
    "n1/IPv4": [(1.0, 2.5)], "n2/IPv4": [(2.5, None)]}

def test_a_mix_gives_fd_and_f_l7_images_of_their_own():
  objs = [{"kind": "ConfigMap"},
          {"kind": "DaemonSet", "spec": {"template": {"spec": {
            "containers": [{"name": "fd", "image": "f:new"},
                           {"name": "l7", "image": "f:new"},
                           {"name": "agent", "image": "c:new"}]}}}}]
  out = kg.with_images(objs, {"fd": "", "l7": "f:old"})
  images = {c["name"]: c["image"]
            for c in out[1]["spec"]["template"]["spec"]["containers"]}
  assert images == {"fd": "f:new", "l7": "f:old", "agent": "c:new"}

def test_the_node_readout_finds_f_l7s_counters_nested_or_not():
  now = {"v": 1, "counters": {"gw_accepted": 5, "gw_routed": 5,
                              "term_reset": 0, "flows": 9}}
  assert kg.l7_counters(now) == {"gw_accepted": 5, "gw_routed": 5}
  # An f-l7 from before said them at the top.
  assert kg.l7_counters({"gw_held": 2, "syn": 3}) == {"gw_held": 2}
  assert kg.l7_counters([]) == {}

def test_the_node_readout_finds_conntrack_wherever_status_has_it():
  st = {"components": [{"name": "x"}, {"conntrack": {
    "entries": 10, "entries6": 2, "capacity": 65536,
    "pressure_scale": 1000, "total_evicted": 4, "timeouts": {}}}]}
  assert kg.conntrack_of(st) == {"entries": 10, "entries6": 2,
                                 "capacity": 65536,
                                 "pressure_scale": 1000,
                                 "total_evicted": 4}
  assert kg.conntrack_of({"l7": {}}) == {}

def test_the_node_readout_lists_connections_with_bytes_queued():
  lines = ["0 0 172.20.0.2:29000 172.20.0.9:40000",
           "12 0 172.20.0.2:29000 172.20.0.9:40001",
           "0 7 [fd00::2]:51000 [fd00::5]:8443",
           "5 5 172.20.0.2:22 172.20.0.9:40002",
           "short"]
  got = kg.queued(lines, {"29000", "8443"})
  assert got == {"established": 3, "queued": [
    (12, 0, "172.20.0.2:29000", "172.20.0.9:40001"),
    (0, 7, "[fd00::2]:51000", "[fd00::5]:8443")]}

def test_g13_passes_only_where_held_connections_echoed_and_met_the_clash():
  met = {"echo": ["ok", "ok", "ok"],
         "others": [["a:29000", "TimeoutError"], ["b:29000", "ok"]]}
  missed = {"echo": ["ok", "ok", "ok"],
            "others": [["a:29000", "ok"], ["b:29000", "ok"]]}
  assert kg.met_clash(met) and not kg.met_clash(missed)
  assert kg.judge_clash({"IPv4": [missed, met], "IPv6": [met]})[0]
  # The held one cut, in any run.
  cut = dict(met, echo=["ok", "ok", "TimeoutError"])
  assert not kg.judge_clash({"IPv4": [cut], "IPv6": [met]})[0]
  # Never met: nothing was shown.
  assert not kg.judge_clash({"IPv4": [missed, missed], "IPv6": [met]})[0]
  refused = {"echo": ["open:ConnectionRefusedError"]}
  assert not kg.judge_clash({"IPv4": [refused]})[0]
  assert not kg.judge_clash({"IPv4": [{"error": "no output"}]})[0]
  assert not kg.judge_clash({"IPv4": []})[0]
  assert not kg.judge_clash({})[0]

def test_g13s_other_order_takes_each_node_in_turn(monkeypatch):
  # The held target of each run, from a list, in turn, until a run met
  # the clash.
  seen = []
  outs = iter([{"echo": ["ok"], "others": [["v:443", "ok"]]},
               {"echo": ["ok"], "others": [["v:443", "ok"]]},
               {"echo": ["ok", "ok"], "others": [["v:443", "timeout"]]}])

  def run(cmd, **_kw):
    seen.append((cmd[6], cmd[7]))
    return types.SimpleNamespace(stdout=json.dumps(next(outs)), stderr="")

  monkeypatch.setattr(kg.subprocess, "run", run)
  args = types.SimpleNamespace(docker="docker")
  w = types.SimpleNamespace(outside="out")
  runs = kg.clash_runs(args, w, ["a:1", "b:1"], ["v:443"], 40000, 8)
  assert seen == [("a:1", "40000"), ("b:1", "40001"), ("a:1", "40002")]
  assert len(runs) == 3 and kg.met_clash(runs[-1])
  seen.clear()
  outs = iter([{"echo": ["ok"], "others": [["v:443", "timeout"]]}])
  kg.clash_runs(args, w, "a:1", ["v:443"], 40000, 8)
  assert seen == [("a:1", "40000")]
