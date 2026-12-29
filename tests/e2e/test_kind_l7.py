"""kind_l7.py's own parts: what it deploys, its scripts, its verdicts."""

import argparse
import pathlib
import sys
import time

import pytest
import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_l7  # noqa: E402

def _args(**kw):
  base = dict(encryption="none", routing="native", image="f:x",
              compiler_image="f-compiler:x")
  base.update(kw)
  return argparse.Namespace(**base)

def _objects(text):
  return {(o["kind"], o["metadata"]["name"]): o
          for o in yaml.safe_load_all(text) if o}

def test_it_deploys_what_kubectl_f_install_l7_renders():
  objs = _objects(kind_l7.manifest(_args(encryption="wireguard")))
  spec = objs[("DaemonSet", "f")]["spec"]["template"]["spec"]
  assert [c["name"] for c in spec["containers"]] == ["fd", "agent", "l7"]
  l7 = spec["containers"][2]
  assert l7["image"] == "f:x"
  data = objs[("ConfigMap", "f-cni-config")]["data"]
  assert yaml.safe_load(data["fd.yaml"])["l7"]["enabled"] is True
  assert data["encryption"] == "wireguard"
  assert data["drop-events"] == "on" and data["flow-records"] == "on"
  assert "routing" not in data or data["routing"] == ""

def test_the_scripts_are_python():
  compile(kind_l7.SERVER, "server", "exec")
  compile(kind_l7.CLIENT, "client", "exec")
  compile(kind_l7.QUIC_CLIENT, "quic client", "exec")
  compile(kind_l7.STREAM, "stream", "exec")

def _tally(www, evil, fams=(4, 6)):
  out = {}
  for f in fams:
    out[f"www.allowed.test IPv{f}"] = dict(www)
    out[f"evil.allowed.test IPv{f}"] = dict(evil)
  return out

def test_l13s_window_passes_with_no_wrong_end():
  t = _tally({"OK": 120, "TIMEOUT": 2}, {"RST": 121})
  ok, detail = kind_l7.stream_verdict({"plain-0": t, "plain-1": t}, (4, 6))
  assert ok, detail

def test_l13s_window_fails_on_one_reset_of_the_allowed_name():
  # The race: one allowed connection reset by the other bundle's rules.
  good = _tally({"OK": 120}, {"RST": 121})
  bad = _tally({"OK": 119, "RST": 1}, {"RST": 121})
  assert not kind_l7.stream_verdict({"plain-0": good, "plain-1": bad},
                                    (4, 6))[0]

def test_l13s_window_fails_on_one_answer_to_the_denied_name():
  t = _tally({"OK": 120}, {"RST": 120, "OK": 1})
  assert not kind_l7.stream_verdict({"plain-0": t}, (4, 6))[0]

def test_l13s_window_fails_on_a_stream_that_did_not_run_or_count():
  t = _tally({"OK": 120}, {"RST": 121})
  assert not kind_l7.stream_verdict({"plain-0": t, "plain-1": None},
                                    (4, 6))[0]
  assert not kind_l7.stream_verdict({}, (4, 6))[0]
  # Too few connections to have met a reload.
  assert not kind_l7.stream_verdict(
    {"plain-0": _tally({"OK": 5}, {"RST": 5})}, (4, 6))[0]
  assert not kind_l7.stream_verdict(
    {"plain-0": _tally({"OK": 120}, {"RST": 2})}, (4, 6))[0]
  # Mostly not answered: not a stream that says anything.
  assert not kind_l7.stream_verdict(
    {"plain-0": _tally({"OK": 50, "TIMEOUT": 50}, {"RST": 100})}, (4, 6))[0]

def test_the_quic_initial_carries_its_name_and_the_policy_lists_udp():
  # What f-l7 reads of it, as fwl's own reader does; a fresh connection
  # ID each time.
  sys.path.insert(0, str(kind_l7.REPO / "fwl"))
  from fwl import l7_quic  # noqa: PLC0415
  d = kind_l7.initial("www.allowed.test")
  r = l7_quic.read_all([d])
  assert r.status == l7_quic.HELLO and r.result.tls.sni == "www.allowed.test"
  assert len(d) >= l7_quic.MIN_INITIAL_DATAGRAM
  assert d != kind_l7.initial("www.allowed.test")
  ports = kind_l7.POLICY["spec"]["egress"][0]["ports"]
  assert {"protocol": "UDP", "port": 443} in ports

def test_a_dropped_quic_datagram_reads_as_a_timeout():
  results = {}
  kind_l7.judge(results, "q", [("a", ("TIMEOUT", "1.2.3.4", 2.0),
                                "TIMEOUT"),
                               ("b", ("OK", "1.2.3.4", 0.1), "OK")])
  assert results["q"][0]
  kind_l7.judge(results, "r", [("a", ("OK", "1.2.3.4", 0.1), "TIMEOUT")])
  assert not results["r"][0]

def test_the_workloads_pin_a_client_of_each_kind_to_each_node():
  items = kind_l7.workloads(["a", "b"], "f-compiler:x")["items"]
  pods = {i["metadata"]["name"]: i for i in items if i["kind"] == "Pod"}
  assert set(pods) == {"tls-0", "plain-0", "host-0", "hostb-0", "tls-1",
                       "plain-1", "host-1", "hostb-1", "srv"}
  assert pods["tls-1"]["spec"]["nodeName"] == "b"
  assert pods["srv"]["spec"]["nodeName"] == "b"
  assert pods["tls-0"]["metadata"]["labels"] == {"role": "tls"}
  # The node's own connections (L18, L19): two hostNetwork pods a node,
  # one of which L19's policy selects.
  assert pods["host-1"]["spec"]["hostNetwork"] is True
  assert pods["host-1"]["spec"]["nodeName"] == "b"
  assert pods["hostb-1"]["spec"]["hostNetwork"] is True
  assert pods["hostb-1"]["spec"]["nodeName"] == "b"
  assert pods["hostb-1"]["metadata"]["labels"] == {"role": "hostb"}
  assert "hostNetwork" not in pods["tls-0"]["spec"]

def test_the_nodes_policy_drops_by_name_at_the_uplink_alone():
  spec = kind_l7.NODES_NO_EVIL["spec"]
  assert "podSelector" not in spec and "nodeSelector" not in spec
  assert "@tc_egress(uplink)" in spec["policy"]
  assert "tls.sni in evil" in spec["policy"]
  host = kind_l7.HOST_PODS["spec"]
  assert host["podSelector"] == {"matchLabels": {"role": "host"}}
  assert "@tc_ingress(pods)" in host["policy"]

def test_the_host_pods_policy_passes_the_agents_check():
  sys.path.insert(0, str(kind_l7.REPO / "agent"))
  sys.path.insert(0, str(kind_l7.REPO / "fwl"))
  from f_agent import firewall  # noqa: PLC0415
  c = firewall.check(firewall.FirewallPolicy.from_api(kind_l7.HOST_PODS))
  assert c.ok, firewall.format_check(c)
  assert [r.index for r in c.embedded.pods_by_name()] == [1]
  assert len(c.embedded.hostnet_lines()) == 2

@pytest.mark.parametrize("rc,err,word", [
  (56, "curl: (56) Recv failure: Connection reset by peer", "RST"),
  (35, "curl: (35) OpenSSL SSL_connect: Connection reset by peer in "
   "connection to evil.allowed.test:443", "RST"),
  (35, "curl: (35) TLS connect error: error:0A00010B:SSL routines::wrong "
   "version number", "REACHED"),
  (28, "curl: (28) Connection timed out after 3001 milliseconds",
   "TIMEOUT"),
  (7, "curl: (7) Failed to connect", "NOCONN"),
  (0, "", "BAD"),
])
def test_what_curl_met_from_the_node(rc, err, word):
  assert kind_l7.curl_word(rc, err) == word

def test_a_reset_must_come_within_a_second():
  results = {}
  kind_l7.judge(results, "x", [("a", ("RST", "1.2.3.4", 0.2), "RST"),
                               ("b", ("OK", "1.2.3.4", 0.1), "OK")])
  assert results["x"][0]
  kind_l7.judge(results, "y", [("a", ("RST", "1.2.3.4", 1.5), "RST")])
  assert not results["y"][0]
  kind_l7.judge(results, "z", [("a", ("TIMEOUT", "1.2.3.4", 3.0), "RST")])
  assert not results["z"][0]

def test_the_firewall_policy_passes_the_agents_check():
  # What every node's agent runs before it is in force: its own tests of
  # a name by SNI and by Host.
  sys.path.insert(0, str(kind_l7.REPO / "agent"))
  sys.path.insert(0, str(kind_l7.REPO / "fwl"))
  from f_agent import firewall  # noqa: PLC0415
  c = firewall.check(firewall.FirewallPolicy.from_api(kind_l7.FIREWALL))
  assert c.ok, firewall.format_check(c)
  assert len(c.results) == 3
  assert [r.index for r in c.embedded.by_name()] == [1, 2, 3]

def test_the_second_firewall_policy_passes_the_agents_check():
  # no-www, beside the FQDNPolicy of the tls pods (L12): no tests of its
  # own, its rules by name checked as any are.
  sys.path.insert(0, str(kind_l7.REPO / "agent"))
  sys.path.insert(0, str(kind_l7.REPO / "fwl"))
  from f_agent import firewall  # noqa: PLC0415
  c = firewall.check(firewall.FirewallPolicy.from_api(kind_l7.NO_WWW))
  assert c.ok, firewall.format_check(c)
  assert [r.index for r in c.embedded.by_name()] == [1]

def test_a_policy_in_force_but_for_its_rules_by_name_is_partial():
  fw = {"firewall": {"enforced": ["a"], "refused": [
    {"name": "b", "in_force": "all of it but its rules by name"},
    {"name": "c", "in_force": "none"}]}}
  assert kind_l7.firewall_state(fw, "a") == "enforced"
  assert kind_l7.firewall_state(fw, "b") == "partial"
  assert kind_l7.firewall_state(fw, "c") == "none"
  assert kind_l7.firewall_state({}, "a") == "absent"

def test_a_policy_whose_bundle_is_loading_is_pending():
  fw = {"firewall": {"enforced": [], "refused": [], "pending": [
    {"name": "a", "in_force": "none"}]}}
  assert kind_l7.firewall_state(fw, "a") == "pending"
  assert kind_l7.firewall_state(fw, "b") == "absent"
  assert not kind_l7.settled("pending") and not kind_l7.settled("absent")
  assert kind_l7.settled("enforced") and kind_l7.settled("partial")

def test_the_first_drop_must_come_soon_after_in_force():
  timing = {
    "n1": {"enforced": 100.0, "first_fail": 100.3,
           "states": [[97.0, "pending"], [100.0, "enforced"]]},
    "n2": {"enforced": 100.0, "first_fail": 99.9},
  }
  assert kind_l7.enforced_to_drop(timing["n1"]) == pytest.approx(0.3)
  assert kind_l7.timing_ok(timing, ["n1", "n2"])
  assert "n1 +0.30 s, pending 3.00 s" in kind_l7.format_timing(timing)
  assert "n2 -0.10 s" in kind_l7.format_timing(timing)
  # Said in force 2.6 s before the datapath dropped: refused.
  late = {"n1": {"enforced": 100.0, "first_fail": 102.6}}
  assert not kind_l7.timing_ok(late, ["n1"])
  # No drop, or no "in force", at all.
  assert not kind_l7.timing_ok({"n1": {"enforced": 100.0}}, ["n1"])
  assert not kind_l7.timing_ok({}, ["n1"])
  assert "no answer" in kind_l7.format_timing({"n1": {}})

def test_the_timing_scripts_are_python():
  for script in (kind_l7.WATCH, kind_l7.PROBE, kind_l7.WATCH_VERSION,
                 kind_l7.NAME_PROBE):
    compile(script, "<script>", "exec")

# --- L22: rules by name, timed ----------------------------------------------

def test_a_version_is_in_force_by_its_digest():
  doc = {"firewall": {"enforced": ["a"], "digests": {"a": "v2"},
                      "pending": [{"name": "b"}], "refused": []},
         "fqdn": {"enforced": [], "pending": [], "refused": [
           {"name": "demo/c"}]}}
  assert kind_l7.fact_state(doc, "firewall", "a", "v2") == "enforced"
  assert kind_l7.fact_state(doc, "firewall", "a", "v1") == "older"
  assert kind_l7.fact_state(doc, "firewall", "a") == "enforced"
  assert kind_l7.fact_state(doc, "firewall", "b", "v1") == "pending"
  assert kind_l7.fact_state(doc, "fqdn", "demo/c") == "refused"
  assert kind_l7.fact_state(doc, "fqdn", "demo/d") == "absent"
  # An agent before 0.19 lists no FQDNPolicy, and no versions.
  assert kind_l7.fact_state({"fqdn": {"policies": 1}}, "fqdn",
                            "demo/c") == "unsaid"
  old = {"firewall": {"enforced": ["a"], "refused": []}}
  assert kind_l7.fact_state(old, "firewall", "a", "v2") == "enforced"

def test_the_version_is_the_agents_digest_of_the_spec():
  sys.path.insert(0, str(kind_l7.REPO / "agent"))
  sys.path.insert(0, str(kind_l7.REPO / "fwl"))
  from f_agent import firewall, fqdn  # noqa: PLC0415
  doc = kind_l7.late_policy(rule=True)
  assert kind_l7.spec_version(doc["spec"]) == firewall.digest(doc["spec"])
  f = kind_l7.late_fqdn()
  assert kind_l7.spec_version(f["spec"]) == fqdn.spec_digest(
    fqdn.FQDNPolicy("demo", "tls-late", f["spec"]))

def test_l22s_policies_pass_the_agents_check_and_name_their_names():
  sys.path.insert(0, str(kind_l7.REPO / "agent"))
  sys.path.insert(0, str(kind_l7.REPO / "fwl"))
  from f_agent import firewall  # noqa: PLC0415
  first = kind_l7.late_policy()
  ruled = kind_l7.late_policy(rule=True)
  tabled = kind_l7.late_policy(rule=True, tabled=True)
  for doc in (first, ruled, tabled):
    c = firewall.check(firewall.FirewallPolicy.from_api(doc))
    assert c.ok, firewall.format_check(c)
  # The rule changes the text; the table only the tables.
  assert ruled["spec"]["policy"] != first["spec"]["policy"]
  assert tabled["spec"]["policy"] == ruled["spec"]["policy"]
  assert kind_l7.TABLED in tabled["spec"]["tables"]["late"]
  assert kind_l7.MOVED in kind_l7.late_fqdn()["spec"]["egress"][0]["names"]
  assert kind_l7.MOVED not in kind_l7.late_fqdn(moved=False)["spec"][
    "egress"][0]["names"]
  tls = kind_l7.late_fqdn()["spec"]["tls"]
  assert tls == {"requireSNIMatch": True, "sniSuffices": True}

def test_l22s_timing_says_pending_the_apply_and_a_wrong_end():
  timing = {"n1": {"enforced": 100.0, "first_fail": 100.2, "how": "RST",
                   "applied": 98.0,
                   "states": [[98.1, "pending", None],
                              [99.5, "pending", None],
                              [100.0, "enforced", "v"]]},
            "n2": {"enforced": 100.0, "first_fail": 100.1,
                   "how": "TIMEOUT", "applied": 98.0}}
  text = kind_l7.format_name_timing(timing)
  assert "n1 +0.20 s (pending 0.50 s, applied +2.20 s)" in text
  assert "n2 +0.10 s (applied +2.10 s, TIMEOUT)" in text
  assert "no answer" in kind_l7.format_name_timing({"n1": {}})

def test_the_link_path_is_judged_per_node(monkeypatch):
  good = {"handoff": {"link": True}, "link": {"sent": 12, "fallback": 0},
          "datapath": {"link_refused": 0, "sealed": 12}}
  answers = {"f-a": good, "f-b": good}
  monkeypatch.setattr(kind_l7, "f_pods", lambda run: {
    "n1": {"metadata": {"name": "f-a"}}, "n2": {"metadata": {"name": "f-b"}}})
  monkeypatch.setattr(kind_l7, "fd_l7", lambda run, pod: answers[pod])
  ok, detail = kind_l7.link_path(None)
  assert ok and "n1" in detail and "n2" in detail
  for bad in ({"handoff": {"link": False}},
              {"link": {"sent": 0, "fallback": 0}},
              {"link": {"sent": 12, "fallback": 1}},
              {"datapath": {"link_refused": 1, "sealed": 12}},
              {"datapath": {"link_refused": 0, "sealed": 0}}):
    answers["f-b"] = dict(good, **bad)
    assert not kind_l7.link_path(None)[0], bad
  answers["f-b"] = {}
  assert not kind_l7.link_path(None)[0]

def test_l20s_pod_is_one_the_host_pods_policy_selects():
  pod = kind_l7.startup_pod("start-a", "a", "f-compiler:x", "172.18.0.9")
  assert pod["spec"]["hostNetwork"] is True
  assert pod["spec"]["nodeName"] == "a"
  assert pod["metadata"]["labels"] == (
    kind_l7.HOST_PODS["spec"]["podSelector"]["matchLabels"])
  cmd = pod["spec"]["containers"][0]["command"]
  assert cmd[:3] == ["python3", "-c", kind_l7.STARTUP]
  assert cmd[3:] == ["172.18.0.9", str(kind_l7.STARTUP_S),
                     "evil.allowed.test"]
  compile(kind_l7.STARTUP, "STARTUP", "exec")

@pytest.mark.parametrize("tally,passed", [
  ({"words": {"RST": 380}, "ok": [], "rst": [0.06]}, True),
  ({"words": {"OK": 1, "RST": 379}, "ok": [0.05, 0.05], "rst": [0.1]},
   False),
  ({"words": {"OK": 400}, "ok": [0.05, 8.0], "rst": []}, False),
  ({"words": {"NOCONN": 3}, "ok": [], "rst": []}, False),
  (None, False),
])
def test_l20s_window_passes_with_not_one_answer(tally, passed):
  assert kind_l7.startup_window(tally)[0] is passed

def test_l20s_tally_is_read_from_the_log():
  class Run:
    def __init__(self, text):
      self.text = text

    def k(self, *_a, **_kw):
      return self.text
  line = '{"words": {"RST": 2}, "ok": [], "rst": [0.1]}'
  assert kind_l7.startup_tally(Run("x\n" + line + "\n"), "p") == {
    "words": {"RST": 2}, "ok": [], "rst": [0.1]}
  assert kind_l7.startup_tally(Run(""), "p") is None
  assert kind_l7.startup_tally(Run("{oops"), "p") is None

def test_l20_reads_when_the_agent_wrote_each_cgroup():
  log = (
    "2026-12-25T21:40:01.123456789Z 2026-12-25 21:40:01,123 INFO f-agent: "
    "cgroups: pod u1's cgroup 4242 written into fwp_x_cg 1.2 ms after it "
    "appeared\n"
    "2026-12-25T21:40:02.5Z ... cgroups: pod u1's cgroup 4242 written "
    "into fwp_y_cg 0.1 ms after it appeared\n"
    "2026-12-25T21:40:03Z ... cgroups: pod u2's cgroup 7 in fwp_x_cg, "
    "fwp_y_cg by the pass, 40.0 ms after it appeared\n"
    "2026-12-25T21:40:04Z ... cgroups: pod u3's cgroup 8 in fwp_x_cg by "
    "the pass, 12.5 ms after it appeared\n"
    "2026-12-25T21:40:03Z ... sync: COMPILED\n"
    "bad cgroups: pod u4's cgroup 1 written into t 1 ms after it appeared\n")
  got = kind_l7.written_at(log)
  assert sorted(got) == ["u1", "u2", "u3"]
  assert got["u2"][1:] == ("pass", 40.0)
  assert abs(got["u1"][0] - 1798234801.123456) < 1e-3
  assert got["u1"][1:] == ("feed", 1.2)
  assert got["u3"][1:] == ("pass", 12.5)

def test_l23s_policy_passes_the_agents_check():
  sys.path.insert(0, str(kind_l7.REPO / "agent"))
  from f_agent import firewall  # pylint: disable=import-outside-toplevel
  c = firewall.check(firewall.FirewallPolicy.from_api(kind_l7.HOST_TUN))
  assert c.ok, firewall.format_check(c)
  assert c.embedded.host_network
  assert [r.index for r in c.embedded.pods_by_name()] == [2]

def test_l24_wants_both_ends_reset_whichever_the_shape():
  up = {"kill": False, "result": "DATA", "len": 300,
        "server": {"bytes": 300, "end": "EOF"}}
  assert kind_l7.fc_verdict(up)
  killed = {"kill": True, "result": "RST", "after": 0.01,
            "server_after": 0.02, "server": {"bytes": 0, "end": "RST"}}
  assert kind_l7.fc_verdict(killed)
  # Answered with f-l7 gone is no longer what any shape expects.
  answered = dict(killed, result="DATA", server={"bytes": 300,
                                                 "end": "EOF"}, len=300)
  assert not kind_l7.fc_verdict(answered)

def test_l9_expects_the_tunnels_filtering_only_without_wireguard():
  assert kind_l7.vxlan_routing("tunnel", "none") == "tunnel"
  assert kind_l7.vxlan_routing("tunnel", "wireguard") == "native"
  assert kind_l7.vxlan_routing("native", "wireguard") == "native"
  assert kind_l7.vxlan_routing("native", "none") == "native"

# --- L25: NodePorts through WireGuard -----------------------------------------

def test_l25s_client_is_python_and_its_service_serves_the_server_pod():
  compile(kind_l7.NODEPORT_GET, "nodeport get", "exec")
  spec = kind_l7.NODEPORT_SVC["spec"]
  assert spec["type"] == "NodePort"
  assert spec["selector"] == {"role": "server"}
  assert spec["ipFamilyPolicy"] == "PreferDualStack"
  # The server pod answers a request head on 80 with its hash.
  assert "listen, args=(80,)" in kind_l7.SERVER

def test_l25s_cases_ask_every_node_in_each_family(monkeypatch):
  monkeypatch.setattr(kind_l7, "node_addresses", lambda run: {
    "n1": {4: "172.18.0.2", 6: "fc00::2"}, "n2": {4: "172.18.0.3"}})
  asked = []

  def get(docker, container, addr, port):
    asked.append((container, addr, port))
    return ("OK" if addr != "fc00::2" or len(asked) < 3 else "TIMEOUT",
            addr, 0.1)
  monkeypatch.setattr(kind_l7, "nodeport_get", get)
  cases = kind_l7.nodeport_cases(None, "docker", "web2", 30080, (4, 6),
                                 "before", tries=2)
  assert [c[0] for c in cases] == ["before n1 IPv4", "before n1 IPv6",
                                   "before n2 IPv4"]
  assert all(c[2] == "OK" for c in cases)
  # One answer of the tries that is not OK is the case's.
  assert cases[1][1][0] == "TIMEOUT"
  assert {a for _c, a, _p in asked} == {"172.18.0.2", "fc00::2",
                                        "172.18.0.3"}

def test_l25_runs_in_the_encrypted_shapes_alone():
  def n(**kw):
    a = argparse.Namespace(names_only=False, refusal_only=False,
                           node_only=False, encryption="none")
    vars(a).update(kw)
    return kind_l7.expected_results(a)
  assert n() == 26 and n(encryption="wireguard") == 27
  assert n(node_only=True) == 6
  assert n(node_only=True, encryption="wireguard") == 7
  # L26 and L27 together.
  assert n(names_only=True) == 1 and n(refusal_only=True) == 2

# --- L26: f-l7 refusing what fd sends it --------------------------------------

def test_l26s_policies_pass_the_agents_check():
  sys.path.insert(0, str(kind_l7.REPO / "agent"))
  sys.path.insert(0, str(kind_l7.REPO / "fwl"))
  from f_agent import firewall  # noqa: PLC0415
  small = kind_l7.bound_policy(kind_l7.BOUND[:2])
  big = kind_l7.bound_policy(kind_l7.BOUND)
  ruled = kind_l7.bound_policy(kind_l7.BOUND, rule=True)
  back = kind_l7.bound_policy(kind_l7.BOUND[:2], rule=True)
  for doc in (small, big, ruled, back):
    c = firewall.check(firewall.FirewallPolicy.from_api(doc))
    assert c.ok, firewall.format_check(c)
  # Growing the table is a table write; the rule a compile; back
  # within the bound a table write again.
  assert small["spec"]["policy"] == big["spec"]["policy"]
  assert ruled["spec"]["policy"] != big["spec"]["policy"]
  assert back["spec"]["policy"] == ruled["spec"]["policy"]
  # Two names stay within the margin, all of them do not.
  assert 2 < kind_l7.BOUND_MARGIN < len(kind_l7.BOUND) - kind_l7.BOUND_MARGIN
  assert kind_l7.BOUND_RULED not in kind_l7.BOUND

def test_l26_reads_the_refusal_f_l7_put_in_status():
  row = {"name": "l7-bound", "state": "refused",
         "reason": "f-l7 refused the node's tables with it (x)"}
  doc = {"firewall": {"enforced": [], "refused": [
    {"name": "l7-bound", "reason": "fd refused to load it"}, row]}}
  assert kind_l7.l7_refused_row(doc, "l7-bound") == row
  assert kind_l7.l7_refused_row(doc, "other") is None
  assert kind_l7.l7_refused_row({"firewall": {"refused": [
    {"name": "l7-bound", "reason": "fd refused to load it"}]}},
                                "l7-bound") is None

# --- L27: f-l7 and fd started again while f-l7 refuses -----------------------

def l27_doc(state, up=True, connected=True, epoch="e1"):
  """An agent's /status document with l7-bound `state` (enforced or
  refused by f-l7) and fd's f-l7 facts."""
  fw = {"enforced": [], "pending": [], "refused": [], "digests": {}}
  if state == "enforced":
    fw["enforced"], fw["digests"] = ["l7-bound"], {"l7-bound": "d"}
  elif state == "refused":
    fw["refused"] = [{"name": "l7-bound", "state": "refused",
                      "reason": "f-l7 refused the node's tables with it"}]
  return {"firewall": fw, "fd": {"up": up, "l7": {
    "connected": connected, "state": "up", "epoch": epoch, "told": True,
    "generation": 3, "held": 2, "refused": {"what": "tables"}}}}

def test_l27_samples_say_the_state_and_what_fd_said():
  x = kind_l7.bound_sample("n1", l27_doc("refused"), time.time())
  assert x["state"] == "refused" and x["fd_up"] and x["connected"]
  assert x["epoch"] == "e1" and x["refused"] == "tables"
  assert kind_l7.bound_sample("n1", {}, time.time())["state"] == "unread"
  assert kind_l7.bound_state(l27_doc("enforced")) == "enforced"
  assert kind_l7.bound_state(l27_doc("none")) == "absent"
  gone = l27_doc("none", up=False)
  gone["firewall"]["refused"] = [{"name": "l7-bound", "state": "unknown",
                                  "reason": "fd does not answer: ..."}]
  assert kind_l7.bound_state(gone) == "unknown"

def test_l27_judges_only_what_fd_and_f_l7_said():
  t = time.time()
  samples = [kind_l7.bound_sample(n, d, t) for n, d in (
    ("a", l27_doc("refused")),
    # f-l7 gone, or fd: the fail mode, or nothing known; not judged.
    ("a", l27_doc("enforced", connected=False)),
    ("a", l27_doc("enforced", up=False)),
    ("a", l27_doc("refused", epoch="e2")),
    ("b", l27_doc("refused")))]
  bad, seen = kind_l7.judge_restart(samples, "enforced")
  assert bad == []
  assert seen == {"a": ["refused", "enforced", "refused"],
                  "b": ["refused"]}
  assert kind_l7.restart_epochs(samples) == {"a": ["e1", "e2"],
                                             "b": ["e1"]}
  samples.append(kind_l7.bound_sample("b", l27_doc("enforced"), t))
  bad, _seen = kind_l7.judge_restart(samples, "enforced")
  assert [x["node"] for x in bad] == ["b"]

def l27_sample(node, t, state, up=True, connected=True, epoch="e1",
               told=True, held=1):
  """One L27 sample, as bound_sample makes them, at `t` seconds."""
  return {"t": t, "node": node, "state": state, "fd_up": up,
          "connected": connected if up else None, "state_l7": "up",
          "epoch": epoch if up else None, "told": told if up else None,
          "generation": 1, "held": held if up else None, "refused": None}

def test_l27_times_the_agent_from_fd_and_f_l7_deciding_again():
  samples = [
    l27_sample("a", 0.3, "enforced", held=4),
    l27_sample("a", 2.5, "unknown", up=False),
    # fd back, f-l7 connected and not heard from yet: not deciding.
    l27_sample("a", 13.8, "pending", epoch="e2", told=False, held=None),
    l27_sample("a", 14.1, "pending", epoch="e2"),
    l27_sample("a", 14.3, "enforced", epoch="e2"),
    # f-l7 back within a round: the restart never seen.
    l27_sample("b", 0.3, "enforced"),
    l27_sample("b", 3.0, "enforced"),
    # Never decided again.
    l27_sample("c", 0.3, "enforced"),
    l27_sample("c", 2.5, "unknown", up=False)]
  got = kind_l7.decided_again(samples, "enforced")
  assert got == {"a": {"down": 11.6, "lag": 0.2},
                 "b": {"down": None, "lag": None},
                 "c": {"down": None, "lag": None}}
  assert kind_l7.lags_within({k: got[k] for k in "ab"})
  # Decided again, but the agent 5 s behind: past the bound.
  late = [l27_sample("d", 0.3, "enforced"),
          l27_sample("d", 1.0, "pending", epoch="e2"),
          l27_sample("d", 6.2, "enforced", epoch="e2")]
  got = kind_l7.decided_again(late, "enforced")
  assert got == {"d": {"down": 0.0, "lag": 5.2}}
  assert not kind_l7.lags_within(got)
  # Decided again and never there.
  assert not kind_l7.lags_within(kind_l7.decided_again(late[:2],
                                                       "enforced"))
  # An f-l7 restarted: refused again once the new one said so.
  refused = [l27_sample("e", 0.3, "refused", held=0),
             l27_sample("e", 2.5, "enforced", connected=False),
             l27_sample("e", 2.8, "refused", held=0)]
  assert kind_l7.decided_again(refused, "refused") == {
    "e": {"down": 0.3, "lag": 0.0}}

def test_l27_says_the_kubelets_restart_gap():
  pod = {"status": {"containerStatuses": [
    {"name": "fd", "restartCount": 2,
     "lastState": {"terminated": {"finishedAt": "2026-12-29T10:00:01Z"}},
     "state": {"running": {"startedAt": "2026-12-29T10:00:12Z"}}},
    {"name": "l7", "restartCount": 0, "lastState": {},
     "state": {"running": {"startedAt": "2026-12-29T09:00:00Z"}}}]}}
  assert kind_l7.container_restart(pod, "fd") == {
    "exited": "2026-12-29T10:00:01Z", "started": "2026-12-29T10:00:12Z",
    "gap": 11.0, "restarts": 2}
  assert kind_l7.container_restart(pod, "l7")["gap"] is None
