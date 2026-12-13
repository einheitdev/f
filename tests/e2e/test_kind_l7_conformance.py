"""kind_l7_conformance.py's and kind_upgrade_l7.py's own parts."""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_l7  # noqa: E402
import kind_l7_conformance as l7c  # noqa: E402
import kind_upgrade_l7 as upl7  # noqa: E402

def test_helm_values_differ_by_l7_alone():
  on = l7c.helm_values("172.18.0.2", True)
  off = l7c.helm_values("172.18.0.2", False)
  assert on["l7"] == {"enabled": True} and off["l7"] == {"enabled": False}
  del on["l7"], off["l7"]
  assert on == off
  assert on["config"] == {"api-host": "172.18.0.2", "api-port": "6443",
                          "nodeports": "1", "routing": "native",
                          "drop-events": "on"}
  assert on["extraEnv"]["agent"] == [
    {"name": "F_VERIFY_INCREMENTAL", "value": "1"}]

def test_helm_values_encryption_and_no_verify():
  v = l7c.helm_values("a", True, "tunnel", "wireguard", verify=False)
  assert v["config"]["encryption"] == "wireguard"
  assert v["config"]["routing"] == "tunnel"
  assert "extraEnv" not in v

def test_image_values_split_at_the_last_colon():
  assert l7c.image_values("localhost:5000/f:x", "docker.io/library/fc:y") \
    == ["--set", "image.repository=localhost:5000/f", "--set",
        "image.tag=x", "--set",
        "compilerImage.repository=docker.io/library/fc", "--set",
        "compilerImage.tag=y"]

def test_side_objects():
  assert [o["kind"] for o in l7c.side_objects("fqdn")] == [
    "FQDNPolicy", "FirewallPolicy"]
  assert [o["kind"] for o in l7c.side_objects("firewall")] == [
    "FirewallPolicy"]
  assert l7c.side_objects("none") == []

def test_expected_with_the_fqdn_side():
  on = l7c.expected("fqdn", True)
  assert on[("tls", l7c.WWW)] == "OK"
  assert on[("tls", l7c.EVIL)] == "RST"
  # The FirewallPolicy's rules by name in force beside it (the datapath
  # tail).
  assert on[("plain", l7c.EVIL)] == "RST"
  assert on[("plain", "http:" + l7c.EVIL)] == "RST"
  assert on[("plain", l7c.WWW)] == "OK"
  off = l7c.expected("fqdn", False)
  assert off[("tls", l7c.WWW)] == "NOCONN"
  assert off[("tls", l7c.EVIL)] == "NOCONN"
  assert off[("plain", l7c.EVIL)] == "OK"
  assert off[("plain", "http:" + l7c.EVIL)] == "OK"

def test_prober_decided_counts_answered_and_reset_by_node():
  rounds = [(1.0, [("tls-0", 4, "a", "OK", 0.1),
                   ("plain-1", 6, "b", "RST", 0.1),
                   ("plain-1", 4, "b", "NOCONN", 3.0),
                   ("tls-1", 4, "a", "ERROR", 0.0)]),
            (2.0, [("plain-0", 4, "b", "RST", 0.1)])]
  assert l7c.prober_decided(rounds, ["n0", "n1"]) == {"n0": 2, "n1": 1}

def test_l7_drops_reads_the_rules_by_name_alone():
  text = (
    "# TYPE f_policy_drops_total counter\n"
    'f_policy_drops_total{namespace="demo",policy="no-evil",'
    'direction="firewall",rule="l7/1"} 3\n'
    'f_policy_drops_total{namespace="demo",policy="no-evil",'
    'direction="firewall",rule="l7/3"} 2\n'
    'f_policy_drops_total{namespace="demo",policy="FQDNPolicy tls-out",'
    'direction="egress",rule="l7/0"} 4.0\n'
    'f_policy_drops_total{namespace="x",policy="np",direction="ingress",'
    'rule="tc_egress/5"} 9\n'
    'f_drop_events_total{result="recorded"} 18\n')
  assert l7c.l7_drops(text) == {("demo", "no-evil"): 5,
                                ("demo", "FQDNPolicy tls-out"): 4}

def test_drops_delta_keeps_what_grew():
  before = {"n0": {("demo", "no-evil"): 5}}
  after = {"n0": {("demo", "no-evil"): 8, ("demo", "q"): 0},
           "n1": {("demo", "no-evil"): 2}}
  assert l7c.drops_delta(before, after) == {
    "n0": {"demo/no-evil": 3}, "n1": {"demo/no-evil": 2}}

def test_judge_drops():
  both = {"demo/no-evil": 3, "demo/FQDNPolicy tls-out": 1}
  assert l7c.judge_drops({"n0": both, "n1": both}, "fqdn")[0]
  # One policy's drops missing on a node.
  assert not l7c.judge_drops(
    {"n0": both, "n1": {"demo/no-evil": 3}}, "fqdn")[0]
  assert l7c.judge_drops({"n0": {"demo/no-evil": 1}}, "firewall")[0]
  # A drop by name outside demo.
  ok, detail = l7c.judge_drops(
    {"n0": dict(both, **{"netpol-1/FQDNPolicy z": 1})}, "fqdn")
  assert not ok and "netpol-1" in detail
  assert not l7c.judge_drops({}, "fqdn")[0]
  # A drop by name in demo that names no policy.
  ok, detail = l7c.judge_drops(
    {"n0": dict(both, **{"demo/": 4})}, "fqdn")
  assert not ok and '"demo/": 4' in detail
  # Unless fd read them while running another compilation: as many as
  # the agent kept with policy_match differs.
  delta = {"n0": dict(both, **{"demo/": 1}), "n1": both}
  unnamed = {"n0": [{"policy_match": "differs"}], "n1": []}
  assert l7c.judge_drops(delta, "fqdn", unnamed)[0]
  unnamed = {"n0": [{"policy_match": "match"}]}
  assert not l7c.judge_drops(delta, "fqdn", unnamed)[0]

def test_expected_with_the_firewall_side():
  on = l7c.expected("firewall", True)
  assert on[("plain", l7c.EVIL)] == "RST"
  assert on[("plain", "http:" + l7c.EVIL)] == "RST"
  assert on[("plain", l7c.WWW)] == "OK"
  assert on[("tls", l7c.EVIL)] == "OK"
  off = l7c.expected("firewall", False)
  assert off[("plain", l7c.EVIL)] == "OK"
  assert l7c.expected("none", True) == {}

def test_probe_round_asks_every_pod_family_and_case():
  asked = []

  def hello(pod, host, fam, sni):
    asked.append((pod, host, fam, sni))
    return ("OK", "1.2.3.4", 0.1)
  want = {("tls", "a"): "OK", ("plain", "b"): "OK"}
  out = l7c.probe_round(hello, ["n0", "n1"], (4, 6), want)
  assert len(out) == 8
  assert {a[0] for a in asked} == {"tls-0", "tls-1", "plain-0", "plain-1"}
  assert {a[1] for a in asked} == {l7c.WWW}
  assert out[0] == ("plain-0", 4, "b", "OK", 0.1)

def test_judge_probes():
  want = {("tls", "a"): "RST", ("plain", "b"): "OK"}
  ok, counts, misses = l7c.judge_probes(
    [(1.0, [("tls-0", 4, "a", "RST", 0.2), ("plain-1", 6, "b", "OK", 0.1),
            ("plain-0", 4, "b", "ERROR", 0.0)])], want)
  assert ok and not misses
  assert counts == {"plain b": {"OK": 1, "ERROR": 1}, "tls a": {"RST": 1}}
  # A reset that took a second is a miss, and so is another word.
  ok, _, misses = l7c.judge_probes(
    [(2.0, [("tls-0", 4, "a", "RST", 1.2), ("plain-1", 6, "b", "RST",
                                            0.1)])], want)
  assert not ok and [m["pod"] for m in misses] == ["tls-0", "plain-1"]
  # Nothing but errors is no pass.
  ok, _, _ = l7c.judge_probes([(3.0, [("tls-0", 4, "a", "ERROR", 0)])],
                              want)
  assert not ok

def test_held_counts():
  state = {"n0": {"fctl_l7": {"decided": {"allowed": 3, "denied": 1},
                              "datapath": {"syn": 7}}},
           "n1": {"fctl_l7": {}}}
  assert l7c.held_counts(state) == {"n0": (3, 1, 7), "n1": (0, 0, 0)}

def test_the_upgrade_policies():
  plain = upl7.plain_policy()
  tls = upl7.tls_policy()
  assert "tls" not in plain["spec"]
  assert tls["spec"]["tls"] == {"requireSNIMatch": True}
  assert upl7.STREAM_NAME in plain["spec"]["egress"][0]["names"]
  # kind_l7's own policy is left as it was.
  assert upl7.STREAM_NAME not in kind_l7.POLICY["spec"]["egress"][0][
    "names"]
  assert tls["spec"]["egress"] == plain["spec"]["egress"]

def test_zone_skips_missing_addresses():
  z = upl7.zone([("10.0.0.1", "a.allowed.test"), ("", "a.allowed.test"),
                 ("fd00::1", "b.allowed.test")])
  assert "10.0.0.1 a.allowed.test" in z and "fd00::1 b.allowed.test" in z
  assert z.count("allowed.test\n") == 2
  assert z.startswith("allowed.test:53 {")

def test_matrix():
  cases = upl7.matrix(["a", "b"], (4, 6), "tls", "x", "OK")
  assert len(cases) == 4
  assert cases[0] == ("tls-0 IPv4 x", "tls-0", upl7.WWW, 4, "x", "OK")

def test_the_stream_scripts_are_python():
  compile(upl7.STREAM_SERVER, "server", "exec")
  compile(upl7.STREAM_CLIENT, "client", "exec")

def test_window():
  evs = [{"t": 1}, {"t": 5}, {"t": 9}]
  assert upl7.window(evs, 2, 9) == [{"t": 5}, {"t": 9}]

def _stream(lines=10, gap=0.1, drops=0):
  return {"lines": lines, "longest_gap": gap, "drops": [{}] * drops,
          "gap_at": 1.0, "probes": 0, "probes_failed": 0}

def test_streams_back_allows_drops_not_long_gaps():
  ok, detail = upl7.streams_back({"a": _stream(drops=2), "b": _stream()},
                                 10.0)
  assert ok and "'a': 2" in detail
  ok, detail = upl7.streams_back({"a": _stream(gap=12.0)}, 10.0)
  assert not ok and "not back: a" in detail
  ok, _ = upl7.streams_back({"a": _stream(lines=0, gap=None)}, 10.0)
  assert not ok
  assert not upl7.streams_back({}, 10.0)[0]

def test_preloading_imports_amd64_alone():
  argv = upl7.import_argv("docker", "n1")
  assert argv[:4] == ["docker", "exec", "-i", "n1"]
  assert "--platform" in argv and "linux/amd64" in argv
  assert "--all-platforms" not in argv

class _FakeRun:
  """run.kj and run.k for unnamed_l7_drops: one f pod, its drops."""

  def __init__(self, drops):
    self.drops = drops
    self.asked = []

  def kj(self, *argv):
    return {"items": [{"spec": {"nodeName": "n0"},
                       "metadata": {"name": "f-abc"}}]}

  def k(self, *argv, **_kw):
    self.asked.append(argv)
    return "\n".join(self.drops) + "\nnot json"

def test_unnamed_l7_drops_keeps_the_by_name_drops_naming_nothing():
  rows = [{"hook": "l7", "policies": [], "name": "evil.allowed.test"},
          {"hook": "l7", "policies": ["no-evil"]},
          {"hook": "tc_ingress", "policies": []}]
  run = _FakeRun([json.dumps(r) for r in rows])
  assert l7c.unnamed_l7_drops(run) == {"n0": [rows[0]]}
  argv = run.asked[0]
  assert "f-abc" in argv and "--namespace" in argv and "demo" in argv
  assert argv[argv.index("-n", 3) + 1] == "0"
