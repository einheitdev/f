"""`kubectl f drops`, `bans` and `unban`: every node's agent asked,
merged, and a ban lifted everywhere."""

import io
import json

from kubectl_f import __version__
from kubectl_f import cli
from kubectl_f import drops
from kubectl_f import kube

from fakes import FakeKube, f_pod, node

def drop(seq, t, **kw):
  ev = {"seq": seq, "time": t, "direction": "ingress", "proto": "tcp",
        "dst_port": 80,
        "src": {"kind": "pod", "namespace": "demo", "name": "client",
                "address": "10.244.1.5"},
        "dst": {"kind": "pod", "namespace": "demo", "name": "web",
                "address": "10.244.2.7"},
        "namespace": "demo", "pod": "web", "policies": ["web-only"],
        "zone": "pods", "hook": "tc_egress", "rule_index": 2, "line": 146,
        "where": "delivered to demo/web", "policy_match": "match"}
  ev.update(kw)
  return ev

BAN = {"policy": "web-guard", "table": "banned", "map": "fwp_web_guard_1a2b"
       "_banned", "entry": "10.244.1.5", "age_s": 12, "expires_in_s": 48,
       "ttl_s": 60}

def answering(by_pod, code=0, err=""):
  def on_exec(ns, pod, argv, container):
    rows = by_pod.get(pod)
    if rows is None:
      return kube.Result(code or 1, "", err or "cannot reach the agent\n")
    return kube.Result(0, "".join(json.dumps(r) + "\n" for r in rows), "")
  return on_exec

def cluster(on_exec, *extra):
  return FakeKube([node("a"), node("b"), f_pod("a"), f_pod("b"), *extra],
                  on_exec=on_exec)

def main(argv, k):
  out, err = io.StringIO(), io.StringIO()
  rc = cli.main(argv, out=out, err=err, kube=k)
  return rc, out.getvalue(), err.getvalue()

# -- drops ---------------------------------------------------------------------

def test_drops_from_every_node_merged_by_time():
  fw = {"policy": "web-guard", "index": 0, "line": 7,
        "text": "drop if pkt.src_ip in banned", "learned": ["banned"]}
  k = cluster(answering({
    "f-a": [drop(1, 300.0)],
    "f-b": [drop(1, 200.0, direction="firewall", policies=["web-guard"],
                 firewall=fw, rule_index=0)]}))
  rc, out, _ = main(["drops", "--in", "demo"], k)
  assert rc == 0
  lines = out.splitlines()
  assert [ln.split()[0] for ln in lines] == ["b", "a"]
  assert ("firewall demo/client -> demo/web:80/tcp  FirewallPolicy "
          "web-guard rule 0 (drop if pkt.src_ip in banned; learned table "
          "banned)  (delivered to demo/web: pods tc_egress rule 0, line "
          "146)") in lines[0]
  assert ("ingress  demo/client -> demo/web:80/tcp  policy demo/web-only"
          in lines[1])
  (_ns, _pod, argv, container) = k.execs[0]
  assert container == "agent"
  assert argv == ["f-agent", "drops", "--json", "-n", "50", "--namespace",
                  "demo"]

def test_a_drop_of_a_pod_not_yet_labelled_says_init():
  ev = drop(1, 100.0, direction="egress", policies=[], init=True,
            namespace="demo", pod="client", hook="tc_ingress",
            where="sent by demo/client")
  assert drops.refused_by(ev) == "init: demo/client not yet labelled"
  assert drops.refused_by({**ev, "pod": ""}) == (
    "init: a new pod not yet labelled")
  # An agent before 0.14 says nothing of init: its line is as it was.
  assert drops.refused_by(drop(1, 100.0)) == "policy demo/web-only"

def test_a_drop_by_name_says_the_name():
  ev = drop(1, 100.0, direction="egress", hook="l7",
            policies=["FQDNPolicy tls-out"], name="evil.example",
            node="n1")
  line = drops.format_drop(ev)
  assert "/tcp name evil.example  policy demo/FQDNPolicy tls-out" in line
  assert " no name " in drops.format_drop({**ev, "name": ""})
  # A drop not by name, or an agent before 0.18: as it was.
  assert " name " not in drops.format_drop(drop(1, 100.0, node="n1"))

def test_drops_off_says_how_with_the_running_release():
  k = cluster(answering({}, code=1, err="f-agent drops: drop events are "
                        "off on this node; set drop-events\n"))
  rc, out, err = main(["drops"], k)
  assert rc == 1 and out == ""
  assert "drop events are off on every node" in err
  assert ("helm upgrade f oci://ghcr.io/einheitdev/charts/f --version "
          f"{__version__} --namespace kube-system --reuse-values "
          "--set-string config.drop-events=on") in err

def test_drops_json_carries_the_node():
  k = cluster(answering({"f-a": [drop(1, 1.0)], "f-b": []}))
  rc, out, _ = main(["drops", "--json", "--node", "a"], k)
  assert rc == 0 and json.loads(out)["node"] == "a"
  assert len(k.execs) == 1

def test_drops_follow_prints_only_what_is_new():
  answers = [{"f-a": [drop(1, 1.0)], "f-b": []},
             {"f-a": [drop(1, 1.0), drop(2, 2.0)], "f-b": []}]
  k = cluster(lambda ns, pod, argv, c: answering(answers[0])(
    ns, pod, argv, c))

  class Args:
    namespace = "kube-system"
    node = None
    of = ""
    limit = 50
    json = False
    follow = True
    interval = 0

  sleeps = []

  def sleep(_s):
    sleeps.append(1)
    if len(sleeps) == 1:
      answers.pop(0)
    else:
      Args.follow = False
  out = io.StringIO()
  assert drops.run(k, Args, out, io.StringIO(), sleep=sleep) == 0
  assert len(out.getvalue().splitlines()) == 2

def test_an_old_agent_is_named():
  k = FakeKube([node("a"), f_pod("a", image_tag="0.7.0")])
  rc, _, err = main(["drops"], k)
  assert rc == 2 and "kubectl f drops needs f >= 0.8.0" in err

# -- bans ----------------------------------------------------------------------

def test_bans_from_every_node():
  k = cluster(answering({"f-a": [BAN], "f-b": []}))
  rc, out, _ = main(["bans", "--policy", "web-guard"], k)
  assert rc == 0
  assert out.split()[:4] == ["a", "web-guard", "banned", "10.244.1.5"]
  assert "12s ago, 48s left of 60s" in out
  assert k.execs[0][2] == ["f-agent", "bans", "--json", "--policy",
                           "web-guard"]

def test_no_bans_is_said():
  rc, out, _ = main(["bans"], cluster(answering({"f-a": [], "f-b": []})))
  assert rc == 0 and "nothing remembered" in out

def test_an_agent_before_bans_is_named():
  k = FakeKube([node("a"), f_pod("a", image_tag="0.13.0")])
  rc, _, err = main(["bans"], k)
  assert rc == 2 and "kubectl f bans needs f >= 0.14.0" in err

def test_unban_a_pod_on_every_node():
  client = {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "client", "namespace": "demo"},
            "status": {"podIP": "10.244.1.5",
                       "podIPs": [{"ip": "10.244.1.5"},
                                  {"ip": "fd00::5"}]}}
  lifted = {"policy": "web-guard", "table": "banned", "map": BAN["map"],
            "removed": ["10.244.1.5"], "not_present": []}
  k = cluster(answering({"f-a": [lifted], "f-b": []}), client)
  rc, out, _ = main(["unban", "demo/client"], k)
  assert rc == 0
  assert "lifted 10.244.1.5 from web-guard's banned on node a" in out
  assert "fd00::5 was not remembered by any FirewallPolicy on any node" \
    in out
  assert k.execs[0][2] == ["f-agent", "bans", "--json", "--delete",
                           "10.244.1.5", "fd00::5"]

def test_unban_of_what_nobody_remembered_fails():
  k = cluster(answering({"f-a": [], "f-b": []}))
  rc, out, _ = main(["unban", "203.0.113.7", "--policy", "web-guard"], k)
  assert rc == 1
  assert ("203.0.113.7 was not remembered by any FirewallPolicy web-guard "
          "on any node") in out

def test_unban_refuses_what_it_cannot_resolve():
  k = cluster(answering({}))
  rc, _, err = main(["unban", "nonsense"], k)
  assert rc == 2 and "neither an address nor namespace/pod" in err
  rc, _, err = main(["unban", "demo/ghost"], k)
  assert rc == 2 and "no pod demo/ghost" in err
  assert k.execs == []
