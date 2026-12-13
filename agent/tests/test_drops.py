"""Drop events, the agent's half: the policy attribute, naming both ends
and the refusing policies, the watcher, `/drops` and `f-agent drops`."""

import functools
import hashlib
import http.client
import io
import json

import pytest

from f_agent import agent
from f_agent import drops
from f_agent import fdctl
from f_agent import firewall
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import metrics
from f_agent import model
from f_agent import translate

def cluster():
  """web/fe (isolated for ingress by allow-be, for egress by lock-fe),
  web/be, and db/pg, on two nodes; web/fe has an IPv6 address too."""
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  c.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24")
  for ns in ("web", "db"):
    c.namespaces[ns] = model.Namespace(
      ns, {"kubernetes.io/metadata.name": ns})
  c.pods["web/fe"] = model.Pod("web", "fe", labels={"app": "fe"},
                               ip="10.244.1.10", ip6="fd00:10:244:1::a",
                               node="n1", phase="Running")
  c.pods["web/be"] = model.Pod("web", "be", labels={"app": "be"},
                               ip="10.244.2.10", node="n2", phase="Running")
  c.pods["db/pg"] = model.Pod("db", "pg", labels={"app": "pg"},
                              ip="10.244.2.11", node="n2", phase="Running")
  c.policies["web/allow-be"] = model.Policy("web", "allow-be", {
    "podSelector": {"matchLabels": {"app": "fe"}},
    "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "be"}}}]}]})
  c.policies["web/lock-fe"] = model.Policy("web", "lock-fe", {
    "podSelector": {"matchLabels": {"app": "fe"}},
    "policyTypes": ["Egress"], "egress": []})
  c.policies["web/all"] = model.Policy("web", "all", {
    "podSelector": {}, "policyTypes": ["Ingress"], "ingress": []})
  return c

RECORDS = {"fabc": {"hostInterface": "fabc", "address": "10.244.1.10",
                    "namespace": "web", "pod": "fe"}}

EGRESS_RULE = "drop if pkt.endpoint in iso_eg and not ((...))"
INGRESS_AT_SENDER = "drop if ident(pkt.dst_ip, ipcache) in iso_in and not (...)"
INGRESS_RULE = "drop if pkt.endpoint in iso_in and not ((...))"

def event(rule, src, dst, **kw):
  ev = {"seq": 1, "time_ns": 1764583200 * 10**9, "zone": "pods",
        "hook": "tc_ingress", "rule_index": 1, "rule": rule, "line": 40,
        "ifindex": 7, "endpoint": "fabc", "ident": 300, "family": 4,
        "proto": "tcp", "src": src, "dst": dst, "src_port": 40000,
        "dst_port": 5432}
  ev.update(kw)
  return ev

# -- the policy --------------------------------------------------------------

@pytest.mark.parametrize("text,want", [
  ("", 0), ("off", 0), ("0", 0), ("on", 100), ("1", 100), ("250", 250)])
def test_the_setting(text, want):
  assert drops.parse_rate(text) == want

def test_a_rate_out_of_range_is_refused():
  with pytest.raises(ValueError):
    drops.parse_rate("2000000")

def test_the_pods_zone_records_and_nothing_else_changes():
  c = cluster()
  plain = translate.translate(c, ids.Allocator(),
                              translate.Config(node_name="n1",
                                               nodeports=True))
  on = translate.translate(c, ids.Allocator(),
                           translate.Config(node_name="n1", nodeports=True,
                                            drop_events=20))
  assert "drop_events" not in plain.text
  line = [ln for ln in on.text.splitlines()
          if ln.startswith("endpoints pods")]
  assert line == ["endpoints pods { services = services drop_events = 20 "
                  "sockets = host }"]
  # The uplink records nothing: its blocks drop nothing a policy says.
  assert on.text.count("drop_events") == 1
  assert on.text.replace(" drop_events = 20", "") == plain.text
  assert on.tables == plain.tables

# -- naming ------------------------------------------------------------------

def test_an_egress_drop_names_the_source_and_its_policy():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(EGRESS_RULE, "10.244.1.10", "10.244.2.11"), d)
  assert ev["direction"] == "egress"
  assert ev["src"] == {"kind": "pod", "namespace": "web", "name": "fe",
                       "address": "10.244.1.10"}
  assert ev["dst"]["name"] == "pg" and ev["dst"]["namespace"] == "db"
  assert (ev["namespace"], ev["pod"]) == ("web", "fe")
  assert ev["policies"] == ["lock-fe"]

def test_an_ingress_drop_at_the_sender_names_the_destinations_policies():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(INGRESS_AT_SENDER, "10.244.2.11",
                           "10.244.1.10"), d)
  assert ev["direction"] == "ingress"
  assert (ev["namespace"], ev["pod"]) == ("web", "fe")
  assert ev["policies"] == ["all", "allow-be"]

def test_an_ingress_drop_from_outside_and_from_a_node():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(INGRESS_RULE, "192.0.2.7", "10.244.2.10",
                           hook="tc_egress"), d)
  assert ev["src"]["kind"] == "external"
  assert (ev["namespace"], ev["pod"], ev["policies"]) == (
    "web", "be", ["all"])
  ev = drops.explain(event(INGRESS_RULE, "172.18.0.3", "10.244.2.10"), d)
  assert ev["src"] == {"kind": "node", "namespace": "", "name": "n2",
                       "address": "172.18.0.3"}

def test_an_ipv6_address_is_the_pods_too():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(EGRESS_RULE, "fd00:10:244:1:0::a",
                           "fd00:10:244:2::b", family=6), d)
  assert (ev["src"]["namespace"], ev["src"]["name"]) == ("web", "fe")
  assert ev["dst"]["kind"] == "external"

def test_an_address_no_pod_has_falls_back_to_the_endpoints_pod():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(INGRESS_RULE, "fe80::1", "ff02::2",
                           hook="tc_egress", family=6), d)
  assert (ev["namespace"], ev["pod"]) == ("web", "fe")
  assert ev["policies"] == ["all", "allow-be"]

def test_a_rule_of_no_check_falls_back_to_the_endpoints_pod():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event("default drop", "10.244.1.10", "1.1.1.1"), d)
  assert ev["direction"] == "other"
  assert (ev["namespace"], ev["pod"], ev["policies"]) == ("web", "fe", [])

def test_a_link_local_source_is_said_sent_by_the_veths_pod():
  # The pod's own link-local address is no pod's in the directory: the
  # pod is the one whose veth dropped it, and the line says so rather
  # than `sent by a pod`.
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(EGRESS_RULE, "fe80::2", "ff02::2", family=6,
                           proto="icmp6"), d)
  assert (ev["namespace"], ev["pod"]) == ("web", "fe")
  assert ev["where"] == "sent by web/fe"
  ev = drops.explain(event(INGRESS_RULE, "::", "ff02::1:ff00:a",
                           hook="tc_egress", family=6), d)
  assert ev["where"] == "delivered to web/fe"

def test_an_fqdn_policy_isolating_the_source_is_named():
  c = cluster()
  c.fqdn_policies["web/to-example"] = fqdn.FQDNPolicy(
    "web", "to-example", {"podSelector": {"matchLabels": {"app": "fe"}},
                          "egress": [{"names": ["example.com"]}]})
  c.fqdn_policies["web/other"] = fqdn.FQDNPolicy(
    "web", "other", {"podSelector": {"matchLabels": {"app": "be"}},
                     "egress": [{"names": ["example.org"]}]})
  d = drops.Directory(c, RECORDS)
  ev = drops.explain(event(EGRESS_RULE, "10.244.1.10", "10.244.2.11"), d)
  assert ev["policies"] == ["lock-fe", "FQDNPolicy to-example"]
  # An FQDNPolicy is egress only.
  ev = drops.explain(event(INGRESS_RULE, "10.244.2.11", "10.244.1.10",
                           hook="tc_egress"), d)
  assert ev["policies"] == ["all", "allow-be"]

def test_a_drop_by_name_is_the_tls_policies_and_says_the_name():
  # f-l7's drop (hook l7): the sender's, the FQDNPolicies with tls that
  # select it, and the name the connection said.
  c = cluster()
  c.fqdn_policies["web/to-example"] = fqdn.FQDNPolicy(
    "web", "to-example", {"podSelector": {"matchLabels": {"app": "fe"}},
                          "tls": {"requireSNIMatch": True},
                          "egress": [{"names": ["example.com"]}]})
  c.fqdn_policies["web/plain"] = fqdn.FQDNPolicy(
    "web", "plain", {"podSelector": {"matchLabels": {"app": "fe"}},
                     "egress": [{"names": ["example.org"]}]})
  d = drops.Directory(c, RECORDS)
  ev = drops.explain(event("drop", "10.244.1.10", "192.0.2.1",
                           hook="l7", rule_index=7, dst_port=443,
                           name="evil.example"), d)
  assert ev["direction"] == "egress"
  assert ev["namespace"] == "web" and ev["pod"] == "fe"
  assert ev["policies"] == ["FQDNPolicy to-example"]
  assert ev["check"] == drops.SNI_CHECK
  assert ev["name"] == "evil.example"
  line = drops.format_event(ev)
  assert "192.0.2.1:443/tcp name evil.example  policy web/FQDNPolicy " \
    "to-example" in line
  ev = drops.explain(event("drop", "10.244.1.10", "192.0.2.1", hook="l7",
                           name=""), d)
  assert " no name " in drops.format_event(ev)
  # Any other drop has no name.
  ev = drops.explain(event(EGRESS_RULE, "10.244.1.10", "192.0.2.1"), d)
  assert "name" not in ev and " name " not in drops.format_event(ev)

def test_a_pod_only_fqdn_policy_isolates_is_not_policy_dash():
  # Before: `policy web/-`, as if nothing isolated it.
  c = cluster()
  del c.policies["web/lock-fe"]
  c.fqdn_policies["web/to-example"] = fqdn.FQDNPolicy(
    "web", "to-example", {"podSelector": {"matchLabels": {"app": "fe"}},
                          "egress": [{"names": ["example.com"]}]})
  ev = drops.explain(event(EGRESS_RULE, "10.244.1.10", "192.0.2.1"),
                     drops.Directory(c, RECORDS))
  assert drops.refused_by(ev) == "policy web/FQDNPolicy to-example"

@pytest.mark.parametrize("rule,hook", [(EGRESS_RULE, "tc_ingress"),
                                       (INGRESS_RULE, "tc_egress")])
def test_a_pod_not_yet_labelled_is_init_not_its_policies(rule, hook):
  # web/fe has policies both ways, but when the packet was dropped its
  # veth still carried `init`: f's own isolation of a new pod, which no
  # policy is the cause of.
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(rule, "::", "ff02::1:ff00:a", hook=hook,
                           ident=ids.INIT, family=6, proto="icmp6"), d)
  assert ev["init"] is True
  assert ev["policies"] == []
  assert (ev["namespace"], ev["pod"]) == ("web", "fe")
  assert ev["check"] == drops.INIT_CHECK
  assert drops.refused_by(ev) == "init: web/fe not yet labelled"
  assert drops.policy_label(ev) == "init"

def test_init_is_read_only_where_the_endpoint_is_the_subject():
  # At the sender's check of the destination's ingress, the record's
  # identity is the sender's, so it says nothing of the destination.
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(INGRESS_AT_SENDER, "10.244.2.11", "10.244.1.10",
                           ident=ids.INIT), d)
  assert ev["init"] is False
  assert ev["policies"] == ["all", "allow-be"]
  # And a labelled pod is not init.
  ev = drops.explain(event(EGRESS_RULE, "10.244.1.10", "10.244.2.11"), d)
  assert ev["init"] is False

def test_a_new_pod_the_agent_has_no_record_of_yet():
  ev = drops.explain(event(EGRESS_RULE, "::", "ff02::1:ff00:a",
                           endpoint="fnew", ident=ids.INIT, family=6),
                     drops.Directory(cluster(), RECORDS))
  assert drops.refused_by(ev) == "init: a new pod not yet labelled"
  assert ev["where"] == "sent by a pod"

def test_init_drops_are_counted_as_init():
  ev = event(EGRESS_RULE, "::", "ff02::1:ff00:a", ident=ids.INIT,
             family=6)
  w = drops.DropWatcher(FakeFd([{"enabled": True, "events": [ev],
                                 "next": 1, "stats": {}}]))
  w.update(cluster(), RECORDS)
  w.poll()
  assert ('f_policy_drops_total{direction="egress",namespace="web",'
          'policy="init",rule="tc_ingress/1"} 1') in metrics.render(
            w.samples())

def test_a_line_names_both_ends_and_the_policy():
  d = drops.Directory(cluster(), RECORDS)
  line = drops.format_event(drops.explain(
    event(EGRESS_RULE, "10.244.1.10", "10.244.2.11"), d))
  assert line == ("2025-12-01T10:00:00Z  egress   web/fe -> db/pg:5432/tcp"
                  "  policy web/lock-fe  (sent by web/fe: pods tc_ingress "
                  "rule 1, line 40)")

def test_a_drop_says_which_check_and_rule_and_compilation():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(INGRESS_AT_SENDER, "10.244.2.11", "10.244.1.10",
                           rule_index=2, policy_id=0x9F86D081,
                           policy_match="match"), d)
  assert ev["rule_id"] == "tc_ingress/2"
  assert ev["check"].startswith("the destination's ingress NetworkPolicy")
  assert (ev["policy_id"], ev["policy_match"]) == (0x9F86D081, "match")
  assert drops.explain(event(EGRESS_RULE, "10.244.1.10", "10.244.2.11",
                             rule_index=-1), d)["rule_id"] == \
    "tc_ingress/default"

def test_a_record_of_another_compilation_says_so():
  d = drops.Directory(cluster(), RECORDS)
  line = drops.format_event(drops.explain(
    event("", "10.244.1.10", "10.244.2.11", line=0, policy_id=0xABCD,
          policy_match="differs"), d))
  assert line.endswith("(sent by web/fe: pods tc_ingress rule 1) [policy "
                       "0x0000abcd, not "
                       "the running one: rule not named]")

# -- the watcher -------------------------------------------------------------

class FakeFd:
  def __init__(self, replies):
    self.replies = list(replies)
    self.asked = []

  def call(self, op, body=None, timeout=15.0):
    assert op == "drops"
    self.asked.append(body["since"])
    return self.replies.pop(0)

def test_the_watcher_explains_counts_and_asks_from_where_it_left():
  ev1 = event(EGRESS_RULE, "10.244.1.10", "10.244.2.11", seq=4)
  ev2 = event(INGRESS_AT_SENDER, "10.244.2.11", "10.244.1.10", seq=5)
  fd = FakeFd([
    {"enabled": True, "events": [ev1, ev2], "next": 5,
     "stats": {"recorded": 2, "suppressed": 7, "lost": 0}},
    {"enabled": True, "events": [ev1], "next": 6, "stats": {}}])
  w = drops.DropWatcher(fd)
  w.update(cluster(), RECORDS)
  assert w.poll() == 2
  assert w.poll() == 1
  assert fd.asked == [0, 5]
  rec = w.recent()
  assert [e["seq"] for e in rec["events"]] == [1, 2, 3] and rec["next"] == 3
  assert [e["seq"] for e in w.recent(2)["events"]] == [3]
  # An agent restarted under its reader: everything kept.
  assert len(w.recent(99)["events"]) == 3
  text = metrics.render(w.samples())
  assert ('f_policy_drops_total{direction="egress",namespace="web",'
          'policy="lock-fe",rule="tc_ingress/1"} 2') in text
  assert ('f_policy_drops_total{direction="ingress",namespace="web",'
          'policy="all,allow-be",rule="tc_ingress/1"} 1') in text
  assert 'f_drop_events_total{result="lost"} 0' in text

def test_the_cluster_is_indexed_only_when_an_event_needs_it(monkeypatch):
  made = []
  real = drops.Directory

  def counting(*args):
    made.append(1)
    return real(*args)
  monkeypatch.setattr(drops, "Directory", counting)
  fd = FakeFd([{"enabled": True, "events": [], "next": 0, "stats": {}},
               {"enabled": True, "events": [event(
                 EGRESS_RULE, "10.244.1.10", "10.244.2.11")], "next": 1,
                "stats": {}},
               {"enabled": True, "events": [event(
                 EGRESS_RULE, "10.244.1.10", "10.244.2.11", seq=2)],
                "next": 2, "stats": {}}])
  w = drops.DropWatcher(fd)
  made.clear()
  # A pass per change: none of them walks the pods.
  for _ in range(3):
    w.update(cluster(), RECORDS)
  w.poll()
  assert made == []
  w.poll()
  w.poll()
  # Once, for the last pass's cluster, however many polls read it.
  assert made == [1]
  assert w.recent()["events"][0]["src"]["name"] == "fe"

def test_without_drop_events_there_is_no_tally():
  w = drops.DropWatcher(FakeFd([{"enabled": False, "events": [],
                                 "next": 0, "stats": {}}]))
  w.poll()
  assert w.samples() == []

def test_a_refusal_from_fd_is_an_error():
  w = drops.DropWatcher(FakeFd([{"error": "unknown command"}]))
  with pytest.raises(fdctl.FdProtocolError):
    w.poll()

def test_the_route_serves_json():
  w = drops.DropWatcher(FakeFd([{"enabled": True, "events": [
    event(EGRESS_RULE, "10.244.1.10", "10.244.2.11")], "next": 1,
    "stats": {}}]))
  w.update(cluster(), RECORDS)
  w.poll()
  code, body, ctype = w.route("/drops?since=0&limit=5")
  assert (code, ctype) == (200, "application/json")
  doc = json.loads(body)
  assert doc["enabled"] and doc["events"][0]["src"]["name"] == "fe"

# -- `f-agent drops` ---------------------------------------------------------

def _explained():
  d = drops.Directory(cluster(), RECORDS)
  ev = drops.explain(event(EGRESS_RULE, "10.244.1.10", "10.244.2.11"), d)
  ev["seq"] = 1
  return ev

def test_the_command_prints_the_recent_drops():
  out = io.StringIO()
  rc = drops.cli([], out=out, get=lambda url, since, limit: {
    "enabled": True, "events": [_explained()], "next": 1})
  assert rc == 0
  assert "web/fe -> db/pg:5432/tcp" in out.getvalue()

def test_the_command_filters_and_speaks_json():
  out = io.StringIO()
  drops.cli(["--json", "--namespace", "db"], out=out,
            get=lambda *a: {"enabled": True, "events": [_explained()]})
  assert out.getvalue() == ""
  drops.cli(["--json"], out=out,
            get=lambda *a: {"enabled": True, "events": [_explained()]})
  assert json.loads(out.getvalue())["pod"] == "fe"

def test_the_command_says_when_drop_events_are_off(capsys):
  rc = drops.cli([], get=lambda *a: {"enabled": False, "events": []})
  assert rc == 1
  err = capsys.readouterr().err
  assert "drop-events" in err
  # A page someone without a checkout can open.
  assert "https://github.com/einheitdev/f/blob/" in err
  assert "observability.md#seeing-drops-why-was-this-dropped" in err

def test_the_command_says_when_the_agent_is_not_there(capsys):
  def down(*_a):
    raise OSError("connection refused")
  assert drops.cli([], get=down) == 2
  assert "cannot reach" in capsys.readouterr().err

def test_follow_asks_from_where_it_left():
  asked = []

  def get(_url, since, _limit):
    asked.append(since)
    return {"enabled": True, "events": [_explained()] if not asked[1:]
            else [], "next": 1}

  class Done(Exception):
    pass

  def sleep(_s):
    if len(asked) >= 3:
      raise Done()
  with pytest.raises(Done):
    drops.cli(["-f"], out=io.StringIO(), get=get, sleep=sleep)
  assert asked == [0, 1, 1]

def test_main_hands_drops_to_the_command(monkeypatch):
  seen = []
  monkeypatch.setattr(drops, "cli", lambda argv: seen.append(argv) or 0)
  assert agent.main(["drops", "-f"]) == 0
  assert seen == [["-f"]]

def test_the_setting_reaches_the_config(monkeypatch):
  monkeypatch.setenv("F_DROP_EVENTS", "on")
  assert agent.build_parser().parse_args([]).drop_events == 100
  assert agent.build_parser().parse_args(
    ["--drop-events", "off"]).drop_events == 0

def test_drops_is_served_off_when_drop_events_are():
  args = agent.build_parser().parse_args(
    ["--metrics-port", "0"])
  assert agent.start_metrics(args, None, metrics.AgentStats()) is None
  exp = metrics.Exporter(None, metrics.AgentStats(),
                         routes={"/drops": agent._drops_off})
  port = exp.start(0, "127.0.0.1")
  try:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/drops")
    body = json.loads(conn.getresponse().read())
    assert body == {"enabled": False, "events": [], "next": 0}
  finally:
    exp.close()

# -- a FirewallPolicy's drop -------------------------------------------------

def _firewall_node():
  """The node text of test_firewall's ssh-guard on n1, as lines, and the
  1-based line of each embedded rule reading `table`."""
  from test_firewall import cluster as fw_cluster  # noqa: PLC0415
  from test_firewall import fp, plan  # noqa: PLC0415
  c = fw_cluster(fp())
  lines = plan(c).text.split("\n")
  prefix = firewall.prefix_for("ssh-guard")

  def line_of(table):
    return next(i + 1 for i, ln in enumerate(lines)
                if ln.strip().startswith("drop if")
                and f"{prefix}_{table}" in ln)
  return c, lines, line_of

SSHD = {"fsshd": {"hostInterface": "fsshd", "address": "10.244.1.10",
                  "namespace": "shop", "pod": "sshd"}}

def test_a_firewall_policys_drop_names_the_policy_rule_and_ban():
  c, lines, line_of = _firewall_node()
  at = line_of("banned")
  d = drops.Directory(c, SSHD)
  ev = drops.explain(event(lines[at - 1].strip(), "203.0.113.7",
                           "10.244.1.10", hook="tc_egress", line=at,
                           endpoint="fsshd", policy_match="match"),
                     d, lines)
  assert ev["direction"] == "firewall"
  assert ev["policies"] == ["ssh-guard"]
  assert (ev["namespace"], ev["pod"]) == ("shop", "sshd")
  fw = ev["firewall"]
  assert (fw["policy"], fw["index"]) == ("ssh-guard", 2)
  assert fw["text"] == "drop if pkt.src_ip in banned"
  assert fw["learned"] == ["banned"]
  assert ev["check"] == "FirewallPolicy ssh-guard rule 2"
  line = drops.format_event(ev)
  assert ("firewall 203.0.113.7 -> shop/sshd:5432/tcp  FirewallPolicy "
          "ssh-guard rule 2 (drop if pkt.src_ip in banned; learned table "
          "banned)  (delivered to shop/sshd: pods tc_egress rule 1, line "
          f"{at})") in line

def test_a_fed_tables_rule_names_no_learned_table():
  c, lines, line_of = _firewall_node()
  at = line_of("blocklist")
  ev = drops.explain(event("", "198.51.100.9", "10.244.1.10",
                           hook="tc_egress", line=at, endpoint="fsshd"),
                     drops.Directory(c, SSHD), lines)
  assert ev["firewall"]["learned"] == []
  assert ev["firewall"]["text"] == "drop if pkt.src_ip in blocklist"

def test_another_compilations_line_is_not_read_as_a_firewall_rule():
  c, lines, line_of = _firewall_node()
  ev = drops.explain(event("", "203.0.113.7", "10.244.1.10",
                           hook="tc_egress", line=line_of("banned"),
                           endpoint="fsshd", policy_match="differs"),
                     drops.Directory(c, SSHD), lines)
  assert ev["direction"] == "other" and "firewall" not in ev

def test_the_watcher_reads_the_running_text_once_per_bundle():
  c, lines, line_of = _firewall_node()
  at = line_of("banned")
  ev = event("", "203.0.113.7", "10.244.1.10", hook="tc_egress", line=at,
             endpoint="fsshd")
  fd = FakeFd([{"enabled": True, "events": [ev], "next": 1, "stats": {}},
               {"enabled": True, "events": [dict(ev, seq=2)], "next": 2,
                "stats": {}}])
  reads = []

  def source():
    reads.append(1)
    return "v1", "\n".join(lines)
  w = drops.DropWatcher(fd, source=source)
  w.update(c, SSHD)
  w.poll()
  w.poll()
  assert len(reads) == 2
  assert [e["direction"] for e in w.recent()["events"]] == ["firewall"] * 2
  assert ('f_policy_drops_total{direction="firewall",namespace="shop",'
          'policy="ssh-guard",rule="tc_egress/1"} 2'
          in metrics.render(w.samples()))

def test_the_running_text_is_the_current_bundles(tmp_path):
  compiled, state = tmp_path / "compiled", tmp_path / "state"
  (compiled / "agent-1").mkdir(parents=True)
  (compiled / "agent-1" / "manifest.json").write_text("{}")
  (compiled / "current").symlink_to("agent-1")
  (state / "policy").mkdir(parents=True)
  (state / "policy" / "agent-1.fw").write_text("endpoints pods\n")
  assert drops.running_text(str(compiled), str(state)) == (
    "agent-1", "endpoints pods\n")

# -- the text of the record's own compilation --------------------------------

def _two_texts():
  """(cluster, the text before, its line of the banned rule, the text
  after, which has one more line above it): the bundle a record was
  written by and the one `current` names when it is polled."""
  c, lines, line_of = _firewall_node()
  old = "\n".join(lines)
  new = "# one more line\n" + old
  return c, old, line_of("banned"), new

def _watch(c, ev, running, source_of):
  fd = FakeFd([{"enabled": True, "events": [ev], "next": 1, "stats": {}}])
  w = drops.DropWatcher(fd, source=lambda: ("v", running),
                        source_of=source_of)
  w.update(c, SSHD)
  w.poll()
  return w.recent()["events"][0]

def test_a_record_of_the_last_bundle_is_named_from_its_own_text():
  # Written by the bundle before, polled after `current` moved on.
  c, old, at, new = _two_texts()
  asked = []

  def source_of(pid):
    asked.append(pid)
    return old if pid == drops.policy_id_of(old) else None
  ev = event("", "203.0.113.7", "10.244.1.10", hook="tc_egress", line=at,
             endpoint="fsshd", policy_match="match",
             policy_id=drops.policy_id_of(old))
  got = _watch(c, ev, new, source_of)
  assert got["direction"] == "firewall"
  assert (got["firewall"]["policy"], got["firewall"]["index"]) == (
    "ssh-guard", 2)
  assert asked == [drops.policy_id_of(old)]

def test_a_record_of_the_next_bundle_is_named_before_current_moves():
  # fd runs the new bundle while `current` still names the last one.
  c, old, at, new = _two_texts()
  ev = event("", "203.0.113.7", "10.244.1.10", hook="tc_egress",
             line=at + 1, endpoint="fsshd", policy_match="match",
             policy_id=drops.policy_id_of(new))
  got = _watch(c, ev, old, lambda pid: new)
  assert got["direction"] == "firewall"
  assert got["firewall"]["text"] == "drop if pkt.src_ip in banned"

def test_the_running_text_is_read_when_the_records_text_is_not_found():
  c, old, at, new = _two_texts()
  ev = event("", "203.0.113.7", "10.244.1.10", hook="tc_egress", line=at,
             endpoint="fsshd", policy_id=12345)
  assert _watch(c, ev, old, lambda pid: None)["direction"] == "firewall"
  # The record's id is the running text's: no lookup.
  ev = dict(ev, policy_id=drops.policy_id_of(old))
  assert _watch(c, ev, old, None)["direction"] == "firewall"

def test_the_texts_kept_by_id_are_bounded():
  w = drops.DropWatcher(FakeFd([]))
  for i in range(drops.TEXTS_KEPT + 3):
    w._keep(i, [str(i)])
  assert list(w._by_id) == list(range(3, drops.TEXTS_KEPT + 3))

def _bundle(compiled, state, version, text, path=None):
  (compiled / version).mkdir(parents=True, exist_ok=True)
  src = {"sha256": hashlib.sha256(text.encode()).hexdigest()}
  if path is not None:
    src["path"] = str(path)
    path.write_text(text)
  else:
    (state / "policy").mkdir(parents=True, exist_ok=True)
    (state / "policy" / f"{version}.fw").write_text(text)
  (compiled / version / "manifest.json").write_text(
    json.dumps({"policy_source": src}))

def test_text_of_policy_finds_the_kept_bundle_by_id(tmp_path):
  compiled, state = tmp_path / "compiled", tmp_path / "state"
  _bundle(compiled, state, "agent-1", "endpoints pods\n")
  _bundle(compiled, state, "agent-2", "endpoints pods\n# two\n",
          path=tmp_path / "two.fw")
  (compiled / "current").symlink_to("agent-2")
  (compiled / "agent-3").mkdir()
  find = functools.partial(drops.text_of_policy, str(compiled), str(state))
  assert find(drops.policy_id_of("endpoints pods\n")) == "endpoints pods\n"
  assert find(drops.policy_id_of("endpoints pods\n# two\n")) == (
    "endpoints pods\n# two\n")
  assert find(1) is None
  # A source edited since it was compiled is not that compilation's.
  (state / "policy" / "agent-1.fw").write_text("edited\n")
  assert find(drops.policy_id_of("endpoints pods\n")) is None
  assert drops.text_of_policy(str(tmp_path / "none"), str(state), 1) is None

def test_the_policy_id_is_fwls():
  from fwl import drop_abi  # noqa: PLC0415
  for text in ("", "endpoints pods\n", "é\n"):
    assert drops.policy_id_of(text) == drop_abi.policy_id_of(text)
