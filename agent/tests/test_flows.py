"""Flow records, the agent's half: the policy attribute, naming both
ends, the Service and the NetworkPolicies that allowed a connection, the
watcher, `/flows`, the OTLP export and `f-agent flows`; and the agent's
own text with flow records through fwl's three oracles."""

import io
import json
import textwrap

import pytest

from f_agent import agent
from f_agent import fdctl
from f_agent import flows
from f_agent import identity as ids
from f_agent import metrics
from f_agent import model
from f_agent import oracle
from f_agent import translate

from fwl import analyzer, ast, bpf_runner, emitter, parser, pkt
from fwl import runner as fwl_runner

def cluster():
  """web/fe (egress open; ingress isolated by allow-be), web/be (isolated
  for ingress by `all`, allowed nothing), db/pg (ingress from fe on
  5432 by pg-from-fe), on two nodes; a Service web/api in front of be,
  with a NodePort."""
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
  c.policies["web/all"] = model.Policy("web", "all", {
    "podSelector": {"matchLabels": {"app": "be"}},
    "policyTypes": ["Ingress"], "ingress": []})
  c.policies["db/pg-from-fe"] = model.Policy("db", "pg-from-fe", {
    "podSelector": {"matchLabels": {"app": "pg"}},
    "ingress": [
      {"from": [{"ipBlock": {"cidr": "192.0.2.0/24"}}]},
      {"from": [{"namespaceSelector": {"matchLabels": {
        "kubernetes.io/metadata.name": "web"}}}],
       "ports": [{"protocol": "TCP", "port": 5432}]}]})
  c.services["web/api"] = model.Service(
    "web", "api", cluster_ips=("10.96.0.20",), type="NodePort",
    ports=(model.ServicePort("http", 80, "TCP", 8080, node_port=30080),))
  return c

RECORDS = {"fabc": {"hostInterface": "fabc", "address": "10.244.1.10",
                    "namespace": "web", "pod": "fe"}}

def event(src, dst, rule="allow", hook="tc_ingress", **kw):
  ev = {"seq": 1, "time_ns": 1764583200 * 10**9, "zone": "pods",
        "hook": hook, "rule_index": 4, "rule": rule, "line": 60,
        "ifindex": 7, "endpoint": "fabc", "ident": 300, "family": 4,
        "proto": "tcp", "src": src, "dst": dst, "src_port": 40000,
        "dst_port": 5432, "service": "", "policy_id": 0x1234,
        "policy_match": "match"}
  ev.update(kw)
  return ev

# -- the settings and the policy ----------------------------------------------

@pytest.mark.parametrize("text,want", [
  ("", 0), ("off", 0), ("0", 0), ("on", 100), ("1", 100), ("250", 250)])
def test_the_setting(text, want):
  assert flows.parse_rate(text) == want

@pytest.mark.parametrize("text,want", [("", 1), ("1", 1), ("16", 16)])
def test_the_sample(text, want):
  assert flows.parse_sample(text) == want

@pytest.mark.parametrize("bad", ["2000000", "-1"])
def test_out_of_range_is_refused(bad):
  with pytest.raises(ValueError):
    flows.parse_rate(bad)
  with pytest.raises(ValueError):
    flows.parse_sample(bad if bad != "-1" else "0")

def test_the_pods_zone_records_and_nothing_else_changes():
  c = cluster()
  base = translate.Config(node_name="n1", nodeports=True)
  plain = translate.translate(c, ids.Allocator(), base)
  on = translate.translate(c, ids.Allocator(), translate.Config(
    node_name="n1", nodeports=True, flow_records=50, flow_sample=8))
  line = [ln for ln in on.text.splitlines()
          if ln.startswith("endpoints pods")]
  assert line == ["endpoints pods { services = services flow_records = 50 "
                  "flow_sample = 8 sockets = host }"]
  assert on.text.count("flow_records") == 1
  assert on.text.replace(" flow_records = 50 flow_sample = 8", "") == (
    plain.text)
  assert on.tables == plain.tables
  one = translate.translate(c, ids.Allocator(), translate.Config(
    node_name="n1", flow_records=100))
  assert "flow_sample" not in one.text

@pytest.mark.parametrize("routing", ["native", "tunnel"])
@pytest.mark.parametrize("dual", [False, True])
def test_the_text_compiles_with_drop_events_beside(routing, dual):
  cfg = translate.Config(node_name="n1", routing=routing, nodeports=True,
                         drop_events=100, flow_records=100, flow_sample=4)
  text = translate.render(cfg, dual=dual)
  files = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))
  for hook in ("tc_ingress", "tc_egress"):
    src = files[f"pods.{hook}.bpf.c"]
    assert "fwl_flow_event(ctx" in src[src.index(f"int fwl_{hook}("):]
  # Neither the uplink nor the tunnel records.
  for name, src in files.items():
    if name.endswith(".bpf.c") and not name.startswith("pods."):
      assert "fwl_flow_event" not in src, name

# -- naming ------------------------------------------------------------------

def test_a_service_is_named_by_its_frontend():
  s = flows.Services(cluster())
  assert s.who("10.96.0.20:80", "tcp") == {
    "namespace": "web", "name": "api", "port": "http",
    "address": "10.96.0.20:80", "node_port": False}
  got = s.who("172.18.0.3:30080", "tcp")
  assert (got["name"], got["node_port"]) == ("api", True)
  assert s.who("10.96.0.99:80", "tcp")["name"] == ""
  assert s.who("10.96.0.20:80", "udp")["name"] == ""
  assert s.who("", "tcp") is None
  assert flows.split_frontend("[fd00::a]:80") == ("fd00::a", 80)

def test_a_pod_to_pod_flow_names_both_ends_and_the_policies():
  d = flows.Directory(cluster(), RECORDS)
  ev = flows.explain(event("10.244.1.10", "10.244.2.11"), d)
  assert ev["src"] == {"kind": "pod", "namespace": "web", "name": "fe",
                       "address": "10.244.1.10"}
  assert (ev["dst"]["namespace"], ev["dst"]["name"]) == ("db", "pg")
  assert ev["direction"] == "egress"
  assert ev["kind"] == "admit"
  # fe is not isolated for egress; pg admits it by its second rule.
  assert ev["policies"] == {
    "egress": None, "ingress": [{"policy": "db/pg-from-fe", "rule": 1}]}
  assert ev["service"] is None
  assert ev["rule_id"] == "tc_ingress/4"

def test_a_flow_from_outside_names_the_ipblock_rule():
  d = flows.Directory(cluster(), RECORDS)
  ev = flows.explain(event("192.0.2.7", "10.244.2.11", hook="tc_egress"),
                     d)
  assert ev["src"]["kind"] == "external"
  assert ev["direction"] == "ingress"
  assert ev["policies"] == {
    "ingress": [{"policy": "db/pg-from-fe", "rule": 0}]}

def test_a_flow_to_a_service_names_it():
  d = flows.Directory(cluster(), RECORDS)
  ev = flows.explain(event("10.244.1.10", "10.244.2.10", dst_port=8080,
                           service="10.96.0.20:80"), d)
  assert ev["service"]["name"] == "api"
  assert (ev["dst"]["namespace"], ev["dst"]["name"]) == ("web", "be")
  # be is isolated and allows nothing: the agent's view and the
  # datapath disagree, and it says so rather than hiding it.
  assert ev["policies"]["ingress"] == []
  line = flows.format_flow(ev)
  assert "via svc web/api:http (10.96.0.20:80)" in line
  assert "ingress by none" in line

def test_a_flow_to_the_outside_has_no_ingress_side():
  d = flows.Directory(cluster(), RECORDS)
  ev = flows.explain(event("10.244.1.10", "1.1.1.1", dst_port=443), d)
  assert ev["dst"]["kind"] == "external"
  assert ev["policies"] == {"egress": None}

def fqdn_cluster():
  """cluster() with web/fe allowed example.com and *.example.org on
  tcp/443 by FQDNPolicy web/fe-out."""
  from f_agent import fqdn
  c = cluster()
  c.fqdn_policies["web/fe-out"] = fqdn.FQDNPolicy("web", "fe-out", {
    "podSelector": {"matchLabels": {"app": "fe"}},
    "egress": [{"names": ["example.com", "*.example.org"],
                "ports": [{"protocol": "TCP", "port": 443}]},
               {"names": ["api.example.net"]}]})
  return c

def test_a_flow_an_fqdnpolicy_allowed_names_it_and_its_names():
  d = flows.Directory(fqdn_cluster(), RECORDS)
  ev = flows.explain(event("10.244.1.10", "93.184.215.14", dst_port=443), d)
  assert ev["policies"] == {"egress": [
    {"kind": "FQDNPolicy", "policy": "web/fe-out", "rule": 0,
     "names": ["*.example.org", "example.com"]},
    {"kind": "FQDNPolicy", "policy": "web/fe-out", "rule": 1,
     "names": ["api.example.net"]}]}
  line = flows.format_flow(ev)
  assert ("allowed: egress FQDNPolicy web/fe-out[0] (*.example.org, "
          "example.com), FQDNPolicy web/fe-out[1] (api.example.net)") in line
  assert "by none" not in line
  attrs = {a["key"]: a["value"] for a in
           flows.otlp_record(ev, 0)["attributes"]}
  assert attrs["f.policies.egress"]["stringValue"].startswith(
    "FQDNPolicy web/fe-out[0] (*.example.org, example.com)")

def test_an_fqdnpolicy_rule_for_another_port_is_not_named():
  d = flows.Directory(fqdn_cluster(), RECORDS)
  ev = flows.explain(event("10.244.1.10", "93.184.215.14", dst_port=80), d)
  assert ev["policies"]["egress"] == [
    {"kind": "FQDNPolicy", "policy": "web/fe-out", "rule": 1,
     "names": ["api.example.net"]}]

def test_an_fqdnpolicy_isolates_its_pods_inside_the_cluster_too():
  d = flows.Directory(fqdn_cluster(), RECORDS)
  ev = flows.explain(event("10.244.1.10", "10.244.2.11"), d)
  # fe has no egress NetworkPolicy, but the FQDNPolicy isolates it, and
  # its names are outside the cluster: no rule of it allows db/pg.
  assert ev["policies"]["egress"] == []
  dns = flows.explain(event("10.244.1.10", "10.244.2.11", proto="udp",
                            dst_port=53), d)
  assert dns["policies"]["egress"] == [
    {"kind": "FQDNPolicy", "policy": "web/fe-out", "rule": "dns"}]
  assert "egress FQDNPolicy web/fe-out (DNS)" in flows.format_flow(dns)

def test_a_pod_no_fqdnpolicy_selects_is_unchanged():
  c = fqdn_cluster()
  c.fqdn_policies["web/fe-out"].spec["podSelector"] = {
    "matchLabels": {"app": "nobody"}}
  ev = flows.explain(event("10.244.1.10", "93.184.215.14", dst_port=443),
                     flows.Directory(c, RECORDS))
  assert ev["policies"] == {"egress": None}

def test_the_command_says_how_to_turn_flow_records_on(capsys):
  assert flows.cli([], get=lambda *a: {"enabled": False, "events": []}) == 1
  err = capsys.readouterr().err
  assert "flow-records" in err
  assert ("observability.md#seeing-flows-which-connections-pods-make"
          in err)

def test_the_nodes_own_traffic_is_the_host_rule():
  d = flows.Directory(cluster(), RECORDS)
  rule = f"allow if ident(pkt.src_ip, ipcache) == {ids.HOST}"
  ev = flows.explain(event("172.18.0.2", "10.244.1.10", rule=rule,
                           hook="tc_egress"), d)
  assert ev["src"]["kind"] == "node" and ev["kind"] == "host"
  assert ev["policies"] == {}
  assert "from this node itself" in flows.format_flow(ev)

def test_an_ipv6_flow():
  d = flows.Directory(cluster(), RECORDS)
  ev = flows.explain(event("fd00:10:244:1::a", "fd00:10:244:2::b",
                           family=6), d)
  assert ev["src"]["name"] == "fe" and ev["dst"]["kind"] == "external"
  assert ev["family"] == 6

def test_a_line_says_it_all():
  d = flows.Directory(cluster(), RECORDS)
  line = flows.format_flow(flows.explain(
    event("10.244.1.10", "10.244.2.11"), d))
  assert line == (
    "2025-12-01T10:00:00Z  web/fe -> db/pg:5432/tcp  allowed: egress open; "
    "ingress db/pg-from-fe[1]  (sent by web/fe: pods tc_ingress rule 4, "
    "line 60)")
  other = flows.format_flow(flows.explain(
    event("10.244.1.10", "10.244.2.11", policy_match="differs",
          rule_index=-1), d))
  assert "rule default" in other and "not the running one" in other

def test_reference_allowing():
  ref = oracle.Reference(cluster())
  fe, pg = oracle.End(pod="web/fe"), oracle.End(pod="db/pg")
  assert ref.allowing(fe, pg, "Egress", "TCP", 5432) is None
  assert ref.allowing(pg, fe, "Ingress", "TCP", 5432) == [
    ("pg-from-fe", 1)]
  assert ref.allowing(pg, fe, "Ingress", "TCP", 80) == []
  assert ref.allowing(pg, fe, "Ingress", "ICMP", 0) == []
  assert ref.allowing(pg, oracle.End(ip="192.0.2.1"), "Ingress", "ICMP",
                      0) == [("pg-from-fe", 0)]

# -- the watcher, the endpoint and the export ---------------------------------

class FakeFd:
  def __init__(self, replies):
    self.replies = list(replies)
    self.asked = []

  def call(self, op, payload=None, timeout=None):
    self.asked.append((op, payload))
    return self.replies.pop(0) if self.replies else {
      "enabled": True, "events": [], "next": 2,
      "stats": {"recorded": 2}}

def _watcher(exporter=None):
  fd = FakeFd([{"enabled": True, "next": 2,
                "stats": {"recorded": 2, "suppressed": 1, "lost": 0,
                          "unsampled": 5},
                "events": [
                  event("10.244.1.10", "10.244.2.11", seq=1),
                  event("10.244.1.10", "10.244.2.10", seq=2,
                        dst_port=8080, service="10.96.0.20:80")]}])
  w = flows.FlowWatcher(fd, exporter=exporter)
  w.update(cluster(), RECORDS)
  return w, fd

def test_the_watcher_asks_from_where_it_left_off_and_counts():
  w, fd = _watcher()
  assert w.poll() == 2
  text = metrics.render(w.samples())
  w.poll()
  assert fd.asked == [("flows", {"since": 0}), ("flows", {"since": 2})]
  assert ('f_flows_total{destination_kind="pod",destination_namespace="db",'
          'proto="tcp",service="",source_kind="pod",'
          'source_namespace="web"} 1') in text
  assert ('f_service_flows_total{namespace="web",service="api"} 1'
          in text)
  assert 'f_flow_records_total{result="unsampled"} 5' in text
  assert "f_flow_export_total" not in text

def test_the_route_and_recent():
  w, _ = _watcher()
  w.poll()
  code, body, ctype = w.route("/flows?since=1&limit=10")
  doc = json.loads(body)
  assert (code, ctype) == (200, "application/json")
  assert [e["seq"] for e in doc["events"]] == [2]
  assert doc["enabled"] and doc["next"] == 2
  assert doc["stats"]["recorded"] == 2
  # A reader ahead of this agent (it restarted) starts again.
  assert len(w.recent(since=99)["events"]) == 2

def test_off_is_said():
  assert json.loads(flows.flows_off("/flows")[1])["enabled"] is False

def test_the_otlp_export():
  posted = []

  def post(url, body, timeout):
    posted.append((url, json.loads(body)))
    return 200
  exp = flows.OtlpExporter("http://collector:4318/", node="n1",
                           version="0.12.0", post=post, clock=lambda: 7.0)
  w, _ = _watcher(exporter=exp)
  w.poll()
  assert len(posted) == 1
  url, doc = posted[0]
  assert url == "http://collector:4318/v1/logs"
  rl = doc["resourceLogs"][0]
  res = {a["key"]: a["value"] for a in rl["resource"]["attributes"]}
  assert res["k8s.node.name"] == {"stringValue": "n1"}
  recs = rl["scopeLogs"][0]["logRecords"]
  assert len(recs) == 2
  attrs = {a["key"]: a["value"] for a in recs[1]["attributes"]}
  assert attrs["f.service"] == {"stringValue": "web/api"}
  assert attrs["destination.port"] == {"intValue": "8080"}
  assert attrs["f.destination.pod"] == {"stringValue": "be"}
  assert attrs["network.transport"] == {"stringValue": "tcp"}
  assert recs[0]["timeUnixNano"] == str(1764583200 * 10**9)
  assert recs[0]["observedTimeUnixNano"] == str(7 * 10**9)
  assert "web/fe -> db/pg:5432/tcp" in recs[0]["body"]["stringValue"]
  text = metrics.render(w.samples())
  assert 'f_flow_export_total{result="ok"} 2' in text

def test_a_collector_that_fails_costs_the_batch_and_nothing_else():
  def post(url, body, timeout):
    raise OSError("connection refused")
  exp = flows.OtlpExporter("http://collector:4318", post=post)
  w, _ = _watcher(exporter=exp)
  assert w.poll() == 2
  assert (exp.sent, exp.failed) == (0, 2)
  assert flows.OtlpExporter("http://c/v1/logs").url == "http://c/v1/logs"

def test_the_queue_is_bounded(monkeypatch):
  monkeypatch.setattr(flows, "OTLP_QUEUE", 3)
  exp = flows.OtlpExporter("http://c", post=lambda *a: 200)
  exp.add([{}] * 5)
  assert exp.dropped == 2

# -- `f-agent flows` -----------------------------------------------------------

def _explained():
  d = flows.Directory(cluster(), RECORDS)
  return [dict(flows.explain(event("10.244.1.10", "10.244.2.11"), d),
               seq=1),
          dict(flows.explain(event("10.244.1.10", "10.244.2.10",
                                   dst_port=8080,
                                   service="10.96.0.20:80"), d), seq=2)]

def test_the_cli_prints_and_filters():
  rows = _explained()
  out = io.StringIO()
  rc = flows.cli(["--namespace", "db"], out=out,
                 get=lambda *a: {"enabled": True, "events": rows,
                                 "next": 2})
  assert rc == 0
  assert out.getvalue().count("\n") == 1 and "db/pg" in out.getvalue()
  out = io.StringIO()
  flows.cli(["--service", "web/api", "--json"], out=out,
            get=lambda *a: {"enabled": True, "events": rows, "next": 2})
  assert json.loads(out.getvalue())["service"]["name"] == "api"
  out = io.StringIO()
  flows.cli(["--pod", "fe", "-n", "1"], out=out,
            get=lambda *a: {"enabled": True, "events": rows, "next": 2})
  assert "web/be" in out.getvalue() and "db/pg" not in out.getvalue()

def test_the_cli_leaves_the_nodes_own_out():
  d = flows.Directory(cluster(), RECORDS)
  rule = f"allow if ident(pkt.src_ip, ipcache) == {ids.HOST}"
  rows = _explained() + [dict(flows.explain(
    event("172.18.0.2", "10.244.1.10", rule=rule, hook="tc_egress"), d),
    seq=3)]
  out = io.StringIO()
  flows.cli(["--no-node"], out=out,
            get=lambda *a: {"enabled": True, "events": rows, "next": 3})
  assert out.getvalue().count("\n") == 2
  assert "node/n1" not in out.getvalue()

def test_the_cli_says_when_flows_are_off(capsys):
  assert flows.cli([], get=lambda *a: {"enabled": False}) == 1
  assert "flow-records" in capsys.readouterr().err

def test_the_cli_follows():
  rows = _explained()
  replies = [{"enabled": True, "events": rows[:1], "next": 1},
             {"enabled": True, "events": rows[1:], "next": 2}]
  out = io.StringIO()
  sleeps = []

  def sleep(_):
    sleeps.append(1)
    if len(sleeps) > 1:
      raise KeyboardInterrupt
  with pytest.raises(KeyboardInterrupt):
    flows.cli(["-f"], out=out, get=lambda *a: replies.pop(0),
              sleep=sleep)
  assert out.getvalue().count("\n") == 2

def test_the_entry_point_and_the_opcode():
  assert fdctl.OPS["flows"] == 30
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--flow-records", "on", "--flow-sample", "4",
     "--flow-otlp-endpoint", "http://c:4318"])
  assert (args.flow_records, args.flow_sample) == (100, 4)
  assert args.flow_otlp_endpoint == "http://c:4318"

def test_start_metrics_serves_flows():
  made = {}

  class Exporter:
    def __init__(self, fd, stats, extra=None, routes=None, derived=None):
      made.update(extra=extra, routes=routes)

    def start(self, port, host=None):
      pass
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  w, _ = _watcher()
  agent.start_metrics(args, None, None, make=Exporter, flows=w)
  assert w.samples in made["extra"]
  assert made["routes"]["/flows"] == w.route
  agent.start_metrics(args, None, None, make=Exporter)
  assert made["routes"]["/flows"] is flows.flows_off

# -- the agent's own text, through fwl's three oracles -------------------------

def _admit_index(text, hook):
  """The index of the final, unconditional admission of the pods' block
  `hook`."""
  program = analyzer.analyze(parser.parse(text))
  zp = next(p for p in program.programs
            if p.zone_name == "pods" and p.hook.kind == hook)
  return max(i for i, r in enumerate(zp.rules)
             if r.condition is None and r.action in (
               ast.Action.ALLOW, ast.Action.REDIRECT))

def _case(routing, dual):
  """A sequence over the agent's text with flow records: a connection a
  NetworkPolicy allows is recorded once, by the rule that admitted it;
  its reply and its next packet record nothing; one the policy refuses
  opens no flow."""
  c = cluster()
  if dual:
    for i, n in enumerate(("n1", "n2"), 1):
      c.nodes[n] = model.Node(n, (f"172.18.0.{i + 1}",), f"10.244.{i}.0/24",
                              (f"fc00:f853::{i + 1}",),
                              f"fd00:10:244:{i}::/64")
    c.pods["db/pg"].ip6 = "fd00:10:244:2::b"
  cfg = translate.Config(node_name="n1", routing=routing, nodeports=True,
                         drop_events=100, flow_records=100)
  p = translate.translate(c, ids.Allocator(), cfg)
  fe = p.pod_idents["web/fe"]
  text = p.text
  assert ("services6" in text) == dual
  rule = _admit_index(text, "tc_ingress")
  tables = {n: sorted(v) for n, v in p.tables.items()
            if n in ("ipcache", "ipcache6", "iso_eg", "pol_eg", "iso_in",
                     "pol_in", "cidrcache", "cidrcache6")}
  body = textwrap.indent(text, "  ")
  rec = ('{zone: pods, hook: tc_ingress, rule: %d, family: 4, proto: tcp, '
         'src: "10.244.1.10", dst: "10.244.2.11", src_port: 40000, '
         'dst_port: 5432, service: ""}' % rule)
  steps = [
    ("allowed: pg admits web on 5432",
     'tcp(src_ip="10.244.1.10", dst_ip="10.244.2.11", src_port=40000, '
     'dst_port=5432, syn=true)', None, "allow", f"[{rec}]", "{recorded: 1}"),
    ("the reply is the same flow",
     'tcp(src_ip="10.244.2.11", dst_ip="10.244.1.10", src_port=5432, '
     'dst_port=40000, syn=true, ack=true)', "tc_egress", "allow", "[]",
     "{}"),
    ("and so is its next packet",
     'tcp(src_ip="10.244.1.10", dst_ip="10.244.2.11", src_port=40000, '
     'dst_port=5432, ack=true)', None, "allow", "[]", "{}"),
    ("refused: be admits nothing, and no flow opens",
     'tcp(src_ip="10.244.1.10", dst_ip="10.244.2.10", src_port=40001, '
     'dst_port=8080, syn=true)', None, "drop", "[]", "{}"),
  ]
  seq = []
  for name, builder, hook, action, recs, stats in steps:
    lines = [f'  - name: "{name}"']
    if hook:
      lines.append(f"    hook: {hook}")
    lines += [f"    builder: {builder}",
              "    expected:",
              f"      bpf_action: {action}",
              f"      flow_records: {recs}",
              f"      flow_stats: {stats}"]
    seq.append("\n".join(lines))
  addrs = ('["10.244.1.10", "fd00:10:244:1::a"]' if dual
           else '["10.244.1.10"]')
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: "the agent's text with flow records ({routing})"
source_fw: |
{body}
hook: tc_ingress
ingress_zone: pods
endpoint_addrs: {addrs}
endpoint_ident: {fe}
table_data:
{tdata}
sequence:
{chr(10).join(seq)}
"""

@pytest.mark.parametrize("routing", ["native", "tunnel"])
@pytest.mark.parametrize("dual", [False, True])
def test_the_agents_text_records_what_it_admits(tmp_path, routing, dual):
  path = tmp_path / "case.pkt"
  path.write_text(_case(routing, dual))
  result = fwl_runner.run_case(pkt.load(path))
  statuses = {o.name: (o.status, o.detail) for o in result.oracles}
  assert statuses["interpreter"][0] == "pass", statuses
  if bpf_runner._can_load_bpf():
    assert statuses["bpf"][0] == "pass", statuses
