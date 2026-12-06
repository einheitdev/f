"""deploy/monitoring: the Grafana dashboard and the PrometheusRule.

Both are only as good as the names they read: a panel or an alert on a
metric f-agent does not serve is empty or silent forever, and looks
fine. So every metric they name must be in f-agent's catalogue
(agent/f_agent/metrics.py, CATALOGUE, the one list of what /metrics
serves), every recording rule they use must be defined, and every
alert must say how long, how bad, and where its runbook is
(docs/observability.md, "Alert runbooks").

With promtool ($PROMTOOL, or on PATH) the rules are checked and unit
tested, and every dashboard query is parsed as PromQL; without it those
tests skip. The chart's toggles that install these are in
test_helm_chart.py, which CI runs with a pinned helm.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parents[2]
MONITORING = REPO / "deploy" / "monitoring"
DASHBOARD = MONITORING / "f-dashboard.json"
RULES = MONITORING / "f-rules.yaml"
OBSERVABILITY = REPO / "docs" / "observability.md"
sys.path.insert(0, str(REPO / "agent"))
from f_agent import metrics  # noqa: E402

SEVERITIES = ("critical", "warning", "info")
RUNBOOKS = ("https://github.com/einheitdev/f/blob/master/docs/"
            "observability.md#")
# A recording rule's name: level:metric:operations.
RECORD = re.compile(r"\b[a-z_]+:f_[a-z0-9_]+:[a-z0-9_]+\b")
# A metric of f's, not inside a recording rule's name.
METRIC = re.compile(r"(?<![:\w])f_[a-z0-9_]+\b(?!:)")

def dashboard():
  return json.loads(DASHBOARD.read_text())

def rules():
  return yaml.safe_load(RULES.read_text())

def all_rules():
  return [r for g in rules()["spec"]["groups"] for r in g["rules"]]

def alerts():
  return [r for r in all_rules() if "alert" in r]

def records():
  return {r["record"]: r for r in all_rules() if "record" in r}

def queries():
  """Every dashboard query and template variable query."""
  out = []
  for p in dashboard()["panels"]:
    out += [t["expr"] for t in p.get("targets", ())]
  for v in dashboard()["templating"]["list"]:
    if v["type"] == "query":
      out.append(v["definition"])
  return out

def metric_names(expr):
  # Label values and legend text are not metric names.
  expr = re.sub(r'"[^"]*"', '""', expr)
  return set(METRIC.findall(expr))

def anchors(markdown):
  """GitHub's anchors for the headings of a markdown text."""
  out = set()
  for line in markdown.splitlines():
    m = re.match(r"#+ (.*)", line)
    if m:
      slug = re.sub(r"[^\w\- ]", "", m.group(1).strip().lower())
      out.add(slug.replace(" ", "-"))
  return out

# -- the dashboard -----------------------------------------------------------

def test_the_dashboard_is_grafana_json():
  d = dashboard()
  assert d["uid"] == "f-cni" and d["title"]
  assert isinstance(d["schemaVersion"], int)
  names = {v["name"] for v in d["templating"]["list"]}
  assert names == {"datasource", "instance"}
  ids = [p["id"] for p in d["panels"]]
  assert len(ids) == len(set(ids)), "panel ids repeat"
  for p in d["panels"]:
    g = p["gridPos"]
    assert 0 <= g["x"] and g["x"] + g["w"] <= 24, p["title"]
    if p["type"] == "row":
      continue
    assert p["targets"], p["title"]
    assert p["datasource"]["uid"] == "${datasource}", p["title"]
    assert p.get("description"), p["title"]
    refs = [t["refId"] for t in p["targets"]]
    assert len(refs) == len(set(refs)), p["title"]

def test_no_two_panels_overlap():
  boxes = []
  for p in dashboard()["panels"]:
    g = p["gridPos"]
    box = (g["x"], g["y"], g["x"] + g["w"], g["y"] + g["h"])
    for o in boxes:
      assert (box[2] <= o[0] or o[2] <= box[0] or box[3] <= o[1]
              or o[3] <= box[1]), p["title"]
    boxes.append(box)

def test_every_query_reads_the_node_variable():
  for p in dashboard()["panels"]:
    for t in p.get("targets", ()):
      for name in metric_names(t["expr"]):
        assert f'{name}{{instance=~"$instance"' in t["expr"], (
          p["title"], name)

def test_the_dashboard_reads_only_metrics_f_agent_serves():
  used = set()
  for q in queries():
    used |= metric_names(q)
  assert used, "no metric found: the pattern is broken"
  assert not used - set(metrics.CATALOGUE), sorted(
    used - set(metrics.CATALOGUE))

def test_the_dashboard_covers_what_an_operator_asks_first():
  # newcomer pass 4, #10: sync age, stale policy, compiles, drops by
  # namespace, Services table use, NAT use.
  text = " ".join(queries())
  for name in ("f_agent_last_sync_age_seconds", "f_agent_policy_stale",
               "f_agent_compiles_total", "f_policy_drops_total",
               "f_agent_service_table_wanted", "f_nat_entries",
               "f_agent_firewall_policies", "f_fd_up"):
    assert name in text, name

# -- the rules ---------------------------------------------------------------

def test_the_rules_are_a_prometheusrule():
  doc = rules()
  assert doc["apiVersion"] == "monitoring.coreos.com/v1"
  assert doc["kind"] == "PrometheusRule"
  assert doc["metadata"]["namespace"] == "kube-system"

def test_every_alert_says_how_long_how_bad_and_where_to_look():
  docs = OBSERVABILITY.read_text()
  have = anchors(docs)
  names = [a["alert"] for a in alerts()]
  assert len(names) == len(set(names))
  for a in alerts():
    assert re.fullmatch(r"\d+[smh]", a.get("for", "")), a["alert"]
    assert a["labels"]["severity"] in SEVERITIES, a["alert"]
    ann = a["annotations"]
    assert ann["summary"].strip(), a["alert"]
    url = ann["runbook_url"]
    assert url == RUNBOOKS + a["alert"].lower(), a["alert"]
    assert a["alert"].lower() in have, (
      f"{a['alert']}: no heading `### {a['alert']}` in observability.md")

def test_every_runbook_has_an_alert():
  # A runbook for an alert that no longer exists misleads.
  text = OBSERVABILITY.read_text()
  section = text.split("## Alert runbooks", 1)[1]
  section = re.split(r"\n## ", section, maxsplit=1)[0]
  written = set(re.findall(r"^### (F\w+)$", section, re.MULTILINE))
  assert written == {a["alert"] for a in alerts()}

def test_the_rules_read_only_metrics_f_agent_serves():
  used = set()
  for r in all_rules():
    used |= metric_names(r["expr"])
  assert not used - set(metrics.CATALOGUE), sorted(
    used - set(metrics.CATALOGUE))

def test_every_recording_rule_used_is_defined_and_named_by_convention():
  defined = records()
  for name in defined:
    assert RECORD.fullmatch(name), name
  for r in all_rules():
    for used in RECORD.findall(r["expr"]):
      assert used in defined, used

def test_the_observability_alerts_are_in_the_rules():
  # The alerts observability.md recommends are the ones shipped.
  exprs = " ".join(r["expr"] for r in all_rules())
  for name in ("f_agent_last_sync_age_seconds", "f_fd_up",
               "f_agent_policy_stale", "f_agent_firewall_policies",
               "f_agent_compiles_total", "f_agent_services_unprogrammed",
               "f_nat_events_total", "f_endpoint_spoofed_total",
               "f_policy_drops_total", "f_flow_records_total",
               "f_flow_export_total"):
    assert name in exprs, name

# -- promtool ----------------------------------------------------------------

def promtool():
  return os.environ.get("PROMTOOL") or shutil.which("promtool")

needs_promtool = pytest.mark.skipif(promtool() is None,
                                    reason="no promtool")

def _rule_file(tmp_path, groups):
  path = tmp_path / "rules.yaml"
  path.write_text(yaml.safe_dump({"groups": groups}))
  return path

def _run(*args):
  p = subprocess.run([promtool(), *map(str, args)], capture_output=True,
                     text=True, check=False)
  assert p.returncode == 0, p.stdout + p.stderr
  return p.stdout

@needs_promtool
def test_promtool_checks_the_rules(tmp_path):
  _run("check", "rules", _rule_file(tmp_path, rules()["spec"]["groups"]))

@needs_promtool
def test_promtool_parses_every_dashboard_query(tmp_path):
  # Grafana's variables as a value Prometheus takes.
  exprs = [q.replace("$__rate_interval", "5m").replace("$instance", ".*")
           for q in queries() if not q.startswith("label_values")]
  group = {"name": "dashboard", "rules": [
    {"record": f"dashboard:f_query:{i}", "expr": e}
    for i, e in enumerate(exprs)]}
  _run("check", "rules", _rule_file(tmp_path, [group]))

@needs_promtool
def test_promtool_unit_tests_the_alerts(tmp_path):
  # promtool compares annotations exactly; these tests are about when an
  # alert fires and with which labels (the text is checked above).
  groups = rules()["spec"]["groups"]
  for r in (r for g in groups for r in g["rules"]):
    r.pop("annotations", None)
  rule_file = _rule_file(tmp_path, groups)
  tests = {"rule_files": [str(rule_file)], "evaluation_interval": "1m",
           "tests": [
    # A node whose agent stopped applying the cluster: after `for`.
    {"interval": "1m",
     "input_series": [
       {"series": 'f_agent_last_sync_age_seconds{instance="n1"}',
        "values": "5 65 125 185 245 305"},
       {"series": 'f_agent_last_sync_age_seconds{instance="n2"}',
        "values": "5x5"}],
     "alert_rule_test": [
       {"eval_time": "2m", "alertname": "FAgentNotSyncing",
        "exp_alerts": []},
       {"eval_time": "5m", "alertname": "FAgentNotSyncing",
        "exp_alerts": [{"exp_labels": {"instance": "n1",
                                       "severity": "critical"}}]}]},
    # A FirewallPolicy refused on one node; enforced ones never alert.
    {"interval": "1m",
     "input_series": [
       {"series": 'f_agent_firewall_policies{instance="n1",'
                  'state="refused"}', "values": "1x10"},
       {"series": 'f_agent_firewall_policies{instance="n1",'
                  'state="enforced"}', "values": "3x10"},
       {"series": 'f_agent_firewall_policies{instance="n2",'
                  'state="refused"}', "values": "0x10"}],
     "alert_rule_test": [
       {"eval_time": "6m", "alertname": "FFirewallPolicyNotEnforced",
        "exp_alerts": [{"exp_labels": {"instance": "n1",
                                       "state": "refused",
                                       "severity": "warning"}}]}]},
    # The allocator has two Services without an address.
    {"interval": "1m",
     "input_series": [
       {"series": 'f_agent_lb_services_pending{instance="n1"}',
        "values": "2x10"},
       {"series": 'f_agent_lb_services_pending{instance="n2"}',
        "values": "0x10"}],
     "alert_rule_test": [
       {"eval_time": "6m", "alertname": "FLoadBalancerPending",
        "exp_alerts": [{"exp_labels": {"instance": "n1",
                                       "severity": "warning"}}]}]},
    # Three nodes; n3 has one peer of two.
    {"interval": "1m",
     "input_series": [
       {"series": 'f_agent_wireguard_peers{instance="n1"}',
        "values": "2x10"},
       {"series": 'f_agent_wireguard_peers{instance="n2"}',
        "values": "2x10"},
       {"series": 'f_agent_wireguard_peers{instance="n3"}',
        "values": "1x10"}],
     "alert_rule_test": [
       {"eval_time": "6m", "alertname": "FWireGuardPeerMissing",
        "exp_alerts": [{"exp_labels": {"instance": "n3",
                                       "severity": "critical"}}]}]},
    # A Services table past 90% of its size, before it overflows.
    {"interval": "1m",
     "input_series": [
       {"series": 'f_agent_service_table_wanted{instance="n1",'
                  'table="services"}', "values": "950x20"},
       {"series": 'f_agent_service_table_size{instance="n1",'
                  'table="services"}', "values": "1024x20"}],
     "alert_rule_test": [
       {"eval_time": "17m", "alertname": "FServiceTableFilling",
        "exp_alerts": [{"exp_labels": {"table": "services",
                                       "severity": "warning"}}]}]},
  ]}
  path = tmp_path / "tests.yaml"
  path.write_text(yaml.safe_dump(tests))
  _run("test", "rules", path)
