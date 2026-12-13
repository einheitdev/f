"""deploy/monitoring for an appliance: the Grafana dashboard and the
alert rules over what f-metrics serves.

The same holds as for the Kubernetes pair (test_monitoring.py): every
metric they name is in f-metrics' catalogue (agent/f_agent/appliance.py,
APPLIANCE_CATALOGUE), every recording rule used is defined, every alert
says how long, how bad and where its runbook is in
docs/observability.md § On an appliance. With promtool the rules are
checked and unit tested and every query is parsed.
"""

import json
import pathlib
import re
import sys

import pytest
import yaml

import test_monitoring as k8s

REPO = pathlib.Path(__file__).resolve().parents[2]
DASHBOARD = REPO / "deploy" / "monitoring" / "f-appliance-dashboard.json"
RULES = REPO / "deploy" / "monitoring" / "f-appliance-rules.yaml"
OBSERVABILITY = REPO / "docs" / "observability.md"
sys.path.insert(0, str(REPO / "agent"))
from f_agent import appliance  # noqa: E402

def dashboard():
  return json.loads(DASHBOARD.read_text())

def groups():
  return yaml.safe_load(RULES.read_text())["groups"]

def all_rules():
  return [r for g in groups() for r in g["rules"]]

def alerts():
  return [r for r in all_rules() if "alert" in r]

def queries():
  out = []
  for p in dashboard()["panels"]:
    out += [t["expr"] for t in p.get("targets", ())]
  for v in dashboard()["templating"]["list"]:
    if v["type"] == "query":
      out.append(v["definition"])
  return out

def appliance_section():
  text = OBSERVABILITY.read_text()
  return text.split("\n## On an appliance", 1)[1].split("\n## ", 1)[0]

def test_the_dashboard_is_grafana_json():
  d = dashboard()
  assert d["uid"] == "f-appliance"
  names = {v["name"] for v in d["templating"]["list"]}
  assert names == {"datasource", "instance"}
  ids = [p["id"] for p in d["panels"]]
  assert len(ids) == len(set(ids))
  for p in d["panels"]:
    g = p["gridPos"]
    assert 0 <= g["x"] and g["x"] + g["w"] <= 24, p["title"]
    if p["type"] == "row":
      continue
    assert p["targets"] and p.get("description"), p["title"]
    assert p["datasource"]["uid"] == "${datasource}", p["title"]

def test_no_two_panels_overlap():
  boxes = []
  for p in dashboard()["panels"]:
    g = p["gridPos"]
    box = (g["x"], g["y"], g["x"] + g["w"], g["y"] + g["h"])
    for o in boxes:
      assert (box[2] <= o[0] or o[2] <= box[0] or box[3] <= o[1]
              or o[3] <= box[1]), p["title"]
    boxes.append(box)

def test_every_query_reads_the_box_variable():
  for p in dashboard()["panels"]:
    for t in p.get("targets", ()):
      for name in k8s.metric_names(t["expr"]):
        assert f'{name}{{instance=~"$instance"' in t["expr"], (
          p["title"], name)

def test_the_dashboard_reads_only_what_f_metrics_serves():
  used = set()
  for q in queries():
    used |= k8s.metric_names(q)
  assert used
  assert not used - set(appliance.APPLIANCE_CATALOGUE), sorted(
    used - set(appliance.APPLIANCE_CATALOGUE))

def test_the_dashboard_covers_ports_zones_state_and_services():
  text = " ".join(queries())
  for name in ("f_interface_bytes_total", "f_zone_packets_total",
               "f_conntrack_kind_entries", "f_nat_entries",
               "f_table_entries", "f_dhcp_leases", "f_dns_queries_total",
               "f_ntp_offset_seconds", "f_confirm_window_open",
               "f_update_available", "f_process_resident_memory_bytes",
               "f_l7_decisions_total", "f_l7_datapath_total"):
    assert name in text, name

def test_every_alert_says_how_long_how_bad_and_where_to_look():
  have = k8s.anchors(OBSERVABILITY.read_text())
  names = [a["alert"] for a in alerts()]
  assert len(names) == len(set(names))
  for a in alerts():
    assert a["alert"].startswith("FBox"), a["alert"]
    assert re.fullmatch(r"\d+[smhd]", a.get("for", "")), a["alert"]
    assert a["labels"]["severity"] in k8s.SEVERITIES, a["alert"]
    assert a["annotations"]["summary"].strip()
    assert a["annotations"]["runbook_url"] == (k8s.RUNBOOKS
                                               + a["alert"].lower())
    assert a["alert"].lower() in have, a["alert"]

def test_every_appliance_runbook_has_an_alert():
  written = set(re.findall(r"^#### (FBox\w+)$", appliance_section(),
                           re.MULTILINE))
  assert written == {a["alert"] for a in alerts()}

def test_the_rules_read_only_what_f_metrics_serves():
  used = set()
  for r in all_rules():
    used |= k8s.metric_names(r["expr"])
  assert not used - set(appliance.APPLIANCE_CATALOGUE), sorted(
    used - set(appliance.APPLIANCE_CATALOGUE))

def test_recording_rules_are_defined_and_named_by_convention():
  defined = {r["record"] for r in all_rules() if "record" in r}
  for name in defined:
    assert k8s.RECORD.fullmatch(name), name
  for r in all_rules():
    for used in k8s.RECORD.findall(r["expr"]):
      assert used in defined, used

@k8s.needs_promtool
def test_promtool_checks_the_rules():
  k8s._run("check", "rules", RULES)

@k8s.needs_promtool
def test_promtool_parses_every_dashboard_query(tmp_path):
  exprs = [q.replace("$instance", ".*") for q in queries()
           if not q.startswith("label_values")]
  group = {"name": "dashboard", "rules": [
    {"record": f"dashboard:f_query:{i}", "expr": e}
    for i, e in enumerate(exprs)]}
  k8s._run("check", "rules", k8s._rule_file(tmp_path, [group]))

@k8s.needs_promtool
def test_promtool_unit_tests_the_alerts(tmp_path):
  gs = groups()
  for r in (r for g in gs for r in g["rules"]):
    r.pop("annotations", None)
  rule_file = k8s._rule_file(tmp_path, gs)
  tests = {"rule_files": [str(rule_file)], "evaluation_interval": "1m",
           "tests": [
    # fd down past two minutes; a box whose fd answers never alerts.
    {"interval": "1m",
     "input_series": [{"series": 'f_fd_up{instance="b1"}',
                       "values": "1 0 0 0 0"},
                      {"series": 'f_fd_up{instance="b2"}',
                       "values": "1x5"}],
     "alert_rule_test": [
       {"eval_time": "2m", "alertname": "FBoxDatapathDown",
        "exp_alerts": []},
       {"eval_time": "4m", "alertname": "FBoxDatapathDown",
        "exp_alerts": [{"exp_labels": {"instance": "b1",
                                       "severity": "critical"}}]}]},
    # A pool 95% leased for a quarter of an hour.
    {"interval": "5m",
     "input_series": [
       {"series": 'f_dhcp_leases{instance="b1",zone="lan"}',
        "values": "95x6"},
       {"series": 'f_dhcp_pool_addresses{instance="b1",zone="lan"}',
        "values": "100x6"},
       {"series": 'f_dhcp_leases{instance="b1",zone="guest"}',
        "values": "10x6"},
       {"series": 'f_dhcp_pool_addresses{instance="b1",zone="guest"}',
        "values": "100x6"}],
     "alert_rule_test": [
       {"eval_time": "25m", "alertname": "FBoxDhcpPoolFilling",
        "exp_alerts": [{"exp_labels": {"instance": "b1", "zone": "lan",
                                       "severity": "warning"}}]}]},
    # A change about to revert says so at once.
    {"interval": "1m",
     "input_series": [
       {"series": 'f_confirm_window_remaining_seconds{instance="b1",'
                  'plane="system"}', "values": "300 240 180 110"}],
     "alert_rule_test": [
       {"eval_time": "2m", "alertname": "FBoxChangeRevertsSoon",
        "exp_alerts": []},
       {"eval_time": "3m", "alertname": "FBoxChangeRevertsSoon",
        "exp_alerts": [{"exp_labels": {"instance": "b1",
                                       "plane": "system",
                                       "severity": "info"}}]}]},
  ]}
  path = tmp_path / "tests.yaml"
  path.write_text(yaml.safe_dump(tests))
  k8s._run("test", "rules", path)

def test_the_runbooks_are_not_empty():
  section = appliance_section()
  for a in alerts():
    body = section.split(f"#### {a['alert']}\n", 1)[1]
    body = body.split("\n####", 1)[0].strip()
    assert len(body) > 40, a["alert"]

if __name__ == "__main__":
  sys.exit(pytest.main([__file__]))
