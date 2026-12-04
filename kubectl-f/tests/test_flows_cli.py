"""`kubectl f flows`: every node's agent asked, merged by time."""

import io
import json

from kubectl_f import __version__
from kubectl_f import cli
from kubectl_f import flows
from kubectl_f import kube

from fakes import FakeKube, f_pod, node

def flow(seq, t, src, dst, **kw):
  f = {"seq": seq, "time": t, "proto": "tcp", "dst_port": 5432,
       "src": {"kind": "pod", "namespace": "web", "name": src,
               "address": "10.244.1.10"},
       "dst": {"kind": "pod", "namespace": "db", "name": dst,
               "address": "10.244.2.11"},
       "service": None, "hook": "tc_ingress", "rule_id": "tc_ingress/7",
       "policies": {"egress": None,
                    "ingress": [{"policy": "db/pg", "rule": 1}]},
       "check": "no check above refused it"}
  f.update(kw)
  return f

def answers(by_pod):
  def on_exec(ns, pod, argv, container):
    rows = by_pod.get(pod)
    if rows is None:
      return kube.Result(2, "", "f-agent flows: cannot reach the agent\n")
    return kube.Result(0, "".join(json.dumps(r) + "\n" for r in rows), "")
  return on_exec

def cluster(by_pod):
  return FakeKube([node("a"), node("b"), f_pod("a"), f_pod("b")],
                  on_exec=answers(by_pod))

def test_every_node_is_asked_and_the_answers_are_merged_by_time():
  k = cluster({"f-a": [flow(1, 100.0, "fe", "pg"), flow(2, 300.0, "fe", "x")],
               "f-b": [flow(1, 200.0, "fe", "pg", hook="tc_egress")]})
  out, err = io.StringIO(), io.StringIO()
  assert cli.main(["flows", "--in", "db", "--pod", "fe"], out=out, err=err,
                  kube=k) == 0
  lines = out.getvalue().splitlines()
  assert [ln.split()[0] for ln in lines] == ["a", "b", "a"]
  assert "web/fe -> db/pg:5432/tcp" in lines[0]
  assert "ingress db/pg[1]" in lines[0] and "egress open" in lines[0]
  assert lines[0].endswith("(sent by web/fe: rule tc_ingress/7)")
  assert "(delivered to db/pg: rule tc_ingress/7)" in lines[1]
  (_ns, pod, argv, c) = k.execs[0]
  assert c == "agent"
  assert argv == ["f-agent", "flows", "--json", "-n", "50", "--namespace",
                  "db", "--pod", "fe"]

def test_no_node_is_passed_on():
  k = cluster({"f-a": [], "f-b": []})
  cli.main(["flows", "--no-node"], out=io.StringIO(), err=io.StringIO(),
           kube=k)
  assert k.execs[0][2][-1] == "--no-node"

def test_json_carries_the_node_and_a_service_is_named():
  svc = {"namespace": "web", "name": "api", "port": "http",
         "address": "10.96.0.20:80", "node_port": False}
  k = cluster({"f-a": [flow(1, 1.0, "fe", "be", service=svc)], "f-b": []})
  out = io.StringIO()
  cli.main(["flows", "--json", "--node", "a"], out=out, err=io.StringIO(),
           kube=k)
  doc = json.loads(out.getvalue())
  assert doc["node"] == "a" and doc["service"]["name"] == "api"
  assert len(k.execs) == 1
  assert "via svc web/api:http (10.96.0.20:80)" in flows.format_flow(doc)

def test_a_node_that_does_not_answer_is_said_and_the_rest_shown():
  k = cluster({"f-a": [flow(1, 1.0, "fe", "pg")]})
  out, err = io.StringIO(), io.StringIO()
  assert cli.main(["flows"], out=out, err=err, kube=k) == 0
  assert "node b: f-agent flows: cannot reach the agent" in err.getvalue()
  assert out.getvalue().count("\n") == 1

def test_without_f_or_an_answer():
  err = io.StringIO()
  assert cli.main(["flows"], out=io.StringIO(), err=err,
                  kube=FakeKube([node("a")])) == 2
  assert "not installed" in err.getvalue()
  assert cli.main(["flows"], out=io.StringIO(), err=io.StringIO(),
                  kube=cluster({})) == 1

def test_follow_prints_only_what_is_new():
  rows = {"f-a": [flow(1, 1.0, "fe", "pg")], "f-b": []}
  k = cluster(rows)
  out = io.StringIO()
  ticks = []

  def sleep(_):
    ticks.append(1)
    if len(ticks) == 1:
      rows["f-a"].append(flow(2, 2.0, "fe", "x"))
      return
    raise KeyboardInterrupt
  args = cli.build_parser().parse_args(["flows", "-f"])
  try:
    flows.run(k, args, out, io.StringIO(), sleep=sleep)
  except KeyboardInterrupt:
    pass
  lines = out.getvalue().splitlines()
  assert len(lines) == 2 and "db/x" in lines[1]

def test_agents_without_flows_are_named_by_version():
  k = FakeKube([node("a"), node("b"), f_pod("a", image_tag="0.11.0"),
                f_pod("b", image_tag="0.11.0")], on_exec=answers({}))
  err = io.StringIO()
  assert cli.main(["flows"], out=io.StringIO(), err=err, kube=k) == 2
  assert not k.execs
  assert err.getvalue().splitlines() == [
    "kubectl f flows needs f >= 0.12.0; your agents run 0.11.0. Upgrade "
    "f, or use the kubectl-f of your agents' release: pipx install "
    "'git+https://github.com/einheitdev/f@v0.11.0#subdirectory=kubectl-f'"]

def test_an_agent_without_flows_and_no_version_is_said():
  def old(ns, pod, argv, container):
    return kube.Result(2, "", "usage: f-agent ...\nf-agent: error: "
                       "unrecognized arguments: flows --json\n"
                       "command terminated with exit code 2\n")
  k = FakeKube([node("a"), f_pod("a", image_tag="dev")], on_exec=old)
  err = io.StringIO()
  assert cli.main(["flows"], out=io.StringIO(), err=err, kube=k) == 1
  assert "node a: this agent has no `f-agent flows` (f older than 0.12.0)" \
    in err.getvalue()

def off_on(pods):
  """f pods whose agents say flow records are off, the rest answering."""
  def on_exec(ns, pod, argv, container):
    if pod in pods:
      return kube.Result(1, "", "f-agent flows: flow records are off on "
                         "this node; set flow-records: \"on\"\n")
    return kube.Result(0, json.dumps(flow(1, 1.0, "fe", "pg")) + "\n", "")
  return on_exec

def test_flow_records_off_everywhere_is_an_error_that_says_how():
  k = FakeKube([node("a"), node("b"), f_pod("a"), f_pod("b")],
               on_exec=off_on({"f-a", "f-b"}))
  out, err = io.StringIO(), io.StringIO()
  assert cli.main(["flows"], out=out, err=err, kube=k) == 1
  text = err.getvalue()
  assert "flow records are off on every node" in text
  assert "--set flow-records=on" in text
  assert "--set-string config.flow-records=on" in text
  # The Helm line keeps f at the release its agents run.
  assert ("helm upgrade f oci://ghcr.io/einheitdev/charts/f --version "
          f"{__version__} --namespace kube-system --reuse-values" in text)
  assert ("https://github.com/einheitdev/f/blob/" in text
          and "observability.md#seeing-flows" in text)
  assert out.getvalue() == ""

def test_flow_records_off_on_one_node_still_shows_the_rest_and_fails():
  k = FakeKube([node("a"), node("b"), f_pod("a"), f_pod("b")],
               on_exec=off_on({"f-b"}))
  out, err = io.StringIO(), io.StringIO()
  assert cli.main(["flows"], out=out, err=err, kube=k) == 1
  assert "node b, so its flows are missing" in err.getvalue()
  assert "web/fe -> db/pg" in out.getvalue()

def test_an_fqdnpolicy_is_named_with_its_names():
  f = flow(1, 1.0, "fe", "pg", node="a", policies={"egress": [
    {"kind": "FQDNPolicy", "policy": "demo/out", "rule": 0,
     "names": ["example.com"]}]})
  assert ("allowed: egress FQDNPolicy demo/out[0] (example.com)"
          in flows.format_flow(f))
