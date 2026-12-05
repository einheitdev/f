"""explain's passthrough and the command line's dispatch."""

import io

from kubectl_f import cli
from kubectl_f import explain
from kubectl_f import kube

from fakes import FakeKube, f_pod, node

def pod(ns, name, node_name, ip, host=False):
  return {"apiVersion": "v1", "kind": "Pod",
          "metadata": {"name": name, "namespace": ns},
          "spec": {"nodeName": node_name, "hostNetwork": host},
          "status": {"podIP": ip, "podIPs": [{"ip": ip}]}}

def cluster():
  return FakeKube([node("a"), node("b", ips=("172.18.0.3",)), f_pod("a"),
                   f_pod("b"), pod("web", "fe", "b", "10.244.1.5")],
                  on_exec=lambda ns, p, argv, c: kube.Result(
                    1, f"{p} {' '.join(argv)}\n", ""))

def test_source_words():
  assert explain.source_words(["--from", "pod", "a/b", "--to", "x"]) == [
    "pod", "a/b"]
  assert explain.source_words(["--from=10.0.0.1", "--to", "x"]) == [
    "10.0.0.1"]
  assert explain.source_words(["--to", "x"]) == []

def test_source_node():
  k = cluster()
  assert explain.source_node(k, ["pod", "web/fe"]) == "b"
  assert explain.source_node(k, ["web/fe"]) == "b"
  assert explain.source_node(k, ["node", "a"]) == "a"
  assert explain.source_node(k, ["10.244.1.5"]) == "b"
  assert explain.source_node(k, ["172.18.0.3"]) == "b"
  assert explain.source_node(k, ["8.8.8.8"]) is None

def test_explain_runs_on_the_sources_node():
  k = cluster()
  out, err = io.StringIO(), io.StringIO()
  rc = cli.main(["explain", "--from", "pod", "web/fe", "--to", "svc",
                 "web/be:80/tcp"], out=out, err=err, kube=k)
  assert rc == 1
  (ns, p, argv, c) = k.execs[0]
  assert (ns, p, c) == ("kube-system", "f-b", "agent")
  assert argv == ["f-agent", "explain", "--from", "pod", "web/fe", "--to",
                  "svc", "web/be:80/tcp"]
  # The agent's answer first, and kubectl exec's note not at all.
  assert out.getvalue().startswith("f-b f-agent explain")
  assert err.getvalue() == ""

def test_exec_says_its_exit_status_and_this_does_not():
  def answer(ns, p, argv, c):
    return kube.Result(1, "DROPPED by NetworkPolicy x/y\n",
                       "command terminated with exit code 1\n")
  k = cluster()
  k.on_exec = answer
  out, err = io.StringIO(), io.StringIO()
  rc = cli.main(["explain", "--from", "pod", "web/fe", "--to",
                 "10.0.0.1:80/tcp"], out=out, err=err, kube=k)
  assert rc == 1 and out.getvalue() == "DROPPED by NetworkPolicy x/y\n"
  assert err.getvalue() == ""
  assert explain.without_exec_note(
    "boom\ncommand terminated with exit code 2\n") == "boom\n"

def test_verbose_names_the_agent_asked():
  k = cluster()
  out = io.StringIO()
  cli.main(["explain", "--from", "pod", "web/fe", "--to", "10.0.0.1:80/tcp",
            "-v"], out=out, err=io.StringIO(), kube=k)
  assert out.getvalue().startswith("# f-agent explain on node b")
  assert k.execs[0][2][-1] == "-v"

def old_cluster(tag):
  return FakeKube([node("a"), f_pod("a", image_tag=tag),
                   pod("web", "fe", "a", "10.244.1.5")],
                  on_exec=lambda ns, p, argv, c: kube.Result(
                    1, " ".join(argv) + "\n", ""))

def test_an_older_agent_is_named_and_asked_what_it_knows():
  k = old_cluster("0.11.0")
  out, err = io.StringIO(), io.StringIO()
  cli.main(["explain", "--from", "pod", "web/fe", "--to", "10.0.0.1:80/tcp",
            "-v"], out=out, err=err, kube=k)
  # 0.11.0 has no -v (it prints everything): not passed on.
  assert k.execs[0][2] == ["f-agent", "explain", "--from", "pod", "web/fe",
                           "--to", "10.0.0.1:80/tcp"]
  assert "the agents run 0.11.0" in err.getvalue()

def test_a_command_the_agents_do_not_have_is_refused_by_version():
  k = old_cluster("0.9.0")
  err = io.StringIO()
  rc = cli.main(["simulate", "--from", "pod", "web/fe", "--to",
                 "10.0.0.1:80/tcp"], out=io.StringIO(), err=err, kube=k)
  assert rc == 2 and not k.execs
  assert err.getvalue().startswith(
    "kubectl f simulate needs f >= 0.10.0; your agents run 0.9.0.")

def test_an_agent_that_refuses_the_arguments_is_explained():
  k = cluster()
  k.on_exec = lambda ns, p, argv, c: kube.Result(
    2, "", "f-agent: error: unrecognized arguments: -v\n")
  err = io.StringIO()
  rc = cli.main(["explain", "--from", "pod", "web/fe", "--to",
                 "10.0.0.1:80/tcp", "-v"], out=io.StringIO(), err=err,
                kube=k)
  assert rc == 2 and "does not know these arguments" in err.getvalue()

def test_explain_on_a_named_node_and_without_f():
  k = cluster()
  cli.main(["explain", "--node", "a", "--from", "8.8.8.8", "--to",
            "10.244.1.5:80/tcp"], out=io.StringIO(), err=io.StringIO(),
           kube=k)
  assert k.execs[0][1] == "f-a"
  err = io.StringIO()
  assert cli.main(["explain", "--from", "1.1.1.1", "--to", "x"],
                  out=io.StringIO(), err=err,
                  kube=FakeKube([node("a")])) == 2
  assert "not installed" in err.getvalue()

def test_kubectl_errors_are_an_exit_status():
  class Broken(FakeKube):
    def get(self, *a, **kw):
      raise kube.KubectlError(["get"], 1, "Unauthorized")
  err = io.StringIO()
  assert cli.main(["status"], out=io.StringIO(), err=err,
                  kube=Broken()) == 2
  assert "Unauthorized" in err.getvalue()

def test_unknown_arguments_outside_explain_are_refused(capsys):
  try:
    cli.main(["status", "--bogus"], kube=FakeKube())
  except SystemExit as exc:
    assert exc.code == 2
  else:
    raise AssertionError("accepted --bogus")

def test_cluster_flags_after_the_subcommand():
  args, _ = cli.build_parser().parse_known_args(
    ["status", "--context", "c1", "--kubeconfig", "/k"])
  assert (args.context, args.kubeconfig) == ("c1", "/k")
  args, _ = cli.build_parser().parse_known_args(["--context", "c2",
                                                 "status"])
  assert args.context == "c2" and args.namespace == "kube-system"

AGENT_HELP = """\
usage: f-agent explain [-h] --from WHO [WHO ...] --to WHAT [WHAT ...]
                       [--sport SPORT] [--json]

What happens to a packet, and why. Without kubectl f, in the agent's
container: kubectl -n kube-system exec <f pod> -c agent -- f-agent
explain ...

options:
  -h, --help            show this help message and exit
  --from WHO [WHO ...]  pod NS/NAME | node NAME | ADDRESS
  --json                JSON output
"""

def test_help_is_kubectl_fs():
  text = explain.help_text(AGENT_HELP, "explain")
  assert text.startswith("usage: kubectl f explain [--node NODE] [-h] "
                         "--from WHO")
  assert "f-agent" not in text
  assert explain.DESCRIPTIONS["explain"][:40] in text.replace("\n", " ")
  lines = text.splitlines()
  at = lines.index("  -h, --help            show this help message and "
                   "exit")
  assert lines[at + 1].startswith("  --node NODE ")
  assert "  --json                JSON output" in lines
  assert all(len(ln) <= 79 for ln in lines)

def test_explain_help_asks_the_agent_and_says_kubectl_f():
  def answer(ns, p, argv, c):
    assert argv == ["f-agent", "simulate", "--help"]
    return kube.Result(0, AGENT_HELP.replace("explain", "simulate"), "")
  k = cluster()
  k.on_exec = answer
  out, err = io.StringIO(), io.StringIO()
  rc = cli.main(["simulate", "--help"], out=out, err=err, kube=k)
  assert rc == 0, err.getvalue()
  assert out.getvalue().startswith("usage: kubectl f simulate [--node NODE]")
  assert "f-agent" not in out.getvalue()

def test_help_without_f_installed():
  out = io.StringIO()
  rc = cli.main(["explain", "-h"], out=out, err=io.StringIO(),
                kube=FakeKube([node("a")]))
  assert rc == 0
  assert out.getvalue().startswith("usage: kubectl f explain [--node NODE]")
  assert "f is not installed" in out.getvalue()

def test_a_dns_name_is_no_node():
  """A source that names no node goes to any agent, which says what it
  is, rather than `no f pod on node example.org`."""
  k = cluster()
  assert explain.source_node(k, ["example.org"]) is None
  assert explain.source_node(k, ["node", "example.org"]) == "example.org"

def deployment(ns, name, labels):
  return {"apiVersion": "apps/v1", "kind": "Deployment",
          "metadata": {"name": name, "namespace": ns},
          "spec": {"selector": {"matchLabels": labels}}}

def labelled(ns, name, node_name, ip, labels, ready=True, phase="Running"):
  p = pod(ns, name, node_name, ip)
  p["metadata"]["labels"] = labels
  p["status"]["phase"] = phase
  p["status"]["conditions"] = [{"type": "Ready",
                                "status": "True" if ready else "False"}]
  return p

def shop():
  k = cluster()
  k.put(deployment("shop", "client", {"app": "client"}))
  k.put(labelled("shop", "client-7f9-b", "b", "10.244.1.7",
                 {"app": "client"}))
  k.put(labelled("shop", "client-7f9-a", "a", "10.244.0.7",
                 {"app": "client"}, ready=False))
  k.put(labelled("shop", "client-old", "a", "10.244.0.8",
                 {"app": "client"}, phase="Succeeded"))
  k.put(labelled("shop", "web-1", "a", "10.244.0.9", {"app": "web"}))
  return k

def test_a_workload_is_one_of_its_running_pods_ready_first():
  # newcomer pass 4, #21: no generated pod name to look up first.
  k = shop()
  for words in (["deploy", "shop/client"], ["deploy/shop/client"],
                ["deployment/shop/client"]):
    argv, said = explain.resolve_workloads(
      k, ["--from", *words, "--to", "svc", "shop/web:80/tcp"])
    assert argv == ["--from", "pod", "shop/client-7f9-b", "--to", "svc",
                    "shop/web:80/tcp"]
    assert said == ["--from deployment shop/client: pod "
                    "shop/client-7f9-b"]

def test_a_workload_as_the_destination_keeps_its_port():
  k = shop()
  argv, _said = explain.resolve_workloads(
    k, ["--from", "pod", "shop/web-1", "--to=deploy/shop/client:80/tcp",
        "-v"])
  assert argv == ["--from", "pod", "shop/web-1", "--to", "pod",
                  "shop/client-7f9-b:80/tcp", "-v"]

def test_pod_slash_and_everything_else_pass_through():
  k = shop()
  argv, said = explain.resolve_workloads(
    k, ["--from", "pod/shop/web-1", "--to", "10.0.0.1:53/udp"])
  assert argv == ["--from", "pod", "shop/web-1", "--to", "10.0.0.1:53/udp"]
  assert said == []
  plain = ["--from=10.0.0.2", "--to", "svc", "a/b:80/tcp", "--json"]
  assert explain.resolve_workloads(k, plain) == (plain, [])

def test_a_selector_with_expressions_is_kubectls():
  assert explain._selector({"selector": {
    "matchLabels": {"app": "x"},
    "matchExpressions": [
      {"key": "tier", "operator": "In", "values": ["a", "b"]},
      {"key": "canary", "operator": "DoesNotExist"}]}}) == (
        "app=x,tier in (a,b),!canary")

def test_explain_from_a_deployment_runs_on_its_pods_node():
  k = shop()
  out, err = io.StringIO(), io.StringIO()
  rc = cli.main(["explain", "--from", "deploy/shop/client", "--to", "svc",
                 "shop/web:80/tcp"], out=out, err=err, kube=k)
  assert rc == 1
  (_ns, p, argv, _c) = k.execs[0]
  assert p == "f-b"
  assert argv[2:5] == ["--from", "pod", "shop/client-7f9-b"]
  assert err.getvalue() == ("# --from deployment shop/client: pod "
                            "shop/client-7f9-b\n")

def test_a_workload_without_pods_or_missing_is_refused():
  k = shop()
  k.put(deployment("shop", "idle", {"app": "idle"}))
  for name, why in (("idle", "deployment shop/idle has no running pod"),
                    ("gone", "no deployment shop/gone")):
    out, err = io.StringIO(), io.StringIO()
    rc = cli.main(["explain", "--from", "deploy", f"shop/{name}", "--to",
                   "10.0.0.1:80/tcp"], out=out, err=err, kube=k)
    assert rc == 2 and why in err.getvalue()
    assert not k.execs
