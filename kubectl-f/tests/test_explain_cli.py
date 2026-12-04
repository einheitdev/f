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
