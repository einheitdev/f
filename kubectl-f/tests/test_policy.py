"""`kubectl f policy test` and `kubectl f simulate`."""

import io
import json
import pathlib
import subprocess
import sys

import pytest

from kubectl_f import cli
from kubectl_f import kube
from kubectl_f import policy

from fakes import FakeKube, f_pod, node

REPO = pathlib.Path(__file__).resolve().parents[2]

POLICY = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
  "metadata": {"name": "no-smtp"},
  "spec": {
    "podSelector": {},
    "policy": "endpoints pods\n@tc_ingress(pods)\n"
              "drop if pkt.proto == tcp and pkt.dst_port == 25\n",
    "tests": [{
      "name": "smtp", "hook": "tc_ingress",
      "test_packet": {"builder": 'tcp(src_ip="10.244.1.5", '
                                 'dst_ip="192.0.2.1", dst_port=25)'},
      "expected": {"bpf_action": "drop"}}]}}

def _args(*argv):
  return cli.build_parser().parse_args(["policy", "test", *argv])

@pytest.fixture
def agent_importable():
  """f_agent and fwl from this tree, as the .deb and image install
  them beside kubectl-f."""
  sys.path.insert(0, str(REPO / "fwl"))
  sys.path.insert(0, str(REPO / "agent"))
  yield
  sys.path.remove(str(REPO / "agent"))
  sys.path.remove(str(REPO / "fwl"))

def test_the_check_runs_in_process_beside_f_agent(tmp_path,
                                                  agent_importable):
  del agent_importable
  f = tmp_path / "p.json"
  f.write_text(json.dumps(POLICY))
  out, err = io.StringIO(), io.StringIO()
  assert policy.run(_args(str(f), "--no-bpf"), out, err) == 0
  assert "PASS  FirewallPolicy no-smtp" in out.getvalue()
  bad = json.loads(json.dumps(POLICY))
  bad["spec"]["tests"][0]["expected"]["bpf_action"] = "allow"
  f.write_text(json.dumps(bad))
  out = io.StringIO()
  assert cli.main(["policy", "test", str(f), "--no-bpf"], out=out,
                  err=io.StringIO()) == 1
  assert "FAIL  FirewallPolicy no-smtp" in out.getvalue()

def test_without_f_agent_it_runs_the_compiler_image(tmp_path):
  f = tmp_path / "p.json"
  f.write_text(json.dumps(POLICY))
  ran = []

  def runner(argv, input, **kw):
    del kw
    ran.append((argv, input))
    return subprocess.CompletedProcess(argv, 1, "FAIL ...\n", "")
  out, err = io.StringIO(), io.StringIO()
  rc = policy.run(_args(str(f), "--json"), out, err, runner=runner,
                  which=lambda e: "/usr/bin/podman" if e == "podman"
                  else None, in_process=lambda: None)
  assert rc == 1 and out.getvalue() == "FAIL ...\n"
  argv, text = ran[0]
  assert argv == ["podman", "run", "--rm", "-i", "--network", "none",
                  "--entrypoint", "f-agent", policy.default_image(),
                  "firewall", "test", "-", "--json"]
  assert json.loads(text)["metadata"]["name"] == "no-smtp"
  # Said once, before the engine's own output (a pull is slow).
  said = err.getvalue().splitlines()
  assert said[0] == (f"kubectl f policy test: checking in "
                     f"{policy.default_image()} with podman (it pulls the "
                     "image first if it is not here)")

def test_an_image_named_is_used_even_beside_f_agent(tmp_path):
  f = tmp_path / "p.json"
  f.write_text("{}")
  ran = []
  rc = policy.run(
    _args(str(f), "--image", "f-compiler:dev", "--engine", "docker"),
    io.StringIO(), io.StringIO(),
    runner=lambda argv, **kw: ran.append(argv) or
    subprocess.CompletedProcess(argv, 0, "", ""),
    in_process=lambda: pytest.fail("not in process"))
  assert rc == 0 and ran[0][0] == "docker" and "f-compiler:dev" in ran[0]

def test_a_development_builds_image_is_said_to_be_missing(tmp_path,
                                                          monkeypatch):
  monkeypatch.setattr(policy, "__version__", "0.13.0-dev")
  f = tmp_path / "p.json"
  f.write_text("{}")
  err = io.StringIO()
  policy.run(_args(str(f), "--engine", "docker"), io.StringIO(), err,
             runner=lambda argv, **kw: subprocess.CompletedProcess(
               argv, 0, "", ""), in_process=lambda: None)
  assert "this kubectl-f is a development build" in err.getvalue()

def test_no_engine_and_no_f_agent_is_said(tmp_path):
  err = io.StringIO()
  assert policy.run(_args(str(tmp_path / "p.json")), io.StringIO(), err,
                    which=lambda e: None, in_process=lambda: None) == 2
  assert "neither docker nor podman" in err.getvalue()
  err = io.StringIO()
  assert policy.run(_args(str(tmp_path / "absent")), io.StringIO(), err,
                    which=lambda e: "/usr/bin/docker",
                    in_process=lambda: None) == 2

def _cluster():
  return FakeKube([node("a"), f_pod("a"),
                   {"apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "fe", "namespace": "web"},
                    "spec": {"nodeName": "a"},
                    "status": {"podIP": "10.244.0.5"}}],
                  on_exec=lambda ns, p, argv, c: kube.Result(1, "x\n", ""))

def test_simulate_sends_the_proposed_files_to_the_sources_agent(tmp_path):
  a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
  a.write_text("kind: FirewallPolicy\n")
  b.write_text("kind: FirewallPolicy\nmetadata: {name: b}\n")
  k = _cluster()
  out = io.StringIO()
  rc = cli.main(["simulate", "--from", "pod", "web/fe", "--to",
                 "192.0.2.1:25/tcp", "--policy", str(a),
                 f"--policy={b}", "--json"], out=out, err=io.StringIO(),
                kube=k)
  assert rc == 1
  ns, pod, argv, container = k.execs[0]
  assert (ns, pod, container) == ("kube-system", "f-a", "agent")
  assert argv == ["f-agent", "simulate", "--from", "pod", "web/fe", "--to",
                  "192.0.2.1:25/tcp", "--json", "--policy", "-"]
  assert k.stdins[0] == (a.read_text() + "\n---\n" + b.read_text())
  assert out.getvalue() == "x\n"

def test_simulate_without_files_and_with_a_missing_one(tmp_path):
  k = _cluster()
  cli.main(["simulate", "--from", "pod", "web/fe", "--to",
            "192.0.2.1:25/tcp", "--without", "x"], out=io.StringIO(),
           err=io.StringIO(), kube=k)
  assert k.stdins[0] is None
  assert k.execs[0][2][1:] == ["simulate", "--from", "pod", "web/fe",
                               "--to", "192.0.2.1:25/tcp", "--without", "x"]
  err = io.StringIO()
  assert cli.main(["simulate", "--from", "pod", "web/fe", "--to", "x",
                   "--policy", str(tmp_path / "absent")],
                  out=io.StringIO(), err=err, kube=k) == 2
  assert "kubectl f simulate" in err.getvalue()
