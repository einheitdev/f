"""`fwl interpret`, `fwl test --source` and `fwl --version`.

`interpret` crashed with a TypeError on any rule with a condition (it
called the interpreter's private `_eval` without its context), and
nothing covered it: only a `default drop` policy worked. `test` could
only run cases that embedded the whole policy in `source_fw:`, so a
user could not test their own `rules.fw`.
"""
from pathlib import Path

from click.testing import CliRunner

from fwl import cli, runner

POLICY = """\
zone lan = [eth0]

@xdp(lan)
allow if conntrack(pkt).state in [established, related]
allow if pkt.proto == tcp and pkt.dst_port == 22
default drop
"""

SSH = """\
name: ssh from the LAN is admitted
ingress_zone: lan
test_packet:
  builder: tcp(src_ip="192.0.2.10", dst_ip="192.0.2.1", src_port=40000, \
dst_port=22, syn=true)
expected:
  bpf_action: {verdict}
"""

TELNET = """\
name: telnet is dropped
ingress_zone: lan
test_packet:
  builder: tcp(src_ip="192.0.2.10", dst_ip="192.0.2.1", src_port=40000, \
dst_port=23, syn=true)
expected:
  bpf_action: drop
"""

def _files(tmp_path: Path, ssh_verdict="allow") -> tuple[Path, Path]:
  """The policy and a directory of two cases that embed no policy."""
  policy = tmp_path / "rules.fw"
  policy.write_text(POLICY)
  tests = tmp_path / "tests"
  tests.mkdir()
  (tests / "ssh.pkt").write_text(SSH.format(verdict=ssh_verdict))
  (tests / "telnet.pkt").write_text(TELNET)
  return policy, tests

def _invoke(*args):
  return CliRunner().invoke(cli.main, [str(a) for a in args])

def test_interpret_names_the_conditional_rule(tmp_path):
  policy, tests = _files(tmp_path)
  result = _invoke("interpret", policy, tests / "ssh.pkt")
  assert result.exit_code == 0, result.output
  assert result.exception is None
  assert result.output.strip() == (
    "XDP_PASS (zone lan, rule 1 at line 5: allow)")

def test_interpret_names_the_default(tmp_path):
  policy, tests = _files(tmp_path)
  result = _invoke("interpret", policy, tests / "telnet.pkt")
  assert result.exit_code == 0, result.output
  assert result.output.strip() == (
    "XDP_DROP (zone lan, default drop at line 6)")

def test_interpret_prefers_the_named_source(tmp_path):
  """SOURCE is the policy, even over a case's own `source_fw:`."""
  policy, tests = _files(tmp_path)
  case = tests / "own.pkt"
  case.write_text("source_fw: |\n  @xdp(lan)\n  default allow\n"
                  + TELNET.replace("ingress_zone: lan\n", ""))
  result = _invoke("interpret", policy, case)
  assert result.exit_code == 0, result.output
  assert result.output.startswith("XDP_DROP")

def test_test_runs_cases_against_the_named_source(tmp_path):
  policy, tests = _files(tmp_path)
  result = _invoke("test", "--source", policy, tests)
  assert result.exit_code == 0, result.output
  assert "2/2 cases passed" in result.output

def test_test_fails_a_wrong_expectation(tmp_path):
  policy, tests = _files(tmp_path, ssh_verdict="drop")
  result = _invoke("test", "--source", policy, tests)
  assert result.exit_code == 1
  assert "expected drop, got allow" in result.output
  # The spec oracle says what its pass means rather than looking like
  # a vote for the wrong expectation.
  assert runner.SPEC_PASS_NOTE in result.output

def test_test_takes_one_file(tmp_path):
  policy, tests = _files(tmp_path)
  result = _invoke("test", "--source", policy, tests / "ssh.pkt")
  assert result.exit_code == 0, result.output
  assert "1/1 cases passed" in result.output

def test_a_case_without_a_policy_says_how_to_give_one(tmp_path):
  _, tests = _files(tmp_path)
  result = _invoke("test", tests)
  assert result.exit_code == 1
  assert "--source" in result.output
  assert "'source_fw'" not in result.output

def test_a_broken_source_is_one_error(tmp_path):
  policy, tests = _files(tmp_path)
  policy.write_text("@xdp(lan)\nallow if pkt.dport == 22\n")
  result = _invoke("test", "--source", policy, tests)
  assert result.exit_code == 1
  assert "`pkt.dport` is not a field" in result.output

def test_an_empty_directory_is_an_error(tmp_path):
  policy, _ = _files(tmp_path)
  empty = tmp_path / "empty"
  empty.mkdir()
  result = _invoke("test", "--source", policy, empty)
  assert result.exit_code == 1
  assert "no .pkt cases" in result.output

def test_version_option_and_subcommand_agree():
  option = _invoke("--version")
  sub = _invoke("version")
  assert option.exit_code == 0 and sub.exit_code == 0
  assert option.output == sub.output
