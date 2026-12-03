"""conformance: the suites' command line and a run, end to end over a
fake ginkgo. tests/e2e/test_kind_conformance.py covers the selection
and the report parsing through the kind harness that shares them."""

import io
import json

from kubectl_f import conformance

JUNIT = """<testsuites><testsuite>
<testcase name="[It] [sig-network] Services should serve a basic endpoint
 from pods [Conformance]"/>
<testcase name="[It] [sig-network] Netpol NetworkPolicy between server and
 client should deny ingress [Feature:NetworkPolicy]">
<failure message="timed out">x</failure></testcase>
</testsuite></testsuites>"""

def test_ginkgo_argv():
  argv = [str(a) for a in conformance.ginkgo_argv(
    "e2e.test", "ginkgo", "/k/config", "/usr/bin/kubectl", "/r", 3,
    procs=2, timeout="1h", dual_stack=True)]
  assert argv[:2] == ["ginkgo", "--procs=2"]
  assert "--kubeconfig=/k/config" in argv and "--num-nodes=3" in argv
  suites, skips = conformance.selection(True)
  assert f"--ginkgo.focus={conformance.ginkgo_focus(suites)}" in argv
  assert f"--ginkgo.skip={conformance.ginkgo_skip(skips)}" in argv

def test_run_suites_reports_and_writes_results(tmp_path):
  fetched = []

  def fetch(version, cache):
    fetched.append((version, cache))
    return "e2e.test", "ginkgo"

  def run(argv, log, env):
    report_dir = next(a for a in argv if str(a).startswith("--report-dir="))
    d = tmp_path / "work" / "report"
    assert report_dir == f"--report-dir={d}"
    (d / "junit_01.xml").write_text(JUNIT.replace("\n", ""))
    return 1
  out = io.StringIO()
  summary, rc = conformance.run_suites(
    "v1.36.4-gke.2377000", 2, "/k", "/usr/bin/kubectl", tmp_path / "work",
    {}, fetch=fetch, run=run, out=out)
  assert fetched[0][0] == "v1.36.4"
  assert rc == 1 and conformance.failed(summary)
  assert summary["Services"]["passed"] == 1
  assert summary["NetworkPolicy"]["failed"] == 1
  assert "FAIL  [sig-network] Netpol" in out.getvalue()
  doc = json.loads((tmp_path / "work" / "results.json").read_text())
  assert doc["version"] == "v1.36.4-gke.2377000"

def test_no_report_is_an_error(tmp_path):
  try:
    conformance.run_suites("v1.37.0", 1, "/k", "kubectl", tmp_path, {},
                           fetch=lambda v, c: ("e", "g"),
                           run=lambda a, log, env: 2, out=io.StringIO())
  except RuntimeError as exc:
    assert "no JUnit report" in str(exc)
  else:
    raise AssertionError("no error")

def test_run_e2e_keeps_the_transcript(tmp_path):
  class P:
    def __init__(self, argv, **kw):
      self.stdout = iter(["• ok\n", "noise\n", "Ran 2 of 9\n"])

    def wait(self):
      return 0
  out = io.StringIO()
  log = tmp_path / "e2e.log"
  assert conformance.run_e2e(["g"], log, {}, popen=P, out=out) == 0
  assert log.read_text().count("\n") == 3
  assert "noise" not in out.getvalue() and "Ran 2 of 9" in out.getvalue()

def test_server_version_of():
  assert conformance.server_version_of(
    {"serverVersion": {"gitVersion": "v1.37.0"}}) == "v1.37.0"
