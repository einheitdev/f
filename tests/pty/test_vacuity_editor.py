"""Tests of the editor sweep's own verdicts (vacuity_editor.py).

  python3 -m pytest tests/pty/test_vacuity_editor.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import vacuity_editor as v  # noqa: E402  pylint: disable=wrong-import-position

OUT = """== first_case
  PASS  one
== the_case
  PASS  a
  FAIL  b
== last_case
  PASS  c
"""

def test_a_failed_check_in_the_case_is_red():
  """A FAIL in the named case's block makes it red."""
  green, detail = v.case_verdict(OUT, "the_case")
  assert green is False
  assert "FAIL  b" in detail
  assert "PASS  c" not in detail

def test_a_case_whose_checks_pass_is_green():
  """Only the named block counts, not the suite's other FAILs."""
  assert v.case_verdict(OUT, "last_case")[0] is True

def test_a_case_that_never_ran_is_unrunnable_not_green():
  """A suite that skipped itself (no admin role) answered nothing."""
  skipped = ("f-editor: skipped. These cases drive verbs that need the "
             "admin role\n")
  green, detail = v.case_verdict(skipped, "the_case")
  assert green is None
  assert "did not run" in detail

def test_an_admin_runs_the_suite_here():
  """With the role, the suite runs as this process."""
  argv = v.pty_argv("/s/suite.py", "/b/einheit-f", True)
  assert argv == [sys.executable, "/s/suite.py", "/b/einheit-f"]

def test_without_the_role_the_suite_runs_as_root_in_a_container():
  """Without it, in editor_box's image, with no network, read-only."""
  argv = v.pty_argv("/s/suite.py", "/b/einheit-f", False)
  assert argv[:3] == ["docker", "run", "--rm"]
  assert argv[argv.index("--network") + 1] == "none"
  assert f"{v.WS}:{v.WS}:ro" in argv
  assert f"F_CLI_DIR={v.CLI}" in argv
  assert "host" not in argv
  assert argv[-3:] == ["python3", "/s/suite.py", "/b/einheit-f"]
