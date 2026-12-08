"""deploy/logrotate/f, the rules /etc/logrotate.d/f is made from.

logrotate itself reads them in debug mode (`logrotate -d`, nothing is
rotated) when it is here ($LOGROTATE, or on PATH); without it the
rules' shape is still held: the directory fd may write, the size and
age limits, gzip, and copytruncate for writers that keep the file open.
"""

import os
import pathlib
import shutil
import subprocess

import pytest

RULES = pathlib.Path(__file__).resolve().parents[2] / "deploy" / \
    "logrotate" / "f"

def directives():
  """The directives of the one block, in order."""
  body = RULES.read_text().split("{", 1)[1].split("}", 1)[0]
  return [line.split()[0] for line in body.splitlines()
          if line.strip() and not line.strip().startswith("#")]

def test_it_rotates_what_fd_may_write():
  head = [line for line in RULES.read_text().splitlines()
          if line and not line.startswith("#")][0]
  assert head.startswith("/var/log/f/*.log {")

def test_size_age_compression_and_no_lost_lines():
  d = directives()
  for word in ("size", "rotate", "maxage", "compress", "copytruncate",
               "missingok", "notifempty"):
    assert word in d, word
  # A writer that keeps its file open writes into a renamed one with
  # `create`: never that.
  assert "create" not in d

def logrotate():
  return os.environ.get("LOGROTATE") or shutil.which("logrotate")

@pytest.mark.skipif(logrotate() is None, reason="no logrotate")
def test_logrotate_reads_the_rules(tmp_path):
  # As the box has it: 0644 (logrotate ignores a file others may write).
  rules = tmp_path / "f"
  shutil.copy(RULES, rules)
  rules.chmod(0o644)
  state = tmp_path / "state"
  done = subprocess.run([logrotate(), "-d", "-s", str(state), str(rules)],
                        capture_output=True, text=True, check=False)
  said = done.stdout + done.stderr
  assert done.returncode == 0, said
  assert "error:" not in said.lower(), said
  assert "/var/log/f/*.log" in said and "Handling 1 logs" in said, said
