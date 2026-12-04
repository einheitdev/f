"""kind_masq.py's internet container: one per cluster."""

import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_masq  # noqa: E402

def test_each_cluster_has_its_own_internet():
  # release_check.py runs `masq` and `masq-ds` at once: the first to end
  # removed the other's container when both used one fixed name.
  a = kind_masq.internet_name("rel-masq")
  b = kind_masq.internet_name("rel-masq-ds")
  assert a != b
  assert a.startswith("rel-masq") and b.startswith("rel-masq-ds")

def test_outside_asks_the_cluster_s_container(monkeypatch):
  seen = []

  def fake_run(argv, **_):
    seen.append(argv)
    return subprocess.CompletedProcess(argv, 0, stdout="ok\n")

  monkeypatch.setattr(kind_masq, "INTERNET",
                      kind_masq.internet_name("rel-masq-ds"))
  monkeypatch.setattr(kind_masq.subprocess, "run", fake_run)
  assert kind_masq.outside("docker", "http://10.0.0.1/") == "ok"
  assert seen[0][:3] == ["docker", "exec", "rel-masq-ds-internet"]
