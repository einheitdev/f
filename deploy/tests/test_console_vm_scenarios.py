"""The update walk's choice of versions, which must order above what
the box starts with, whether that is a development build or a release
(deploy/image/console_vm_scenarios.py)."""
import pathlib
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent /
                       "image"))
import console_vm_scenarios as scenarios  # noqa: E402
@pytest.mark.parametrize("old,expected", [
  ("0.17.0~dev-1", ("0.17.0-1", "0.17.1-1", "0.17.2-1")),
  ("0.17.0~dev-2", ("0.17.0-1", "0.17.1-1", "0.17.2-1")),
  ("0.17.0-1", ("0.17.1-1", "0.17.2-1", "0.17.3-1")),
  ("0.17.4-2", ("0.17.5-1", "0.17.6-1", "0.17.7-1")),
  ("1:0.18.0~dev-1", ("0.18.0-1", "0.18.1-1", "0.18.2-1")),
])
def test_the_walk_versions_follow_the_old_one(old, expected):
  assert scenarios.walk_versions(old) == expected
@pytest.mark.parametrize("old", ["0.17.0~dev-1", "0.17.0~dev-2",
                                 "0.17.0-1", "0.16.0-1"])
def test_each_walk_version_is_newer_to_dpkg(old):
  previous = old
  for version in scenarios.walk_versions(old):
    assert subprocess.run(["dpkg", "--compare-versions", version, "gt",
                           previous], check=False).returncode == 0
    previous = version
def test_the_set_version_is_f_firewall_s(tmp_path):
  for name in ("f-appliance_1-1_amd64.deb", "f-firewall-core_1-1_amd64.deb",
               "f-firewall_1-1_amd64.deb", "f-cli_1-1_amd64.deb"):
    (tmp_path / name).write_text("")
  assert scenarios.meta_package(tmp_path).name == "f-firewall_1-1_amd64.deb"
  one = tmp_path / "f-firewall_0.16.0-1_amd64.deb"
  assert scenarios.meta_package(one) == one
