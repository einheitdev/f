"""The update walk's choice of versions, which must order above what
the box starts with, whether that is a development build or a release
(deploy/image/console_vm_scenarios.py)."""
import json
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
def test_xdp_modes_reads_each_ports_attachment():
  links = (
    "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
    "2: enp0s2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 xdp qdisc "
    "fq_codel state UP\\    prog/xdp id 250 name fwl_prog\n"
    "3: enp0s3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 xdpgeneric "
    "qdisc fq_codel state UP\\    prog/xdp id 252 name fwl_prog\n"
    "4: veth0@if5: <BROADCAST,UP> mtu 1500 xdpmulti qdisc noqueue\n")
  assert scenarios.xdp_modes(links) == {
    "enp0s2": "xdp", "enp0s3": "xdpgeneric", "veth0": "xdpmulti"}
  assert scenarios.xdp_modes(links.splitlines()[0]) == {}
def test_the_trip_guard_daemon_counts_each_start(tmp_path):
  import update_test_repo as utr  # pylint: disable=import-outside-toplevel
  (tmp_path / "v-2").mkdir()
  (tmp_path / "current").symlink_to("v-2")
  daemon = tmp_path / "fwd"
  daemon.write_text(utr.TRIP_GUARD_FD)
  env = {"F_WALK_COMPILED": str(tmp_path), "PATH": "/usr/bin:/bin"}
  record = tmp_path / ".load-attempt.json"
  # fd.service's other steps do nothing.
  for sub in ("reclaim-xdp", "close-forwarding"):
    ran = subprocess.run([sys.executable, daemon, "-c", "x", sub],
                         env=env, check=False)
    assert ran.returncode == 0 and not record.exists()
  for n in (1, 2):
    ran = subprocess.run([sys.executable, daemon, "-c", "x", "run"],
                         env=env, check=False, capture_output=True)
    assert ran.returncode == 1
    rec = json.loads(record.read_text())
    assert rec["version"] == "v-2" and rec["attempts"] == n
