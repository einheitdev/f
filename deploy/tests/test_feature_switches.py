"""The feature switches as the deploy side meets them.

`f-sysconf features --porcelain` is what `f-install verify` reads, and
`f-sysconf gate <unit>` is the ExecCondition of the two service units:
its exit code decides whether systemd starts a DHCP server. Both are
run here as the real binary, and each refusal is paired with the same
call on a box where the switch is on.
"""

import subprocess
from pathlib import Path

import pytest

from test_service_unit_derivation import find_f_sysconf

REPO = Path(__file__).resolve().parents[2]
UNITS = REPO / "deploy" / "systemd"

SERVING = """
zones:
  lan:
interfaces:
  lan0:
    mac: "52:54:00:aa:bb:01"
    address: 10.10.0.1/24
    zone: lan
services:
  dhcp:
    - zone: lan
      range: 10.10.0.100-10.10.0.200
"""

QUIET = """
addressing: external
zones:
  wan:
interfaces:
  ens5:
    zone: wan
"""
@pytest.fixture(name="binary")
def _binary():
  """The built f-sysconf; its absence is a failure, not a skip."""
  path = find_f_sysconf()
  assert path, "f-sysconf is not built; this file runs the real binary"
  return path
def _run(binary, tmp_path, features, system, *args):
  """Run f-sysconf in a scratch tree with these two documents."""
  config = tmp_path / "system.yaml"
  config.write_text(system)
  switches = tmp_path / "features.yaml"
  if features is None:
    switches.unlink(missing_ok=True)
  else:
    switches.write_text(features)
  return subprocess.run(
    [str(binary), "-c", str(config), "--features", str(switches),
     "--packaged-features", str(tmp_path / "packaged.yaml"), *args],
    capture_output=True, text=True, check=False)
def test_the_gate_lets_a_unit_start_on_an_appliance(binary, tmp_path):
  """No features file: both units may run, whatever the document says."""
  for unit in ("f-dnsmasq.service", "f-chrony.service"):
    proc = _run(binary, tmp_path, None, SERVING, "gate", unit)
    assert proc.returncode == 0, proc.stderr
def test_the_gate_skips_a_unit_whose_features_are_off(binary, tmp_path):
  """Exit 1, which systemd reads as "skip", and the reason on stderr."""
  proc = _run(binary, tmp_path, "profile: host\n", QUIET, "gate",
              "f-dnsmasq.service")
  assert proc.returncode == 1
  assert "DHCP is turned off on this box" in proc.stderr
  assert _run(binary, tmp_path, "profile: host\n", QUIET, "gate",
              "f-chrony.service").returncode == 1
  # One override turns its unit, and only its unit, back on.
  ntp_on = "profile: host\nfeatures:\n  ntp: on\n"
  assert _run(binary, tmp_path, ntp_on, QUIET, "gate",
              "f-chrony.service").returncode == 0
  assert _run(binary, tmp_path, ntp_on, QUIET, "gate",
              "f-dnsmasq.service").returncode == 1
def test_the_gate_stops_the_whole_unit_while_the_document_still_asks(
    binary, tmp_path):
  """DHCP off, DNS on: dnsmasq runs only once the DHCP block is gone."""
  dhcp_off = "features:\n  dhcp: off\n"
  still = _run(binary, tmp_path, dhcp_off, SERVING, "gate",
               "f-dnsmasq.service")
  assert still.returncode == 1
  assert "still configures" in still.stderr
  assert _run(binary, tmp_path, dhcp_off, QUIET, "gate",
              "f-dnsmasq.service").returncode == 0
def test_the_gate_fails_closed_on_a_features_file_in_error(binary,
                                                           tmp_path):
  """A typing mistake does not start a server somebody switched off."""
  proc = _run(binary, tmp_path, "features:\n  dhpc: off\n", QUIET,
              "gate", "f-dnsmasq.service")
  assert proc.returncode == 1
  assert "unknown feature 'dhpc'" in proc.stderr
def test_the_gate_never_refuses_a_unit_no_feature_owns(binary,
                                                       tmp_path):
  """fd is not a feature's unit, even with everything off."""
  proc = _run(binary, tmp_path, "profile: kubernetes\n", QUIET, "gate",
              "fd.service")
  assert proc.returncode == 0
def test_porcelain_is_one_line_per_feature_and_nothing_else(binary,
                                                            tmp_path):
  """What f-install parses: `<feature> <on|off> <origin>`."""
  proc = _run(binary, tmp_path, "profile: host\nfeatures:\n  dns: on\n",
              QUIET, "features", "--porcelain")
  assert proc.returncode == 0, proc.stderr
  rows = dict((line.split()[0], line.split()[1:])
              for line in proc.stdout.splitlines())
  assert all(len(v) == 2 for v in rows.values()), proc.stdout
  assert rows["dhcp"] == ["off", "profile"]
  assert rows["dns"] == ["on", "override"]
  assert rows["policy-edit"] == ["on", "profile"]
  none = _run(binary, tmp_path, None, QUIET, "features", "--porcelain")
  assert all(line.split()[1:] == ["on", "default"]
             for line in none.stdout.splitlines())
def test_features_names_what_the_document_configures_against_them(
    binary, tmp_path):
  """Exit 7 and FT010; the same document with DHCP on exits 0."""
  refused = _run(binary, tmp_path, "features:\n  dhcp: off\n", SERVING,
                 "features")
  assert refused.returncode == 7
  assert "FT010" in refused.stderr
  assert _run(binary, tmp_path, None, SERVING,
              "features").returncode == 0
def test_check_refuses_what_f_confd_would_refuse(binary, tmp_path):
  """`f-sysconf check` and f-confd judge one document one way."""
  assert _run(binary, tmp_path, None, SERVING, "check").returncode == 0
  refused = _run(binary, tmp_path, "features:\n  dhcp: off\n", SERVING,
                 "check")
  assert refused.returncode != 0
  assert "FT010" in refused.stderr
@pytest.mark.parametrize("unit", ["f-dnsmasq", "f-chrony"])
def test_the_units_ask_the_gate_before_anything_else(unit):
  """ExecCondition names this unit and comes before ExecStartPre."""
  text = (UNITS / f"{unit}.service").read_text()
  condition = f"ExecCondition=/usr/bin/f-sysconf gate {unit}.service"
  assert condition in text
  assert text.index(condition) < text.index("ExecStartPre=")
