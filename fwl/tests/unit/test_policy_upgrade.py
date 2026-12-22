"""The upgrade's rewrite of 0.17.0's management lines (`policy_upgrade`).

0.17.0's firstboot wrote a gateway LAN's management rules by port alone
above its `masquerade`, which took every connection of the LAN to 22
and 443 past it. On the way to 0.18, `fwl upgrade-policy` (run by
`fd.service` before `fwd` starts, and by `f-update` once an update is
confirmed) rewrites exactly those lines for the box's own addresses and
nothing else. These tests hold it to the policy 0.17.0 wrote, verbatim
(`data/firstboot_0170_gateway.fw`), and to every line it must leave.
"""
import json
import os
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from fwl import analyzer, cli, parser, policy_upgrade, policydir

DATA = Path(__file__).resolve().parent / "data"
FIXTURE = DATA / "firstboot_0170_gateway.fw"
OLD22 = "allow if pkt.proto == tcp and pkt.dst_port == 22"
OLD443 = "allow if pkt.proto == tcp and pkt.dst_port == 443"
NEW22 = "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22"
NEW443 = "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443"
NO_STATE = Path("/nonexistent/state.json")

def _gateway(*lan: str, nat: str = "masquerade") -> str:
  """A gateway with `lan` as the LAN block's rules above `nat`."""
  return ("zone wan = [wan0]\nzone lan = [lan0]\n\n"
          "@xdp(wan)\nallow if conntrack(pkt).state in [established, "
          "related]\ndefault drop\n\n"
          "@xdp(lan)\n" + "".join(f"{r}\n" for r in lan)
          + f"{nat}\nredirect to wan\ndefault drop\n")

def _bypass_warnings(text: str) -> list[int]:
  program = analyzer.analyze(parser.parse(text))
  return [w.span.line for w in program.warnings
          if "names no destination" in w.message]

class TestTheText:
  def test_the_0170_gateway_has_its_two_lines_rewritten(self):
    old = FIXTURE.read_text()
    new, changes = policy_upgrade.rewrite_text(old, "rules.fw")
    lines = old.splitlines()
    at22, at443 = lines.index(OLD22), lines.index(OLD443)
    assert [(c.line, c.old, c.new) for c in changes] == [
      (at22 + 1, OLD22, NEW22), (at443 + 1, OLD443, NEW443)]
    want = list(lines)
    want[at22], want[at443] = NEW22, NEW443
    # Every other byte as it was, the final newline too.
    assert new == "\n".join(want) + "\n"

  def test_the_rewritten_gateway_compiles_and_is_not_warned_of(self):
    new, _ = policy_upgrade.rewrite_text(FIXTURE.read_text())
    assert _bypass_warnings(FIXTURE.read_text()) != []
    assert _bypass_warnings(new) == []
    assert policy_upgrade.compiles(new) is None

  @pytest.mark.parametrize("line", [
    "allow if pkt.proto == tcp and pkt.dst_port == 2255",
    "allow if pkt.proto == tcp and pkt.dst_port == 22  # mine",
    "  allow if pkt.proto == tcp and pkt.dst_port == 22",
    "allow if pkt.proto == tcp and pkt.dst_port == 443 ",
    "allow if pkt.proto == tcp and pkt.dst_port == 8443",
    "allow if pkt.proto == tcp and pkt.dst_port in [22, 443]",
    "allow if pkt.dst_port == 22 and pkt.proto == tcp",
    "# allow if pkt.proto == tcp and pkt.dst_port == 22",
  ])
  def test_a_line_anybody_changed_is_left_alone(self, line):
    text = _gateway(line)
    assert policy_upgrade.rewrite_text(text) == (text, [])

  def test_a_block_with_no_masquerade_is_left_alone(self):
    """A box with no uplink admits its management ports by port, and
    that is right: nothing it allows is forwarded untranslated."""
    text = ("zone mgmt = [p0]\n@xdp(mgmt)\n" + OLD22 + "\n" + OLD443
            + "\nallow if pkt.proto == icmp\ndefault drop\n")
    assert policy_upgrade.rewrite_text(text) == (text, [])

  def test_the_uplinks_named_ports_are_left_alone(self):
    """`uplink_management_ports: [22]`: the uplink's block has no
    masquerade, and its rule is for the world to reach the box."""
    text = ("zone wan = [wan0]\nzone lan = [lan0]\n@xdp(wan)\n" + OLD22
            + "\ndefault drop\n@xdp(lan)\nmasquerade\nredirect to wan\n")
    assert policy_upgrade.rewrite_text(text) == (text, [])

  def test_a_line_below_the_masquerade_is_left_alone(self):
    text = _gateway("allow if pkt.proto == udp and pkt.dst_port == 67",
                    nat="masquerade\n" + OLD22)
    assert policy_upgrade.rewrite_text(text) == (text, [])

  def test_another_blocks_masquerade_does_not_count(self):
    text = ("zone a = [a0]\nzone b = [b0]\n@xdp(a)\n" + OLD22
            + "\ndefault drop\n@xdp(b)\nmasquerade\nredirect to a\n")
    assert policy_upgrade.rewrite_text(text) == (text, [])

  def test_a_tc_block_is_left_alone(self):
    text = ("endpoints pods\n@tc_ingress(pods)\n" + OLD22
            + "\nmasquerade\n")
    assert policy_upgrade.rewrite_text(text) == (text, [])

  def test_crlf_line_endings_are_kept(self):
    text = _gateway(OLD22).replace("\n", "\r\n")
    new, changes = policy_upgrade.rewrite_text(text)
    assert len(changes) == 1
    assert new == text.replace(OLD22, NEW22)

  def test_what_0180_writes_is_not_touched(self):
    text = _gateway("allow if pkt.to_box", NEW22, NEW443)
    assert policy_upgrade.rewrite_text(text) == (text, [])

class TestTheFile:
  def _file(self, tmp_path, text=None, mode=0o640) -> Path:
    path = tmp_path / "rules.fw"
    path.write_text(FIXTURE.read_text() if text is None else text)
    os.chmod(path, mode)
    return path

  def test_rewritten_with_a_copy_of_what_it_was(self, tmp_path):
    path = self._file(tmp_path)
    old = path.read_text()
    result = policy_upgrade.upgrade(path)
    assert not result.refused
    assert [c.new for c in result.changes] == [NEW22, NEW443]
    assert path.read_text() == old.replace(f"{OLD22}\n", f"{NEW22}\n") \
      .replace(f"{OLD443}\n", f"{NEW443}\n")
    backup = tmp_path / "rules.fw.before-0.18"
    assert backup.read_text() == old
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert stat.S_IMODE(backup.stat().st_mode) == 0o640
    # Nothing else in the directory: the temporary file is gone.
    assert sorted(p.name for p in tmp_path.iterdir()) == [
      "rules.fw", "rules.fw.before-0.18"]

  def test_each_change_is_said_in_one_line(self, tmp_path):
    path = self._file(tmp_path)
    lines = FIXTURE.read_text().splitlines()
    result = policy_upgrade.upgrade(path)
    assert result.said[0] == (
      f"{path}:{lines.index(OLD22) + 1}: rewritten for the box's own "
      f"addresses: `{OLD22}` -> `{NEW22}` (as it was: "
      f"{path}.before-0.18)")
    assert result.said[1].startswith(f"{path}:{lines.index(OLD443) + 1}: ")
    assert len(result.said) == 3
    assert "\n" not in "".join(result.said)
    assert "next reload" in result.said[2]

  def test_a_second_run_does_nothing(self, tmp_path):
    path = self._file(tmp_path)
    policy_upgrade.upgrade(path)
    after = path.read_bytes()
    mtime = path.stat().st_mtime_ns
    result = policy_upgrade.upgrade(path)
    assert (result.changes, result.said, result.refused) == ([], [], False)
    assert path.read_bytes() == after
    assert path.stat().st_mtime_ns == mtime

  def test_an_earlier_copy_is_kept(self, tmp_path):
    path = self._file(tmp_path)
    (tmp_path / "rules.fw.before-0.18").write_text("the first one\n")
    policy_upgrade.upgrade(path)
    assert (tmp_path / "rules.fw.before-0.18").read_text() == \
      "the first one\n"

  def test_a_policy_that_does_not_compile_is_left_alone(self, tmp_path):
    """Here it did not compile before either: a rule by name above the
    management lines, with the masquerade after it."""
    text = _gateway(
      'drop if pkt.dst_port == 443 and tls.sni ends_with ".example"',
      OLD22, OLD443)
    path = self._file(tmp_path, text)
    result = policy_upgrade.upgrade(path)
    assert result.refused and result.changes == []
    assert path.read_text() == text
    assert not (tmp_path / "rules.fw.before-0.18").exists()
    assert len(result.said) == 1
    assert "does not compile" in result.said[0]
    assert "nothing changed" in result.said[0]

  def test_a_rewrite_that_would_not_compile_is_not_made(
      self, tmp_path, monkeypatch):
    path = self._file(tmp_path)
    old = path.read_text()
    seen = []

    def refuse(what):
      seen.append(what)
      return "error: 76:1: no"
    monkeypatch.setattr(policy_upgrade, "compiles", refuse)
    result = policy_upgrade.upgrade(path)
    assert result.refused and path.read_text() == old
    # What was compiled is the rewritten text, not the old one.
    assert NEW22 in seen[0] and OLD22 not in seen[0].splitlines()
    assert "(error: 76:1: no)" in result.said[0]

  def test_a_failed_write_leaves_the_file_and_no_temporary(
      self, tmp_path, monkeypatch):
    path = self._file(tmp_path)
    old = path.read_text()

    def no(*_):
      raise OSError(30, "Read-only file system")
    monkeypatch.setattr(policy_upgrade.os, "replace", no)
    result = policy_upgrade.upgrade(path)
    assert result.refused and result.changes == []
    assert path.read_text() == old
    assert "Read-only file system" in result.said[0]
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".")]

  def test_nothing_to_do_says_nothing(self, tmp_path):
    path = self._file(tmp_path, _gateway("allow if pkt.to_box", NEW443))
    result = policy_upgrade.upgrade(path)
    assert (result.changes, result.said, result.refused) == ([], [], False)
    assert not (tmp_path / "rules.fw.before-0.18").exists()

  def test_no_policy_is_nothing_to_do(self, tmp_path):
    result = policy_upgrade.upgrade(tmp_path / "missing.fw")
    assert (result.changes, result.said, result.refused) == ([], [], False)

class TestTheDirectory:
  def test_a_split_policy_has_its_zone_file_rewritten(self, tmp_path):
    """The appliance image's policy is a directory, `fwl split` of the
    file firstboot rendered (`main.fw` and a file per zone)."""
    d = tmp_path / "policy"
    policydir.write_dir(d, policydir.split(FIXTURE.read_text()))
    before = {p: (d / p).read_text() for p in policydir.read_dir(d)}
    result = policy_upgrade.upgrade(d)
    assert not result.refused
    changed = {c.file for c in result.changes}
    assert len(changed) == 1
    (name,) = changed
    for p, text in before.items():
      if p == name:
        assert (d / p).read_text() == text.replace(
          f"{OLD22}\n", f"{NEW22}\n").replace(f"{OLD443}\n", f"{NEW443}\n")
        assert Path(f"{d / p}.before-0.18").read_text() == text
      else:
        assert (d / p).read_text() == text
    # The copy beside it is not a policy file: the directory still
    # compiles, and to the rewritten policy.
    assembled = policydir.assemble_dir(d)
    assert NEW22 in assembled.text
    assert policy_upgrade.compiles(policydir.read_dir(d)) is None
    assert result.said[0].startswith(f"{d / name}:")

class TestTheRun:
  def _box(self, tmp_path, pending=None):
    policy = tmp_path / "rules.fw"
    policy.write_text(FIXTURE.read_text())
    config = tmp_path / "fd.yaml"
    config.write_text(f"socket: x\nwatch:\n  enabled: true\n"
                      f"  source: {policy}\n")
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"phase": "idle", "pending": pending}))
    return policy, config, state

  def test_the_policy_is_the_one_fd_yaml_names(self, tmp_path):
    policy, config, state = self._box(tmp_path)
    result = policy_upgrade.run(config=config, state=state)
    assert len(result.changes) == 2
    assert NEW22 in policy.read_text()

  def test_nothing_while_an_update_waits_to_be_confirmed(self, tmp_path):
    """The updater that installed it checks that the policy is the one
    it was; `f-update confirm` runs this again."""
    policy, config, state = self._box(tmp_path, pending={"to": "0.18.0"})
    result = policy_upgrade.run(config=config, state=state)
    assert result.changes == [] and not result.refused
    assert policy.read_text() == FIXTURE.read_text()
    assert result.said == [
      f"{policy}: 0.17.0's management lines are rewritten once the update "
      f"that waits to be confirmed is"]

  def test_a_pending_update_with_nothing_to_rewrite_says_nothing(
      self, tmp_path):
    policy, config, state = self._box(tmp_path, pending={"to": "0.18.0"})
    policy.write_text(_gateway(NEW22))
    assert policy_upgrade.run(config=config, state=state).said == []

  def test_an_fd_yaml_that_names_no_source_is_nothing(self, tmp_path):
    config = tmp_path / "fd.yaml"
    config.write_text("socket: x\n")
    assert policy_upgrade.run(config=config, state=NO_STATE).said == []
    assert policy_upgrade.run(config=tmp_path / "none.yaml",
                              state=NO_STATE).said == []

class TestTheCommand:
  def test_it_says_each_change_and_exits_0(self, tmp_path):
    path = tmp_path / "rules.fw"
    path.write_text(FIXTURE.read_text())
    res = CliRunner().invoke(cli.main, [
      "upgrade-policy", "--source", str(path),
      "--update-state", str(NO_STATE)])
    assert res.exit_code == 0, res.output
    assert res.output.count("rewritten for the box's own addresses") == 2
    again = CliRunner().invoke(cli.main, [
      "upgrade-policy", "--source", str(path),
      "--update-state", str(NO_STATE)])
    assert (again.exit_code, again.output) == (0, "")

  def test_a_refusal_exits_1(self, tmp_path):
    path = tmp_path / "rules.fw"
    path.write_text(_gateway(
      'drop if pkt.dst_port == 443 and tls.sni ends_with ".example"',
      OLD22))
    res = CliRunner().invoke(cli.main, [
      "upgrade-policy", "--source", str(path),
      "--update-state", str(NO_STATE)])
    assert res.exit_code == 1
    assert "does not compile" in res.output

  def test_fd_service_runs_it_before_fwd(self):
    unit = (Path(__file__).resolve().parents[3] / "deploy" / "systemd"
            / "fd.service").read_text()
    pre = [ln for ln in unit.splitlines() if ln.startswith("ExecStart")]
    run = "ExecStartPre=-/usr/bin/fwl upgrade-policy --config /etc/f/fd.yaml"
    assert run in pre
    assert pre.index(run) < pre.index(
      "ExecStart=/usr/bin/fwd -c /etc/f/fd.yaml run")
