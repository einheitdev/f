"""Behavioural tests for the once-per-device provisioner.

firstboot runs exactly once on a real board, which means the only way
it gets exercised more than once is here. Every test drives the real
`Firstboot` against a temporary root, a fake `/sys/class/net` and a
recording command runner, and asserts on the artifacts it produced —
the system.yaml, the policy source, the bundle symlink and the set of
units it asked systemd to start. A stub that printed the right things
and wrote nothing would fail all of them.
"""

import datetime
import json
import subprocess
import sys
from pathlib import Path
import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "firstboot"))
# fwl's own split, which `fwl split` on a box is.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "fwl"))
from fwl import policydir  # noqa: E402
from conftest import render_units_stdout  # noqa: E402
import firstboot  # noqa: E402
from firstboot import Firstboot, Outcome  # noqa: E402

WHEN = datetime.datetime(2026, 8, 15, 9, 30, 0)


def policy_text(root):
  """The policy firstboot wrote, as the compiler reads it: the one
  file, or the policy directory's files put together."""
  directory = root / "etc/f/policy"
  if directory.is_dir():
    return policydir.assemble_dir(directory).text
  return (root / "etc/f/rules.fw").read_text()
class FakeRunner:
  """Records every command and answers from a scripted table.

  Anything not in the table succeeds silently, so a test only has to
  describe the commands it cares about.
  """

  def __init__(self, failures=None, outputs=None, unit_states=None):
    """Build a runner.

    Args:
      failures: {first-two-argv-words: (returncode, stderr)}.
      outputs: {first-two-argv-words: stdout}.
      unit_states: {unit: (ActiveState, SubState, NRestarts)}. Units
        not named here answer active/running/0, so a test only
        describes the service it is about.
    """
    self.calls = []
    self.failures = failures or {}
    self.outputs = outputs or {}
    self.unit_states = unit_states or {}

  def __call__(self, argv, **kwargs):
    """Run one command."""
    self.calls.append(list(argv))
    if Path(argv[0]).name == "fwl" and argv[1:2] == ["split"]:
      # The split is fwl's own, so the files are the ones a box gets.
      key = " ".join(["fwl"] + list(argv[1:3]))
      if key in self.failures:
        rc, err = self.failures[key]
        return subprocess.CompletedProcess(argv, rc, "", err)
      files = policydir.split(Path(argv[2]).read_text(encoding="utf-8"))
      policydir.write_dir(Path(argv[3]), files)
      return subprocess.CompletedProcess(argv, 0, "", "")
    if (Path(argv[0]).name == "f-sysconf" and
        argv[-2:] == ["render", "units"]):
      # firstboot asks f-sysconf which service units the model
      # implies rather than keeping its own table. This answers from
      # the same file the real binary would read; that the two agree
      # is `test_service_unit_derivation.py`.
      model = {}
      if len(argv) > 2 and Path(argv[2]).exists():
        model = yaml.safe_load(
          Path(argv[2]).read_text(encoding="utf-8")) or {}
      return subprocess.CompletedProcess(
        argv, 0, render_units_stdout(model), "")
    if argv[:2] == ["systemctl", "show"]:
      active, sub, restarts = self.unit_states.get(
        argv[2], ("active", "running", "0"))
      return subprocess.CompletedProcess(
        argv, 0,
        f"ActiveState={active}\nSubState={sub}\n"
        f"NRestarts={restarts}\nResult=success\n", "")
    key = " ".join(Path(argv[0]).name.split() + list(argv[1:3]))
    rc, err = self.failures.get(key, (0, ""))
    return subprocess.CompletedProcess(
      argv, rc, self.outputs.get(key, ""), err)

  def ran(self, *words):
    """True if any recorded call contains this word sequence."""
    joined = [" ".join(c) for c in self.calls]
    return any(all(w in line for w in words) for line in joined)

  def systemctl_enabled(self):
    """Every unit passed to `systemctl enable --now`."""
    return [c[-1] for c in self.calls
            if c[:3] == ["systemctl", "enable", "--now"]]
ONE_PORT = (("enp1s0", "52:54:00:aa:bb:01", True),)


def make_box(tmp_path, ports=(("enp1s0", "52:54:00:aa:bb:01", True),
                              ("enp2s0", "52:54:00:aa:bb:02", False)),
             install_ok=True, appliance=True):
  """Build a fake appliance root ready to be provisioned.

  Args:
    tmp_path: pytest temporary directory.
    ports: (name, mac, carrier) triples to present as hardware.
    install_ok: Whether f-install reports a complete install.
    appliance: Lay down the image builder's marker, making this the
      f appliance image rather than a host the `.deb` was installed
      on. The tests in this file are about the appliance unless they
      say otherwise.

  Returns:
    The root path.
  """
  root = tmp_path / "box"
  for path in ("etc/f", "var/lib/f/compiled", "var/lib/f",
               "usr/bin", "boot", "sys/class/net"):
    (root / path).mkdir(parents=True, exist_ok=True)
  (root / "usr/share/f").mkdir(parents=True, exist_ok=True)
  (root / "usr/share/f/fd.yaml").write_text(
    "socket: ipc:///run/f/control.sock\n")
  if appliance:
    (root / "usr/share/f/appliance-image").write_text("test image\n")

  items = [{"id": "fwd", "requirement": "required", "state": "present",
            "dest": "/usr/bin/fwd", "needed_by": "fd.service"}]
  if not install_ok:
    items.append({"id": "f-confd", "requirement": "required",
                  "state": "missing",
                  "dest": "/usr/bin/f-confd",
                  "needed_by": "f-confd.service"})
  verifier = root / "usr/bin/f-install"
  verifier.write_text("#!/bin/sh\n")
  verifier.chmod(0o755)
  make_box.report = json.dumps({"verdict": "complete", "items": items})

  for name, mac, carrier in ports:
    port = root / "sys/class/net" / name
    port.mkdir(parents=True)
    (port / "device").mkdir()
    (port / "type").write_text("1\n")
    (port / "address").write_text(mac + "\n")
    (port / "carrier").write_text("1\n" if carrier else "0\n")
  # Things a firewall cannot be pinned to.
  for virtual in ("lo", "veth0"):
    (root / "sys/class/net" / virtual).mkdir(parents=True)
    (root / "sys/class/net" / virtual / "type").write_text("1\n")
    (root / "sys/class/net" / virtual / "address").write_text(
      "00:00:00:00:00:00\n")
  return root
def provisioner(root, runner, provision=None, env=None, force=False):
  """A Firstboot wired to a fake box.

  `env` defaults to empty: a provisioning run happens at the console,
  and a test that inherited the developer's SSH_CONNECTION would fail
  or pass depending on how the suite was started.
  """
  boot = Firstboot(root=root,
                   provision_file=provision,
                   run=runner,
                   sysfs_net=root / "sys/class/net",
                   now=lambda: WHEN,
                   env={} if env is None else env,
                   force=force)
  return boot
def _bundle_writer(root, objects=("mgmt.bpf.o",)):
  """A runner that also writes what `fwl compile` would write."""
  runner = FakeRunner()
  real_call = runner.__call__

  def call(argv, **kwargs):
    result = real_call(argv, **kwargs)
    if len(argv) > 3 and argv[1] == "compile":
      bundle = Path(argv[argv.index("--bundle") + 1])
      bundle.mkdir(parents=True, exist_ok=True)
      (bundle / "manifest.json").write_text("{}")
      for obj in objects:
        (bundle / obj).write_text("ELF")
    return result

  runner.__call__ = call
  return runner
class _Runner:
  """Wrapper so a FakeRunner with a patched __call__ stays callable."""

  def __init__(self, inner):
    self.inner = inner

  def __call__(self, argv, **kwargs):
    return self.inner.__call__(argv, **kwargs)

  def __getattr__(self, name):
    return getattr(self.inner, name)
def full_run(tmp_path, provision_doc=None, ports=None,
             objects=("mgmt.bpf.o",)):
  """Provision a fake box end to end and return (root, boot, runner)."""
  kwargs = {"ports": ports} if ports else {}
  root = make_box(tmp_path, **kwargs)
  runner = _Runner(_bundle_writer(root, objects))
  provision = None
  if provision_doc is not None:
    provision = root / "boot/f-provision.yaml"
    provision.write_text(yaml.safe_dump(provision_doc))
  boot = provisioner(root, runner, provision)
  boot.f_install = root / "usr/bin/f-install"
  runner.inner.outputs["f-install verify --format"] = make_box.report
  code = boot.run_all()
  return root, boot, runner, code
# -- the install gate -------------------------------------------------
def test_a_missing_binary_stops_the_run_before_anything_is_written(
    tmp_path):
  """The gate that the rehearsal's box did not have.

  A board with no f-confd has no anti-lockout timer. Discovering that
  during the change that locks you out is too late, so it is
  discovered here and nothing is provisioned.
  """
  root = make_box(tmp_path, install_ok=False)
  runner = FakeRunner(outputs={
    "f-install verify --format": make_box.report})
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 1
  assert boot.steps[0].outcome is Outcome.FAILED
  assert "f-confd" in boot.steps[0].detail
  assert "f-confd.service" in boot.steps[0].detail
  assert not (root / "etc/f/system.yaml").exists()
  assert not (root / "etc/f/rules.fw").exists()
  assert not (root / "etc/f/.provisioned").exists()
  assert not runner.systemctl_enabled()
def test_the_report_survives_a_stopped_run(tmp_path):
  """A run that stopped still says where, in a file."""
  root = make_box(tmp_path, install_ok=False)
  runner = FakeRunner(outputs={
    "f-install verify --format": make_box.report})
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  boot.run_all()
  report = json.loads(
    (root / "var/lib/f/firstboot.json").read_text())
  assert report["provisioned"] is False
  assert report["steps"][0]["outcome"] == "failed"
def test_a_missing_verifier_is_itself_a_failure(tmp_path):
  """A box that cannot check itself is not a box that is fine."""
  root = make_box(tmp_path)
  (root / "usr/bin/f-install").unlink()
  boot = provisioner(root, FakeRunner())
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 1
  assert boot.steps[0].outcome is Outcome.FAILED
# -- what a default box is --------------------------------------------
def test_the_default_box_pins_every_port_to_its_mac(tmp_path):
  """Durable names, from hardware identity, with no provisioning."""
  root, boot, runner, code = full_run(tmp_path)
  assert code == 0, [s for s in boot.steps]
  model = yaml.safe_load((root / "etc/f/system.yaml").read_text())
  assert set(model["interfaces"]) == {"enp1s0", "enp2s0"}
  assert model["interfaces"]["enp1s0"]["mac"] == "52:54:00:aa:bb:01"
  assert model["interfaces"]["enp2s0"]["mac"] == "52:54:00:aa:bb:02"
  # The factory gateway: the first port by name is the uplink.
  assert model["interfaces"]["enp1s0"]["zone"] == "wan"
  assert model["interfaces"]["enp2s0"]["zone"] == "lan"
  assert set(model["zones"]) == {"wan", "lan"}
def test_virtual_interfaces_are_not_ports(tmp_path):
  """`lo` and a veth are not things a zone can be pinned to."""
  root, _, _, _ = full_run(tmp_path)
  model = yaml.safe_load((root / "etc/f/system.yaml").read_text())
  assert "lo" not in model["interfaces"]
  assert "veth0" not in model["interfaces"]
def test_the_default_policy_drops_by_default(tmp_path):
  """The one thing the v0.1 provisioner got wrong."""
  root, _, _, _ = full_run(tmp_path)
  policy = policy_text(root)
  assert "default drop" in policy
  assert "default allow" not in policy
def test_the_default_policy_keeps_the_box_reachable(tmp_path):
  """Safe is not the same as unreachable.

  A default-drop policy that admits nothing is a box you provision
  once and then drive to the site to recover.
  """
  root, _, _, _ = full_run(tmp_path)
  policy = policy_text(root)
  for rule in (
      "allow if conntrack(pkt).state in [established, related]",
      "pkt.proto == tcp and pkt.dst_port == 22",
      "pkt.proto == tcp and pkt.dst_port == 443",
      "allow if pkt.proto == icmp"):
    assert rule in policy, rule
  # The box's DHCP client: a DISCOVER goes to the broadcast address,
  # so the answer matches no tracked flow and is admitted by ports.
  assert "pkt.src_port == 67 and pkt.dst_port == 68" in policy
def test_the_default_policy_has_no_dns_or_ntp_holes(tmp_path):
  """The egress tracker makes the box's own DNS and NTP `established`.

  The source-port rules predate it, and admitted any datagram from
  port 53 or 123, asked for or not. Walked on 2026-12-04: with them
  removed, under `default drop`, the box still resolved names and ran
  `apt-get update`, and `show conntrack` listed its DNS flows as
  established.
  """
  root, _, _, _ = full_run(tmp_path)
  policy = policy_text(root)
  assert "pkt.src_port == 53" not in policy
  assert "pkt.src_port == 123" not in policy
  assert "egress tracker" in policy
def test_the_default_policy_says_how_to_change_it(tmp_path):
  """`reload firewall` and `set rule` are how a policy is changed."""
  root, _, _, _ = full_run(tmp_path)
  policy = policy_text(root)
  assert "einheit-f reload firewall" in policy
  assert "then `commit`" not in policy
def test_a_box_with_one_port_does_not_route(tmp_path):
  """Nothing was said about which port faces the world."""
  root, _, _, _ = full_run(tmp_path, ports=ONE_PORT)
  policy = policy_text(root)
  assert "\nmasquerade\n" not in policy
  assert "\nredirect to " not in policy
  system = (root / "etc/f/system.yaml").read_text()
  assert "FILTERS AND DOES NOT ROUTE" in system
def test_no_service_is_bound_without_being_asked(tmp_path):
  """An appliance that DHCPs an office network by accident.

  The worst first impression available, and the reason the default
  model binds nothing.
  """
  root, boot, runner, _ = full_run(tmp_path, ports=ONE_PORT)
  model = yaml.safe_load((root / "etc/f/system.yaml").read_text())
  assert model["services"] == {}
  assert "f-dnsmasq.service" not in runner.systemctl_enabled()
  assert "f-chrony.service" not in runner.systemctl_enabled()
def test_the_datapath_and_the_config_daemon_always_start(tmp_path):
  """f-confd is not optional; it holds the anti-lockout timer."""
  _, _, runner, _ = full_run(tmp_path)
  enabled = runner.systemctl_enabled()
  assert "fd.service" in enabled
  assert "f-confd.service" in enabled
  assert "einheit-f-ui.service" in enabled
def test_the_bundle_is_compiled_and_current_points_at_it(tmp_path):
  """fd cold-boots into `current`; firstboot is what creates it."""
  root, _, runner, _ = full_run(tmp_path)
  current = root / "var/lib/f/compiled/current"
  assert current.is_symlink()
  assert (current.resolve() / "mgmt.bpf.o").exists()
  assert runner.ran("compile", "--bundle")
def test_a_bundle_with_no_objects_is_a_failed_compile(tmp_path):
  """What a compile without clang produces, named as such."""
  root, boot, runner, code = full_run(tmp_path, objects=())
  assert code == 1
  compile_step = next(s for s in boot.steps if s.name == "compile")
  assert compile_step.outcome is Outcome.FAILED
  assert "clang" in compile_step.hint
  assert not (root / "etc/f/.provisioned").exists()
  assert not runner.systemctl_enabled()
def test_a_policy_the_compiler_refuses_stops_the_run(tmp_path):
  """And says the box is reachable and not filtering."""
  root = make_box(tmp_path)
  runner = FakeRunner(failures={
    "fwl check /etc/f/rules.fw": (1, "E001: syntax error")})
  runner.outputs["f-install verify --format"] = make_box.report
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  boot.rules = root / "etc/f/rules.fw"
  runner.failures[f"fwl check {boot.rules}"] = (1, "E001: syntax")
  assert boot.run_all() == 1
  step = next(s for s in boot.steps if s.name == "policy")
  assert step.outcome is Outcome.FAILED
  assert "NOT filtering" in step.hint
  assert not runner.systemctl_enabled()
def test_the_marker_is_only_written_after_a_clean_run(tmp_path):
  """The marker means 'this box is what firstboot makes'."""
  root, _, _, code = full_run(tmp_path)
  assert code == 0
  assert (root / "etc/f/.provisioned").exists()
def test_a_provisioned_box_is_not_provisioned_twice(tmp_path):
  """Idempotence, because a second run would rewrite the policy."""
  root, boot, runner, _ = full_run(tmp_path)
  again = provisioner(root, FakeRunner())
  assert again.run_all() == 0
  assert not again.steps
# -- what a provisioned box is ----------------------------------------
GATEWAY = {
  "hostname": "fw-edge-01",
  "system": {
    "zones": {"wan": {"ipv6": "off"}, "lan": {"ipv6": "off"}},
    "interfaces": {
      "wan0": {"mac": "52:54:00:aa:bb:01", "address": "dhcp",
               "zone": "wan"},
      "lan0": {"mac": "52:54:00:aa:bb:02",
               "address": "10.10.0.1/24", "zone": "lan"},
    },
    "services": {
      "dhcp": [{"zone": "lan", "range": "10.10.0.100-10.10.0.200"}],
      "dns": [{"zone": "lan", "upstream": ["9.9.9.9"]}],
    },
  },
  "policy": {"uplink_zone": "wan"},
}
def test_a_provisioned_gateway_gets_the_model_it_was_given(tmp_path):
  """The `system:` block is the system configuration, verbatim."""
  root, _, _, code = full_run(tmp_path, GATEWAY)
  assert code == 0
  model = yaml.safe_load((root / "etc/f/system.yaml").read_text())
  assert model["zones"].keys() == {"wan", "lan"}
  assert model["interfaces"]["lan0"]["address"] == "10.10.0.1/24"
  assert model["services"]["dhcp"][0]["zone"] == "lan"
def test_a_provisioned_gateway_masquerades_out_of_the_uplink(tmp_path):
  """`uplink_zone` is what turns a filtering box into a gateway."""
  root, _, _, _ = full_run(tmp_path, GATEWAY)
  policy = policy_text(root)
  assert "zone wan = [wan0]" in policy
  assert "zone lan = [lan0]" in policy
  assert "\nmasquerade\n" in policy
  assert "\nredirect to wan\n" in policy
  # The uplink block does not masquerade back out of itself.
  wan_block = policy.split("@xdp(wan)")[1].split("@xdp(")[0]
  assert "\nmasquerade\n" not in wan_block
def test_the_inside_zone_delivers_to_the_box_before_it_forwards(
    tmp_path):
  """The storm-shield ordering, which is the whole policy.

  masquerade and redirect are unconditional, so a DHCP DISCOVER from
  inside would be broadcast onto the uplink unless it is admitted
  first. That happened, on a real network, to a policy called storm
  shield.
  """
  root, _, _, _ = full_run(tmp_path, GATEWAY)
  policy = policy_text(root)
  lan = policy.split("@xdp(lan)")[1]
  dhcp_in = lan.index("pkt.dst_port == 67")
  gateway_in = lan.index("allow if pkt.dst_ip == 10.10.0.1")
  masq = lan.index("\nmasquerade\n")
  assert dhcp_in < masq and gateway_in < masq
def test_the_inside_zones_https_and_ssh_leave_through_the_uplink(
    tmp_path):
  """A management rule is about the box's own address.

  Written for the port alone it took the LAN's HTTPS and SSH to
  everywhere, ahead of `masquerade`: no client behind the box could
  open an https:// page, and a rule by name on 443 held nothing.
  """
  root, _, _, _ = full_run(tmp_path, GATEWAY)
  lan = policy_text(root).split("@xdp(lan)")[1]
  for port in (22, 443):
    assert (f"allow if pkt.to_box and pkt.proto == tcp "
            f"and pkt.dst_port == {port}\n") in lan
    assert (f"allow if pkt.proto == tcp and pkt.dst_port == {port}\n"
            ) not in lan
def test_the_compiler_finds_no_allow_past_the_masquerade(tmp_path):
  """fwl warns of the rules 0.17.0 wrote; what firstboot writes now
  draws no such warning (fwl/tests/unit/test_nat_bypass.py has the old
  policy verbatim, and warns on it)."""
  root, _, _, _ = full_run(tmp_path, GATEWAY)
  text = policy_text(root)
  assert "\nmasquerade\n" in text
  program = _analyze(text)
  assert [w.format() for w in program.warnings
          if "names no destination" in w.message] == []
def test_the_inside_zone_keeps_its_broadcast_to_itself(tmp_path):
  """The other half of not being the storm."""
  root, _, _, _ = full_run(tmp_path, GATEWAY)
  lan = policy_text(root).split("@xdp(lan)")[1]
  assert "drop if pkt.dst_ip in 224.0.0.0/4" in lan
  assert "drop if pkt.dst_ip == 255.255.255.255" in lan
  assert lan.index("255.255.255.255") < lan.index("\nmasquerade\n")
def test_binding_dhcp_enables_dnsmasq(tmp_path):
  """The unit set follows the model, not a fixed list."""
  _, _, runner, _ = full_run(tmp_path, GATEWAY)
  assert "f-dnsmasq.service" in runner.systemctl_enabled()
  assert "f-chrony.service" not in runner.systemctl_enabled()
def test_binding_ntp_enables_chrony(tmp_path):
  """Same shape, for time."""
  doc = json.loads(json.dumps(GATEWAY))
  doc["system"]["services"]["ntp"] = [{"zone": "lan",
                                       "upstream": ["pool.ntp.org"]}]
  _, _, runner, _ = full_run(tmp_path, doc)
  assert "f-chrony.service" in runner.systemctl_enabled()
def test_a_v01_provisioning_file_is_refused_by_name(tmp_path):
  """Not ignored. Ignoring it provisions a box it does not describe."""
  root = make_box(tmp_path)
  provision = root / "boot/f-provision.yaml"
  provision.write_text(yaml.safe_dump({
    "hostname": "old", "management": {"address": "192.168.1.1/24"},
    "interfaces": ["lan0", "lan1"]}))
  runner = FakeRunner(outputs={
    "f-install verify --format": make_box.report})
  boot = provisioner(root, runner, provision)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 1
  step = next(s for s in boot.steps if s.name == "read provisioning")
  assert step.outcome is Outcome.FAILED
  assert "`management`" in step.detail
  assert "`interfaces`" in step.detail
  assert "system.interfaces" in step.detail
  assert not (root / "etc/f/system.yaml").exists()
# -- the form of the policy ---------------------------------------------
def test_an_appliance_starts_with_a_policy_directory(tmp_path):
  """main.fw and one file per zone, the one file's text exactly, and
  fd told where it is."""
  root, boot, runner, code = full_run(tmp_path)
  assert code == 0, [str(s) for s in boot.steps]
  directory = root / "etc/f/policy"
  assert (directory / "main.fw").exists()
  zones = sorted(p.name for p in (directory / "zones").glob("*.fw"))
  assert zones == ["lan.fw", "wan.fw"], zones
  assert not (root / "etc/f/rules.fw").exists()
  # The declarations are main.fw's, each zone's block its own file's.
  assert "@xdp" not in (directory / "main.fw").read_text()
  assert "zone wan" in (directory / "main.fw").read_text()
  assert (directory / "zones/lan.fw").read_text().count("@xdp(lan)") == 1
  # fd compiles the directory and reads it from fd.yaml.
  assert runner.ran("fwl", "compile", str(directory))
  assert runner.ran("fwl", "check", str(directory))
  fd_yaml = (root / "etc/f/fd.yaml").read_text()
  assert yaml.safe_load(fd_yaml)["watch"]["source"] == str(directory)
  step = next(s for s in boot.steps if s.name == "policy")
  assert "one file per zone" in step.detail


def test_fd_yaml_says_the_directory_in_its_own_watch_block(tmp_path):
  """The shipped fd.yaml's `watch.source` is the one changed, and no
  other block's `source`."""
  root = make_box(tmp_path)
  (root / "usr/share/f/fd.yaml").write_text(
    "socket: ipc:///run/f/control.sock\n"
    "tables:\n  source: /var/lib/f/tables\n"
    "watch:\n  enabled: true\n  source: /etc/f/rules.fw\n"
    "  fwl: /usr/bin/fwl\n"
    "log_level: info\n")
  runner = _Runner(_bundle_writer(root))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 0
  doc = yaml.safe_load((root / "etc/f/fd.yaml").read_text())
  assert doc["watch"]["source"] == str(root / "etc/f/policy")
  assert doc["watch"]["fwl"] == "/usr/bin/fwl"
  assert doc["tables"]["source"] == "/var/lib/f/tables"


def test_a_host_and_a_named_form_keep_the_one_file(tmp_path):
  """A host the package was installed on keeps rules.fw, and so does
  an appliance whose provisioning says `form: file`."""
  host = make_box(tmp_path / "host", appliance=False)
  runner = _Runner(_bundle_writer(host))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  boot = provisioner(host, runner)
  boot.f_install = host / "usr/bin/f-install"
  boot.run_all()
  assert not (host / "etc/f/policy").exists()
  root, boot, _, code = full_run(tmp_path / "appliance",
                                 {"policy": {"form": "file"}})
  assert code == 0
  assert (root / "etc/f/rules.fw").exists()
  assert not (root / "etc/f/policy").exists()


def test_a_split_that_fails_leaves_the_one_file(tmp_path):
  """Said, and the box still gets its policy."""
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  runner.inner.failures[
    f"fwl split {root / 'etc/f/rules.fw'}"] = (1, "error: no")
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  boot.run_all()
  step = next(s for s in boot.steps if s.name == "policy")
  assert step.outcome is Outcome.FAILED
  assert "as one file instead" in step.hint
  assert (root / "etc/f/rules.fw").exists()
  assert not (root / "etc/f/policy").exists()


def test_a_supplied_policy_is_installed_verbatim(tmp_path):
  """An operator who brought their own policy gets theirs."""
  root = make_box(tmp_path)
  (root / "boot/rules.fw").write_text(
    "zone mgmt = [enp1s0]\n@xdp(mgmt)\ndefault drop\n")
  doc = {"policy": {"source": "rules.fw"}}
  provision = root / "boot/f-provision.yaml"
  provision.write_text(yaml.safe_dump(doc))
  runner = _Runner(_bundle_writer(root))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  boot = provisioner(root, runner, provision)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 0
  assert policy_text(root).startswith(
    "zone mgmt = [enp1s0]")
def test_a_supplied_policy_that_is_not_there_is_a_failure(tmp_path):
  """Named, rather than quietly replaced with the default."""
  root = make_box(tmp_path)
  provision = root / "boot/f-provision.yaml"
  provision.write_text(yaml.safe_dump(
    {"policy": {"source": "nope.fw"}}))
  runner = FakeRunner(outputs={
    "f-install verify --format": make_box.report})
  boot = provisioner(root, runner, provision)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 1
  step = next(s for s in boot.steps if s.name == "policy")
  assert step.outcome is Outcome.FAILED
  assert "nope.fw" in step.detail
# -- degradation ------------------------------------------------------
def test_a_service_that_will_not_start_degrades_and_names_itself(
    tmp_path):
  """Two of three started is not 'started'."""
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  runner.inner.failures["systemctl enable --now"] = (
    1, "Job for einheit-f-ui.service failed")
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 2
  step = next(s for s in boot.steps if s.name == "start services")
  assert step.outcome is Outcome.DEGRADED
  assert "fd.service" in step.detail
  # A degraded run still provisioned the box.
  assert (root / "etc/f/.provisioned").exists()
def test_apply_system_failing_stops_the_run(tmp_path):
  """Nothing downstream of the network configuration can be right."""
  root = make_box(tmp_path)
  runner = FakeRunner(outputs={
    "f-install verify --format": make_box.report})
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"

  real = runner.__call__

  def call(argv, **kwargs):
    result = real(argv, **kwargs)
    if argv[0] == "f-sysconf" and argv[-1] == "apply":
      return subprocess.CompletedProcess(
        argv, 1, "", "SC031: zone testnet wants ra and has no "
                     "address6")
    return result

  boot.run = call
  assert boot.run_all() == 1
  step = next(s for s in boot.steps if s.name == "apply system")
  assert step.outcome is Outcome.FAILED
  assert "SC031" in step.detail
  assert not (root / "etc/f/.provisioned").exists()
def test_a_box_with_no_ports_is_a_failure(tmp_path):
  """A firewall with nothing to filter is not a provisioned box."""
  root = make_box(tmp_path, ports=())
  runner = FakeRunner(outputs={
    "f-install verify --format": make_box.report})
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 1
  step = next(s for s in boot.steps if s.name == "system.yaml")
  assert step.outcome is Outcome.FAILED
  assert "no ethernet ports" in step.detail
# -- the pure renderers -----------------------------------------------
def test_a_zone_with_no_interfaces_gets_no_block():
  """A program attached to nothing inspects nothing (BUGLOG #43)."""
  model = {"zones": {"wan": {}, "empty": {}},
           "interfaces": {"wan0": {"zone": "wan"}}}
  policy = firstboot.render_policy(model, when=WHEN)
  assert "@xdp(wan)" in policy
  assert "@xdp(empty)" not in policy
  assert "zone empty =" not in policy
  assert "has no interfaces" in policy
def test_management_ports_are_configurable():
  """An operator who moved SSH still gets in."""
  model = {"zones": {"mgmt": {}},
           "interfaces": {"p0": {"zone": "mgmt"}}}
  policy = firstboot.render_policy(model, management_ports=[2222],
                                   when=WHEN)
  assert "pkt.dst_port == 2222" in policy
  assert "pkt.dst_port == 22\n" not in policy
def test_read_ports_is_stable_in_order(tmp_path):
  """The same hardware must produce the same file every time."""
  root = make_box(tmp_path, ports=(
    ("enp3s0", "aa:bb:cc:dd:ee:03", False),
    ("enp1s0", "aa:bb:cc:dd:ee:01", True),
    ("enp2s0", "aa:bb:cc:dd:ee:02", False)))
  names = [p.name for p in
           firstboot.read_ports(root / "sys/class/net")]
  assert names == ["enp1s0", "enp2s0", "enp3s0"]
def test_carrier_is_recorded_as_a_comment(tmp_path):
  """Which port had a cable in it at first boot is worth knowing."""
  root, _, _, _ = full_run(tmp_path)
  text = (root / "etc/f/system.yaml").read_text()
  assert "# link up" in text
  assert "# no link at first boot" in text
# -- the generated policy against the real compiler --------------------

# The `fwl` on a workstation's PATH is stale and accepts a different
# language from the one in this tree. Importing the in-tree compiler is
# the only way this test checks what it thinks it is checking.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent
                       / "fwl"))
def _analyze(text):
  """Run the in-tree compiler's front end over a policy source."""
  from fwl import analyzer, parser
  return analyzer.analyze(parser.parse(text))
def test_the_default_policy_is_accepted_by_the_compiler(tmp_path):
  """firstboot must not write a policy the box then refuses.

  The failure this catches is the whole shape of the old provisioner:
  a file that looks like a policy, that nothing ever compiled.
  """
  root, _, _, _ = full_run(tmp_path)
  program = _analyze(policy_text(root))
  assert [z.name for z in program.zones] == ["wan", "lan"]
  assert len(program.programs) == 2
def test_the_generated_policies_draw_no_warning(tmp_path):
  """`fwl check` on what firstboot wrote prints `ok` and nothing else.

  The default policy reads conntrack and named no IPv6 field, so the
  compiler warned that its stateful rule covers IPv4 only: the first
  thing a user checked was f's own output, and it warned.
  """
  for shape in (None, GATEWAY):
    root, _, _, _ = full_run(tmp_path / str(bool(shape)), shape)
    program = _analyze(policy_text(root))
    assert [w.format() for w in program.warnings] == []
def test_the_default_policy_drops_ipv6_first(tmp_path):
  """Said, not implied: the same verdict a block that does not parse
  IPv6 gave every v6 frame, before any rule could admit one."""
  root, _, _, _ = full_run(tmp_path)
  policy = policy_text(root)
  # The uplink's block, where the world arrives. (An inside zone's
  # block parses no IPv6 at all, and every v6 frame meets its default
  # drop.)
  block = policy.split("@xdp(wan)", 1)[1]
  rules = [line for line in block.splitlines()
           if line and not line.startswith("#")]
  assert rules[:2] == ["count wan_total", "drop if pkt.src_ip6 in ::/0"]
  assert "stance is `off`" in policy
def test_the_gateway_policy_is_accepted_by_the_compiler(tmp_path):
  """Two zones, NAT and a redirect, through the real front end."""
  root, _, _, _ = full_run(tmp_path, GATEWAY)
  program = _analyze(policy_text(root))
  assert {z.name for z in program.zones} == {"wan", "lan"}
  assert len(program.programs) == 2
def test_the_generated_policy_attaches_to_every_port(tmp_path):
  """A zone in the model that no program covers is a blind port.

  BUGLOG #43 was a bundle that loaded, reported a zone program and
  inspected nothing. The generator's version of that mistake is a
  system.yaml with three ports and a policy naming two.
  """
  root, boot, _, _ = full_run(tmp_path, ports=(
    ("enp1s0", "aa:bb:cc:dd:ee:01", True),
    ("enp2s0", "aa:bb:cc:dd:ee:02", False),
    ("enp3s0", "aa:bb:cc:dd:ee:03", False)))
  program = _analyze(policy_text(root))
  covered = set()
  for zone in program.zones:
    covered.update(zone.interfaces)
  model = yaml.safe_load((root / "etc/f/system.yaml").read_text())
  assert covered == set(model["interfaces"])
# -- what systemd says, not what systemctl returned --------------------

def test_a_flapping_unit_is_not_a_started_unit(tmp_path):
  """`enable --now` exits 0 for a service in auto-restart.

  einheit-f-ui.service named a group no box has, systemd failed at
  step GROUP before exec, and the unit sat in auto-restart. The
  command returned success, `is-active` said `activating`, and the
  provisioner declared four of four units started.
  """
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  runner.inner.unit_states["einheit-f-ui.service"] = (
    "activating", "auto-restart", "67")
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 2
  step = next(s for s in boot.steps if s.name == "start services")
  assert step.outcome is Outcome.DEGRADED
  assert "einheit-f-ui.service" in step.detail
  assert "67 restart" in step.detail
def test_a_unit_that_crashed_and_recovered_is_still_reported(tmp_path):
  """Active after twelve restarts is a service that is crashing."""
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  runner.inner.unit_states["fd.service"] = ("active", "running", "12")
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 2
  step = next(s for s in boot.steps if s.name == "start services")
  assert "fd.service" in step.detail and "12 restart" in step.detail
def test_units_that_really_are_running_are_not_flagged(tmp_path):
  """The check must be able to say yes, or it says nothing."""
  _, boot, _, code = full_run(tmp_path)
  assert code == 0
  step = next(s for s in boot.steps if s.name == "start services")
  assert step.outcome is Outcome.DONE
  assert "running" in step.detail
# -- the session it would cut ------------------------------------------

def test_provisioning_over_ssh_is_refused(tmp_path):
  """Measured on a real box: the run severed the session making it."""
  root = make_box(tmp_path)
  runner = FakeRunner(outputs={
    "f-install verify --format": make_box.report})
  boot = provisioner(root, runner,
                     env={"SSH_CONNECTION": "10.0.0.5 51000 10.0.0.9 22"})
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 1
  step = next(s for s in boot.steps if s.name == "session")
  assert step.outcome is Outcome.FAILED
  assert "SSH" in step.detail
  assert "apply system confirmed" in step.hint
  assert not (root / "etc/f/system.yaml").exists()
  assert not (root / "etc/f/.provisioned").exists()
def test_force_provisions_over_ssh_and_says_what_it_risks(tmp_path):
  """An operator who can reach the box another way is not blocked."""
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  runner.inner.outputs["f-install verify --format"] = make_box.report
  boot = provisioner(root, runner, force=True,
                     env={"SSH_CONNECTION": "10.0.0.5 51000 10.0.0.9 22"})
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 2
  step = next(s for s in boot.steps if s.name == "session")
  assert step.outcome is Outcome.DEGRADED
  assert "nothing puts it back" in step.hint
  assert (root / "etc/f/.provisioned").exists()
def test_a_console_run_is_not_obstructed(tmp_path):
  """The real first boot has no session, and pays nothing for this."""
  _, boot, _, code = full_run(tmp_path)
  assert code == 0
  step = next(s for s in boot.steps if s.name == "session")
  assert step.outcome is Outcome.DONE
def test_a_binary_that_cannot_load_stops_the_run(tmp_path):
  """`present` is not the same question as `will start`.

  The first image ever built had all six binaries installed,
  executable and the right size, and every one of them died at exec
  because the package list had no libzmq5 and no libyaml-cpp0.8.
  `f-install verify` says `unusable` for exactly that, and this step
  used to count only `missing`, `wrong-kind` and `empty` — so the box
  would have been provisioned and marked.
  """
  root = make_box(tmp_path)
  report = json.dumps({
    "verdict": "incomplete",
    "items": [
      {"id": "fwd", "requirement": "required", "state": "unusable",
       "dest": "/usr/bin/fwd", "needed_by": "fd.service",
       "detail": "will not start: no libzmq5.so.5 on this box"},
    ]})
  runner = FakeRunner(outputs={"f-install verify --format": report})
  boot = provisioner(root, runner)
  boot.f_install = root / "usr/bin/f-install"
  assert boot.run_all() == 1
  assert boot.steps[0].outcome is Outcome.FAILED
  assert "unusable" in boot.steps[0].detail
  assert "libzmq5" in boot.steps[0].detail
  assert not (root / "etc/f/.provisioned").exists()
  assert not runner.systemctl_enabled()


# --- the uplink is not a management interface -------------------------
#
# Until 2026-08-16 the generated policy admitted `management_ports` on
# the uplink block as well as the inside ones. Combined with firstboot
# enabling `einheit-f-ui` on every box, a unit that bound 0.0.0.0:443
# and a binary with no TLS option, a stock box served its whole
# ruleset, zone topology, NAT table and live conntrack to the internet
# with no authentication. These tests are what goes red if any part of
# that comes back.

def _gateway_policy(**kwargs):
  """A two-zone gateway: `lan` inside, `wan` facing the world."""
  model = {"zones": {"lan": {}, "wan": {}},
           "interfaces": {"p0": {"zone": "lan"},
                          "p1": {"zone": "wan"}}}
  return firstboot.render_policy(model, uplink_zone="wan", when=WHEN,
                                 **kwargs)


def _block(policy, zone):
  """Just the one `@xdp(<zone>)` block, up to the next one."""
  start = policy.index(f"@xdp({zone})")
  rest = policy[start + 1:]
  end = rest.find("@xdp(")
  return rest if end < 0 else rest[:end]


def test_the_uplink_admits_no_management_port_by_default():
  """The dashboard is not published to the world."""
  policy = _gateway_policy()
  wan = _block(policy, "wan")
  assert "dst_port == 443" not in wan
  assert "dst_port == 22" not in wan
  # And it says why, so the next person does not add it back.
  assert "facing the world" in wan


def test_the_inside_zone_still_admits_them():
  """Safe is not the same as unreachable — the box is still managed,
  from the side of it that is not the internet."""
  lan = _block(_gateway_policy(), "lan")
  assert "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22" \
    in lan
  assert "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443" \
    in lan


def _inside(address, addressing=None):
  """A gateway whose `lan` port has `address` (None: no key, as under
  `addressing: external`), and its policy."""
  lan = {"zone": "lan"}
  if address is not None:
    lan["address"] = address
  model = {"zones": {"lan": {}, "wan": {}},
           "interfaces": {"p0": lan,
                          "p1": {"zone": "wan", "address": "dhcp"}}}
  if addressing is not None:
    model["addressing"] = addressing
  return firstboot.render_policy(model, uplink_zone="wan", when=WHEN)


_INSIDE = {"static": ("10.10.0.1/24", None), "dhcp": ("dhcp", None),
           "external": (None, "external")}


@pytest.mark.parametrize("shape", sorted(_INSIDE))
def test_an_inside_zone_manages_the_box_by_its_own_addresses(shape):
  """One form for the management ports whatever the zone's addressing:
  `pkt.to_box`, the addresses fwd lists for the box. A zone with a
  static address keeps the rule for everything else to that address;
  one without (DHCP's, or the host's under `addressing: external`)
  gets `allow if pkt.to_box`, so its DNS and NTP to the box are the
  box's and are not masqueraded out of the uplink."""
  policy = _inside(*_INSIDE[shape])
  lan = _block(policy, "lan")
  rules = [ln for ln in lan.splitlines() if ln and not ln.startswith("#")]
  to_box = ["allow if pkt.dst_ip == 10.10.0.1"] if shape == "static" \
    else ["allow if pkt.to_box", _DHCP_CLIENT]
  head = [
    "xdp(lan)", "count lan_total",
    "allow if pkt.proto == udp and pkt.dst_port == 67", *to_box,
    "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22",
    "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 443"]
  assert rules[:len(head)] == head
  assert rules.index("masquerade") > len(head) - 1


_DHCP_CLIENT = ("allow if pkt.proto == udp and pkt.src_port == 67 "
                "and pkt.dst_port == 68")


@pytest.mark.parametrize("shape", sorted(_INSIDE))
def test_an_inside_zone_without_a_static_address_takes_its_lease(shape):
  """A zone whose address is DHCP's (or the host's) admits its DHCP
  server's answers to the box: they are sent to the address offered,
  not yet the box's, or to the broadcast address, so `pkt.to_box` does
  not take them, and without the rule they were masqueraded out of the
  uplink and the box never had an address on the zone. A zone with a
  static address is the server, not a client, and gets no such rule."""
  lan = _block(_inside(*_INSIDE[shape]), "lan")
  rules = [ln for ln in lan.splitlines() if ln and not ln.startswith("#")]
  if shape == "static":
    assert _DHCP_CLIENT not in rules
  else:
    assert rules.index(_DHCP_CLIENT) < rules.index("masquerade")
    assert rules.index(_DHCP_CLIENT) < rules.index(
      "drop if pkt.dst_ip == 255.255.255.255")


@pytest.mark.parametrize("shape", sorted(_INSIDE))
def test_an_inside_zones_policy_draws_no_warning(shape):
  """No firstboot policy is one the NAT-bypass warning (or any other)
  is said of."""
  program = _analyze(_inside(*_INSIDE[shape]))
  assert [w.format() for w in program.warnings] == []


@pytest.mark.parametrize("shape", sorted(_INSIDE))
def test_the_console_still_finds_the_management_zone(shape):
  """console_listen.cc's `AdmitsPort` reads an `allow` line with `tcp`
  and `dst_port == 443`: the to-box form is one."""
  lan = _block(_inside(*_INSIDE[shape]), "lan")
  line = next(ln for ln in lan.splitlines() if "dst_port == 443" in ln)
  assert line.startswith("allow") and " tcp " in f" {line} "
  assert line.endswith("pkt.dst_port == 443")


def test_a_box_with_no_uplink_keeps_its_management_ports():
  """The regression this fix could most easily have caused.

  `inside` is false for EVERY zone on a box that names no uplink, so a
  fix that keyed off that flag would have made a plain filtering box
  unreachable on every interface it has.
  """
  model = {"zones": {"mgmt": {}}, "interfaces": {"p0": {"zone": "mgmt"}}}
  policy = firstboot.render_policy(model, when=WHEN)
  assert "allow if pkt.proto == tcp and pkt.dst_port == 22" in policy
  assert "allow if pkt.proto == tcp and pkt.dst_port == 443" in policy


def test_opening_a_port_on_the_uplink_is_possible_and_explicit():
  """An operator who wants remote SSH says so, and gets only that."""
  wan = _block(_gateway_policy(uplink_management_ports=[22]), "wan")
  assert "allow if pkt.proto == tcp and pkt.dst_port == 22" in wan
  assert "dst_port == 443" not in wan


def test_the_generated_uplink_policy_still_compiles():
  """A block whose management rules were removed must still parse."""
  policy = _gateway_policy()
  assert "default drop" in _block(policy, "wan")
  assert "allow if pkt.proto == icmp" in _block(policy, "wan")


def test_the_shipped_unit_does_not_bind_the_dashboard_to_the_world():
  """The half of the fix that still holds when `fd` is not running.

  With fd down there is no XDP program on any interface, so the
  firewall policy protects nothing at all — which is exactly the state
  a refused bundle leaves the box in. The bind address is the only
  thing standing up in that state.
  """
  unit = (Path(__file__).resolve().parents[1]
          / "systemd" / "einheit-f-ui.service").read_text()
  start = " ".join(
    line.strip().rstrip("\\").strip() for line in unit.splitlines()
    if not line.lstrip().startswith("#"))
  # One address, chosen from the policy and never the uplink's
  # (adapters/ui/src/console_listen.cc), and nothing without TLS.
  assert "--bind management" in start
  assert "0.0.0.0" not in start
  assert "--insecure-http" not in start
  assert "--tls-cert /etc/f/tls/console.crt" in start
  assert "--tls-key /etc/f/tls/console.key" in start
  # A box with no account is set up with the one-time code, not by
  # whoever reaches the page first.
  assert "--setup-code" in start


def test_the_setup_code_is_printed_on_the_console_and_not_in_the_journal():
  notice = (Path(__file__).resolve().parents[1]
            / "systemd" / "einheit-f-ui-notice.service").read_text()
  lines = [line.strip() for line in notice.splitlines()
           if line.strip() and not line.lstrip().startswith("#")]
  assert "StandardOutput=tty" in lines
  assert "TTYPath=/dev/console" in lines
  assert not any(line.startswith("StandardOutput=journal")
                 for line in lines)
  assert "ExecStart=/usr/bin/einheit-f --width 80 show setup-code" in lines
  unit = (Path(__file__).resolve().parents[1]
          / "systemd" / "einheit-f-ui.service").read_text()
  assert "einheit-f-ui-notice.service" in unit


# ---- the factory gateway ------------------------------------------------


def test_an_unprovisioned_appliance_is_a_gateway_on_192_168_0_1(tmp_path):
  """Nobody said what the box is: a laptop plugged into its second
  port gets an address and reaches the console at 192.168.0.1."""
  root, boot, _, code = full_run(tmp_path)
  assert code == 0, list(boot.steps)
  model = yaml.safe_load((root / "etc/f/system.yaml").read_text())
  assert model["addressing"] == "f"
  assert model["interfaces"]["enp1s0"]["address"] == "dhcp"
  assert model["interfaces"]["enp2s0"]["address"] == "192.168.0.1/24"
  assert model["services"]["dhcp"] == [
      {"zone": "lan", "range": "192.168.0.100-192.168.0.199",
       "lease": "12h"}]
  assert model["services"]["dns"] == [{"zone": "lan"}]
  policy = policy_text(root)
  lan = policy.split("@xdp(lan)", 1)[1]
  wan = policy.split("@xdp(wan)", 1)[1].split("@xdp(lan)", 1)[0]
  # The LAN reaches the box and leaves through the uplink; the uplink
  # admits nothing for management.
  assert "allow if pkt.dst_ip == 192.168.0.1\n" in lan
  assert ("allow if pkt.to_box and pkt.proto == tcp "
          "and pkt.dst_port == 443") in lan
  assert "allow if pkt.proto == udp and pkt.dst_port == 67" in lan
  assert "\nmasquerade\n" in lan and "\nredirect to wan\n" in lan
  assert "dst_port == 443" not in wan and "dst_port == 22" not in wan


def test_the_factory_gateway_is_the_appliances_alone():
  ports = [firstboot.Port("a", "52:54:00:00:00:01", True),
           firstboot.Port("b", "52:54:00:00:00:02", True)]
  applies = firstboot.factory_gateway_applies
  assert applies(ports, "f", "appliance")
  # A host keeps its network; a profile that is not the appliance's
  # never gets a LAN address or a DHCP server from a default; one port
  # has no second side.
  assert not applies(ports, "external", "appliance")
  assert not applies(ports, "f", "host")
  assert not applies(ports, "f", "kubernetes")
  assert not applies(ports[:1], "f", "appliance")


def test_the_profile_is_read_from_the_boxs_features(tmp_path):
  root = make_box(tmp_path)
  boot = provisioner(root, _Runner(_bundle_writer(root)), None)
  assert boot.features_profile() == "appliance"
  (root / "etc/f").mkdir(parents=True, exist_ok=True)
  (root / "etc/f/features.yaml").write_text("profile: host\n")
  assert boot.features_profile() == "host"


def test_a_third_port_joins_the_lan_without_an_address():
  ports = [firstboot.Port(n, f"52:54:00:00:00:0{i}", True)
           for i, n in enumerate(("p1", "p2", "p3"), 1)]
  model = firstboot.factory_gateway_model(ports, "mac")
  assert model["interfaces"]["p3"] == {"mac": "52:54:00:00:00:03",
                                       "zone": "lan"}
  text = firstboot.render_factory_gateway(
      ports, datetime.datetime(2026, 12, 8), "mac")
  written = yaml.safe_load(text)
  assert written["interfaces"] == model["interfaces"]
  assert written["services"] == model["services"]
  assert set(written["zones"]) == set(model["zones"])
