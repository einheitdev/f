"""firstboot off the appliance: where the document comes from, and who
owns the network.

The appliance tests in test_firstboot.py run on a fake f image. These
run on the other kind of box: a VM or server the `.deb` was installed
on, which already has a network, is often provisioned by cloud-init
with nobody at a console, and is replaced by an autoscaling group with
new MACs. Each provisioning source is driven through the real
`Firstboot` against a temporary root, and the assertions are on what
it wrote and what it ran.
"""

import gzip
import io
import subprocess
import sys
from pathlib import Path
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "firstboot"))
import firstboot  # noqa: E402
from firstboot import Firstboot, Outcome  # noqa: E402
from test_firstboot import (  # noqa: E402
  WHEN, _Runner, _bundle_writer, make_box)
from test_service_unit_derivation import find_f_sysconf  # noqa: E402

GATEWAY = {
  "system": {
    "zones": {"wan": {"ipv6": "off"}, "lan": {"ipv6": "off"}},
    "interfaces": {"ens5": {"zone": "wan"}, "ens6": {"zone": "lan"}},
  },
  "policy": {"uplink_zone": "wan"},
}
def boot_on(root, runner, **kwargs):
  """A Firstboot wired to a fake box, at the console unless told."""
  kwargs.setdefault("env", {})
  boot = Firstboot(root=root, run=runner,
                   sysfs_net=root / "sys/class/net",
                   now=lambda: WHEN, **kwargs)
  boot.f_install = root / "usr/bin/f-install"
  runner.inner.outputs["f-install verify --format"] = make_box.report
  return boot
def host(tmp_path, **kwargs):
  """A host the `.deb` was installed on: no appliance image marker."""
  root = make_box(tmp_path, appliance=False, **kwargs)
  return root, _Runner(_bundle_writer(root))
def system_yaml(root):
  """The system.yaml firstboot wrote, parsed."""
  return yaml.safe_load(
    (root / "etc/f/system.yaml").read_text(encoding="utf-8"))
def step(boot, name):
  """The recorded step called `name`."""
  return next(s for s in boot.steps if s.name == name)
def provision_text(doc):
  """A provisioning document as text, with its header line."""
  return firstboot.PROVISION_HEADER + "\n" + yaml.safe_dump(doc)
def write_user_data(root, data):
  """Put cloud-init's raw user-data where cloud-init keeps it."""
  path = root / firstboot.CLOUD_INIT_USER_DATA.lstrip("/")
  path.parent.mkdir(parents=True, exist_ok=True)
  if isinstance(data, bytes):
    path.write_bytes(data)
  else:
    path.write_text(data, encoding="utf-8")
  return path
def multipart(*parts):
  """MIME multipart user-data, as `cloud-init devel make-mime` makes."""
  out = ["Content-Type: multipart/mixed; boundary=\"XYZ\"",
         "MIME-Version: 1.0", ""]
  for ctype, body in parts:
    out += ["--XYZ", f"Content-Type: {ctype}; charset=\"us-ascii\"",
            "MIME-Version: 1.0", "", body]
  out += ["--XYZ--", ""]
  return "\n".join(out)
# -- who owns the network ---------------------------------------------
def test_a_host_that_is_not_the_appliance_keeps_its_network(tmp_path):
  """The `.deb` default: external, and nothing touches a port."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner)
  assert boot.run_all() == 0
  model = system_yaml(root)
  assert model["addressing"] == "external"
  for name, body in model["interfaces"].items():
    assert set(body) == {"zone"}, (name, body)
  assert not runner.ran("networkctl")
  assert not runner.ran("hostnamectl")
  assert not runner.ran("timedatectl")
  assert step(boot, "network").outcome is Outcome.SKIPPED
  assert "appliance image" in step(boot, "addressing").detail
def test_the_appliance_image_still_owns_its_network(tmp_path):
  """The marker is what keeps an appliance an appliance."""
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  boot = boot_on(root, runner)
  assert boot.run_all() == 0
  model = system_yaml(root)
  assert model["addressing"] == "f"
  # Every port has an address of f's: the uplink asks for one and the
  # LAN has the factory gateway's.
  assert sorted(b["address"] for b in model["interfaces"].values()) == [
      "192.168.0.1/24", "dhcp"]
  assert runner.ran("networkctl", "reload")
def test_the_flag_overrides_the_default(tmp_path):
  """`--addressing f` on a host makes it an appliance on purpose."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner, addressing="f")
  assert boot.run_all() == 0
  assert system_yaml(root)["addressing"] == "f"
def test_a_supplied_system_block_is_given_the_decision(tmp_path):
  """A block that does not say is not left to the parser's default."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner, source=("stdin", None),
                 stdin=io.StringIO(provision_text(GATEWAY)))
  assert boot.run_all() == 0
  model = system_yaml(root)
  assert model["addressing"] == "external"
  assert model["interfaces"] == GATEWAY["system"]["interfaces"]
def test_a_contradicting_flag_is_refused_before_anything_is_written(
    tmp_path):
  """Two answers to "may f rewrite this network" is not a choice."""
  root, runner = host(tmp_path)
  doc = {"system": dict(GATEWAY["system"], addressing="external")}
  boot = boot_on(root, runner, addressing="f", source=("stdin", None),
                 stdin=io.StringIO(provision_text(doc)))
  assert boot.run_all() == 1
  assert step(boot, "addressing").outcome is Outcome.FAILED
  assert not (root / "etc/f/system.yaml").exists()
  assert not (root / "etc/f/.provisioned").exists()
def test_a_hostname_with_external_addressing_is_refused(tmp_path):
  """The same promise as SC083: the host's name is the host's."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner, source=("stdin", None),
                 stdin=io.StringIO(provision_text(
                   dict(GATEWAY, hostname="fw1"))))
  assert boot.run_all() == 1
  assert step(boot, "hostname").outcome is Outcome.FAILED
  assert not runner.ran("hostnamectl")
  assert not (root / "etc/f/system.yaml").exists()
# -- the session check ------------------------------------------------
def test_ssh_is_no_risk_when_no_address_changes(tmp_path):
  """The refusal exists because f readdresses ports. Here it does not."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner,
                 env={"SSH_CONNECTION": "10.0.0.9 5 10.0.0.1 22"})
  assert boot.run_all() == 0
  assert "external" in step(boot, "session").detail
def test_ssh_is_still_refused_where_f_readdresses_ports(tmp_path):
  """Interactive, over SSH, on the appliance: the original refusal."""
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  boot = boot_on(root, runner,
                 env={"SSH_CONNECTION": "10.0.0.9 5 10.0.0.1 22"})
  assert boot.run_all() == 1
  assert step(boot, "session").outcome is Outcome.FAILED
  assert not (root / "etc/f/system.yaml").exists()
def test_non_interactive_skips_the_session_check(tmp_path):
  """A provisioning system is not an operator with a session to lose."""
  root = make_box(tmp_path)
  runner = _Runner(_bundle_writer(root))
  boot = boot_on(root, runner, non_interactive=True,
                 env={"SSH_CONNECTION": "10.0.0.9 5 10.0.0.1 22"})
  assert boot.run_all() == 0
  assert "non-interactive" in step(boot, "session").detail
# -- provisioning sources ---------------------------------------------
def test_stdin_is_a_source(tmp_path):
  """`--provision -`."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner, source=("stdin", None),
                 stdin=io.StringIO(provision_text(GATEWAY)),
                 non_interactive=True)
  assert boot.run_all() == 0
  assert step(boot, "read provisioning").detail == "read stdin"
  assert "zone wan = [ens5]" in (root / "etc/f/rules.fw").read_text()
def test_empty_stdin_is_a_failure_not_a_default_box(tmp_path):
  """A pipe that delivered nothing is a mistake, not "no document"."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner, source=("stdin", None),
                 stdin=io.StringIO(""))
  assert boot.run_all() == 1
  assert not (root / "etc/f/system.yaml").exists()
def test_a_named_file_that_is_not_there_is_a_failure(tmp_path):
  """`--provision PATH` must find something at PATH."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner, source=("file", str(tmp_path / "nope")))
  assert boot.run_all() == 1
  assert step(boot, "read provisioning").outcome is Outcome.FAILED
def test_a_named_file_is_read_and_its_policy_is_relative_to_it(
    tmp_path):
  """`--provision PATH`, anywhere, not only on /boot."""
  root, runner = host(tmp_path)
  conf = tmp_path / "provision"
  conf.mkdir()
  (conf / "rules.fw").write_text("# mine\n")
  doc = dict(GATEWAY, policy={"source": "rules.fw"})
  (conf / "f.yaml").write_text(provision_text(doc))
  boot = boot_on(root, runner, source=("file", str(conf / "f.yaml")))
  assert boot.run_all() == 0
  assert (root / "etc/f/rules.fw").read_text() == "# mine\n"
def test_a_relative_policy_from_stdin_is_refused(tmp_path):
  """stdin has no directory, and guessing one installs anything."""
  root, runner = host(tmp_path)
  doc = dict(GATEWAY, policy={"source": "rules.fw"})
  boot = boot_on(root, runner, source=("stdin", None),
                 stdin=io.StringIO(provision_text(doc)))
  assert boot.run_all() == 1
  assert step(boot, "policy").outcome is Outcome.FAILED
def test_user_data_that_is_the_document(tmp_path):
  """The whole user-data is one `#f-provision` document."""
  root, runner = host(tmp_path)
  write_user_data(root, provision_text(GATEWAY))
  boot = boot_on(root, runner, source=("cloud-init", None),
                 non_interactive=True)
  assert boot.run_all() == 0
  assert "cloud-init" in step(boot, "read provisioning").detail
  assert set(system_yaml(root)["interfaces"]) == {"ens5", "ens6"}
def test_a_part_of_multipart_user_data(tmp_path):
  """Beside the host's own #cloud-config, as cloud images have it."""
  root, runner = host(tmp_path)
  write_user_data(root, multipart(
    ("text/cloud-config", "#cloud-config\nhostname: web1\n"),
    ("text/plain", provision_text(GATEWAY))))
  boot = boot_on(root, runner, source=("cloud-init", None),
                 non_interactive=True)
  assert boot.run_all() == 0
  assert set(system_yaml(root)["interfaces"]) == {"ens5", "ens6"}
def test_a_part_may_say_what_it_is_by_its_type(tmp_path):
  """`text/x-f-provision`, with no header line needed."""
  root, runner = host(tmp_path)
  write_user_data(root, multipart(
    (firstboot.PROVISION_MIME, yaml.safe_dump(GATEWAY))))
  boot = boot_on(root, runner, source=("cloud-init", None))
  assert boot.run_all() == 0
  assert set(system_yaml(root)["interfaces"]) == {"ens5", "ens6"}
def test_gzipped_user_data_is_unpacked(tmp_path):
  """cloud-init accepts it compressed, so this does too."""
  root, runner = host(tmp_path)
  write_user_data(root, gzip.compress(
    provision_text(GATEWAY).encode("utf-8")))
  boot = boot_on(root, runner, source=("cloud-init", None))
  assert boot.run_all() == 0
def test_two_parts_are_refused(tmp_path):
  """Nothing says which one is meant."""
  root, runner = host(tmp_path)
  write_user_data(root, multipart(
    ("text/plain", provision_text(GATEWAY)),
    ("text/plain", provision_text(GATEWAY))))
  boot = boot_on(root, runner, source=("cloud-init", None))
  assert boot.run_all() == 1
  assert "2" in step(boot, "read provisioning").detail
def test_named_cloud_init_without_a_part_is_a_failure(tmp_path):
  """A part that got lost must not come up as the default box."""
  root, runner = host(tmp_path)
  write_user_data(root, "#cloud-config\nhostname: web1\n")
  boot = boot_on(root, runner, source=("cloud-init", None),
                 non_interactive=True)
  assert boot.run_all() == 1
  assert not (root / "etc/f/system.yaml").exists()
def test_cloud_init_that_never_ran_is_a_failure(tmp_path):
  """`--cloud-init` on a host with no user-data on disk."""
  root, runner = host(tmp_path)
  boot = boot_on(root, runner, source=("cloud-init", None))
  assert boot.run_all() == 1
  assert "cloud-init status" in step(boot, "read provisioning").hint
def test_user_data_is_found_without_being_named(tmp_path):
  """The search: a part in user-data, with no flag given."""
  root, runner = host(tmp_path)
  write_user_data(root, provision_text(GATEWAY))
  boot = boot_on(root, runner)
  assert boot.run_all() == 0
  assert set(system_yaml(root)["interfaces"]) == {"ens5", "ens6"}
def test_user_data_for_the_host_only_is_not_a_document(tmp_path):
  """A #cloud-config alone leaves the default shape, as before."""
  root, runner = host(tmp_path)
  write_user_data(root, "#cloud-config\nhostname: web1\n")
  boot = boot_on(root, runner)
  assert boot.run_all() == 0
  assert step(boot, "read provisioning").outcome is Outcome.SKIPPED
def test_two_documents_in_the_default_places_are_refused(tmp_path):
  """/boot/f-provision.yaml and a user-data part: neither is used."""
  root, runner = host(tmp_path)
  write_user_data(root, provision_text(GATEWAY))
  (root / "boot/f-provision.yaml").write_text(yaml.safe_dump(GATEWAY))
  boot = boot_on(root, runner)
  assert boot.run_all() == 1
  assert "two provisioning documents" in step(
    boot, "read provisioning").detail
  assert not (root / "etc/f/system.yaml").exists()
# -- interface matching -----------------------------------------------
def _udev(root, name, ifindex, id_path):
  """Record a port's ID_PATH the way udev's database does."""
  (root / "sys/class/net" / name / "ifindex").write_text(f"{ifindex}\n")
  data = root / "run/udev/data"
  data.mkdir(parents=True, exist_ok=True)
  (data / f"n{ifindex}").write_text(
    f"I:1234\nE:ID_NET_NAME_PATH=x\nE:ID_PATH={id_path}\n")
def test_an_owned_port_is_pinned_by_path_where_one_is_known(tmp_path):
  """A replacement instance has the slot, not the MAC."""
  root = make_box(tmp_path)
  _udev(root, "enp1s0", 2, "pci-0000:01:00.0")
  runner = _Runner(_bundle_writer(root))
  assert boot_on(root, runner).run_all() == 0
  ifaces = system_yaml(root)["interfaces"]
  assert ifaces["enp1s0"]["path"] == "pci-0000:01:00.0"
  assert "mac" not in ifaces["enp1s0"]
  # No path known for this one, so its MAC is what there is.
  assert ifaces["enp2s0"]["mac"] == "52:54:00:aa:bb:02"
def test_mac_pinning_is_still_available(tmp_path):
  """`--match mac`."""
  root = make_box(tmp_path)
  _udev(root, "enp1s0", 2, "pci-0000:01:00.0")
  runner = _Runner(_bundle_writer(root))
  assert boot_on(root, runner, match="mac").run_all() == 0
  assert system_yaml(root)["interfaces"]["enp1s0"]["mac"] == (
    "52:54:00:aa:bb:01")
def test_virtio_has_the_pci_path_of_its_function():
  """Mirrors DevicePathFromLink, which `show system` checks with."""
  assert firstboot.pci_path_from_link(
    "/sys/devices/pci0000:00/0000:00:05.0/virtio2") == "pci-0000:00:05.0"
  assert firstboot.pci_path_from_link(
    "/sys/devices/pci0000:00/0000:01:00.0") == "pci-0000:01:00.0"
  assert firstboot.pci_path_from_link("/sys/devices/virtual") == ""
def test_an_enslaved_port_is_not_a_port(tmp_path):
  """Azure's VF shares its NIC's MAC and sits under it as a slave."""
  root, runner = host(tmp_path)
  (root / "sys/class/net/enp2s0/master").write_text("")
  ports = firstboot.read_ports(root / "sys/class/net",
                               udev_data=root / "run/udev/data")
  assert [p.name for p in ports] == ["enp1s0"]
def test_a_pod_netns_has_its_veth_when_addressing_is_external(tmp_path):
  """No /device anywhere: a container's eth0 is a veth."""
  root = make_box(tmp_path, ports=(), appliance=False)
  eth0 = root / "sys/class/net/eth0"
  eth0.mkdir()
  (eth0 / "type").write_text("1\n")
  (eth0 / "address").write_text("0a:58:0a:f4:00:05\n")
  runner = _Runner(_bundle_writer(root))
  boot = boot_on(root, runner)
  assert boot.run_all() == 0
  assert system_yaml(root)["interfaces"] == {"eth0": {"zone": "mgmt"}}
  # Never on the appliance: there a port is hardware or it is nothing.
  assert firstboot.read_ports(root / "sys/class/net") == []
# -- the C++ half agrees ------------------------------------------------
def test_the_generated_external_document_is_one_f_sysconf_accepts(
    tmp_path):
  """The Python that writes it and the C++ that reads it, together.

  `check` accepts it, and `render networkd` has nothing to render: an
  external document is one f-sysconf generates no unit from.
  """
  binary = find_f_sysconf()
  assert binary is not None, "f-sysconf is not built; set F_BUILD_DIR"
  ports = [firstboot.Port("ens5", "52:54:00:aa:bb:01", True)]
  path = tmp_path / "system.yaml"
  path.write_text(firstboot.render_default_system(
    ports, WHEN, addressing="external"))
  check = subprocess.run([str(binary), "-c", str(path), "check"],
                         capture_output=True, text=True, check=False)
  assert check.returncode == 0, check.stderr
  rendered = subprocess.run(
    [str(binary), "-c", str(path), "--networkd-dir", str(tmp_path),
     "render", "networkd"],
    capture_output=True, text=True, check=False)
  assert rendered.returncode == 0, rendered.stderr
  assert rendered.stdout.strip() == ""
def test_the_command_line_names_each_source():
  """`--provision -`, `--provision PATH`, `--cloud-init [PATH]`."""
  parse = firstboot.build_parser().parse_args
  assert firstboot.source_from_args(parse(["--provision", "-"])) == (
    "stdin", None)
  assert firstboot.source_from_args(parse(["--provision", "/x"])) == (
    "file", "/x")
  assert firstboot.source_from_args(parse(["--cloud-init"])) == (
    "cloud-init", None)
  assert firstboot.source_from_args(
    parse(["--cloud-init", "/u", "--non-interactive"])) == (
      "cloud-init", "/u")
  assert firstboot.source_from_args(parse([])) is None
