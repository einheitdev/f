#!/usr/bin/env python3
"""The package on a machine with a real systemd: a throwaway QEMU/KVM
guest, the .deb installed in it with apt, and the console used as it
ships.

The dev box (tests/ui/devbox.py) has no systemd: its console is held
as the unit holds it by `unshare` and `setpriv`, which cannot apply the
unit's system call filters, start a unit, or run an `ExecCondition=`.
This is the check that can. Nothing here is emulated: the guest is an
official Debian 13 cloud image, and what runs in it is what `apt
install ./f-firewall_*.deb` and `firstboot.py` put there.

  console_vm.py fetch              download the cloud image (once)
  console_vm.py up --deb FILE      boot a new guest, install, provision
  console_vm.py ssh -- CMD...      run a command in the guest, as root
  console_vm.py walk               the checks (console_vm_walk.py)
  console_vm.py down               stop the guest and delete its disk

What it may never do, and how that is kept:

- The guest's network is QEMU's user-mode network and nothing else:
  two NICs, each on a network that exists only inside the QEMU
  process. No bridge, no tap, no address, route or rule on this
  machine. The only way in is two listeners QEMU opens on this
  machine's loopback (SSH and the console's port).
- QEMU runs in a systemd scope of its own with a memory cap and no
  swap, under a timeout: a guest that is forgotten ends by itself.
- It downloads one thing, the image, from cloud.debian.org, and
  checks it against the SHA512SUMS published beside it.
- It runs as the user that starts it: KVM needs the group `kvm`, and
  nothing here needs root on this machine.
"""

import argparse
import hashlib
import os
import pathlib
import shlex
import signal
import subprocess
import sys
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
IMAGE_DIR = "https://cloud.debian.org/images/cloud/trixie/latest/"
IMAGE = "debian-13-genericcloud-amd64.qcow2"
# The guest's two ports, by the MAC cloud-init and f see.
WAN_MAC = "52:54:00:f0:0a:01"
LAN_MAC = "52:54:00:f0:0a:02"
# The LAN that exists only inside QEMU; .15 is what its DHCP hands out.
LAN_NET = "10.9.8.0/24"
LAN_ADDRESS = "10.9.8.15"
GUEST_MEMORY_MB = 2048
SCOPE_MEMORY = "3G"
LIFETIME_S = 4 * 3600

def default_state():
  """Where the image, the disk and the logs go."""
  return pathlib.Path(os.environ.get(
      "XDG_STATE_HOME", pathlib.Path.home() / ".local" / "state")) / \
    "f-console-vm"

def run(argv, check=True, **kw):
  """Run a command on this machine, output captured as text."""
  r = subprocess.run([str(a) for a in argv], text=True, check=False,
                     capture_output=True, **kw)
  if check and r.returncode != 0:
    sys.exit(f"{shlex.join(str(a) for a in argv)}: exit {r.returncode}\n"
             f"{r.stdout}{r.stderr}")
  return r

def sha512_of(path):
  """The SHA-512 of a file, in hex."""
  h = hashlib.sha512()
  with open(path, "rb") as f:
    for block in iter(lambda: f.read(1 << 20), b""):
      h.update(block)
  return h.hexdigest()

def expected_sha512(sums_text, name):
  """The digest SHA512SUMS gives `name`, or None."""
  for line in sums_text.splitlines():
    parts = line.split()
    if len(parts) == 2 and parts[1].lstrip("*") == name:
      return parts[0]
  return None

def fetch(state):
  """Download the cloud image unless it is there, and check it."""
  image = state / IMAGE
  with urllib.request.urlopen(IMAGE_DIR + "SHA512SUMS", timeout=60) as r:
    sums = r.read().decode()
  want = expected_sha512(sums, IMAGE)
  if not want:
    sys.exit(f"{IMAGE_DIR}SHA512SUMS does not list {IMAGE}")
  if not image.exists() or sha512_of(image) != want:
    part = image.with_suffix(".part")
    print(f"downloading {IMAGE_DIR}{IMAGE}")
    with urllib.request.urlopen(IMAGE_DIR + IMAGE, timeout=60) as r, \
        open(part, "wb") as out:
      for block in iter(lambda: r.read(1 << 20), b""):
        out.write(block)
    if sha512_of(part) != want:
      part.unlink()
      sys.exit(f"{IMAGE}: the download does not match SHA512SUMS")
    part.rename(image)
  print(f"{image}: matches SHA512SUMS of {IMAGE_DIR}")
  return image

def user_data(public_key):
  """cloud-init's user-data: root may log in with this run's key, and
  nothing else is asked of cloud-init."""
  return f"""#cloud-config
hostname: f-console-vm
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - {public_key}
"""

def qemu_argv(state, ssh_port, console_port, lan_socket="", wan_net="",
              extra_fwd=(), wan_model="virtio-net-pci", lan_netdev="",
              extra_nics=()):
  """The QEMU command line: KVM, two NICs, no display.

  The first NIC is always QEMU's user-mode network (`wan_net` names
  another network than its default for it). The second is user-mode
  too, or with `lan_socket` (`listen=127.0.0.1:PORT` in one guest,
  `connect=127.0.0.1:PORT` in the other) a wire between two guests:
  a TCP connection between two QEMU processes over this machine's
  loopback, and nothing this machine's network stack routes.
  `extra_fwd` is more (loopback port, guest port) pairs on the uplink,
  for a service the walk moves to another port.

  `wan_model` is the uplink NIC's QEMU device (`e1000` for a driver
  without native XDP), `lan_netdev` a whole `-netdev` value for the
  LAN in place of either above (its id must be `lan`), and
  `extra_nics` more (netdev, device) pairs after the two.
  """
  wan = f"user,id=wan,hostfwd=tcp:127.0.0.1:{ssh_port}-:22"
  for host_port, guest_port in extra_fwd:
    wan += f",hostfwd=tcp:127.0.0.1:{host_port}-:{guest_port}"
  if wan_net:
    wan += f",net={wan_net}"
  lan = (lan_netdev or
         (f"socket,id=lan,{lan_socket}" if lan_socket else
          f"user,id=lan,restrict=on,net={LAN_NET},"
          f"hostfwd=tcp:127.0.0.1:{console_port}-{LAN_ADDRESS}:443"))
  extra = []
  for netdev, device in extra_nics:
    extra += ["-netdev", netdev, "-device", device]
  return [
      "qemu-system-x86_64", "-name", "f-console-vm",
      "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2",
      "-m", str(GUEST_MEMORY_MB), "-display", "none",
      "-serial", f"file:{state / 'serial.log'}",
      "-pidfile", str(state / "qemu.pid"),
      "-drive", f"file={state / 'disk.qcow2'},if=virtio",
      "-drive", f"file={state / 'seed.iso'},if=virtio,format=raw,readonly=on",
      # The uplink: QEMU's own NAT, and SSH from this machine's
      # loopback.
      "-netdev", wan,
      "-device", f"{wan_model},netdev=wan,mac={WAN_MAC}",
      # The LAN: a network with nothing on it but QEMU's DHCP server
      # and, from this machine's loopback, the console's port. What
      # arrives there arrives on the guest's LAN port, as a browser on
      # the LAN would.
      "-netdev", lan,
      "-device", f"virtio-net-pci,netdev=lan,mac={LAN_MAC}",
      *extra,
  ]

def scope_argv(argv, lifetime=LIFETIME_S):
  """`argv` in a systemd scope with a memory cap, under a timeout of
  `lifetime` seconds (none with 0: a guest left for somebody to use,
  stopped with `down`)."""
  timeout = ["timeout", str(lifetime)] if lifetime else []
  return ["systemd-run", "--user", "--scope", "-q",
          "-p", f"MemoryMax={SCOPE_MEMORY}", "-p", "MemorySwapMax=0",
          *timeout] + argv

def ssh_argv(state, ssh_port, command, forward=None):
  """An ssh into the guest as root, with this run's key only."""
  argv = ["ssh", "-i", state / "id_ed25519", "-p", ssh_port,
          "-o", "StrictHostKeyChecking=no",
          "-o", f"UserKnownHostsFile={state / 'known_hosts'}",
          "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
          "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
          "-o", "LogLevel=ERROR"]
  if forward:
    argv += ["-N", "-L", forward]
  return [str(a) for a in argv] + ["root@127.0.0.1"] + list(command)

def guest(state, ssh_port, script, check=True, stdin=None):
  """Run a shell script in the guest; the completed process."""
  r = subprocess.run(ssh_argv(state, ssh_port, ["sh", "-c",
                                                shlex.quote(script)]),
                     text=True, capture_output=True, check=False,
                     input=stdin)
  if check and r.returncode != 0:
    sys.exit(f"in the guest: {script}\nexit {r.returncode}\n"
             f"{r.stdout}{r.stderr}")
  return r

def provision_document(wan, lan):
  """What firstboot is told, given the names the guest gave its two
  ports: the uplink stays the host's (cloud-init addressed it, and SSH
  from this machine arrives there, so SSH is kept on it), and the LAN
  port is f's, with the address QEMU's LAN expects the guest to have.
  """
  return f"""#f-provision
system:
  addressing: external
  zones:
    wan:
      ipv6: off
    lan:
      ipv6: off
  interfaces:
    {wan}:
      zone: wan
    {lan}:
      addressing: f
      mac: "{LAN_MAC}"
      address: {LAN_ADDRESS}/24
      zone: lan
policy:
  uplink_zone: wan
  uplink_management_ports: [22]
"""

def port_names(links):
  """The guest's names for its two ports, from `ip -br link` output:
  (uplink, LAN). Raises when either MAC is not there."""
  by_mac = {}
  for line in links.splitlines():
    parts = line.split()
    if len(parts) >= 3:
      by_mac[parts[2].lower()] = parts[0]
  return by_mac[WAN_MAC], by_mac[LAN_MAC]

def down(state):
  """Stop the guest, if one runs, and delete its disk and seed."""
  pidfile = state / "qemu.pid"
  if pidfile.exists():
    pid = int(pidfile.read_text().strip() or 0)
    cmdline = pathlib.Path(f"/proc/{pid}/cmdline")
    if pid and cmdline.exists() and b"f-console-vm" in cmdline.read_bytes():
      os.kill(pid, signal.SIGTERM)
      for _ in range(50):
        if not cmdline.exists():
          break
        time.sleep(0.1)
      print(f"guest stopped (pid {pid})")
    pidfile.unlink(missing_ok=True)
  for name in ("disk.qcow2", "seed.iso", "known_hosts"):
    (state / name).unlink(missing_ok=True)

def boot(state, ssh_port, console_port, image=None, lifetime=LIFETIME_S,
         network_config="", **network):
  """Boot a new guest from the cloud image and wait for its SSH.
  `network` is `qemu_argv`'s `lan_socket`, `wan_net`, `extra_fwd`,
  `wan_model`, `lan_netdev` and `extra_nics`;
  `lifetime` is scope_argv's. `network_config` is cloud-init's
  network-config for the seed, for a guest whose uplink cloud-init's
  fallback would not pick (it takes the first NIC by name)."""
  image = image or state / IMAGE
  if not image.exists():
    sys.exit(f"no image at {image}: run `console_vm.py fetch` first")
  if not os.access("/dev/kvm", os.R_OK | os.W_OK):
    sys.exit("/dev/kvm is not usable by this user (group `kvm`); a "
             "guest without KVM is not what this check is for")
  down(state)
  key = state / "id_ed25519"
  if not key.exists():
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
         "f-console-vm", "-f", key])
  seed = state / "seed"
  seed.mkdir(exist_ok=True)
  (seed / "user-data").write_text(
      user_data(key.with_suffix(".pub").read_text().strip()))
  (seed / "meta-data").write_text(
      "instance-id: f-console-vm\nlocal-hostname: f-console-vm\n")
  config = []
  if network_config:
    (seed / "network-config").write_text(network_config)
    config = ["--network-config", seed / "network-config"]
  run(["cloud-localds", *config, state / "seed.iso", seed / "user-data",
       seed / "meta-data"])
  run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
       "-b", image, state / "disk.qcow2", "12G"])
  with open(state / "qemu.log", "ab") as log:
    subprocess.Popen(  # pylint: disable=consider-using-with
        scope_argv(qemu_argv(state, ssh_port, console_port, **network),
                   lifetime),
        stdout=log, stderr=log, stdin=subprocess.DEVNULL,
        start_new_session=True)
  (state / "ports").write_text(f"{ssh_port} {console_port}\n")
  for _ in range(120):
    if guest(state, ssh_port, "cloud-init status --wait >/dev/null; true",
             check=False).returncode == 0:
      break
    time.sleep(2)
  else:
    sys.exit(f"the guest did not answer on SSH: see {state}/serial.log")
  print("guest is up: " + guest(
      state, ssh_port, "systemctl --version | head -1; uname -r; "
      "systemd-detect-virt").stdout.replace("\n", "; "))


def package_files(deb):
  """The .debs `deb` names: itself, or every .deb in a directory (f's
  packages since 0.17, f-firewall and the packages it depends on)."""
  deb = pathlib.Path(deb)
  return sorted(deb.glob("*.deb")) if deb.is_dir() else [deb]


def install(state, ssh_port, deb, name="f-firewall.deb"):
  """Copy a .deb, or a directory's .debs, into the guest and install
  them with apt in one run; what apt and the packages' scripts said."""
  where = f"/root/{pathlib.Path(name).stem}"
  files = package_files(deb)
  guest(state, ssh_port, f"rm -rf {where}; mkdir -p {where}")
  run(["scp", "-i", state / "id_ed25519", "-P", ssh_port,
       "-o", "StrictHostKeyChecking=no",
       "-o", f"UserKnownHostsFile={state / 'known_hosts'}",
       "-o", "IdentityAgent=none", "-o", "LogLevel=ERROR",
       *files, f"root@127.0.0.1:{where}/"])
  installed = guest(
      state, ssh_port,
      "export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null "
      # A fetch through QEMU's user network can stall for good; apt's
      # own timeout and retries end it.
      f"; apt-get install -y -q -o Acquire::https::Timeout=30 "
      f"-o Acquire::http::Timeout=30 -o Acquire::Retries=5 "
      f"--allow-downgrades {where}/*.deb 2>&1")
  return installed.stdout


def up(state, deb, ssh_port, console_port):
  """Boot a new guest, install the package, provision the box."""
  boot(state, ssh_port, console_port)
  print("\n".join(install(state, ssh_port, deb).strip().splitlines()[-3:]))
  wan, lan = port_names(guest(state, ssh_port, "ip -br link").stdout)
  print(f"the guest's ports: uplink {wan}, LAN {lan}")
  provisioned = guest(
      state, ssh_port,
      "/usr/share/f/firstboot.py --non-interactive --provision -",
      check=False, stdin=provision_document(wan, lan))
  print(provisioned.stdout.strip())
  if provisioned.returncode != 0:
    sys.exit(f"firstboot: exit {provisioned.returncode}\n"
             f"{provisioned.stderr}")
  print(f"ssh: console_vm.py ssh -- ...   (127.0.0.1:{ssh_port}); the "
        f"console's port is forwarded from 127.0.0.1:{console_port} to "
        f"{LAN_ADDRESS}:443")

def main():
  """Parse the command line and do what it names."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("what", choices=["fetch", "up", "ssh", "walk", "down"])
  ap.add_argument("--state", type=pathlib.Path, default=default_state())
  ap.add_argument("--deb", type=pathlib.Path,
                  help="for `up`: the f-firewall .deb to install, or a "
                  "directory of f's packages")
  ap.add_argument("--ssh-port", type=int, default=0,
                  help="loopback port for the guest's SSH (remembered)")
  ap.add_argument("--console-port", type=int, default=0,
                  help="loopback port for the guest's console (remembered)")
  # Everything after `--` is the command for `ssh`.
  argv = sys.argv[1:]
  rest = []
  if "--" in argv:
    cut = argv.index("--")
    argv, rest = argv[:cut], argv[cut + 1:]
  args = ap.parse_args(argv)
  args.state.mkdir(parents=True, exist_ok=True)
  ports = args.state / "ports"
  if (not args.ssh_port or not args.console_port) and ports.exists():
    args.ssh_port, args.console_port = map(int, ports.read_text().split())
  if args.what == "fetch":
    fetch(args.state)
    return 0
  if args.what == "down":
    down(args.state)
    return 0
  if not args.ssh_port or not args.console_port:
    sys.exit("--ssh-port and --console-port are required the first time")
  if args.what == "up":
    if not args.deb or not args.deb.exists():
      sys.exit("--deb FILE is required: the package to install")
    up(args.state, args.deb, args.ssh_port, args.console_port)
    return 0
  if args.what == "ssh":
    return subprocess.run(ssh_argv(args.state, args.ssh_port, rest),
                          check=False).returncode
  sys.path.insert(0, str(HERE))
  import console_vm_walk  # pylint: disable=import-outside-toplevel
  return console_vm_walk.walk(args.state, args.ssh_port, args.console_port)

if __name__ == "__main__":
  sys.exit(main())
