#!/usr/bin/env python3
"""Forwarding between a native-XDP port and one without ndo_xdp_xmit,
in a throwaway KVM guest (console_vm.py says what it may never do to
this machine, and keeps to it).

The home box this is about has an Intel or Mellanox LAN port (native
XDP) and a Realtek r8169 WAN port (generic XDP only, no ndo_xdp_xmit).
A frame redirected from native XDP into a port without ndo_xdp_xmit is
dropped by the kernel, with nothing but a tracepoint to say so. Here the
LAN port is virtio-net (native XDP, ndo_xdp_xmit) and the uplink an
emulated e1000 (neither), the same shape:

  guest, f installed from --deb and provisioned as an appliance
    uplink  e1000 on QEMU's user-mode network (SSH arrives here)
    LAN     virtio-net, a wire (two UDP sockets on this machine's
            loopback, inside the QEMU process) to a third NIC in the
            same guest, moved into the network namespace `client`

The cloud image's kernel has no e1000 driver, so `up` boots it once on
a virtio-net uplink, installs Debian's full kernel, and starts the same
disk again with the e1000.

`up --wan-model virtio-net-pci` is the other shape, the owner's box: two
single-queue virtio-net ports, LAN to uplink. virtio_net says it takes
frames redirected from native XDP only once a native program runs on
it, so this is the shape where fwd must attach the uplink first for the
LAN to run native from a cold start; `reboot` gives it one.

  xdp_redirect_vm.py up --deb DIR [--wan-model M]
                                     boot, install, provision, wire
  xdp_redirect_vm.py install --deb DIR
                                     install other packages over it
  xdp_redirect_vm.py reboot          reboot the guest: fwd cold-starts
  xdp_redirect_vm.py check [--expect-lan native|generic]
                                     LAN to uplink through the box
  xdp_redirect_vm.py down            stop the guest, delete its disk

`check` connects from `client` to 10.0.2.2 (QEMU's gateway, which is
this machine's loopback) on the guest's own forwarded SSH port, so the
connection crosses the box LAN to uplink, is masqueraded, and comes
back to the guest's sshd: an SSH banner in `client` is a forward that
worked. It also counts the kernel's `xdp:xdp_redirect_err` events and
shows each port's XDP mode and what `fctl status` says about it. Exit
0 when the banner arrives (and, with `--expect-lan`, the LAN port runs
in that mode and the kernel saw no redirect error); 1 when not.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import console_vm  # noqa: E402  pylint: disable=wrong-import-position

# The third NIC, the client's end of the LAN wire.
CLIENT_MAC = "52:54:00:f0:0a:03"
CLIENT_ADDRESS = "10.9.8.50/24"
CLIENT_NS = "client"
# QEMU's gateway on the uplink: this machine's loopback.
GATEWAY = "10.0.2.2"
TRACE = "/sys/kernel/tracing"
TRACE_EVENTS = ("xdp_redirect_err", "xdp_redirect_map_err")

def default_state():
  """Where the disk, the key and the logs go: never another guest's."""
  return console_vm.default_state().with_name("f-xdp-redirect-vm")

# The uplink NIC models `up` offers.
WAN_MODELS = ("e1000", "virtio-net-pci")

def network(wire_ports, wan_model="e1000"):
  """`console_vm.boot`'s network arguments for this guest.

  Args:
    wire_ports: Two free UDP ports on this machine's loopback, one for
      each end of the LAN wire.
    wan_model: The uplink's QEMU device. The cloud image's kernel has no
      e1000 driver, so the first boot is on virtio-net and installs the
      full kernel.

  Returns:
    The keyword arguments: the uplink, LAN and client virtio-net.
  """
  a, b = wire_ports

  def dgram(name, local, remote):
    return (f"dgram,id={name},local.type=inet,local.host=127.0.0.1,"
            f"local.port={local},remote.type=inet,"
            f"remote.host=127.0.0.1,remote.port={remote}")

  return {
      "wan_model": wan_model,
      "lan_netdev": dgram("lan", a, b),
      "extra_nics": [(dgram("client", b, a),
                      f"virtio-net-pci,netdev=client,mac={CLIENT_MAC}")],
  }

def network_config():
  """cloud-init's network-config: DHCP on the uplink, found by its MAC,
  and nothing on the other two NICs (f addresses the LAN port, and the
  client's end is moved into its namespace)."""
  return f"""version: 2
ethernets:
  uplink:
    match:
      macaddress: "{console_vm.WAN_MAC}"
    dhcp4: true
"""

def wire_client_script():
  """Shell, run in the guest: the third NIC into the namespace `client`,
  addressed on the LAN with the box as its gateway. Nothing when that is
  done already (a namespace does not outlive a reboot)."""
  return f"""set -e
ip netns list | grep -qw {CLIENT_NS} && exit 0
nic=$(ip -br link | awk 'tolower($3)=="{CLIENT_MAC}" {{print $1}}')
[ -n "$nic" ] || {{ echo "no NIC with {CLIENT_MAC}"; exit 1; }}
ip netns add {CLIENT_NS}
ip link set "$nic" netns {CLIENT_NS}
ip -n {CLIENT_NS} link set lo up
ip -n {CLIENT_NS} addr add {CLIENT_ADDRESS} dev "$nic"
ip -n {CLIENT_NS} link set "$nic" up
ip -n {CLIENT_NS} route add default via {console_vm.LAN_ADDRESS}
"""

def probe_script(ssh_port, tries=3):
  """Shell, run in the guest: from `client`, the guest's own SSH port
  through the box, `tries` times; prints one `banner:` line each."""
  return f"""for i in $(seq {tries}); do
  b=$(ip netns exec {CLIENT_NS} timeout 5 bash -c \\
      'exec 3<>/dev/tcp/{GATEWAY}/{ssh_port} && head -c 7 <&3' \\
      2>/dev/null)
  echo "banner: ${{b:-none}}"
done
"""

def banners(output):
  """How many probes saw an SSH banner, from `probe_script`'s output."""
  return len(re.findall(r"^banner: SSH-2\.0", output, re.M))

def xdp_modes(ip_json):
  """Each interface's XDP mode from `ip -j -d link show`: `native`,
  `generic`, `offload` or `none`."""
  names = {1: "native", 2: "generic", 3: "offload"}
  out = {}
  for link in json.loads(ip_json or "[]"):
    mode = (link.get("xdp") or {}).get("mode", 0)
    out[link.get("ifname", "")] = names.get(mode, "none")
  return out

def verdict(banner_count, drops, lan_mode, expect_lan):
  """The check's exit code: 0 when a banner came back and, where a LAN
  mode is expected, the LAN runs in it and no redirect was dropped."""
  if banner_count == 0:
    return 1
  if expect_lan and (lan_mode != expect_lan or drops != 0):
    return 1
  return 0

def trace_count(text):
  """The redirect errors in a trace buffer's text."""
  return sum(1 for line in text.splitlines()
             if any(f" {e}:" in line for e in TRACE_EVENTS))

def wait_for_fwd(sh, limit=120):
  """Wait until fwd has the datapath armed; True when it did."""
  deadline = time.monotonic() + limit
  while time.monotonic() < deadline:
    if sh("ip -o link show | grep -c xdp || true",
          check=False).stdout.strip() not in ("", "0"):
      return True
    time.sleep(2)
  return False

FULL_KERNEL_SCRIPT = """set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -y -q -o Acquire::Retries=5 linux-image-amd64 >/dev/null
# The cloud kernel has no e1000 driver; boot the full one.
rm -f /boot/vmlinuz-*-cloud-amd64 /boot/initrd.img-*-cloud-amd64
update-grub >/dev/null 2>&1
ls /boot/vmlinuz-*
"""

def restart(state, ssh_port, wire_ports, limit=300):
  """Power the guest off and start the same disk again, the uplink now
  an e1000; wait for its SSH."""
  console_vm.guest(state, ssh_port, "systemctl poweroff", check=False)
  pid = int((state / "qemu.pid").read_text().strip() or 0)
  cmdline = pathlib.Path(f"/proc/{pid}/cmdline")
  for _ in range(120):
    if not cmdline.exists():
      break
    time.sleep(1)
  else:
    sys.exit("the guest did not power off")
  argv = console_vm.qemu_argv(state, ssh_port, 0, **network(wire_ports))
  with open(state / "qemu.log", "ab") as log:
    subprocess.Popen(  # pylint: disable=consider-using-with
        console_vm.scope_argv(argv), stdout=log, stderr=log,
        stdin=subprocess.DEVNULL, start_new_session=True)
  deadline = time.monotonic() + limit
  while time.monotonic() < deadline:
    if console_vm.guest(state, ssh_port, "true",
                        check=False).returncode == 0:
      break
    time.sleep(2)
  else:
    sys.exit(f"the guest did not come back: see {state}/serial.log")
  print("guest is back: " + console_vm.guest(
      state, ssh_port, "uname -r; ip -br link | tr '\\n' ' '; "
      "for n in /sys/class/net/e*; do printf '%s=%s ' ${n##*/} "
      "$(basename $(readlink $n/device/driver)); done").stdout.replace(
          "\n", "; "))

def up(state, deb, ssh_port, wire_ports, wan_model="e1000"):
  """Boot, and for an e1000 uplink install the full kernel and restart
  on it; install f, provision, wire the client."""
  console_vm.boot(state, ssh_port, 0, network_config=network_config(),
                  **network(wire_ports, wan_model="virtio-net-pci"))
  if wan_model == "e1000":
    print(console_vm.guest(state, ssh_port,
                           FULL_KERNEL_SCRIPT).stdout.strip())
    restart(state, ssh_port, wire_ports)
  print("\n".join(console_vm.install(state, ssh_port, deb)
                  .strip().splitlines()[-3:]))
  wan, lan = console_vm.port_names(
      console_vm.guest(state, ssh_port, "ip -br link").stdout)
  print(f"the guest's ports: uplink {wan}, LAN {lan}")
  done = console_vm.guest(
      state, ssh_port,
      "/usr/share/f/firstboot.py --non-interactive --provision -",
      check=False, stdin=console_vm.provision_document(wan, lan))
  print(done.stdout.strip())
  if done.returncode != 0:
    sys.exit(f"firstboot: exit {done.returncode}\n{done.stderr}")
  console_vm.guest(state, ssh_port, wire_client_script())

def reboot(state, ssh_port, limit=300):
  """Reboot the guest, so that fwd starts cold, wait for its SSH and
  wire the client again."""
  boot_id = "cat /proc/sys/kernel/random/boot_id"
  before = console_vm.guest(state, ssh_port, boot_id).stdout.strip()
  console_vm.guest(state, ssh_port, "systemctl reboot", check=False)
  deadline = time.monotonic() + limit
  while time.monotonic() < deadline:
    time.sleep(3)
    r = console_vm.guest(state, ssh_port, boot_id, check=False)
    if r.returncode == 0 and r.stdout.strip() not in ("", before):
      break
  else:
    sys.exit(f"the guest did not come back: see {state}/serial.log")
  console_vm.guest(state, ssh_port, wire_client_script())
  print("rebooted: " + console_vm.guest(
      state, ssh_port, "uptime -p; systemctl is-active fwd.service "
      "2>/dev/null || systemctl is-active fd.service",
      check=False).stdout.replace("\n", "; "))

def install(state, deb, ssh_port):
  """Install other packages over the running box and restart fwd."""
  print("\n".join(console_vm.install(state, ssh_port, deb, name="next.deb")
                  .strip().splitlines()[-3:]))
  # A development build carries the same version as the one installed,
  # which apt takes as nothing to do; dpkg installs it regardless.
  print(console_vm.guest(
      state, ssh_port, "dpkg -i /root/next/*.deb 2>&1 | tail -n 2; "
      "systemctl restart fwd.service 2>/dev/null || "
      "systemctl restart fd.service").stdout.strip())

def check(state, ssh_port, expect_lan=None):
  """The forward, the drops the kernel saw, what the box says; 0 when
  the forward worked (and, with `expect_lan`, the LAN port runs in that
  mode and nothing was dropped)."""
  def sh(script, check=True):
    return console_vm.guest(state, ssh_port, script, check=check)

  if not wait_for_fwd(sh):
    print("fwd attached nothing within two minutes")
    return 1
  print(sh("ip -d link show | grep -E '^[0-9]+:|prog/xdp' ; "
           "for n in /sys/class/net/*; do "
           "printf '%s %s\\n' ${n##*/} "
           "$(basename $(readlink $n/device/driver) 2>/dev/null); "
           "done", check=False).stdout)
  events = " ".join(f"{TRACE}/events/xdp/{e}/enable" for e in TRACE_EVENTS)
  sh(f"for e in {events}; do echo 1 > $e; done; : > {TRACE}/trace")
  out = sh(probe_script(ssh_port), check=False).stdout
  print(out.strip())
  trace = sh(f"cat {TRACE}/trace", check=False).stdout
  drops = trace_count(trace)
  sh(f"for e in {events}; do echo 0 > $e; done", check=False)
  print(f"xdp redirect errors in the kernel's trace: {drops}")
  for line in trace.splitlines():
    if any(f" {e}:" in line for e in TRACE_EVENTS):
      print("  " + line.strip())
      break
  print(sh("fctl status 2>&1 | grep -E 'forward|xdp' || true",
           check=False).stdout.strip())
  print(sh("journalctl -b -u fwd -u fd --no-pager 2>/dev/null | "
           "grep -iE 'generic|ndo_xdp_xmit' | tail -n 6",
           check=False).stdout.strip())
  wan, lan = console_vm.port_names(sh("ip -br link").stdout)
  modes = xdp_modes(sh("ip -j -d link show", check=False).stdout)
  print(f"XDP modes: uplink {wan} {modes.get(wan)}, LAN {lan} "
        f"{modes.get(lan)}")
  ok = banners(out) > 0
  print("LAN to uplink through the box: " +
        ("FORWARDED" if ok else "NOT FORWARDED"))
  code = verdict(banners(out), drops, modes.get(lan), expect_lan)
  if expect_lan:
    print(f"LAN expected {expect_lan}: "
          + ("as expected" if code == 0 else "NOT as expected"))
  return code

def main():
  """Parse the command line and do what it names."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("what",
                  choices=["up", "install", "reboot", "check", "down"])
  ap.add_argument("--state", type=pathlib.Path, default=default_state())
  ap.add_argument("--deb", type=pathlib.Path,
                  help="a directory of f's packages, or one .deb")
  ap.add_argument("--ssh-port", type=int, default=0,
                  help="loopback port for the guest's SSH (remembered)")
  ap.add_argument("--wire-ports", type=int, nargs=2, default=(0, 0),
                  help="two loopback UDP ports for the LAN wire")
  ap.add_argument("--wan-model", choices=WAN_MODELS, default="e1000",
                  help="for `up`: the uplink's NIC (e1000: no native XDP; "
                  "virtio-net-pci: the owner's box)")
  ap.add_argument("--expect-lan", choices=["native", "generic"],
                  help="for `check`: the XDP mode the LAN port must run in")
  args = ap.parse_args()
  args.state.mkdir(parents=True, exist_ok=True)
  ports = args.state / "ports"
  if not args.ssh_port and ports.exists():
    args.ssh_port = int(ports.read_text().split()[0])
  if args.what == "down":
    console_vm.down(args.state)
    return 0
  if not args.ssh_port:
    sys.exit("--ssh-port is required the first time")
  needs_deb = args.what in ("up", "install")
  if needs_deb and (not args.deb or not args.deb.exists()):
    sys.exit("--deb is required: f's packages")
  if args.what == "up":
    if 0 in args.wire_ports:
      sys.exit("--wire-ports A B is required for `up`")
    up(args.state, args.deb, args.ssh_port, tuple(args.wire_ports),
       args.wan_model)
    return 0
  if args.what == "reboot":
    reboot(args.state, args.ssh_port)
    return 0
  if args.what == "install":
    install(args.state, args.deb, args.ssh_port)
    return 0
  return check(args.state, args.ssh_port, args.expect_lan)

if __name__ == "__main__":
  sys.exit(main())
