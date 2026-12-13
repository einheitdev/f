"""The VM check of forwarding from native XDP into a port without
ndo_xdp_xmit: its QEMU wiring and how it reads the guest's answers
(deploy/image/xdp_redirect_vm.py)."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent /
                       "image"))
import console_vm  # noqa: E402
import xdp_redirect_vm as vm  # noqa: E402

def _argv(**network):
  return console_vm.qemu_argv(pathlib.Path("/s"), 2222, 0, **network)

def test_the_uplink_is_an_e1000_and_the_lan_a_virtio_wire():
  argv = _argv(**vm.network((4001, 4002)))
  devices = [argv[i + 1] for i, a in enumerate(argv) if a == "-device"]
  assert devices[0].startswith("e1000,netdev=wan,")
  assert devices[1].startswith("virtio-net-pci,netdev=lan,")
  assert devices[2] == f"virtio-net-pci,netdev=client,mac={vm.CLIENT_MAC}"

def test_the_wire_is_two_loopback_sockets_crossed():
  argv = _argv(**vm.network((4001, 4002)))
  netdevs = [argv[i + 1] for i, a in enumerate(argv) if a == "-netdev"]
  lan = next(n for n in netdevs if n.startswith("dgram,id=lan,"))
  client = next(n for n in netdevs if n.startswith("dgram,id=client,"))
  assert "local.port=4001" in lan and "remote.port=4002" in lan
  assert "local.port=4002" in client and "remote.port=4001" in client
  for n in (lan, client):
    assert n.count("127.0.0.1") == 2

def test_console_vm_keeps_its_two_virtio_nics_by_default():
  argv = _argv()
  devices = [argv[i + 1] for i, a in enumerate(argv) if a == "-device"]
  assert len(devices) == 2
  assert all(d.startswith("virtio-net-pci,") for d in devices)

def test_banners_count_only_ssh_greetings():
  out = "banner: SSH-2.0\nbanner: none\nbanner: SSH-2.0\n"
  assert vm.banners(out) == 2
  assert vm.banners("banner: none\n" * 3) == 0

def test_trace_count_reads_the_redirect_errors():
  trace = (
      "# tracer: nop\n"
      " ksoftirqd/0-15 [000] ..s1. 1.0: xdp_redirect_err: prog_id=7 "
      "action=REDIRECT ifindex=3 to_ifindex=2 err=-95\n"
      " ksoftirqd/0-15 [000] ..s1. 1.1: xdp_redirect_map_err: prog_id=7\n"
      " ksoftirqd/0-15 [000] ..s1. 1.2: xdp_redirect: prog_id=7\n")
  assert vm.trace_count(trace) == 2

def test_the_client_routes_through_the_box():
  script = vm.wire_client_script()
  assert vm.CLIENT_MAC in script
  assert f"route add default via {console_vm.LAN_ADDRESS}" in script
  assert f"ip netns add {vm.CLIENT_NS}" in script

def test_the_probe_asks_the_gateway_on_the_ssh_port():
  script = vm.probe_script(25341, tries=2)
  assert f"/dev/tcp/{vm.GATEWAY}/25341" in script
  assert "seq 2" in script

def test_cloud_init_addresses_the_uplink_by_its_mac():
  # Its fallback takes the first NIC by name, which with three NICs is
  # not necessarily the uplink, and SSH arrives on nothing.
  config = vm.network_config()
  assert console_vm.WAN_MAC in config
  assert "dhcp4: true" in config
  assert vm.CLIENT_MAC not in config

def test_the_state_is_its_own():
  assert vm.default_state().name == "f-xdp-redirect-vm"
  assert vm.default_state() != console_vm.default_state()

def test_the_owners_shape_is_two_virtio_ports():
  argv = _argv(**vm.network((4001, 4002), wan_model="virtio-net-pci"))
  devices = [argv[i + 1] for i, a in enumerate(argv) if a == "-device"]
  assert devices[0].startswith("virtio-net-pci,netdev=wan,")
  assert devices[1].startswith("virtio-net-pci,netdev=lan,")
  assert vm.WAN_MODELS == ("e1000", "virtio-net-pci")

def test_the_modes_are_read_from_ip_json():
  text = (
      '[{"ifname":"lo"},'
      '{"ifname":"enp1s0","xdp":{"mode":1,"prog":{"id":7}}},'
      '{"ifname":"enp2s0","xdp":{"mode":2,"prog":{"id":8}}}]')
  assert vm.xdp_modes(text) == {"lo": "none", "enp1s0": "native",
                                "enp2s0": "generic"}
  assert vm.xdp_modes("") == {}

def test_the_verdict_needs_the_mode_and_no_drop_when_asked():
  assert vm.verdict(3, 0, "native", None) == 0
  assert vm.verdict(0, 0, "native", None) == 1
  assert vm.verdict(3, 0, "native", "native") == 0
  assert vm.verdict(3, 0, "generic", "native") == 1
  assert vm.verdict(3, 2, "native", "native") == 1
  assert vm.verdict(3, 0, "generic", "generic") == 0

def test_wiring_the_client_again_is_harmless():
  # A reboot loses the namespace; a second wiring without one does not
  # fail on the first's.
  script = vm.wire_client_script()
  guard = script.index(f"ip netns list | grep -qw {vm.CLIENT_NS}")
  assert guard < script.index(f"ip netns add {vm.CLIENT_NS}")
