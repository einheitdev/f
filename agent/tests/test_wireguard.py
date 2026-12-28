"""Encryption between nodes: what the agent does for `encryption: wireguard`.

The keys (X25519 against RFC 7748, the file kept and narrowed), the
annotations a node publishes and reads, the peers and the device's
configuration, the routes into the device and the table and rules that
send pods' packets for other nodes' addresses into it, the generated
policy (no tunnel zone, the uplink's refusal of a pod's address from the
wire), and the cross-node verdicts through the translation oracle: the
receiver reads the sender by address, as natively, so the numbering need
not be shared. tests/system/test_wireguard.py runs real devices.
"""

import base64
import dataclasses
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys

import pytest

from fwl import interpreter, pkt

from f_agent import agent
from f_agent import identity as ids
from f_agent import model
from f_agent import node
from f_agent import oracle
from f_agent import translate
from f_agent import uninstall
from f_agent import wireguard
from test_reconcile import env  # noqa: F401 - the fixture

import test_dualstack as dualstack
import test_oracle as truth

FWL_DIR = pathlib.Path(__file__).resolve().parent.parent.parent / "fwl"

def _b64(hexstr):
  return base64.b64encode(bytes.fromhex(hexstr)).decode()

def _key(n):
  """A distinct well-formed key for node n."""
  return base64.b64encode(bytes([n]) * 32).decode()

def _cluster(nodes=2, dual=False, keys=True):
  c = model.Cluster()
  for i in range(1, nodes + 1):
    c.nodes[f"n{i}"] = model.Node(
      f"n{i}", (f"172.18.0.{i + 1}",), f"10.244.{i}.0/24",
      (f"fc00:f853:ccd:e793::{i + 1}",) if dual else (),
      f"fd00:10:244:{i}::/64" if dual else "",
      wg_key=_key(i) if keys else "",
      wg_endpoint=f"172.18.0.{i + 1}:51871" if keys else "")
  return c

def _wg(**kw):
  return translate.Config(node_name="n1", encryption="wireguard", **kw)

# --- Keys ---------------------------------------------------------------------

def test_x25519_gives_rfc_7748s_vectors():
  # § 5.2, the first single-step vector.
  k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2"
                    "244ba449ac4")
  u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a90"
                    "3a6d0ab1c4c")
  assert wireguard.x25519(k, u).hex() == (
    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
  # § 6.1: Alice's and Bob's public keys, and their shared secret.
  alice = _b64("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51d"
               "b92c2a")
  bob = _b64("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88"
             "e0eb")
  assert wireguard.public_key(alice) == _b64(
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
  assert wireguard.public_key(bob) == _b64(
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
  shared = wireguard.x25519(base64.b64decode(alice),
                            base64.b64decode(wireguard.public_key(bob)))
  assert shared.hex() == ("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e33"
                          "76f09b3c1e161742")

@pytest.mark.skipif(shutil.which("wg") is None, reason="no wg here")
def test_the_public_key_is_wgs():
  for _ in range(3):
    private = wireguard.generate_private_key()
    want = subprocess.run(["wg", "pubkey"], input=private + "\n",
                          capture_output=True, text=True,
                          check=True).stdout.strip()
    assert wireguard.public_key(private) == want

def test_a_new_key_is_clamped_as_wg_genkey_makes_one():
  raw = base64.b64decode(wireguard.generate_private_key(
    lambda n: b"\xff" * n))
  assert raw[0] & 7 == 0 and raw[31] & 0x80 == 0 and raw[31] & 0x40

def test_keys_are_parsed_strictly():
  k = _key(7)
  assert wireguard.parse_key(k + "\n") == k
  assert wireguard.parse_key("") is None
  assert wireguard.parse_key("not base64!") is None
  assert wireguard.parse_key(base64.b64encode(b"x" * 31).decode()) is None
  assert wireguard.parse_key(None) is None

def test_the_key_is_made_once_private_and_kept(tmp_path):
  path = tmp_path / "wireguard" / "private.key"
  key, made = wireguard.load_or_create_key(str(path))
  assert made and wireguard.parse_key(key) == key
  assert path.read_text() == key + "\n"
  assert stat.S_IMODE(path.stat().st_mode) == 0o600
  assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
  # A restart keeps it.
  again, made = wireguard.load_or_create_key(str(path))
  assert again == key and not made
  # A file others may read is narrowed.
  os.chmod(path, 0o644)
  wireguard.load_or_create_key(str(path))
  assert stat.S_IMODE(path.stat().st_mode) == 0o600

def test_a_file_that_is_no_key_is_set_aside_and_replaced(tmp_path):
  path = tmp_path / "private.key"
  path.write_text("garbage\n")
  key, made = wireguard.load_or_create_key(str(path))
  assert made and wireguard.parse_key(key) == key
  assert (tmp_path / "private.key.bad").read_text() == "garbage\n"
  assert stat.S_IMODE(path.stat().st_mode) == 0o600

def test_rotation_is_deleting_the_file(tmp_path):
  path = tmp_path / "private.key"
  first, _ = wireguard.load_or_create_key(str(path))
  path.unlink()
  second, made = wireguard.load_or_create_key(str(path))
  assert made and second != first

# --- Endpoints, annotations, peers ------------------------------------------

def test_endpoints_both_families():
  assert wireguard.format_endpoint("172.18.0.2", 51871) == "172.18.0.2:51871"
  assert wireguard.format_endpoint("fc00::2", 51871) == "[fc00::2]:51871"
  assert wireguard.parse_endpoint("172.18.0.2:51871") == ("172.18.0.2",
                                                          51871)
  assert wireguard.parse_endpoint("[fc00:0::2]:1") == ("fc00::2", 1)
  for bad in ("", "172.18.0.2", "host:51871", "1.2.3.4:0", "1.2.3.4:70000",
              "[fc00::2]51871"):
    assert wireguard.parse_endpoint(bad) is None, bad

def test_the_endpoint_is_ipv4_first_and_ipv6_on_an_ipv6_only_node():
  n = _cluster(1, dual=True).nodes["n1"]
  assert wireguard.endpoint_address(n) == "172.18.0.2"
  n6 = model.Node("n6", (), "", ("fc00::9",), "fd00:10:244:9::/64")
  assert wireguard.endpoint_address(n6) == "fc00::9"
  assert wireguard.endpoint_address(model.Node("x")) is None
  assert wireguard.overhead("172.18.0.2") == 60
  assert wireguard.overhead("fc00::9") == 80

def test_a_node_reads_its_annotations():
  n = model.Node.from_api({
    "metadata": {"name": "n2", "annotations": {
      wireguard.KEY_ANNOTATION: _key(2),
      wireguard.ENDPOINT_ANNOTATION: "172.18.0.3:51871"}},
    "spec": {"podCIDR": "10.244.2.0/24"},
    "status": {"addresses": [{"type": "InternalIP",
                              "address": "172.18.0.3"}]}})
  assert n.wg_key == _key(2) and n.wg_endpoint == "172.18.0.3:51871"
  # Not part of what compares nodes: a key changing replans nothing.
  assert n == dataclasses.replace(n, wg_key="", wg_endpoint="")
  bare = model.Node.from_api({"metadata": {"name": "n3"}})
  assert bare.wg_key == "" and bare.wg_endpoint == ""

def test_a_peer_allows_its_pods_and_its_own_addresses_both_families():
  n = _cluster(2, dual=True).nodes["n2"]
  assert wireguard.allowed_ips(n) == (
    "10.244.2.0/24", "172.18.0.3/32", "fc00:f853:ccd:e793::3/128",
    "fd00:10:244:2::/64")

def test_peers_are_the_other_nodes_with_a_key():
  c = _cluster(4)
  c.nodes["n3"] = dataclasses.replace(c.nodes["n3"], wg_key="")
  c.nodes["n4"] = dataclasses.replace(c.nodes["n4"], wg_endpoint="nowhere")
  peers, problems = wireguard.desired_peers(c.nodes, "n1", _key(1))
  assert [p.name for p in peers] == ["n2"]
  assert peers[0] == wireguard.Peer("n2", _key(2), "172.18.0.3:51871",
                                    ("10.244.2.0/24", "172.18.0.3/32"))
  assert len(problems) == 2 and problems[0].startswith("n3:")

def test_a_shared_key_makes_no_peer():
  # Two nodes under one key would be one peer, each able to send as the
  # other's pods; this node's own key on another node, the same.
  c = _cluster(4)
  c.nodes["n3"] = dataclasses.replace(c.nodes["n3"], wg_key=_key(2))
  c.nodes["n4"] = dataclasses.replace(c.nodes["n4"], wg_key=_key(1))
  peers, problems = wireguard.desired_peers(c.nodes, "n1", _key(1))
  assert peers == []
  assert any("own key" in p for p in problems)
  assert any(p.startswith("n2, n3:") for p in problems)

def test_the_device_configuration_is_what_wg_syncconf_reads():
  peers, _ = wireguard.desired_peers(_cluster(3).nodes, "n1", _key(1))
  assert wireguard.config_text(peers, 51871) == (
    "[Interface]\nListenPort = 51871\n\n"
    "[Peer]\n# n2\n"
    f"PublicKey = {_key(2)}\n"
    "AllowedIPs = 10.244.2.0/24, 172.18.0.3/32\n"
    "Endpoint = 172.18.0.3:51871\nPersistentKeepalive = 25\n\n"
    "[Peer]\n# n3\n"
    f"PublicKey = {_key(3)}\n"
    "AllowedIPs = 10.244.3.0/24, 172.18.0.4/32\n"
    "Endpoint = 172.18.0.4:51871\nPersistentKeepalive = 25\n")
  assert wireguard.config_text([], 1) == "[Interface]\nListenPort = 1\n"
  assert wireguard.config_text([], 1, _key(9)) == (
    f"[Interface]\nPrivateKey = {_key(9)}\nListenPort = 1\n")

# --- The device ---------------------------------------------------------------

class Runner:
  """`ip` and `wg` as the tests see them: every command, and canned
  JSON for the reads."""

  def __init__(self, rules=(), table=()):
    self.ran = []
    self.stdin = []
    self.rules = list(rules)
    self.table = list(table)

  def __call__(self, argv, stdin=None):
    self.ran.append(argv)
    self.stdin.append(stdin)
    if argv[:3] == ["ip", "-j", "-4"] or argv[:3] == ["ip", "-j", "-6"]:
      return json.dumps(self.rules if argv[3] == "rule" else self.table)
    return ""

def test_the_device_is_made_keyed_sized_and_kept(tmp_path):
  run = Runner()
  exists = {wireguard.DEVICE: False}
  key = tmp_path / "private.key"
  dev = wireguard.Device(str(key), 51871, run=run,
                         exists=lambda n: exists.get(n, False))
  assert dev.ensure(1440)
  assert run.ran == [
    ["ip", "link", "add", "f_wg", "type", "wireguard"],
    ["wg", "set", "f_wg", "private-key", str(key), "listen-port", "51871"],
    ["ip", "link", "set", "f_wg", "mtu", "1440", "up"]]
  assert dev.public == wireguard.public_key(key.read_text().strip())
  exists[wireguard.DEVICE] = True
  run.ran.clear()
  assert not dev.ensure(1440)
  assert run.ran == []
  # A restarted agent finds the device and sets its key again.
  dev2 = wireguard.Device(str(key), 51871, run=run, exists=lambda n: True)
  dev2.ensure(1440)
  assert dev2.public == dev.public
  assert run.ran[0][:2] == ["wg", "set"]

def test_peers_are_synced_only_when_they_change(tmp_path):
  run = Runner()
  dev = wireguard.Device(str(tmp_path / "k"), 51871, run=run,
                         exists=lambda n: True)
  peers, _ = wireguard.desired_peers(_cluster(2).nodes, "n1", _key(1))
  assert dev.sync_peers(peers)
  assert run.ran == [["wg", "syncconf", "f_wg", "/dev/stdin"]]
  assert run.stdin == [wireguard.config_text(peers, 51871, dev.private)]
  # The key is in what wg reads: syncconf clears what is left out.
  assert f"PrivateKey = {dev.private}\n" in run.stdin[0]
  assert not dev.sync_peers(peers)
  assert dev.sync_peers([]) and len(run.ran) == 2

def test_the_device_and_its_rules_are_removed(tmp_path):
  shown = [{"priority": p, "src": "10.244.1.0", "srclen": 24,
            "table": "249"} for p in wireguard.RULE_PREFS]
  run = Runner(rules=shown)
  dev = wireguard.Device(str(tmp_path / "k"), run=run, exists=lambda n: True)
  dev.remove()
  dels = [a for a in run.ran if a[3:5] == ["rule", "del"]
          or a[2:4] == ["rule", "del"]]
  # Four rules a family, as the canned read shows for both.
  assert len(dels) == 8
  assert run.ran[-1] == ["ip", "link", "del", "f_wg"]

# --- Routes -------------------------------------------------------------------

def test_every_other_nodes_pods_go_into_the_device():
  c = _cluster(3, dual=True)
  # A node with no address yet and no key: its pods are routed into the
  # device too, where no peer takes them. Never in the clear.
  c.nodes["n3"] = dataclasses.replace(c.nodes["n3"], internal_ips=(),
                                      internal_ips6=(), wg_key="")
  dev = {"dev": "f_wg", "src": "172.18.0.2"}
  assert node.desired_routes(c.nodes, "n1", dev, wireguard=True) == {
    "10.244.2.0/24": dev, "10.244.3.0/24": dev}
  dev6 = {"dev": "f_wg", "src": "fc00:f853:ccd:e793::2"}
  assert node.desired_routes(c.nodes, "n1", dev6, family=6,
                             wireguard=True) == {
    "fd00:10:244:2::/64": dev6, "fd00:10:244:3::/64": dev6}
  # The tunnel's own rule stands: no IPv4 address, no tunnel route.
  assert "10.244.3.0/24" not in node.desired_routes(
    c.nodes, "n1", {"dev": "f_vxlan", "src": "172.18.0.2"})

def test_an_ipv6_only_node_routes_its_ipv6_pods_into_the_device():
  c = model.Cluster()
  for i in (1, 2):
    c.nodes[f"n{i}"] = model.Node(f"n{i}", (), "", (f"fc00::{i}",),
                                  f"fd00:10:244:{i}::/64")
  dev6 = {"dev": "f_wg", "src": "fc00::1"}
  assert node.desired_routes(c.nodes, "n1", dev6, family=6,
                             wireguard=True) == {"fd00:10:244:2::/64": dev6}
  ran = []

  def run(argv):
    ran.append(argv)
    return "[]"
  node.sync_routes(c.nodes, "n1", run, {"dev": "f_wg", "src": None},
                   wireguard=True)
  assert ran == [["ip", "-j", "-4", "route", "show", "proto", "249"]]

def test_a_route_without_a_source_has_none():
  ran = []

  def run(argv):
    ran.append(argv)
    return "[]"
  c = _cluster(2)
  node.sync_routes(c.nodes, "n1", run, {"dev": "f_wg", "src": None},
                   wireguard=True)
  assert ran[-1] == ["ip", "-4", "route", "replace", "10.244.2.0/24", "dev",
                     "f_wg", "proto", "249"]

def test_the_rules_send_pods_to_other_nodes_through_the_table():
  assert wireguard.rules("10.244.1.0/24", 4) == {
    2490: ["from", "10.244.1.0/24", "ipproto", "tcp", "dport", "1-61439",
           "lookup", "249"],
    2491: ["from", "10.244.1.0/24", "ipproto", "udp", "dport", "1-61439",
           "lookup", "249"],
    2492: ["from", "10.244.1.0/24", "ipproto", "icmp", "lookup", "249"],
    # Then everything else, through the table of the nodes that hand
    # off: the masquerade's ports above all.
    2493: ["from", "10.244.1.0/24", "lookup", "248"]}
  assert wireguard.rules("fd00:10:244:1::/64", 6)[2492][3] == "ipv6-icmp"
  assert wireguard.rules("", 4) == {}

# `ip -j rule show` as iproute2 6.15 prints the rules above.
SHOWN = [
  {"priority": 0, "src": "all", "table": "local"},
  {"priority": 2490, "src": "10.244.1.0", "srclen": 24, "ipproto": "tcp",
   "dport_start": 1, "dport_end": 61439, "table": "249"},
  {"priority": 2491, "src": "10.244.1.0", "srclen": 24, "ipproto": "udp",
   "dport_start": 1, "dport_end": 61439, "table": "249"},
  {"priority": 2492, "src": "10.244.1.0", "srclen": 24, "ipproto": "icmp",
   "table": "249"},
  {"priority": 2493, "src": "10.244.1.0", "srclen": 24, "table": "248"},
  {"priority": 32766, "src": "all", "table": "main"},
]

def test_rules_in_place_are_left_alone():
  run = Runner(rules=SHOWN)
  assert wireguard.sync_rules("10.244.1.0/24", 4, run) == []
  assert run.ran == [["ip", "-j", "-4", "rule", "show"]]

def test_missing_or_different_rules_are_replaced():
  run = Runner(rules=[SHOWN[0], SHOWN[1], SHOWN[-1]])
  changes = wireguard.sync_rules("10.244.1.0/24", 4, run)
  assert changes == [
    "+rule 2491 from 10.244.1.0/24 ipproto udp dport 1-61439 lookup 249",
    "+rule 2492 from 10.244.1.0/24 ipproto icmp lookup 249",
    "+rule 2493 from 10.244.1.0/24 lookup 248"]
  # Another podCIDR (a node recreated under the same name): replaced.
  run = Runner(rules=SHOWN)
  changes = wireguard.sync_rules("10.244.9.0/24", 4, run)
  assert [c.split()[0] for c in changes] == ["-rule", "+rule"] * 4
  assert ["ip", "-4", "rule", "del", "pref", "2490"] in run.ran

def test_the_table_holds_every_other_nodes_addresses():
  run = Runner(table=[{"dst": "172.18.0.9", "dev": "f_wg"},
                      {"dst": "172.18.0.3", "dev": "f_wg"}])
  changes = wireguard.sync_table(_cluster(3).nodes, "n1", 4, run=run)
  assert changes == ["+172.18.0.4/32 table 249", "-172.18.0.9/32 table 249"]
  assert ["ip", "-4", "route", "replace", "172.18.0.4/32", "dev", "f_wg",
          "table", "249", "proto", "249"] in run.ran
  run = Runner()
  assert wireguard.sync_table(_cluster(2, dual=True).nodes, "n1", 6,
                              run=run) == [
    "+fc00:f853:ccd:e793::3/128 table 249"]

def test_the_handoff_table_holds_the_nodes_that_hand_off():
  c = _cluster(4, dual=True)
  for name in ("n2", "n4"):
    c.nodes[name] = dataclasses.replace(c.nodes[name],
                                        wg_handoff=wireguard.HANDOFF_ON)
  # Anything else is no: an older agent's node, a value not ours.
  c.nodes["n3"] = dataclasses.replace(c.nodes["n3"], wg_handoff="yes")
  run = Runner(table=[{"dst": "172.18.0.4", "dev": "f_wg"}])
  changes = wireguard.sync_table(c.nodes, "n1", 4, run=run,
                                 table=wireguard.HANDOFF_TABLE)
  assert changes == ["+172.18.0.3/32 table 248", "+172.18.0.5/32 table 248",
                     "-172.18.0.4/32 table 248"]
  assert ["ip", "-j", "-4", "route", "show", "table", "248", "proto",
          "249"] in run.ran
  assert ["ip", "-4", "route", "replace", "172.18.0.3/32", "dev", "f_wg",
          "table", "248", "proto", "249"] in run.ran
  assert wireguard.sync_table(c.nodes, "n1", 6, run=Runner(),
                              table=wireguard.HANDOFF_TABLE) == [
    "+fc00:f853:ccd:e793::3/128 table 248",
    "+fc00:f853:ccd:e793::5/128 table 248"]
  # This node's own word is not read: it is no route of its own.
  c.nodes["n1"] = dataclasses.replace(c.nodes["n1"],
                                      wg_handoff=wireguard.HANDOFF_ON)
  assert "172.18.0.2/32" not in wireguard.node_addresses(
    c.nodes, "n1", 4, handoff=True)

def test_a_nodes_handoff_is_read_from_its_annotation():
  n = model.Node.from_api({
    "metadata": {"name": "n2", "annotations": {
      wireguard.HANDOFF_ANNOTATION: "on"}},
    "status": {"addresses": [{"type": "InternalIP",
                              "address": "172.18.0.3"}]}})
  assert wireguard.hands_off(n)
  # Not part of what compares nodes, as the key is not.
  assert n == dataclasses.replace(n, wg_handoff="")
  assert not wireguard.hands_off(dataclasses.replace(n, wg_handoff=""))

# --- Publishing ---------------------------------------------------------------

class Client:
  def __init__(self, fail=False):
    self.sent = []
    self.fail = fail

  def send(self, method, path, body, content_type="application/json"):
    if self.fail:
      raise OSError("refused")
    self.sent.append((method, path, body, content_type))
    return {}

def test_the_key_and_endpoint_are_published_when_they_differ():
  c = Client()
  pub = wireguard.Publisher(c, "n1")
  want = wireguard.annotations(_key(1), "172.18.0.2:51871")
  assert pub.update({}, want)
  assert c.sent == [("PATCH", "/api/v1/nodes/n1",
                     {"metadata": {"annotations": want}},
                     "application/merge-patch+json")]
  assert not pub.update(dict(want), want)
  # Off: a merge patch of nulls takes them away.
  assert pub.update(dict(want), None)
  assert c.sent[-1][2] == {"metadata": {"annotations": {
    wireguard.KEY_ANNOTATION: None, wireguard.ENDPOINT_ANNOTATION: None}}}
  assert not wireguard.Publisher(Client(fail=True), "n1").update({}, want)
  # A node with none (the model's empty strings) is not patched to none.
  n = len(c.sent)
  assert not pub.update({wireguard.KEY_ANNOTATION: "",
                         wireguard.ENDPOINT_ANNOTATION: ""}, None)
  assert len(c.sent) == n

def test_the_handoff_annotation_comes_and_goes():
  c = Client()
  pub = wireguard.Publisher(c, "n1")
  base = wireguard.annotations(_key(1), "172.18.0.2:51871")
  assert wireguard.HANDOFF_ANNOTATION not in base
  on = wireguard.annotations(_key(1), "172.18.0.2:51871", handoff=True)
  assert on[wireguard.HANDOFF_ANNOTATION] == "on"
  assert pub.update(dict(base), on)
  assert c.sent[-1][2] == {"metadata": {"annotations": {
    wireguard.HANDOFF_ANNOTATION: "on"}}}
  # fd no longer holds the device there: taken away, the rest kept.
  assert pub.update(dict(on), base)
  assert c.sent[-1][2] == {"metadata": {"annotations": {
    wireguard.HANDOFF_ANNOTATION: None}}}
  assert pub.update(dict(on), None)
  assert c.sent[-1][2]["metadata"]["annotations"] == {
    wireguard.KEY_ANNOTATION: None, wireguard.ENDPOINT_ANNOTATION: None,
    wireguard.HANDOFF_ANNOTATION: None}

# --- The policy ---------------------------------------------------------------

def test_wireguard_writes_no_tunnel_whatever_routing_says():
  for routing in ("native", "tunnel"):
    p = translate.translate(_cluster(), ids.Allocator(), _wg(routing=routing))
    assert "overlay" not in p.text and "nodes" not in p.tables
    assert ", tunnel)" not in p.text
  assert not _wg(routing="tunnel").tunnel

def test_the_uplink_refuses_a_pods_address_from_the_wire():
  p = translate.translate(_cluster(), ids.Allocator(), _wg(masquerade=False))
  assert p.tables["podnets"] == {"10.244.1.0/24", "10.244.2.0/24"}
  assert p.roles["podnets"] == "cluster"
  # Attached for this alone: no masquerade, no NodePorts.
  assert translate.has_uplink(_wg(masquerade=False))
  assert ("@tc_ingress(uplink)\n"
          "# WireGuard carries every pod's packet to another node's pod,\n"
          "# and its peers' allowed IPs vouch for their sources. A pod's\n"
          "# address from the wire never went through it: refused.\n"
          "drop if pkt.src_ip in podnets and pkt.dst_ip in podnets\n"
          "allow\n") in p.text
  dual = translate.translate(_cluster(dual=True), ids.Allocator(), _wg())
  assert dual.tables["podnets6"] == {"fd00:10:244:1::/64",
                                     "fd00:10:244:2::/64"}
  assert ("drop if pkt.src_ip6 in podnets6 and pkt.dst_ip6 in podnets6"
          in dual.text)

def test_without_encryption_the_text_is_what_it_was():
  for kw in ({}, {"routing": "tunnel"}, {"nodeports": True}):
    a = translate.translate(_cluster(), ids.Allocator(),
                            translate.Config(node_name="n1", **kw))
    b = translate.translate(_cluster(), ids.Allocator(),
                            translate.Config(node_name="n1",
                                             encryption="none", **kw))
    assert a.text == b.text and "podnets" not in a.text

def test_other_nodes_nodeports_are_translated_at_the_pod():
  c = _cluster()
  s = model.Service("x", "s", ("10.96.0.10",),
                    (model.ServicePort("http", 80, "TCP", node_port=30080),),
                    type="NodePort")
  c.services[s.key] = s

  def fronts(config):
    p = translate.translate(c, ids.Allocator(), config)
    return {e.split("=")[0] for e in p.tables["services"]}
  # Node 2's NodePort, from a pod here: translated here.
  assert any(f.startswith("172.18.0.3:30080") for f in fronts(
    _wg(nodeports=True)))
  assert not any(f.startswith("172.18.0.3:30080") for f in fronts(
    translate.Config(node_name="n1", nodeports=True)))

@pytest.mark.parametrize("dual", [False, True])
def test_the_wireguard_policy_compiles(tmp_path, dual):
  p = translate.translate(_cluster(dual=dual), ids.Allocator(),
                          _wg(nodeports=True))
  src = tmp_path / "p.fw"
  src.write_text(p.text)
  code = ("import sys; from fwl.cli import main; sys.argv[0] = 'fwl'; "
          "sys.exit(main())")
  r = subprocess.run([sys.executable, "-c", code, "compile", str(src),
                      "--bundle", str(tmp_path / "b")], capture_output=True,
                     text=True, check=False,
                     env={**os.environ, "PYTHONPATH": str(FWL_DIR)})
  assert r.returncode == 0, r.stdout + r.stderr
  m = json.loads((tmp_path / "b" / "manifest.json").read_text())
  assert "podnets" in m["tables"]
  assert ("podnets6" in m["tables"]) == dual
  assert "overlay" not in m["endpoints"]["zones"]
  # The device is an endpoints zone of its own, with one program.
  assert translate.WIREGUARD_ZONE in m["endpoints"]["zones"]
  progs = [(p["zone"], p["hook"]) for p in m["endpoints"]["programs"]]
  assert progs.count((translate.WIREGUARD_ZONE, "tc_ingress")) == 1
  assert (translate.WIREGUARD_ZONE, "tc_egress") not in progs
  c = (tmp_path / "b" / f"{translate.WIREGUARD_ZONE}.tc_ingress.bpf.c"
       ).read_text()
  assert ("fwl_handoff6(ctx)" in c) == dual

def test_with_nodeports_the_device_hands_replies_to_the_uplink():
  p = translate.translate(_cluster(), ids.Allocator(), _wg(nodeports=True))
  assert "endpoints wg { handoff = uplink }\n" in p.text
  assert translate.has_handoff(_wg(nodeports=True))
  # Without NodePorts nothing is sent on, so nothing comes back; and
  # without encryption nothing comes back through a device.
  for config in (_wg(), translate.Config(node_name="n1", nodeports=True)):
    assert not translate.has_handoff(config)
    text = translate.translate(_cluster(), ids.Allocator(), config).text
    assert "handoff" not in text

def _handoff_block(plan):
  """@tc_ingress(wg) of `plan`, for fwl's interpreter."""
  program = truth.analyzer.analyze(truth.parser.parse(plan.text))
  zp = next(z for z in program.programs
            if z.zone_name == translate.WIREGUARD_ZONE)
  return dataclasses.replace(program, programs=[zp])

def test_a_nodeport_reply_through_the_device_is_handed_to_the_uplink():
  """The agent's text, run by fwl's interpreter: the reply of a flow
  this node sent on to node 2's pod, which came back through the device
  addressed to this node at a masquerade port, goes to the uplink; a
  pod's connection to the same port, with no mapping, stays."""
  plan = translate.translate(_cluster(dual=True), ids.Allocator(),
                             _wg(nodeports=True))
  block = _handoff_block(plan)
  eps = interpreter_endpoints()
  key = ("tcp", 0x0AF40205, 0xAC120002, 8080, 61703)
  nat = interpreter.NatState(mappings={key: ("dnat", 0xCB007105, 51000)})
  reply = pkt.build_packet({"proto": "tcp", "src_ip": "10.244.2.5",
                            "dst_ip": "172.18.0.2", "src_port": 8080,
                            "dst_port": 61703, "ack": True}).fields
  r = interpreter.evaluate_full(block, reply, nat=nat, endpoints=eps)
  assert r.action == interpreter.XdpAction.REDIRECT
  assert r.handed_to == "eth0"
  other = dict(reply, src_port=40000, dst_port=62000)
  r = interpreter.evaluate_full(block, other, nat=nat, endpoints=eps)
  assert r.action == interpreter.XdpAction.PASS and r.handed_to is None

def interpreter_endpoints():
  """The uplink's endpoint as fd records it on node 1."""
  from fwl import endpoint_addrs
  return endpoint_addrs.parse([
    {"ifname": "eth0", "addrs": ["172.18.0.2", "fc00:f853:ccd:e793::2"],
     "mac": "02:00:00:00:00:01", "host_mac": "02:00:00:00:00:02",
     "ident": ids.HOST, "zone": translate.UPLINK_ZONE}])

# --- The uplink, run by fwl's interpreter ------------------------------------

def _uplink(plan):
  """@tc_ingress(uplink) of `plan`, and its tables, for the interpreter."""
  dp = oracle.Datapath.__new__(oracle.Datapath)
  dp.fwl = truth.FWL
  program = truth.analyzer.analyze(truth.parser.parse(plan.text))
  return (dp._block(program, translate.UPLINK_ZONE, "tc_ingress"),
          oracle.Datapath._table_data(plan))

def _through(plan, proto, src, dst):
  block, tables = _uplink(plan)
  packet = pkt.build_packet({"proto": proto, "src_ip": src, "dst_ip": dst,
                             "src_port": 40000, "dst_port": 80,
                             "syn": True}).fields
  r = interpreter.evaluate_full(block, packet, table_data=tables,
                                endpoint_ident=ids.HOST,
                                endpoint_addrs=("172.18.0.2",),
                                services=interpreter.ServiceState())
  return r.action != interpreter.XdpAction.DROP

def test_a_pods_address_from_the_wire_is_refused_at_the_uplink():
  """What WireGuard cannot see: a packet that never went through it,
  claiming node 2's pod, for a pod here. Refused; the rest is not."""
  plan = translate.translate(_cluster(dual=True), ids.Allocator(), _wg())
  assert not _through(plan, "tcp", "10.244.2.5", "10.244.1.5")
  # This node's own pod range, forged from the wire, too.
  assert not _through(plan, "tcp", "10.244.1.6", "10.244.1.5")
  assert not _through(plan, "tcp6", "fd00:10:244:2::5", "fd00:10:244:1::5")
  # The outside reaching a pod (a reply, a routed network): untouched.
  assert _through(plan, "tcp", "203.0.113.9", "10.244.1.5")
  assert _through(plan, "tcp6", "2001:db8::9", "fd00:10:244:1::5")
  # A pod's packet for this node's own address: not a pod's policy's.
  assert _through(plan, "tcp", "10.244.2.5", "172.18.0.2")

def test_without_the_rule_the_forgery_gets_through():
  """Vacuity: the same packet through the uplink of an unencrypted node
  (masquerade gives it the zone) is let in: the rule is what refuses."""
  plan = translate.translate(_cluster(dual=True), ids.Allocator(),
                             translate.Config(node_name="n1"))
  assert _through(plan, "tcp", "10.244.2.5", "10.244.1.5")
  assert _through(plan, "tcp6", "fd00:10:244:2::5", "fd00:10:244:1::5")

# --- Cross-node verdicts: the translation oracle ----------------------------

WIREGUARD = translate.Config(encryption="wireguard")

@pytest.mark.parametrize("case", truth.CASES,
                         ids=[c["name"] for c in truth.CASES])
def test_datapath_agrees_with_the_reference_through_wireguard(case):
  """The receiver judges a pod on another node by its ipcache, as
  natively: WireGuard vouched for the address."""
  cluster = oracle.cluster_from_doc(truth.case_doc(case))
  bad = oracle.check(cluster, truth.FWL, truth.ends_of(cluster),
                     truth.PROBES, config=WIREGUARD,
                     services=truth.services_of())
  assert not bad, "\n".join(bad[:40])

@pytest.mark.parametrize("case", dualstack.CASES, ids=dualstack.IDS)
def test_datapath_agrees_with_the_reference_over_ipv6_through_wireguard(
    case):
  cluster = oracle.cluster_from_doc(dualstack.dual_doc(case, v6_blocks=True))
  bad = oracle.check(cluster, truth.FWL, dualstack.ends6(cluster),
                     truth.PROBES, config=WIREGUARD,
                     services=dualstack.services6_of(), family=6)
  assert not bad, "\n".join(bad[:40])

def test_identities_need_not_be_numbered_alike_through_wireguard():
  """Nothing carries a number between nodes: per-node numbering, which
  the tunnel cannot take (test_encap's vacuity test), changes no
  verdict here."""
  case = next(c for c in truth.CASES if c["name"] == "matchExpressions In, "
              "from any namespace")
  cluster = oracle.cluster_from_doc(truth.case_doc(case))
  numbering = {}
  for k, name in enumerate(sorted(cluster.nodes)):
    a = ids.Allocator()
    a._next["pod"] = ids.FIRST_POD + 1000 * k
    numbering[name] = a
  assert not oracle.check(cluster, truth.FWL, truth.ends_of(cluster),
                          [("TCP", 80)], config=WIREGUARD,
                          allocators=numbering)

# --- The agent ----------------------------------------------------------------

class FakeDevice(wireguard.Device):
  """A Device that runs nothing and has a fixed key."""

  def __init__(self, tmp_path):
    super().__init__(str(tmp_path / "k"), 51871, run=Runner(),
                     exists=lambda n: True)
    self.made = []
    self.removed = 0

  def load_key(self):
    self.private = _key(1)
    self.public = wireguard.public_key(self.private)
    return self.public

  def ensure(self, mtu):
    if self.public is None:
      self.load_key()
    self.made.append(mtu)
    self.mtu = mtu
    return True

  def remove(self):
    self.removed += 1
    self.mtu = None

class Pub:
  def __init__(self):
    self.calls = []

  def update(self, have, want):
    self.calls.append((have, want))
    return True

def _agent(tmp_path, monkeypatch, encryption="wireguard", uplink_mtu=1500,
           addr="172.18.0.2"):
  args = agent.build_parser().parse_args(["--node-name", "n1",
                                          "--encryption", encryption])

  class Rec:
    config = translate.Config(node_name="n1", encryption=encryption)
    tunnel_dev = None
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: ("eth0", addr))
  monkeypatch.setattr(node, "link_mtu", lambda _i: uplink_mtu)
  monkeypatch.setattr(node, "link_exists", lambda _n: False)
  dev, pub = FakeDevice(tmp_path), Pub()
  return agent.Agent(args, None, agent.Store(), Rec(), None, wg=dev,
                     wg_publisher=pub), dev, pub

def test_the_agent_makes_the_device_and_publishes_its_key(
    tmp_path, monkeypatch):
  a, dev, pub = _agent(tmp_path, monkeypatch)
  me = _cluster(1, keys=False).nodes["n1"]
  a.ensure_wireguard(me)
  # The uplink's 1500 less IPv4 WireGuard's 60, for the pods too.
  assert dev.made == [1440] and a.pod_mtu(me) == 1440
  have, want = pub.calls[-1]
  assert have == {wireguard.KEY_ANNOTATION: "",
                  wireguard.ENDPOINT_ANNOTATION: "",
                  wireguard.HANDOFF_ANNOTATION: ""}
  assert want == {wireguard.KEY_ANNOTATION: dev.public,
                  wireguard.ENDPOINT_ANNOTATION: "172.18.0.2:51871"}
  assert a.tunnel_route(me) == {"dev": "f_wg", "src": "172.18.0.2"}
  # Sized once.
  a.ensure_wireguard(me)
  assert dev.made == [1440]

def test_an_ipv6_endpoint_costs_80(tmp_path, monkeypatch):
  a, dev, pub = _agent(tmp_path, monkeypatch, uplink_mtu=1500,
                       addr=None)
  me = model.Node("n1", (), "", ("fc00::2",), "fd00:10:244:1::/64")
  a.ensure_wireguard(me)
  assert dev.made == [1420]
  assert pub.calls[-1][1][wireguard.ENDPOINT_ANNOTATION] == "[fc00::2]:51871"
  assert a.tunnel_route(me, 6) == {"dev": "f_wg", "src": "fc00::2"}
  assert a.tunnel_route(me, 4) == {"dev": "f_wg", "src": None}

def test_the_agent_syncs_peers_table_and_rules(tmp_path, monkeypatch):
  a, dev, _pub = _agent(tmp_path, monkeypatch)
  c = _cluster(3)
  a.ensure_wireguard(c.nodes["n1"])
  a.sync_wireguard(c, c.nodes["n1"])
  assert dev.applied.count("[Peer]") == 2
  assert a.stats.gauge("wireguard_peers") == 2
  ran = dev.run.ran
  assert ["ip", "-4", "rule", "add", "pref", "2492", "from",
          "10.244.1.0/24", "ipproto", "icmp", "lookup", "249"] in ran
  assert ["ip", "-4", "route", "replace", "172.18.0.4/32", "dev", "f_wg",
          "table", "249", "proto", "249"] in ran

def test_without_encryption_a_left_device_is_removed_once(
    tmp_path, monkeypatch):
  a, dev, pub = _agent(tmp_path, monkeypatch, encryption="none")
  me = _cluster(1).nodes["n1"]
  a.ensure_wireguard(me)
  a.ensure_wireguard(me)
  assert dev.removed == 1
  assert pub.calls == [({wireguard.KEY_ANNOTATION: _key(1),
                         wireguard.ENDPOINT_ANNOTATION: "172.18.0.2:51871",
                         wireguard.HANDOFF_ANNOTATION: ""},
                        None)]
  assert a.tunnel_route(me) is None

def test_with_encryption_the_vxlan_device_is_removed(tmp_path, monkeypatch):
  a, _dev, _pub = _agent(tmp_path, monkeypatch)
  monkeypatch.setattr(node, "link_exists",
                      lambda n: n == node.TUNNEL_DEVICE)
  gone = []
  monkeypatch.setattr(node, "remove_tunnel", lambda: gone.append(1))
  a.ensure_wireguard(_cluster(1).nodes["n1"])
  assert gone == [1]

def test_the_uplink_is_attached_for_encryption_alone(env):  # noqa: F811
  fd, rec, config, _paths, _compiled, _tmp = env
  rec.config = dataclasses.replace(config, encryption="wireguard",
                                   masquerade=False)
  rec.uplink, rec.uplink_addr, rec.uplink_mac = ("eth0", "172.18.0.2",
                                                 "02:00:00:00:00:01")
  plan = translate.translate(_cluster(), ids.Allocator(), rec.config)
  rec.sync(plan, {}, lambda n: True)
  assert fd.endpoints["eth0"]["ident"] == ids.HOST
  assert fd.endpoints["eth0"]["addrs"] == ["172.18.0.2"]
  # Not without it.
  fd2, rec2 = type(fd)(), rec
  rec2.fd = fd2
  rec2.config = dataclasses.replace(config, masquerade=False)
  rec2.sync(translate.translate(_cluster(), ids.Allocator(), rec2.config),
            {}, lambda n: True)
  assert "eth0" not in fd2.endpoints

def test_the_device_is_attached_to_the_handoff_zone(env):  # noqa: F811
  fd, rec, config, _paths, _compiled, _tmp = env
  rec.config = dataclasses.replace(config, encryption="wireguard",
                                   nodeports=True)
  rec.uplink, rec.uplink_addr, rec.uplink_mac = ("eth0", "172.18.0.2",
                                                 "02:00:00:00:00:01")
  plan = translate.translate(_cluster(), ids.Allocator(), rec.config)
  # Not before the agent has made the device.
  rec.sync(plan, {}, lambda n: True)
  assert "f_wg" not in fd.endpoints and not rec.handoff_ready
  rec.wg_dev = "f_wg"
  rec.sync(plan, {}, lambda n: True)
  assert fd.endpoints["f_wg"]["ident"] == ids.REMOTE_NODE
  assert "addrs" not in fd.endpoints["f_wg"]
  assert ("attach", "f_wg", ids.REMOTE_NODE, False) in fd.calls
  assert rec.handoff_ready
  # fd lists it in the zone: held, nothing to attach.
  fd.endpoints["f_wg"]["zone"] = translate.WIREGUARD_ZONE
  n = len(fd.calls)
  rec.sync(plan, {}, lambda n: True)
  assert not [c for c in fd.calls[n:] if c[:2] == ("attach", "f_wg")]
  assert rec.handoff_ready
  # Gone from fd (the device made again): not held until attached.
  assert not rec._handoff_held({"endpoints": []})
  # Without NodePorts nothing is handed off (its zone is an L3
  # device's alone).
  rec.config = dataclasses.replace(rec.config, nodeports=False)
  plan = translate.translate(_cluster(), ids.Allocator(), rec.config)
  rec.sync(plan, {}, lambda n: True)
  assert not rec.handoff_ready

def test_without_nodeports_the_device_is_attached_to_its_zone(
    env):  # noqa: F811
  # Its zone (`l3 = on`) runs nothing of f's until a FirewallPolicy
  # decides what the node sends through it; fd holds the device there
  # all the same, and nothing hands off.
  fd, rec, config, _paths, _compiled, _tmp = env
  rec.config = dataclasses.replace(config, encryption="wireguard",
                                   nodeports=False)
  rec.uplink, rec.uplink_addr, rec.uplink_mac = ("eth0", "172.18.0.2",
                                                 "02:00:00:00:00:01")
  plan = translate.translate(_cluster(), ids.Allocator(), rec.config)
  assert "endpoints wg { l3 = on }" in plan.text
  assert "@tc_egress(wg)" not in plan.text
  rec.wg_dev = "f_wg"
  rec.sync(plan, {}, lambda n: True)
  assert fd.endpoints["f_wg"]["ident"] == ids.REMOTE_NODE
  assert ("attach", "f_wg", ids.REMOTE_NODE, False) in fd.calls
  assert not rec.handoff_ready

def test_the_handoff_is_said_once_fd_holds_the_device(tmp_path,
                                                      monkeypatch):
  a, dev, pub = _agent(tmp_path, monkeypatch)
  me = _cluster(1, keys=False).nodes["n1"]
  a.ensure_wireguard(me)
  assert a.rec.wg_dev == dev.name
  assert wireguard.HANDOFF_ANNOTATION not in pub.calls[-1][1]
  a.rec.handoff_ready = True
  a.ensure_wireguard(me)
  assert pub.calls[-1][1][wireguard.HANDOFF_ANNOTATION] == "on"

def test_the_agent_syncs_the_handoff_table(tmp_path, monkeypatch):
  a, dev, _pub = _agent(tmp_path, monkeypatch)
  c = _cluster(3)
  c.nodes["n3"] = dataclasses.replace(c.nodes["n3"],
                                      wg_handoff=wireguard.HANDOFF_ON)
  a.ensure_wireguard(c.nodes["n1"])
  a.sync_wireguard(c, c.nodes["n1"])
  ran = dev.run.ran
  assert ["ip", "-4", "route", "replace", "172.18.0.4/32", "dev", "f_wg",
          "table", "248", "proto", "249"] in ran
  assert not [r for r in ran if "172.18.0.3/32" in r and "248" in r]
  assert ["ip", "-4", "rule", "add", "pref", "2493", "from",
          "10.244.1.0/24", "lookup", "248"] in ran

def test_the_flags_and_the_environment(monkeypatch):
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.encryption == "none"
  assert args.wireguard_port == 51871
  assert args.wireguard_key == "/var/lib/f/wireguard/private.key"
  monkeypatch.setenv("F_ENCRYPTION", "wireguard")
  monkeypatch.setenv("F_WIREGUARD_PORT", "51999")
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.encryption == "wireguard" and args.wireguard_port == 51999
  with pytest.raises(SystemExit):
    agent.build_parser().parse_args(["--node-name", "n1", "--encryption",
                                     "ipsec"])

def test_a_port_that_is_none_is_refused():
  assert agent.main(["--node-name", "n1", "--encryption", "wireguard",
                     "--wireguard-port", "70000"]) == 2

def test_uninstall_removes_the_device(tmp_path):
  removed = []

  class Api:
    def get(self, path):
      return {"metadata": {"deletionTimestamp": "now"}}
  conf, cni_bin, run_dir = (tmp_path / d for d in ("conf", "bin", "run"))
  for d in (conf, cni_bin, run_dir):
    d.mkdir()
  assert uninstall.pre_stop(Api(), "kube-system", "f", str(conf),
                            str(cni_bin), str(run_dir), routes=False,
                            remove_tunnel=lambda: None,
                            remove_wireguard=lambda: removed.append(1))
  assert removed == [1]

def test_no_cni_configuration_before_the_device_is_up(tmp_path, monkeypatch):
  """The pods' MTU is the device's: a pod made before the device is up
  would get the uplink's, which the device cannot carry."""
  conf, run = tmp_path / "conf", tmp_path / "run"
  conf.mkdir()
  run.mkdir()
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--cni-conf-dir", str(conf), "--run-dir",
     str(run), "--record-dir", str(tmp_path / "records"), "--encryption",
     "wireguard"])

  class Rec:
    ready = True
    config = _wg()
    tunnel_dev = None
    uplink = "eth0"

    def sync(self, plan, records, exists):
      del plan, records, exists
      return {"compiled": False, "entries": 0, "relabels": 0}

  class Alloc:
    def save(self):
      pass

  monkeypatch.setattr(translate, "translate", lambda *a, **k: object())
  monkeypatch.setattr(node, "sync_routes", lambda *a, **k: [])
  monkeypatch.setattr(node, "link_exists", lambda _n: False)
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: (None, None))
  dev = FakeDevice(tmp_path)
  a = agent.Agent(args, None, agent.Store(), Rec(), Alloc(), wg=dev,
                  wg_publisher=Pub())
  c = _cluster(2)
  # No interface holds the node's address yet: the device waits, and so
  # does the configuration.
  a.once(c)
  assert dev.made == [] and not (conf / node.CONFLIST).exists()
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: ("eth0", "172.18.0.2"))
  monkeypatch.setattr(node, "link_mtu", lambda _i: 1500)
  a.once(c)
  doc = json.loads((conf / node.CONFLIST).read_text())
  assert doc["plugins"][0]["mtu"] == 1440

def test_a_table_that_does_not_exist_yet_is_empty():
  # `ip route show table 249` before any route was put in it: exit 2,
  # "Error: ipv4: FIB table does not exist." -- not a failure.
  ran = []

  def run(argv, stdin=None):
    ran.append(argv)
    if argv[:3] == ["ip", "-j", "-4"]:
      raise subprocess.CalledProcessError(
        2, argv, stderr="Error: ipv4: FIB table does not exist.\n")
    return ""
  assert wireguard.sync_table(_cluster(2).nodes, "n1", 4, run=run) == [
    "+172.18.0.3/32 table 249"]

  def broken(argv, stdin=None):
    raise subprocess.CalledProcessError(1, argv, stderr="Operation not "
                                        "permitted")
  with pytest.raises(subprocess.CalledProcessError):
    wireguard.sync_table(_cluster(2).nodes, "n1", 4, run=broken)

# --- Reverse-path filtering ---------------------------------------------------

def test_rp_filter_goes_off_on_the_device_alone():
  # kind's nodes: all 1, eth0 2, lo 0, default 1, the device 1.
  values = {"all": 1, "default": 1, "eth0": 2, "lo": 0, "f_wg": 1,
            "veth1": 0}
  writes = wireguard.rp_filter_writes(values)
  # Every other interface keeps what it had in effect, raised first;
  # `all` goes last.
  assert writes == [("lo", 1), ("veth1", 1), ("f_wg", 0), ("all", 0)]
  after = dict(values, **dict(writes))
  for name in values:
    want = 0 if name == "f_wg" else max(values["all"], values[name])
    if name not in ("all", "default"):
      assert max(after["all"], after[name]) == want, name
  # A node that filters nothing: only the device, if at all.
  assert wireguard.rp_filter_writes({"all": 0, "f_wg": 1}) == [("f_wg", 0)]
  assert wireguard.rp_filter_writes({"all": 0, "f_wg": 0}) == []
  # Loose everywhere: kept loose.
  assert wireguard.rp_filter_writes({"all": 2, "default": 0, "eth0": 0,
                                     "f_wg": 0}) == [
    ("default", 2), ("eth0", 2), ("all", 0)]

def test_prepare_makes_the_device_and_writes_the_files(tmp_path):
  for name, v in (("all", 1), ("default", 1), ("eth0", 2), ("lo", 0)):
    (tmp_path / name).mkdir()
    (tmp_path / name / "rp_filter").write_text(f"{v}\n")
  ran = []

  def run(argv, stdin=None):
    ran.append(argv)
    # The device appears with the node's default.
    (tmp_path / "f_wg").mkdir()
    (tmp_path / "f_wg" / "rp_filter").write_text("1\n")
    return ""
  writes = wireguard.prepare(str(tmp_path), run=run, exists=lambda n: False)
  assert ran == [["ip", "link", "add", "f_wg", "type", "wireguard"]]
  assert writes == [("lo", 1), ("f_wg", 0), ("all", 0)]
  assert wireguard.read_rp_filter(str(tmp_path)) == {
    "all": 0, "default": 1, "eth0": 2, "lo": 1, "f_wg": 0}
  assert wireguard.effective_rp_filter(str(tmp_path)) == 0
  assert wireguard.effective_rp_filter(str(tmp_path), "nope") is None
  # Again: nothing to do.
  assert wireguard.prepare(str(tmp_path), run=run,
                           exists=lambda n: True) == []

def test_prepare_wireguard_does_nothing_without_encryption():
  called = []
  assert agent.prepare_wireguard(translate.Config(),
                                 lambda: called.append(1)) == 0
  assert called == []
  assert agent.prepare_wireguard(_wg(), lambda: [("f_wg", 0)]) == 0

  def fails():
    raise subprocess.CalledProcessError(2, ["ip"], stderr="no module")
  assert agent.prepare_wireguard(_wg(), fails) == 1

def test_a_filtering_device_is_said(tmp_path, monkeypatch, caplog):
  a, _dev, _pub = _agent(tmp_path, monkeypatch)
  a.check_rp_filter(lambda device: 1)
  assert "rp_filter 1" in caplog.text
  caplog.clear()
  a.check_rp_filter(lambda device: 0)
  a.check_rp_filter(lambda device: None)
  assert caplog.text == ""
