"""`node_sockets:`: the node's own TCP sockets a `.pkt` case seeds.

The uplink asks the kernel whether a socket of the node's owns a
4-tuple (`bpf_skc_lookup_tcp`) before it gives a Service flow or a
direct server return flow a backend at the node's own address
(`fwl/fwl/node_sockets.py`). This holds the list's parsing to what it
refuses, the interpreter's answer (`held`) to the kernel's (an
established socket owns its 4-tuple, a listener none), the commands the
seeding runs, and, as root in a network namespace of the test's own,
that the seeded sockets are what the kernel then holds: established
with the 4-tuple given, the listener listening, and nothing left of
the device the routes were on.
"""

import ipaddress
import socket
import subprocess

import pytest

from fwl import bpf_runner, node_sockets, pkt

_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs a network namespace of its own (root)")


def _one(**kw):
  return node_sockets.parse([kw])[0]


class TestParse:
  """What a case may write, and what it may not."""

  def test_an_established_socket(self):
    s = _one(local="172.18.0.3:29000", remote="203.0.113.5:51000")
    assert s == node_sockets.NodeSocket(
      ipaddress.ip_address("172.18.0.3"), 29000,
      ipaddress.ip_address("203.0.113.5"), 51000, "established")
    assert s.family == socket.AF_INET

  def test_an_ipv6_socket_is_bracketed(self):
    s = _one(local="[fc00::3]:29000", remote="[2001:db8::5]:51000")
    assert s.local == ipaddress.ip_address("fc00::3")
    assert s.remote_port == 51000
    assert s.family == socket.AF_INET6

  def test_a_listener_has_no_remote(self):
    s = _one(local="172.18.0.3:29000", state="listen")
    assert (s.remote, s.remote_port, s.state) == (None, 0, "listen")
    with pytest.raises(ValueError, match="no remote"):
      _one(local="172.18.0.3:29000", remote="203.0.113.5:1",
           state="listen")

  def test_absent_is_none(self):
    assert node_sockets.parse(None) == ()

  @pytest.mark.parametrize("item,match", [
    ({"local": "172.18.0.3:29000"}, "remote"),
    ({"local": "172.18.0.3", "remote": "203.0.113.5:1"}, "address"),
    ({"local": "fc00::3:29000", "remote": "[2001:db8::5]:1"},
     "in brackets"),
    ({"local": "[172.18.0.3]:1", "remote": "203.0.113.5:1"},
     "bracketed"),
    ({"local": "172.18.0.3:0", "remote": "203.0.113.5:1"}, "1 to 65535"),
    ({"local": "172.18.0.3:70000", "remote": "203.0.113.5:1"},
     "1 to 65535"),
    ({"local": "172.18.0.3:1", "remote": "[2001:db8::5]:1"},
     "two families"),
    ({"local": "172.18.0.3:1", "remote": "203.0.113.5:1",
      "state": "time_wait"}, "state"),
    ({"local": "172.18.0.3:1", "remote": "203.0.113.5:1",
      "proto": "udp"}, "only TCP"),
    ({"local": "172.18.0.3:1", "remote": "203.0.113.5:1", "port": 1},
     "unknown"),
  ])
  def test_what_is_refused(self, item, match):
    with pytest.raises(ValueError, match=match):
      node_sockets.parse([item])

  def test_a_socket_twice_is_refused(self):
    item = {"local": "172.18.0.3:1", "remote": "203.0.113.5:1"}
    with pytest.raises(ValueError, match="twice"):
      node_sockets.parse([item, dict(item)])

  def test_not_a_list_is_refused(self):
    with pytest.raises(ValueError, match="a list"):
      node_sockets.parse({"local": "172.18.0.3:1"})


class TestHeld:
  """The interpreter's answer: an established socket on exactly the
  4-tuple, never a listener."""

  _SOCKS = node_sockets.parse([
    {"local": "172.18.0.3:29000", "remote": "203.0.113.5:51000"},
    {"local": "172.18.0.3:29001", "state": "listen"},
    {"local": "[fc00::3]:29000", "remote": "[2001:db8::5]:51000"},
  ])

  @pytest.mark.parametrize("client,cport,addr,port,want", [
    (int(ipaddress.ip_address("203.0.113.5")), 51000,
     int(ipaddress.ip_address("172.18.0.3")), 29000, True),
    ("203.0.113.5", 51001, "172.18.0.3", 29000, False),
    ("203.0.113.6", 51000, "172.18.0.3", 29000, False),
    ("203.0.113.5", 51000, "172.18.0.3", 29001, False),
    ("203.0.113.5", 51000, "172.18.0.4", 29000, False),
    (ipaddress.ip_address("2001:db8::5"), 51000,
     ipaddress.ip_address("fc00::3"), 29000, True),
    ("2001:db8::5", 51000, "fc00::4", 29000, False),
  ])
  def test_held(self, client, cport, addr, port, want):
    assert node_sockets.held(self._SOCKS, client, cport, addr,
                             port) is want

  def test_a_listener_holds_nothing(self):
    assert not node_sockets.held(self._SOCKS, "203.0.113.5", 51000,
                                 "172.18.0.3", 29001)


class TestThePktKey:
  """The case's key: on a `hook: tc_ingress` case only."""

  _CASE = """\
name: "x"
source_fw: |
  @tc_ingress(eth0)
  allow
hook: {hook}
node_sockets:
  - {{local: "172.18.0.3:29000", remote: "203.0.113.5:51000"}}
test_packet:
  builder: tcp(syn=true)
expected:
  bpf_action: allow
"""

  def test_read_for_tc_ingress(self, tmp_path):
    path = tmp_path / "a.pkt"
    path.write_text(self._CASE.format(hook="tc_ingress"))
    assert len(pkt.load(path).node_sockets) == 1

  def test_refused_for_another_hook(self, tmp_path):
    path = tmp_path / "a.pkt"
    path.write_text(self._CASE.format(hook="tc_egress"))
    with pytest.raises(ValueError, match="node_sockets"):
      pkt.load(path)


class TestSeed:
  """The commands the seeding runs, and the sockets it makes."""

  def test_the_routes_and_the_device(self):
    socks = node_sockets.parse([
      {"local": "172.18.0.3:1", "remote": "203.0.113.5:1"},
      {"local": "172.18.0.3:2", "remote": "203.0.113.5:2"},
      {"local": "[fc00::3]:1", "remote": "[2001:db8::5]:1"},
      {"local": "172.18.0.3:3", "state": "listen"},
    ])
    cmds = node_sockets.route_commands(socks)
    assert cmds[0] == ["ip", "link", "set", "lo", "up"]
    routes = [c for c in cmds if "route" in c]
    assert routes == [
      ["ip", "-4", "route", "add", "203.0.113.5/32", "dev", "fwlsk0"],
      ["ip", "-6", "route", "add", "2001:db8::5/128", "dev", "fwlsk0"]]

  def test_nothing_to_seed_runs_nothing(self):
    ran = []
    assert node_sockets.seed((), run=lambda *a, **k: ran.append(a)) == []
    assert not ran

  def test_the_device_goes_when_a_socket_cannot_be_made(self, monkeypatch):
    ran = []

    def boom(_s):
      raise OSError(1, "no")
    monkeypatch.setattr(node_sockets, "_make", boom)
    socks = node_sockets.parse([
      {"local": "172.18.0.3:1", "remote": "203.0.113.5:1"}])
    with pytest.raises(RuntimeError, match="could not make"):
      node_sockets.seed(socks, run=lambda cmd, **k: ran.append(cmd))
    assert ran[-1] == ["ip", "link", "del", "fwlsk0"]

  @_SKIP_NO_NETNS
  def test_the_kernel_holds_what_was_seeded(self):
    socks = node_sockets.parse([
      {"local": "172.18.0.3:29000", "remote": "203.0.113.5:51000"},
      {"local": "172.18.0.3:29000", "state": "listen"},
      {"local": "[fc00::3]:29000", "remote": "[2001:db8::5]:51000"},
    ])

    def look():
      ss = subprocess.run(["ss", "-Htan"], capture_output=True, text=True,
                          check=True).stdout
      links = subprocess.run(["ip", "-o", "link"], capture_output=True,
                             text=True, check=True).stdout
      return ss, links

    ss, links = bpf_runner.in_private_netns(look, (), [], socks)
    rows = sorted(" ".join(line.split()[i] for i in (0, 3, 4))
                  for line in ss.splitlines())
    assert rows == sorted([
      "ESTAB 172.18.0.3:29000 203.0.113.5:51000",
      "LISTEN 172.18.0.3:29000 0.0.0.0:*",
      "ESTAB [fc00::3]:29000 [2001:db8::5]:51000"])
    assert "fwlsk0" not in links
