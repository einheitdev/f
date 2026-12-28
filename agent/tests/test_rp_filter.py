"""Reverse-path filtering with the tunnel (node.py, "Reverse-path
filtering"): what is loosened and what is left, the log, the /status
fact, the record, and the uninstall putting it back. Every sysctl is a
file under a temporary directory: no test reads or writes the box's.

The kernel's side, strict filtering dropping the tunnel's answers and
loose letting them by, is tests/system/test_rp_filter.py, as root in
namespaces of its own.
"""

import json
import logging

import pytest

from f_agent import agent
from f_agent import model
from f_agent import node
from f_agent import status
from f_agent import translate
from f_agent import uninstall
from test_uninstall import FakeClient
from test_uninstall import _node

def _sysctl(tmp_path, values):
  """A node.Sysctl over files: {"all": 1, "eth0": 0, ...} as
  net/ipv4/conf/<dev>/rp_filter."""
  root = tmp_path / "sys"
  for dev, value in values.items():
    d = root / "net" / "ipv4" / "conf" / dev
    d.mkdir(parents=True)
    (d / "rp_filter").write_text(f"{value}\n")
  return node.Sysctl(str(root))

def _value(sysctl, dev):
  return int(sysctl.get(node.rp_filter_key(dev)))

class Refusing(node.Sysctl):
  """Reads, and refuses every write as a read-only /proc/sys does."""

  def set(self, key, value):
    raise OSError(30, "Read-only file system")

def test_the_sysctl_reads_and_writes_files(tmp_path):
  s = _sysctl(tmp_path, {"eth0": 1})
  assert s.get("net/ipv4/conf/eth0/rp_filter") == "1"
  assert s.get("net/ipv4/conf/nope/rp_filter") is None
  s.set("net/ipv4/conf/eth0/rp_filter", 2)
  assert (tmp_path / "sys/net/ipv4/conf/eth0/rp_filter").read_text() == (
    "2\n")

def test_a_vlan_interface_keeps_its_dot(tmp_path):
  # sysctl(8) reads a dot as a slash; the file's name has the dot.
  s = _sysctl(tmp_path, {"all": 0, "eth0.100": 1})
  got = node.loosen_rp_filter(["eth0.100"], s)
  assert got["changed"] == [("eth0.100", 1, 2)]
  assert _value(s, "eth0.100") == 2

@pytest.mark.parametrize("every,dev,want,changed", [
  # Strict on the device: loose.
  (0, 1, 2, True),
  (1, 1, 2, True),
  # Strict by `all`, the device's own 0: the kernel takes the larger,
  # so it is strict; only the device's key is written.
  (1, 0, 2, True),
  # Off in effect: stays off.
  (0, 0, 0, False),
  # Loose in effect, by the device or by `all`: left.
  (0, 2, 2, False),
  (1, 2, 2, False),
  (2, 1, 1, False),
  (2, 0, 0, False),
  (2, 2, 2, False),
])
def test_only_strict_in_effect_is_loosened(tmp_path, every, dev, want,
                                           changed):
  s = _sysctl(tmp_path, {"all": every, "eth0": dev})
  got = node.loosen_rp_filter(["eth0"], s)
  assert _value(s, "eth0") == want
  # `all` is never written.
  assert _value(s, "all") == every
  assert bool(got["changed"]) is changed
  assert got["devices"]["eth0"] == {"value": want,
                                    "effective": max(every, want)}
  assert got["all"] == every

def test_loosened_twice_changes_nothing_the_second_time(tmp_path):
  s = _sysctl(tmp_path, {"all": 1, "eth0": 1, "f_vxlan": 1})
  first = node.loosen_rp_filter(["eth0", "f_vxlan"], s)
  assert first["changed"] == [("eth0", 1, 2), ("f_vxlan", 1, 2)]
  again = node.loosen_rp_filter(["eth0", "f_vxlan"], s)
  assert again["changed"] == []
  assert again["devices"]["f_vxlan"]["effective"] == 2

def test_a_device_with_no_key_is_left_out(tmp_path):
  s = _sysctl(tmp_path, {"all": 1, "eth0": 1})
  got = node.loosen_rp_filter(["eth0", "gone0"], s)
  assert set(got["devices"]) == {"eth0"}
  assert got["refused"] == {}

def test_a_read_only_proc_sys_is_refused_and_said(tmp_path):
  _sysctl(tmp_path, {"all": 1, "eth0": 0})
  s = Refusing(str(tmp_path / "sys"))
  got = node.loosen_rp_filter(["eth0"], s)
  assert got["changed"] == []
  assert list(got["refused"]) == ["eth0"]
  assert got["devices"]["eth0"] == {"value": 0, "effective": 1}

def test_no_all_key_reads_as_off(tmp_path):
  s = _sysctl(tmp_path, {"eth0": 1})
  assert node.loosen_rp_filter(["eth0"], s)["all"] == 0

def test_the_record_keeps_the_first_old_value(tmp_path):
  run = tmp_path / "run"
  node.remember_rp_filter(str(run), [("eth0", 1, 2)])
  # An agent started again, or a value set strict again and loosened
  # again: what the node had first stays.
  node.remember_rp_filter(str(run), [("eth0", 0, 2), ("f_vxlan", 1, 2)])
  assert json.loads((run / node.RP_RECORD).read_text()) == {
    "eth0": {"was": 1, "set": 2}, "f_vxlan": {"was": 1, "set": 2}}

def test_restore_puts_back_only_what_is_still_the_agents(tmp_path):
  run = tmp_path / "run"
  s = _sysctl(tmp_path, {"all": 1, "eth0": 2, "eth1": 0})
  node.remember_rp_filter(str(run), [("eth0", 1, 2), ("eth1", 1, 2),
                                     ("f_vxlan", 1, 2)])
  back = node.restore_rp_filter(str(run), s)
  # eth1 was set to 0 by someone since: theirs. f_vxlan is gone.
  assert back == [("eth0", 2, 1)]
  assert _value(s, "eth0") == 1
  assert _value(s, "eth1") == 0
  assert not (run / node.RP_RECORD).exists()
  assert node.restore_rp_filter(str(run), s) == []

def test_restore_with_a_refused_write_goes_on(tmp_path):
  run = tmp_path / "run"
  _sysctl(tmp_path, {"eth0": 2})
  node.remember_rp_filter(str(run), [("eth0", 1, 2)])
  assert node.restore_rp_filter(str(run),
                                Refusing(str(tmp_path / "sys"))) == []

def test_the_uplinks_are_the_interfaces_holding_the_ipv4_addresses():
  links = [
    {"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]},
    {"ifname": "eth0", "addr_info": [{"local": "172.18.0.2"}]},
    {"ifname": "eth1", "addr_info": [{"local": "10.0.0.2"}]},
    {"ifname": "eth2", "addr_info": [{"local": "192.0.2.9"}]},
  ]
  ran = []

  def run(argv):
    ran.append(argv)
    return json.dumps(links)
  assert node.ipv4_links_of(("10.0.0.2", "172.18.0.2", "fd00::2"),
                            run) == ["eth0", "eth1"]
  assert ran == [["ip", "-j", "-4", "addr", "show"]]
  # IPv6 alone: no IPv4 filtering to loosen, nothing asked.
  assert node.ipv4_links_of(("fd00::2",), run) == []
  assert len(ran) == 1

def test_host_sysctl_is_the_mounted_one_when_there(tmp_path, monkeypatch):
  monkeypatch.undo()
  monkeypatch.setattr(node, "HOST_PROC_SYS", str(tmp_path / "proc/sys"))
  assert node.host_sysctl().root == "/proc/sys"
  (tmp_path / "proc/sys/net").mkdir(parents=True)
  assert node.host_sysctl().root == str(tmp_path / "proc/sys")

# --- The agent ---------------------------------------------------------------

def _agent(tmp_path, sysctl, routing="tunnel", tunnel_dev="f_vxlan"):
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--routing", routing, "--run-dir",
     str(tmp_path / "run")])

  class Rec:
    config = translate.Config(node_name="n1", routing=routing)

  Rec.tunnel_dev = tunnel_dev
  return agent.Agent(args, None, agent.Store(), Rec(), None, sysctl=sysctl)

def _me():
  return model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")

def test_the_agent_loosens_logs_records_and_reports(tmp_path, monkeypatch,
                                                    caplog):
  s = _sysctl(tmp_path, {"all": 1, "eth0": 1, "f_vxlan": 0})
  monkeypatch.setattr(node, "ipv4_links_of", lambda addrs: ["eth0"])
  a = _agent(tmp_path, s)
  with caplog.at_level(logging.INFO, logger="f-agent"):
    a.loosen_rp_filter(_me())
  assert _value(s, "eth0") == 2 and _value(s, "f_vxlan") == 2
  assert _value(s, "all") == 1
  said = [r.getMessage() for r in caplog.records if "rp_filter" in
          r.getMessage()]
  assert len(said) == 2
  assert "net.ipv4.conf.eth0.rp_filter 1 -> 2 (loose)" in said[0]
  assert "net.ipv4.conf.f_vxlan.rp_filter 0 -> 2 (loose)" in said[1]
  assert json.loads((tmp_path / "run" / node.RP_RECORD).read_text()) == {
    "eth0": {"was": 1, "set": 2}, "f_vxlan": {"was": 0, "set": 2}}
  fact = a.state.facts()["rp_filter"]
  assert fact == {"all": 1, "refused": [], "devices": {
    "eth0": {"value": 2, "effective": 2},
    "f_vxlan": {"value": 2, "effective": 2}}}
  assert status.problems({"rp_filter": fact, "fd": {"up": True},
                          "sync": {"last_ok_age_s": 1},
                          "cni": {"configured": True}}) == []
  # The next pass: nothing to change, nothing said.
  caplog.clear()
  with caplog.at_level(logging.INFO, logger="f-agent"):
    a.loosen_rp_filter(_me())
  assert not [r for r in caplog.records if "rp_filter" in r.getMessage()]
  # Strict again (systemd-sysctl applied the node's files again):
  # loosened again, and said again.
  s.set(node.rp_filter_key("eth0"), 1)
  with caplog.at_level(logging.INFO, logger="f-agent"):
    a.loosen_rp_filter(_me())
  assert _value(s, "eth0") == 2
  assert any("eth0.rp_filter 1 -> 2" in r.getMessage()
             for r in caplog.records)

def test_off_and_loose_are_left_and_not_said(tmp_path, monkeypatch, caplog):
  s = _sysctl(tmp_path, {"all": 0, "eth0": 0, "f_vxlan": 2})
  monkeypatch.setattr(node, "ipv4_links_of", lambda addrs: ["eth0"])
  a = _agent(tmp_path, s)
  with caplog.at_level(logging.INFO, logger="f-agent"):
    a.loosen_rp_filter(_me())
  assert _value(s, "eth0") == 0 and _value(s, "f_vxlan") == 2
  assert not [r for r in caplog.records if "rp_filter" in r.getMessage()]
  assert not (tmp_path / "run" / node.RP_RECORD).exists()
  assert a.state.facts()["rp_filter"]["devices"]["eth0"] == {
    "value": 0, "effective": 0}

def test_refused_is_an_error_once_and_a_problem(tmp_path, monkeypatch,
                                                caplog):
  _sysctl(tmp_path, {"all": 1, "eth0": 1, "f_vxlan": 2})
  s = Refusing(str(tmp_path / "sys"))
  monkeypatch.setattr(node, "ipv4_links_of", lambda addrs: ["eth0"])
  a = _agent(tmp_path, s)
  with caplog.at_level(logging.INFO, logger="f-agent"):
    a.loosen_rp_filter(_me())
    a.loosen_rp_filter(_me())
  errors = [r for r in caplog.records if r.levelno == logging.ERROR]
  assert len(errors) == 1
  assert "eth0" in errors[0].getMessage()
  fact = a.state.facts()["rp_filter"]
  assert fact["refused"] == ["eth0"]
  said = status.problems({"rp_filter": fact, "fd": {"up": True},
                          "sync": {"last_ok_age_s": 1},
                          "cni": {"configured": True}})
  assert len(said) == 1 and "eth0" in said[0]

def test_nothing_before_the_device_or_without_the_tunnel(tmp_path,
                                                         monkeypatch):
  s = _sysctl(tmp_path, {"all": 1, "eth0": 1})
  monkeypatch.setattr(node, "ipv4_links_of", lambda addrs: ["eth0"])
  a = _agent(tmp_path, s, tunnel_dev=None)
  a.loosen_rp_filter(_me())
  assert _value(s, "eth0") == 1
  assert a.state.facts()["rp_filter"] is None

def test_a_pass_loosens_only_with_the_tunnel(tmp_path, monkeypatch):
  # Through _before, as every pass runs it: natively routed, nothing.
  calls = []
  monkeypatch.setattr(agent.Agent, "ensure_tunnel", lambda self, me: None)
  monkeypatch.setattr(agent.Agent, "ensure_wireguard",
                      lambda self, me: None)
  monkeypatch.setattr(agent.Agent, "loosen_rp_filter",
                      lambda self, me: calls.append(me.name))
  c = model.Cluster()
  c.nodes["n1"] = _me()
  for routing, want in (("native", []), ("tunnel", ["n1"])):
    calls.clear()
    a = _agent(tmp_path, node.Sysctl(str(tmp_path / "none")),
               routing=routing)
    (tmp_path / "run").mkdir(exist_ok=True)
    a._before(c, c.nodes["n1"])  # noqa: SLF001 - the pass's node step
    assert calls == want

def test_the_uplinks_not_found_is_a_warning_and_no_change(tmp_path,
                                                          monkeypatch,
                                                          caplog):
  s = _sysctl(tmp_path, {"all": 1, "eth0": 1, "f_vxlan": 1})

  def boom(addrs):
    raise OSError("ip: no such program")
  monkeypatch.setattr(node, "ipv4_links_of", boom)
  a = _agent(tmp_path, s)
  with caplog.at_level(logging.WARNING, logger="f-agent"):
    a.loosen_rp_filter(_me())
  assert _value(s, "f_vxlan") == 1
  assert any("cannot find the uplinks" in r.getMessage()
             for r in caplog.records)

# --- Uninstall ----------------------------------------------------------------

def test_an_uninstall_puts_back_what_the_agent_loosened(tmp_path):
  conf, bins, run = _node(tmp_path)
  s = _sysctl(tmp_path, {"all": 1, "eth0": 2})
  node.remember_rp_filter(str(run), [("eth0", 1, 2), ("f_vxlan", 0, 2)])
  assert uninstall.pre_stop(
    FakeClient(404), "kube-system", "f", str(conf), str(bins), str(run),
    node_name="n1", sync_routes=lambda *a, **k: None,
    remove_tunnel=lambda: None, sysctl=s)
  assert _value(s, "eth0") == 1
  assert not (run / node.RP_RECORD).exists()

def test_an_update_leaves_it_loose(tmp_path):
  conf, bins, run = _node(tmp_path)
  s = _sysctl(tmp_path, {"all": 1, "eth0": 2})
  node.remember_rp_filter(str(run), [("eth0", 1, 2)])
  assert not uninstall.pre_stop(
    FakeClient(200, {"metadata": {"name": "f"}}), "kube-system", "f",
    str(conf), str(bins), str(run), routes=False, sysctl=s)
  assert _value(s, "eth0") == 2
  assert (run / node.RP_RECORD).exists()
