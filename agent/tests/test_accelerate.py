"""XDP NodePort acceleration: what the agent does for
`nodeport-acceleration: xdp`.

The setting, the uplink's `accelerate = xdp` in the policy text, that
fwl builds the zone's XDP object from it (and none where a
FirewallPolicy's uplink egress block could drop what the object would
send), what `/status` says fd did with it, and -- as root -- a NodePort
packet through the agent's own text under fwl's XDP oracle, sent at XDP
exactly as the tc programs would send it.
tests/system/test_xdp_nodeport.py runs real nodes.
"""

import json
import os
import pathlib
import subprocess
import sys
import textwrap

import pytest
import yaml

from fwl import bpf_runner, pkt
from fwl import runner as fwl_runner

from f_agent import agent
from f_agent import firewall
from f_agent import identity as ids
from f_agent import model
from f_agent import status
from f_agent import translate

from test_services import WEB, slice_doc

FWL_DIR = pathlib.Path(__file__).resolve().parent.parent.parent / "fwl"


def _config(name="n1", **kw):
  base = {"node_name": name, "nodeports": True,
          "nodeport_acceleration": "xdp"}
  base.update(kw)
  return translate.Config(**base)


def _cluster(*policies):
  """Two nodes, a NodePort Service whose one backend is on n2."""
  c = model.Cluster()
  for i in (1, 2):
    name = f"n{i}"
    c.nodes[name] = model.Node(name, (f"172.18.0.{i + 1}",),
                               f"10.244.{i}.0/24")
  spec = {**WEB["spec"], "type": "NodePort", "ports": [
    {"name": "http", "port": 80, "protocol": "TCP", "nodePort": 30080}]}
  s = model.Service.from_api({**WEB, "spec": spec})
  c.services[s.key] = s
  sl = model.EndpointSlice.from_api(slice_doc("b", ["10.244.2.20"],
                                              node="n2"))
  c.slices[sl.key] = sl
  for p in policies:
    c.firewall_policies[p.name] = p
  return c


def _plan(name="n1", c=None, firewall_policies=None, **kw):
  return translate.translate(c or _cluster(), ids.Allocator(),
                             _config(name, **kw), firewall=firewall_policies)


def _uplink_line(text):
  return next(line for line in text.splitlines()
              if line.startswith("endpoints uplink"))


# --- The setting ---------------------------------------------------------


@pytest.mark.parametrize("kw, on", [
  ({}, True),
  ({"nodeports": False}, False),
  ({"nodeport_acceleration": "off"}, False),
  ({"routing": "tunnel"}, True),
  ({"encryption": "wireguard"}, True),
  ({"nodeport_mode": "dsr"}, True),
])
def test_it_needs_nodeports_alone(kw, on):
  assert _config(**kw).accelerate is on


def test_the_default_is_off():
  assert translate.Config().nodeport_acceleration == "off"
  assert translate.Config(nodeports=True).accelerate is False


def test_the_option_names_the_setting():
  args = agent.build_parser().parse_args(["--nodeport-acceleration", "xdp"])
  assert args.nodeport_acceleration == "xdp"
  assert agent.build_parser().parse_args([]).nodeport_acceleration == "off"
  with pytest.raises(SystemExit):
    agent.build_parser().parse_args(["--nodeport-acceleration", "generic"])


def test_the_option_comes_from_the_configmap(monkeypatch):
  monkeypatch.setenv("F_NODEPORT_ACCELERATION", "xdp")
  assert agent.build_parser().parse_args([]).nodeport_acceleration == "xdp"


def test_it_is_a_configmap_key():
  assert "nodeport-acceleration" in agent.CONFIG_KEYS


# --- The text ------------------------------------------------------------


def test_the_uplink_asks_for_the_xdp_object():
  assert "accelerate = xdp" in _uplink_line(_plan().text)


@pytest.mark.parametrize("kw", [{"nodeport_acceleration": "off"},
                                {"nodeports": False}])
def test_without_it_the_text_has_none_of_it(kw):
  assert "accelerate" not in _plan(**kw).text


def test_dsr_and_acceleration_together():
  line = _uplink_line(_plan(nodeport_mode="dsr").text)
  assert "dsr = dsr_peers" in line and "accelerate = xdp" in line


def _compile(tmp_path, text):
  src = tmp_path / "p.fw"
  src.write_text(text)
  code = ("import sys; from fwl.cli import main; sys.argv[0] = 'fwl'; "
          "sys.exit(main())")
  r = subprocess.run([sys.executable, "-c", code, "compile", str(src),
                      "--bundle", str(tmp_path / "b")], capture_output=True,
                     text=True, check=False,
                     env={**os.environ, "PYTHONPATH": str(FWL_DIR)})
  assert r.returncode == 0, r.stdout + r.stderr
  return json.loads((tmp_path / "b" / "manifest.json").read_text())


def test_the_policy_compiles_with_the_xdp_object(tmp_path):
  m = _compile(tmp_path, _plan().text)
  (entry,) = m["endpoints"]["accelerate"]
  assert entry["zone"] == translate.UPLINK_ZONE and entry["active"]
  if entry["object"] is not None:
    assert (tmp_path / "b" / entry["object"]).exists()


def test_a_firewall_policys_uplink_egress_block_leaves_no_object(tmp_path):
  host = firewall.FirewallPolicy("egress-guard", {
    "policy": textwrap.dedent("""\
      endpoints uplink
      @tc_egress(uplink)
      drop if pkt.proto == tcp and pkt.dst_port == 25
      """)})
  c = _cluster(host)
  p = _plan(c=c)
  assert "egress-guard" in p.firewall
  m = _compile(tmp_path, p.text)
  (entry,) = m["endpoints"]["accelerate"]
  assert entry["active"] is False and entry["object"] is None
  assert "tc egress hook" in entry["reason"]


def test_a_firewall_policys_uplink_ingress_block_keeps_it(tmp_path):
  host = firewall.FirewallPolicy("ingress-guard", {
    "policy": textwrap.dedent("""\
      endpoints uplink
      @tc_ingress(uplink)
      drop if pkt.proto == tcp and pkt.dst_port == 10250
      """)})
  c = _cluster(host)
  m = _compile(tmp_path, _plan(c=c).text)
  assert m["endpoints"]["accelerate"][0]["active"] is True


# --- /status -------------------------------------------------------------


def _fd_zone(**eps):
  return {"uplink": {"active": True, "mode": "driver",
                     "endpoints": eps,
                     "stats": {"forwarded": 3, "replied": 5, "passed": 9,
                               "dropped": 0, "fallback": 0}}}


@pytest.mark.parametrize("eps, state", [
  ({"eth0": "driver"}, "driver"),
  ({"eth0": "unsupported: a veth whose peer takes no XDP frames"},
   "unsupported: a veth whose peer takes no XDP frames"),
  ({"eth0": "driver", "eth1": "unsupported: x"}, "partial"),
])
def test_status_says_what_fd_did(eps, state):
  got = status.acceleration("xdp", {"up": True,
                                    "accelerate": _fd_zone(**eps)})
  assert got["state"] == state
  assert got["endpoints"] == eps
  assert got["stats"]["replied"] == 5


def test_status_says_an_inactive_zones_reason():
  fd = {"up": True, "accelerate": {"uplink": {
    "active": False, "reason": "the zone's @tc_egress block does more",
    "endpoints": {"eth0": "inactive: the zone's @tc_egress block does "
                          "more"}}}}
  got = status.acceleration("xdp", fd)
  assert got["reason"].startswith("the zone's @tc_egress")
  assert got["state"].startswith("inactive: ")


def test_status_when_fd_runs_nothing_that_asks():
  assert status.acceleration("xdp", {"up": True})["state"].startswith("off")
  assert status.acceleration("off", {"up": True}) == {"asked": "off"}


def test_acceleration_is_never_a_problem():
  doc = {"fd": {"up": True}, "sync": {"last_ok_age_s": 1},
         "cni": {"configured": True}, "policy": {"in_force": True},
         "nodeport_acceleration": status.acceleration(
           "xdp", {"up": True, "accelerate": _fd_zone(
             eth0="unsupported: no native XDP")})}
  assert status.problems(doc) == []


def test_fd_facts_carry_fds_section():
  class Fd:
    def call(self, op, timeout=None):
      assert op == "status"
      return {"fd_version": "x", "uptime_s": 1,
              "endpoints": {"accelerate": _fd_zone(eth0="driver")}}
  facts = status.fd_facts(Fd())
  assert facts["accelerate"]["uplink"]["endpoints"]["eth0"] == "driver"


# --- The agent's own text under the XDP oracle (root) ----------------------


@pytest.mark.skipif(not bpf_runner.can_build_netns(),
                    reason="needs root for the BPF oracles")
@pytest.mark.parametrize("mode", ["snat", "dsr"])
def test_a_nodeport_is_sent_at_xdp_as_tc_sends_it(tmp_path, mode):
  c = _cluster()
  if mode == "dsr":
    for n in c.nodes.values():
      n.dsr = "on"
  p = _plan(c=c, nodeport_mode=mode, masquerade=True)
  doc = {
    "name": "the agent's NodePort, sent on at XDP",
    "source_fw": p.text,
    "hook": "tc_ingress",
    "ingress_zone": translate.UPLINK_ZONE,
    "endpoints": [{"ifname": "eth0", "addr": "172.18.0.2",
                   "mac": "02:00:00:00:00:01",
                   "host_mac": "02:00:00:00:00:02", "ident": ids.HOST,
                   "zone": translate.UPLINK_ZONE}],
    "endpoint_ident": ids.HOST,
    "table_data": {k: sorted(v) for k, v in p.tables.items() if v},
    "state": {"nat": {"masq_ip": "172.18.0.2"}},
    "test_packet": {"builder": (
      'tcp(src_ip="203.0.113.5", dst_ip="172.18.0.2", src_port=51000, '
      'dst_port=30080, syn=true)')},
    "expected": {"bpf_action": "allow", "xdp": "tx"},
  }
  path = tmp_path / "case.pkt"
  path.write_text(yaml.safe_dump(doc))
  got = fwl_runner.xdp_nodeport_oracle(pkt.load(path))
  assert got is not None and got.status == "pass", got
