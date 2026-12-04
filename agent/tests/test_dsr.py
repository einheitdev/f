"""Direct server return for NodePorts: what the agent does for
`nodeport-mode: dsr`.

When it is on (NodePorts, native routing, no encryption), which nodes
are reached directly (the annotation, `dsr_peers`), the policy text and
that fwl compiles it, the other nodes' NodePorts as frontends here, the
annotation published once fd runs such a policy, and a NodePort flow
followed through the agent's own text on two nodes with fwl's
interpreter: sent from the first with its option, read on the second,
answered from the frontend. tests/system/test_dsr.py runs real nodes.
"""

import dataclasses
import json
import os
import pathlib
import subprocess
import sys
import types

import pytest

from fwl import interpreter, pkt

from f_agent import agent
from f_agent import dsr
from f_agent import identity as ids
from f_agent import model
from f_agent import oracle
from f_agent import translate

import test_oracle as truth
from test_services import WEB, slice_doc

FWL_DIR = pathlib.Path(__file__).resolve().parent.parent.parent / "fwl"

def _config(name="n1", **kw):
  base = {"node_name": name, "nodeports": True, "nodeport_mode": "dsr"}
  base.update(kw)
  return translate.Config(**base)

def _cluster(dsr_on=("n1", "n2"), local=False):
  """Two nodes, a NodePort Service whose one backend is on n2."""
  c = model.Cluster()
  for i in (1, 2):
    name = f"n{i}"
    c.nodes[name] = model.Node(
      name, (f"172.18.0.{i + 1}",), f"10.244.{i}.0/24",
      dsr="on" if name in dsr_on else "")
  spec = {**WEB["spec"], "type": "NodePort", "ports": [
    {"name": "http", "port": 80, "protocol": "TCP", "nodePort": 30080},
    {"name": "dns", "port": 53, "protocol": "UDP", "nodePort": 30053}]}
  if local:
    spec["externalTrafficPolicy"] = "Local"
  s = model.Service.from_api({**WEB, "spec": spec})
  c.services[s.key] = s
  sl = model.EndpointSlice.from_api(slice_doc("b", ["10.244.2.20"],
                                              node="n2"))
  c.slices[sl.key] = sl
  return c

def _plan(name="n1", cluster=None, **kw):
  return translate.translate(cluster or _cluster(), ids.Allocator(),
                             _config(name, **kw))

# --- When it is on ------------------------------------------------------------

@pytest.mark.parametrize("kw,on", [
  ({}, True),
  ({"nodeport_mode": "snat"}, False),
  ({"nodeports": False}, False),
  ({"routing": "tunnel"}, False),
  ({"encryption": "wireguard"}, False),
  ({"routing": "tunnel", "encryption": "wireguard"}, False),
])
def test_dsr_needs_nodeports_native_routing_and_no_encryption(kw, on):
  assert _config(**kw).dsr is on

def test_the_default_mode_is_snat():
  assert translate.Config().nodeport_mode == "snat"
  assert not translate.Config(nodeports=True).dsr
  assert translate.NODEPORT_MODES == ("snat", "dsr")

def test_the_option_names_the_mode():
  args = agent.build_parser().parse_args(["--nodeport-mode", "dsr"])
  assert args.nodeport_mode == "dsr"
  assert agent.build_parser().parse_args([]).nodeport_mode == "snat"
  with pytest.raises(SystemExit):
    agent.build_parser().parse_args(["--nodeport-mode", "xdp"])

def test_the_option_comes_from_the_configmap(monkeypatch):
  monkeypatch.setenv("F_NODEPORT_MODE", "dsr")
  assert agent.build_parser().parse_args([]).nodeport_mode == "dsr"

# --- Which nodes are reached directly -----------------------------------------

def test_the_peers_are_the_nodes_that_say_they_read_it():
  c = _cluster(dsr_on=("n2",))
  assert translate.dsr_ranges(c) == {"10.244.2.0/24", "172.18.0.3/32"}
  assert translate.dsr_ranges(_cluster(dsr_on=())) == set()

def test_an_ipv6_range_is_no_peer():
  c = _cluster()
  c.nodes["n2"] = dataclasses.replace(
    c.nodes["n2"], internal_ips6=("fc00::3",), pod_cidr6="fd00:2::/64")
  assert all(":" not in r for r in translate.dsr_ranges(c))

def test_the_node_reads_the_annotation_and_compares_it():
  doc = {"metadata": {"name": "n2", "annotations": {
    model.DSR_ANNOTATION: "on"}}, "spec": {"podCIDR": "10.244.2.0/24"},
    "status": {"addresses": [{"type": "InternalIP",
                              "address": "172.18.0.3"}]}}
  n = model.Node.from_api(doc)
  assert n.dsr == "on"
  # A change of mind is a change of the node: every node's table moves.
  assert n != dataclasses.replace(n, dsr="")

# --- The policy ---------------------------------------------------------------

def test_the_uplink_reads_and_sends_it():
  text = _plan().text
  assert "snat_remote = on dsr = dsr_peers }" in text
  assert "table dsr_peers {" in text
  assert _plan().tables["dsr_peers"] == {"10.244.1.0/24", "172.18.0.2/32",
                                         "10.244.2.0/24", "172.18.0.3/32"}

@pytest.mark.parametrize("kw", [{"nodeport_mode": "snat"},
                                {"routing": "tunnel"},
                                {"encryption": "wireguard"}])
def test_without_it_the_text_has_none_of_it(kw):
  p = _plan(**kw)
  assert "dsr" not in p.text and "dsr_peers" not in p.tables

def test_a_change_of_peers_is_a_table_write_not_a_compile():
  a = _plan(cluster=_cluster(dsr_on=("n1", "n2")))
  b = _plan(cluster=_cluster(dsr_on=("n1",)))
  assert a.text == b.text and a.tables["dsr_peers"] != b.tables["dsr_peers"]

def test_every_nodes_nodeports_are_frontends_here():
  # The frontend another node's option names must be one of this node's
  # own, as with the tunnel.
  fronts = {e.split("=")[0] for e in _plan("n2").tables["services"]}
  assert "172.18.0.2:30080/tcp" in fronts and "172.18.0.3:30080/tcp" in fronts
  snat = {e.split("=")[0]
          for e in _plan("n2", nodeport_mode="snat").tables["services"]}
  assert "172.18.0.2:30080/tcp" not in snat

def test_the_dsr_policy_compiles(tmp_path):
  src = tmp_path / "p.fw"
  src.write_text(_plan().text)
  code = ("import sys; from fwl.cli import main; sys.argv[0] = 'fwl'; "
          "sys.exit(main())")
  r = subprocess.run([sys.executable, "-c", code, "compile", str(src),
                      "--bundle", str(tmp_path / "b")], capture_output=True,
                     text=True, check=False,
                     env={**os.environ, "PYTHONPATH": str(FWL_DIR)})
  assert r.returncode == 0, r.stdout + r.stderr
  m = json.loads((tmp_path / "b" / "manifest.json").read_text())
  assert "dsr_peers" in m["tables"]
  c = (tmp_path / "b" / "uplink.tc_ingress.bpf.c").read_text()
  assert "fwl_dsr_in(ctx)" in c and "fwl_dsr_send(ctx, &p)" in c

# --- A flow across two nodes, through the agent's own text --------------------

def _block(plan, hook):
  dp = oracle.Datapath.__new__(oracle.Datapath)
  dp.fwl = truth.FWL
  program = truth.analyzer.analyze(truth.parser.parse(plan.text))
  return (dp._block(program, translate.UPLINK_ZONE, hook),
          oracle.Datapath._table_data(plan))

def _endpoints(node_addr, pods):
  from fwl import endpoint_addrs
  rows = [{"ifname": "eth0", "addrs": [node_addr], "mac": "02:00:00:00:00:01",
           "host_mac": "02:00:00:00:00:02", "ident": ids.HOST,
           "zone": translate.UPLINK_ZONE}]
  rows += [{"ifname": f"v{i}", "addrs": [a], "mac": f"02:00:00:00:01:{i:02x}",
            "host_mac": f"02:00:00:00:02:{i:02x}", "ident": 256 + i,
            "zone": "pods"} for i, a in enumerate(pods)]
  return endpoint_addrs.parse(rows)

def _run(plan, hook, packet, eps, svc):
  block, tables = _block(plan, hook)
  # The zone's address, as fd writes it from the uplink's attach.
  me = next(str(a) for e in eps if e.zone == translate.UPLINK_ZONE
            for a in e.addrs)
  return interpreter.evaluate_full(
    block, packet, table_data=tables, endpoint_ident=ids.HOST,
    services=svc, endpoints=eps,
    nat=interpreter.NatState(masq_ip=interpreter._ipv4_to_int(me)))

@pytest.mark.parametrize("proto,port", [("tcp", 30080), ("udp", 30053)])
def test_a_nodeport_flow_is_answered_by_the_backends_node(proto, port):
  c = _cluster()
  a, b = _plan("n1", c), _plan("n2", c)
  fields = {"proto": proto, "src_ip": "203.0.113.5", "dst_ip": "172.18.0.2",
            "src_port": 51000, "dst_port": port}
  if proto == "tcp":
    fields["syn"] = True
  sent = _run(a, "tc_ingress", pkt.build_packet(fields).fields,
              _endpoints("172.18.0.2", ["10.244.1.5"]),
              interpreter.ServiceState())
  out = sent.output_packet
  # Node 1 sends the client's own packet, carrying the frontend.
  assert (out["src_ip"], out["dst_ip"]) == ("203.0.113.5", "10.244.2.20")
  assert out["dsr"] == f"172.18.0.2:{port}"
  assert sent.dsr_stats.get("option") == 1
  # Node 2 reads it ...
  be_port = 8080 if proto == "tcp" else 5353
  arrived = {"proto": proto, "src_ip": "203.0.113.5",
             "dst_ip": "10.244.2.20", "src_port": 51000,
             "dst_port": be_port, "dsr": out["dsr"]}
  if proto == "tcp":
    arrived["syn"] = True
  svc_b = interpreter.ServiceState()
  eps_b = _endpoints("172.18.0.3", ["10.244.2.20"])
  got = _run(b, "tc_ingress", pkt.build_packet(arrived).fields, eps_b, svc_b)
  assert got.action == interpreter.XdpAction.PASS
  assert got.dsr_stats == {"accepted": 1}
  assert got.output_packet["dsr"] is None
  # ... and its answer leaves from the frontend, to the client.
  reply = {"proto": proto, "src_ip": "10.244.2.20", "dst_ip": "203.0.113.5",
           "src_port": be_port, "dst_port": 51000}
  if proto == "tcp":
    reply.update(syn=True, ack=True)
  back = _run(b, "tc_egress", pkt.build_packet(reply).fields, eps_b, svc_b)
  assert (back.output_packet["src_ip"], back.output_packet["src_port"]) == (
    "172.18.0.2", port)

def test_a_node_that_does_not_say_so_is_reached_the_snat_way():
  c = _cluster(dsr_on=("n1",))
  a = _plan("n1", c)
  sent = _run(a, "tc_ingress", pkt.build_packet({
    "proto": "tcp", "src_ip": "203.0.113.5", "dst_ip": "172.18.0.2",
    "src_port": 51000, "dst_port": 30080, "syn": True}).fields,
    _endpoints("172.18.0.2", []), interpreter.ServiceState())
  out = sent.output_packet
  assert out["src_ip"] == "172.18.0.2" and out.get("dsr") is None
  assert sent.dsr_stats == {}

# --- Saying so ----------------------------------------------------------------

def test_it_is_said_once_fd_runs_a_policy_that_reads_it():
  assert dsr.wanted(_config(), {"dsr_peers", "services"}) == "on"
  assert dsr.wanted(_config(), {"services"}) == ""
  assert dsr.wanted(_config(), None) == ""
  assert dsr.wanted(_config(nodeport_mode="snat"), {"dsr_peers"}) == ""
  assert dsr.wanted(None, {"dsr_peers"}) == ""

class FakeClient:
  def __init__(self, fail=False):
    self.sent = []
    self.fail = fail

  def send(self, method, path, body, content_type=None):
    if self.fail:
      raise OSError("refused")
    self.sent.append((method, path, body, content_type))

def test_the_publisher_patches_only_a_difference():
  client = FakeClient()
  p = dsr.Publisher(client, "n1")
  assert not p.update("on", "on") and not p.update("", None)
  assert p.update("", "on")
  assert client.sent[-1] == (
    "PATCH", "/api/v1/nodes/n1",
    {"metadata": {"annotations": {model.DSR_ANNOTATION: "on"}}},
    "application/merge-patch+json")
  assert p.update("on", "")
  assert client.sent[-1][2] == {
    "metadata": {"annotations": {model.DSR_ANNOTATION: None}}}

def test_a_refused_patch_is_said_and_tried_again(caplog):
  p = dsr.Publisher(FakeClient(fail=True), "n1")
  assert not p.update("", "on")
  assert "cannot annotate" in caplog.text

def test_the_agent_says_it_after_its_pass():
  calls = []
  fake = types.SimpleNamespace(
    dsr_publisher=types.SimpleNamespace(
      update=lambda have, want: calls.append((have, want))),
    rec=types.SimpleNamespace(config=_config(),
                              loaded={"tables": {"dsr_peers"}}))
  me = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24")
  agent.Agent.publish_dsr(fake, me)
  assert calls == [("", "on")]
  fake.rec.config = _config(nodeport_mode="snat")
  agent.Agent.publish_dsr(fake, dataclasses.replace(me, dsr="on"))
  assert calls[-1] == ("on", "")
  fake.rec.loaded = None
  fake.rec.config = _config()
  agent.Agent.publish_dsr(fake, me)
  assert calls[-1] == ("", "")
