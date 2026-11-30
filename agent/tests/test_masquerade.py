"""Masquerade and NodePort SNAT: what the agent writes for them.

The datapath half is `fwl/tests/unit/test_masquerade.py` and the
`34_masquerade` corpus; this is the agent's: the `cluster` table (every
range inside the cluster, which the uplink never masquerades) kept in
step with the nodes by table writes and no compile, the uplink zone's
attributes, the uplink attached with the node's address, the opt-out,
and the node facts it reads.
"""

import json

from f_agent import agent
from f_agent import identity as ids
from f_agent import model
from f_agent import node
from f_agent import translate
from test_reconcile import env  # noqa: F401 - the fixture


def _cluster(nodes=2):
  c = model.Cluster()
  for i in range(1, nodes + 1):
    c.nodes[f"n{i}"] = model.Node(f"n{i}", (f"172.18.0.{i + 1}",),
                                  f"10.244.{i}.0/24")
  return c


def test_the_cluster_is_every_podcidr_and_node_address():
  got = translate.cluster_ranges(_cluster(), ("10.96.0.0/12", "fd00::/64"))
  assert got == {"10.244.1.0/24", "10.244.2.0/24", "172.18.0.2/32",
                 "172.18.0.3/32", "10.96.0.0/12"}


def test_a_node_without_a_podcidr_contributes_its_address():
  c = _cluster(1)
  c.nodes["n2"] = model.Node("n2", ("172.18.0.9",), "")
  assert translate.cluster_ranges(c) == {
    "10.244.1.0/24", "172.18.0.2/32", "172.18.0.9/32"}


def test_masquerade_is_on_by_default_and_names_the_cluster():
  p = translate.translate(_cluster(), ids.Allocator(),
                          translate.Config(node_name="n1"))
  assert "masquerade = cluster" in p.text
  assert "snat_remote" not in p.text
  assert p.roles["cluster"] == "cluster"
  assert "10.244.2.0/24" in p.tables["cluster"]


def test_the_opt_out_writes_no_uplink_and_no_cluster():
  p = translate.translate(_cluster(), ids.Allocator(),
                          translate.Config(node_name="n1",
                                           masquerade=False))
  assert "endpoints uplink" not in p.text
  assert "cluster" not in p.tables


def test_nodeports_send_remote_backends_from_the_node():
  p = translate.translate(_cluster(), ids.Allocator(),
                          translate.Config(node_name="n1", nodeports=True))
  line = next(ln for ln in p.text.splitlines()
              if ln.startswith("endpoints uplink"))
  assert "services = services" in line and "snat_remote = on" in line


def test_a_node_joining_is_a_table_write_and_no_compile(env):  # noqa: F811
  fd, rec, _config, _paths, compiled, _tmp = env

  def sync(c):
    plan = translate.translate(c, ids.Allocator(), rec.config)
    return rec.sync(plan, {}, lambda n: True)
  sync(_cluster(1))
  assert len(compiled) == 1
  fd.calls.clear()
  stats = sync(_cluster(2))
  assert not stats["compiled"] and len(compiled) == 1
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  added = {(t, e) for op, t, es in batch[1] if op == "add" for e in es}
  assert ("cluster", "10.244.2.0/24") in added
  assert ("cluster", "172.18.0.3/32") in added
  # The cluster's ranges go in before anything else.
  assert batch[1][0][1] == "cluster"
  fd.calls.clear()
  sync(_cluster(1))
  (batch,) = [c for c in fd.calls if c[0] == "batch"]
  assert batch[1][-1][1] == "cluster"
  assert all(op == "del" for op, _t, _e in batch[1])


def test_the_uplink_is_found_with_its_address_and_mac(tmp_path):
  addrs = [{"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]},
           {"ifname": "eth0", "addr_info": [{"local": "172.18.0.2"}]}]
  assert node.uplink_and_address_of(
    ("172.18.0.2",), run=lambda _cmd: json.dumps(addrs)) == (
      "eth0", "172.18.0.2")
  assert node.uplink_and_address_of(
    ("10.0.0.1",), run=lambda _cmd: json.dumps(addrs)) == (None, None)
  (tmp_path / "eth0").mkdir()
  (tmp_path / "eth0" / "address").write_text("02:42:ac:12:00:02\n")
  assert node.mac_of("eth0", sys_net=str(tmp_path)) == "02:42:ac:12:00:02"
  assert node.mac_of("eth9", sys_net=str(tmp_path)) is None


def test_the_ephemeral_range_is_read(tmp_path):
  f = tmp_path / "range"
  f.write_text("32768\t60999\n")
  assert node.ephemeral_ports(str(f)) == (32768, 60999)
  assert node.ephemeral_ports(str(tmp_path / "none")) is None
  assert node.MASQ_PORT_FIRST > 60999


def test_the_flags(monkeypatch):
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert args.masquerade and args.cluster_cidrs == ""
  args = agent.build_parser().parse_args(
    ["--node-name", "n1", "--no-masquerade", "--cluster-cidrs",
     "10.96.0.0/12"])
  assert not args.masquerade and args.cluster_cidrs == "10.96.0.0/12"
  monkeypatch.setenv("F_MASQUERADE", "0")
  monkeypatch.setenv("F_CLUSTER_CIDRS", "10.96.0.0/12,192.168.0.0/16")
  args = agent.build_parser().parse_args(["--node-name", "n1"])
  assert not args.masquerade
  assert args.cluster_cidrs == "10.96.0.0/12,192.168.0.0/16"


def test_the_agent_finds_the_uplink_once(monkeypatch):
  args = agent.build_parser().parse_args(["--node-name", "n1",
                                          "--no-routes"])

  class Rec:
    config = translate.Config(node_name="n1")
    uplink = None
    uplink_addr = None
    uplink_mac = None

  a = agent.Agent(args, None, agent.Store(), Rec(), None)
  monkeypatch.setattr(node, "uplink_and_address_of",
                      lambda _a: ("eth0", "172.18.0.2"))
  monkeypatch.setattr(node, "mac_of", lambda _i: "02:42:ac:12:00:02")
  monkeypatch.setattr(node, "ephemeral_ports", lambda: (32768, 60999))
  a.find_uplink(_cluster(1).nodes["n1"])
  assert (a.rec.uplink, a.rec.uplink_addr, a.rec.uplink_mac) == (
    "eth0", "172.18.0.2", "02:42:ac:12:00:02")
