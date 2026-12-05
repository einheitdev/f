"""Dual stack: IPv6 for pods, policed as IPv4 is.

The translation oracle (IV-A6) runs every truth table of the corpus a
second time over IPv6: each address a.b.c.d of the corpus cluster is
mapped to fd00::a.b.c.d and each prefix /n to /(96 + n), which keeps
every containment the tables rely on, so the IPv6 matrix must be the
IPv4 one -- the reference must reproduce it, and the generated policy,
run by fwl's interpreter over its IPv6 half, must agree with the
reference on every pair, the retransmission and the reply. Then the
pieces around it: the model, the text an IPv4-only cluster keeps, the
node's routes and its CNI configuration, and the endpoint re-attach.
"""

import copy
import dataclasses
import ipaddress
import json
import logging

import pytest

from fwl import interpreter

from f_agent import agent as agent_mod
from f_agent import identity as ids
from f_agent import model
from f_agent import node
from f_agent import oracle
from f_agent import reconcile
from f_agent import translate

import test_oracle as truth

# ---------------------------------------------------------------------------
# The corpus, mapped to IPv6
# ---------------------------------------------------------------------------

_V6_BASE = int(ipaddress.IPv6Address("fd00::"))

def v6_of(text):
  """fd00::a.b.c.d for an IPv4 address, /(96 + n) for an IPv4 prefix."""
  if "/" in text:
    addr, n = text.split("/")
    return f"{v6_of(addr)}/{96 + int(n)}"
  return str(ipaddress.IPv6Address(
    _V6_BASE + int(ipaddress.IPv4Address(text))))

def _map_blocks(obj):
  """Every ipBlock of a policy document, mapped to IPv6 in place."""
  if isinstance(obj, dict):
    if "ipBlock" in obj and isinstance(obj["ipBlock"], dict):
      blk = obj["ipBlock"]
      blk["cidr"] = v6_of(blk["cidr"])
      if blk.get("except"):
        blk["except"] = [v6_of(e) for e in blk["except"]]
    for v in obj.values():
      _map_blocks(v)
  elif isinstance(obj, list):
    for v in obj:
      _map_blocks(v)

def dual_doc(case, v6_blocks):
  """A corpus case's cluster, dual-stack: every pod and node with its
  mapped IPv6 address and every node with its mapped IPv6 podCIDR.
  `v6_blocks` maps the policies' ipBlocks to IPv6 as well."""
  doc = truth.case_doc(case)
  for n in doc["cluster"]["nodes"].values():
    n["ips6"] = [v6_of(a) for a in n["ips"]]
    n["podCIDR6"] = v6_of(n["podCIDR"])
  for p in doc["cluster"]["pods"].values():
    p["ip6"] = v6_of(p["ip"])
  # Each Service gets an IPv6 ClusterIP, mapped as every address is.
  doc["cluster"]["services6"] = {
    v6_of(vip): pod for vip, pod in doc["cluster"]["services"].items()}
  if v6_blocks:
    doc["policies"] = copy.deepcopy(doc["policies"])
    _map_blocks(doc["policies"])
  return doc

def ends6(cluster):
  """The corpus's ends, by their IPv6 addresses."""
  ends = [oracle.End(pod=k) for k in sorted(cluster.pods)]
  ends.append(oracle.End(ip=v6_of(truth.DOC["cluster"]["others"]["ext"])))
  for name, n in sorted(cluster.nodes.items()):
    ends.append(oracle.End(ip=n.internal_ips6[0], node=name))
  return ends

CASES = truth.CASES
IDS = [c["name"] for c in CASES]

@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_reference_gives_the_ipv4_table_over_ipv6(case):
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  ref = oracle.Reference(cluster, family=6)
  ends = ends6(cluster)
  wrong = []
  for probe, rules in case["expect"].items():
    proto, port = probe.split("/")
    for s in ends:
      for d in ends:
        if s == d or (s.pod is None and d.pod is None):
          continue
        want = truth.expected(rules, cluster, s, d)
        if ref.allowed(s, d, proto, int(port)) != want:
          wrong.append(f"{probe} {truth.name_of(s)} -> {truth.name_of(d)}")
  assert not wrong, "\n".join(wrong)

@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_datapath_agrees_over_ipv6(case):
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), truth.PROBES,
                     family=6)
  assert not bad, "\n".join(bad[:40])

def services6_of():
  """(IPv6 ClusterIP, backend End) for the corpus's Services."""
  return [(v6_of(vip), oracle.End(pod=pod))
          for vip, pod in truth.DOC["cluster"]["services"].items()]

@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_datapath_agrees_through_ipv6_services(case):
  # Every pod to every IPv6 ClusterIP: the sender's hook translates it
  # to the backend, and the sender's egress and the backend's ingress
  # are judged on the backend, as for IPv4; the reply comes back from
  # the ClusterIP.
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), truth.PROBES,
                     services=services6_of(), family=6)
  assert not bad, "\n".join(bad[:40])

@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_ipv4_is_unchanged_on_a_dual_stack_cluster(case):
  # The same cluster, probed by IPv4 (and through the Services): what
  # the IPv6 half of the policy adds takes nothing from IPv4.
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=False))
  bad = oracle.check(cluster, truth.FWL, truth.ends_of(cluster),
                     truth.PROBES, services=truth.services_of())
  assert not bad, "\n".join(bad[:40])

def _block_cases():
  return [c for c in CASES if "ipBlock" in json.dumps(c.get("policies"))]

@pytest.mark.parametrize("case", _block_cases(),
                         ids=[c["name"] for c in _block_cases()])
def test_an_ipv4_block_admits_no_ipv6(case):
  # IPv4 ipBlocks over IPv6 traffic: Kubernetes matches a block against
  # its own family only, and both sides must say so (the reference by
  # address, the datapath because an IPv4 block is no IPv6 check).
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=False))
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     family=6)
  assert not bad, "\n".join(bad[:40])

# ---------------------------------------------------------------------------
# Vacuity: what the IPv6 oracle exists to catch
# ---------------------------------------------------------------------------

def _case(name):
  return next(c for c in CASES if c["name"] == name)

def test_no_ipv6_conntrack_drops_the_replies(monkeypatch):
  """Without IPv6 tracking every reply is a new flow, and an isolated
  client's ingress policy refuses its own connection's answers."""
  case = _case("ingress in x only from x")
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  monkeypatch.setattr(interpreter, "_tracks_v6", lambda program: False)
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     family=6)
  assert any("the reply was dropped" in b for b in bad), bad

def test_an_ipv6_peer_read_as_world_goes_red(monkeypatch):
  """The IPv6 checks written with the IPv4 reads: an IPv6 packet then
  matches no peer, and the policy's own pods are refused."""
  case = _case("ingress in x only from x")
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  monkeypatch.setattr(translate, "_SITES", {
    site: (table, {4: reads[4], 6: reads[4]})
    for site, (table, reads) in translate._SITES.items()})
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     family=6)
  assert any(b.startswith("x/") and "-> x/" in b
             and "reference True, datapath False" in b for b in bad), bad

def test_no_sender_side_ipv6_check_goes_red(monkeypatch):
  """The IPv6 twin of the sender-side ingress check, removed from a
  datapath whose @tc_egress reads a flow the sender's hook opened as
  established (as through 0.11): a pod on the receiver's node reaches
  it because conntrack admits the flow."""
  case = next(c for c in CASES if "destination refuses" in c["name"])
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  real = translate._drop_unless
  real_state = interpreter.ConntrackTable.state_for
  monkeypatch.setattr(
    interpreter.ConntrackTable, "state_for",
    lambda self, packet, v6=False, hook=None, mark=False:
      real_state(self, packet, v6, mark=mark))

  def without(guard, site, families=(4,), blocks=(), **kw):
    # The guard kept, so the hook still parses (and tracks) IPv6, and
    # the check itself reduced to one that never fires for TCP.
    if site == "ingress_at_sender" and families == (6,):
      return [f"drop if {guard} and pkt.proto == udp and pkt.proto == tcp"]
    return real(guard, site, families, blocks, **kw)
  monkeypatch.setattr(translate, "_drop_unless", without)
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     family=6)
  assert bad and all("-> y/b" in b and "datapath True" in b for b in bad), \
    bad

def test_ipv6_egress_judged_on_the_clusterip_goes_red(monkeypatch):
  """The IPv6 translation done, but the rules handed the packet as the
  client addressed it: an egress policy that names the backend's pods
  refuses the Service. What the IPv6 Services oracle exists to catch."""
  case = _case("x egress only to y on tcp/80")
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  real = interpreter.translate_service6

  def late(packet, *a, **k):
    out = real(packet, *a, **k)
    out.packet = packet
    return out
  monkeypatch.setattr(interpreter, "translate_service6", late)
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     services=services6_of(), family=6)
  assert any("reference True, datapath False" in b for b in bad), bad

def test_an_ipv6_service_left_untranslated_goes_red(monkeypatch):
  case = _case("no policy allows everything")
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  monkeypatch.setattr(
    interpreter, "translate_service6",
    lambda packet, *a, **k: interpreter.ServiceOutcome(packet=packet))
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     services=services6_of(), family=6)
  assert bad and all("reference True, datapath False" in b for b in bad)

def test_an_ipv6_reply_not_translated_back_goes_red(monkeypatch):
  case = _case("no policy allows everything")
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  real = interpreter.reverse_service

  def v4_only(packet, state):
    if packet.get("ether_type") == 0x86DD:
      return None
    return real(packet, state)
  monkeypatch.setattr(interpreter, "reverse_service", v4_only)
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     services=services6_of(), family=6)
  assert bad and all("the reply was dropped" in b for b in bad), bad

def test_ipv6_excepts_ignored_go_red(monkeypatch):
  case = _case("ipBlock with an except, ingress")
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  real = translate.BlockSel.contains

  def contains(self, prefix):
    if ipaddress.ip_network(prefix).version == 6:
      return real(dataclasses.replace(self, excepts=()), prefix)
    return real(self, prefix)
  monkeypatch.setattr(translate.BlockSel, "contains", contains)
  bad = oracle.check(cluster, truth.FWL, ends6(cluster), [("TCP", 80)],
                     family=6)
  assert any("reference False, datapath True" in b for b in bad), bad

def test_a_forged_ipv6_source_does_not_leave_the_sender():
  """The source check holds IPv6 as it holds IPv4: a pod claiming
  another pod's IPv6 address (one an ipBlock admits) gets nowhere."""
  case = _case("no policy allows everything")
  cluster = oracle.cluster_from_doc(dual_doc(case, v6_blocks=True))
  dp = oracle.Datapath(cluster, truth.FWL, family=6)
  src, dst = oracle.End(pod="x/a"), oracle.End(pod="y/b")
  other = cluster.pods["z/a"].ip6
  assert not dp.forged(src, dst, "TCP", 80, other)
  assert dp.forged(src, dst, "TCP", 80, cluster.pods["x/a"].ip6)

# ---------------------------------------------------------------------------
# The translation around it
# ---------------------------------------------------------------------------

def small(dual=True):
  c = model.Cluster()
  c.nodes["n1"] = model.Node(
    "n1", ("172.18.0.2",), "10.244.1.0/24",
    ("fc00::2",) if dual else (), "fd00:10:244:1::/64" if dual else "")
  c.nodes["n2"] = model.Node(
    "n2", ("172.18.0.3",), "10.244.2.0/24",
    ("fc00::3",) if dual else (), "fd00:10:244:2::/64" if dual else "")
  c.namespaces["db"] = model.Namespace(
    "db", {"kubernetes.io/metadata.name": "db"})
  c.pods["db/pg"] = model.Pod(
    "db", "pg", labels={"app": "pg"}, ip="10.244.2.20", node="n2",
    phase="Running", ip6="fd00:10:244:2::14" if dual else "")
  c.policies["db/p"] = model.Policy("db", "p", {
    "podSelector": {"matchLabels": {"app": "pg"}},
    "ingress": [{"from": [{"ipBlock": {"cidr": "fd00::/16",
                                       "except": ["fd00:10:244:1::/64"]}},
                          {"ipBlock": {"cidr": "10.0.0.0/8"}}]}]})
  return c

def plan(c, **config):
  return translate.translate(c, ids.Allocator(),
                             translate.Config(node_name="n1", **config))

def test_an_ipv4_only_cluster_keeps_its_text():
  """No IPv6 podCIDR anywhere: not one byte of IPv6 in the policy."""
  single = plan(small(dual=False))
  assert "ip6" not in single.text
  assert "ipcache6" not in single.tables
  # ...and it is the text IPv6 turned off gives a dual-stack cluster's
  # IPv4 half.
  assert plan(small(dual=True), ipv6=False).text == single.text
  assert any("is IPv6, and the cluster's pods have no IPv6" in w
             for w in single.warnings)

def test_a_dual_stack_cluster_gets_the_ipv6_caches():
  p = plan(small())
  assert p.tables["ipcache6"] == {
    "fd00:10:244:2::14/128=256", "fc00::2/128=1", "fc00::3/128=2"}
  assert p.roles["ipcache6"] == "ipcache"
  prefixes = {e.split("=")[0] for e in p.tables["cidrcache6"]}
  assert prefixes == {"fd00::/16", "fd00:10:244:1::/64"}
  assert {e.split("=")[0] for e in p.tables["cidrcache"]} == {"10.0.0.0/8"}
  assert not p.warnings
  assert "allow if ident(pkt.src_ip6, ipcache6) == 1" in p.text
  assert "drop if ident(pkt.dst_ip6, ipcache6) in iso_in" in p.text

def test_both_hooks_of_a_dual_stack_policy_track_ipv6():
  """Conntrack tracks IPv6 only in a block that parses it. The IPv6
  sender-side check and the node's IPv6 admission are in every
  dual-stack policy, with no NetworkPolicy at all, and each makes its
  hook parse IPv6 -- so neither hook can lose IPv6 tracking because
  no rule happens to name an IPv6 field."""
  from fwl import analyzer, parser
  c = small()
  c.policies.clear()
  program = analyzer.analyze(parser.parse(plan(c).text))
  pods = [zp for zp in program.programs if zp.zone_name == "pods"]
  assert len(pods) == 2
  for zp in pods:
    assert interpreter._tracks_v6(zp), zp.hook.kind

def test_a_record_before_the_api_reads_init_by_ipv6_too():
  c = small()
  p = translate.translate(
    c, ids.Allocator(), translate.Config(node_name="n1"),
    extra_pod_ips={"db/new": "10.244.1.50"},
    extra_pod_ips6={"db/new": "fd00:10:244:1::32"})
  assert f"fd00:10:244:1::32/128={ids.INIT}" in p.tables["ipcache6"]

def test_the_model_reads_both_families():
  pod = model.Pod.from_api({
    "metadata": {"name": "a", "namespace": "x"},
    "spec": {"nodeName": "n1"},
    "status": {"podIP": "fd00::5", "phase": "Running",
               "podIPs": [{"ip": "fd00::5"}, {"ip": "10.244.1.5"}]}})
  assert (pod.ip, pod.ip6) == ("10.244.1.5", "fd00::5")
  n = model.Node.from_api({
    "metadata": {"name": "n1"},
    "spec": {"podCIDR": "10.244.1.0/24",
             "podCIDRs": ["10.244.1.0/24", "fd00:10:244:1::/64"]},
    "status": {"addresses": [
      {"type": "InternalIP", "address": "172.18.0.2"},
      {"type": "InternalIP", "address": "fc00::2"},
      {"type": "Hostname", "address": "n1"}]}})
  assert (n.internal_ips, n.pod_cidr) == (("172.18.0.2",), "10.244.1.0/24")
  assert (n.internal_ips6, n.pod_cidr6) == (("fc00::2",),
                                            "fd00:10:244:1::/64")

# ---------------------------------------------------------------------------
# The node
# ---------------------------------------------------------------------------

def test_the_conflist_has_a_second_range_set():
  doc = node.conflist("10.244.3.0/24", pod_cidr6="fd00:10:244:3::/64")
  assert doc["plugins"][0]["ipam"]["ranges"] == [
    [{"subnet": "10.244.3.0/24"}], [{"subnet": "fd00:10:244:3::/64"}]]
  assert node.conflist("10.244.3.0/24")["plugins"][0]["ipam"]["ranges"] \
    == [[{"subnet": "10.244.3.0/24"}]]

def test_ipv6_routes_follow_the_other_nodes():
  nodes = small().nodes
  table = {"fd00:10:244:9::/64": "fc00::9"}
  ran = []

  def run(argv):
    ran.append(argv)
    if argv[:3] == ["ip", "-j", "-6"]:
      return json.dumps([{"dst": d, "gateway": g} for d, g in table.items()])
    return ""
  changes = node.sync_routes(nodes, "n1", run, family=6)
  assert changes == ["+fd00:10:244:2::/64 via fc00::3",
                     "-fd00:10:244:9::/64"]
  assert ["ip", "-6", "route", "replace", "fd00:10:244:2::/64", "via",
          "fc00::3", "proto", str(node.ROUTE_PROTO)] in ran
  # With the tunnel, into the device from this node's IPv6 address
  # (test_tunnel6.py).
  assert node.desired_routes(nodes, "n1",
                             {"dev": "f_vxlan", "src": "fc00::2"},
                             family=6) == {
    "fd00:10:244:2::/64": {"dev": "f_vxlan", "src": "fc00::2"}}

def test_ipv6_forwarding_is_raised_once(tmp_path):
  f = tmp_path / "forwarding"
  f.write_text("0\n")
  assert node.ensure_ipv6_forwarding(str(f)) == "raised"
  assert f.read_text() == "1\n"
  assert node.ensure_ipv6_forwarding(str(f)) == "on"
  assert node.ensure_ipv6_forwarding(str(tmp_path / "absent")) == "absent"
  f.write_text("0\n")
  f.chmod(0o444)
  try:
    import os
    if os.geteuid() != 0:
      assert node.ensure_ipv6_forwarding(str(f)) == "refused"
  finally:
    f.chmod(0o644)

class _Args:
  node_name = "n1"

def _agent(config):
  rec = type("Rec", (), {"config": config})()
  raised = []
  a = agent_mod.Agent(_Args(), None, None, rec, None,
                      ipv6_forwarding=lambda: raised.append(1) or "on")
  return a, raised

def test_the_agent_raises_forwarding_on_a_dual_stack_node(caplog):
  a, raised = _agent(translate.Config(node_name="n1"))
  c = small()
  with caplog.at_level(logging.INFO):
    a.check_ipv6(c, c.nodes["n1"])
    a.check_ipv6(c, c.nodes["n1"])
  assert raised == [1, 1]
  assert sum("dual-stack" in r.message for r in caplog.records) == 1

def test_a_tunnelled_dual_stack_node_forwards_ipv6_too(caplog):
  a, raised = _agent(translate.Config(node_name="n1", routing="tunnel"))
  c = small()
  with caplog.at_level(logging.INFO):
    a.check_ipv6(c, c.nodes["n1"])
  assert raised == [1]
  assert any("through the tunnel" in r.message for r in caplog.records)
  assert not any(r.levelno >= logging.WARNING for r in caplog.records)

def test_an_ipv4_only_node_touches_no_ipv6_sysctl():
  a, raised = _agent(translate.Config(node_name="n1"))
  c = small(dual=False)
  a.check_ipv6(c, c.nodes["n1"])
  assert not raised

def test_a_reattach_carries_both_addresses(tmp_path):
  config = translate.Config(node_name="n1", masquerade=False)
  rec = reconcile.Reconciler(None, config, reconcile.Paths(
    state_dir=str(tmp_path), compiled_dir=str(tmp_path),
    record_dir=str(tmp_path)))
  p = plan(small())
  records = {"f0123": {"namespace": "db", "pod": "pg",
                       "address": "10.244.1.9",
                       "address6": "fd00:10:244:1::9",
                       "mac": "02:00:00:00:00:09"}}
  attaches, _ = rec.endpoint_moves(p, records, {"endpoints": []},
                                   lambda host: True)
  assert attaches[0]["addrs"] == ["10.244.1.9", "fd00:10:244:1::9"]

def test_a_forwarding_the_agent_cannot_raise_is_said_once(caplog):
  rec = type("Rec", (), {"config": translate.Config(node_name="n1")})()
  a = agent_mod.Agent(_Args(), None, None, rec, None,
                      ipv6_forwarding=lambda: "refused")
  c = small()
  with caplog.at_level(logging.ERROR):
    a.check_ipv6(c, c.nodes["n1"])
    a.check_ipv6(c, c.nodes["n1"])
  assert sum("cannot raise it" in r.message for r in caplog.records) == 1

def test_ipv6_can_be_turned_off():
  args = agent_mod.build_parser().parse_args(["--no-ipv6"])
  assert args.ipv6 is False
  assert agent_mod.build_parser().parse_args([]).ipv6 is True
