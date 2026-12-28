"""A pods block's per-packet rules and the hostNetwork pods it selects.

A hostNetwork pod crosses no veth: what it sends leaves by the node's
uplink, from the node's address. A FirewallPolicy's rules of
@tc_ingress(pods) that decide every packet (above its first rule by
name, and its `default drop`) go to the uplink's @tc_egress as well,
guarded by the policy's table of the pods' cgroups where the veth
guards them by the pods' identities; the node's own processes and the
hostNetwork pods it does not select are left alone. What cannot be
read there as at the veth (the sender's address, which is the node's;
what is delivered to the pod) is said, PARTIAL, and left out. The
node's envelopes around the pod's packets to other nodes' pods (VXLAN,
WireGuard), which keep the pod's socket, are left alone.

docs/kubernetes.md, "hostNetwork pods by name"; translate._hostnet,
firewall.Embedded.hostnet_packet_lines.
"""

import io
import json
import textwrap

import pytest

from f_agent import cgroups
from f_agent import explain
from f_agent import firewall
from f_agent import model
from f_agent import translate

from fwl import analyzer, parser

import test_firewall as tf
import test_firewall_l7 as tl
import test_firewall_l7_node as tn

AGENT_UID = tn.AGENT_UID
AGENT_CG = tn.AGENT_CG
OTHER_UID = "11111111-2222-3333-4444-555555555555"

# What the selected pods may send: replies and established flows, then
# never SMTP, then the addresses in `ours`, nothing else.
PACKETS = textwrap.dedent("""\
  table ours {
    kind = cidr4
    max = 64
    source = "/etc/f/ours.txt"
  }
  endpoints pods

  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related]
  drop if pkt.proto == tcp and pkt.dst_port == 25
  allow if pkt.dst_ip in ours
  default drop
  """)

def packets(name="agents-out", policy=PACKETS, **over):
  """A FirewallPolicy of `policy` selecting shop's app=agent pods."""
  spec = {"namespaceSelector": {"matchLabels": {
            "kubernetes.io/metadata.name": "shop"}},
          "podSelector": {"matchLabels": {"app": "agent"}},
          "hostNetwork": True,
          "policy": policy, "tables": {"ours": ["203.0.113.0/24"]}}
  spec.update(over)
  return firewall.FirewallPolicy(name, spec)

def _cluster(*policies, node="n1"):
  """tf.cluster with two hostNetwork pods on `node`: shop/agent, which
  `packets` selects, and shop/other, which it does not."""
  c = tf.cluster(*policies)
  c.pods["shop/agent"] = model.Pod(
    "shop", "agent", labels={"app": "agent"}, ip="172.18.0.2", node=node,
    phase="Running", host_network=True, uid=AGENT_UID)
  c.pods["shop/other"] = model.Pod(
    "shop", "other", labels={"app": "other"}, ip="172.18.0.2", node=node,
    phase="Running", host_network=True, uid=OTHER_UID)
  return c

def _plan(c, lookup=None, **config):
  config.setdefault("masquerade", True)
  return tn._hostnet_plan(c, lookup, **config)

def _up(text):
  return tn._uplink_egress(text)

def _cg_lines(text):
  return [ln for ln in _up(text).split("\n")
          if ln and not ln.startswith("#") and "pkt.cgroup" in ln]

class TestTranslation:
  """Where the rules go and how they read."""

  def test_its_rules_decide_the_pods_packets_at_the_uplink(self):
    c = _cluster(packets())
    p = _plan(c, l7=False)
    assert p.firewall_partial == {}
    e = tf.checked(packets())
    cg = e.cgroup_table()
    assert p.tables[cg] == {str(AGENT_CG)}
    assert p.roles[cg] == "cgroup"
    est = "conntrack(pkt).state in [ established , related ]"
    assert _cg_lines(p.text) == [
      f"drop if pkt.cgroup in {cg} and not ({est}) and "
      "(pkt.proto == tcp and pkt.dst_port == 25)",
      f"drop if pkt.cgroup in {cg} and not ({est}) and not "
      f"(pkt.dst_ip in {e.prefix}_ours)"]
    # Each after the comment naming the policy's rule, which explain
    # reads back.
    lines = _up(p.text).split("\n")
    at = lines.index(_cg_lines(p.text)[1])
    assert firewall.origin(lines, at + 1) == {
      "policy": "agents-out", "index": "default", "line": 12,
      "text": "default drop"}
    # The veth's rules are as they were.
    pods = tl._block(p.text)
    assert f"drop if pkt.endpoint in {e.prefix} and not ({est})" in pods
    assert p.cgroup_wants == {AGENT_UID: [cg]}
    analyzer.analyze(parser.parse(p.text))

  def test_after_its_own_uplink_rules_and_before_the_rules_by_name(self):
    pol = packets(policy=textwrap.dedent("""\
      table ours { kind = cidr4  max = 64  source = "/etc/f/ours.txt" }
      endpoints pods
      endpoints uplink
      @tc_ingress(pods)
      allow if conntrack(pkt).state in [established, related] and not l7
      drop if pkt.proto == udp and pkt.dst_port == 53
      allow if pkt.dst_ip in ours
      drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test"
      @tc_egress(uplink)
      drop if pkt.proto == tcp and pkt.dst_port == 23
      """))
    tf.checked(pol)
    c = _cluster(pol, tn.node_names())
    p = _plan(c)
    assert p.firewall_partial == {}
    up = _up(p.text)
    own = up.index("(pkt.proto == tcp and pkt.dst_port == 23)")
    mine = up.index("(pkt.proto == udp and pkt.dst_port == 53)")
    named = up.index('tls.sni == "x.test"')
    node = up.index("FirewallPolicy node-names: its rules by name")
    assert own < mine < node
    # The node's own rules by name and the pod's, at the end, in order
    # of name.
    assert up.index("FirewallPolicy agents-out: its rules by name") < (
      node)
    assert named < node
    assert up.rstrip().endswith("allow")

  def test_another_host_network_pod_and_the_node_are_not_selected(self):
    c = _cluster(packets())
    p = _plan(c)
    assert p.tables[tf.checked(packets()).cgroup_table()] == {
      str(AGENT_CG)}
    # Only shop/agent's cgroup: shop/other's and the node's are in no
    # table, so nothing of theirs meets the rules.
    lookup = cgroups.Fixed({AGENT_UID: AGENT_CG, OTHER_UID: 4343})
    p = _plan(c, lookup)
    assert p.tables[tf.checked(packets()).cgroup_table()] == {
      str(AGENT_CG)}

  def test_a_policy_selecting_none_puts_nothing_at_the_uplink(self):
    c = _cluster(packets())
    c.pods["shop/agent"].labels = {"app": "other"}
    p = _plan(c)
    assert "pkt.cgroup" not in p.text
    assert p.firewall_partial == {}

  def test_on_another_node_its_rules_stand_with_an_empty_table(self):
    c = _cluster(packets(), node="n2")
    p = _plan(c)
    assert p.firewall_partial == {}
    cg = tf.checked(packets()).cgroup_table()
    assert p.tables[cg] == set()
    assert len(_cg_lines(p.text)) == 2
    c.pods["shop/agent"].node = "n1"
    assert _plan(c).text == p.text

  def test_a_block_that_only_allows_puts_nothing_there(self):
    pol = packets(policy=textwrap.dedent("""\
      table ours { kind = cidr4  max = 64  source = "/etc/f/ours.txt" }
      endpoints pods
      @tc_ingress(pods)
      allow if pkt.dst_ip in ours
      """))
    tf.checked(pol)
    p = _plan(_cluster(pol))
    assert "pkt.cgroup" not in p.text
    assert p.firewall_partial == {}

  @pytest.mark.parametrize("config,unless", [
    ({}, None),
    ({"routing": "tunnel"}, "pkt.proto == udp and pkt.dst_port == 8472"),
    ({"encryption": "wireguard"},
     "pkt.proto == udp and pkt.src_port == 51871 and "
     "pkt.dst_port == 51871"),
    ({"routing": "tunnel", "encryption": "wireguard",
      "wireguard_port": 41000},
     "pkt.proto == udp and pkt.src_port == 41000 and "
     "pkt.dst_port == 41000"),
  ])
  def test_the_nodes_envelopes_are_left_alone(self, config, unless):
    # What the node carries for the pod to another node's pod leaves
    # the uplink inside VXLAN or WireGuard, the pod's socket still its.
    p = _plan(_cluster(packets()), **config)
    cg = tf.checked(packets()).cgroup_table()
    for ln in _cg_lines(p.text):
      head = f"drop if pkt.cgroup in {cg} and "
      assert ln.startswith(head)
      if unless is None:
        assert "8472" not in ln and "51871" not in ln
      else:
        assert ln.startswith(f"{head}not ({unless}) and ")
    analyzer.analyze(parser.parse(p.text))

  def test_the_uplink_tracks_the_nodes_own_connections_for_them(self):
    # Its rules read conntrack state: what the node accepts is tracked
    # as it arrives, the rest falls off the block's end untracked.
    up_in = tl._block(_plan(_cluster(packets()), routing="tunnel").text,
                      "tc_ingress", "uplink")
    assert up_in.split("\n")[-1] == (
      "allow if pkt.to_box and not (pkt.proto == udp and pkt.dst_port "
      "== 8472) and conntrack(pkt).state != invalid")
    # Without state read, the block ends as it did.
    quiet = packets(policy=PACKETS.replace(
      "allow if conntrack(pkt).state in [established, related]\n", ""))
    up_in = tl._block(_plan(_cluster(quiet)).text, "tc_ingress", "uplink")
    assert up_in.split("\n")[-1] == "allow"
    assert "pkt.to_box" not in up_in

  def test_beside_its_uplink_ingress_rules_the_block_still_admits(self):
    # A FirewallPolicy's rules of the hook read ports: the block ends in
    # an allow, which notes a first fragment for them.
    own = firewall.FirewallPolicy("wire", {"policy": textwrap.dedent("""\
      endpoints uplink
      @tc_ingress(uplink)
      drop if pkt.proto == udp and pkt.dst_port == 9
      """)})
    tf.checked(own)
    up_in = tl._block(_plan(_cluster(packets(), own)).text, "tc_ingress",
                      "uplink").split("\n")
    assert up_in[-1] == "allow"
    assert up_in[-2].startswith("allow if pkt.to_box and ")

  def test_its_rate_limits_and_counts_go_there_too(self):
    pol = packets(policy=textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      count smtp if pkt.proto == tcp and pkt.dst_port == 25
      drop if pkt.proto == udp limited by rate_limit(100, per=dst_ip)
      """), tables={})
    p = _plan(_cluster(pol))
    assert p.firewall_partial == {}
    e = tf.checked(pol)
    assert [ln.split(" if ")[0] for ln in _cg_lines(p.text)] == [
      f"count {e.prefix}_smtp", "drop"]
    assert "rate_limit ( 100 , per = dst_ip )" in _cg_lines(p.text)[1]

class TestPartial:
  """What cannot be read for a hostNetwork pod as at the veth."""

  def test_a_rule_reading_the_senders_address_leaves_them_out(self):
    pol = packets(policy=textwrap.dedent("""\
      table ours { kind = cidr4  max = 64  source = "/etc/f/ours.txt" }
      endpoints pods
      @tc_ingress(pods)
      drop if pkt.proto == tcp and pkt.dst_port == 25
      allow if pkt.src_ip in 10.244.0.0/16
      allow if pkt.dst_ip in ours
      default drop
      """))
    p = _plan(_cluster(pol))
    assert "pkt.cgroup" not in p.text
    assert p.firewall_partial == {"agents-out": (
      "its rules of @tc_ingress(pods) (lines 4, 7) do not decide the "
      "connections of the hostNetwork pod it selects on this node "
      "(shop/agent): line 5 reads the sender's address, which for a "
      "hostNetwork pod is the node's")}
    # The veth decides as written.
    assert "pkt.src_ip in 10.244.0.0/16" in tl._block(p.text)

  def test_a_rate_limit_by_source_is_reading_it(self):
    pol = packets(policy=textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      drop if pkt.proto == udp limited by rate_limit(100, per=src_ip)
      """), tables={})
    p = _plan(_cluster(pol))
    assert "pkt.cgroup" not in p.text
    assert "line 3 reads the sender's address" in (
      p.firewall_partial["agents-out"])

  def test_by_name_stays_when_only_a_rule_above_reads_the_source(self):
    pol = packets(policy=textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      allow if conntrack(pkt).state in [established, related] and not l7
      drop if pkt.src_ip in 10.244.9.0/24
      drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test"
      """), tables={})
    p = _plan(_cluster(pol))
    why = p.firewall_partial["agents-out"]
    assert why.startswith("its rules of @tc_ingress(pods) (line 4) do not")
    assert "line 4 reads the sender's address" in why
    assert _cg_lines(p.text) == [
      f"drop if pkt.cgroup in {tf.checked(pol).cgroup_table()} and "
      '(pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test")']

  def test_an_allow_the_rules_by_name_carry_takes_both_out(self):
    pol = packets(policy=textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      drop if pkt.proto == udp and pkt.dst_port == 53
      allow if pkt.src_ip in 10.244.9.0/24
      drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test"
      """), tables={})
    p = _plan(_cluster(pol))
    assert "pkt.cgroup" not in p.text
    why = p.firewall_partial["agents-out"]
    assert "its rules of @tc_ingress(pods) (line 3) do not decide" in why
    assert "its rules by name (line 5) do not decide" in why
    assert why.count("line 4 reads the sender's address") == 2

  def test_what_is_delivered_to_it_is_said(self):
    pol = packets(policy=textwrap.dedent("""\
      table ours { kind = cidr4  max = 64  source = "/etc/f/ours.txt" }
      endpoints pods
      @tc_ingress(pods)
      drop if pkt.proto == tcp and pkt.dst_port == 25
      @tc_egress(pods)
      drop if pkt.proto == tcp and pkt.dst_port == 22
      allow if pkt.dst_ip in ours
      """))
    p = _plan(_cluster(pol))
    assert p.firewall_partial == {"agents-out": (
      "its rules of @tc_egress(pods) (line 6) do not decide what is "
      "delivered to the hostNetwork pod it selects on this node "
      "(shop/agent): that arrives at the node's uplink, from the wire, "
      "before the pod's socket is known, and is the node's")}
    # What it sends is decided all the same.
    assert len(_cg_lines(p.text)) == 1
    # Where it selects none here, nothing is said.
    c = _cluster(pol, node="n2")
    assert _plan(c).firewall_partial == {}

  def test_without_cgroup_v2_it_is_said(self):
    p = _plan(_cluster(packets()), cgroups.Fixed({}, cgroups.V1))
    assert "pkt.cgroup" not in p.text
    assert p.firewall_partial["agents-out"].startswith(
      "its rules of @tc_ingress(pods) (lines 10, 12) do not decide the "
      "connections of the hostNetwork pod it selects on this node "
      "(shop/agent): those are the node's own")

  def test_without_an_uplink_it_is_said(self):
    p = _plan(_cluster(packets()), masquerade=False)
    assert "the node has no uplink zone" in (
      p.firewall_partial["agents-out"])

  def test_a_cgroup_still_to_come_is_said_and_wanted(self):
    p = _plan(_cluster(packets()), cgroups.Fixed({}))
    assert p.cgroups_pending
    assert p.firewall_partial["agents-out"].startswith(
      "its rules do not decide the connections of the hostNetwork pod "
      "shop/agent yet: the agent finds no cgroup of its")
    assert p.cgroup_wants == {
      AGENT_UID: [tf.checked(packets()).cgroup_table()]}

  def test_past_the_maps_every_rule_of_the_last_is_left_out(
      self, monkeypatch):
    monkeypatch.setattr(translate, "MAPS_MAX", 0)
    p = _plan(_cluster(packets("a"), packets("b")))
    assert "kind = cgroup" not in p.text
    assert sorted(p.firewall_partial) == ["a", "b"]
    assert p.firewall_partial["b"].startswith(
      "its rules do not decide the connections of the hostNetwork pods "
      "it selects on this node: with them the uplink's program would use")

  def test_the_parks_bits_do_not_count_it(self, monkeypatch):
    # Its rules decide every packet, and are no copy's: past the 24 by
    # name it is in force all the same.
    monkeypatch.setattr(translate, "HOSTNET_POLICIES_MAX", 1)
    p = _plan(_cluster(*[packets(f"p{i}") for i in range(3)]))
    assert p.firewall_partial == {}
    assert p.text.count("kind = cgroup") == 3

# The steps of a case through fwl's oracles: (name, builder, verdict,
# l7, hook), as test_firewall_l7_node._node_case takes them.
def _syn(dst, dport, sport=41000, src="172.18.0.2"):
  return tn._from_node(src, sport, dst=dst, dport=dport)

def _udp(dst, dport, sport=41100, src="172.18.0.2"):
  return (f'udp(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'dst_port={dport})')

# The node's IPv6 address, where it has one.
NODE6 = "fd00:172:18::2"

def _steps(routing, encryption, mine, dual=False):
  if not mine:
    return [
      ("another socket's SYN to 25 passes", _syn("203.0.113.9", 25),
       "allow", None, None),
      ("and to an address not ours", _syn("198.51.100.7", 443, 41001),
       "allow", None, None),
    ]
  out = [
    ("the pod's SYN to 25: dropped", _syn("203.0.113.9", 25), "drop",
     None, None),
    ("to ours on 443: passes", _syn("203.0.113.9", 443, 41001), "allow",
     None, None),
    ("to an address not ours: the default drops it",
     _syn("198.51.100.7", 443, 41002), "drop", None, None),
    ("a datagram not ours: dropped", _udp("198.51.100.7", 53), "drop",
     None, None),
    ("to another node's address, which leaves by the uplink: dropped",
     _syn("172.18.0.3", 10250, 41003), "drop", None, None),
    ("a client from the wire connects to the pod: the uplink lets it in",
     _syn("172.18.0.2", 8080, 50000, src="198.51.100.7"), "allow", None,
     "tc_ingress"),
    ("the pod's answer, established: passes",
     ('tcp(src_ip="172.18.0.2", dst_ip="198.51.100.7", src_port=8080, '
      'dst_port=50000, syn=true, ack=true, seq=7000, ack_seq=1001)'),
     "allow", None, None),
    ("a packet not to the node's addresses: passes untracked",
     ('tcp(src_ip="198.51.100.7", dst_ip="10.244.1.10", src_port=1234, '
      'dst_port=80, syn=true, seq=1)'), "allow", None, "tc_ingress"),
  ]
  if dual:
    out += [
      ("a client connects to the pod over IPv6: tracked as it arrives",
       ('tcp6(src_ip="2001:db8::7", dst_ip="fd00:172:18::2", '
        'src_port=50001, dst_port=8080, syn=true, seq=1000)'), "allow",
       None, "tc_ingress"),
      ("the pod's IPv6 answer, established: passes",
       ('tcp6(src_ip="fd00:172:18::2", dst_ip="2001:db8::7", '
        'src_port=8080, dst_port=50001, syn=true, ack=true, seq=7000, '
        'ack_seq=1001)'), "allow", None, None),
      ("an IPv6 packet of its own out: the default drops it",
       ('tcp6(src_ip="fd00:172:18::2", dst_ip="2001:db8::7", '
        'src_port=41009, dst_port=443, syn=true, seq=1000)'), "drop",
       None, None),
    ]
  if encryption == "wireguard":
    out.append(("its packet to another node's pod, inside WireGuard: "
                "left alone", _udp("172.18.0.3", 51871, 51871), "allow",
                None, None))
  elif routing == "tunnel":
    out.append(("its packet to another node's pod, inside VXLAN: left "
                "alone", _udp("172.18.0.3", 8472, 39000), "allow", None,
                None))
  else:
    out.append(("its own datagram to 8472: dropped",
                _udp("172.18.0.3", 8472, 39000), "drop", None, None))
  return out

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing,encryption", [
  ("native", "none"), ("tunnel", "none"), ("native", "wireguard")])
@pytest.mark.parametrize("mine", [True, False], ids=["the-pod", "another"])
def test_the_nodes_text_decides_the_pods_packets(tmp_path, dual, routing,
                                                 encryption, mine):
  # The pod's socket is in a container's cgroup below the pod's;
  # another's (another pod's, the node's processes') in none of the
  # table's.
  c = _cluster(packets())
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  p = _plan(c, routing=routing, encryption=encryption, l7=False)
  assert p.firewall_partial == {}
  chain = (200, AGENT_CG, 300) if mine else (200, 301)
  path = tmp_path / "node.pkt"
  steps = _steps(routing, encryption, mine, dual)
  path.write_text(tn._node_case(p, steps, socket_cgroups=chain,
                                box_addresses=["172.18.0.2", NODE6]))
  tl._run(path)

def test_without_the_established_allow_the_answer_is_dropped(tmp_path):
  # As at the veth: a policy that admits no established flow drops the
  # answers of what the pod accepted too.
  pol = packets(policy=PACKETS.replace(
    "allow if conntrack(pkt).state in [established, related]\n", ""))
  p = _plan(_cluster(pol), l7=False)
  steps = [
    ("a client from the wire connects to the pod",
     _syn("172.18.0.2", 8080, 50000, src="198.51.100.7"), "allow", None,
     "tc_ingress"),
    ("the pod's answer: dropped by the default",
     ('tcp(src_ip="172.18.0.2", dst_ip="198.51.100.7", src_port=8080, '
      'dst_port=50000, syn=true, ack=true, seq=7000, ack_seq=1001)'),
     "drop", None, None),
  ]
  path = tmp_path / "node.pkt"
  path.write_text(tn._node_case(p, steps,
                                socket_cgroups=(200, AGENT_CG, 300),
                                box_addresses=["172.18.0.2"]))
  tl._run(path)

def test_beside_its_rules_by_name_both_decide(tmp_path):
  pol = packets(policy=textwrap.dedent("""\
    endpoints pods
    @tc_ingress(pods)
    allow if conntrack(pkt).state in [established, related] and not l7
    drop if pkt.proto == tcp and pkt.dst_port == 25
    drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test"
    """), tables={})
  p = _plan(_cluster(pol), drop_events=100)
  assert p.firewall_partial == {}
  steps = [
    ("the SYN to 25: dropped per packet", _syn("203.0.113.9", 25), "drop",
     None, None),
    ("the SYN to 443: held", _syn("203.0.113.9", 443, 41001), "allow",
     "{ state: pending }", None),
    ("its hello names x.test: denied",
     tl._hello("172.18.0.2", 41001, "x.test"), "drop", "{ state: deny }",
     None),
  ]
  path = tmp_path / "node.pkt"
  path.write_text(tn._node_case(p, steps,
                                socket_cgroups=(200, AGENT_CG, 300),
                                box_addresses=["172.18.0.2"]))
  tl._run(path)

def _tunnel_egress(text):
  """The rules of the tunnel device's @tc_egress, its header left out."""
  return tl._block(text, hook="tc_egress", zone="overlay").split("\n", 1)[1]

def _tunnel_case(p, steps, socket_cgroups=()):
  """A .pkt case of the node's text at the tunnel device's @tc_egress:
  `steps` as `_steps` gives them, every one at that hook."""
  words = set(_tunnel_egress(p.text).replace("(", " ").replace(")", " ")
              .split()) | {"nodes", "nodes6"}
  tables = {n: sorted(v) for n, v in p.tables.items() if n in words}
  seq = []
  for name, builder, action, *l7 in steps:
    seq.append("\n".join([f'  - name: "{name}"', f"    builder: {builder}",
                          f"    expected: {{ bpf_action: {action}"
                          + (f", l7: {l7[0]}" if l7 else "") + " }"]))
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: "the node's text at the tunnel's device"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: tc_egress
ingress_zone: overlay
table_data:
{tdata}
socket_cgroups: {list(socket_cgroups)}
sequence:
{chr(10).join(seq)}
"""

# The other node's pods `ours` names: the lower half of its range.
THEIRS = "10.244.2.0/25"

def _tunnel_steps(mine, dual):
  syn = _syn
  ack = ('tcp(src_ip="172.18.0.2", dst_ip="10.244.2.10", src_port=41001, '
         'dst_port=443, ack=true, seq=1001, ack_seq=7001)')
  out = [
    ("the pod's SYN to a pod there on 25", syn("10.244.2.10", 25), "drop"),
    ("to one it may reach on 443", syn("10.244.2.10", 443, 41001), "allow"),
    ("its next segment, established", ack, "allow"),
    ("to a pod it may not reach: the default drops it",
     syn("10.244.2.200", 443, 41002), "drop"),
    ("a datagram to it", _udp("10.244.2.200", 53), "drop"),
  ]
  if dual:
    out += [
      ("over IPv6 on 25", ('tcp6(src_ip="fd00:172:18::2", '
                           'dst_ip="fd00:10:244:2::a", src_port=41005, '
                           'dst_port=25, syn=true, seq=1000)'), "drop"),
      ("over IPv6 on 443, which `ours` (IPv4) does not name: the "
       "default drops it", (
         'tcp6(src_ip="fd00:172:18::2", dst_ip="fd00:10:244:2::a", '
         'src_port=41006, dst_port=443, syn=true, seq=1000)'), "drop"),
    ]
  if not mine:
    out = [(n.replace("the pod's", "another socket's"), b, "allow")
           for n, b, _a in out]
  return out

class TestTunnel:
  """Through the tunnel: its device's @tc_egress decides the selected
  pods' packets to other nodes' pods before they are encapsulated."""

  def _plan(self, dual=False, **over):
    over.setdefault("tables", {"ours": ["203.0.113.0/24", THEIRS]})
    c = _cluster(packets(**over))
    if dual:
      c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
      c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
      c.nodes["n1"].internal_ips6 = (NODE6,)
      c.nodes["n2"].internal_ips6 = ("fd00:172:18::3",)
    return _plan(c, routing="tunnel", l7=False)

  def test_its_rules_are_at_the_tunnels_device(self):
    p = self._plan()
    assert p.firewall_partial == {}
    e = tf.checked(packets())
    cg = e.cgroup_table()
    est = "conntrack(pkt).state in [ established , related ]"
    tun = [ln for ln in _tunnel_egress(p.text).split("\n")
           if ln and not ln.startswith("#")]
    assert tun == [
      f"drop if pkt.cgroup in {cg} and not ({est}) and "
      "(pkt.proto == tcp and pkt.dst_port == 25)",
      f"drop if pkt.cgroup in {cg} and not ({est}) and not "
      f"(pkt.dst_ip in {e.prefix}_ours)",
      f"allow if pkt.cgroup in {cg}"]
    # Each after the comment naming the policy's rule.
    lines = p.text.split("\n")
    at = lines.index(tun[1])
    assert firewall.origin(lines, at + 1) == {
      "policy": "agents-out", "index": "default", "line": 12,
      "text": "default drop"}
    # At the uplink the VXLAN around them is still left alone.
    assert all("pkt.dst_port == 8472" in ln for ln in _cg_lines(p.text))
    analyzer.analyze(parser.parse(p.text))

  def test_without_one_here_the_device_allows_as_before(self):
    c = _cluster(packets())
    for k in ("shop/agent", "shop/other"):
      del c.pods[k]
    p = _plan(c, routing="tunnel", l7=False)
    assert _tunnel_egress(p.text).strip() == "allow"
    # Without spec.hostNetwork too.
    p = _plan(_cluster(_without()), routing="tunnel", l7=False)
    assert _tunnel_egress(p.text).strip() == "allow"

  def test_each_policy_before_any_admits(self):
    c = _cluster(packets("a"), packets("b"))
    p = _plan(c, routing="tunnel", l7=False)
    tun = [ln for ln in _tunnel_egress(p.text).split("\n")
           if ln and not ln.startswith("#")]
    allows = [i for i, ln in enumerate(tun) if ln.startswith("allow")]
    assert allows == [len(tun) - 2, len(tun) - 1]

  def test_past_the_maps_the_tunnel_device_says_so(self, monkeypatch):
    monkeypatch.setattr(translate, "MAPS_MAX", 0)
    c = _cluster(packets())
    p = _plan(c, routing="tunnel", l7=False)
    assert "pkt.cgroup" not in p.text
    assert "program would use" in p.firewall_partial["agents-out"]

  @pytest.mark.parametrize("dual", [False, True])
  @pytest.mark.parametrize("mine", [True, False], ids=["the-pod", "another"])
  def test_the_device_decides_the_pods_packets(self, tmp_path, dual, mine):
    p = self._plan(dual)
    assert p.firewall_partial == {}
    chain = (200, AGENT_CG, 300) if mine else (200, 301)
    path = tmp_path / "tun.pkt"
    path.write_text(_tunnel_case(p, _tunnel_steps(mine, dual),
                                 socket_cgroups=chain))
    tl._run(path)

# A pods block by name, beside a per-packet drop, for the tunnel.
NAMED = textwrap.dedent("""\
  endpoints pods
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  drop if pkt.proto == tcp and pkt.dst_port == 25
  drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test"
  """)

class TestTunnelByName:
  """Through the tunnel, the rules by name: the selected pods' (its
  pods block's, by their cgroups) and the node's own (the uplink's
  block) at the device's @tc_egress, where the park holds the node's
  sockets' connections to other nodes' pods before they are
  encapsulated."""

  def _plan(self, *policies):
    c = _cluster(*policies)
    return _plan(c, routing="tunnel", drop_events=100)

  def test_both_are_at_the_tunnels_device(self):
    pol = packets(policy=NAMED, tables={})
    p = self._plan(pol, tn.node_names())
    assert p.firewall_partial == {}
    tun = _tunnel_egress(p.text)
    cg = tf.checked(pol).cgroup_table()
    by_name = [ln for ln in tun.split("\n")
               if ln.startswith("drop if") and ("tls.sni" in ln)]
    assert len(by_name) == 2
    assert f"pkt.cgroup in {cg}" in by_name[0]
    assert "x.test" in by_name[0]
    assert "pkt.cgroup" not in by_name[1]
    # In the uplink's order: the per-packet rules, the rules by name,
    # then the selected pods' packets admitted (and tracked).
    lines = [ln for ln in tun.split("\n") if ln and ln[0] != "#"]
    assert lines[0].startswith(f"drop if pkt.cgroup in {cg}")
    assert lines[-1] == f"allow if pkt.cgroup in {cg}"
    analyzer.analyze(parser.parse(p.text))

  def test_the_nodes_alone_without_a_host_network_pod(self):
    c = tf.cluster(tn.node_names())
    p = tf.plan(c, l7=True, routing="tunnel", masquerade=True)
    tun = _tunnel_egress(p.text)
    assert "tls.sni in" in tun and "pkt.cgroup" not in tun

  def test_without_layer_7_nothing_by_name_is_there(self):
    pol = packets(policy=NAMED, tables={})
    p = _plan(_cluster(pol), routing="tunnel", l7=False)
    assert "tls.sni" not in _tunnel_egress(p.text)

  @pytest.mark.parametrize("mine", [True, False], ids=["the-pod", "another"])
  def test_the_device_holds_and_decides(self, tmp_path, mine):
    pol = packets(policy=NAMED, tables={})
    p = self._plan(pol)
    pod = "10.244.2.10"
    if mine:
      steps = [
        ("the pod's SYN to 25 there: dropped per packet",
         _syn(pod, 25), "drop"),
        ("the pod's SYN to 443 there: held", _syn(pod, 443, 41001),
         "allow", "{ state: pending }"),
        ("its hello names x.test: denied",
         tl._hello("172.18.0.2", 41001, "x.test", dst=pod), "drop",
         "{ state: deny }"),
        ("another flow's SYN: held", _syn(pod, 443, 41002), "allow",
         "{ state: pending }"),
        ("its hello names y.test: allowed",
         tl._hello("172.18.0.2", 41002, "y.test", dst=pod), "drop",
         "{ state: allow }"),
      ]
    else:
      steps = [
        ("another socket's SYN to 25 passes", _syn(pod, 25), "allow"),
        ("and to 443 is not held", _syn(pod, 443, 41001), "allow",
         "{ state: none }"),
      ]
    chain = (200, AGENT_CG, 300) if mine else (200, 301)
    path = tmp_path / "tun.pkt"
    path.write_text(_tunnel_case(p, steps, socket_cgroups=chain))
    tl._run(path)

def _wg_block(text, hook="tc_egress"):
  """The rules of the WireGuard device's block, its header left out."""
  return tl._block(text, hook=hook, zone="wg").split("\n", 1)[1]

def _wg_case(p, steps, socket_cgroups=(), box=()):
  """A .pkt case of the node's text at the WireGuard device: `steps` as
  `_steps` gives them, at its @tc_egress, or its @tc_ingress where a
  step's fifth item says `tc_ingress`."""
  words = set((_wg_block(p.text) + "\n" + (
    _wg_block(p.text, "tc_ingress") if "@tc_ingress(wg)" in p.text
    else "")).replace("(", " ").replace(")", " ").split())
  tables = {n: sorted(v) for n, v in p.tables.items() if n in words}
  seq = []
  for name, builder, action, *rest in steps:
    l7 = rest[0] if rest and rest[0] else None
    hook = rest[1] if len(rest) > 1 else None
    seq.append("\n".join(
      [f'  - name: "{name}"']
      + ([f"    hook: {hook}"] if hook else [])
      + [f"    builder: {builder}",
         f"    expected: {{ bpf_action: {action}"
         + (f", l7: {l7}" if l7 else "") + " }"]))
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: "the node's text at the WireGuard device"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: tc_egress
ingress_zone: wg
table_data:
{tdata}
socket_cgroups: {list(socket_cgroups)}
box_addresses: {json.dumps(list(box))}
sequence:
{chr(10).join(seq)}
"""

class TestWireGuard:
  """Through WireGuard: its device's @tc_egress decides the selected
  pods' packets to other nodes' pods before they are encrypted, and its
  @tc_ingress tracks what arrives for the node's own addresses."""

  def _plan(self, dual=False, nodeports=False, **over):
    over.setdefault("tables", {"ours": ["203.0.113.0/24", THEIRS]})
    c = _cluster(packets(**over))
    if dual:
      c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
      c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
      c.nodes["n1"].internal_ips6 = (NODE6,)
      c.nodes["n2"].internal_ips6 = ("fd00:172:18::3",)
    return _plan(c, encryption="wireguard", nodeports=nodeports, l7=False)

  @pytest.mark.parametrize("nodeports,decl", [
    (False, "endpoints wg { l3 = on }"),
    (True, "endpoints wg { handoff = uplink }")])
  def test_its_rules_are_at_the_wireguard_device(self, nodeports, decl):
    p = self._plan(nodeports=nodeports)
    assert p.firewall_partial == {}
    assert decl in p.text.split("\n")
    e = tf.checked(packets())
    cg = e.cgroup_table()
    est = "conntrack(pkt).state in [ established , related ]"
    wg = [ln for ln in _wg_block(p.text).split("\n")
          if ln and not ln.startswith("#")]
    assert wg == [
      f"drop if pkt.cgroup in {cg} and not ({est}) and "
      "(pkt.proto == tcp and pkt.dst_port == 25)",
      f"drop if pkt.cgroup in {cg} and not ({est}) and not "
      f"(pkt.dst_ip in {e.prefix}_ours)",
      f"allow if pkt.cgroup in {cg}"]
    # What arrives for the node's own addresses is tracked.
    wgin = [ln for ln in _wg_block(p.text, "tc_ingress").split("\n")
            if ln and not ln.startswith("#")]
    assert wgin == [
      "allow if pkt.to_box and conntrack(pkt).state != invalid"]
    # At the uplink the WireGuard around them is still left alone.
    assert all("pkt.src_port == 51871" in ln for ln in _cg_lines(p.text))
    analyzer.analyze(parser.parse(p.text))

  def test_a_block_that_reads_no_state_tracks_nothing(self):
    pol = PACKETS.replace(
      "allow if conntrack(pkt).state in [established, related]\n", "")
    p = self._plan(policy=pol)
    assert "@tc_ingress(wg)" not in p.text
    assert "@tc_egress(wg)" in p.text

  @pytest.mark.parametrize("nodeports", [False, True])
  def test_without_one_here_the_device_is_as_before(self, nodeports):
    c = _cluster(packets())
    for k in ("shop/agent", "shop/other"):
      del c.pods[k]
    p = _plan(c, encryption="wireguard", nodeports=nodeports, l7=False)
    assert "@tc_egress(wg)" not in p.text
    assert "@tc_ingress(wg)" not in p.text
    # With NodePorts the text is the one before: the handoff alone.
    if nodeports:
      assert "endpoints wg { handoff = uplink }" in p.text
      assert "l3 = on" not in p.text

  def test_past_the_maps_the_wireguard_device_says_so(self, monkeypatch):
    monkeypatch.setattr(translate, "MAPS_MAX", 0)
    p = _plan(_cluster(packets()), encryption="wireguard", l7=False)
    assert "pkt.cgroup" not in p.text
    assert "program would use" in p.firewall_partial["agents-out"]

  @pytest.mark.parametrize("dual", [False, True])
  @pytest.mark.parametrize("mine", [True, False], ids=["the-pod", "another"])
  def test_the_device_decides_the_pods_packets(self, tmp_path, dual, mine):
    p = self._plan(dual)
    assert p.firewall_partial == {}
    chain = (200, AGENT_CG, 300) if mine else (200, 301)
    path = tmp_path / "wg.pkt"
    path.write_text(_wg_case(p, _tunnel_steps(mine, dual),
                             socket_cgroups=chain))
    tl._run(path)

  @pytest.mark.parametrize("nodeports", [False, True])
  def test_its_answers_to_another_nodes_pod_are_established(
      self, tmp_path, nodeports):
    # A pod it selects serves on the node's address; another node's pod,
    # one `ours` does not name, connects through WireGuard. Without the
    # device's tracking the pod's SYN-ACK would meet the default drop.
    p = self._plan(nodeports=nodeports)
    syn_in = ('tcp(src_ip="10.244.2.200", dst_ip="172.18.0.2", '
              'src_port=50000, dst_port=8443, syn=true, seq=7000)')
    synack = ('tcp(src_ip="172.18.0.2", dst_ip="10.244.2.200", '
              'src_port=8443, dst_port=50000, syn=true, ack=true, '
              'seq=9000, ack_seq=7001)')
    other = synack.replace("dst_port=50000", "dst_port=50001")
    steps = [
      ("another node's pod connects to the pod: tracked", syn_in, "allow",
       None, "tc_ingress"),
      ("the pod's SYN-ACK: established", synack, "allow"),
      ("an answer to nothing tracked: the default drops it", other,
       "drop"),
    ]
    path = tmp_path / "wg.pkt"
    path.write_text(_wg_case(p, steps, socket_cgroups=(200, AGENT_CG, 300),
                             box=("172.18.0.2",)))
    tl._run(path)

class TestWireGuardByName:
  """Through WireGuard, the rules by name: the selected pods' (its pods
  block's, by their cgroups) and the node's own (the uplink's block) at
  the device's @tc_egress, where the park holds the node's sockets'
  connections to other nodes' pods before they are encrypted."""

  def _plan(self, *policies, nodeports=False):
    c = _cluster(*policies)
    return _plan(c, encryption="wireguard", nodeports=nodeports,
                 drop_events=100)

  @pytest.mark.parametrize("nodeports", [False, True])
  def test_both_are_at_the_wireguard_device(self, nodeports):
    pol = packets(policy=NAMED, tables={})
    p = self._plan(pol, tn.node_names(), nodeports=nodeports)
    assert p.firewall_partial == {}
    wg = _wg_block(p.text)
    cg = tf.checked(pol).cgroup_table()
    by_name = [ln for ln in wg.split("\n")
               if ln.startswith("drop if") and ("tls.sni" in ln)]
    assert len(by_name) == 2
    assert f"pkt.cgroup in {cg}" in by_name[0]
    assert "pkt.cgroup" not in by_name[1]
    lines = [ln for ln in wg.split("\n") if ln and ln[0] != "#"]
    assert lines[0].startswith(f"drop if pkt.cgroup in {cg}")
    assert lines[-1] == f"allow if pkt.cgroup in {cg}"
    analyzer.analyze(parser.parse(p.text))

  def test_the_nodes_alone_without_a_host_network_pod(self):
    c = tf.cluster(tn.node_names())
    p = tf.plan(c, l7=True, encryption="wireguard", masquerade=True)
    wg = _wg_block(p.text)
    assert "tls.sni in" in wg and "pkt.cgroup" not in wg

  @pytest.mark.parametrize("mine", [True, False], ids=["the-pod", "another"])
  def test_the_device_holds_and_decides(self, tmp_path, mine):
    pol = packets(policy=NAMED, tables={})
    p = self._plan(pol)
    pod = "10.244.2.10"
    if mine:
      steps = [
        ("the pod's SYN to 25 there: dropped per packet",
         _syn(pod, 25), "drop"),
        ("the pod's SYN to 443 there: held", _syn(pod, 443, 41001),
         "allow", "{ state: pending }"),
        ("its hello names x.test: denied",
         tl._hello("172.18.0.2", 41001, "x.test", dst=pod), "drop",
         "{ state: deny }"),
        ("another flow's SYN: held", _syn(pod, 443, 41002), "allow",
         "{ state: pending }"),
        ("its hello names y.test: allowed",
         tl._hello("172.18.0.2", 41002, "y.test", dst=pod), "drop",
         "{ state: allow }"),
      ]
    else:
      steps = [
        ("another socket's SYN to 25 passes", _syn(pod, 25), "allow"),
        ("and to 443 is not held", _syn(pod, 443, 41001), "allow",
         "{ state: none }"),
      ]
    chain = (200, AGENT_CG, 300) if mine else (200, 301)
    path = tmp_path / "wg.pkt"
    path.write_text(_wg_case(p, steps, socket_cgroups=chain))
    tl._run(path)

class TestExplain:
  """f-agent explain from and to a selected hostNetwork pod."""

  def _ask(self, c, src, dst, config=None):
    views = explain.model_views(c, config or translate.Config(
      masquerade=True))
    out = io.StringIO()
    rc = explain.cli(["--from", *src.split(), "--to", *dst.split(),
                      "--json"], out=out, err=io.StringIO(),
                     gather_fn=lambda _a: (c, views))
    return rc, json.loads(out.getvalue())

  def test_a_dropped_packet_names_the_policy_and_its_rule(self):
    rc, doc = self._ask(_cluster(packets()), "pod shop/agent",
                        "203.0.113.9:25/tcp")
    assert rc == 1 and doc["verdict"] == "dropped"
    assert doc["headline"].startswith(
      "DROPPED by FirewallPolicy agents-out, rule 1 (line 10: drop if "
      "pkt.proto == tcp and pkt.dst_port == 25)")
    hop = doc["legs"][0]["hops"][-1]
    assert (hop["zone"], hop["hook"]) == ("uplink", "tc_egress")

  def test_the_default_drop_too(self):
    rc, doc = self._ask(_cluster(packets()), "pod shop/agent",
                        "198.51.100.7:443/tcp")
    assert rc == 1
    assert ("FirewallPolicy agents-out, its default (line 12: default "
            "drop)") in doc["headline"]

  def test_an_allowed_one_is_allowed_both_ways(self):
    rc, doc = self._ask(_cluster(packets()), "pod shop/agent",
                        "203.0.113.9:443/tcp")
    assert rc == 0 and doc["verdict"] == "allowed"

  def test_another_host_network_pod_and_the_node_are_not_decided(self):
    c = _cluster(packets())
    for src in ("pod shop/other", "node n1"):
      rc, doc = self._ask(c, src, "203.0.113.9:25/tcp")
      assert rc == 0, (src, doc["headline"])

  def test_its_answer_to_a_client_is_decided_as_established(self):
    rc, doc = self._ask(_cluster(packets()), "198.51.100.7",
                        "pod shop/agent:8080/tcp")
    assert rc == 0 and doc["verdict"] == "allowed", doc["headline"]
    reply = doc["legs"][1]["hops"]
    assert [(h["zone"], h["hook"]) for h in reply] == [
      ("uplink", "tc_egress")]

  def test_without_the_established_allow_its_answer_is_dropped(self):
    pol = packets(policy=PACKETS.replace(
      "allow if conntrack(pkt).state in [established, related]\n", ""))
    rc, doc = self._ask(_cluster(pol), "198.51.100.7",
                        "pod shop/agent:8080/tcp")
    assert rc == 1 and doc["verdict"] == "reply dropped", doc["headline"]
    assert "FirewallPolicy agents-out" in doc["headline"]
    # Another hostNetwork pod's answer is the node's.
    rc, doc = self._ask(_cluster(pol), "198.51.100.7",
                        "pod shop/other:8080/tcp")
    assert rc == 0, doc["headline"]

  def test_to_another_nodes_pod_through_the_tunnel_is_decided(self):
    # Natively routed it leaves the uplink as it is; through the tunnel
    # it is decided at the tunnel's device, before it is encapsulated.
    c = _cluster(packets())
    for config in (None, translate.Config(masquerade=True,
                                          routing="tunnel")):
      rc, doc = self._ask(c, "pod shop/agent", "pod other/sshd:22/tcp",
                          config)
      assert rc == 1 and doc["headline"].startswith(
        "DROPPED by FirewallPolicy agents-out, its default"), doc["headline"]
    hop = doc["legs"][0]["hops"][-1]
    assert (hop["zone"], hop["hook"]) == ("overlay", "tc_egress")
    # The other hostNetwork pod's, as the node's, is allowed.
    rc, doc = self._ask(c, "pod shop/other", "pod other/sshd:22/tcp",
                        translate.Config(masquerade=True, routing="tunnel"))
    assert rc == 0, doc["headline"]

  def test_by_name_to_another_nodes_pod_through_the_tunnel(self):
    c = _cluster(packets(policy=NAMED, tables={}))
    views = explain.model_views(c, translate.Config(
      masquerade=True, routing="tunnel", l7=True))

    def ask(src, sni):
      out = io.StringIO()
      rc = explain.cli(["--from", "pod", src, "--to", "pod",
                        "other/sshd:443/tcp", "--sni", sni, "--json"],
                       out=out, err=io.StringIO(),
                       gather_fn=lambda _a: (c, views))
      return rc, json.loads(out.getvalue())
    rc, doc = ask("shop/agent", "x.test")
    assert rc == 1 and doc["headline"].startswith(
      "DROPPED by FirewallPolicy agents-out, rule 2"), doc["headline"]
    hop = doc["legs"][0]["hops"][-1]
    assert (hop["zone"], hop["hook"]) == ("overlay", "tc_egress")
    rc, doc = ask("shop/agent", "y.test")
    assert rc == 0, doc["headline"]
    rc, doc = ask("shop/other", "x.test")
    assert rc == 0, doc["headline"]

  def test_simulate_through_the_tunnel(self, tmp_path):
    # A proposed policy, through the tunnel: the same walk.
    c = _cluster()
    views = explain.model_views(c, translate.Config(
      masquerade=True, routing="tunnel"))
    f = tmp_path / "p.json"
    pol = packets()
    f.write_text(json.dumps({
      "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
      "metadata": {"name": pol.name}, "spec": pol.spec}))
    argv = ["--from", "pod", "shop/agent", "--to", "pod",
            "other/sshd:25/tcp", "--json"]
    for policy, want in (([], 0), (["--policy", str(f)], 1)):
      out = io.StringIO()
      rc = explain.simulate_cli(argv + policy, out=out, err=io.StringIO(),
                                gather_fn=lambda _a: (c, views),
                                record_fn=dict)
      assert rc == want, out.getvalue()
    hop = json.loads(out.getvalue())["report"]["legs"][0]["hops"][-1]
    assert (hop["zone"], hop["hook"]) == ("overlay", "tc_egress")

  @pytest.mark.parametrize("nodeports", [False, True])
  def test_to_another_nodes_pod_through_wireguard_is_decided(self,
                                                             nodeports):
    # It leaves the uplink inside the node's WireGuard, which the rules
    # leave alone: it is decided at the WireGuard device, before it is
    # encrypted.
    c = _cluster(packets())
    config = translate.Config(masquerade=True, encryption="wireguard",
                              nodeports=nodeports)
    rc, doc = self._ask(c, "pod shop/agent", "pod other/sshd:22/tcp",
                        config)
    assert rc == 1 and doc["headline"].startswith(
      "DROPPED by FirewallPolicy agents-out, its default"), doc["headline"]
    hop = doc["legs"][0]["hops"][-1]
    assert (hop["zone"], hop["hook"]) == ("wg", "tc_egress")
    rc, doc = self._ask(c, "pod shop/other", "pod other/sshd:22/tcp",
                        config)
    assert rc == 0, doc["headline"]

  def test_by_name_to_another_nodes_pod_through_wireguard(self):
    c = _cluster(packets(policy=NAMED, tables={}))
    views = explain.model_views(c, translate.Config(
      masquerade=True, encryption="wireguard", l7=True))

    def ask(src, sni):
      out = io.StringIO()
      rc = explain.cli(["--from", "pod", src, "--to", "pod",
                        "other/sshd:443/tcp", "--sni", sni, "--json"],
                       out=out, err=io.StringIO(),
                       gather_fn=lambda _a: (c, views))
      return rc, json.loads(out.getvalue())
    rc, doc = ask("shop/agent", "x.test")
    assert rc == 1 and doc["headline"].startswith(
      "DROPPED by FirewallPolicy agents-out, rule 2"), doc["headline"]
    hop = doc["legs"][0]["hops"][-1]
    assert (hop["zone"], hop["hook"]) == ("wg", "tc_egress")
    rc, doc = ask("shop/agent", "y.test")
    assert rc == 0, doc["headline"]
    rc, doc = ask("shop/other", "x.test")
    assert rc == 0, doc["headline"]

  def test_a_pods_packet_through_wireguard_is_its_veths(self):
    # A pod's packet to another node's pod crosses the device too,
    # forwarded: nothing there decides it.
    c = _cluster(packets())
    rc, doc = self._ask(c, "pod other/sshd", "pod other/sshd:22/tcp",
                        translate.Config(masquerade=True,
                                         encryption="wireguard"))
    assert rc == 0, doc["headline"]

def _without(policy=PACKETS, **over):
  """`packets` without spec.hostNetwork: as every policy before it."""
  pol = packets(policy=policy, **over)
  pol.spec.pop("hostNetwork")
  return pol

class TestWithoutTheField:
  """spec.hostNetwork is the opt-in: without it a policy's per-packet
  rules leave the hostNetwork pods it selects to the node, as through
  0.18, and the agent says once that the field exists."""

  def test_nothing_of_its_per_packet_rules_is_at_the_uplink(self):
    p = _plan(_cluster(_without()))
    assert "pkt.cgroup" not in p.text
    assert p.firewall_partial == {}
    assert not p.cgroup_wants
    up_in = tl._block(p.text, "tc_ingress", "uplink")
    assert up_in.split("\n")[-1] == "allow"
    assert "pkt.to_box" not in up_in
    # The text is what it is with no hostNetwork pod at all.
    c = _cluster(_without())
    for k in ("shop/agent", "shop/other"):
      del c.pods[k]
    assert _plan(c).text == p.text

  def test_the_agent_says_the_field_exists(self):
    p = _plan(_cluster(_without()))
    assert [w for w in p.warnings if "spec.hostNetwork" in w] == [
      "FirewallPolicy agents-out: its rules that decide every packet "
      "(lines 10, 12) do not apply to the hostNetwork pod it selects on "
      "this node (shop/agent), whose packets cross no veth; "
      "spec.hostNetwork: true puts them at the node's uplink for those "
      "pods"]
    # Not where it selects none here, nor for a block that only allows.
    assert not [w for w in _plan(_cluster(_without(), node="n2")).warnings
                if "spec.hostNetwork" in w]

  def test_what_it_cannot_read_for_the_pod_is_not_partial(self):
    pol = _without(policy=textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      drop if pkt.src_ip in 10.244.9.0/24
      @tc_egress(pods)
      drop if pkt.proto == tcp and pkt.dst_port == 22
      """), tables={})
    p = _plan(_cluster(pol))
    assert p.firewall_partial == {}
    said = [w for w in p.warnings if "spec.hostNetwork" in w]
    assert len(said) == 1 and "(lines 3, 5)" in said[0]

  def test_its_rules_by_name_decide_the_pod_without_it(self):
    pol = _without(policy=textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      allow if conntrack(pkt).state in [established, related] and not l7
      drop if pkt.proto == tcp and pkt.dst_port == 25
      drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test"
      """), tables={})
    p = _plan(_cluster(pol))
    assert p.firewall_partial == {}
    assert _cg_lines(p.text) == [
      f"drop if pkt.cgroup in {tf.checked(pol).cgroup_table()} and "
      '(pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == "x.test")']

  def test_the_datapath_leaves_the_pods_packets(self, tmp_path):
    p = _plan(_cluster(_without()), l7=False)
    steps = [
      ("the pod's SYN to 25 passes", _syn("203.0.113.9", 25), "allow",
       None, None),
      ("and to an address not ours", _syn("198.51.100.7", 443, 41001),
       "allow", None, None),
    ]
    path = tmp_path / "node.pkt"
    path.write_text(tn._node_case(p, steps,
                                  socket_cgroups=(200, AGENT_CG, 300),
                                  box_addresses=["172.18.0.2"]))
    tl._run(path)

  def test_explain_from_the_pod_is_the_nodes(self):
    rc, doc = TestExplain()._ask(_cluster(_without()), "pod shop/agent",
                                 "203.0.113.9:25/tcp")
    assert rc == 0 and doc["verdict"] == "allowed", doc["headline"]

  @pytest.mark.parametrize("value,said", [
    ("yes", "spec.hostNetwork is true or false, not 'yes'"),
    (1, "spec.hostNetwork is true or false, not 1"),
  ])
  def test_the_field_is_a_boolean(self, value, said):
    c = firewall.check(packets(hostNetwork=value))
    assert not c.ok and said in c.error

  def test_the_field_needs_a_pods_block(self):
    c = firewall.check(firewall.FirewallPolicy("up", {
      "hostNetwork": True, "policy": textwrap.dedent("""\
        endpoints uplink
        @tc_egress(uplink)
        drop if pkt.proto == tcp and pkt.dst_port == 23
        """)}))
    assert not c.ok and "spec.hostNetwork with no `pods` block" in c.error

  def test_it_changes_the_digest(self):
    assert (tf.checked(packets()).digest
            != tf.checked(_without()).digest)
