"""FirewallPolicy's rules by name for the node's own connections: the
check, where a node puts them (the end of the uplink's @tc_egress),
when it cannot, the hostNetwork pods a pods block selects, and the
node's text holding and dropping by name through fwl's oracles.

docs/kubernetes.md, "Dropping by name"; firewall.py, "Rules by name".
"""

import textwrap

import pytest

from f_agent import firewall
from f_agent import fqdn
from f_agent import model
from f_agent import translate

from fwl import analyzer, emitter, parser

import test_firewall as tf
import test_firewall_l7 as tl

NODE_NAMES = textwrap.dedent("""\
  table blocked {
    kind = fqdn
    max = 1000
    source = "/etc/f/blocked.txt"
  }
  endpoints uplink

  # What the node's own sockets send out of its uplink.
  @tc_egress(uplink)
  allow if conntrack(pkt).state in [established, related] and not l7
  allow if pkt.dst_ip in 10.0.0.0/8
  drop if pkt.dst_port == 443 and tls.sni in blocked
  """)

def _from_node(src, sport, dst="203.0.113.9", dport=443):
  return (f'tcp(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'dst_port={dport}, syn=true, seq=1000)')

NODE_TESTS = [
  {"name": "the node's connection to a name in the table is dropped",
   "hook": "tc_egress",
   "sequence": [
     {"name": "the SYN is held",
      "builder": _from_node("172.18.0.2", 41000),
      "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
     {"name": "its hello names www.tiktok.com",
      "builder": tl._hello("172.18.0.2", 41000, "www.tiktok.com"),
      "expected": {"bpf_action": "drop",
                   "l7": {"state": "deny", "rule": 2}}}]},
  {"name": "another name is not", "hook": "tc_egress",
   "sequence": [
     {"name": "the SYN", "builder": _from_node("172.18.0.2", 41001),
      "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
     {"name": "its hello names example.com",
      "builder": tl._hello("172.18.0.2", 41001, "example.com"),
      "expected": {"bpf_action": "drop", "l7": {"state": "allow"}}}]},
]

def node_names(name="node-names", **over):
  spec = {"policy": NODE_NAMES, "tables": {"blocked": ["*.tiktok.com"]},
          "tests": NODE_TESTS}
  spec.update(over)
  return firewall.FirewallPolicy(name, spec)

def _uplink_egress(text):
  return tl._block(text, hook="tc_egress", zone="uplink")

class TestCheck:
  """What a policy by name at the uplink must be."""

  def test_the_shape_passes_its_own_tests(self):
    c = firewall.check(node_names())
    assert c.ok, firewall.format_check(c)
    assert c.embedded.tests == (2, 2)

  def test_the_embedding_selects_no_pod(self):
    e = tf.checked(node_names())
    assert [r.index for r in e.node_by_name()] == [2]
    assert e.pods_by_name() == []
    tail = e.l7_lines("uplink", "tc_egress")
    assert tail[0].startswith("# FirewallPolicy node-names rule 2 (line 12)")
    # The node's own connections, every one: no table of addresses,
    # and the allow f-l7 reads carried in.
    assert tail[1] == (
      "drop if not (pkt.dst_ip in 10.0.0.0/8) and (pkt.dst_port == 443 "
      f"and tls.sni in {e.prefix}_blocked)")
    # No table of the pods' addresses is declared for it.
    decls = "".join(e.declarations("/t", 64, dual=True, l7=True))
    assert "l7src" not in decls

  def test_the_uplinks_ingress_is_refused(self):
    err = tl.refused(firewall.FirewallPolicy("p", {
      "policy": textwrap.dedent("""\
        endpoints uplink
        @tc_ingress(uplink)
        drop if pkt.dst_port == 443 and tls.sni == "x.example"
        """)}))
    assert "a connection from outside to the node itself is never held" in err
    assert "@tc_egress(uplink), what the node's own sockets send" in err

  def test_a_proxy_at_the_uplink_is_refused(self):
    err = tl.refused(firewall.FirewallPolicy("p", {
      "upstreams": {"squid": {"address": "192.0.2.7", "port": 3128}},
      "policy": textwrap.dedent("""\
        endpoints uplink
        @tc_egress(uplink)
        proxy to squid if pkt.proto == tcp and pkt.dst_port == 443
        """)}))
    assert "the node's own connections are not handed to a proxy" in err

class TestTranslate:
  """Where a node puts the node's rules by name, and when it cannot."""

  def test_with_layer_7_they_close_the_uplinks_egress(self):
    c = tf.cluster(node_names())
    p = tf.plan(c, l7=True, masquerade=True)
    e = tf.checked(node_names())
    lines = _uplink_egress(p.text).splitlines()
    rule = next(i for i, x in enumerate(lines)
                if x.startswith("drop if") and "tls.sni" in x)
    assert lines[rule] == (
      "drop if not (pkt.dst_ip in 10.0.0.0/8) and (pkt.dst_port == 443 "
      f"and tls.sni in {e.prefix}_blocked)")
    assert lines[-1] == "allow" and rule == len(lines) - 2
    assert p.firewall_partial == {}
    assert p.tables[f"{e.prefix}_blocked"] == {"*.tiktok.com=1"}
    assert f"{e.prefix}_l7src" not in p.tables
    prog = analyzer.analyze(parser.parse(p.text))
    park = next(z for z in prog.programs
                if z.zone_name == "uplink" and z.hook.kind == "tc_egress")
    assert park.l7_park is not None
    # The pods hold nothing for it.
    pods = next(z for z in prog.programs
                if z.zone_name == "pods" and z.hook.kind == "tc_ingress")
    assert pods.l7_park is None

  def test_the_uplinks_programs_fit_the_verifier(self):
    c = tf.cluster(node_names())
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
    p = tf.plan(c, l7=True, nodeports=True, encryption="wireguard",
                routing="tunnel")
    files = emitter.emit_bundle(analyzer.analyze(parser.parse(p.text)))
    for hook in ("tc_egress", "tc_ingress"):
      used = len(set(translate._MAP_DECL.findall(
        files[f"uplink.{hook}.bpf.c"])))
      assert used <= translate.MAPS_MAX, (hook, used)

  def test_without_layer_7_they_are_left_out_and_said(self):
    c = tf.cluster(node_names())
    p = tf.plan(c, masquerade=True)
    assert "tls.sni" not in p.text
    why = p.firewall_partial["node-names"]
    assert why.startswith("its rules by name (line 12) are not enforced "
                          "on this node: it has no Layer 7")
    analyzer.analyze(parser.parse(p.text))

  def test_a_node_with_no_uplink_zone_leaves_the_policy_out(self):
    c = tf.cluster(node_names())
    p = tf.plan(c, l7=True, masquerade=False)
    assert "node-names" in p.firewall_skipped
    assert "tls.sni" not in p.text

  def test_the_node_selector_picks_the_nodes(self):
    pol = node_names(nodeSelector={"matchLabels": {"role": "db"}})
    c = tf.cluster(pol)
    assert "tls.sni" not in tf.plan(c, "n1", l7=True,
                                    masquerade=True).text
    assert "tls.sni" in tf.plan(c, "n2", l7=True, masquerade=True).text

class TestHostNetwork:
  """A pods block's rules by name and the hostNetwork pods it selects."""

  def _with_host_pod(self, *policies, node="n1"):
    c = tf.cluster(*policies)
    c.pods["shop/agent"] = model.Pod(
      "shop", "agent", labels={"app": "web"}, ip="172.18.0.2", node=node,
      phase="Running", host_network=True)
    return c

  def test_a_selected_host_network_pod_is_said(self):
    c = self._with_host_pod(tl.tiktok())
    p = tf.plan(c, l7=True)
    why = p.firewall_partial["no-tiktok"]
    assert ("do not decide the connections of the hostNetwork pod it "
            "selects on this node (shop/agent)") in why
    assert "@tc_egress(uplink)" in why
    # Its rules by name stay in force for the other pods.
    e = tf.checked(tl.tiktok())
    assert p.tables[f"{e.prefix}_l7src"] == {"10.244.1.11/32"}
    assert "tls.sni" in p.text

  def test_on_another_node_it_is_not(self):
    c = self._with_host_pod(tl.tiktok(), node="n2")
    assert tf.plan(c, l7=True).firewall_partial == {}

  def test_one_not_selected_is_not(self):
    c = self._with_host_pod(tl.tiktok())
    c.pods["shop/agent"].labels = {"app": "other"}
    assert tf.plan(c, l7=True).firewall_partial == {}

  def test_beside_no_layer_7_both_are_said(self):
    c = self._with_host_pod(tl.tiktok())
    why = tf.plan(c).firewall_partial["no-tiktok"]
    assert "it has no Layer 7" in why and "hostNetwork pod" in why

  def test_an_fqdn_policys_tls_on_a_host_network_pod_is_said(self):
    c = self._with_host_pod()
    c.fqdn_policies["shop/out"] = fqdn.FQDNPolicy("shop", "out", {
      "podSelector": {"matchLabels": {"app": "web"}},
      "tls": {"requireSNIMatch": True},
      "egress": [{"names": ["*.example.com"],
                  "ports": [{"protocol": "TCP", "port": 443}]}]})
    said = [w for w in tf.plan(c, l7=True).warnings
            if "hostNetwork" in w]
    assert said == [
      "FQDNPolicy shop/out tls: it selects the hostNetwork pod shop/agent "
      "on this node, whose connections are the node's own: no FQDNPolicy "
      "or NetworkPolicy applies to a hostNetwork pod, and its SNI is not "
      "read; a FirewallPolicy rule by name in @tc_egress(uplink) decides "
      "the node's own connections"]
    # Without tls, nothing more than for any NetworkPolicy.
    c.fqdn_policies["shop/out"].spec.pop("tls")
    assert not [w for w in tf.plan(c, l7=True).warnings
                if "hostNetwork" in w]

  def test_a_node_policy_by_name_is_not_about_pods(self):
    c = self._with_host_pod(node_names())
    p = tf.plan(c, l7=True, masquerade=True)
    assert p.firewall_partial == {}

def _node_case(p, steps, hook="tc_egress"):
  words = set(_uplink_egress(p.text).replace("(", " ").replace(")", " ")
              .replace(",", " ").split())
  tables = {n: sorted(v) for n, v in p.tables.items() if n in words}
  seq = []
  for name, builder, action, l7, step_hook in steps:
    seq.append("\n".join(
      [f'  - name: "{name}"', f"    builder: {builder}"]
      + ([f"    hook: {step_hook}"] if step_hook else [])
      + [f"    expected: {{ bpf_action: {action}"
         + (f", l7: {l7}" if l7 else "") + " }"]))
  tdata = "\n".join(f"  {n}: {tl.json.dumps(v)}" for n, v in tables.items())
  return f"""name: "the node's text with a FirewallPolicy by name at the uplink"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: {hook}
ingress_zone: uplink
table_data:
{tdata}
sequence:
{chr(10).join(seq)}
"""

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing", ["native", "tunnel"])
def test_the_nodes_text_drops_the_nodes_own_by_name(tmp_path, dual,
                                                    routing):
  c = tf.cluster(node_names())
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  p = tf.plan(c, l7=True, routing=routing, masquerade=True,
              drop_events=100)
  reply = ('tcp(src_ip="203.0.113.9", dst_ip="172.18.0.2", src_port=443, '
           'dst_port=41000, ack=true, seq=5001, ack_seq=1200)')
  steps = [
    ("the node's SYN to 443 is held", _from_node("172.18.0.2", 41000),
     "allow", "{ state: pending }", None),
    ("its hello names www.tiktok.com: denied",
     tl._hello("172.18.0.2", 41000, "www.tiktok.com"), "drop",
     "{ state: deny }", None),
    ("the server's answer, at the uplink's @tc_ingress: dropped", reply,
     "drop", "{ state: deny }", "tc_ingress"),
    ("another SYN", _from_node("172.18.0.2", 41001), "allow",
     "{ state: pending }", None),
    ("its hello names example.com: allowed",
     tl._hello("172.18.0.2", 41001, "example.com"), "drop",
     "{ state: allow }", None),
    ("a SYN inside the cluster's ranges is not held",
     _from_node("172.18.0.2", 41002, dst="10.244.2.10"), "allow", None,
     None),
  ]
  path = tmp_path / "node.pkt"
  path.write_text(_node_case(p, steps))
  tl._run(path)
