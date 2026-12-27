"""FirewallPolicy's rules by name for the node's own connections: the
check, where a node puts them (the end of the uplink's @tc_egress),
when it cannot, the hostNetwork pods a pods block selects, and the
node's text holding and dropping by name through fwl's oracles.

docs/kubernetes.md, "Dropping by name"; firewall.py, "Rules by name".
"""

import textwrap

import pytest

from f_agent import cgroups
from f_agent import firewall
from f_agent import fqdn
from f_agent import identity as ids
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

# The hostNetwork pod's uid, and the id of the cgroup kubelet made for it.
AGENT_UID = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
AGENT_CG = 4242

def _hostnet_plan(c, lookup=None, node="n1", **config):
  config.setdefault("l7", True)
  return translate.translate(
    c, ids.Allocator(), translate.Config(node_name=node, **config),
    host_cgroups=(lookup if lookup is not None
                  else cgroups.Fixed({AGENT_UID: AGENT_CG})))

class TestHostNetwork:
  """A pods block's rules by name and the hostNetwork pods it selects:
  decided at the uplink's @tc_egress by the pods' cgroups."""

  def _with_host_pod(self, *policies, node="n1"):
    c = tf.cluster(*policies)
    c.pods["shop/agent"] = model.Pod(
      "shop", "agent", labels={"app": "web"}, ip="172.18.0.2", node=node,
      phase="Running", host_network=True, uid=AGENT_UID)
    return c

  def test_a_selected_host_network_pod_is_decided_by_its_cgroup(self):
    c = self._with_host_pod(tl.tiktok())
    p = _hostnet_plan(c)
    assert p.firewall_partial == {}
    assert not p.cgroups_pending
    e = tf.checked(tl.tiktok())
    assert p.tables[e.cgroup_table()] == {str(AGENT_CG)}
    assert p.roles[e.cgroup_table()] == "cgroup"
    assert f"table {e.cgroup_table()} {{\n  kind = cgroup\n" in p.text
    up = _uplink_egress(p.text)
    lines = [ln for ln in up.split("\n") if ln.startswith("drop if")]
    # Its rule above the rules by name, as the veth reads it, among the
    # FirewallPolicies' rules of the hook; then its rules by name.
    held = ("(pkt.proto == tcp and pkt.dst_port == 443) or "
            "(pkt.proto == tcp and pkt.dst_port == 80)")
    assert lines == [
      f"drop if pkt.cgroup in {e.cgroup_table()} and not (conntrack(pkt)"
      f".state in [ established , related ] and not ({held})) and not "
      "(pkt.dst_ip in 10.0.0.0/8) and (pkt.proto == udp and "
      "pkt.dst_port == 443)",
      f"drop if pkt.cgroup in {e.cgroup_table()} and "
      "not (pkt.dst_ip in 10.0.0.0/8) and (pkt.proto == tcp and "
      f"pkt.dst_port == 443 and tls.sni in {e.prefix}_blocked)",
      f"drop if pkt.cgroup in {e.cgroup_table()} and "
      "not (pkt.dst_ip in 10.0.0.0/8) and (pkt.proto == tcp and "
      "pkt.dst_port == 80 and http.host ends_with \".tiktok.com\")"]
    # Its rules by name stay in force for the other pods.
    assert p.tables[f"{e.prefix}_l7src"] == {"10.244.1.11/32"}
    # And the text compiles: the uplink's program reads the table.
    analyzer.analyze(parser.parse(p.text))

  def test_a_pod_whose_cgroup_is_not_there_yet_is_said_and_looked_for(
      self):
    c = self._with_host_pod(tl.tiktok())
    p = _hostnet_plan(c, cgroups.Fixed({}))
    why = p.firewall_partial["no-tiktok"]
    assert ("do not decide the connections of the hostNetwork pod "
            "shop/agent yet: the agent finds no cgroup of its") in why
    assert p.cgroups_pending
    e = tf.checked(tl.tiktok())
    # The rules are written; the cgroup comes as a table write.
    assert p.tables[e.cgroup_table()] == set()
    assert f"pkt.cgroup in {e.cgroup_table()}" in p.text
    later = _hostnet_plan(c)
    assert later.text == p.text
    assert later.tables[e.cgroup_table()] == {str(AGENT_CG)}

  @pytest.mark.parametrize("mode,said", [
    (cgroups.V1, "the node's cgroups are v1"),
    (cgroups.HYBRID, "the node's cgroups are hybrid"),
    (cgroups.NONE, "the agent finds no cgroup v2 at"),
  ])
  def test_without_cgroup_v2_it_is_said_and_not_written(self, mode, said):
    c = self._with_host_pod(tl.tiktok())
    p = _hostnet_plan(c, cgroups.Fixed({AGENT_UID: AGENT_CG}, mode))
    why = p.firewall_partial["no-tiktok"]
    assert ("do not decide the connections of the hostNetwork pod it "
            "selects on this node (shop/agent)") in why
    assert said in why and "cannot be told from the node's" in why
    assert "pkt.cgroup" not in p.text
    assert not p.cgroups_pending

  def test_a_node_with_no_uplink_says_so(self):
    c = self._with_host_pod(tl.tiktok())
    why = _hostnet_plan(c, masquerade=False).firewall_partial["no-tiktok"]
    assert "the node has no uplink zone" in why

  def test_on_another_node_its_rules_stand_ready_with_no_cgroup(self):
    # Selected on n2 only: n1 carries the rules with an empty table, so
    # a pod of it that comes to n1 needs a table entry and no compile.
    c = self._with_host_pod(tl.tiktok(), node="n2")
    p = _hostnet_plan(c)
    assert p.firewall_partial == {}
    assert not p.cgroups_pending
    assert p.cgroup_wants == {}
    e = tf.checked(tl.tiktok())
    assert p.tables[e.cgroup_table()] == set()
    assert f"pkt.cgroup in {e.cgroup_table()}" in p.text
    # The pod moved to n1: the same text, one entry more.
    c.pods["shop/agent"].node = "n1"
    later = _hostnet_plan(c)
    assert later.text == p.text
    assert later.tables[e.cgroup_table()] == {str(AGENT_CG)}
    assert later.cgroup_wants == {AGENT_UID: [e.cgroup_table()]}

  def test_without_cgroup_v2_elsewhere_nothing_is_said(self):
    c = self._with_host_pod(tl.tiktok(), node="n2")
    p = _hostnet_plan(c, cgroups.Fixed({}, cgroups.V1))
    assert p.firewall_partial == {}
    assert "pkt.cgroup" not in p.text

  def test_a_pod_whose_cgroup_is_to_come_is_wanted(self):
    c = self._with_host_pod(tl.tiktok(), tl.tiktok("p1"))
    p = _hostnet_plan(c, cgroups.Fixed({}))
    e0, e1 = tf.checked(tl.tiktok()), tf.checked(tl.tiktok("p1"))
    assert p.cgroup_wants == {AGENT_UID: sorted(
      [e0.cgroup_table(), e1.cgroup_table()])}

  def test_one_not_selected_is_not(self):
    c = self._with_host_pod(tl.tiktok())
    c.pods["shop/agent"].labels = {"app": "other"}
    p = _hostnet_plan(c)
    assert p.firewall_partial == {}
    assert "pkt.cgroup" not in p.text

  def test_a_finished_pod_is_not(self):
    c = self._with_host_pod(tl.tiktok())
    c.pods["shop/agent"].phase = "Succeeded"
    assert "pkt.cgroup" not in _hostnet_plan(c).text

  def test_beside_no_layer_7_it_is_said(self):
    # Its rules by name are in force nowhere on the node; its rule that
    # decides every packet is, for the pod too.
    c = self._with_host_pod(tl.tiktok())
    p = _hostnet_plan(c, l7=False)
    why = p.firewall_partial["no-tiktok"]
    assert "it has no Layer 7" in why
    assert "hostNetwork" not in why
    e = tf.checked(tl.tiktok())
    up = _uplink_egress(p.text)
    assert [ln for ln in up.split("\n") if "pkt.cgroup" in ln] == [
      f"drop if pkt.cgroup in {e.cgroup_table()} and not (conntrack(pkt)"
      ".state in [ established , related ] and not ((pkt.proto == tcp and "
      "pkt.dst_port == 443) or (pkt.proto == tcp and pkt.dst_port == 80))"
      ") and not (pkt.dst_ip in 10.0.0.0/8) and (pkt.proto == udp and "
      "pkt.dst_port == 443)"]
    assert "tls.sni" not in up

  def test_past_the_parks_bits_the_rest_are_said(self, monkeypatch):
    monkeypatch.setattr(translate, "HOSTNET_POLICIES_MAX", 2)
    c = self._with_host_pod(*[tl.tiktok(f"p{i}") for i in range(3)])
    p = _hostnet_plan(c)
    assert list(p.firewall_partial) == ["p2"]
    assert "as many as the uplink's park has a bit of its copies for" in (
      p.firewall_partial["p2"])
    # Its rule that decides every packet is no copy's: it stays.
    assert p.text.count("kind = cgroup") == 3
    up = _uplink_egress(p.text)
    e = tf.checked(tl.tiktok("p2"))
    assert f"pkt.cgroup in {e.cgroup_table()} and not (conntrack" in up
    assert f"tls.sni in {e.prefix}_blocked" not in up

  def test_past_the_maps_the_last_are_said(self, monkeypatch):
    # The uplink's program over MAPS_MAX: the last policies by name are
    # left out of it until it fits, and say so.
    monkeypatch.setattr(translate, "MAPS_MAX", 0)
    c = self._with_host_pod(tl.tiktok("p0"), tl.tiktok("p1"))
    p = _hostnet_plan(c)
    assert sorted(p.firewall_partial) == ["p0", "p1"]
    assert "the uplink's program would use" in p.firewall_partial["p0"]
    assert "kind = cgroup" not in p.text
    e = tf.checked(tl.tiktok("p0"))
    assert e.cgroup_table() not in p.tables

  def test_a_proxy_to_hands_none_over_and_its_drops_decide(self):
    pol = firewall.FirewallPolicy("egress-proxy", {
      "podSelector": {"matchLabels": {"app": "web"}},
      "policy": textwrap.dedent("""\
        endpoints pods
        @tc_ingress(pods)
        allow if conntrack(pkt).state in [established, related] and not l7
        drop if pkt.dst_port == 443 and tls.sni == "evil.example"
        proxy to squid if pkt.proto == tcp and pkt.dst_port == 80
        """),
      "upstreams": {"squid": {"address": "10.96.0.50", "port": 3128}}})
    c = self._with_host_pod(pol)
    p = _hostnet_plan(c)
    why = p.firewall_partial["egress-proxy"]
    assert "its proxy to hands over none of the connections" in why
    up = _uplink_egress(p.text)
    assert "tls.sni == \"evil.example\"" in up
    assert "proxy to" not in up

  def test_an_fqdn_policys_tls_on_a_host_network_pod_is_said(self):
    c = self._with_host_pod()
    c.fqdn_policies["shop/out"] = fqdn.FQDNPolicy("shop", "out", {
      "podSelector": {"matchLabels": {"app": "web"}},
      "tls": {"requireSNIMatch": True},
      "egress": [{"names": ["*.example.com"],
                  "ports": [{"protocol": "TCP", "port": 443}]}]})
    said = [w for w in _hostnet_plan(c).warnings if "hostNetwork" in w]
    assert said == [
      "FQDNPolicy shop/out tls: it selects the hostNetwork pod shop/agent "
      "on this node, whose connections are the node's own: no FQDNPolicy "
      "or NetworkPolicy applies to a hostNetwork pod, and its SNI is not "
      "read; a FirewallPolicy that selects the pod decides its "
      "connections by name"]
    # Without tls, nothing more than for any NetworkPolicy.
    c.fqdn_policies["shop/out"].spec.pop("tls")
    assert not [w for w in _hostnet_plan(c).warnings
                if "hostNetwork" in w]

  def test_a_policy_of_its_own_may_not_read_cgroups(self):
    # The cgroups are the agent's to write, of the pods it selects.
    c = firewall.check(firewall.FirewallPolicy("own", {
      "tables": {"t": ["5"]}, "policy": (
        "table t { kind = cgroup max = 4 source = \"/t\" }\n"
        "endpoints uplink\n@tc_egress(uplink)\n"
        "drop if pkt.cgroup in t\n")}))
    assert not c.ok
    assert "pkt.cgroup is the agent's" in c.error

  def test_a_node_policy_by_name_is_not_about_pods(self):
    c = self._with_host_pod(node_names())
    p = _hostnet_plan(c, masquerade=True)
    assert p.firewall_partial == {}
    assert "pkt.cgroup" not in p.text

  def test_beside_a_node_policy_both_are_at_the_uplink(self):
    c = self._with_host_pod(node_names(), tl.tiktok())
    p = _hostnet_plan(c, masquerade=True)
    assert p.firewall_partial == {}
    up = _uplink_egress(p.text)
    assert up.index("FirewallPolicy no-tiktok") < up.index(
      "FirewallPolicy node-names")

def _node_case(p, steps, hook="tc_egress", socket_cgroups=(),
               box_addresses=()):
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
  sock = (f"socket_cgroups: {list(socket_cgroups)}\n"
          if socket_cgroups else "")
  if box_addresses:
    sock += f"box_addresses: {tl.json.dumps(list(box_addresses))}\n"
  return f"""name: "the node's text with a FirewallPolicy by name at the uplink"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: {hook}
ingress_zone: uplink
table_data:
{tdata}
{sock}sequence:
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

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing", ["native", "tunnel"])
@pytest.mark.parametrize("mine", [True, False], ids=["the-pod", "another"])
def test_the_nodes_text_drops_the_selected_host_pods_by_name(
    tmp_path, dual, routing, mine):
  # The hostNetwork pod's socket is in a container's cgroup below the
  # pod's (`socket_cgroups` ends in it); another's (another pod's, or
  # the node's own processes') is in none of the table's.
  c = tf.cluster(tl.tiktok())
  c.pods["shop/agent"] = model.Pod(
    "shop", "agent", labels={"app": "web"}, ip="172.18.0.2", node="n1",
    phase="Running", host_network=True, uid=AGENT_UID)
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  p = _hostnet_plan(c, routing=routing, masquerade=True, drop_events=100)
  assert p.firewall_partial == {}
  if mine:
    steps = [
      ("the pod's SYN to 443 is held", _from_node("172.18.0.2", 41000),
       "allow", "{ state: pending }", None),
      ("its hello names www.tiktok.com: denied",
       tl._hello("172.18.0.2", 41000, "www.tiktok.com"), "drop",
       "{ state: deny }", None),
      ("another SYN", _from_node("172.18.0.2", 41001), "allow",
       "{ state: pending }", None),
      ("its hello names example.com: allowed",
       tl._hello("172.18.0.2", 41001, "example.com"), "drop",
       "{ state: allow }", None),
      ("a SYN inside the cluster's ranges is not held",
       _from_node("172.18.0.2", 41002, dst="10.0.0.9"), "allow", None,
       None),
    ]
    chain = (200, AGENT_CG, 300)
  else:
    steps = [
      ("the SYN to 443 is not held", _from_node("172.18.0.2", 41010),
       "allow", "{ state: none }", None),
      ("its hello names www.tiktok.com: passed",
       tl._hello("172.18.0.2", 41010, "www.tiktok.com"), "allow",
       "{ state: none }", None),
    ]
    chain = (200, 301)
  path = tmp_path / "node.pkt"
  path.write_text(_node_case(p, steps, socket_cgroups=chain))
  tl._run(path)
