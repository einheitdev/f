"""FirewallPolicy's rules by name: the check, the embedding, where a node
puts them and when it cannot, how that is said, and the node's text
holding and dropping by name through fwl's oracles.

docs/kubernetes.md, "Dropping by name"; firewall.py, "Rules by name".
"""

import json
import textwrap

import pytest

from f_agent import agent
from f_agent import drops
from f_agent import firewall
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import incremental
from f_agent import metrics
from f_agent import services as svcs
from f_agent import status
from f_agent import translate

from fwl import analyzer, bpf_runner, parser, pkt
from fwl import runner as fwl_runner

import test_firewall as tf

NO_TIKTOK = textwrap.dedent("""\
  table blocked {
    kind = fqdn
    max = 1000
    source = "/etc/f/blocked.txt"
  }
  endpoints pods

  # What the selected pods send.
  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related] and not l7
  allow if pkt.dst_ip in 10.0.0.0/8
  drop if pkt.proto == udp and pkt.dst_port == 443
  drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni in blocked
  drop if pkt.proto == tcp and pkt.dst_port == 80
    and http.host ends_with ".tiktok.com"
  """)

def _syn(src, sport, dst="203.0.113.9", dport=443):
  return (f'tcp(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'dst_port={dport}, syn=true, seq=1000)')

def _hello(src, sport, sni, dst="203.0.113.9"):
  return (f'tls(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'sni="{sni}")')

def _http(src, sport, host, dst="203.0.113.9"):
  return (f'http(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'host="{host}")')

TIKTOK_TESTS = [
  {"name": "a name in the table is dropped", "hook": "tc_ingress",
   "sequence": [
     {"name": "the SYN is held", "builder": _syn("10.244.1.11", 41000),
      "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
     {"name": "its hello names www.tiktok.com",
      "builder": _hello("10.244.1.11", 41000, "www.tiktok.com"),
      "expected": {"bpf_action": "drop",
                   "l7": {"state": "deny", "rule": 3}}}]},
  {"name": "another name is not", "hook": "tc_ingress",
   "sequence": [
     {"name": "the SYN", "builder": _syn("10.244.1.11", 41001),
      "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
     {"name": "its hello names example.com",
      "builder": _hello("10.244.1.11", 41001, "example.com"),
      "expected": {"bpf_action": "drop", "l7": {"state": "allow"}}}]},
  {"name": "QUIC is dropped whatever it names", "hook": "tc_ingress",
   "test_packet": {"builder": 'udp(src_ip="10.244.1.11", '
                   'dst_ip="203.0.113.9", src_port=41002, dst_port=443)'},
   "expected": {"bpf_action": "drop"}},
]

def tiktok(name="no-tiktok", **over):
  spec = {"podSelector": {"matchLabels": {"app": "web"}},
          "policy": NO_TIKTOK, "tables": {"blocked": ["*.tiktok.com"]},
          "tests": TIKTOK_TESTS}
  spec.update(over)
  return firewall.FirewallPolicy(name, spec)

def by_name(policy, **over):
  """A spec of `policy` selecting web, whose blocks have rules by
  name."""
  spec = {"podSelector": {"matchLabels": {"app": "web"}},
          "policy": textwrap.dedent(policy)}
  spec.update(over)
  return firewall.FirewallPolicy("p", spec)

def refused(policy):
  c = firewall.check(policy)
  assert not c.ok
  return c.error

def _block(text, hook="tc_ingress", zone="pods"):
  start = text.index(f"@{hook}({zone})")
  end = text.find("\n\n", start)
  return text[start:] if end < 0 else text[start:end]

class TestCheck:
  """What a policy with rules by name must be."""

  def test_the_documented_shape_passes_its_own_tests(self):
    c = firewall.check(tiktok())
    assert c.ok, firewall.format_check(c)
    assert [r.passed for r in c.results] == [True, True, True]
    assert ("@tc_ingress(pods): 3 rules in the node's policy, 2 by name "
            "(decided by f-l7, where the node has Layer 7)"
            in firewall.format_check(c))

  def test_its_tests_judge_the_name(self):
    # The gate reads the name in a test's hello: a case expecting the
    # wrong verdict fails, and the policy is refused for it.
    tests = json.loads(json.dumps(TIKTOK_TESTS))
    tests[1]["sequence"][1]["builder"] = _hello("10.244.1.11", 41001,
                                                "m.tiktok.com")
    c = firewall.check(tiktok(tests=tests))
    assert not c.ok
    assert "another name is not" in c.error and "deny" in c.error

  def test_an_http_host_is_judged_too(self):
    tests = [{"name": "Host", "hook": "tc_ingress", "sequence": [
      {"name": "syn", "builder": _syn("10.244.1.11", 42000, dport=80),
       "expected": {"bpf_action": "allow", "l7": {"state": "pending"}}},
      {"name": "GET with Host: www.tiktok.com",
       "builder": _http("10.244.1.11", 42000, "www.tiktok.com"),
       "expected": {"bpf_action": "drop",
                    "l7": {"state": "deny", "rule": 4}}}]}]
    c = firewall.check(tiktok(tests=tests))
    assert c.ok, firewall.format_check(c)

  def test_the_table_of_names_takes_names_and_normalises_them(self):
    e = tf.checked(tiktok(tables={"blocked": ["*.tiktok.com",
                                              "Evil.Example."]}))
    t = next(t for t in e.tables if t.name == "blocked")
    assert t.entries == ("*.tiktok.com=1", "evil.example=1")
    assert t.role == "names"
    err = refused(tiktok(tables={"blocked": ["x.example=5"]}))
    assert "holds names, with no class" in err
    err = refused(tiktok(tables={"blocked": ["not a name"]}))
    assert "spec.tables.blocked" in err

  def test_the_embedding(self):
    e = tf.checked(tiktok())
    pre = e.prefix
    head = e.lines("pods", "tc_ingress")
    # The head is the node's, as before; its `l7` is the policy's own
    # hold predicate, written out.
    assert head[1] == (
      f"drop if pkt.endpoint in {pre} and not (conntrack(pkt).state in "
      "[ established , related ] and not ((pkt.proto == tcp and "
      "pkt.dst_port == 443) or (pkt.proto == tcp and pkt.dst_port == "
      "80))) and not (pkt.dst_ip in 10.0.0.0/8) and (pkt.proto == udp "
      "and pkt.dst_port == 443)")
    assert len(head) == 2
    tail = e.l7_lines("pods", "tc_ingress")
    assert tail[0].startswith("# FirewallPolicy no-tiktok rule 3 (line 13)")
    # The allow f-l7 reads is carried; the shortcut that says `and not
    # l7` is not (it never exempts a held connection).
    assert tail[1] == (
      f"drop if pkt.src_ip in {pre}_l7src and not (pkt.dst_ip in "
      "10.0.0.0/8) and (pkt.proto == tcp and pkt.dst_port == 443 and "
      f"tls.sni in {pre}_blocked)")
    dual = e.l7_lines("pods", "tc_ingress", dual=True)
    assert dual[1].startswith(f"drop if (pkt.src_ip in {pre}_l7src or "
                              f"pkt.src_ip6 in {pre}_l7src6) and ")
    assert [r.index for r in e.by_name()] == [3, 4]
    assert e.by_name_tables == frozenset({"blocked"})

  def test_tables_only_the_rules_by_name_read_are_declared_with_them(self):
    e = tf.checked(tiktok())
    off = "".join(e.declarations("/t", 64))
    assert f"{e.prefix}_blocked" not in off and "l7_only" not in off
    on = "".join(e.declarations("/t", 64, dual=True, l7=True))
    for name in (f"{e.prefix}_blocked", f"{e.prefix}_l7src",
                 f"{e.prefix}_l7src6"):
      assert f"table {name} {{" in on
    assert on.count("l7_only = true") == 2

  @pytest.mark.parametrize("policy,why", [
    ("""\
     endpoints uplink
     @tc_ingress(uplink)
     drop if pkt.dst_port == 443 and tls.sni == "x.example"
     """, "the node's uplink is where the pods' masqueraded replies"),
    ("""\
     endpoints pods
     @tc_egress(pods)
     drop if pkt.dst_port == 443 and tls.sni == "x.example"
     """, "what is delivered to a pod entered at its client's veth"),
    ("""\
     endpoints pods
     @tc_ingress(pods)
     drop if pkt.dst_port == 443 and tls.sni == "x.example"
     drop if pkt.dst_port == 25
     """, "a rule after the first rule by name (line 3)"),
    ("""\
     endpoints pods
     @tc_ingress(pods)
     allow if pkt.dst_port == 443 and tls.sni == "ok.example"
     """, "a rule by name in a FirewallPolicy drops"),
    ("""\
     endpoints pods
     @tc_ingress(pods)
     drop if pkt.dst_port == 443 and tls.sni == "x.example"
     default drop
     """, "`default drop` in a block with rules by name"),
    ("""\
     endpoints pods
     @tc_ingress(pods)
     allow if pkt.tcp.syn
     drop if pkt.dst_port == 443 and tls.sni == "x.example"
     """, "this allow comes before the rules by name (line 4)"),
    ("""\
     table banned { kind = ipv4 max = 10 ttl = 60 }
     endpoints pods
     @tc_ingress(pods)
     allow if pkt.dst_ip in banned
     drop if pkt.dst_port == 443 and tls.sni == "x.example"
     """, "this allow comes before the rules by name"),
    ("""\
     endpoints pods
     @tc_ingress(pods)
     drop if pkt.dst_port == 443 and l7 and tls.sni == "x.example"
     """, "`l7` in a rule by name"),
    ("""\
     table ok { kind = cidr4 max = 10 source = "/x" l7_only = true }
     endpoints pods
     @tc_ingress(pods)
     drop if pkt.dst_port == 443 and pkt.dst_ip in ok
       and tls.sni == "x.example"
     """, "l7_only is the agent's"),
    ("""\
     table l7src { kind = cidr4 max = 10 source = "/x" }
     endpoints pods
     @tc_ingress(pods)
     drop if pkt.dst_ip in l7src
     """, "the name is the agent's"),
  ])
  def test_what_is_refused(self, policy, why):
    spec = {"podSelector": {}} if "pods" in policy else {}
    for t in ("ok", "l7src"):
      if f"table {t} " in policy:
        spec["tables"] = {t: ["192.0.2.0/24"]}
    err = refused(by_name(policy, **spec) if spec else
                  firewall.FirewallPolicy("p", {
                    "policy": textwrap.dedent(policy)}))
    assert why in err, err

  def test_fwl_still_refuses_what_it_refuses(self):
    # Unbounded ports, and an established shortcut without `and not l7`
    # (decision 11), are fwl's own refusals.
    err = refused(by_name("""\
      endpoints pods
      @tc_ingress(pods)
      drop if tls.sni == "x.example"
      """))
    assert "an L7 rule names its ports" in err
    err = refused(by_name("""\
      endpoints pods
      @tc_ingress(pods)
      allow if conntrack(pkt).state in [established, related]
      drop if pkt.dst_port == 443 and tls.sni == "x.example"
      """))
    assert "and not l7" in err

  def test_a_fed_allow_is_carried(self):
    e = tf.checked(by_name("""\
      table ours { kind = cidr4 max = 10 source = "/x" }
      endpoints pods
      @tc_ingress(pods)
      allow if pkt.dst_ip in ours or (pkt.proto == tcp
        and pkt.dst_port == 8443)
      drop if pkt.dst_port in [443, 8443] and tls.sni ends_with ".x.example"
      """, tables={"ours": ["192.0.2.0/24"]}))
    line = e.l7_lines("pods", "tc_ingress")[1]
    assert (f"not (pkt.dst_ip in {e.prefix}_ours or ( pkt.proto == tcp and "
            "pkt.dst_port == 8443 ))" in line)
    assert e.by_name_tables == frozenset()

  def test_a_rule_on_tls_naming_no_protocol_holds_quic(self):
    """QUIC carries the same name in its Initial packets, which f-l7
    reads in the pods' @tc_ingress as at a gateway: the policy's `l7`
    is TCP and UDP to its ports, and its tests send Initials."""
    def case(port, sni, state):
      return {"name": sni, "hook": "tc_ingress", "sequence": [
        {"name": "its Initial", "builder": (
          f'quic(src_ip="10.244.1.11", dst_ip="203.0.113.9", '
          f'src_port={port}, sni="{sni}")'),
         "expected": {"bpf_action": "drop", "l7": {"state": state}}}]}
    c = firewall.check(by_name("""\
      table blocked { kind = fqdn max = 10 source = "/x" }
      endpoints pods
      @tc_ingress(pods)
      allow if conntrack(pkt).state in [established, related] and not l7
      drop if pkt.proto == icmp
      drop if pkt.dst_port == 443 and tls.sni in blocked
      """, tables={"blocked": ["*.tiktok.com"]},
      tests=[case(43000, "www.tiktok.com", "deny"),
             case(43001, "www.example.com", "allow")]))
    assert c.ok, firewall.format_check(c)
    # The shortcut's `l7`, written out in the head's guard.
    head = " ".join(c.embedded.lines("pods", "tc_ingress"))
    assert ("and not ((pkt.proto == tcp or pkt.proto == udp) and "
            "pkt.dst_port == 443)") in head, head
    assert [r.passed for r in c.results] == [True, True]

class TestTranslate:
  """Where a node puts the rules by name, and when it cannot."""

  def test_with_layer_7_they_close_the_pods_ingress(self):
    c = tf.cluster(tiktok())
    p = tf.plan(c, l7=True)
    e = tf.checked(tiktok())
    block = _block(p.text)
    lines = block.splitlines()
    assert ("allow if conntrack(pkt).state in [established, related] and "
            "not l7") in lines
    # After every per-packet check, before the admission.
    last_check = max(i for i, x in enumerate(lines)
                     if "in iso_eg" in x or "in iso_in" in x)
    rule = next(i for i, x in enumerate(lines)
                if x.startswith(f"drop if pkt.src_ip in {e.prefix}_l7src"))
    assert last_check < rule < len(lines) - 1
    assert lines[-1] == "allow"
    assert p.firewall_partial == {}
    assert p.tables[f"{e.prefix}_l7src"] == {"10.244.1.11/32"}
    assert p.roles[f"{e.prefix}_l7src"] == "fw_addr"
    assert p.tables[f"{e.prefix}_blocked"] == {"*.tiktok.com=1"}
    assert p.roles[f"{e.prefix}_blocked"] == "names"
    prog = analyzer.analyze(parser.parse(p.text))
    park = next(z for z in prog.programs
                if z.zone_name == "pods" and z.hook.kind == "tc_ingress")
    assert park.l7_park is not None

  def test_another_node_holds_none_of_its_pods(self):
    p = tf.plan(tf.cluster(tiktok()), "n2", l7=True)
    e = tf.checked(tiktok())
    assert p.tables[f"{e.prefix}_l7src"] == set()

  def test_dual_stack_reads_both_families(self):
    c = tf.cluster(tiktok())
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
    c.pods["shop/web"].ip6 = "fd00:10:244:1::b"
    p = tf.plan(c, l7=True)
    e = tf.checked(tiktok())
    assert p.tables[f"{e.prefix}_l7src6"] == {"fd00:10:244:1::b/128"}
    assert f"pkt.src_ip6 in {e.prefix}_l7src6" in p.text
    analyzer.analyze(parser.parse(p.text))

  def test_without_layer_7_they_are_left_out_and_said(self):
    c = tf.cluster(tiktok())
    p = tf.plan(c)
    e = tf.checked(tiktok())
    assert "tls.sni" not in p.text and "l7src" not in p.text
    assert f"{e.prefix}_blocked" not in p.tables
    assert f"table {e.prefix}_blocked" not in p.text
    # The rest of it is in force.
    assert f"drop if pkt.endpoint in {e.prefix}" in p.text
    assert "and not l7" not in p.text
    why = p.firewall_partial["no-tiktok"]
    assert why.startswith("its rules by name (lines 13, 14) are not "
                          "enforced on this node: it has no Layer 7")
    assert p.firewall == {"no-tiktok": e.digest}
    analyzer.analyze(parser.parse(p.text))

  def test_beside_an_fqdn_policys_tls_both_are_in_force(self):
    c = tf.cluster(tiktok())
    c.fqdn_policies["shop/out"] = fqdn.FQDNPolicy("shop", "out", {
      "podSelector": {"matchLabels": {"app": "sshd"}},
      "tls": {"requireSNIMatch": True},
      "egress": [{"names": ["www.example.com"],
                  "ports": [{"protocol": "TCP", "port": 443}]}]})
    p = tf.plan(c, l7=True)
    e = tf.checked(tiktok())
    assert p.firewall_partial == {}
    assert p.tables[f"{e.prefix}_l7src"] == {"10.244.1.11/32"}
    assert p.tables[f"{e.prefix}_blocked"] == {"*.tiktok.com=1"}
    lines = _block(p.text).splitlines()
    # Nothing admits: dropped before the park. Then the drops by name,
    # the sets of names, and what the sender's policy admits otherwise,
    # which the park reads for f-l7.
    egress = lines.index("drop if pkt.endpoint in iso_eg and not (")
    fw = next(i for i, x in enumerate(lines)
              if x.startswith(f"drop if pkt.src_ip in {e.prefix}_l7src"))
    sni = next(i for i, x in enumerate(lines) if "in sni_names0" in x)
    admitted = lines.index("allow if not (pkt.endpoint in iso_eg)")
    assert egress < fw < sni < admitted
    assert any("in pol_sni" in x for x in lines[egress:fw])
    assert lines[-1] == "drop"
    prog = analyzer.analyze(parser.parse(p.text))
    park = next(z for z in prog.programs if z.l7_park is not None)
    assert park.l7_park.tail is not None
    assert park.rules[park.l7_park.tail].condition is not None
    assert "pkt.endpoint" in str(park.rules[park.l7_park.tail].condition)

  def test_a_policy_without_rules_by_name_is_as_before(self):
    c = tf.cluster(tf.fp())
    assert tf.plan(c, l7=True).text == tf.plan(c).text
    assert tf.plan(c, l7=True).firewall_partial == {}

  def test_the_incremental_engine_hands_it_to_a_full_pass(self):
    c = tf.cluster(tiktok())
    e = tf.checked(tiktok())
    eng = incremental.Engine(translate.Config(node_name="n1", l7=True),
                             ids.Allocator(), svcs.Numbers(),
                             svcs.Planner())
    with pytest.raises(incremental.NeedFull) as exc:
      eng.build(c, firewall=[e])
    assert exc.value.code == "firewall"
    assert agent._by_name(type("R", (), {"in_force": lambda s: [e]})())

class TestSayingSo:
  """A policy whose rules by name a node leaves out is said, as a
  refusal is."""

  def test_health_says_partial_once(self):
    stats = metrics.AgentStats()
    posted = []
    h = firewall.Health(stats, "n1",
                        post=lambda ns, e: posted.append((ns, e)),
                        now=lambda: "2026-12-13T00:00:00Z")
    res = firewall.Registry().resolve(tf.cluster(tiktok()))
    why = "its rules by name (lines 13, 14) are not enforced on this node"
    h.observe(res, partial={"no-tiktok": why})
    h.observe(res, partial={"no-tiktok": why})
    assert len(posted) == 1
    ev = posted[0][1]
    assert ev["reason"] == "FirewallPolicyPartlyEnforced"
    assert why in ev["message"] and "n1" in ev["message"]
    # Counted as /status says it (status.policy_samples).
    state = status.NodeState("n1")
    state.set("firewall", firewall.facts(res, partial={"no-tiktok": why}))
    text = metrics.render(status.policy_samples(state, None))
    assert 'f_agent_firewall_policies{state="partial"} 1' in text
    assert 'f_agent_firewall_policies{state="enforced"} 0' in text

  def test_status_lists_it_with_what_is_in_force(self):
    res = firewall.Registry().resolve(tf.cluster(tiktok()))
    facts = firewall.facts(res, partial={"no-tiktok": "no Layer 7"})
    assert facts["enforced"] == []
    assert facts["refused"] == [{
      "name": "no-tiktok", "reason": "no Layer 7",
      "in_force": "all of it but its rules by name", "state": "partial"}]
    doc = {"fd": {"up": True}, "sync": {"last_ok_age_s": 1},
           "cni": {"configured": True}, "firewall": facts}
    assert any("no-tiktok (no Layer 7; in force: all of it but its rules "
               "by name)" in p for p in status.problems(doc))
    doc["policy"] = {"network_policies": 0}
    assert status.policy_counts(doc) == (
      "0 NetworkPolicies, 0 FirewallPolicies in force, 1 in force but for "
      "their rules by name, 0 FQDNPolicies")

# --- The node's text, through fwl's oracles ---------------------------------

def _case(p, endpoint, src, steps):
  words = set(_block(p.text).replace("(", " ").replace(")", " ")
              .replace(",", " ").split())
  tables = {n: sorted(v) for n, v in p.tables.items() if n in words}
  seq = []
  for name, builder, action, l7 in steps:
    seq.append("\n".join([
      f'  - name: "{name}"', f"    builder: {builder}",
      f"    expected: {{ bpf_action: {action}"
      + (f", l7: {l7}" if l7 else "") + " }"]))
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: "the node's text with a FirewallPolicy by name"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: tc_ingress
ingress_zone: pods
endpoint_ident: {endpoint}
endpoint_addrs: ["{src}"]
table_data:
{tdata}
sequence:
{chr(10).join(seq)}
"""

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing", ["native", "tunnel"])
def test_the_nodes_text_drops_by_name_for_the_selected_pod(tmp_path, dual,
                                                           routing):
  c = tf.cluster(tiktok())
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  p = tf.plan(c, l7=True, routing=routing, drop_events=100)
  web, sshd = p.pod_idents["shop/web"], p.pod_idents["shop/sshd"]
  steps = [
    ("web's SYN to 443 is held", _syn("10.244.1.11", 41000), "allow",
     "{ state: pending }"),
    ("its hello names www.tiktok.com: denied",
     _hello("10.244.1.11", 41000, "www.tiktok.com"), "drop",
     "{ state: deny }"),
    ("another SYN", _syn("10.244.1.11", 41001), "allow",
     "{ state: pending }"),
    ("its hello names example.com: allowed",
     _hello("10.244.1.11", 41001, "example.com"), "drop",
     "{ state: allow }"),
    ("a SYN inside the cluster is not held",
     _syn("10.244.1.11", 41002, dst="10.244.2.10"), "allow", None),
    ("QUIC from web is dropped",
     'udp(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41003, '
     'dst_port=443)', "drop", None),
  ]
  path = tmp_path / "web.pkt"
  path.write_text(_case(p, web, "10.244.1.11", steps))
  _run(path)
  # sshd is not selected: held all the same (the datapath holds by the
  # port), and let through whatever it names.
  steps = [
    ("sshd's SYN is held", _syn("10.244.1.10", 41010), "allow",
     "{ state: pending }"),
    ("its hello names www.tiktok.com: allowed",
     _hello("10.244.1.10", 41010, "www.tiktok.com"), "drop",
     "{ state: allow }"),
    ("its QUIC is not this policy's", 'udp(src_ip="10.244.1.10", '
     'dst_ip="203.0.113.9", src_port=41011, dst_port=443)', "allow", None),
  ]
  path = tmp_path / "sshd.pkt"
  path.write_text(_case(p, sshd, "10.244.1.10", steps))
  _run(path)

def _both(dual=False, routing="native"):
  """The node's plan with no-tiktok and an FQDNPolicy's tls on web
  (*.example.com, where the SNI suffices), and a NetworkPolicy admitting
  web to 198.51.100.0/24 on 443."""
  netpol = tf.model.Policy("shop", "web-out", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "policyTypes": ["Egress"],
    "egress": [{"to": [{"ipBlock": {"cidr": "198.51.100.0/24"}}],
                "ports": [{"protocol": "TCP", "port": 443}]}]})
  c = tf.cluster(tiktok(), netpols=[netpol])
  if dual:
    c.nodes["n1"].pod_cidr6 = "fd00:10:244:1::/64"
    c.nodes["n2"].pod_cidr6 = "fd00:10:244:2::/64"
  c.fqdn_policies["shop/out"] = fqdn.FQDNPolicy("shop", "out", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "tls": {"sniSuffices": True},
    "egress": [{"names": ["*.example.com"],
                "ports": [{"protocol": "TCP", "port": 443}]}]})
  return tf.plan(c, l7=True, routing=routing, drop_events=100)

@pytest.mark.parametrize("dual", [False, True])
@pytest.mark.parametrize("routing", ["native", "tunnel"])
def test_beside_an_fqdn_policys_tls_both_decide(tmp_path, dual, routing):
  # A connection is dropped if the FirewallPolicy drops its name, and
  # admitted only if the FQDNPolicy, or a NetworkPolicy, admits it.
  p = _both(dual, routing)
  assert p.firewall_partial == {}
  web, sshd = p.pod_idents["shop/web"], p.pod_idents["shop/sshd"]
  fqdn_dst, np_dst = "203.0.113.9", "198.51.100.7"
  steps = [
    ("a SYN to an address no policy names: held",
     _syn("10.244.1.11", 41000, fqdn_dst), "allow", "{ state: pending }"),
    ("its hello names *.example.com: the FQDNPolicy admits it",
     _hello("10.244.1.11", 41000, "www.example.com", fqdn_dst), "drop",
     "{ state: allow }"),
    ("another SYN there", _syn("10.244.1.11", 41001, fqdn_dst), "allow",
     "{ state: pending }"),
    ("its hello names www.tiktok.com: the FirewallPolicy drops it",
     _hello("10.244.1.11", 41001, "www.tiktok.com", fqdn_dst), "drop",
     "{ state: deny }"),
    ("another SYN there", _syn("10.244.1.11", 41002, fqdn_dst), "allow",
     "{ state: pending }"),
    ("its hello names another name: nothing admits it",
     _hello("10.244.1.11", 41002, "www.example.org", fqdn_dst), "drop",
     "{ state: deny }"),
    ("a SYN where the NetworkPolicy admits web",
     _syn("10.244.1.11", 41003, np_dst), "allow", "{ state: pending }"),
    ("its hello names another name: the NetworkPolicy admits it",
     _hello("10.244.1.11", 41003, "www.example.org", np_dst), "drop",
     "{ state: allow }"),
    ("another SYN there", _syn("10.244.1.11", 41004, np_dst), "allow",
     "{ state: pending }"),
    ("its hello names www.tiktok.com: the FirewallPolicy drops it all "
     "the same", _hello("10.244.1.11", 41004, "www.tiktok.com", np_dst),
     "drop", "{ state: deny }"),
    ("a port no policy admits: refused before the park",
     _syn("10.244.1.11", 41005, np_dst, dport=8443), "drop", None),
    ("QUIC from web is dropped",
     'udp(src_ip="10.244.1.11", dst_ip="203.0.113.9", src_port=41006, '
     'dst_port=443)', "drop", None),
  ]
  path = tmp_path / "web.pkt"
  path.write_text(_case(p, web, "10.244.1.11", steps))
  _run(path)
  # sshd: neither policy's, not isolated. Held by the port all the
  # same, and admitted whatever it names.
  steps = [
    ("sshd's SYN is held", _syn("10.244.1.10", 41010, fqdn_dst), "allow",
     "{ state: pending }"),
    ("its hello names www.tiktok.com: admitted",
     _hello("10.244.1.10", 41010, "www.tiktok.com", fqdn_dst), "drop",
     "{ state: allow }"),
  ]
  path = tmp_path / "sshd.pkt"
  path.write_text(_case(p, sshd, "10.244.1.10", steps))
  _run(path)

def _run(path):
  result = fwl_runner.run_case(pkt.load(path))
  statuses = {o.name: (o.status, o.detail) for o in result.oracles}
  assert statuses["interpreter"][0] == "pass", statuses
  if bpf_runner._can_load_bpf():
    assert statuses["bpf"][0] == "pass", statuses

# --- Drops by name ----------------------------------------------------------

def test_a_drop_by_name_names_the_policy_its_rule_and_the_name():
  c = tf.cluster(tiktok())
  p = tf.plan(c, l7=True)
  lines = p.text.split("\n")
  e = tf.checked(tiktok())
  at = next(i for i, x in enumerate(lines, 1)
            if x.startswith(f"drop if pkt.src_ip in {e.prefix}_l7src")
            and "tls.sni" in x)
  d = drops.Directory(c, {})
  ev = drops.explain({
    "seq": 1, "time_ns": 1765584000 * 10**9, "zone": "pods", "hook": "l7",
    "rule_index": 9, "rule": lines[at - 1], "line": at, "ifindex": 0,
    "endpoint": "", "ident": 0, "family": 4, "proto": "tcp",
    "src": "10.244.1.11", "dst": "203.0.113.9", "src_port": 41000,
    "dst_port": 443, "name": "www.tiktok.com", "policy_match": "match"},
    d, lines)
  assert ev["direction"] == "firewall"
  assert ev["policies"] == ["no-tiktok"]
  assert ev["firewall"]["index"] == 3 and ev["firewall"]["line"] == 13
  assert ev["namespace"] == "shop" and ev["pod"] == "web"
  assert ev["name"] == "www.tiktok.com"
  line = drops.format_event(ev)
  assert "203.0.113.9:443/tcp name www.tiktok.com  FirewallPolicy " \
    "no-tiktok rule 3" in line
