"""FirewallPolicy: the check, the embedding, which version is in force,
how it composes with NetworkPolicy in the node's text (through fwl's
oracles), and how a refusal is said.

docs/kubernetes.md, "FirewallPolicy: policy written in FWL".
"""

import dataclasses
import json
import logging
import pathlib
import textwrap
import types

import pytest

from f_agent import explain
from f_agent import firewall
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import metrics
from f_agent import model
from f_agent import reconcile
from f_agent import stale
from f_agent import status
from f_agent import translate

from fwl import bpf_runner, pkt
from fwl import runner as fwl_runner

SSH_GUARD = textwrap.dedent("""\
  table banned {
    kind = ipv4
    max = 65536
    ttl = 3600
  }
  table blocklist {
    kind = cidr4
    max = 1024
    source = "/etc/f/blocklist.txt"
  }
  endpoints pods

  # What is delivered to the selected pods.
  @tc_egress(pods)
  allow if conntrack(pkt).state in [established, related]
  drop if pkt.src_ip in blocklist
  drop if pkt.src_ip in banned
  remember pkt.src_ip in banned if pkt.proto == tcp and pkt.dst_port == 22
    and pkt.tcp.syn and not pkt.tcp.ack limited by rate_limit(3, per=src_ip)
  count ssh_syns if pkt.proto == tcp and pkt.dst_port == 22
  allow
  """)

def _syn(src, sport, dport=22, dst="10.244.1.10"):
  return (f'tcp(src_ip="{src}", dst_ip="{dst}", src_port={sport}, '
          f'dst_port={dport}, syn=true)')

SSH_TESTS = [
  {"name": "the fourth SYN in a second bans the source",
   "hook": "tc_egress",
   "sequence": [
     {"name": f"syn {i}", "builder": _syn("203.0.113.7", 40000 + i),
      "expected": {"bpf_action": "allow"}} for i in range(4)] + [
     {"name": "banned now, on every port",
      "builder": _syn("203.0.113.7", 41000, dport=443),
      "expected": {"bpf_action": "drop"}},
     {"name": "another source is not",
      "builder": _syn("203.0.113.8", 41001),
      "expected": {"bpf_action": "allow"}}]},
  {"name": "the blocklist", "hook": "tc_egress",
   "test_packet": {"builder": _syn("198.51.100.9", 40000, dport=80)},
   "expected": {"bpf_action": "drop"}},
]

def ssh_spec(**over):
  spec = {"namespaceSelector": {"matchLabels": {
            "kubernetes.io/metadata.name": "shop"}},
          "podSelector": {"matchLabels": {"app": "sshd"}},
          "tables": {"blocklist": ["198.51.100.0/24"]},
          "policy": SSH_GUARD, "tests": SSH_TESTS}
  spec.update(over)
  return spec

def fp(name="ssh-guard", **over):
  return firewall.FirewallPolicy(name, ssh_spec(**over))

def bare(policy, **over):
  """A spec of just `policy`, selecting every pod."""
  spec = {"podSelector": {}, "policy": textwrap.dedent(policy)}
  spec.update(over)
  return firewall.FirewallPolicy("p", spec)

def cluster(*policies, netpols=()):
  c = model.Cluster()
  c.nodes["n1"] = model.Node("n1", ("172.18.0.2",), "10.244.1.0/24",
                             labels={"role": "web"})
  c.nodes["n2"] = model.Node("n2", ("172.18.0.3",), "10.244.2.0/24",
                             labels={"role": "db"})
  for ns in ("shop", "other"):
    c.namespaces[ns] = model.Namespace(
      ns, {"kubernetes.io/metadata.name": ns})
  c.pods["shop/sshd"] = model.Pod("shop", "sshd", labels={"app": "sshd"},
                                  ip="10.244.1.10", node="n1",
                                  phase="Running")
  c.pods["shop/web"] = model.Pod("shop", "web", labels={"app": "web"},
                                 ip="10.244.1.11", node="n1",
                                 phase="Running")
  c.pods["other/sshd"] = model.Pod("other", "sshd", labels={"app": "sshd"},
                                   ip="10.244.2.10", node="n2",
                                   phase="Running")
  for p in policies:
    c.firewall_policies[p.name] = p
  for p in netpols:
    c.policies[p.key] = p
  return c

def checked(policy):
  c = firewall.check(policy)
  assert c.ok, firewall.format_check(c)
  return c.embedded

def plan(c, node="n1", firewall_policies=None, **config):
  return translate.translate(
    c, ids.Allocator(), translate.Config(node_name=node, **config),
    firewall=firewall_policies)

class TestCheck:
  """What a policy must be before the node puts it in force."""

  def test_a_good_policy_passes_its_own_tests(self):
    c = firewall.check(fp())
    assert c.ok, firewall.format_check(c)
    assert [r.passed for r in c.results] == [True, True]
    assert c.embedded.tests == (2, 2)

  def test_a_policy_failing_its_own_test_is_refused(self):
    tests = json.loads(json.dumps(SSH_TESTS))
    tests[1]["expected"]["bpf_action"] = "allow"
    c = firewall.check(fp(tests=tests))
    assert not c.ok
    assert "1 of 2 of its tests fail" in c.error
    assert "'the blocklist'" in c.error
    assert "expected allow, got drop" in c.error

  def test_the_spec_tables_feed_the_tests(self):
    # Without the entry the blocklist case fails: the tests read the
    # policy's own data unless a case names the table itself.
    c = firewall.check(fp(tables={"blocklist": []}))
    assert not c.ok and "the blocklist" in c.error

  def test_a_case_may_bring_its_own_table_data(self):
    tests = json.loads(json.dumps(SSH_TESTS[1:]))
    tests[0]["table_data"] = {"blocklist": ["198.51.100.9/32"]}
    assert firewall.check(fp(tables={"blocklist": []}, tests=tests)).ok

  def test_the_source_check_is_the_nodes_not_the_tests(self):
    # @tc_ingress of a source-checked zone would drop every packet from
    # an address no endpoint was given; the tests run without it.
    p = bare("""\
      endpoints pods
      @tc_ingress(pods)
      drop if pkt.proto == tcp and pkt.dst_port == 25
      """, tests=[
        {"name": "smtp", "hook": "tc_ingress",
         "test_packet": {"builder": _syn("10.244.1.10", 1, 25, "1.2.3.4")},
         "expected": {"bpf_action": "drop"}},
        {"name": "web", "hook": "tc_ingress",
         "test_packet": {"builder": _syn("10.244.1.10", 1, 80, "1.2.3.4")},
         "expected": {"bpf_action": "allow"}}])
    assert firewall.check(p).ok

  def test_a_test_may_not_bring_its_own_source(self):
    tests = [dict(SSH_TESTS[1], source_fw="@xdp(eth0)\nallow\n")]
    c = firewall.check(fp(tests=tests))
    assert not c.ok and "the policy is its source" in c.error

  def test_a_test_that_does_not_load_is_a_failure(self):
    c = firewall.check(fp(tests=[{"name": "x", "test_packet": {}}]))
    assert not c.ok and "does not load" in c.error

  def test_no_tests_is_allowed(self):
    c = firewall.check(fp(tests=[]))
    assert c.ok and c.embedded.tests == (0, 0)

  @pytest.mark.parametrize("policy,fragment", [
    ("endpoints pods\n@tc_egress(pods)\ndrop if pkt.src_ip in "
     "geoip(RU)\n", "geoip"),
    ("endpoints pods\n@tc_egress(pods)\ndrop if pkt.endpoint == 300\n",
     "pkt.endpoint"),
    ("endpoints pods { source_check = off }\n@tc_egress(pods)\ndrop\n",
     "attributes are the agent's"),
    ("endpoints pods\n@tc_ingress(pods)\nredirect to pods\n", "redirect"),
    ("endpoints pods\n@tc_egress(pods)\ndef f(pkt):\n  drop\n", "def"),
    ("endpoints pods\n@tc_egress(pods)\ndrop if pkt.proto == tcp and "
     "pkt.dst_port == 1\nchain two\ndrop\n", "chain"),
    ("endpoints mine\n@tc_egress(mine)\ndrop\n", "endpoints zones"),
    ("zone wan = [eth0]\n@xdp(wan)\ndrop\n", "listed zone"),
    ("endpoints pods\n@tc_egress(pods)\ndrop if\n", "does not compile"),
    ("endpoints pods\n@tc_egress(pods)\nallow if pkt.proto == tcp and "
     "pkt.dst_port == 22 limited by rate_limit(5, per=src_ip)\n",
     "allow ... limited by"),
    ("endpoints pods\n@tc_egress(pods)\ncount c if pkt.proto == tcp\n"
     "allow if count(c) > 5\ndrop\n", "counter"),
    ("table t {\n kind = ipv4\n max = 8\n ttl = 60\n}\nendpoints pods\n"
     "@tc_egress(pods)\nallow if pkt.src_ip in t\n"
     "remember pkt.src_ip in t if pkt.proto == tcp and "
     "pkt.dst_port == 22\ndrop\n",
     "a later rule remembers into"),
    ("table t {\n kind = cidr4\n max = 8\n value = ident\n"
     " source = \"/x\"\n}\nendpoints pods\n@tc_egress(pods)\n"
     "drop if pkt.src_ip in t\n", "ident"),
    ("table t {\n kind = port\n max = 8\n ttl = 9\n}\nendpoints pods\n"
     "@tc_egress(pods)\ndrop\n", "a learned table is"),
    ("table t {\n kind = cidr4\n max = 8\n source = \"/x\"\n}\n"
     "endpoints pods\n@tc_egress(pods)\ndrop\n", "read by no rule"),
    ("table t = u\ntable u {\n kind = cidr4\n max = 8\n source = \"/x\"\n"
     "}\nendpoints pods\n@tc_egress(pods)\ndrop if pkt.src_ip in t\n",
     "alias"),
  ])
  def test_what_a_policy_may_not_say(self, policy, fragment):
    c = firewall.check(bare(policy))
    assert not c.ok
    assert fragment in c.error, c.error

  def test_an_allow_may_read_a_table_remembered_before_it(self):
    p = bare("""\
      table t {
        kind = ipv4
        max = 8
        ttl = 60
      }
      endpoints pods
      @tc_egress(pods)
      remember pkt.src_ip in t if pkt.proto == tcp and pkt.dst_port == 22
      allow if pkt.src_ip in t
      drop
      """)
    assert firewall.check(p).ok

  @pytest.mark.parametrize("spec,fragment", [
    ({"policy": ""}, "spec.policy"),
    ({"podSelector": None}, "no podSelector"),
    ({"podSelector": {"matchExpressions": [{"key": "a",
                                            "operator": "Near"}]}},
     "Near"),
    ({"tables": {"nope": []}}, "does not declare"),
    ({"tables": {"blocklist": ["not an address"]}}, "spec.tables"),
    ({"tables": {"blocklist": ["2001:db8::/32"]}}, "family"),
    ({"tables": {"blocklist": [f"10.{i // 250}.{i % 250}.0/24"
                               for i in range(2000)]}}, "holds 1024"),
    ({"tables": {"banned": ["1.2.3.4"]}}, "learned"),
    ({"tests": {"a": 1}}, "spec.tests"),
  ])
  def test_what_a_spec_may_not_say(self, spec, fragment):
    s = ssh_spec(**spec)
    if spec.get("podSelector", 1) is None:
      del s["podSelector"]
    c = firewall.check(firewall.FirewallPolicy("p", s))
    assert not c.ok and fragment in c.error, c.error

  def test_a_selector_without_a_pods_block_selects_nothing(self):
    p = bare("endpoints uplink\n@tc_ingress(uplink)\ndrop\n")
    c = firewall.check(p)
    assert not c.ok and "selects nothing" in c.error
    assert firewall.check(firewall.FirewallPolicy("h", {
      "policy": p.spec["policy"]})).ok

class TestEmbedding:
  """The policy's rules as the node's text writes them."""

  def test_every_name_is_the_policys_own(self):
    e = checked(fp())
    pre = firewall.prefix_for("ssh-guard")
    text = "\n".join(x for x in e.lines("pods", "tc_egress")
                     if not x.startswith("#"))
    assert f"{pre}_banned" in text and f"{pre}_blocklist" in text
    assert f"count {pre}_ssh_syns " in text
    assert " banned" not in text.replace(f"{pre}_banned", "")
    decls = "".join(e.declarations("/t", 99))
    assert f"table {pre} {{\n  kind = ident" in decls
    assert f"table {pre}_banned {{\n  kind = ipv4\n  max = 65536\n" \
      "  ttl = 3600\n}" in decls
    assert f'source = "/t/{pre}_blocklist.txt"' in decls

  def test_an_allow_guards_every_rule_after_it(self):
    e = checked(fp())
    rules = e.rules("pods", "tc_egress")
    assert rules[0].emitted is None
    for r in rules[1:5]:
      assert r.emitted.startswith(
        ("drop if", "remember", "count")), r.emitted
      assert (f"if pkt.endpoint in {e.prefix} and not (conntrack(pkt)"
              ".state in [ established , related ])") in r.emitted
    # The trailing allow is the end of the policy: nothing of its own.
    assert rules[5].emitted is None
    assert rules[3].emitted.endswith("limited by rate_limit ( 3 , per = "
                                     "src_ip )")

  def test_a_default_drop_is_a_drop_and_ends_the_block(self):
    e = checked(bare("""\
      endpoints pods
      @tc_egress(pods)
      allow if pkt.proto == tcp and pkt.dst_port == 443
      default drop
      """))
    lines = e.lines("pods", "tc_egress")
    assert lines[-1] == (f"drop if pkt.endpoint in {e.prefix} and not "
                         "(pkt.proto == tcp and pkt.dst_port == 443)")
    assert lines[-2].startswith("# FirewallPolicy p rule default (line 4)")

  def test_rules_after_an_unconditional_allow_are_dead(self):
    e = checked(bare("""\
      endpoints pods
      @tc_egress(pods)
      allow
      drop
      """))
    assert e.lines("pods", "tc_egress") == []

  def test_a_global_scope_is_not_a_name(self):
    e = checked(bare("""\
      endpoints pods
      @tc_egress(pods)
      drop limited by rate_limit(10, per=src_ip, scope=global)
      """))
    assert e.lines("pods", "tc_egress")[1].endswith("scope = global )")

  def test_a_precision_is_not_a_name(self):
    # Even where the policy has counters of the option's spellings.
    e = checked(bare("""\
      endpoints pods
      @tc_egress(pods)
      count precision
      count per_cpu
      drop limited by rate_limit(10, per=src_ip, precision=per_cpu)
      """))
    lines = e.lines("pods", "tc_egress")
    assert lines[-1].endswith("precision = per_cpu )")
    assert f"count {e.prefix}_precision" in lines[1]

  def test_the_comment_names_the_rule_and_explain_reads_it_back(self):
    e = checked(fp())
    lines = e.lines("pods", "tc_egress")
    got = firewall.origin(lines, 2)
    assert got == {"policy": "ssh-guard", "index": 1, "line": 16,
                   "text": "drop if pkt.src_ip in blocklist"}
    assert firewall.origin(lines, 1) is None
    assert firewall.origin(["allow"], 1) is None

  def test_prefixes_are_identifiers_and_apart(self):
    a, b = firewall.prefix_for("a-b"), firewall.prefix_for("a.b")
    assert a != b
    assert all(c.isalnum() or c == "_" for c in a)

class TestRegistry:
  """Which version of each policy is in force."""

  def test_a_good_change_replaces_the_one_in_force(self, tmp_path):
    reg = firewall.Registry(str(tmp_path / "fw.json"))
    res = reg.resolve(cluster(fp()))
    assert res.status["ssh-guard"].state == "enforced"
    new = fp(tables={"blocklist": ["198.51.100.0/24", "192.0.2.0/24"]})
    res = reg.resolve(cluster(new))
    assert res.status["ssh-guard"].state == "enforced"
    assert res.embedded["ssh-guard"].digest == firewall.digest(new.spec)

  def test_a_failing_change_leaves_the_last_that_passed(self, tmp_path):
    reg = firewall.Registry(str(tmp_path / "fw.json"))
    good = fp()
    reg.resolve(cluster(good))
    bad = fp(tables={"blocklist": []})
    res = reg.resolve(cluster(bad))
    st = res.status["ssh-guard"]
    assert st.state == "previous" and "the blocklist" in st.reason
    assert st.in_force == firewall.digest(good.spec)
    assert res.embedded["ssh-guard"].digest == firewall.digest(good.spec)

  def test_the_last_that_passed_survives_a_restart(self, tmp_path):
    path = str(tmp_path / "fw.json")
    firewall.Registry(path).resolve(cluster(fp()))
    res = firewall.Registry(path).resolve(
      cluster(fp(tables={"blocklist": []})))
    assert res.status["ssh-guard"].state == "previous"

  def test_a_new_failing_policy_is_not_in_force(self):
    res = firewall.Registry().resolve(cluster(fp(tables={"blocklist": []})))
    assert res.status["ssh-guard"].state == "refused"
    assert res.in_force() == []

  def test_a_deleted_policy_is_forgotten(self, tmp_path):
    reg = firewall.Registry(str(tmp_path / "fw.json"))
    reg.resolve(cluster(fp()))
    reg.resolve(cluster())
    assert reg.good == {}
    res = reg.resolve(cluster(fp(tables={"blocklist": []})))
    assert res.status["ssh-guard"].state == "refused"

  def test_a_version_is_checked_once(self):
    calls = []

    def checker(p):
      calls.append(p.name)
      return firewall.check(p)
    reg = firewall.Registry(checker=checker)
    for _ in range(3):
      reg.resolve(cluster(fp()))
    assert calls == ["ssh-guard"]

  def test_policies_are_in_force_in_order_of_name(self):
    res = firewall.Registry().resolve(cluster(fp("b"), fp("a")))
    assert [e.name for e in res.in_force()] == ["a", "b"]

class TestTranslate:
  """The node's text and tables with a FirewallPolicy."""

  def test_none_is_the_text_there_was(self):
    c = cluster()
    assert plan(c).text == plan(c, firewall_policies=[]).text
    assert "FirewallPolicy" not in plan(c).text

  def test_the_rules_open_the_hook_before_everything_else(self):
    c = cluster(fp())
    p = plan(c)
    pre = firewall.prefix_for("ssh-guard")
    text = p.text
    egress = text.index("@tc_egress(pods)")
    first = text.index(f"drop if pkt.endpoint in {pre}", egress)
    assert first < text.index("allow if conntrack", egress)
    assert text.index(f"table {pre} {{") < text.index("@tc_egress(pods)")
    assert p.firewall == {"ssh-guard": firewall.digest(fp().spec)}
    assert p.text != plan(cluster()).text

  def test_the_selector_holds_the_selected_pods(self):
    p = plan(cluster(fp()))
    pre = firewall.prefix_for("ssh-guard")
    assert p.tables[pre] == {str(p.pod_idents["shop/sshd"])}
    assert p.roles[pre] == "selector"
    assert p.tables[f"{pre}_blocklist"] == {"198.51.100.0/24"}
    assert p.roles[f"{pre}_blocklist"] == "fw_addr"
    # Learned: the rules write it; the agent has no entries for it.
    assert f"{pre}_banned" not in p.tables

  def test_a_pod_relabelled_into_it_is_a_table_write(self):
    c = cluster(fp())
    before = plan(c)
    c.pods["shop/web"].labels["app"] = "sshd"
    after = plan(c)
    pre = firewall.prefix_for("ssh-guard")
    assert after.text_hash == before.text_hash
    assert len(after.tables[pre]) == 2 or (
      after.pod_idents["shop/web"] == after.pod_idents["shop/sshd"])

  def test_the_spec_tables_are_table_writes_too(self):
    a = plan(cluster(fp()))
    b = plan(cluster(fp(tables={"blocklist": ["198.51.100.0/24",
                                              "192.0.2.0/24"]})))
    assert a.text_hash == b.text_hash
    pre = firewall.prefix_for("ssh-guard")
    assert b.tables[f"{pre}_blocklist"] == {"198.51.100.0/24",
                                            "192.0.2.0/24"}

  def test_a_node_selector_keeps_it_off_other_nodes(self):
    c = cluster(fp(nodeSelector={"matchLabels": {"role": "db"}}))
    assert plan(c, "n1").firewall == {}
    assert "ssh-guard" in plan(c, "n2").firewall

  def test_an_uplink_block_needs_the_uplink_zone(self):
    host = firewall.FirewallPolicy("host", {"policy": textwrap.dedent("""\
      endpoints uplink
      @tc_ingress(uplink)
      drop if pkt.proto == tcp and pkt.dst_port == 10250
        and not pkt.src_ip in 172.18.0.0/16
      """)})
    c = cluster(host)
    p = plan(c)
    pre = firewall.prefix_for("host")
    up = p.text.index("@tc_ingress(uplink)")
    assert p.text.index(f"drop if pkt.endpoint in {pre}", up) < \
      p.text.index("allow", up)
    assert p.tables[pre] == {str(ids.HOST)}
    off = plan(c, masquerade=False)
    assert off.firewall == {} and "host" in off.firewall_skipped

class _Fd:
  def __init__(self):
    self.calls = []

  def table_batch(self, ops):
    self.calls.append(("batch", [(o["op"], o["table"]) for o in ops]))
    return {"ok": True}

  def load_bundle(self, version):
    self.calls.append(("load", version))
    return {"status": "loaded"}

  def endpoint_list(self):
    return {"endpoints": []}

  def endpoint_attach(self, **kw):
    return {"ok": True}

def test_the_reconciler_compiles_for_a_body_and_writes_for_data(tmp_path):
  import os
  config = translate.Config(node_name="n1",
                            table_dir=str(tmp_path / "tables"))
  paths = reconcile.Paths(state_dir=str(tmp_path / "agent"),
                          compiled_dir=str(tmp_path / "compiled"),
                          record_dir=str(tmp_path / "cni"))
  compiled = []

  def compiler(_fwl, source, bundle):
    compiled.append(source)
    os.makedirs(bundle)
  fd = _Fd()
  rec = reconcile.Reconciler(fd, config, paths, compiler=compiler)
  alloc = ids.Allocator()

  def sync(c):
    p = translate.translate(c, alloc, config)
    return rec.sync(p, {}, lambda h: True)
  sync(cluster())
  assert len(compiled) == 1
  pre = firewall.prefix_for("ssh-guard")
  assert sync(cluster(fp()))["compiled"]
  # The new tables' files are written before the load.
  blk = tmp_path / "tables" / f"{pre}_blocklist.txt"
  assert "198.51.100.0/24" in blk.read_text()
  fd.calls.clear()
  st = sync(cluster(fp(tables={"blocklist": ["198.51.100.0/25",
                                             "192.0.2.0/24"]})))
  assert not st["compiled"] and st["in_force"]
  assert ("batch", [("add", f"{pre}_blocklist")]) in fd.calls
  assert ("batch", [("del", f"{pre}_blocklist")]) in fd.calls
  assert len(compiled) == 2
  assert reconcile._norm("fw_addr", "192.0.2.1") == ("192.0.2.1/32", None)
  assert reconcile._norm("fw_port", "22") == ("22", None)

# --- The node's text, through fwl's oracles ---------------------------------

def _block(text, hook, zone):
  """The text of one block of the node's policy."""
  start = text.index(f"@{hook}({zone})")
  end = text.find("\n@", start + 1)
  return text[start:] if end < 0 else text[start:end]

def _node_case(p, hook, zone, endpoint, steps, addrs=()):
  # The tables this block reads: the BPF oracle writes each into the
  # object, which has only those.
  words = set(_block(p.text, hook, zone).replace("(", " ").replace(
    ")", " ").replace(",", " ").split())
  tables = {n: sorted(v) for n, v in p.tables.items() if n in words}
  seq = []
  for name, ident, builder, action in steps:
    lines = [f'  - name: "{name}"']
    if ident is not None:
      lines.append(f"    endpoint_ident: {ident}")
    lines += [f"    builder: {builder}",
              f"    expected: {{ bpf_action: {action} }}"]
    seq.append("\n".join(lines))
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: "the node's text with a FirewallPolicy"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: {hook}
ingress_zone: {zone}
endpoint_ident: {endpoint}
endpoint_addrs: {json.dumps(list(addrs))}
table_data:
{tdata}
sequence:
{chr(10).join(seq)}
"""

def _run(tmp_path, text):
  path = tmp_path / "case.pkt"
  path.write_text(text)
  result = fwl_runner.run_case(pkt.load(path))
  statuses = {o.name: (o.status, o.detail) for o in result.oracles}
  assert statuses["interpreter"][0] == "pass", statuses
  if bpf_runner._can_load_bpf():
    assert statuses["bpf"][0] == "pass", statuses

def test_the_nodes_text_bans_for_the_selected_pod_alone(tmp_path):
  p = plan(cluster(fp()))
  sshd, web = p.pod_idents["shop/sshd"], p.pod_idents["shop/web"]
  steps = [(f"syn {i}", None, _syn("203.0.113.7", 40000 + i), "allow")
           for i in range(4)]
  steps += [
    ("banned", None, _syn("203.0.113.7", 41000, 443), "drop"),
    ("another source", None, _syn("203.0.113.8", 41001), "allow"),
    ("a pod the policy does not select",
     web, _syn("203.0.113.7", 41002, 80, "10.244.1.11"), "allow"),
    ("the blocklist", sshd, _syn("198.51.100.1", 41003, 80), "drop"),
  ]
  _run(tmp_path, _node_case(p, "tc_egress", "pods", sshd, steps,
                            ["10.244.1.10"]))

def _flow_case(p, steps):
  """A sequence over both of the pods' hooks of one node, sharing its
  conntrack and learned tables as the BPF maps are shared. `steps` are
  (name, hook, ident, addrs, builder, action)."""
  words = set()
  for hook in ("tc_ingress", "tc_egress"):
    words |= set(_block(p.text, hook, "pods").replace("(", " ").replace(
      ")", " ").replace(",", " ").split())
  tables = {n: sorted(v) for n, v in p.tables.items() if n in words}
  seq = []
  for name, hook, ident, addrs, builder, action in steps:
    seq.append("\n".join([
      f'  - name: "{name}"', f"    hook: {hook}",
      f"    endpoint_ident: {ident}",
      f"    endpoint_addrs: {json.dumps(list(addrs))}",
      f"    builder: {builder}",
      f"    expected: {{ bpf_action: {action} }}"]))
  tdata = "\n".join(f"  {n}: {json.dumps(v)}" for n, v in tables.items())
  return f"""name: "a connection through both hooks of one node"
source_fw: |
{textwrap.indent(p.text, "  ")}
hook: tc_egress
ingress_zone: pods
table_data:
{tdata}
sequence:
{chr(10).join(seq)}
"""

@pytest.mark.parametrize("deliver", [False, True])
def test_a_client_on_the_same_node_is_banned_as_one_on_another(
    tmp_path, deliver):
  """ssh-guard, with its `allow` of established flows, bans a client on
  the sshd pod's own node after as many connections as one elsewhere.

  The same-node client's SYN is admitted by its own @tc_ingress first,
  which opens the flow in the node's one conntrack table; the sshd
  pod's @tc_egress must still read it as new, as it does a SYN from
  another node, or the policy never judges that client (found on kind
  with 0.11.0: 6 of 6 connections through, against a ban after 4)."""
  p = plan(cluster(fp()), deliver=deliver)
  sshd, web = p.pod_idents["shop/sshd"], p.pod_idents["shop/web"]
  # With delivery on the admission is `redirect to pods`; a case with no
  # `endpoints:` hands it to the stack, which is an allow here.
  sent = "allow"
  same, other = [], []
  for i in range(5):
    syn = _syn("10.244.1.11", 40000 + i)
    want = "drop" if i == 4 else "allow"
    same += [(f"web sends syn {i}", "tc_ingress", web, ["10.244.1.11"],
              syn, sent),
             (f"sshd is given syn {i}", "tc_egress", sshd, ["10.244.1.10"],
              syn, want)]
    other.append((f"sshd is given syn {i} from n2", "tc_egress", sshd,
                  ["10.244.1.10"], _syn("10.244.2.10", 40000 + i), want))
  _run(tmp_path, _flow_case(p, other))
  _run(tmp_path, _flow_case(p, same))

def test_a_firewall_allow_never_opens_what_network_policy_closes(tmp_path):
  # web is isolated for ingress by a NetworkPolicy admitting only its
  # own namespace; a FirewallPolicy that allows everything to it is
  # "no objection", and NetworkPolicy still decides.
  netpol = model.Policy("shop", "web-in", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "policyTypes": ["Ingress"],
    "ingress": [{"from": [{"podSelector": {}}]}]})
  allow_all = firewall.FirewallPolicy("open-web", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "policy": "endpoints pods\n@tc_egress(pods)\nallow\n"})
  p = plan(cluster(allow_all, netpols=[netpol]))
  web = p.pod_idents["shop/web"]
  steps = [
    ("from outside: NetworkPolicy refuses", None,
     _syn("203.0.113.7", 40000, 80, "10.244.1.11"), "drop"),
  ]
  _run(tmp_path, _node_case(p, "tc_egress", "pods", web, steps,
                            ["10.244.1.11"]))

def test_a_pods_egress_block_is_at_the_pods_tc_ingress(tmp_path):
  no_smtp = firewall.FirewallPolicy("no-smtp", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "policy": textwrap.dedent("""\
      endpoints pods
      @tc_ingress(pods)
      drop if pkt.proto == tcp and pkt.dst_port == 25
      """)})
  p = plan(cluster(no_smtp))
  web, sshd = p.pod_idents["shop/web"], p.pod_idents["shop/sshd"]
  steps = [
    ("smtp from web", None,
     _syn("10.244.1.11", 40000, 25, "192.0.2.25"), "drop"),
    ("https from web", None,
     _syn("10.244.1.11", 40001, 443, "192.0.2.25"), "allow"),
  ]
  _run(tmp_path, _node_case(p, "tc_ingress", "pods", web, steps,
                            ["10.244.1.11"]))
  steps = [("smtp from sshd, not selected", None,
            _syn("10.244.1.10", 40002, 25, "192.0.2.25"), "allow")]
  _run(tmp_path, _node_case(p, "tc_ingress", "pods", sshd, steps,
                            ["10.244.1.10"]))

# --- Saying so --------------------------------------------------------------

def test_a_refusal_is_said_once_per_version():
  stats = metrics.AgentStats()
  posted = []
  h = firewall.Health(stats, "n1", post=lambda ns, e: posted.append((ns, e)),
                      now=lambda: "2026-12-03T00:00:00Z")
  reg = firewall.Registry()
  reg.resolve(cluster(fp()))
  res = reg.resolve(cluster(fp(tables={"blocklist": []})))
  h.observe(res)
  h.observe(res)
  assert len(posted) == 1
  ns, ev = posted[0]
  assert ns == "default" and ev["reason"] == "FirewallPolicyRefused"
  assert ev["involvedObject"] == {"apiVersion": "f.einheit.dev/v1alpha1",
                                  "kind": "FirewallPolicy",
                                  "name": "ssh-guard"}
  assert "stays in force" in ev["message"]
  # Counted as /status says it (status.policy_samples).
  assert status.state_counts(firewall.facts(res), "firewall")[
    "previous"] == 1
  good = reg.resolve(cluster(fp()))
  h.observe(good)
  state = status.NodeState("n1")
  state.set("firewall", firewall.facts(good))
  text = metrics.render(status.policy_samples(state, None))
  assert 'f_agent_firewall_policies{state="enforced"} 1' in text
  assert 'f_agent_firewall_policies{state="previous"} 0' in text

def test_status_says_which_are_refused():
  res = firewall.Registry().resolve(cluster(fp(tables={"blocklist": []}),
                                            fp("ok")))
  facts = firewall.facts(res, {"ok": "no uplink"})
  assert facts["enforced"] == []
  assert {r["name"] for r in facts["refused"]} == {"ssh-guard", "ok"}
  doc = {"fd": {"up": True}, "sync": {"last_ok_age_s": 1},
         "cni": {"configured": True}, "firewall": facts}
  assert any("2 FirewallPolicies are not in force" in p
             for p in status.problems(doc))

def test_a_stale_node_names_the_firewall_policies():
  posted = []
  h = stale.PolicyHealth(metrics.AgentStats(), "n1",
                         post=lambda ns, e: posted.append((ns, e)))
  h.observe(cluster(), True)
  h.observe(cluster(fp()), False, "compile_failed", "verifier")
  fw = [e for ns, e in posted
        if e["reason"] == "FirewallPolicyNotEnforced"]
  assert len(fw) == 1
  assert fw[0]["metadata"]["namespace"] == "default"
  assert fw[0]["involvedObject"]["name"] == "ssh-guard"
  assert "namespace" not in fw[0]["involvedObject"]

def test_a_refusal_event_names_the_policys_uid_for_kubectl_describe():
  # `kubectl describe firewallpolicy` lists Events of every namespace
  # with involvedObject.namespace="" and the policy's uid: an Event
  # without the uid is never shown there (newcomer pass 4, #11).
  posted = []
  h = firewall.Health(metrics.AgentStats(), "n1",
                      post=lambda ns, e: posted.append((ns, e)))
  reg = firewall.Registry()
  reg.resolve(cluster(fp()))
  res = reg.resolve(cluster(fp(tables={"blocklist": []})))
  h.observe(res, uids={"ssh-guard": "4f1c"})
  (_ns, ev), = posted
  assert ev["involvedObject"] == {"apiVersion": "f.einheit.dev/v1alpha1",
                                  "kind": "FirewallPolicy",
                                  "name": "ssh-guard", "uid": "4f1c"}

def test_the_policy_keeps_its_uid_from_the_api():
  p = firewall.FirewallPolicy.from_api({
    "metadata": {"name": "x", "uid": "u1", "generation": 3},
    "spec": {"policy": "p"}})
  assert (p.uid, p.generation) == ("u1", 3)
  assert p == dataclasses.replace(p, uid="other")
  q = fqdn.FQDNPolicy.from_api({"metadata": {"namespace": "a", "name": "b",
                                             "uid": "u2"}, "spec": {}})
  assert q.uid == "u2"

def test_the_agent_puts_the_registry_in_its_state_dir(tmp_path, caplog):
  from f_agent import agent as agent_mod
  from test_reconcile import FakeFd
  args = agent_mod.build_parser().parse_args([
    "--node-name", "n1", "--record-dir", str(tmp_path / "cni"),
    "--state-dir", str(tmp_path / "agent")])
  args.routes = False
  args.cni_conf_dir = ""
  config = translate.Config(node_name="n1",
                            table_dir=str(tmp_path / "tables"))
  rec = reconcile.Reconciler(FakeFd(), config, reconcile.Paths(
    state_dir=str(tmp_path / "agent"),
    compiled_dir=str(tmp_path / "compiled"),
    record_dir=str(tmp_path / "cni")), compiler=lambda *a: None)
  seen = []
  rec.sync = lambda plan, records, exists: (
    seen.append(plan) or {"compiled": False, "entries": 0, "relabels": 0})
  a = agent_mod.Agent(args, FakeFd(), None, rec, ids.Allocator())
  with caplog.at_level(logging.ERROR):
    a.once(cluster(fp()))
    a.once(cluster(fp(tables={"blocklist": []})))
  assert (tmp_path / "agent" / "firewall.json").exists()
  assert seen[-1].firewall == {"ssh-guard": firewall.digest(fp().spec)}
  assert a.state.facts()["firewall"]["refused"][0]["in_force"] == (
    "the previous version")
  assert sum("is refused on node n1" in r.message
             for r in caplog.records) == 1

def test_the_manifest_defines_the_crd_and_lets_the_agent_read_it():
  yaml = pytest.importorskip("yaml")
  path = (pathlib.Path(__file__).resolve().parents[2] / "deploy" / "k8s"
          / "f-cni.yaml")
  docs = [d for d in yaml.safe_load_all(path.read_text()) if d]
  crd = next(d for d in docs if d["kind"] == "CustomResourceDefinition"
             and d["metadata"]["name"] == f"{firewall.PLURAL}."
             f"{firewall.GROUP}")
  assert crd["spec"]["scope"] == "Cluster"
  assert crd["spec"]["names"]["kind"] == firewall.KIND
  assert crd["spec"]["versions"][0]["name"] == firewall.VERSION
  role = next(d for d in docs if d["kind"] == "ClusterRole")
  assert any(firewall.GROUP in r["apiGroups"] and firewall.PLURAL
             in r["resources"] and "watch" in r["verbs"]
             for r in role["rules"])

def test_the_api_object():
  p = firewall.FirewallPolicy.from_api({
    "metadata": {"name": "x", "generation": 3}, "spec": ssh_spec()})
  assert p.key == "x" and p.generation == 3
  assert firewall.FirewallPolicy.from_api({"metadata": {}}).spec == {}

# --- f-agent firewall test ----------------------------------------------------

def _doc(spec, name="ssh-guard"):
  return {"apiVersion": "f.einheit.dev/v1alpha1", "kind": "FirewallPolicy",
          "metadata": {"name": name}, "spec": spec}

def test_the_offline_check_says_what_the_agent_would(tmp_path, capsys):
  yaml = pytest.importorskip("yaml")
  good = tmp_path / "good.yaml"
  good.write_text(yaml.safe_dump(_doc(ssh_spec())))
  assert firewall.cli(["test", "--no-bpf", str(good)]) == 0
  assert "PASS  FirewallPolicy ssh-guard" in capsys.readouterr().out
  bad = tmp_path / "bad.yaml"
  bad.write_text(yaml.safe_dump_all([
    {"kind": "List", "items": [_doc(ssh_spec(tables={"blocklist": []}))]},
    {"kind": "ConfigMap"}]))
  assert firewall.cli(["test", "--no-bpf", "--json", str(bad)]) == 1
  out = json.loads(capsys.readouterr().out)
  assert out[0]["ok"] is False and out[0]["tests"][1]["passed"] is False
  none = tmp_path / "none.yaml"
  none.write_text("kind: ConfigMap\n")
  assert firewall.cli(["test", str(none)]) == 2
  assert firewall.cli(["test", str(tmp_path / "absent")]) == 2
  assert firewall.cli(["nope"]) == 2

# --- f-agent explain and simulate -------------------------------------------

def _gather(c):
  def gather(args):
    return c, explain.model_views(c, translate.Config())
  return gather

def test_explain_names_the_firewall_policy_that_dropped(tmp_path):
  c = cluster(fp())
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))
  rep = ex.explain(explain.resolve(c, ["198.51.100.1"]),
                   explain.resolve(c, ["pod", "shop/sshd:22/tcp"]))
  assert rep.verdict == "dropped"
  hop = rep.legs[0].hops[-1]
  assert hop.rule["firewall"]["policy"] == "ssh-guard"
  assert hop.rule["meaning"].startswith("FirewallPolicy ssh-guard, its "
                                        "rule 1 (line 16")
  why = explain.decided(rep)
  assert why[0]["by"] == "FirewallPolicy" and why[0]["rule"] == 1
  assert why[0]["at"] == "delivered to shop/sshd"
  assert rep.headline == (
    "DROPPED by FirewallPolicy ssh-guard, rule 1 (line 16: drop if "
    "pkt.src_ip in blocklist), delivered to shop/sshd at n1")
  assert "learned ban" in " ".join(ex.caveats())

def test_explain_says_an_allow_rests_on_learned_state():
  """explain reads a learned ban as empty: the headline says the answer
  holds unless the source is banned, and the hook is not exact."""
  c = cluster(fp())
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))
  rep = ex.explain(explain.resolve(c, ["pod", "shop/web"]),
                   explain.resolve(c, ["pod", "shop/sshd:22/tcp"]))
  assert rep.verdict == "allowed"
  assert rep.headline.startswith(
    "ALLOWED both ways unless shop/web is banned by FirewallPolicy "
    "ssh-guard (learned state, not visible to explain): pod shop/web -> "
    "pod shop/sshd:22/tcp"), rep.headline
  hop = rep.legs[0].hops[-1]
  assert hop.learned == [{"policy": "ssh-guard", "state": ["ban"]}]
  assert not hop.exact
  text = explain.format_report(rep)
  assert "delivered to shop/sshd [not exact: learned state]: allow" in text
  assert "[exact]" not in text
  doc = rep.to_json()
  assert doc["legs"][0]["hops"][-1]["learned"] == hop.learned
  # The reply is delivered to shop/web, which ssh-guard does not
  # select: nothing it learns can refuse it there.
  assert not any(h.learned for h in rep.legs[1].hops)
  # Nor anything to a pod the policy does not select.
  other = ex.explain(explain.resolve(c, ["pod", "shop/sshd"]),
                     explain.resolve(c, ["pod", "shop/web:80/tcp"]))
  assert "unless" not in other.headline
  assert not any(h.learned for g in other.legs for h in g.hops)

def test_explain_names_a_rate_limit_as_learned_state():
  limit = bare("""\
    endpoints pods
    @tc_egress(pods)
    drop if pkt.proto == tcp and pkt.dst_port == 22
      limited by rate_limit(5, per=src_ip)
    allow
    """, podSelector={"matchLabels": {"app": "sshd"}})
  c = cluster(limit)
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))
  rep = ex.explain(explain.resolve(c, ["pod", "shop/web"]),
                   explain.resolve(c, ["pod", "shop/sshd:22/tcp"]))
  assert rep.headline.startswith(
    "ALLOWED both ways unless shop/web is rate-limited by FirewallPolicy "
    "p (learned state"), rep.headline
  # Port 80 matches no rate-limited rule: the bucket decides nothing.
  rep = ex.explain(explain.resolve(c, ["pod", "shop/web"]),
                   explain.resolve(c, ["pod", "shop/sshd:80/tcp"]))
  assert "unless" not in rep.headline

NO_TELNET = textwrap.dedent("""\
  endpoints pods
  @tc_egress(pods)
  allow if conntrack(pkt).state in [established, related]
  drop if pkt.proto == tcp and pkt.dst_port == 23
  """)

@pytest.mark.parametrize("src", ["shop/web", "other/sshd"])
def test_explain_judges_a_same_node_client_as_the_datapath(src):
  """explain walks the sender's hook and then the receiver's over the
  node's one conntrack, as the datapath does: a FirewallPolicy that
  begins with an allow of established flows still decides a client's
  first packet on the destination's node (shop/web) as on another node
  (other/sshd), at the destination's @tc_egress."""
  no_telnet = firewall.FirewallPolicy("no-telnet", {
    "podSelector": {"matchLabels": {"app": "sshd"}},
    "policy": NO_TELNET})
  c = cluster(no_telnet)
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))
  rep = ex.explain(explain.resolve(c, ["pod", src]),
                   explain.resolve(c, ["pod", "shop/sshd:23/tcp"]))
  assert rep.verdict == "dropped"
  why = explain.decided(rep)
  assert why[0]["by"] == "FirewallPolicy"
  assert why[0]["policy"] == "no-telnet"
  hop = rep.legs[0].hops[-1]
  assert (hop.zone, hop.hook, hop.pod) == ("pods", "tc_egress", "shop/sshd")
  ok = ex.explain(explain.resolve(c, ["pod", src]),
                  explain.resolve(c, ["pod", "shop/sshd:22/tcp"]))
  assert ok.verdict == "allowed"

def test_an_uplink_block_reading_conntrack_opens_no_pod():
  """A host FirewallPolicy whose @tc_ingress(uplink) reads conntrack
  makes that hook's final allow open every flow it passes, pods' too.
  Through 0.11 the pod's @tc_egress then read the flow's first packet as
  established and skipped its NetworkPolicy: anyone outside reached a
  pod no NetworkPolicy lets them reach. The flow is new where it is
  delivered, so the pod's ingress policy still decides."""
  host = firewall.FirewallPolicy("node-guard", {"policy": textwrap.dedent(
    """\
    endpoints uplink
    @tc_ingress(uplink)
    allow if conntrack(pkt).state in [established, related]
    drop if pkt.proto == tcp and pkt.dst_port == 23
    """)})
  web_in = model.Policy("shop", "web-in", {
    "podSelector": {"matchLabels": {"app": "web"}},
    "policyTypes": ["Ingress"],
    "ingress": [{"from": [{"podSelector": {}}]}]})
  c = cluster(host, netpols=[web_in])
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))
  rep = ex.explain(explain.resolve(c, ["203.0.113.7"]),
                   explain.resolve(c, ["pod", "shop/web:80/tcp"]),
                   reply=False)
  assert [(h.zone, h.hook, h.verdict) for h in rep.legs[0].hops] == [
    ("uplink", "tc_ingress", "allow"), ("pods", "tc_egress", "drop")]
  assert explain.decided(rep)[0]["by"] == "NetworkPolicy"

def test_explain_runs_an_uplink_block_as_the_host():
  # As found on kind: node-ssh dropped SSH from outside at the node, and
  # simulate said it was allowed -- explain ran the uplink's hooks with
  # no endpoint, and the policy's guard reads pkt.endpoint, which fd
  # gives the uplink as the host.
  host = firewall.FirewallPolicy("node-ssh", {
    "nodeSelector": {"matchLabels": {"role": "db"}},
    "policy": textwrap.dedent("""\
      endpoints uplink
      @tc_ingress(uplink)
      allow if pkt.src_ip in 10.0.0.0/8
      drop if pkt.proto == tcp and pkt.dst_port == 22
      """)})
  c = cluster(host)
  ex = explain.Explainer(c, explain.model_views(c, translate.Config()))

  def ask(src, dst):
    return ex.explain(explain.resolve(c, [src]),
                      explain.resolve(c, [dst]), reply=False)
  rep = ask("203.0.113.7", "172.18.0.3:22/tcp")
  assert rep.verdict == "dropped"
  why = explain.decided(rep)
  assert why[0]["by"] == "FirewallPolicy"
  assert why[0]["policy"] == "node-ssh"
  assert why[0]["hook"] == "uplink tc_ingress"
  # The site, another port, and the node the policy does not select.
  for src, dst in (("10.1.2.3", "172.18.0.3:22/tcp"),
                   ("203.0.113.7", "172.18.0.3:80/tcp"),
                   ("203.0.113.7", "172.18.0.2:22/tcp")):
    assert ask(src, dst).verdict == "allowed", (src, dst)

def test_simulate_a_proposed_policy(tmp_path, capsys):
  yaml = pytest.importorskip("yaml")
  c = cluster()
  f = tmp_path / "p.yaml"
  f.write_text(yaml.safe_dump(_doc(ssh_spec())))
  argv = ["--from", "198.51.100.1", "--to", "pod", "shop/sshd:22/tcp"]
  assert explain.simulate_cli(argv, gather_fn=_gather(c)) == 0
  out = capsys.readouterr().out
  assert ("allowed: no FirewallPolicy dropped it, and no NetworkPolicy "
          "isolates either end") in out
  assert explain.simulate_cli(argv + ["--policy", str(f)],
                              gather_fn=_gather(c)) == 1
  out = capsys.readouterr().out
  assert "FirewallPolicy ssh-guard: in force (2 of 2 of its tests pass)" \
    in out
  assert ("forward: decided by FirewallPolicy ssh-guard, its rule 1 "
          "(line 16: drop if pkt.src_ip in blocklist)") in out

def test_simulate_a_refused_change_keeps_what_is_in_force(tmp_path, capsys):
  yaml = pytest.importorskip("yaml")
  c = cluster(fp())
  f = tmp_path / "p.yaml"
  f.write_text(yaml.safe_dump(_doc(ssh_spec(tables={"blocklist": []}))))
  argv = ["--from", "198.51.100.1", "--to", "pod", "shop/sshd:22/tcp",
          "--policy", str(f), "--json"]
  assert explain.simulate_cli(argv, gather_fn=_gather(c)) == 1
  doc = json.loads(capsys.readouterr().out)
  assert doc["firewall"]["ssh-guard"]["state"] == "previous"
  assert doc["decided"][0]["by"] == "FirewallPolicy"

def test_the_record_is_read_and_left_alone(tmp_path):
  path = tmp_path / "fw.json"
  assert firewall.recorded(str(path)) == {}
  firewall.Registry(str(path)).resolve(cluster(fp()))
  before = path.read_text()
  good = firewall.recorded(str(path))
  assert good["ssh-guard"][0] == firewall.digest(fp().spec)
  firewall.resolve_for_model(cluster(fp(tables={"blocklist": []})), good)
  assert path.read_text() == before

def test_a_model_keeps_the_version_its_agent_keeps():
  # The cluster's current version fails its tests; the agents keep the
  # one that passed before, and a model with their record must too.
  bad = cluster(fp(tables={"blocklist": []}))
  assert firewall.resolve_for_model(bad).in_force() == []
  good = {"ssh-guard": (firewall.digest(fp().spec), fp().spec)}
  res = firewall.resolve_for_model(bad, good)
  assert res.status["ssh-guard"].state == "previous"
  assert [e.digest for e in res.in_force()] == [firewall.digest(fp().spec)]
  # Without the record, a model forgets it again.
  assert firewall.resolve_for_model(bad).in_force() == []

def test_simulate_the_cluster_as_it_is_with_a_refused_version(capsys):
  # As found on kind: ssh-guard changed into a version that fails its
  # own tests. Every agent keeps the version that passed in force, so
  # simulate, with no proposal, must answer with that one.
  c = cluster(fp(tables={"blocklist": []}))
  good = {"ssh-guard": (firewall.digest(fp().spec), fp().spec)}

  def gather(args):
    fw = firewall.resolve_for_model(c, good).in_force()
    return c, explain.model_views(c, translate.Config(),
                                  firewall_policies=fw)
  argv = ["--from", "198.51.100.1", "--to", "pod", "shop/sshd:22/tcp",
          "--no-reply", "--json"]
  assert explain.simulate_cli(argv, gather_fn=gather,
                              record_fn=lambda: good) == 1
  doc = json.loads(capsys.readouterr().out)
  assert doc["firewall"]["ssh-guard"]["state"] == "previous"
  assert doc["decided"][0]["by"] == "FirewallPolicy"
  assert doc["decided"][0]["policy"] == "ssh-guard"
  # The vacuity check: with no record, nothing of it is in force.
  assert explain.simulate_cli(argv, gather_fn=_gather(c),
                              record_fn=dict) == 0
  doc = json.loads(capsys.readouterr().out)
  assert doc["firewall"]["ssh-guard"]["state"] == "refused"

def test_simulate_without_a_policy(capsys):
  c = cluster(fp())
  argv = ["--from", "198.51.100.1", "--to", "pod", "shop/sshd:22/tcp"]
  assert explain.simulate_cli(argv + ["--without", "ssh-guard"],
                              gather_fn=_gather(c)) == 0
  out = capsys.readouterr().out
  assert "FirewallPolicy ssh-guard: left out" in out
  assert "allowed: no FirewallPolicy dropped it" in out
  assert explain.simulate_cli(argv + ["--without", "nope"],
                              gather_fn=_gather(c)) == 2

def test_simulate_reads_a_proposal_from_stdin(capsys):
  import io
  c = cluster()
  argv = ["--from", "198.51.100.1", "--to", "pod", "shop/sshd:22/tcp",
          "--policy", "-"]
  stdin = io.StringIO(json.dumps(_doc(ssh_spec())))
  assert explain.simulate_cli(argv, gather_fn=_gather(c), stdin=stdin) == 1
  assert explain.simulate_cli(argv, gather_fn=_gather(c),
                              stdin=io.StringIO("kind: X\n")) == 2

# --- The verifier's stack ---------------------------------------------------

EVERY_HOOK = textwrap.dedent("""\
  table banned {
    kind = ipv4
    max = 65536
    ttl = 3600
  }
  table banned6 {
    kind = ipv6
    max = 65536
    ttl = 3600
  }
  table blocklist {
    kind = cidr4
    max = 1024
    source = "/x"
  }
  endpoints pods
  endpoints uplink

  @tc_ingress(pods)
  allow if conntrack(pkt).state in [established, related]
  drop if pkt.proto == tcp and pkt.dst_port == 25
  log if pkt.proto == udp limited by rate_limit(1, per=src_ip)

  @tc_egress(pods)
  allow if conntrack(pkt).state in [established, related]
  drop if pkt.src_ip in blocklist or pkt.src_ip in banned
    or pkt.src_ip6 in banned6
  remember pkt.src_ip in banned if pkt.proto == tcp and pkt.tcp.syn
    and not pkt.tcp.ack limited by rate_limit(20, per=src_ip)
  remember pkt.src_ip6 in banned6 if pkt.proto == tcp and pkt.tcp.syn
    and not pkt.tcp.ack limited by rate_limit(20, per=src_ip)
  count syns if pkt.proto == tcp and pkt.tcp.syn

  @tc_ingress(uplink)
  drop if pkt.src_ip in banned
  drop if pkt.proto == tcp and pkt.dst_port == 10250 and pkt.ttl != flow.ttl
  drop limited by rate_limit(10000, per=src_ip)

  @tc_egress(uplink)
  count out if pkt.proto == udp
  """)

def test_the_widest_shapes_with_a_policy_in_every_hook_fit_the_stack():
  import shutil
  import tempfile
  if shutil.which("llvm-objdump") is None or shutil.which("clang") is None:
    pytest.skip("clang or llvm-objdump not found")
  import test_stack_budget as sb
  e = checked(firewall.FirewallPolicy("every-hook", {
    "podSelector": {}, "policy": EVERY_HOOK}))
  texts = []
  for routing, enc in (("native", "none"), ("tunnel", "wireguard")):
    cfg = translate.Config(node_name="n1", routing=routing,
                           nodeports=True, drop_events=100,
                           encryption=enc)
    text = translate.render(cfg, dual=True, blocks=(4, 6), origins=True,
                            affinity=True, fqdn_on=True, firewall=[e])
    assert text.count(f"pkt.endpoint in {e.prefix}") >= 8
    texts.append((routing, text))
  with tempfile.TemporaryDirectory() as d:
    try:
      measured = sb.measure(texts, pathlib.Path(d))
    except bpf_runner.BpfUnavailable as exc:
      pytest.skip(str(exc))
  over, seen = [], set()
  for routing, objs in measured.shapes.items():
    for obj, kernels in objs.items():
      seen.add(obj)
      # On every kernel f supports (6.6's count and 6.12's).
      for kernel, progs in kernels.items():
        for prog, chain in progs.items():
          if chain.bytes > sb.LIMIT:
            over.append(f"{routing} {obj} {prog} on {kernel}: {chain}")
  assert {"pods.tc_ingress", "pods.tc_egress", "uplink.tc_ingress",
          "uplink.tc_egress"} <= seen
  assert not over, "over the verifier's 512 bytes:\n" + "\n".join(over)

def test_a_check_that_breaks_is_a_refusal_not_a_failed_pass(caplog):
  def checker(_p):
    raise RuntimeError("boom")
  with caplog.at_level(logging.ERROR):
    res = firewall.Registry(checker=checker).resolve(cluster(fp()))
  st = res.status["ssh-guard"]
  assert st.state == "refused" and "the check failed: boom" in st.reason

# --- docs/kubernetes.md, walked ---------------------------------------------

def _doc_section():
  path = (pathlib.Path(__file__).resolve().parents[2] / "docs"
          / "kubernetes.md")
  text = path.read_text()
  start = text.index("## FirewallPolicy: policy written in FWL")
  return text[start:text.index("\n## ", start + 1)]

def test_the_documented_policies_pass_their_own_tests():
  yaml = pytest.importorskip("yaml")
  section = _doc_section()
  blocks = [b.split("```", 1)[0] for b in section.split("```yaml\n")[1:]]
  names = []
  for b in blocks:
    obj = yaml.safe_load(b)
    c = firewall.check(firewall.FirewallPolicy.from_api(obj))
    assert c.ok, firewall.format_check(c)
    names.append(c.name)
    if c.name == "ssh-guard":
      # The program is the tests' SSH_GUARD, so what the page says of
      # it is what this file checks.
      assert obj["spec"]["policy"] == SSH_GUARD
      line = next(x for x in section.split("\n")
                  if x.startswith("drop if pkt.endpoint in fwp_ssh"))
      assert line in c.embedded.lines("pods", "tc_egress")
      assert ("PASS  FirewallPolicy ssh-guard\n"
              "  pass  the fourth SYN in a second bans the source\n"
              "  pass  the blocklist\n"
              "  @tc_egress(pods): 4 rules in the node's policy") in section
      assert firewall.format_check(c) in section
    if c.name == "agents-out":
      # The rule the page says the uplink reads for its hostNetwork
      # pods is the one the agent writes.
      said = section.split("On the uplink's `@tc_egress` the agent "
                           "writes `", 1)[1].split("`", 1)[0]
      assert said in c.embedded.hostnet_packet_lines()
  assert names == ["ssh-guard", "node-ssh", "no-tiktok", "nodes-no-tiktok",
                   "agents-no-tiktok", "agents-out", "shop-egress"]

def test_the_documented_ban_is_one_budget_for_the_node():
  """The page's ssh-guard counts the four SYNs on four CPUs as one
  budget; the same policy counted per CPU fails its own test, so the
  test is what holds the documented example to an exact count."""
  yaml = pytest.importorskip("yaml")
  section = _doc_section()
  block = next(b.split("```", 1)[0]
               for b in section.split("```yaml\n")[1:]
               if "name: ssh-guard" in b)
  obj = yaml.safe_load(block)
  steps = obj["spec"]["tests"][0]["sequence"]
  assert [s.get("cpu", 0) for s in steps[:4]] == [0, 1, 2, 3]
  assert firewall.check(firewall.FirewallPolicy.from_api(obj)).ok
  obj["spec"]["policy"] = obj["spec"]["policy"].replace(
    "rate_limit(3, per=src_ip)",
    "rate_limit(3, per=src_ip, precision=per_cpu)")
  c = firewall.check(firewall.FirewallPolicy.from_api(obj))
  assert not c.ok
  assert "banned now, on every port" in firewall.format_check(c)

def test_one_rule_is_one_rule():
  ns = types.SimpleNamespace
  c = ns(ok=True, name="p", results=[], error=None, embedded=ns(blocks=[
    (("pods", "tc_ingress"), [ns(emitted="x")]),
    (("pods", "tc_egress"), [ns(emitted="x"), ns(emitted="y")])]))
  text = firewall.format_check(c)
  assert "@tc_ingress(pods): 1 rule in the node's policy" in text
  assert "@tc_egress(pods): 2 rules in the node's policy" in text
